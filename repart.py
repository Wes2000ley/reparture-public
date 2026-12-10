#!/usr/bin/env python3
"""Plan and replay an offline, donor-backed Linux repartitioning transaction."""

import argparse
import base64
import contextlib
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import bios_platform
from donors import (ArchiveStore, Donor, DonorError, MAX_MANIFEST, leaf_disks, resolve_uuid,
                    validate_capacity_scratch, validate_settings)
from filesystems import (archive_fs, capacity_rehearsal_scratch, cleanup_source_capacity_scratch,
                         ROOT_GROWTH_GUARD_CONTENT, capture_root_growth_guard_receipt,
                         mounted, qualify_restore_capacity, restore_fs, validate_root_growth_guard_receipt,
                         verify_archive, verify_identity, verify_restored_filesystem, xfs_quota_state)


MIB = 1024**2
LOCAL_IMAGE_LIMIT = 256 * MIB
SLOT_SIZE = 4096
BIOS_GUARD_SECTORS = 3
BIOS_CORE_POINTER = 0x5C
BIOS_GRUB_CONFIGS = (Path("/etc/grub2.cfg"), Path("/etc/grub.cfg"),
                     Path("/boot/grub2/grub.cfg"), Path("/boot/grub/grub.cfg"))
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
BIOS_TYPE = "21686148-6449-6e6f-744e-656564454649"
EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_VARIABLES = Path("/sys/firmware/efi/efivars")
FORMATS = {"xfs", "ext4", "vfat", "crypto_LUKS"}
RESTRICTED_MOUNT_FLAGS = {"ro", "nosuid", "nodev", "noexec"}
SECURITY_SERVICES = ("auditd.service", "fapolicyd.service", "snapd.apparmor.service", "usbguard.service")
SYSTEMD_UNIT_DIRECTORIES = (Path("/etc/systemd/system"), Path("/usr/local/lib/systemd/system"),
                           Path("/usr/lib/systemd/system"), Path("/lib/systemd/system"))
PHASES = ("scheduled", "backed-up", "rebuilding", "restored", "candidate", "complete")
PROOF_REBOOT_REQUIRED = 75
NEXT_PHASE = dict(zip(PHASES, PHASES[1:]))
HEX = re.compile(r"[a-f0-9]{64}\Z")
IPXE_TARGET = re.compile(r"(?:[0-9a-f]{8}|[a-z0-9]+(?:--[a-z0-9]+)*)\Z")
SECTOR_PROFILES = {(512, 512): "512n", (512, 4096): "512e", (4096, 4096): "4Kn"}
_PRESERVE_CAPACITY_SCRATCH = object()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*arguments, capture=False, **kwargs):
    return subprocess.run(
        [str(argument) for argument in arguments], check=True, text=True,
        stdout=subprocess.PIPE if capture else None, **kwargs
    ).stdout


def capture(*arguments):
    return run(*arguments, capture=True).strip()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def integer(value, label, minimum=0):
    require(type(value) is int and value >= minimum, f"{label} must be an integer >= {minimum}")
    return value


def parse_recipe(path):
    import yaml

    class RecipeLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                require(isinstance(key, str) and key not in result, f"duplicate or invalid recipe key {key!r}")
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    with Path(path).open() as file:
        try:
            return yaml.load(file, Loader=RecipeLoader)
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid recipe YAML: {exc}") from exc


def durable_file(path, data, *, selinux=None):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            if selinux is not None:
                os.setxattr(file.fileno(), "security.selinux", selinux)
            os.fsync(file.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            Path(temporary).unlink()


def disk_path(locator):
    require(isinstance(locator, str) and re.fullmatch(r"/dev/disk/by-id/[\w.+:-]+", locator),
            "target must be a whole disk named by a stable /dev/disk/by-id path")
    try:
        path = Path(locator).resolve(strict=True)
        metadata = path.stat()
    except FileNotFoundError as exc:
        raise ValueError(f"target disk {locator} is unavailable. Check its attachment and udev discovery before retrying.") from exc
    require(stat.S_ISBLK(metadata.st_mode), f"{locator} is not a block device")
    require(capture("lsblk", "-dn", "-o", "TYPE", path) == "disk", f"{locator} is not a whole disk")
    return path


def disk_physical_sector(disk, logical):
    physical = int(capture("blockdev", "--getpbsz", disk))
    require((logical, physical) in SECTOR_PROFILES,
            f"{disk} reports unsupported logical/physical sectors {logical}/{physical} bytes")
    return physical


def require_root_disk(disk):
    root = capture("findmnt", "-n", "-o", "MAJ:MIN", "--target", "/")
    anchor = Path("/dev/block", root)
    if anchor.is_block_device():
        device = anchor.resolve(strict=True)
    else:
        require(capture("findmnt", "-n", "-o", "FSTYPE", "--target", "/") == "btrfs",
                f"cannot resolve the running root's block device ({root})")
        device = btrfs_root_device()
    ancestry = capture("lsblk", "--inverse", "-n", "-p", "-r", "-o", "NAME", device)
    require(str(disk) in ancestry.splitlines(), "the running root is not on the selected primary disk")
    return device


def btrfs_root_device(*, sysfs=Path("/sys/fs/btrfs")):
    # Btrfs subvolume device numbers in mountinfo are anonymous.
    source = capture("findmnt", "-n", "--nofsroot", "-o", "SOURCE", "--target", "/")
    node = Path(source).resolve(strict=True)
    require(node.is_block_device(), f"Btrfs root source {source} is not a block device")
    identity = signatures(node)
    fsid = identity.get("UUID", "")
    require(identity.get("TYPE") == "btrfs" and re.fullmatch(
        r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", fsid),
        f"cannot identify the mounted Btrfs root from {node}")
    members = list((sysfs / fsid / "devices").glob("*"))
    device_info = list((sysfs / fsid / "devinfo").glob("*"))
    require(len(members) == len(device_info) == 1 and members[0].resolve(strict=True) == block_sysfs_path(node),
            "an unchanged Btrfs root requires one live block device; multi-device or degraded roots are unsupported")
    return node


def partition_number(node):
    return int(Path("/sys/class/block", Path(node).name, "partition").read_text())


def partition_nodes(disk):
    nodes = {}
    for entry in Path("/sys/class/block", disk.name).iterdir():
        if not (entry / "partition").is_file():
            continue
        number = int((entry / "partition").read_text())
        attributes = dict(line.split("=", 1) for line in (entry / "uevent").read_text().splitlines())
        node = Path("/dev", attributes["DEVNAME"])
        device = node.stat()
        major, minor = (int(value) for value in (entry / "dev").read_text().split(":"))
        require(stat.S_ISBLK(device.st_mode) and device.st_rdev == os.makedev(major, minor),
                f"{node} does not match kernel partition {number} of {disk}")
        nodes[number] = node
    return nodes


def geometry(disk):
    source = json.loads(capture("sfdisk", "--json", disk))["partitiontable"]
    require(source["label"] in {"gpt", "dos"}, "only GPT and primary MBR layouts are supported")
    sector = int(capture("blockdev", "--getss", disk))
    require(sector in {512, 4096} and source.get("unit") == "sectors"
            and source.get("sectorsize", sector) == sector,
            "sfdisk and the kernel must agree on the logical sector size")
    capacity = int(capture("blockdev", "--getsize64", disk))
    require(capacity > 0 and capacity % sector == 0, "disk capacity is not aligned to its logical sector size")
    blocks = capacity // sector
    if source["label"] == "gpt":
        require(source.get("firstlba") is not None and source.get("lastlba") is not None,
                "GPT must report its usable bounds")
    table = {"label": source["label"], "id": source["id"].lower(), "sector": sector, "blocks": blocks,
             "first": source.get("firstlba", 1), "last": source.get("lastlba", blocks - 1),
             "partitions": []}
    for item in source["partitions"]:
        number = partition_number(item["node"])
        require(source["label"] != "dos" or
                (number <= 4 and item["type"].lower().lstrip("0") not in {"5", "f", "85"}),
                "extended MBR partition tables are unsupported")
        entry = {key: item[key] for key in ("start", "size", "type", "uuid", "name", "attrs", "bootable")
                 if key in item}
        for key in ("type", "uuid"):
            if key in entry:
                entry[key] = entry[key].lower()
        entry["number"] = number
        table["partitions"].append(entry)
    table["partitions"].sort(key=lambda entry: entry["number"])
    return table


def grub_first_stage_digest(mbr):
    # Activation changes the core pointer. The partition table writer owns
    # the disk signature and partition entries after the boot code.
    return digest(mbr[:BIOS_CORE_POINTER] + mbr[BIOS_CORE_POINTER + 8:440])


def require_grub_first_stage(plan, mbr):
    expected = plan["boot"].get("existing_grub", {}).get("first_stage_sha256")
    require(not expected or expected == grub_first_stage_digest(mbr),
            "the BIOS first-stage boot code changed after approval; inspect the installed GRUB before retrying")


def existing_grub_core(fd, before):
    mbr = os.pread(fd, 512, 0)
    require(len(mbr) == 512 and b"GRUB" in mbr[:440] and mbr[510:] == b"\x55\xaa",
            "the existing BIOS first stage is not recognized GRUB")
    core, = struct.unpack_from("<Q", mbr, BIOS_CORE_POINTER)
    if before["label"] == "dos":
        low, high = 1, min(partition["start"] for partition in before["partitions"])
    else:
        areas = [partition for partition in before["partitions"] if partition["type"] == BIOS_TYPE]
        require(len(areas) == 1, "GPT BIOS boot requires one unambiguous BIOS Boot Partition")
        low = areas[0]["start"]
        high = low + areas[0]["size"]
    require(low <= core < high, "the installed GRUB core pointer is outside its embedding area")
    first = os.pread(fd, 512, core * 512)
    require(len(first) == 512, "the installed GRUB first core sector cannot be read")
    spans = [(core, core + 1)]
    position = 500
    while position > 384:
        start, count, segment = struct.unpack_from("<QHH", first, position)
        if count == 0:
            break
        require(low <= start < start + count <= high and segment >= 0x820,
                "installed GRUB blocklist does not match the qualified embedding area")
        spans.append((start, start + count))
        position -= 12
    else:
        raise ValueError("installed GRUB blocklist exceeds the supported layout")
    require(len(spans) > 1, "no embedded GRUB core blocklist was found")
    return mbr, core, spans, grub_extent_digest(fd, spans)


def grub_extent_digest(fd, spans):
    checksum = hashlib.sha256()
    for start, end in spans:
        data = os.pread(fd, (end - start) * 512, start * 512)
        require(len(data) == (end - start) * 512, "an installed GRUB core extent cannot be read")
        checksum.update(data)
    return checksum.hexdigest()


def free_sector_ranges(start, end, occupied):
    for low, high in sorted(occupied):
        if low > start:
            yield start, low
        start = max(start, high)
    if start < end:
        yield start, end


def occupied_bios_sectors(fd, start, end):
    blank = bytes(512)
    occupied = None
    for base in range(start, end, 256):
        length = min(256, end - base) * 512
        data = os.pread(fd, length, base * 512)
        require(len(data) == length, "could not inspect the qualified BIOS embedding area")
        for offset in range(0, length, 512):
            sector = base + offset // 512
            if data[offset:offset + 512] != blank:
                if occupied is None:
                    occupied = sector
            elif occupied is not None:
                yield occupied, sector
                occupied = None
    if occupied is not None:
        yield occupied, end


def select_bios_recovery_area(fd, before, boot, spans, *, loader_required=False):
    require(before["sector"] == 512, "the BIOS installer requires 512-byte logical sectors")
    require(isinstance(boot.get("write_qualification"), dict),
            "BIOS requires a signed, platform-qualified 512-byte write profile")
    profile = boot["write_qualification"].get("profile")
    require(isinstance(profile, dict) and profile.get("scope") in {"platform", "emulator"},
            "BIOS write qualification has no supported scope")
    scope = profile["scope"]
    manual = {"reserve_start", "reserve_size"} & boot.keys()
    require(manual in (set(), {"reserve_start", "reserve_size"}),
            "BIOS reserve_start and reserve_size must be provided together")
    if scope == "platform":
        require(manual == {"reserve_start", "reserve_size"},
                "physical BIOS requires explicitly approved reserve_start and reserve_size")
    if before["label"] == "gpt":
        areas = [part for part in before["partitions"] if part["type"] == BIOS_TYPE]
        require(len(areas) == 1 and areas[0]["size"] * before["sector"] >= MIB,
                "automatic BIOS placement requires one dedicated 1 MiB GPT BIOS Boot Partition")
        area_start = areas[0]["start"]
        area_end = area_start + areas[0]["size"]
    else:
        require(manual or boot.get("mbr_embedding_owned") is True,
                "MBR needs an explicitly qualified recovery extent or mbr_embedding_owned: true")
        area_start, area_end = 1, min(part["start"] for part in before["partitions"])
        require(area_end >= 2000, "the qualified MBR embedding gap is too small")
    require(spans and all(area_start <= low < high <= area_end for low, high in spans),
            "the installed GRUB allocation or Reed-Solomon data leaves the qualified BIOS embedding area")
    # GPT partition ownership or an explicitly qualified MBR gap authorizes
    # inspection. The installed blocklist and other occupied sectors stay intact.
    reservations = [span for low, high in free_sector_ranges(area_start, area_end, spans)
                    for span in occupied_bios_sectors(fd, low, high)]
    if manual:
        start = integer(boot["reserve_start"], "BIOS recovery start", area_start)
        size = integer(boot["reserve_size"], "BIOS recovery size", 1)
        require(start + size <= area_end, "BIOS reserve must stay inside the qualified embedding area")
        require(not any(start < high and low < start + size for low, high in spans),
                "the BIOS reserve overlaps the installed GRUB allocation or Reed-Solomon data")
        require(not any(start < high and low < start + size for low, high in reservations),
                "the BIOS reserve overlaps unrecognized occupied sectors")
    else:
        workspace = list(free_sector_ranges(area_start, area_end, [*spans, *reservations]))
        start, end = max(workspace, key=lambda extent: extent[1] - extent[0], default=(area_start, area_start))
        size = end - start
    require(size * before["sector"] > 2 * SLOT_SIZE + BIOS_GUARD_SECTORS * 512,
            f"BIOS reserve is too small for the protected boot state ({size * 512} bytes available)")
    loader = None
    if before["label"] == "dos" and boot.get("mbr_embedding_owned") is not True:
        loader_required = False
    if loader_required and scope == "emulator":
        loader_ranges = free_sector_ranges(area_start, area_end,
                                           [*spans, *reservations, (start, start + size)])
        loader = max(loader_ranges, key=lambda extent: extent[1] - extent[0], default=None)
    return start, size, reservations, loader


def verify_kernel_geometry(disk, table):
    scale = table["sector"] // 512
    nodes = partition_nodes(disk)
    require(set(nodes) == {entry["number"] for entry in table["partitions"]},
            f"the kernel and disk partition table disagree on {disk}")
    for entry in table["partitions"]:
        node = nodes[entry["number"]]
        sysfs = Path("/sys/class/block", node.name)
        bounds = [int((sysfs / name).read_text()) for name in ("start", "size")]
        require(bounds == [entry["start"] * scale, entry["size"] * scale],
                f"kernel start or size disagrees with the on-disk table for {node}")
    return nodes


def signatures(node):
    try:
        export = capture("blkid", "-p", "-o", "export", node)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 2:
            return {}
        raise
    return dict(line.split("=", 1) for line in export.splitlines())


def block_sysfs_path(node):
    device = Path(node).stat().st_rdev
    return Path("/sys/dev/block", f"{os.major(device)}:{os.minor(device)}").resolve(strict=True)


def describe_luks_mapping(node, number, filesystem):
    serial = filesystem.get("uuid")
    version = filesystem.get("version")
    require(filesystem.get("type") == "crypto_LUKS" and isinstance(serial, str)
            and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", serial.lower())
            and isinstance(version, str) and version in {"1", "2"},
            f"partition {number} is not an identifiable LUKS1 or LUKS2 data volume")
    serial = serial.lower()
    require(resolve_uuid(serial) == Path(node).resolve(),
            f"LUKS UUID on partition {number} is ambiguous")
    require(capture("cryptsetup", "luksUUID", node).lower() == serial,
            f"cryptsetup and blkid disagree about the LUKS UUID on partition {number}")

    devices = json.loads(capture("lsblk", "--json", "--paths",
                                 "--output", "PATH,TYPE,PKNAME,FSTYPE,UUID,MOUNTPOINTS", node))
    mappings = [entry for entry in devices.get("blockdevices", ())
                if entry.get("type") == "crypt" and entry.get("pkname")
                and Path(entry["pkname"]).resolve() == Path(node).resolve()]
    require(len(mappings) == 1,
            f"partition {number} requires exactly one active direct LUKS mapping to qualify as data-only")
    mapping = Path(mappings[0]["path"]).resolve(strict=True)
    holders = block_sysfs_path(node) / "holders"
    holder_names = {entry.resolve().name for entry in holders.iterdir()}
    require(holder_names == {mapping.name},
            f"partition {number} has multiple or non-crypt block holders")

    status = capture("cryptsetup", "status", mappings[0]["path"])
    status_values = {}
    for line in status.splitlines():
        key, separator, value = line.strip().partition(":")
        if separator:
            status_values[key.strip().lower()] = value.strip()
    require(status_values.get("type", "").upper() == f"LUKS{version}"
            and status_values.get("device")
            and Path(status_values["device"]).resolve(strict=True) == Path(node).resolve(),
            f"partition {number}'s LUKS mapping is not directly backed by its selected partition")

    inner = signatures(mapping)
    require(inner.get("TYPE") in {"xfs", "ext4", "vfat"} and inner.get("UUID"),
            f"partition {number} must contain one directly mapped XFS, ext4, or FAT data filesystem")
    require(resolve_uuid(inner["UUID"]) == mapping,
            f"the mapped filesystem UUID on partition {number} is ambiguous")
    mounts = json.loads(capture("findmnt", "--json", "--list", "--source", mappings[0]["path"],
                                "--output", "TARGET,MAJ:MIN,FSTYPE")).get("filesystems", [])
    mountpoint = mounts[0].get("target") if len(mounts) == 1 else None
    canonical_mountpoint = (isinstance(mountpoint, str) and Path(mountpoint).is_absolute()
                           and str(Path(mountpoint)) == mountpoint and ".." not in Path(mountpoint).parts)
    boot_mount = mountpoint in {"/boot", "/efi"} or (
        isinstance(mountpoint, str) and mountpoint.startswith(("/boot/", "/efi/")))
    require(len(mounts) == 1 and canonical_mountpoint and mountpoint != "/" and not boot_mount
            and mounts[0].get("fstype") == inner["TYPE"]
            and mounts[0].get("maj:min") == f"{os.major(mapping.stat().st_rdev)}:{os.minor(mapping.stat().st_rdev)}",
            f"partition {number} needs exactly one mounted non-root, non-boot filesystem on its direct LUKS mapping")
    return {"type": inner["TYPE"], "uuid": inner["UUID"].lower(), "mountpoint": mountpoint}


def verify_luks_mapping(node, number, filesystem):
    expected = filesystem.get("mapping")
    actual = describe_luks_mapping(node, number, filesystem)
    require(actual == expected and filesystem.get("mountpoint") == actual["mountpoint"],
            f"restored LUKS mapping for partition {number} differs from the approved data mount")
    return actual


def require_luks_same_size(filesystem, number, before, after):
    if filesystem.get("type") != "crypto_LUKS":
        return
    original = next(entry for entry in before["partitions"] if entry["number"] == number)
    requested = next(entry for entry in after["partitions"] if entry["number"] == number)
    source_bytes = original["size"] * before["sector"]
    target_bytes = requested["size"] * after["sector"]
    require(source_bytes == target_bytes == filesystem.get("device_bytes")
            and before["sector"] == after["sector"],
            f"LUKS partition {number} supports same-size physical relocation only; encrypted resize is not supported")


def local_image_device(identifier, members, *, handoff_disk=None):
    media = resolve_uuid(identifier, role="maintenance image")
    require(signatures(media).get("TYPE") == "vfat", "the maintenance image needs a FAT filesystem")
    physical = set().union(*(leaf_disks(disk) for _, disk in members))
    if not (leaf_disks(media) & physical):
        return media
    primary_handoff = bool(members and handoff_disk == members[0][1])
    for member, disk in members:
        if member["before"]["label"] != "gpt":
            continue
        nodes = partition_nodes(disk)
        if any(nodes[entry["number"]] == media for entry in member["before"]["partitions"]
               if primary_handoff or entry in member["after"]["partitions"]):
            return media
    raise ValueError("FAT image storage on a selected disk must be an unchanged GPT partition "
                     "or have an approved same-disk UEFI handoff")


def _local_image_reconstruction(image, members, filesystems):
    for index, (member, disk) in enumerate(members):
        if member["before"]["label"] != "gpt":
            continue
        nodes = partition_nodes(disk)
        source = next((entry for entry in member["before"]["partitions"]
                       if nodes[entry["number"]] == image), None)
        if source is None:
            continue
        if any(filesystem["member"] == index and filesystem.get("partition") == source["number"]
               for filesystem in filesystems.values()):
            return {"member": index, "partition": source["number"],
                    "size_bytes": source["size"] * member["before"]["sector"]}
        return None
    return None


def efi_order(*, allow_pending=False):
    output = capture("efibootmgr")
    order = re.search(r"^BootOrder: ([0-9A-Fa-f,]+)$", output, re.MULTILINE)
    current = re.search(r"^BootCurrent: ([0-9A-Fa-f]{4})$", output, re.MULTILINE)
    require(order and current and current[1] in order[1].split(","),
            "running EFI boot entry must be in the persistent BootOrder")
    require(allow_pending or "BootNext:" not in output, "an existing EFI BootNext request must be completed first")
    return order[1], current[1]


def discover_uefi_esp(disk, table, current_entry):
    output = capture("efibootmgr", "--verbose")
    current = re.search(rf"^Boot{current_entry}\*?[ \t]+.*$", output, re.MULTILINE)
    if current:
        guids = {value.lower() for value in
                 re.findall(r"HD\(\d+,GPT,([0-9A-Fa-f-]{36}),", current.group())}
        matches = [entry for entry in table["partitions"]
                   if entry["type"] == ESP_TYPE and entry["uuid"].lower() in guids]
        if matches:
            require(len(matches) == 1,
                    "the current EFI option identifies multiple ESPs on the selected disk")
            return matches[0]["number"]

    nodes = partition_nodes(disk)
    mounted = set()
    for mountpoint in ("/boot/efi", "/efi"):
        try:
            result = capture("findmnt", "--noheadings", "--raw", "--mountpoint", mountpoint,
                             "--output", "SOURCE,FSTYPE")
        except subprocess.CalledProcessError as error:
            if error.returncode == 1:
                continue
            raise
        fields = result.split()
        require(len(fields) == 2, f"could not identify the mounted EFI system partition at {mountpoint}")
        source, filesystem = fields
        if filesystem != "vfat":
            continue
        try:
            source_path = Path(source).resolve(strict=True)
        except OSError:
            continue
        mounted.update(
            entry["number"] for entry in table["partitions"]
            if entry["type"] == ESP_TYPE and entry["number"] in nodes
            and source_path == nodes[entry["number"]].resolve(strict=True)
        )
    require(len(mounted) == 1,
            "cannot infer boot.esp; specify it because the current EFI option or a single standard mounted ESP "
            "does not identify one on the selected disk")
    return next(iter(mounted))


def efi_boot_options(directory=EFI_VARIABLES):
    entries = {}
    for path in directory.glob(f"Boot????-{EFI_GLOBAL_GUID}"):
        number = path.name[4:8]
        if re.fullmatch(r"[0-9A-F]{4}", number):
            entries[number] = path.read_bytes()
    return entries


def efi_device_path(raw):
    require(len(raw) >= 10, "EFI boot option is truncated")
    attributes, = struct.unpack_from("<I", raw)
    require(attributes == 7, "EFI boot option has unexpected efivarfs attributes")
    option_attributes, path_length = struct.unpack_from("<IH", raw, 4)
    if not option_attributes & 0x0001:
        return option_attributes, []
    description_end = next((offset for offset in range(10, len(raw) - 1, 2)
                            if raw[offset:offset + 2] == b"\0\0"), None)
    require(description_end is not None, "EFI boot option description is unterminated")
    path_start = description_end + 2
    path_end = path_start + path_length
    require(path_length >= 4 and path_end <= len(raw),
            "EFI boot option device path length is invalid")

    nodes = []
    offset = path_start
    while offset < path_end:
        require(offset + 4 <= path_end, "EFI boot option device path node is truncated")
        kind, subtype, length = struct.unpack_from("<BBH", raw, offset)
        require(length >= 4 and offset + length <= path_end,
                "EFI boot option device path node length is invalid")
        payload = raw[offset + 4:offset + length]
        node = {"type": kind, "subtype": subtype}
        if kind == 0x04 and subtype == 0x01:
            require(length == 42, "EFI hard-drive device path node has an invalid length")
            number, start, size = struct.unpack_from("<IQQ", payload)
            guid = str(uuid.UUID(bytes_le=payload[20:36]))
            node["partition"] = {"number": number, "start": start, "size": size, "uuid": guid}
        elif kind == 0x04 and subtype == 0x04:
            require(length > 4 and len(payload) % 2 == 0 and payload.endswith(b"\0\0"),
                    "EFI file-path device node is malformed")
        nodes.append(node)
        offset += length
        if kind == 0x7F:
            require(subtype == 0xFF and length == 4 and offset == path_end,
                    "EFI boot option device path has an invalid end node")
            break
    require(offset == path_end and nodes and nodes[-1] == {"type": 0x7F, "subtype": 0xFF},
            "EFI boot option device path is incomplete")
    return option_attributes, nodes


def qualify_production_efi_geometry(order, options, before, after, esp_number):
    original = next((entry for entry in before["partitions"]
                     if entry["number"] == esp_number and entry["type"] == ESP_TYPE), None)
    requested = next((entry for entry in after["partitions"]
                      if entry["number"] == esp_number and entry["type"] == ESP_TYPE), None)
    require(original is not None and requested is not None,
            "the production EFI boot partition must retain its selected partition number")
    geometry_changed = any(original[key] != requested[key] for key in ("start", "size"))
    identity_changed = (original["number"] != requested["number"]
                        or original["uuid"].lower() != requested["uuid"].lower())
    require(not identity_changed,
            "the production ESP partition number and GPT GUID must remain stable while existing EFI entries are retained")
    if not geometry_changed and not identity_changed:
        return

    for entry in order.split(","):
        raw = options.get(entry.upper())
        if raw is None:
            continue
        _, nodes = efi_device_path(raw)
        references = [node["partition"] for node in nodes if "partition" in node
                      and node["partition"]["uuid"].lower() == original["uuid"].lower()]
        if not references:
            continue
        require(len(references) == 1,
                f"production EFI Boot{entry} has an ambiguous path to the ESP being reconstructed")
        reference = references[0]
        require(reference["number"] == original["number"],
                f"production EFI Boot{entry} refers to an ESP whose partition number or GUID changes; "
                "preserve the production ESP identity or use a separately qualified boot path")
        short_form = (len(nodes) == 3 and "partition" in nodes[0]
                      and nodes[0]["partition"] == reference
                      and nodes[1] == {"type": 0x04, "subtype": 0x04}
                      and nodes[2] == {"type": 0x7F, "subtype": 0xFF})
        require(short_form,
                f"production EFI Boot{entry} uses a full device path to the ESP whose geometry changes; "
                "keep ESP geometry unchanged or use a qualified vendor-entry handoff")


def efi_entry_digests(directory=EFI_VARIABLES):
    return {number: digest(data) for number, data in efi_boot_options(directory).items()}


def bind_efi_boot_options(boot, live):
    expected = boot.get("entry_digests", {})
    original = boot["original"]
    require(original in expected, "the approved plan is missing the original EFI entry identity")
    order = {}
    for number in boot["order"].split(","):
        identity = expected.get(number)
        if identity is None:
            continue
        if live.get(number) == identity:
            order[number] = number
            continue
        matches = [current for current, value in live.items() if value == identity]
        if len(matches) == 1:
            order[number] = matches[0]
    require(original in order, "the original EFI production entry is missing or ambiguous")
    return order


def efi_entry_snapshot(boot, directory=EFI_VARIABLES):
    live = efi_boot_options(directory)
    matches = bind_efi_boot_options(boot, {number: digest(data) for number, data in live.items()})
    return {f"Boot{number}": base64.b64encode(live[matches[number]]).decode("ascii") if number in matches else None
            for number in boot["order"].split(",")}


def read_sealed_efi_entry(store, plan, manifest_digest, entry):
    """Return one exact, plan-bound EFI option from the sealed boot snapshot."""
    require(plan["boot"]["mode"] == "uefi"
            and isinstance(manifest_digest, str) and HEX.fullmatch(manifest_digest)
            and isinstance(entry, str) and re.fullmatch(r"[A-F0-9]{4}", entry),
            "invalid sealed EFI option request")
    if plan["donor"]["type"] == "s3":
        store.select_manifest(manifest_digest)
    sealed = store.read_sealed_manifest(plan)
    require(sealed is not None and sealed[1] == manifest_digest,
            "the approved donor generation is unavailable or changed")
    envelope = sealed[0]
    require(isinstance(envelope, dict)
            and envelope.get("version") == 1 and envelope.get("plan") == digest(json_bytes(plan))
            and isinstance(envelope.get("metadata"), dict)
            and set(envelope["metadata"]) == {"plan.json", "boot.bin"}
            and envelope["metadata"]["plan.json"] == digest(json_bytes(plan)),
            "sealed EFI boot metadata belongs to another plan or schema")
    boot_checksum = envelope["metadata"]["boot.bin"]
    require(isinstance(boot_checksum, str) and HEX.fullmatch(boot_checksum),
            "sealed EFI boot metadata has an invalid checksum")

    hasher = hashlib.sha256()
    header_bytes = bytearray()
    header_complete = False
    payload_bytes = 0
    total_bytes = 0
    expected_disks = 1 + len(plan.get("additional_disks", []))
    max_payload_bytes = expected_disks * 33 * MIB
    with store.read("boot.bin") as stream:
        while True:
            block = stream.read(MIB)
            if not block:
                break
            total_bytes += len(block)
            require(total_bytes <= MAX_MANIFEST + 1 + max_payload_bytes,
                    "sealed boot metadata exceeds the bounded snapshot size")
            hasher.update(block)
            if header_complete:
                payload_bytes += len(block)
                continue
            newline = block.find(b"\n")
            if newline < 0:
                header_bytes.extend(block)
                require(len(header_bytes) <= MAX_MANIFEST,
                        "sealed boot metadata header exceeds its size limit")
            else:
                header_bytes.extend(block[:newline])
                require(len(header_bytes) <= MAX_MANIFEST,
                        "sealed boot metadata header exceeds its size limit")
                header_complete = True
                payload_bytes += len(block) - newline - 1
    require(header_complete and hasher.hexdigest() == boot_checksum,
            "sealed EFI boot metadata is incomplete or failed its checksum")
    try:
        header = json.loads(header_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("sealed EFI boot metadata header is invalid") from exc
    require(isinstance(header, dict), "sealed EFI boot metadata header is not an object")
    sizes = header.get("disk_snapshot_sizes")
    require(header.get("version") == 1 and isinstance(sizes, list)
            and len(sizes) == expected_disks
            and all(type(size) is int and size >= 0 for size in sizes)
            and payload_bytes == sum(sizes)
            and total_bytes == len(header_bytes) + 1 + payload_bytes,
            "sealed EFI boot metadata has an invalid snapshot layout")
    options = header.get("efi_entries")
    expected_names = {f"Boot{number}" for number in plan["boot"]["order"].split(",")}
    require(isinstance(options, dict) and set(options) == expected_names
            and all(value is None or isinstance(value, str) for value in options.values()),
            "sealed EFI boot metadata has an invalid option inventory")
    encoded = options.get(f"Boot{entry}")
    expected_digest = plan["boot"].get("entry_digests", {}).get(entry)
    require(encoded is not None and expected_digest is not None,
            f"sealed backup has no raw EFI Boot{entry} option")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"sealed EFI Boot{entry} option encoding is invalid") from exc
    require(raw and digest(raw) == expected_digest,
            f"sealed EFI Boot{entry} option differs from its approved plan digest")
    return raw


def geometry_sectors(value, sector, label, minimum):
    if isinstance(value, str):
        quantity = re.fullmatch(r"([0-9]+)\s*(KiB|MiB|GiB|TiB)", value)
        require(quantity, f"{label} must be sectors or an integer size in KiB, MiB, GiB, or TiB")
        shift = {"KiB": 10, "MiB": 20, "GiB": 30, "TiB": 40}[quantity[2]]
        value, remainder = divmod(int(quantity[1]) << shift, sector)
        require(remainder == 0, f"{label} must align to a {sector}-byte logical sector")
    return integer(value, label, minimum)


def requested_geometry(before, changes, *, external_esp=False):
    require(isinstance(changes, list) and changes, "partitions must list at least one geometry change")
    after = copy.deepcopy(before)
    known = {entry["number"]: entry for entry in after["partitions"]}
    selected = set()
    automatic = []
    sector = before["sector"]
    for item in changes:
        require(isinstance(item, dict) and set(item) <= {"number", "start", "size", "filesystem", "mountpoint",
                                                        "preserve_inode_identity"},
                "partition changes accept number, start, size, filesystem, mountpoint, and preserve_inode_identity")
        require(type(item.get("preserve_inode_identity", False)) is bool,
                "preserve_inode_identity must be a boolean")
        number = integer(item.get("number"), "partition number", 1)
        require(number in known and number not in selected, f"partition {number} is unknown or repeated")
        selected.add(number)
        entry = known[number]
        require(entry["type"] != BIOS_TYPE and (entry["type"] != ESP_TYPE or external_esp),
                f"partition {number} protects the boot selector; qualify an independent EFI system partition first")
        start = item.get("start", entry["start"])
        size = geometry_sectors(item.get("size", entry["size"]), sector, "partition size", 1)
        if start == "auto":
            entry["size"] = size
            automatic.append(entry)
        else:
            start = geometry_sectors(start, sector, "partition start", before["first"])
            require((start, size) != (entry["start"], entry["size"]), f"partition {number} has no change")
            entry.update(start=start, size=size)
    if automatic:
        auto_numbers = {entry["number"] for entry in automatic}
        occupied = [entry for entry in after["partitions"] if entry["number"] not in auto_numbers]
        alignment = max(1, MIB // sector)
        for entry in automatic:
            free = _free_extents({**after, "partitions": occupied})
            aligned = [(((start + alignment - 1) // alignment) * alignment, end) for start, end in free]
            start = next((start for start, end in aligned if start + entry["size"] <= end), None)
            require(start is not None, f"no 1 MiB-aligned free extent fits automatic partition {entry['number']}")
            entry["start"] = start
            occupied.append(entry)
    end = before["first"]
    for entry in sorted(after["partitions"], key=lambda entry: entry["start"]):
        start, size = entry["start"], entry["size"]
        require(start >= end and start + size <= before["last"] + 1,
                f"partition {entry['number']} overlaps another partition or exceeds usable disk space")
        end = start + size
    changed = {entry["number"] for entry in before["partitions"] if entry != known[entry["number"]]}
    return after, changed


def _free_extents(table):
    occupied = sorted((entry["start"], entry["start"] + entry["size"])
                      for entry in table["partitions"])
    free = []
    cursor = table["first"]
    for start, end in occupied:
        if cursor < start:
            free.append((cursor, start))
        cursor = max(cursor, end)
    if cursor <= table["last"]:
        free.append((cursor, table["last"] + 1))
    return free


def _find_zero_extent(disk, start, end, size, sector_size):
    """Find the first aligned run of zero sectors in one unallocated interval."""
    fd = os.open(disk, os.O_RDONLY)
    alignment = max(1, MIB // sector_size)
    cursor = start
    zero_sectors = 0
    try:
        while cursor < end and zero_sectors + end - cursor >= size:
            sectors = min(alignment, end - cursor)
            count = sectors * sector_size
            data = os.pread(fd, count, cursor * sector_size)
            require(len(data) == count, "short read while checking the temporary recovery extent")
            zero_sectors = zero_sectors + sectors if data.count(b"\x00") == count else 0
            cursor += sectors
            if zero_sectors >= size:
                return cursor - zero_sectors
    finally:
        os.close(fd)
    return None


def verify_zero_extent(disk, start, size, sector_size):
    require(_find_zero_extent(disk, start, start + size, size, sector_size) == start,
            "temporary recovery extent contains nonzero data; replan or use an independent selector ESP")


def _temporary_esp(disk, before, after, entry_capacity, filesystems=(), *, image_partition=None,
                   image_member=0, image_size_bytes=None):
    size_mib = 32
    if image_partition is not None:
        if image_size_bytes is None:
            original = next(entry for entry in before["partitions"] if entry["number"] == image_partition)
            image_size_bytes = original["size"] * before["sector"]
        require(type(image_size_bytes) is int and image_size_bytes > 0,
                "the selected local image partition has invalid capacity")
        limit = min(image_size_bytes, LOCAL_IMAGE_LIMIT)
        size_mib = max(size_mib, (limit + 4 * MIB + MIB - 1) // MIB)
    size = size_mib * MIB // before["sector"]
    alignment = max(1, MIB // before["sector"])
    original = _free_extents(before)
    desired = _free_extents(after)
    numbers = {entry["number"] for entry in before["partitions"] + after["partitions"]}
    number = next((candidate for candidate in range(1, entry_capacity + 1)
                   if candidate not in numbers), None)
    require(number is not None, "same-disk recovery handoff needs an unused GPT partition slot")
    common = []
    for old_start, old_end in original:
        for new_start, new_end in desired:
            start = ((max(old_start, new_start) + alignment - 1) // alignment) * alignment
            end = min(old_end, new_end)
            if start + size <= end:
                common.append((end - start, start, end))
    borrowed = None
    for _, start, end in sorted(common, reverse=True):
        qualified = _find_zero_extent(disk, start, end, size, before["sector"])
        if qualified is not None:
            start = qualified
            break
    else:
        # Borrow only from a filesystem the approved operation will archive and
        # reconstruct. Keep the original and destination ESP extents protected.
        choices = []
        movable = {fs["partition"] for fs in filesystems
                   if fs["member"] == 0 and fs["type"] in {"ext4", "xfs"}}
        retained = {**after, "partitions": [entry for entry in after["partitions"]
                                           if entry["number"] not in movable]}
        available = _free_extents(retained)
        for old in before["partitions"]:
            if old["number"] not in movable:
                continue
            for low, high in available:
                start = ((max(low, old["start"] + alignment) + alignment - 1) // alignment) * alignment
                end = min(high, old["start"] + old["size"])
                if start + size <= end:
                    choices.append((end - start, start, old["number"]))
        require(choices, f"the UEFI handoff needs a common free {size_mib} MiB extent verified to contain "
                "only zeros or that much workspace in a filesystem scheduled for reconstruction; "
                "a surviving independent recovery path is required")
        _, start, borrowed = max(choices)
    serial = uuid.uuid4().hex[:8].upper()
    helper = {
        "number": number,
        "start": start,
        "size": size,
        "partition_uuid": str(uuid.uuid4()),
        "volume_id": serial[:4] + "-" + serial[4:],
    }
    if borrowed is not None:
        helper["borrowed_partition"] = borrowed
        helper["deferred_partitions"] = [entry["number"] for entry in after["partitions"]
                                         if start < entry["start"] + entry["size"]
                                         and entry["start"] < start + size]
    if image_partition is not None:
        helper["image_partition"] = image_partition
        if image_member:
            helper["image_member"] = integer(image_member, "local image member", 1)
    return helper


def _with_temporary_esp(table, handoff, *, omit=()):
    result = {**table, "partitions": [entry.copy() for entry in table["partitions"]
                                     if entry["number"] not in omit]}
    result["partitions"].append({
        "number": handoff["number"],
        "start": handoff["start"],
        "size": handoff["size"],
        "type": ESP_TYPE,
        "uuid": handoff["partition_uuid"],
        "name": "Repart Recovery",
    })
    result["partitions"].sort(key=lambda entry: entry["number"])
    return result


def _handoff_install_table(plan):
    helper = plan["boot"]["handoff"]
    return _with_temporary_esp(plan["before"], helper, omit=(helper.get("borrowed_partition"),))


def _handoff_during_table(plan):
    helper = plan["boot"]["handoff"]
    return _with_temporary_esp(plan["after"], helper, omit=helper.get("deferred_partitions", ()))


def _resume_table(plan, index, target):
    handoff = plan["boot"].get("handoff")
    if index != 0 or not handoff:
        return target["after"]
    nodes = partition_nodes(disk_path(plan["target"]))
    helper = nodes.get(handoff["number"])
    if helper and signatures(helper).get("UUID") == handoff["volume_id"]:
        return _handoff_during_table(plan)
    return target["after"]


def mounted_options(node, mountpoint):
    observed = capture("findmnt", "-n", "-o", "OPTIONS", "--source", node, "--mountpoint", mountpoint)
    require(observed and "\n" not in observed, f"cannot identify a single mount of {node} at {mountpoint}")
    return observed.split(",")


def describe_filesystem(node, number):
    filesystem = signatures(node)
    kind = filesystem.get("TYPE")
    require(kind in FORMATS and filesystem.get("UUID"),
            f"partition {number} needs an XFS, ext4, FAT, or LUKS1/2 volume")
    identity = {key.lower(): filesystem[key] for key in ("TYPE", "UUID", "LABEL", "VERSION")
                if key in filesystem}
    require(resolve_uuid(identity["uuid"]) == node.resolve(), f"partition {number} filesystem UUID is ambiguous")
    if kind == "xfs":
        identity["xfs_quota"] = xfs_quota_state(node)
    if kind == "crypto_LUKS":
        identity["device_bytes"] = int(capture("blockdev", "--getsize64", node))
        mapping = describe_luks_mapping(node, number, identity)
        identity["mapping"] = mapping
        mountpoint = mapping["mountpoint"]
        holder = next((block_sysfs_path(node) / "holders").iterdir())
        mounted_device = Path("/dev", holder.name)
    else:
        mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", node)
        mounted_device = node
    identity["mountpoint"] = mountpoint or None
    if mountpoint:
        usage = os.statvfs(mountpoint)
        identity["observed_used_bytes"] = (usage.f_blocks - usage.f_bfree) * usage.f_frsize
        observed = mounted_options(mounted_device, mountpoint)
        identity["restricted_mount_flags"] = sorted(RESTRICTED_MOUNT_FLAGS.intersection(observed))
    if kind == "vfat":
        options = {"uid": "0", "gid": "0", "umask": "0022"}
        if mountpoint:
            allowed = {"uid", "gid", "umask", "fmask", "dmask", "shortname", "iocharset", "time_offset",
                       "check", "codepage"}
            for option in observed:
                key, equals, value = option.partition("=")
                if equals and key in allowed:
                    options[key] = value
        identity["mount_options"] = options
    return identity


def _filesystem_mount_identity(filesystem):
    mapping = filesystem.get("mapping")
    if mapping:
        return mapping["type"], mapping["uuid"], resolve_uuid(mapping["uuid"], role="planned filesystem")
    return filesystem["type"], filesystem["uuid"], resolve_uuid(filesystem["uuid"], role="planned filesystem")


def _mount_source_device(source):
    require(isinstance(source, str) and source, "persistent mount has no source device")
    if source.startswith("/dev/"):
        device = Path(source)
    else:
        tag, separator, value = source.partition("=")
        require(separator and tag in {"UUID", "PARTUUID", "LABEL", "PARTLABEL"} and value,
                f"persistent mount source {source!r} is not a local block device")
        matches = capture("blkid", "--cache-file", "/dev/null", "--match-token", source, "--output", "device")
        devices = [Path(line).resolve(strict=True) for line in matches.splitlines() if line]
        require(len(devices) == 1, f"persistent mount source {source!r} resolves to {len(devices)} devices")
        device = devices[0]
    device = device.resolve(strict=True)
    metadata = device.stat()
    require(stat.S_ISBLK(metadata.st_mode), f"persistent mount source {source!r} is not a block device")
    return metadata.st_rdev


def _fstab_mount_entries(mountpoint):
    if not Path("/etc/fstab").is_file():
        return []
    try:
        output = capture("findmnt", "--fstab", "--json",
                         "--output", "SOURCE,TARGET,FSTYPE,OPTIONS")
        rows = json.loads(output).get("filesystems")
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, AttributeError) as exc:
        raise ValueError(f"cannot inspect /etc/fstab with findmnt: {exc}") from exc
    require(isinstance(rows, list), "findmnt returned an invalid /etc/fstab inventory")
    return [row for row in rows if isinstance(row, dict) and row.get("target") == mountpoint]


def _systemd_mount_unit(mountpoint):
    try:
        unit = capture("systemd-escape", "--path", "--suffix=mount", mountpoint)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot identify the native systemd mount unit for {mountpoint}: {exc}") from exc
    fragments = [directory / unit for directory in SYSTEMD_UNIT_DIRECTORIES]
    if not any(fragment.exists() or fragment.is_symlink() for fragment in fragments):
        return None
    require(not any(fragment.is_symlink() and not fragment.exists() for fragment in fragments),
            f"systemd mount unit {unit} has a broken persistent unit-file symlink")
    try:
        properties = capture(
            "systemctl", "show", "--property=LoadState", "--property=What", "--property=Where",
            "--property=Type", "--property=Options", "--property=FragmentPath", unit,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot verify the native systemd mount unit for {mountpoint}: {exc}") from exc
    values = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
    require(values.get("LoadState") != "not-found",
            f"persistent systemd mount unit {unit} is not loaded; reload systemd and replan")
    require(values.get("LoadState") == "loaded", f"systemd mount unit {unit} is not loaded")
    fragment = values.get("FragmentPath")
    require(fragment, f"systemd mount unit {unit} has no persistent unit file")
    try:
        path = Path(fragment).resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"systemd mount unit {unit} file {fragment!r} is unavailable") from exc
    require(any(path == directory.resolve() or directory.resolve() in path.parents
                for directory in SYSTEMD_UNIT_DIRECTORIES),
            f"systemd mount unit {unit} is not stored in a persistent system unit directory")
    try:
        enabled = capture("systemctl", "is-enabled", unit)
    except subprocess.CalledProcessError as exc:
        enabled = (exc.stdout or "").strip()
    # The admission unit's RequiresMountsFor starts exact static mount units too.
    require(enabled in {"enabled", "static"},
            f"systemd mount unit {unit} is {enabled or 'not enabled'} for boot; enable it before planning")
    return unit, values


def _check_mount_source(filesystem, mountpoint, source, fstype, options, description):
    expected_type, expected_uuid, expected_device = _filesystem_mount_identity(filesystem)
    require(fstype in {expected_type, "auto"},
            f"{description} for {mountpoint} uses filesystem type {fstype!r}, expected {expected_type}")
    expected_number = expected_device.stat().st_rdev
    actual_number = _mount_source_device(source)
    require(actual_number == expected_number,
            f"{description} for {mountpoint} uses source {source!r}, not planned filesystem UUID {expected_uuid}")
    option_list = options.split(",") if isinstance(options, str) else []
    require("noauto" not in option_list,
            f"{description} for {mountpoint} uses noauto; remove noauto so production boot recreates the mount")


def _recipe_mountpoint_is_explicit(recipe, filesystem):
    if "partition" not in filesystem:
        return False
    member = filesystem["member"]
    partitions = (recipe["partitions"] if member == 0 else
                  recipe["additional_disks"][member - 1]["partitions"])
    return any(item["number"] == filesystem["partition"] and "mountpoint" in item for item in partitions)


def qualify_mountpoint_persistence(recipe, filesystems, local_image_uuid=None):
    for number, filesystem in filesystems.items():
        mountpoint = filesystem.get("mountpoint")
        if not mountpoint or mountpoint == "/":
            continue
        require(Path(mountpoint).is_absolute() and str(Path(mountpoint)) == mountpoint
                and ".." not in Path(mountpoint).parts,
                f"selected filesystem {number} has a non-canonical mountpoint {mountpoint!r}")
        fstab = _fstab_mount_entries(mountpoint)
        require(len(fstab) <= 1, f"/etc/fstab has multiple entries for selected mountpoint {mountpoint}")
        if fstab:
            row = fstab[0]
            _check_mount_source(filesystem, mountpoint, row.get("source"), row.get("fstype"),
                                row.get("options", ""), "/etc/fstab entry")
            continue
        unit = _systemd_mount_unit(mountpoint)
        if unit:
            name, properties = unit
            _check_mount_source(filesystem, mountpoint, properties.get("What"), properties.get("Type"),
                                properties.get("Options", ""), f"systemd mount unit {name}")
            require(properties.get("Where") == mountpoint,
                    f"systemd mount unit {name} targets {properties.get('Where')!r}, expected {mountpoint}")
            continue
        transient_image_mount = (filesystem.get("type") == "vfat" and local_image_uuid
                                 and filesystem.get("uuid", "").upper() == local_image_uuid.upper())
        if transient_image_mount:
            require(not _recipe_mountpoint_is_explicit(recipe, filesystem),
                    f"local recovery image at {mountpoint} has an explicitly requested production mountpoint "
                    "but no persistent matching fstab entry or enabled systemd mount unit")
            filesystem["staging_mountpoint"] = mountpoint
            filesystem["mountpoint"] = None
            continue
        raise ValueError(
            f"selected filesystem {number} at {mountpoint} will not be recreated on production boot; "
            f"add a matching UUID={filesystem.get('uuid')} {mountpoint} {filesystem.get('type')} entry "
            "to /etc/fstab or enable a matching native systemd .mount unit before planning"
        )


def describe_changed_partition(node, number, changes, before, after):
    filesystem = describe_filesystem(node, number)
    requested = next(item for item in changes if item["number"] == number)
    require(requested.get("filesystem", filesystem["type"]) == filesystem["type"],
            f"partition {number} changes filesystem family; the reconstruction profile preserves its source format")
    require(requested.get("mountpoint", filesystem["mountpoint"]) == filesystem["mountpoint"],
            f"partition {number} changes mountpoint; the reconstruction profile preserves the existing mount tree")
    if requested.get("preserve_inode_identity"):
        mountpoint = filesystem["mountpoint"]
        require(filesystem["type"] in {"xfs", "ext4"} and mountpoint and mountpoint not in {"/", "/boot", "/efi"}
                and not mountpoint.startswith(("/boot/", "/efi/")),
                f"partition {number} needs a directly mounted XFS or ext4 data filesystem for inode-identity preservation")
        source, target = (next(entry["size"] * table["sector"] for entry in table["partitions"]
                               if entry["number"] == number) for table in (before, after))
        require(source == target == int(capture("blockdev", "--getsize64", node)),
                f"partition {number} inode-identity preservation requires a same-size relocation")
        filesystem.update(preserve_inode_identity=True, device_bytes=source)
    return filesystem


def bios_sector_write_qualified(plan):
    if plan["boot"]["mode"] != "bios":
        return False
    authorization = plan["boot"].get("write_qualification")
    if not isinstance(authorization, dict):
        return False
    qualification = authorization.get("profile", {})
    if not isinstance(qualification, dict):
        return False
    contract = qualification.get("write_contract", {})
    return contract.get("atomic_power_loss_bytes") == 512 and contract.get("flush_durable") is True


def target_members(plan):
    return [{"target": plan["target"], "before": plan["before"], "after": plan["after"],
             "approved_gpt_states": plan.get("approved_gpt_states"),
             "physical_sector": plan.get("target_physical_sector"),
             "atomic": bios_sector_write_qualified(plan)}, *plan["additional_disks"]]


def require_gpt_plan_authorization(plan):
    for member in target_members(plan):
        if member["before"]["label"] == "gpt":
            require(isinstance(member.get("approved_gpt_states"), list) and member["approved_gpt_states"],
                    "this GPT plan lacks plan-time raw-copy fingerprints; preserve the plan and journal, "
                    "and verify or restore the original GPT copies before creating a replacement plan")


def verify_gpt_plan_states(plan):
    from partition_table import verify_gpt_copy_state

    for member in target_members(plan):
        before = member["before"]
        if before["label"] == "gpt":
            verify_gpt_copy_state(disk_path(member["target"]), before["sector"], before["blocks"],
                                  member["approved_gpt_states"])


def resolved_members(plan):
    members = [(member, disk_path(member["target"])) for member in target_members(plan)]
    require(len({disk for _, disk in members}) == len(members), "selected disks now resolve to the same device")
    for member, disk in members:
        physical = member.get("physical_sector")
        if physical is not None:
            require(disk_physical_sector(disk, member["before"]["sector"]) == physical,
                    f"{member['target']} physical sector size changed; use the device profile approved by the plan")
    return members


def hardware_uuid():
    path = Path("/sys/class/dmi/id/product_uuid")
    if not path.is_file():
        return None
    try:
        value = uuid.UUID(path.read_text().strip())
    except ValueError:
        return None
    return str(value) if value.int not in (0, (1 << 128) - 1) else None


def require_host(plan):
    expected = plan.get("host_uuid")
    require(expected is None or expected == hardware_uuid(), "the approved plan belongs to another hardware UUID")


def kernel_fips_enabled(root):
    path = root / "proc/sys/crypto/fips_enabled"
    return path.is_file() and path.read_text().strip() == "1"


def firmware_secure_boot(*, root=Path("/")):
    path = root / f"sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL_GUID}"
    if not path.is_file():
        return None
    enabled = path.read_bytes()[4:]
    require(enabled in (b"\x00", b"\x01"), "firmware SecureBoot state is malformed")
    return enabled == b"\x01"


def current_audit_policy():
    auditctl = shutil.which("auditctl")
    if not auditctl:
        return None
    output = capture(auditctl, "-s")
    status = dict(re.findall(r"(?m)^(\w+)[ \t]+(\d+)$", output))
    required = {"enabled", "failure", "pid", "rate_limit", "backlog_limit"}
    require(required <= status.keys(), "auditctl did not report the running kernel audit policy")
    if status["enabled"] == "0" and status["pid"] == "0":
        return None
    fields = (required - {"pid"}) | {"backlog_wait_time"}
    stable = {key: int(status[key]) for key in fields & status.keys()}
    loginuid = re.search(r"(?m)^loginuid_immutable[ \t]+([01](?:[ \t]+(?:locked|unlocked))?)$", output)
    if loginuid:
        stable["loginuid_immutable"] = loginuid[1].split()
    return {"status": stable, "daemon_running": int(status["pid"]) > 0,
            "rules_sha256": digest(capture(auditctl, "-l").encode())}


def active_security_services():
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    return [unit for unit in SECURITY_SERVICES if subprocess.run(
        [systemctl, "is-active", "--quiet", unit], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL).returncode == 0]


def active_selinux_booleans(root):
    values = {}
    for path in sorted((root / "sys/fs/selinux/booleans").iterdir()):
        current = path.read_text(encoding="ascii").split()
        require(len(current) == 2 and all(value in {"0", "1"} for value in current),
                f"SELinux boolean {path.name} has an invalid kernel value")
        require(current[0] == current[1],
                f"SELinux boolean {path.name} has a pending change; finish the policy update before continuing")
        values[path.name] = current[0] == "1"
    return values


def current_integrity_policy(root):
    state = {}
    cmdline = root / "proc/cmdline"
    if cmdline.is_file():
        state["boot_options"] = [
            option for option in cmdline.read_text().split()
            if option.startswith(("ima=", "ima_", "evm=", "evm_"))
        ]
    securityfs = root / "sys/kernel/security"
    try:
        state["ima_policy_sha256"] = digest((securityfs / "ima/policy").read_bytes())
    except (FileNotFoundError, PermissionError):
        # Some distribution kernels expose only the policy upload interface.
        pass
    try:
        evm = (securityfs / "evm").read_bytes().strip()
    except (FileNotFoundError, PermissionError):
        pass
    else:
        require(evm.isdigit(), "cannot identify the running kernel EVM flags")
        state["evm_flags"] = int(evm)
    return state


def active_apparmor_profiles(root):
    path = root / "sys/kernel/security/apparmor/profiles"
    require(path.is_file(), "AppArmor is enabled but its profiles are unavailable; expose its securityfs policy")
    profiles = {}
    for line in path.read_text().splitlines():
        name, separator, mode = line.rpartition(" (")
        require(separator and name and name not in profiles and re.fullmatch(r"[a-z-]+\)", mode),
                f"cannot identify loaded AppArmor profile and mode in {line!r}")
        profiles[name] = mode[:-1]
    return profiles


def production_security(plan=None, *, root=Path("/")):
    fips = kernel_fips_enabled(root)
    enforce = root / "sys/fs/selinux/enforce"
    selinux_enabled = enforce.is_file()
    enforcing = selinux_enabled and enforce.read_text().strip() == "1"
    apparmor = root / "sys/module/apparmor/parameters/enabled"
    apparmor_enabled = apparmor.is_file() and apparmor.read_text().strip().upper() == "Y"
    profiles = active_apparmor_profiles(root) if apparmor_enabled else {}
    apparmor_enforcing = any(mode in {"enforce", "kill"} for mode in profiles.values())
    lockdown = root / "sys/kernel/security/lockdown"
    lockdown_mode = None
    if lockdown.is_file():
        selected = re.search(r"\[(none|integrity|confidentiality)\]", lockdown.read_text())
        require(selected, "cannot identify the running kernel lockdown mode")
        lockdown_mode = selected[1]
    state = {"selinux_enabled": selinux_enabled, "selinux_enforcing": enforcing, "fips_enabled": fips,
             "apparmor_enabled": apparmor_enabled, "apparmor_enforcing": apparmor_enforcing,
             "secure_boot": firmware_secure_boot(root=root), "kernel_lockdown": lockdown_mode}
    expected = plan.get("security", {}) if plan else {}
    if apparmor_enabled:
        state["apparmor_profiles"] = profiles
    if selinux_enabled and (plan is None or "selinux_booleans" in expected):
        state["selinux_booleans"] = active_selinux_booleans(root)
    if plan is None or "integrity" in expected:
        state["integrity"] = current_integrity_policy(root)
    if root == Path("/"):
        if plan is None or "audit_policy" in expected:
            audit = current_audit_policy()
            if audit:
                state["audit_policy"] = audit
        if plan is None or expected.get("active_security_services"):
            services = active_security_services()
            if services:
                state["active_security_services"] = services
    if fips:
        state["fips_configuration"] = {
            str(config): digest((root / config).read_bytes())
            for config in ("etc/crypto-policies/config", "etc/system-fips")
            if (root / config).is_file()
        }
    if plan:
        if "integrity" in expected:
            require(state["integrity"] == expected["integrity"],
                    "production IMA/EVM policy differs from the approved plan; "
                    "check the running boot options and securityfs policy before admitting workloads")
        if "audit_policy" in expected:
            require(state.get("audit_policy") == expected["audit_policy"],
                    "production audit status or loaded rules differ from the approved plan; "
                    "inspect auditctl -s, auditctl -l and auditd.service")
        missing = set(expected.get("active_security_services", ())) - set(state.get("active_security_services", ()))
        require(not missing, f"production security services did not resume: {', '.join(sorted(missing))}")
        for key, name in (("selinux_enabled", "SELinux state"), ("selinux_enforcing", "SELinux enforcement"),
                          ("apparmor_enabled", "AppArmor state"),
                          ("secure_boot", "Secure Boot state"), ("kernel_lockdown", "kernel lockdown mode")):
            if key in expected:
                require(state[key] == expected[key], f"production {name} differs from the approved plan")
        if "selinux_booleans" in expected:
            approved = expected["selinux_booleans"]
            observed = state.get("selinux_booleans", {})
            changed = sorted(name for name in approved.keys() | observed.keys()
                             if approved.get(name) != observed.get(name))
            require(not changed, "production SELinux booleans differ from the approved plan: "
                    f"{', '.join(changed)}; verify that the approved settings are persistent")
        if expected.get("apparmor_enforcing"):
            require(apparmor_enforcing, "production has no enforcing AppArmor profiles")
        if "apparmor_profiles" in expected:
            approved = expected["apparmor_profiles"]
            missing = sorted(approved.keys() - profiles.keys())
            changed = sorted(name for name in approved.keys() & profiles.keys()
                             if profiles[name] != approved[name])
            require(not missing and not changed,
                    f"production AppArmor profiles differ from the approved policy "
                    f"(missing: {', '.join(missing) or 'none'}, changed mode: {', '.join(changed) or 'none'}); "
                    "load approved policy, including workload-generated profiles, before admitting production")
        require(fips == expected.get("fips_enabled", False),
                "production FIPS state differs from the approved plan")
        require(state.get("fips_configuration") == expected.get("fips_configuration"),
                "production FIPS configuration differs from the approved plan")
    return state


def maintenance_policy(settings, security, recovery, donor, capacity_scratch=None):
    require(isinstance(settings, dict) and settings.keys() <=
            {"on_failure", "console", "crypto_policy", "approved_fips_base", "archive_compression"},
            "maintenance accepts on_failure, console, crypto_policy, approved_fips_base and archive_compression")
    require(not security["fips_enabled"] or "crypto_policy" in settings,
            "production FIPS is enabled; explicitly approve the maintenance crypto_policy")
    policy = {"on_failure": "abort", "console": False, "crypto_policy": "standard", **settings}
    require(policy["on_failure"] in ("abort", "hold") and type(policy["console"]) is bool,
            "maintenance.on_failure must be abort or hold and console must be a boolean")
    require(policy["crypto_policy"] in ("standard", "fips"), "maintenance.crypto_policy must be standard or fips")
    require(policy.get("archive_compression", "none") in ("none", "zstd"),
            "maintenance.archive_compression must be none or zstd")
    if policy["crypto_policy"] == "fips":
        approved = policy.get("approved_fips_base")
        require(isinstance(approved, str) and HEX.fullmatch(approved),
                "FIPS maintenance requires the approved base image manifest SHA-256")
        require(recovery["source"] == "local" and donor["type"] in ("local", "usb"),
                "FIPS maintenance requires local recovery media and a local or USB donor until network qualification")
        require(capacity_scratch is None,
                "FIPS maintenance cannot use NFS capacity scratch because sec=sys does not protect the transfer")
    else:
        require("approved_fips_base" not in policy, "approved_fips_base applies only to FIPS maintenance")
    return policy


def maintenance_kernel_arguments(plan):
    args = f"repart.maintenance={digest(json_bytes(plan))} console=tty0 console=ttyS0,115200"
    if plan.get("maintenance", {}).get("crypto_policy") == "fips":
        args += " fips=1"
    return args


def require_maintenance_cryptography(plan, *, root=Path("/")):
    if plan.get("maintenance", {}).get("crypto_policy") != "fips":
        return
    require(kernel_fips_enabled(root), "the approved maintenance policy requires an enabled FIPS kernel")
    require(re.search(r"(?m)^[ \t]+fips[ \t]*$", capture("openssl", "list", "-providers")),
            "the approved maintenance policy requires an active OpenSSL FIPS provider")
    run("openssl", "dgst", "-sha256", "-propquery", "fips=yes", "/dev/null", capture=True)
    print("repart: verified the maintenance FIPS kernel and OpenSSL FIPS provider", file=sys.stderr, flush=True)


def cloud_growpart_policy(program):
    try:
        version = run(program, "--version", capture=True, stderr=subprocess.STDOUT, timeout=15)
        if re.search(r"\bcloud-init\s+19\.3(?:[\s.-]|$)", version):
            # AL2 ships the 19.3 instance-data query without merged_cfg. Let its
            # installed merger read the same cached datasource and config as init.
            with program.open(encoding="utf-8") as source:
                shebang = source.readline().strip()
            interpreter = re.fullmatch(r"#!\s*(/usr/bin/python(?:[23](?:\.[0-9]+)?)?)(?:\s+-[Es]+)?", shebang)
            require(interpreter, "unrecognized cloud-init 19.3 Python interpreter")
            probe = """
import json, os, stat, sys
if sys.path[0] == '':
    sys.path.pop(0)
from cloudinit import stages

stage = stages.Init()
cache = os.path.realpath(stage.paths.get_ipath_cur('obj_pkl'))
if not cache.startswith('/var/lib/cloud/instances/'):
    sys.exit('cloud-init 19.3 requires a cached instance datasource')
path = cache
while path != '/':
    info = os.stat(path)
    if info.st_uid or info.st_mode & 0o022:
        sys.exit('cloud-init 19.3 datasource cache is writable by a non-root user')
    path = os.path.dirname(path)
if not stat.S_ISREG(os.stat(cache).st_mode):
    sys.exit('cloud-init 19.3 datasource cache is not a regular file')
stage.datasource = stage._restore_from_cache()
if stage.datasource is None:
    sys.exit('cloud-init 19.3 could not read the cached datasource')
cfg = stage._read_cfg(None).get('growpart', {})
print(json.dumps([cfg.get('mode', 'auto'), cfg.get('devices', ['/']),
                  cfg.get('ignore_growroot_disabled', False)]))
"""
            return json.loads(run(interpreter[1], "-Es", "-c", probe, capture=True,
                                  stderr=subprocess.PIPE, cwd="/", timeout=15))
        with program.open(encoding="utf-8") as source:
            shebang = source.readline().strip()
        interpreter = re.fullmatch(r"#!\s*(/usr/bin/python(?:[23](?:\.[0-9]+)?)?)(?:\s+-[Es]+)?", shebang)
        require(interpreter, "unrecognized cloud-init Python interpreter")
        probe = """
import json, os, stat, sys
if sys.path[0] == '':
    sys.path.pop(0)
from cloudinit import stages
from cloudinit.config.modules import Modules
from cloudinit.settings import CFG_ENV_NAME

if CFG_ENV_NAME in os.environ:
    sys.exit('cloud-init environment config cannot be matched to production boot')

stage = stages.Init()
cache = os.path.realpath(stage.paths.get_ipath_cur('obj_pkl'))
cloud_dir = os.path.realpath(stage.paths.cloud_dir)
instances = os.path.join(cloud_dir, 'instances') + os.sep
if not cache.startswith(instances):
    sys.exit('cloud-init requires a cached instance datasource')
path = cache
while path != '/':
    info = os.stat(path)
    if info.st_uid or info.st_mode & 0o022:
        sys.exit('cloud-init instance cache is writable by a non-root user')
    path = os.path.dirname(path)
if not stat.S_ISREG(os.stat(cache).st_mode):
    sys.exit('cloud-init datasource cache is not a regular file')
cached_datasource = stage._restore_from_cache()
if cached_datasource is None:
    sys.exit('cloud-init could not read the cached datasource')
instance_id_path = stage.paths.get_runpath('instance_id')
try:
    with open(instance_id_path) as instance_id_file:
        current_instance_id = instance_id_file.read().strip()
except IOError:
    sys.exit('cloud-init has no current instance ID')
if current_instance_id != cached_datasource.get_instance_id():
    sys.exit('cloud-init datasource cache does not match the current instance')
stage.datasource = cached_datasource
stage._reset()
instance_dir = os.path.dirname(os.path.realpath(stage.paths.get_ipath_cur('obj_pkl')))
for name in ('cloud_config', 'vendor2_cloud_config', 'vendor_cloud_config'):
    config_path = stage.paths.get_ipath_cur(name)
    if not config_path or not os.path.exists(config_path):
        continue
    config_path = os.path.realpath(config_path)
    if not config_path.startswith(instance_dir + os.sep):
        sys.exit('cloud-init instance configuration is outside the current instance cache')
    config_info = os.stat(config_path)
    if not stat.S_ISREG(config_info.st_mode) or config_info.st_uid or config_info.st_mode & 0o022:
        sys.exit('cloud-init instance configuration is not a protected regular file')
cfg = Modules(stage).cfg.get('growpart', {})
print(json.dumps([cfg.get('mode', 'auto'), cfg.get('devices', ['/']),
                  cfg.get('ignore_growroot_disabled', False)]))
"""
        policy = json.loads(run(interpreter[1], "-Es", "-c", probe, capture=True,
                                stderr=subprocess.PIPE, cwd="/", timeout=15))
        require(isinstance(policy, list) and len(policy) == 3,
                "cloud-init returned an invalid effective growpart policy")
        return policy
    except (OSError, SyntaxError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        message = ("cannot verify the effective cloud-init growpart policy; finish cloud-init setup "
                   "and ensure its current datasource and module configuration are readable")
        detail = getattr(exc, "stderr", None)
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", "replace").strip()
        elif isinstance(detail, str):
            detail = detail.strip()
        stopped_host = "cloud-init has no current instance ID"
        if detail == stopped_host:
            message += "; the current instance ID is available only on the running host, so plan after cloud-init completes"
        environment_override = "cloud-init environment config cannot be matched to production boot"
        if detail == environment_override:
            message += "; bind the environment override to the boot-time cloud-init service before planning"
        raise ValueError(message) from exc


def root_growth_guard(before, after, root_device, nodes, *, root=Path("/")):
    if before == after:
        return None
    number = next((number for number, device in nodes.items() if device == root_device), None)
    if number is None:
        return None
    partition = next(entry for entry in after["partitions"] if entry["number"] == number)
    limit = min((entry["start"] for entry in after["partitions"] if entry["start"] > partition["start"]),
                default=after["last"] + 1)
    if partition["start"] + partition["size"] == limit:
        return None
    cloud_init = ((root / "usr/bin/cloud-init").is_file() and
                  not (root / "etc/cloud/cloud-init.disabled").exists())
    growroot = (root / "usr/share/initramfs-tools/scripts/local-bottom/growroot").is_file()
    if cloud_init:
        mode, devices, ignore = cloud_growpart_policy(root / "usr/bin/cloud-init")
        if mode == "off" or mode is False or devices == []:
            cloud_init = False
        else:
            require(isinstance(mode, str) and mode in {"auto", "growpart", "gpart"}
                    and devices == ["/"] and ignore is False,
                    "disable custom cloud-init growpart policy before changing disk geometry")
    if not (cloud_init or growroot):
        return None
    require(root.stat().st_dev == (root / "etc").stat().st_dev and not (root / "etc").is_symlink(),
            "the cloud-init root growth guard requires /etc on the production root filesystem")
    identity = signatures(root_device)
    require(identity.get("TYPE") in {"ext4", "xfs"} and identity.get("UUID"),
            "the cloud-init root growth guard requires an identifiable ext4 or XFS root")
    return {"partition": number, "type": identity["TYPE"], "uuid": identity["UUID"]}


def install_root_growth_guard(root):
    etc = root / "etc"
    path = etc / "growroot-disabled"
    require(etc.is_dir() and not etc.is_symlink(), "cannot locate /etc on the restored root")
    if path.exists() or path.is_symlink():
        require(path.is_file() and not path.is_symlink(), "the root growth guard path must be a regular file")
        return
    label = "security.selinux"
    selinux = os.getxattr(etc, label) if label in os.listxattr(etc) else None
    durable_file(path, ROOT_GROWTH_GUARD_CONTENT, selinux=selinux)


def verify_bios_write_qualification(plan, disk, *, maintenance=None):
    if plan["boot"]["mode"] != "bios":
        return
    table = geometry(disk)
    physical_sector = disk_physical_sector(disk, table["sector"])
    token = f"repart.maintenance={digest(json_bytes(plan))}"
    command_line = Path("/proc/cmdline").read_text().split()
    if maintenance is None:
        maintenance = token in command_line
    elif maintenance:
        require(token in command_line, "BIOS recovery verification requires the approved maintenance plan")
    authority = None if maintenance else bios_platform.AUTHORITY_FILE
    bios_platform.verify_authorization(
        plan["boot"].get("write_qualification"), plan["target"], disk,
        table["sector"], physical_sector, authority_file=authority,
    )


def require_geometry(plan, generation):
    require_host(plan)
    if plan["boot"]["mode"] == "bios":
        verify_bios_write_qualification(plan, disk_path(plan["target"]))
    for member, disk in resolved_members(plan):
        expected = member[generation]
        require(geometry(disk) == expected, f"{member['target']} differs from the authorized {generation} layout")
        verify_kernel_geometry(disk, expected)


def planned_lvm(settings, members, filesystems, next_id):
    from lvm import inspect, make_resize_plan

    require(isinstance(settings, dict) and set(settings) == {"pvs", "sizes"}
            and isinstance(settings["pvs"], list) and isinstance(settings["sizes"], dict),
            "lvm takes stable PV partition paths and an LV UUID-to-bytes sizes map")
    pv_members = {}
    for number, member in enumerate(members):
        nodes = partition_nodes(disk_path(member["target"]))
        for entry in member["before"]["partitions"]:
            if entry in member["after"]["partitions"]:
                pv_members[nodes[entry["number"]]] = number
    for selector in settings["pvs"]:
        require(isinstance(selector, str) and re.fullmatch(r"/dev/disk/by-id/[\w.+:-]+-part[0-9]+", selector),
                "every LVM PV needs a stable partition path")
        node = Path(selector).resolve(strict=True)
        require(node in pv_members, "every LVM PV must be an unchanged partition of a selected disk")
    inventory = inspect(settings["pvs"])
    plan = make_resize_plan(inventory, settings["sizes"])
    volumes = {lv["uuid"]: lv for group in inventory["vgs"] for lv in group["lvs"]}
    for index, operation in enumerate(plan["operations"], next_id):
        lv = volumes[operation["lv_uuid"]]
        label = f"{operation['vg_name']}/{operation['lv_name']}"
        require(lv["path"] and Path(lv["path"]).exists(), f"activate {label} for filesystem discovery before planning")
        filesystem = describe_filesystem(Path(lv["path"]), label)
        require(filesystem["type"] in {"xfs", "ext4"}, f"{label} must use XFS or ext4")
        pvs = [pv for pv in plan["pvs"] if pv["vg_name"] == operation["vg_name"]]
        filesystems[str(index)] = {**filesystem, "member": pv_members[Path(pvs[0]["path"]).resolve()],
                                   "lv": operation["lv_uuid"], "target_bytes": operation["target_bytes"]}
    return plan


def network_settings(settings):
    require(isinstance(settings, dict) and settings.keys() <= {"mac", "address", "gateway", "dns"},
            "network accepts mac, address, gateway, and dns")
    settings = settings.copy()
    if "mac" in settings:
        mac = settings["mac"]
        require(isinstance(mac, str) and re.fullmatch(r"[a-fA-F0-9]{2}(?::[a-fA-F0-9]{2}){5}", mac),
                "network.mac must be an Ethernet MAC address")
        settings["mac"] = mac.lower()
    if "address" in settings:
        require("mac" in settings and isinstance(settings["address"], str) and "/" in settings["address"],
                "static networking requires a MAC address and IPv4 address with a prefix")
        address = ipaddress.IPv4Interface(settings["address"])
        settings["address"] = str(address)
        if "gateway" in settings:
            gateway = ipaddress.IPv4Address(settings["gateway"])
            require(gateway in address.network and gateway != address.ip, "network.gateway must be on the selected subnet")
            settings["gateway"] = str(gateway)
        dns = settings.get("dns", [])
        require(isinstance(dns, list) and all(isinstance(item, str) for item in dns),
                "network.dns must list IPv4 address strings")
        settings["dns"] = [str(ipaddress.IPv4Address(item)) for item in dns]
    else:
        require(settings.keys() <= {"mac"}, "gateway and dns require a static IPv4 address")
    return settings


def recovery_pci_driver(network, *, interfaces=Path("/sys/class/net")):
    candidates = []
    for interface in sorted(interfaces.iterdir()):
        link = interface / "device"
        if not link.exists() or (interface / "type").read_text().strip() != "1":
            continue
        mac = (interface / "address").read_text().strip()
        if network.get("mac", mac) != mac:
            continue
        device = link.resolve()
        if (device / "subsystem").resolve().name == "virtio":
            device = device.parent
        if (device / "subsystem").resolve().name != "pci":
            continue
        vendor = (device / "vendor").read_text().strip()
        product = (device / "device").read_text().strip()
        require(re.fullmatch(r"0x[0-9a-f]{4}", vendor) and re.fullmatch(r"0x[0-9a-f]{4}", product),
                f"invalid PCI vendor or device ID for {interface.name}")
        candidates.append((interface.name, mac, vendor[2:] + product[2:]))
    require(candidates, "no PCI Ethernet adapter matches the recovery network; select recovery.driver explicitly")
    require(len(candidates) == 1, "multiple PCI Ethernet adapters match; select network.mac: "
            + ", ".join(f"{name}={mac}" for name, mac, _ in candidates))
    return candidates[0][2]


def _interface_has_ipv4(interface):
    result = run("ip", "-4", "-o", "address", "show", "dev", interface, "scope", "global", capture=True)
    return bool(result.stdout.strip())


def _dhcp_pid_file(runtime, client, interface):
    require(re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface),
            f"invalid network interface name {interface!r}")
    name = "udhcpc" if client == "udhcpc" else "dhclient"
    return runtime / f"{name}-{interface}.pid"


def _running_dhcp_client(pid_file, client, interface):
    try:
        pid = int(pid_file.read_text().strip())
    except (OSError, ValueError):
        with contextlib.suppress(FileNotFoundError):
            pid_file.unlink()
        return None
    process = Path("/proc") / str(pid)
    try:
        name = (process / "comm").read_text().strip()
        arguments = (process / "cmdline").read_bytes().split(b"\0")
    except OSError:
        with contextlib.suppress(FileNotFoundError):
            pid_file.unlink()
        return None
    if name != client or interface.encode() not in arguments:
        with contextlib.suppress(FileNotFoundError):
            pid_file.unlink()
        return None
    return pid


def _configure_dhcp(interface, runtime, hook):
    for client in ("udhcpc", "dhclient"):
        pid_file = _dhcp_pid_file(runtime, client, interface)
        if _running_dhcp_client(pid_file, client, interface) is not None:
            require(_interface_has_ipv4(interface),
                    f"native {client} is active on {interface} but has not obtained an IPv4 lease")
            return
    if _interface_has_ipv4(interface):
        run("ip", "address", "flush", "dev", interface, "scope", "global")
        run("ip", "route", "flush", "dev", interface)
    udhcpc = shutil.which("udhcpc")
    dhclient = shutil.which("dhclient")
    if udhcpc:
        pid_file = _dhcp_pid_file(runtime, "udhcpc", interface)
        run("udhcpc", "-n", "-t", "5", "-T", "3", "-i", interface,
            "-p", pid_file, "-s", hook)
        client = "udhcpc"
    elif dhclient:
        pid_file = _dhcp_pid_file(runtime, "dhclient", interface)
        run("dhclient", "-1", "-v", "-pf", pid_file, "-sf", hook, interface)
        client = "dhclient"
    else:
        raise ValueError("native maintenance needs udhcpc or dhclient for DHCP")
    require(_interface_has_ipv4(interface), f"native {client} returned without assigning IPv4 to {interface}")


def configure_network(plan, *, interfaces=Path("/sys/class/net"), runtime=Path("/run/repart"),
                      resolver=Path("/etc/resolv.conf")):
    settings = plan["network"]
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    for device in sorted(interfaces.iterdir()):
        if not (device / "device").exists():
            continue
        if "mac" in settings and (device / "address").read_text().strip() != settings["mac"]:
            continue
        interface = device.name
        try:
            run("ip", "link", "set", "dev", interface, "up")
            if "address" in settings:
                run("ip", "address", "replace", settings["address"], "dev", interface)
                if "gateway" in settings:
                    run("ip", "route", "replace", "default", "via", settings["gateway"], "dev", interface)
                resolver.write_text("".join(f"nameserver {server}\n" for server in settings.get("dns", [])))
            else:
                _configure_dhcp(interface, runtime, "/usr/lib/repart/dhcp")
            print(f"repart: maintenance network ready on {interface}", flush=True)
            return
        except (subprocess.CalledProcessError, ValueError) as exc:
            if "mac" in settings:
                raise ValueError(f"maintenance interface {interface} could not be configured: {exc}") from exc
    raise ValueError("maintenance has no eligible interface with a working IPv4 configuration")


def discover_bios_production(disk, partition=None, config=None):
    require((partition is None) == (config is None),
            "the BIOS production partition and config options must be provided together")
    if partition is not None:
        nodes = partition_nodes(disk)
        number = integer(partition, "BIOS production partition", 1)
        node = nodes.get(number)
        require(node is not None, "the selected BIOS production partition does not exist")
        signature = signatures(node)
        require(signature.get("UUID") and resolve_uuid(signature["UUID"]) == node,
                "the original BIOS boot filesystem UUID does not match the selected production partition")
        require(isinstance(config, str) and re.fullmatch(r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", config)
                and ".." not in Path(config).parts and Path(config).as_posix() == config,
                "the BIOS production config must be a canonical filesystem-relative GRUB .cfg path")
        filesystem = signature.get("TYPE")
        return signature["UUID"].lower(), config, filesystem

    probe = shutil.which("grub2-probe") or shutil.which("grub-probe")
    require(probe, "install the distribution's GRUB probe utility to discover the BIOS production path")
    partition_nodes_on_disk = set(partition_nodes(disk).values())
    found = {}
    for candidate in BIOS_GRUB_CONFIGS:
        if not candidate.is_file():
            continue
        path = candidate.resolve(strict=True)
        if path in found:
            continue
        filesystem_uuid = capture(probe, "--target=fs_uuid", path)
        node = resolve_uuid(filesystem_uuid)
        if node not in partition_nodes_on_disk:
            continue
        contents = path.read_text(encoding="utf-8", errors="replace")
        require(re.search(r"(?m)^\s*(?:linux|linuxefi|linux16|blscfg)\b", contents),
                f"{path} does not contain a usable BIOS production kernel entry")
        mountpoint = Path(capture("findmnt", "--noheadings", "--output", "TARGET", "--target", path)).resolve()
        try:
            relative = path.relative_to(mountpoint)
        except ValueError as exc:
            raise ValueError(f"{path} is outside its reported mountpoint {mountpoint}") from exc
        config_path = "/" + relative.as_posix()
        require(re.fullmatch(r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", config_path)
                and ".." not in Path(config_path).parts and Path(config_path).as_posix() == config_path,
                "the discovered BIOS production config path is not canonical")
        filesystem = signatures(node).get("TYPE")
        require(filesystem in {"xfs", "ext4", "vfat"},
                f"the BIOS production filesystem {filesystem!r} is not supported by the compact selector")
        found[path] = (filesystem_uuid.lower(), config_path, filesystem)
    require(len(found) == 1,
            "could not identify one BIOS GRUB configuration on the selected disk; rerun `reparture plan RECIPE PLAN "
            "--production-partition N --production-config /path/to/grub.cfg` (config path is filesystem-relative)")
    return next(iter(found.values()))


def bios_production_plan_record(disk, partition=None, config=None):
    filesystem_uuid, config_path, filesystem = discover_bios_production(disk, partition, config)
    require(filesystem in {"xfs", "ext4"},
            f"BIOS candidate environment writes are qualified only on ext4 and XFS, not {filesystem!r}")
    return {"uuid": filesystem_uuid, "config": config_path, "filesystem": filesystem}


def make_plan(recipe, *, production_partition=None, production_config=None):
    required = {"version", "target", "partitions", "donor", "recovery"}
    require(isinstance(recipe, dict) and required <= recipe.keys() <=
            required | {"boot", "production", "additional_disks", "lvm", "retention", "network", "maintenance",
                        "capacity_scratch"}
            and type(recipe["version"]) is int and recipe["version"] == 1,
            "version 1 recipe requires target, partitions, donor, and recovery")
    production_override = production_partition is not None or production_config is not None
    require((production_partition is None) == (production_config is None),
            "the BIOS production partition and config options must be provided together")
    capacity_scratch = validate_capacity_scratch(recipe.get("capacity_scratch"))
    donor = validate_settings(recipe["donor"])
    donor_export = donor.get("export", "").rstrip("/") or "/"
    if (capacity_scratch is not None and donor["type"] == "nfs"
            and capacity_scratch["server"].casefold() == donor["server"].casefold()
            and capacity_scratch["export"] == donor_export):
        raise ValueError("capacity_scratch must use a separate export from the NFS backup donor")
    target = recipe["target"]
    from inventory import Collector

    distribution = Collector.parse_os_release(Path("/etc/os-release").read_text(encoding="utf-8"))
    require(distribution.get("id") and distribution.get("version_id"),
            "the production distribution and version must be readable from /etc/os-release")
    production_distribution = {
        "id": distribution["id"],
        "version_id": distribution["version_id"],
        "running_kernel": platform.release(),
    }
    disk = disk_path(target)
    root_device = require_root_disk(disk)
    security = production_security()
    run("sfdisk", "--verify", disk)
    before = geometry(disk)
    target_gpt_original = None
    if before["label"] == "gpt":
        from partition_table import gpt_copy_state

        target_gpt_original = gpt_copy_state(disk, before["sector"], before["blocks"])
    physical_sector = disk_physical_sector(disk, before["sector"])
    verify_kernel_geometry(disk, before)
    boot = recipe.get("boot", {})
    require(isinstance(boot, dict), "boot must describe the protected selector state")
    firmware_mode = "uefi" if Path("/sys/firmware/efi").exists() else "bios"
    mode = boot.get("mode", firmware_mode)
    require(mode == firmware_mode, "requested bootstrap does not match the running firmware mode")
    require(mode == "bios" or not production_override,
            "--production-partition and --production-config apply only to BIOS plans")
    boot = {**boot, "mode": mode}
    extra = recipe.get("additional_disks", [])
    require(isinstance(extra, list), "additional_disks must list any other selected disks")
    if not recipe["partitions"] and (extra or "lvm" in recipe):
        require(recipe["partitions"] == [], "partitions must be a list")
        after, changed = before, set()
    else:
        after, changed = requested_geometry(before, recipe["partitions"],
                                            external_esp=boot.get("mode") == "uefi")
    nodes = partition_nodes(disk)
    guard = root_growth_guard(before, after, root_device, nodes)
    if guard:
        security["root_growth_guard"] = guard
    filesystems = {}
    for number in sorted(changed):
        filesystem = describe_changed_partition(nodes[number], number, recipe["partitions"], before, after)
        require_luks_same_size(filesystem, number, before, after)
        filesystems[str(number)] = {**filesystem, "member": 0, "partition": number}
    members = []
    disks = {disk}
    table_ids = {before["id"]}
    next_id = max(changed, default=0) + 1
    for member in extra:
        require(isinstance(member, dict) and set(member) == {"target", "partitions"},
                "each additional disk requires target and partitions")
        other = disk_path(member["target"])
        require(other not in disks, "selected disks must resolve to distinct block devices")
        run("sfdisk", "--verify", other)
        old = geometry(other)
        verify_kernel_geometry(other, old)
        require(old["label"] == "gpt" and old["id"] not in table_ids,
                "additional disks must have distinct GPT identities")
        from partition_table import gpt_copy_state, planned_gpt_copy_state

        old_gpt_original = gpt_copy_state(other, old["sector"], old["blocks"])
        if member["partitions"] == [] and "lvm" in recipe:
            new, changes = old, set()
        else:
            new, changes = requested_geometry(old, member["partitions"])
        other_nodes = partition_nodes(other)
        members.append({"target": member["target"], "before": old, "after": new, "atomic": False,
                        "physical_sector": disk_physical_sector(other, old["sector"]),
                        "approved_gpt_states": [old_gpt_original, planned_gpt_copy_state(other, new)]})
        for number in sorted(changes):
            filesystem = describe_changed_partition(other_nodes[number], number, member["partitions"], old, new)
            require_luks_same_size(filesystem, number, old, new)
            filesystems[str(next_id)] = {**filesystem, "member": len(members), "partition": number}
            next_id += 1
        disks.add(other)
        table_ids.add(old["id"])
    esp_needs_handoff = False
    if boot.get("mode") == "uefi":
        require(boot.keys() <= {"mode", "esp", "selector"}, "UEFI boot accepts only mode, esp and selector")
        order, original = efi_order()
        if "esp" not in boot:
            boot = {**boot, "esp": discover_uefi_esp(disk, before, original)}
        esp_number = integer(boot["esp"], "ESP partition number", 1)
        require(any(p["number"] == esp_number and p["type"] == ESP_TYPE for p in before["partitions"]),
                "the original ESP must be a GPT EFI System Partition")
        selector = boot.get("selector")
        selector_esp = esp_number
        selector_disk = disk
        if selector is not None:
            require(isinstance(selector, dict) and set(selector) == {"disk", "partition"},
                    "boot.selector must provide a disk and ESP partition number")
            selector_disk = disk_path(selector["disk"])
            require(selector_disk not in disks, "the alternate ESP must be on an independent disk")
            selector_esp = integer(selector["partition"], "selector ESP", 1)
            require(any(p["number"] == selector_esp and p["type"] == ESP_TYPE
                        for p in geometry(selector_disk)["partitions"]),
                    "the alternate selector partition must be a GPT EFI System Partition")
        fs = signatures(partition_nodes(selector_disk)[selector_esp])
        require(fs.get("TYPE") == "vfat" and fs.get("UUID"), "the ESP must have a FAT volume ID")
        selector_table = before if selector_disk == disk else geometry(selector_disk)
        selector_partition = next(entry for entry in selector_table["partitions"]
                                  if entry["number"] == selector_esp)
        live_options = efi_boot_options()
        entries = {number: digest(data) for number, data in live_options.items()}
        require(original in entries, "cannot read the original EFI production boot entry")
        boot = {**boot, "uuid": fs["UUID"], "order": order, "original": original,
                "partition_uuid": selector_partition["uuid"],
                "entry_digests": {number: entries[number] for number in order.split(",") if number in entries}}
        selected = next(entry for entry in before["partitions"] if entry["number"] == esp_number)
        requested = next(entry for entry in after["partitions"] if entry["number"] == esp_number)
        esp_changes = selected != requested
        if esp_changes:
            qualify_production_efi_geometry(order, live_options, before, after, esp_number)
        esp_needs_handoff = selector is None and esp_changes
    else:
        require(boot.get("mode") == "bios"
                and boot.keys() <= {"mode", "reserve_start", "reserve_size", "write_qualification",
                                    "mbr_embedding_owned"}
                and isinstance(boot.get("write_qualification"), str),
                "BIOS requires the ID of a signed 512-byte platform write qualification")
        require("mbr_embedding_owned" not in boot or
                (before["label"] == "dos" and boot["mbr_embedding_owned"] is True),
                "mbr_embedding_owned must be true and applies only to a qualified MBR embedding gap")
        boot = {**boot, "write_qualification": bios_platform.load_authorization(
            boot["write_qualification"], target, disk, before["sector"], physical_sector,
        )}
        workspace_source = "explicit" if "reserve_start" in boot else "emulator-auto"
        boot["production_grub"] = bios_production_plan_record(
            disk, production_partition, production_config,
        )
        fd = os.open(disk, os.O_RDONLY)
        try:
            mbr, core, spans, core_digest = existing_grub_core(fd, before)
            recovery = recipe.get("recovery")
            loader_required = isinstance(recovery, dict) and recovery.get("source") == "https"
            start, size, reservations, loader = select_bios_recovery_area(
                fd, before, boot, spans, loader_required=loader_required,
            )
        finally:
            os.close(fd)
        core_record = {"core": core, "extents": [list(span) for span in spans], "sha256": core_digest,
                       "first_stage_sha256": grub_first_stage_digest(mbr),
                       "first_stage": base64.b64encode(mbr).decode("ascii"),
                       "unrecognized_extents": [list(span) for span in reservations]}
        if before["label"] == "dos":
            first = min(p["start"] for p in before["partitions"])
            require(min(p["start"] for p in after["partitions"]) >= first,
                    "requested layout overlaps the original MBR embedding gap")
        boot = {**boot, "reserve_start": start, "reserve_size": size,
                "workspace_source": workspace_source, "existing_grub": core_record}
        if loader:
            boot["loader_start"], loader_end = loader
            boot["loader_size"] = loader_end - loader[0]
    network = network_settings(recipe.get("network", {}))
    recovery = recipe["recovery"]
    require(isinstance(recovery, dict), "recovery must describe an independent image source")
    image_handoff = None
    local_image_uuid = None
    if recovery.get("source") == "local":
        require(set(recovery) == {"source", "uuid"} and isinstance(recovery["uuid"], str)
                and re.fullmatch(r"[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}", recovery["uuid"]), "local recovery needs a FAT UUID")
        local_image_uuid = recovery["uuid"]
        image_targets = [({"before": before, "after": after}, disk)]
        image_targets.extend((member, disk_path(member["target"])) for member in members)
        handoff_disk = disk if mode == "uefi" and boot.get("selector") is None else None
        image = local_image_device(recovery["uuid"], image_targets, handoff_disk=handoff_disk)
        image_handoff = _local_image_reconstruction(image, image_targets, filesystems)
    else:
        require(recovery.get("source") == "https" and {"source", "url"} <= recovery.keys() <= {"source", "url", "driver"}
                and isinstance(recovery["url"], str)
                and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._/%-]+)*/?", recovery["url"]),
                "HTTPS recovery requires a durable HTTPS directory")
        recovery = recovery.copy()
        if "driver" not in recovery:
            recovery["driver"] = recovery_pci_driver(network)
        require(isinstance(recovery["driver"], str) and IPXE_TARGET.fullmatch(recovery["driver"]),
                "recovery.driver must be an iPXE driver target or PCI ID")
    if esp_needs_handoff or image_handoff is not None:
        from partition_table import gpt_entry_capacity

        capacity = gpt_entry_capacity(disk, before["sector"], before["blocks"])
        handoff = _temporary_esp(
            disk, before, after, capacity, filesystems.values(),
            image_partition=image_handoff["partition"] if image_handoff else None,
            image_member=image_handoff["member"] if image_handoff else 0,
            image_size_bytes=image_handoff["size_bytes"] if image_handoff else None,
        )
        handoff["table_id"] = before["id"]
        boot["handoff"] = handoff
    production = recipe.get("production", {"units": []})
    require(isinstance(production, dict) and set(production) == {"units"} and
            isinstance(production["units"], list) and
            all(isinstance(unit, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*\.(service|timer)", unit)
                for unit in production["units"]), "production.units must contain systemd unit names")
    require(len(set(production["units"])) == len(production["units"]) and
            not any(unit.startswith("repart-admission-") for unit in production["units"]),
            "production.units must uniquely name workloads outside this tool's admission service")
    require(not set(production["units"]).intersection(security.get("active_security_services", ())),
            "production.units cannot stop active auditd, fapolicyd or USBGuard policy services")
    lvm = None
    if "lvm" in recipe:
        lvm = planned_lvm(recipe["lvm"], [{"target": target, "before": before, "after": after}, *members],
                          filesystems, next_id)
    require(filesystems, "the plan contains no changed filesystems")
    qualify_mountpoint_persistence(recipe, filesystems, local_image_uuid)
    require(len({entry["uuid"] for entry in filesystems.values()}) == len(filesystems),
            "selected filesystems have duplicate IDs")
    mounts = [entry["mountpoint"] for entry in filesystems.values() if entry["mountpoint"] is not None]
    require(len(mounts) == len(set(mounts)), "selected filesystems have ambiguous mountpoints")
    restore_order = sorted(filesystems, key=lambda ident: (
        len(Path(filesystems[ident].get("staging_mountpoint", filesystems[ident]["mountpoint"])
                       or "/").parts),
        filesystems[ident].get("staging_mountpoint", filesystems[ident]["mountpoint"]) or "", int(ident)))
    retention = recipe.get("retention", "retain")
    require(isinstance(retention, str) and retention in {"retain", "release-after-health-check"},
            "retention must be retain or release-after-health-check")
    policy = maintenance_policy(recipe.get("maintenance", {}), security, recovery, donor, capacity_scratch)
    if policy.get("archive_compression") == "zstd":
        for filesystem in filesystems.values():
            if filesystem["type"] in {"ext4", "xfs"} and not filesystem.get("preserve_inode_identity"):
                filesystem["archive_compression"] = "zstd"
    approved_gpt_states = None
    if before["label"] == "gpt":
        from partition_table import planned_gpt_copy_state

        approved_gpt_states = [target_gpt_original]
        if boot.get("handoff"):
            handoff_plan = {"before": before, "after": after, "boot": boot}
            approved_gpt_states.extend((
                planned_gpt_copy_state(disk, _handoff_install_table(handoff_plan)),
                planned_gpt_copy_state(disk, _handoff_during_table(handoff_plan)),
            ))
        approved_gpt_states.append(planned_gpt_copy_state(disk, after))
    plan = {"version": 1, "transaction": uuid.uuid4().hex, "target": target, "before": before, "after": after,
            "approved_gpt_states": approved_gpt_states,
            "target_physical_sector": physical_sector,
            "production_distribution": production_distribution,
            "filesystems": filesystems, "boot": boot, "recovery": recovery, "production": production,
            "additional_disks": members, "lvm": lvm, "donor": donor,
            "retention": retention, "network": network, "maintenance": policy, "restore_order": restore_order,
            "host_uuid": hardware_uuid(), "security": security}
    if capacity_scratch is not None:
        plan["capacity_scratch"] = capacity_scratch
    maximum = {"version": 1, "plan": digest(json_bytes(plan)), "sequence": 10 + len(members) + len(filesystems),
               "phase": "complete", "manifest": "0" * 64, "layout": list(range(len(members) + 1)),
               "finished": sorted(filesystems)}
    encode_slot(plan, maximum)
    return plan


def ensure_offline(disk):
    devices = [disk, *partition_nodes(disk).values()]
    active_mounts = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    btrfs_members = {entry.resolve(strict=True) for entry in Path("/sys/fs/btrfs").glob("*/devices/*")}
    for node in devices:
        device = node.stat().st_rdev
        require(f"{os.major(device)}:{os.minor(device)}" not in active_mounts
                and (not btrfs_members or block_sysfs_path(node) not in btrfs_members), f"{node} is mounted")
        require(not any(Path("/sys/class/block", node.name, "holders").iterdir()), f"{node} has block holders")
    with Path("/proc/swaps").open() as swaps:
        swap = {Path(line.split()[0]).resolve() for line in list(swaps)[1:]}
    require(not swap.intersection(devices), "target has active swap")


def apply_layout(member, disk, *, table=None):
    from partition_table import write_partition_table

    table = table or member["after"]
    if table == member["before"]:
        return
    ensure_offline(disk)
    unchanged = [(entry["start"], entry["size"]) for entry in member["before"]["partitions"]
                 if entry in table["partitions"]]
    if table["label"] == "dos":
        unchanged.append((1, min(entry["start"] for entry in table["partitions"]) - 1))
    written = write_partition_table(disk, table, atomic_logical_sector_write=member["atomic"],
                                    protected_ranges=unchanged,
                                    approved_gpt_states=member.get("approved_gpt_states"))
    print(f"repart: partition metadata written {json.dumps(written, sort_keys=True)}", flush=True)
    run("blockdev", "--rereadpt", disk)
    if Path("/run/udev/control").exists():
        run("udevadm", "settle")
    run("sfdisk", "--verify", disk)
    require(geometry(disk) == table, "partition-table readback differs from the requested layout")
    verify_kernel_geometry(disk, table)


@contextlib.contextmanager
def mounted(source, kind, options):
    with tempfile.TemporaryDirectory(prefix="repart-", dir="/run") as root:
        run("mount", "-t", kind, "-o", options, "--", source, root)
        try:
            yield Path(root)
        finally:
            run("umount", "--", root)


def selector_esp(plan, target):
    boot = plan["boot"]
    selector = boot.get("selector")
    disk = disk_path(selector["disk"]) if selector else target
    number = selector["partition"] if selector else boot["esp"]
    node = partition_nodes(disk)[number]
    require(signatures(node).get("UUID") == boot["uuid"], "protected ESP volume ID changed")
    return disk, number, node


def boot_state(phase, capacity_scratch=None):
    if capacity_scratch is not None:
        return "recovery"
    return {"scheduled": "safe", "backed-up": "safe", "rebuilding": "recovery", "restored": "recovery",
            "candidate": "candidate", "complete": "production", "aborted": "production"}[phase]


def bios_guard_sector(plan):
    boot = plan["boot"]
    return boot["reserve_start"] + boot["reserve_size"] - 2 * SLOT_SIZE // 512 - BIOS_GUARD_SECTORS


def bios_guard_data(plan, state):
    return f"repart {digest(json_bytes(plan))} {state}\n".encode().ljust(512, b"\0")


def capacity_scratch_record(plan, source_number, target_number):
    filesystem = plan["filesystems"].get(source_number)
    require(isinstance(filesystem, dict) and "lv" not in filesystem
            and filesystem.get("type") in {"xfs", "ext4", "vfat"}
            and not filesystem.get("preserve_inode_identity"),
            "source capacity scratch needs an eligible direct filesystem")
    mountpoint = filesystem.get("mountpoint")
    require(mountpoint is None or isinstance(mountpoint, str)
            and mountpoint not in {"/boot", "/efi", "/boot/efi"}
            and not mountpoint.startswith(("/boot/", "/efi/")),
            "source capacity scratch cannot use an active boot filesystem")
    member_number = filesystem.get("member")
    partition_number = filesystem.get("partition")
    members = target_members(plan)
    require(type(member_number) is int and 0 <= member_number < len(members)
            and type(partition_number) is int and partition_number > 0,
            "source capacity scratch has no approved disk partition")
    table = members[member_number]["before"]
    partitions = [part for part in table["partitions"] if part["number"] == partition_number]
    require(len(partitions) == 1
            and (partitions[0].get("uuid") is None or isinstance(partitions[0].get("uuid"), str)),
            "source capacity scratch partition identity is not present in the original layout")
    filesystem_uuid = filesystem.get("uuid")
    require(isinstance(filesystem_uuid, str) and filesystem_uuid,
            "source capacity scratch filesystem identity is missing")
    return {
        "transaction": plan["transaction"],
        "plan": digest(json_bytes(plan)),
        "source_number": source_number,
        "target_number": target_number,
        "member": member_number,
        "partition": partition_number,
        "partition_uuid": partitions[0].get("uuid", "").lower(),
        "partition_start": partitions[0]["start"],
        "partition_size": partitions[0]["size"],
        "filesystem_type": filesystem["type"],
        "filesystem_uuid": filesystem_uuid.lower(),
    }


def validate_capacity_scratch_record(plan, receipt):
    if receipt is None:
        return
    require(isinstance(receipt, dict)
            and set(receipt) == {"transaction", "plan", "source_number", "target_number", "member",
                                 "partition", "partition_uuid", "partition_start", "partition_size",
                                 "filesystem_type", "filesystem_uuid"},
            "journal capacity scratch receipt has an invalid schema")
    source_number = receipt.get("source_number")
    target_number = receipt.get("target_number")
    require(isinstance(source_number, str) and source_number in plan["filesystems"]
            and isinstance(target_number, str) and target_number in plan["filesystems"],
            "journal capacity scratch receipt references an unknown filesystem")
    expected = capacity_scratch_record(plan, source_number, target_number)
    require(receipt == expected,
            "journal capacity scratch receipt does not match the approved original filesystem geometry")


def encode_slot(plan, record):
    payload = json_bytes(record)
    validate_capacity_scratch_record(plan, record.get("capacity_scratch"))
    state = boot_state(record["phase"], record.get("capacity_scratch"))
    prefix = (f"# GRUB Environment Block\nrepart_boot={plan['transaction']}-{state}\n"
              f"repart_record={base64.b64encode(payload).decode()}\n").encode()
    text = prefix + f"repart_checksum={digest(prefix)}\n".encode()
    require(len(text) <= SLOT_SIZE, "journal record exceeds one slot")
    return text.ljust(SLOT_SIZE, b"#")


def decode_slot(plan, data):
    try:
        header, decision, encoded, checksum, _ = data.split(b"\n", 4)
        require(header == b"# GRUB Environment Block" and encoded.startswith(b"repart_record="),
                "invalid state header")
        prefix = b"\n".join((header, decision, encoded, b""))
        require(checksum == f"repart_checksum={digest(prefix)}".encode(), "invalid state checksum")
        payload = base64.b64decode(encoded[len(b"repart_record="):], validate=True)
        record = json.loads(payload)
        integer(record["sequence"], "journal sequence")
        phase = record["phase"]
        manifest = record["manifest"]
        require(phase in (*PHASES, "aborted") and record.get("version") == 1
                and record.get("plan") == digest(json_bytes(plan)), "invalid phase, version or plan binding")
        validate_capacity_scratch_record(plan, record.get("capacity_scratch"))
        require(record.get("capacity_scratch") is None or phase == "backed-up",
                "capacity scratch is only valid before reconstruction begins")
        require((phase in {"scheduled", "aborted"} and manifest is None)
                or (isinstance(manifest, str) and HEX.fullmatch(manifest)), "invalid backup manifest")
        done, layouts = record["finished"], record["layout"]
        require(isinstance(done, list) and len(set(done)) == len(done) and
                set(done) <= plan["filesystems"].keys() and isinstance(layouts, list) and
                len(set(layouts)) == len(layouts) and set(layouts) <= set(range(len(target_members(plan)))),
                "invalid reconstruction checkpoints")
        require(all(plan["filesystems"][key]["member"] in layouts for key in done),
                "filesystem restored before its partition table")
        if phase in {"restored", "candidate", "complete"}:
            require(set(done) == plan["filesystems"].keys() and len(layouts) == len(target_members(plan)),
                    "incomplete restored generation")
        if phase in {"scheduled", "backed-up", "aborted"}:
            require(not record["layout"], "pre-destruction journal has a layout checkpoint")
        return record if data == encode_slot(plan, record) else None
    except (ValueError, TypeError, KeyError):
        return None


def phase_transition(old, new):
    return (new == old or new == NEXT_PHASE.get(old)
            or (new == "aborted" and old in {"scheduled", "backed-up"}))


def _efi_journal_authority(available):
    temporary = [item for item in available
                 if item[0] == "helper" and item[1].get("handoff_stage") == "temporary"]
    original_ready = [item for item in available
                      if item[0] == "original"
                      and item[1].get("handoff_stage") in {"original-ready", "final"}]
    if original_ready:
        require(len(original_ready) == 1, "original EFI journal authority is ambiguous")
        return original_ready
    if temporary:
        require(len(temporary) == 1, "temporary EFI journal authority is ambiguous")
        return temporary
    return available


class Journal:
    def __init__(self, plan, disk):
        self.plan = plan
        self.disk = disk

    @contextlib.contextmanager
    def files(self):
        boot = self.plan["boot"]
        if boot["mode"] == "bios":
            end = (boot["reserve_start"] + boot["reserve_size"]) * self.plan["before"]["sector"]
            yield [(self.disk, end - 2 * SLOT_SIZE), (self.disk, end - SLOT_SIZE)]
        else:
            candidates = []
            selector = boot.get("selector")
            selector_disk = disk_path(selector["disk"]) if selector else self.disk
            selector_number = selector["partition"] if selector else boot["esp"]
            candidates.append((selector_disk, selector_number, boot["uuid"], "original"))
            handoff = boot.get("handoff")
            if handoff:
                candidates.append((self.disk, handoff["number"], handoff["volume_id"], "helper"))
            with contextlib.ExitStack() as stack:
                available = []
                seen = set()
                nodes_by_disk = {}
                install_directory = Path("EFI/repart")
                install_plan = digest(json_bytes(self.plan))
                for candidate_disk, number, expected_uuid, role in candidates:
                    key = (candidate_disk, number)
                    if key in seen:
                        continue
                    seen.add(key)
                    if candidate_disk not in nodes_by_disk:
                        nodes_by_disk[candidate_disk] = partition_nodes(candidate_disk)
                    node = nodes_by_disk[candidate_disk].get(number)
                    if node is None:
                        continue
                    if handoff and role == "helper":
                        table = geometry(candidate_disk)
                        helper = next((entry for entry in table["partitions"]
                                       if entry["number"] == handoff["number"]), None)
                        require(table["id"] == handoff["table_id"] and helper is not None
                                and helper["start"] == handoff["start"]
                                and helper["size"] == handoff["size"] and helper["type"] == ESP_TYPE
                                and helper["uuid"] == handoff["partition_uuid"].lower(),
                                "temporary EFI journal authority no longer matches its approved GPT extent")
                    if signatures(node).get("UUID") != expected_uuid:
                        continue
                    existing = capture("lsblk", "-dn", "-o", "MOUNTPOINT", node)
                    if existing:
                        root = Path(existing)
                    else:
                        root = stack.enter_context(mounted(node, "vfat", "rw,nodev,nosuid,noexec"))
                    record = None
                    if handoff:
                        record_path = root / install_directory / "install.json"
                        if not record_path.is_file():
                            continue
                        record = json.loads(record_path.read_bytes())
                        require(record.get("transaction") == self.plan["transaction"]
                                and record.get("plan") == install_plan
                                and record.get("partition_uuid") == boot["partition_uuid"],
                                "EFI journal authority record differs from the approved handoff")
                        require(record.get("handoff_stage", "original") in
                                {"original", "temporary", "original-ready", "final"},
                                "EFI journal authority record has an invalid handoff stage")
                    locations = [(root / install_directory / f"slot{i}.env", 0) for i in range(2)]
                    available.append((role, record, locations))
                require(available, "no transaction selector ESP currently contains the approved filesystem identity")
                if handoff:
                    records = [record for _, record, _ in available]
                    common = ("transaction", "plan", "entry", "order", "original", "partition_uuid")
                    first = records[0]
                    require(all(all(record.get(name) == first.get(name) for name in common)
                                for record in records[1:]),
                            "mirrored EFI journal authority records disagree")
                    selected = _efi_journal_authority(available)
                else:
                    selected = available
                locations = [location for _, _, esp_locations in selected for location in esp_locations]
                require(locations, "no transaction selector ESP currently contains the approved filesystem identity")
                yield locations

    def read_records(self, locations):
        records = []
        bios = self.plan["boot"]["mode"] == "bios"
        for path, offset in locations:
            try:
                with path.open("rb", buffering=0) as file:
                    if bios or os.fstat(file.fileno()).st_size == SLOT_SIZE:
                        records.append(decode_slot(self.plan, os.pread(file.fileno(), SLOT_SIZE, offset)))
                    else:
                        records.append(None)
            except FileNotFoundError:
                records.append(None)
        return records

    @staticmethod
    def validated_latest(records, *, allow_empty=False):
        valid = [record for record in records if record]
        if allow_empty and not valid:
            return None
        require(valid, "both journal slots are unreadable or belong to another transaction")
        generations = {}
        for record in valid:
            sequence = record["sequence"]
            if sequence in generations:
                require(generations[sequence] == record, "same-generation journal copies disagree")
            else:
                generations[sequence] = record
        ordered = [generations[sequence] for sequence in sorted(generations)]
        for older, newer in zip(ordered, ordered[1:]):
            require(newer["sequence"] == older["sequence"] + 1 and
                    phase_transition(older["phase"], newer["phase"]) and
                    (older["manifest"] is None or newer["manifest"] == older["manifest"]) and
                    set(older["finished"]) <= set(newer["finished"]) and
                    set(older["layout"]) <= set(newer["layout"]), "journal copies disagree")
        return max(valid, key=lambda record: record["sequence"])

    def latest(self):
        with self.files() as locations:
            return self.validated_latest(self.read_records(locations))

    @staticmethod
    def write_record(path, offset, data):
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_DSYNC)
        try:
            require(os.pwrite(fd, data, offset) == len(data), f"short journal write to {path}")
            os.fsync(fd)
            require(os.pread(fd, len(data), offset) == data, f"journal verification failed on {path}")
        finally:
            os.close(fd)

    def persist(self, phase, manifest=None, *, initial=False, layout=None, finished=None,
                capacity_scratch=_PRESERVE_CAPACITY_SCRATCH):
        require(not initial or phase == "scheduled", "cannot initialize an active journal")
        bios = self.plan["boot"]["mode"] == "bios"
        if bios:
            verify_bios_write_qualification(self.plan, self.disk)
        with self.files() as locations:
            records = self.read_records(locations)
            old = self.validated_latest(records, allow_empty=initial)
            require(not initial or old is None or old["phase"] == "scheduled",
                    "cannot initialize an active journal")
            if initial and old is None and not bios:
                require(all(not path.exists() for path, _ in locations),
                        "existing EFI journal slots are unreadable; preserve them for recovery inspection")
            require(old is None or phase_transition(old["phase"], phase), "invalid journal transition")
            require(old is None or old["manifest"] is None or old["manifest"] == manifest,
                    "backup manifest changed during the transaction")
            previous_scratch = old.get("capacity_scratch") if old else None
            new_scratch = (previous_scratch if capacity_scratch is _PRESERVE_CAPACITY_SCRATCH
                           else capacity_scratch)
            validate_capacity_scratch_record(self.plan, new_scratch)
            require(new_scratch is None or phase == "backed-up",
                    "capacity scratch can only be recorded before reconstruction begins")
            require(previous_scratch is None or new_scratch in (previous_scratch, None),
                    "an active capacity scratch receipt must be cleaned before it can be replaced")
            record = {"version": 1, "plan": digest(json_bytes(self.plan)),
                      "sequence": old["sequence"] if old else 0, "phase": phase, "manifest": manifest,
                      "layout": (old["layout"] if old else []) if layout is None else sorted(layout),
                      "finished": (old["finished"] if old else []) if finished is None else sorted(finished)}
            if new_scratch is not None:
                record["capacity_scratch"] = new_scratch
            state = boot_state(phase, new_scratch)
            if old and record != old:
                require(set(old["layout"]) <= set(record["layout"]) and
                        set(old["finished"]) <= set(record["finished"]), "a durable checkpoint cannot be undone")
                record["sequence"] += 1
            data = encode_slot(self.plan, record)
            require(decode_slot(self.plan, data) == record, "attempted invalid journal checkpoint")
            if bios and (phase == "rebuilding"
                         or new_scratch is not None and new_scratch != previous_scratch):
                self.write_record(self.disk, bios_guard_sector(self.plan) * 512, bios_guard_data(self.plan, state))
            # Replace the unreadable or stale mirror first so an interrupted write
            # cannot destroy the only copy of the latest checkpoint.
            ordered = sorted(zip(records, locations),
                             key=lambda item: item[0]["sequence"] if item[0] is not None else -1)
            for previous, (path, offset) in ordered:
                if previous == record:
                    continue
                if not bios and previous is None:
                    path.parent.mkdir(exist_ok=True)
                    durable_file(path, data)
                self.write_record(path, offset, data)
        if bios and (initial or phase in {"candidate", "complete", "aborted"}
                     or previous_scratch is not None and new_scratch is None):
            self.write_record(self.disk, bios_guard_sector(self.plan) * 512, bios_guard_data(self.plan, state))
        print(f"repart: {phase} ({len(record['finished'])}/{len(self.plan['filesystems'])} filesystems durable)",
              flush=True)


def verify_archives(store, manifest, *, skip=(), verified_archives=None):
    skipped = set(skip)
    require(skipped <= manifest.keys(), "archive verification skip set is outside the sealed manifest")
    added = []
    try:
        for number, entry in manifest.items():
            if number in skipped:
                continue
            verified = verify_archive(store, number, entry)
            if verified_archives is None or any(
                    obj["kind"] == "snapshot" for obj in verified.objects.values()):
                verified.close()
            else:
                verified_archives[number] = verified
                added.append(number)
    except BaseException:
        for number in added:
            verified_archives.pop(number).close()
        raise


def boot_snapshot(table, disk, bios=False):
    sector = table["sector"]
    blocks = table["blocks"]
    ranges = [(0, 1)]
    if table["label"] == "gpt":
        ranges = [(0, table["first"]), (table["last"] + 1, blocks - table["last"] - 1)]
    if bios:
        if table["label"] == "gpt":
            bios, = [entry for entry in table["partitions"] if entry["type"] == BIOS_TYPE]
            ranges.append((bios["start"], bios["size"]))
        else:
            first = min(entry["start"] for entry in table["partitions"])
            ranges.append((1, first - 1))
    require(sum(size for _, size in ranges) * sector <= 32 * MIB,
            "partition and embedding metadata exceed the bounded snapshot budget")
    with disk.open("rb", buffering=0) as reader:
        output = []
        for start, size in ranges:
            span = os.pread(reader.fileno(), size * sector, start * sector)
            require(len(span) == size * sector, "short read while saving partition and boot metadata")
            output.append(span)
    descriptor = json_bytes({"sector_size": sector, "ranges": ranges}) + b"\n"
    return descriptor + b"".join(output)


def readback_object(store, name, data):
    with store.write(name) as stream:
        stream.write(data)
    with store.read(name) as stream:
        observed = bytearray()
        while len(observed) <= len(data):
            chunk = stream.read(min(MIB, len(data) + 1 - len(observed)))
            if not chunk:
                break
            observed.extend(chunk)
        require(observed == data, f"durable {name} readback failed")
    return digest(data)


def lv_operation(plan, filesystem):
    return next(op for op in plan["lvm"]["operations"] if op["lv_uuid"] == filesystem["lv"])


@contextlib.contextmanager
def maintenance_volume(plan, nodes, filesystem):
    if "lv" in filesystem:
        from lvm import active_device

        with active_device(plan["lvm"], lv_operation(plan, filesystem)) as node:
            yield Path(node)
    else:
        yield nodes[filesystem["member"]][filesystem["partition"]]


def rebuilds_selector_esp(plan, filesystem):
    boot = plan["boot"]
    return (boot["mode"] == "uefi" and boot.get("handoff") is not None
            and filesystem["type"] == "vfat" and filesystem["member"] == 0
            and filesystem.get("partition") == boot["esp"])


def _root_growth_guard_filesystem(plan, filesystem):
    guard = plan.get("security", {}).get("root_growth_guard")
    if guard is None or filesystem.get("member") != 0 or filesystem.get("partition") != guard["partition"]:
        return False
    require(filesystem.get("mountpoint") == "/" and filesystem.get("type") == guard["type"]
            and filesystem.get("uuid") == guard["uuid"],
            "the approved root growth guard does not match the selected root filesystem")
    return True


def archive_and_check(plan, members, store):
    require_geometry(plan, "before")
    for _, disk in members:
        ensure_offline(disk)
    nodes = [partition_nodes(disk) for _, disk in members]
    if isinstance(store, ArchiveStore) and not store.remote:
        space = os.statvfs(store.directory)
        print(f"repart: mounted donor reports {space.f_bavail * space.f_frsize} available bytes", flush=True)
    manifest = {}
    for ident in plan["restore_order"]:
        filesystem = plan["filesystems"][ident]
        if "lv" in filesystem:
            size = filesystem["target_bytes"]
        else:
            table = members[filesystem["member"]][0]["after"]
            entry = next(entry for entry in table["partitions"] if entry["number"] == filesystem["partition"])
            size = entry["size"] * table["sector"]
        with maintenance_volume(plan, nodes, filesystem) as node:
            require(signatures(node).get("UUID") == filesystem["uuid"], f"source filesystem {ident} UUID changed")
            started = time.monotonic()
            manifest[ident] = archive_fs(store, ident, node, filesystem, size,
                                         efi_checkpoint=rebuilds_selector_esp(plan, filesystem),
                                         root_growth_guard=_root_growth_guard_filesystem(plan, filesystem))
            elapsed = max(time.monotonic() - started, 0.001)
            size = manifest[ident]["archive_bytes"]
            print(f"repart: verified backup for filesystem {ident}: {size} bytes in {elapsed:.2f}s "
                  f"({size / elapsed / MIB:.1f} MiB/s including verification)", flush=True)
    plan_data = json_bytes(plan)
    snapshots = [boot_snapshot(member["before"], disk, i == 0 and plan["boot"]["mode"] == "bios")
                 for i, (member, disk) in enumerate(members)]
    volume_groups = []
    if plan["lvm"]:
        devices = ",".join(pv["path"] for pv in plan["lvm"]["pvs"])
        with tempfile.TemporaryDirectory(prefix="repart-lvm-", dir="/run") as work:
            for group in plan["lvm"]["vgs"]:
                path = Path(work) / group["name"]
                run("vgcfgbackup", "--devices", devices, "--file", path, group["name"])
                volume_groups.append({"name": group["name"], "metadata": path.read_text(encoding="utf-8")})
    efi_entries = {}
    if plan["boot"]["mode"] == "uefi":
        efi_entries = efi_entry_snapshot(plan["boot"])
    header = json_bytes({"version": 1, "disk_snapshot_sizes": [len(item) for item in snapshots],
                         "volume_groups": volume_groups, "efi_entries": efi_entries}) + b"\n"
    metadata = {"plan.json": readback_object(store, "plan.json", plan_data),
                "boot.bin": readback_object(store, "boot.bin", header + b"".join(snapshots))}
    envelope = {"version": 1, "plan": digest(plan_data), "filesystems": manifest, "metadata": metadata}
    if plan["donor"]["type"] == "s3":
        envelope["object_versions"] = store.object_versions()
    return readback_object(store, "manifest.json", json_bytes(envelope))


def read_manifest(store, plan, expected, *, skip_archives=(), verified_archives=None):
    if plan["donor"]["type"] == "s3":
        store.select_manifest(expected)
    with store.read("manifest.json") as archive:
        data = bytearray()
        while len(data) <= MAX_MANIFEST:
            chunk = archive.read(min(MIB, MAX_MANIFEST + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
    require(len(data) <= MAX_MANIFEST and digest(data) == expected,
            "donor manifest differs from the verified backup")
    envelope = json.loads(data)
    require(envelope.get("version") == 1 and envelope.get("plan") == digest(json_bytes(plan)),
            "donor manifest belongs to another plan or schema")
    manifest = envelope["filesystems"]
    require(manifest.keys() == plan["filesystems"].keys(), "donor manifest omits an affected filesystem")
    for number, filesystem in plan["filesystems"].items():
        require(isinstance(manifest[number], dict),
                f"sealed metadata for filesystem {number} is invalid")
        receipt = manifest[number].get("root_growth_guard")
        if receipt is not None:
            require(_root_growth_guard_filesystem(plan, filesystem),
                    "donor root growth guard receipt is attached to an unapproved filesystem")
            validate_root_growth_guard_receipt(receipt)
    require(set(envelope["metadata"]) == {"plan.json", "boot.bin"}, "donor manifest omits boot metadata")
    for name, checksum in envelope["metadata"].items():
        hash_ = hashlib.sha256()
        with store.read(name) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hash_.update(chunk)
        require(hash_.hexdigest() == checksum, f"donor metadata {name} differs from the sealed manifest")
    if verified_archives is None:
        verify_archives(store, manifest, skip=skip_archives)
    else:
        verify_archives(store, manifest, skip=skip_archives, verified_archives=verified_archives)
    return manifest


def restore_verified_filesystem(store, number, node, filesystem, entry, *, verified_archive=None):
    started = time.monotonic()
    restore_fs(store, number, node, filesystem, entry, verified_archive=verified_archive)
    elapsed = max(time.monotonic() - started, 0.001)
    print(f"repart: verified restore for filesystem {number} in {elapsed:.2f}s "
          f"({entry['archive_bytes'] / elapsed / MIB:.1f} MiB/s of archive data including verification)", flush=True)


def require_no_unjournaled_capacity_scratch(plan):
    require_geometry(plan, "before")
    members = resolved_members(plan)
    for _, target in members:
        ensure_offline(target)
    nodes = [verify_kernel_geometry(target, member["before"]) for member, target in members]
    transaction = plan["transaction"]
    for number in plan["restore_order"]:
        filesystem = plan["filesystems"][number]
        if ("lv" in filesystem or filesystem.get("type") not in {"xfs", "ext4", "vfat"}
                or filesystem.get("preserve_inode_identity")):
            continue
        mountpoint = filesystem.get("mountpoint")
        if (mountpoint is not None and
                (not isinstance(mountpoint, str) or mountpoint in {"/boot", "/efi", "/boot/efi"}
                 or mountpoint.startswith(("/boot/", "/efi/")))):
            continue
        node = nodes[filesystem["member"]][filesystem["partition"]]
        verify_identity(node, filesystem)
        kind = filesystem["type"]
        options = {
            "xfs": "ro,norecovery,nodev,nosuid,noexec",
            "ext4": "ro,noload,nodev,nosuid,noexec",
            "vfat": "ro,nodev,nosuid,noexec,uid=0,gid=0,fmask=0177,dmask=0077",
        }[kind]
        with mounted(node, kind, options) as root:
            for name in (f".repart-capacity-{transaction}",
                         f".repart-capacity-{transaction}.owner"):
                path = root / name
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise ValueError(
                    f"unreceipted capacity rehearsal path {path} is present on {node}; "
                    "preserve it and inspect the original filesystem before fallback"
                )


def reclaim_capacity_scratch(plan, journal, record):
    receipt = record.get("capacity_scratch")
    if receipt is None:
        return
    require(record.get("phase") == "backed-up",
            "source capacity scratch can only be reclaimed before reconstruction begins")
    validate_capacity_scratch_record(plan, receipt)
    require_geometry(plan, "before")
    members = resolved_members(plan)
    for _, target in members:
        ensure_offline(target)
    source_number = receipt["source_number"]
    filesystem = plan["filesystems"][source_number]
    member_number = receipt["member"]
    member, target = members[member_number]
    nodes = verify_kernel_geometry(target, member["before"])
    node = nodes[receipt["partition"]]
    verify_identity(node, filesystem)
    options = "rw,noatime,nodev,nosuid,noexec"
    if filesystem["type"] == "vfat":
        options += ",uid=0,gid=0,fmask=0177,dmask=0077"
    with mounted(node, filesystem["type"], options) as root:
        cleanup_source_capacity_scratch(
            root, plan["transaction"], receipt["target_number"], receipt,
        )
    journal.persist("backed-up", record["manifest"], capacity_scratch=None)


def abort_original_fallback(plan, journal, record):
    require(record["phase"] in {"scheduled", "backed-up"},
            "production fallback is unsafe after reconstruction was armed")
    if record.get("capacity_scratch") is not None:
        reclaim_capacity_scratch(plan, journal, record)
        record = journal.latest()
    elif record["phase"] == "backed-up":
        require_no_unjournaled_capacity_scratch(plan)
    require_geometry(plan, "before")
    journal.persist("aborted", record["manifest"])


def restore_additional_image_member(plan, members, handoff, handoff_stage, store, manifest,
                                    archive_hash, verified_archives, layouts, finished, journal):
    member_index = handoff.get("image_member", 0)
    require(type(member_index) is int and 0 <= member_index < len(members),
            "the approved local recovery image member is invalid")
    if member_index == 0:
        return
    require(handoff_stage in {"temporary", "original-ready", "final"},
            "the additional recovery image handoff stage is invalid")
    partition = handoff["image_partition"]
    identifiers = [number for number, filesystem in plan["filesystems"].items()
                   if filesystem["member"] == member_index and filesystem.get("partition") == partition]
    require(len(identifiers) == 1,
            "the approved additional recovery image partition is not uniquely scheduled for restoration")
    identifier = identifiers[0]
    member, target = members[member_index]
    filesystem = plan["filesystems"][identifier]
    if handoff_stage != "temporary":
        require(member_index in layouts and identifier in finished,
                "the additional recovery image must be restored before the temporary ESP handoff advances")
        require(geometry(target) == member["after"],
                "the additional local recovery image disk changed after its layout checkpoint")
        nodes = verify_kernel_geometry(target, _resume_table(plan, member_index, member))
        verify_restored_filesystem(nodes[partition], filesystem, manifest[identifier],
                                   store=store, number=identifier)
        return
    if member_index not in layouts:
        apply_layout(member, target)
        layouts.add(member_index)
        journal.persist("rebuilding", archive_hash, layout=layouts)
        print(f"repart: disk {member_index + 1} layout durable before local recovery image restore", flush=True)
    else:
        require(geometry(target) == member["after"],
                "the additional local recovery image disk changed after its layout checkpoint")
    nodes = verify_kernel_geometry(target, _resume_table(plan, member_index, member))
    if identifier in finished:
        verify_restored_filesystem(nodes[partition], filesystem, manifest[identifier],
                                   store=store, number=identifier)
        return
    restore_verified_filesystem(store, identifier, nodes[partition], filesystem, manifest[identifier],
                                verified_archive=verified_archives.get(identifier))
    finished.add(identifier)
    journal.persist("rebuilding", archive_hash, finished=finished)


def resume(plan, disk, journal):
    invocation_started = time.monotonic()
    require_host(plan)
    require_gpt_plan_authorization(plan)
    verify_gpt_plan_states(plan)
    verify_bios_write_qualification(plan, disk)
    require_maintenance_cryptography(plan)
    state = journal.latest()
    phase = state["phase"]
    print(f"repart: transaction {plan['transaction']} plan {state['plan']} "
          f"resuming phase {phase} sequence {state['sequence']}", flush=True)
    if state.get("capacity_scratch") is not None:
        reclaim_capacity_scratch(plan, journal, state)
        state = journal.latest()
        phase = state["phase"]
    if phase == "candidate":
        raise ValueError("production candidate already requested; preserve this restored generation for inspection")
    if phase in {"restored", "complete", "aborted"}:
        journal.persist(phase, state["manifest"])
        print(f"repart: {phase}. No filesystem reconstruction required.", flush=True)
        return
    if any(filesystem.get("archive_compression") == "zstd"
           for filesystem in plan["filesystems"].values()):
        require(shutil.which("zstd") is not None,
                "the approved plan uses zstd archives; use a maintenance image containing native zstd")
    if plan["boot"]["mode"] == "bios":
        from bootstrap import require_bios_recovery

        require_bios_recovery(plan, disk)
    members = resolved_members(plan)
    for member, target in members:
        before = member["before"]
        print(f"repart: target {member['target']} resolves to {target}", flush=True)
        require(int(capture("blockdev", "--getsize64", target)) == before["blocks"] * before["sector"]
                and int(capture("blockdev", "--getss", target)) == before["sector"],
                f"{member['target']} capacity or logical sector size changed")
        ensure_offline(target)
    donor = Donor(plan, disk)
    archive_hash = state["manifest"]
    handoff = plan["boot"].get("handoff")
    borrowed = handoff is not None and "borrowed_partition" in handoff
    if phase == "scheduled":
        with donor.open() as store:
            sealed = store.read_sealed_manifest(plan)
            if sealed is not None:
                require_geometry(plan, "before")
                _, archive_hash = sealed
            else:
                archive_hash = archive_and_check(plan, members, store)
        journal.persist("backed-up", archive_hash)
        phase = "backed-up"
    with donor.open(read_only=phase != "backed-up") as store, contextlib.ExitStack() as archive_scope:
        verified_archives = {}
        # The rebuilding phase is recorded only after the sealed generation
        # and every unfinished archive passed full verification.
        rebuilding = phase == "rebuilding"
        verify_started = time.monotonic()
        manifest = read_manifest(
            store,
            plan,
            archive_hash,
            skip_archives=state["finished"] if rebuilding else (),
            verified_archives=verified_archives,
        )
        for archive in verified_archives.values():
            archive_scope.callback(archive.close)
        verification = "sealed manifest and boot metadata" if rebuilding else "sealed backup generation"
        print(f"repart: verified {verification} in {time.monotonic() - verify_started:.2f}s", flush=True)
        if phase == "backed-up":
            require_geometry(plan, "before")
            targets = [target for _, target in members]
            source_nodes = [partition_nodes(target) for target in targets]
            protected_sources = set()
            if plan["boot"]["mode"] == "uefi":
                if plan["boot"].get("esp") is not None:
                    protected_sources.add((0, plan["boot"]["esp"]))
                selector = plan["boot"].get("selector")
                if selector:
                    selector_disk = disk_path(selector["disk"])
                    for index, (_, target) in enumerate(members):
                        if target == selector_disk:
                            protected_sources.add((index, selector["partition"]))
            if handoff and handoff.get("image_partition") is not None:
                protected_sources.add((handoff.get("image_member", 0), handoff["image_partition"]))
            source_candidates = []
            for identifier in plan["restore_order"]:
                source = plan["filesystems"][identifier]
                proof = verified_archives.get(identifier)
                if (proof is None or "lv" in source or source["type"] not in {"xfs", "ext4", "vfat"}
                        or (source["member"], source["partition"]) in protected_sources):
                    continue
                source_candidates.append({
                    "number": identifier,
                    "node": source_nodes[source["member"]][source["partition"]],
                    "filesystem": source,
                    "entry": manifest[identifier],
                    "verified_archive": proof,
                })
            rehearsals = tuple(
                number for number in plan["restore_order"]
                if plan["filesystems"][number]["type"] != "crypto_LUKS"
                and not plan["filesystems"][number].get("preserve_inode_identity")
            )
            with donor.open_capacity_scratch() as remote_scratch:
                for number in rehearsals:
                    filesystem = plan["filesystems"][number]
                    if "lv" in filesystem:
                        capacity = filesystem["target_bytes"]
                    else:
                        table = members[filesystem["member"]][0]["after"]
                        partition = next(entry for entry in table["partitions"]
                                         if entry["number"] == filesystem["partition"])
                        capacity = partition["size"] * table["sector"]
                    with capacity_rehearsal_scratch(
                            store, manifest[number], targets, plan["transaction"], number,
                            source_candidates=source_candidates,
                            source_scratch_owner=lambda candidate, target_number: capacity_scratch_record(
                                plan, candidate["number"], target_number),
                            record_source_scratch=lambda owner: journal.persist(
                                "backed-up", archive_hash, capacity_scratch=owner),
                            remote_scratch=remote_scratch,
                            approved_rehearsal_numbers=rehearsals) as scratch:
                        scratch_owner_uid = 0
                        if (isinstance(remote_scratch, (str, os.PathLike))
                                and Path(scratch).parent == Path(remote_scratch)):
                            scratch_owner_uid = Path(remote_scratch).stat().st_uid
                        result = qualify_restore_capacity(
                            store, number, filesystem, manifest[number], capacity, scratch,
                            transaction=plan["transaction"], verified_archive=verified_archives.get(number),
                            scratch_owner_uid=scratch_owner_uid,
                        )
                    print(f"repart: exact restore-capacity rehearsal passed for filesystem {number} "
                          f"({result['destination_bytes']} destination bytes)", flush=True)
            if handoff and not borrowed:
                verify_zero_extent(disk, handoff["start"], handoff["size"], plan["before"]["sector"])
            if handoff and handoff.get("image_partition") is not None:
                from bootstrap import verify_local_image_handoff

                verify_local_image_handoff(plan, disk, journal)
            if plan["boot"]["mode"] == "uefi":
                from bootstrap import arm_recovery_only

                arm_recovery_only(plan, disk, journal)
        journal.persist("rebuilding", archive_hash)
        layouts = set(state["layout"])
        finished = set(state["finished"])
        if plan["boot"]["mode"] == "uefi":
            from bootstrap import finish_temporary_esp_handoff, install_temporary_esp, keep_recovery_first

            stage = None
            if handoff:
                borrowed_archive = None
                borrowed_number = str(handoff["borrowed_partition"]) if borrowed else None
                if borrowed_number is not None and borrowed_number not in verified_archives:
                    borrowed_archive = verify_archive(store, borrowed_number, manifest[borrowed_number])
                    verified_archives[borrowed_number] = borrowed_archive
                try:
                    stage = install_temporary_esp(plan, disk, journal,
                                                  verified_archives=verified_archives)
                finally:
                    if borrowed_archive is not None:
                        verified_archives.pop(borrowed_number).close()
                if stage == "reboot":
                    return PROOF_REBOOT_REQUIRED
            if handoff and stage in {"original-ready", "final"} and handoff.get("image_member", 0) != 0:
                restore_additional_image_member(plan, members, handoff, stage, store, manifest, archive_hash,
                                                verified_archives, layouts, finished, journal)
            keep_recovery_first(plan, disk, journal)
            if borrowed and (0 not in layouts or stage in {"temporary", "original-ready"}):
                # Return recovery to the original ESP before restoring any
                # destination whose geometry overlaps the helper.
                handoff_partitions = {plan["boot"]["esp"]}
                if handoff.get("image_member", 0) == 0:
                    handoff_partitions.add(handoff.get("image_partition"))
                early = [number for number in plan["restore_order"]
                         if plan["filesystems"][number]["member"] == 0
                         and plan["filesystems"][number]["partition"] in handoff_partitions]
                if 0 not in layouts:
                    require(stage == "temporary",
                            "borrowed ESP handoff lacks a durable primary restore checkpoint")
                    during = _handoff_during_table(plan)
                    apply_layout({"before": _handoff_install_table(plan), "after": during,
                                  "atomic": False,
                                  "approved_gpt_states": plan["approved_gpt_states"]}, disk)
                    print("repart: original ESP changed while the temporary recovery ESP remains active", flush=True)
                    nodes = verify_kernel_geometry(disk, during)
                    for number in early:
                        filesystem = plan["filesystems"][number]
                        restore_verified_filesystem(store, number, nodes[filesystem["partition"]], filesystem,
                                                    manifest[number], verified_archive=verified_archives.get(number))
                    restore_additional_image_member(plan, members, handoff, stage, store, manifest, archive_hash,
                                                    verified_archives, layouts, finished, journal)
                    layouts.add(0)
                    finished.update(early)
                    journal.persist("rebuilding", archive_hash, layout=layouts, finished=finished)
                    print("repart: disk 1 layout durable before original ESP proof reboot", flush=True)
                if finish_temporary_esp_handoff(plan, disk, journal):
                    return PROOF_REBOOT_REQUIRED
        for i, (member, target) in enumerate(members):
            if i not in layouts:
                layout_started = time.monotonic()
                table = _handoff_during_table(plan) if i == 0 and plan["boot"].get("handoff") else member["after"]
                apply_layout(member, target, table=table)
                if i == 0 and plan["boot"].get("handoff"):
                    print("repart: original ESP changed while the temporary recovery ESP remains active",
                          flush=True)
                layouts.add(i)
                journal.persist("rebuilding", archive_hash, layout=layouts)
                print(f"repart: disk {i + 1} layout durable in {time.monotonic() - layout_started:.2f}s", flush=True)
                handoff = plan["boot"].get("handoff")
                if handoff and i > 0 and handoff.get("image_member") == i:
                    print(f"repart: disk {i + 1} layout durable before local recovery image restore", flush=True)
            else:
                expected = _resume_table(plan, i, member)
                require(geometry(target) == expected, "previously checkpointed target layout changed")
        if plan["lvm"]:
            from lvm import apply_resize_plan

            result = apply_resize_plan(plan["lvm"], backup_sealed=True)
            print(f"repart: logical volume geometry {json.dumps(result, sort_keys=True)}", flush=True)
        nodes = [verify_kernel_geometry(target, _resume_table(plan, index, member))
                 for index, (member, target) in enumerate(members)]
        for number in plan["restore_order"]:
            filesystem = plan["filesystems"][number]
            with maintenance_volume(plan, nodes, filesystem) as node:
                if number in finished:
                    verify_restored_filesystem(node, filesystem, manifest[number],
                                               efi_checkpoint=rebuilds_selector_esp(plan, filesystem),
                                               root_growth_guard=_root_growth_guard_filesystem(plan, filesystem),
                                               store=store, number=number)
                    print(f"repart: retaining restored filesystem {number}", flush=True)
                    continue
                restore_verified_filesystem(store, number, node, filesystem, manifest[number],
                                            verified_archive=verified_archives.get(number))
            finished.add(number)
            journal.persist("rebuilding", archive_hash, finished=finished)
        guard = plan.get("security", {}).get("root_growth_guard")
        if guard:
            node = nodes[0][guard["partition"]]
            identity = signatures(node)
            require(identity.get("UUID") == guard["uuid"] and identity.get("TYPE") == guard["type"],
                    "the root filesystem for the growth guard differs from the approved plan")
            with mounted(node, guard["type"], "rw,nodev,nosuid,noexec") as root:
                install_root_growth_guard(root)
        if handoff and not borrowed:
            if finish_temporary_esp_handoff(plan, disk, journal):
                return PROOF_REBOOT_REQUIRED
        journal.persist("restored", archive_hash)
        runtime = resource.getrusage(resource.RUSAGE_SELF)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu_seconds = runtime.ru_utime + runtime.ru_stime + children.ru_utime + children.ru_stime
        print(f"repart: maintenance invocation {time.monotonic() - invocation_started:.2f}s, "
              f"CPU {cpu_seconds:.2f}s including children, peak RSS {runtime.ru_maxrss} KiB, "
              f"largest child peak RSS {children.ru_maxrss} KiB", flush=True)


def verify_running(plan, disk, aborted=False):
    require_geometry(plan, "before" if aborted else "after")
    require(not any(word.startswith("repart.maintenance=") for word in Path("/proc/cmdline").read_text().split()),
            "finish requires the restored production kernel, not the maintenance environment")
    production_security(plan)
    if not aborted and plan.get("security", {}).get("root_growth_guard"):
        guard = Path("/etc/growroot-disabled")
        require(guard.is_file() and not guard.is_symlink(), "the restored root growth guard is missing")
    all_nodes = [partition_nodes(target) for _, target in resolved_members(plan)]
    for number, filesystem in plan["filesystems"].items():
        if "lv" in filesystem:
            operation = lv_operation(plan, filesystem)
            node = Path("/dev", operation["vg_name"], operation["lv_name"])
            size = operation["before_bytes"] if aborted else operation["target_bytes"]
            require(int(capture("blockdev", "--getsize64", node)) == size,
                    f"running logical volume {number} does not have its expected size")
        else:
            node = all_nodes[filesystem["member"]][filesystem["partition"]]
        identity = signatures(node)
        require(identity.get("UUID") == filesystem["uuid"],
                f"running partition {number} UUID differs from the plan")
        if filesystem.get("type") == "crypto_LUKS":
            require(identity.get("TYPE") == "crypto_LUKS"
                    and identity.get("VERSION") == filesystem["version"]
                    and int(capture("blockdev", "--getsize64", node)) == filesystem["device_bytes"],
                    f"running LUKS partition {number} type, version, or size differs from the plan")
            verify_luks_mapping(node, number, filesystem)
            mountpoint = filesystem["mountpoint"]
            holder = next((block_sysfs_path(node) / "holders").iterdir())
            mounted_device = Path("/dev", holder.name)
            flags = sorted(RESTRICTED_MOUNT_FLAGS.intersection(mounted_options(mounted_device, mountpoint)))
            require(flags == filesystem["restricted_mount_flags"],
                    f"{mountpoint} security mount flags are {flags}, approved "
                    f"{filesystem['restricted_mount_flags']}")
            continue
        mountpoint = filesystem.get("mountpoint")
        if mountpoint:
            device = node.stat().st_rdev
            fd = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY)
            try:
                mounted_device = os.fstat(fd).st_dev
            finally:
                os.close(fd)
            expected = f"{os.major(device)}:{os.minor(device)}"
            mounted = capture("findmnt", "-n", "-o", "MAJ:MIN", "--mountpoint", mountpoint).splitlines()
            require(mounted_device == device and expected in mounted,
                    f"{mountpoint} is not mounted from the authorized filesystem {number} at {node}")
            if "restricted_mount_flags" in filesystem:
                flags = sorted(RESTRICTED_MOUNT_FLAGS.intersection(mounted_options(node, mountpoint)))
                require(flags == filesystem["restricted_mount_flags"],
                        f"{mountpoint} security mount flags are {flags}, approved {filesystem['restricted_mount_flags']}")
    require_root_disk(disk)


def load_plan(path):
    plan = json.loads(Path(path).read_bytes())
    require(plan.get("version") == 1 and re.fullmatch(r"[a-f0-9]{32}", plan.get("transaction", "")),
            "unknown plan format")
    return plan


def show_plan(plan):
    print(f"Transaction {plan['transaction']}  SHA-256 {digest(json_bytes(plan))}")
    if "production_distribution" in plan:
        system = plan["production_distribution"]
        print(f"Production {system['id']} {system['version_id']} kernel {system['running_kernel']}")
    if plan.get("host_uuid"):
        print(f"Hardware UUID {plan['host_uuid']}")
    boot = plan["boot"]
    if boot["mode"] == "bios":
        qualification = boot.get("write_qualification", {}).get("profile", {})
        if qualification:
            evidence = qualification["evidence"]
            print(f"BIOS sector writes rely on signed {qualification['scope']} qualification "
                  f"{qualification['id']} (evidence SHA-256 {evidence['sha256']})")
            print(f"  External qualification method: {evidence['summary']}")
        print(f"BIOS recovery range starts at sector {boot['reserve_start']} and spans {boot['reserve_size']} sectors")
        production_grub = boot.get("production_grub")
        if production_grub:
            print(f"  Production GRUB config {production_grub['config']} on "
                  f"{production_grub['filesystem']} UUID {production_grub['uuid']}")
        if "loader_start" in boot:
            print(f"If the GRUB core and iPXE loader need separate extents, the loader may use "
                  f"sectors {boot['loader_start']} through {boot['loader_start'] + boot['loader_size'] - 1}.")
        original = boot.get("existing_grub", {})
        if "core" in original:
            print(f"  Installed GRUB first core sector {original['core']}")
            for low, high in original.get("extents", ()):
                print(f"  Preserving GRUB core or redundancy at sectors {low} through {high - 1}")
        for low, high in original.get("unrecognized_extents", []):
            print(f"  Preserving unrecognized boot-area occupancy at sectors {low} through {high - 1}")
    else:
        selector = boot.get("selector") or {"disk": plan["target"], "partition": boot["esp"]}
        print(f"UEFI recovery ESP {selector['disk']} partition {selector['partition']}")
        if boot.get("handoff"):
            handoff = boot["handoff"]
            print(f"A temporary same-disk recovery ESP will use partition {handoff['number']} "
                  f"at sector {handoff['start']} for {handoff['size']} sectors.")
            if "borrowed_partition" in handoff:
                print(f"The temporary ESP uses space from backed-up partition {handoff['borrowed_partition']}. "
                      "Its range is released before restoring any overlapping destination.")
            if "image_partition" in handoff:
                image_member = handoff.get("image_member", 0)
                image_target = (plan["target"] if image_member == 0
                                else plan["additional_disks"][image_member - 1]["target"])
                print(f"The authenticated image on {image_target} partition {handoff['image_partition']} is "
                      "staged on the temporary ESP and verified again on its restored filesystem before reclamation.")
            print(f"Recovery returns to the original ESP, partition {boot['esp']}.")
    recovery = plan["recovery"]
    print(f"Recovery image {recovery.get('url', recovery.get('uuid'))} ({recovery['source']})")
    donor = plan["donor"]
    endpoint = next(donor[key] for key in ("uuid", "server", "bucket") if key in donor)
    print(f"Backup donor {endpoint} ({donor['type']})")
    capacity_scratch = plan.get("capacity_scratch")
    if capacity_scratch:
        print(f"Restore rehearsal scratch {capacity_scratch['server']}:{capacity_scratch['export']} "
              "(NFSv4.2 sec=sys, unencrypted and not cryptographically server-authenticated)")
    for i, member in enumerate(target_members(plan)):
        after = member["after"]
        physical = member.get("physical_sector")
        sector = (f"{after['sector']} logical/{physical} physical bytes, "
                  f"{SECTOR_PROFILES[after['sector'], physical]}" if physical is not None
                  else f"{after['sector']} bytes per logical sector")
        print(f"\n{member['target']} ({after['label'].upper()}, {sector})")
        old = {entry["number"]: entry for entry in member["before"]["partitions"]}
        for partition in after["partitions"]:
            number = partition["number"]
            before = old[number]
            description = f"  p{number} start {partition['start']} length {partition['size']}"
            if partition != before:
                description += f" (was start {before['start']} length {before['size']})"
            print(description)
        for ident in plan["restore_order"]:
            filesystem = plan["filesystems"][ident]
            if filesystem["member"] != i:
                continue
            volume = f"p{filesystem['partition']}" if "partition" in filesystem else f"LV {filesystem['lv']}"
            capacity = (filesystem["target_bytes"] if "lv" in filesystem else
                        next(entry["size"] * after["sector"] for entry in after["partitions"]
                             if entry["number"] == filesystem["partition"]))
            mountpoint = filesystem["mountpoint"] or "unmounted"
            if filesystem.get("staging_mountpoint"):
                mountpoint = f"{filesystem['staging_mountpoint']} (local image staging only; no production mount)"
            verb = "Move byte for byte" if filesystem.get("preserve_inode_identity") else "Rebuild"
            print(f"  {verb} {volume} as {filesystem['type']} at {mountpoint}, {capacity} bytes, UUID {filesystem['uuid']}")
            if "observed_used_bytes" in filesystem:
                print(f"    Mounted source reported {filesystem['observed_used_bytes']} used bytes during planning")
    print(f"\nRetention {plan['retention']}")
    units = plan["production"]["units"]
    print("Production candidate starts under the transaction's default-deny systemd target.")
    print(f"Explicit production health units {', '.join(units) if units else 'none'}")
    if plan.get("security", {}).get("selinux_enforcing"):
        print("Production admission requires SELinux enforcing.")
    if plan.get("security", {}).get("apparmor_enforcing"):
        print("Production admission requires AppArmor with enforcing profiles.")
    if plan.get("security", {}).get("fips_enabled"):
        print("Production admission requires the original FIPS state and configuration.")
    print(f"Maintenance cryptographic policy {plan['maintenance'].get('crypto_policy', 'standard')}")
    if plan["maintenance"].get("archive_compression") == "zstd":
        print("Logical Linux filesystem archives use streaming zstd compression.")
    if plan.get("security", {}).get("root_growth_guard"):
        print("The restored root will contain /etc/growroot-disabled to preserve its approved size.")
    print("Normal flow uses one maintenance reboot and one production attempt.")
    if boot.get("handoff"):
        print("The ESP handoff also requires protected proof reboots before old recovery storage is released.")
    print("Outage depends on verified transfer and restore time.")
    print("Maintenance verifies donor access, source consistency and restore capacity before recording destructive intent.")


@contextlib.contextmanager
def transaction_lock(plan, *, runtime=Path("/run/repart")):
    runtime = Path(runtime)
    with contextlib.ExitStack() as locks:
        try:
            runtime.mkdir(mode=0o755, parents=True, exist_ok=True)
        except FileExistsError:
            pass
        runtime_status = runtime.lstat()
        require(stat.S_ISDIR(runtime_status.st_mode) and runtime_status.st_uid == 0 and
                runtime_status.st_mode & 0o022 == 0,
                f"transaction lock directory {runtime} must be a root-owned non-writable real directory")
        package_lock = runtime / "package.lock"
        package_fd = os.open(package_lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        package_file = locks.enter_context(os.fdopen(package_fd, "r+b"))
        package_status = os.fstat(package_fd)
        require(stat.S_ISREG(package_status.st_mode) and package_status.st_uid == 0 and
                stat.S_IMODE(package_status.st_mode) == 0o600,
                f"transaction lock {package_lock} must be a root-owned mode-0600 regular file")
        try:
            fcntl.flock(package_file, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("a Reparture package update is in progress; retry after it completes") from error
        marker = runtime / "package-update"
        try:
            marker.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError(
                f"Reparture package update marker {marker} remains; finish or recover the package transaction, "
                "then retry, or reboot to clear an interrupted update marker"
            )

        devices = sorted(disk.stat().st_rdev for _, disk in resolved_members(plan))
        for device in devices:
            path = runtime.parent / f"repart-{os.major(device)}-{os.minor(device)}.lock"
            file = locks.enter_context(os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w"))
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    inventory = commands.add_parser("inventory", help="inspect host capabilities without altering the system")
    inventory.add_argument("--json", action="store_true")
    compile_plan = commands.add_parser("plan", help="compile a YAML recipe against the running disk")
    compile_plan.add_argument("recipe")
    compile_plan.add_argument("output")
    compile_plan.add_argument("--production-partition", type=int,
                              help="select the production GRUB partition when BIOS discovery is ambiguous")
    compile_plan.add_argument("--production-config",
                              help="filesystem-relative GRUB config path, paired with --production-partition")
    show = commands.add_parser("show-plan", help="inspect a compiled plan and its protected boot path")
    show.add_argument("plan")
    for action in ("status", "resume", "early-fallback", "network"):
        command = commands.add_parser(action)
        command.add_argument("plan")
        if action == "status":
            command.add_argument("--human", action="store_true", help="show a short operational summary")
    args = parser.parse_args()
    try:
        if args.action == "show-plan":
            show_plan(load_plan(args.plan))
            return 0
        require(platform.machine() == "x86_64" and os.geteuid() == 0, "run as root on an x86-64 Linux host")
        if args.action == "inventory":
            from inventory import collect_inventory, human_report

            info = collect_inventory()
            print(json.dumps(info, indent=2) if args.json else human_report(info))
            return 0
        if args.action == "plan":
            plan = make_plan(parse_recipe(args.recipe), production_partition=args.production_partition,
                             production_config=args.production_config)
            durable_file(Path(args.output), json_bytes(plan) + b"\n")
            print(f"repart: plan {plan['transaction']} SHA-256 {digest(json_bytes(plan))}")
            return 0
        plan = load_plan(args.plan)
        if args.action == "network":
            require(f"repart.maintenance={digest(json_bytes(plan))}" in Path("/proc/cmdline").read_text().split(),
                    "this kernel was not booted into maintenance with the selected plan")
            configure_network(plan)
            return 0
        disk = disk_path(plan["target"])
        journal = Journal(plan, disk)
        with transaction_lock(plan):
            if args.action == "status":
                receipt = Path("/var/lib/repart", plan["transaction"], "boot-cleanup.json")
                if receipt.is_file():
                    record = json.loads(receipt.read_bytes())
                    require(record["plan"] == digest(json_bytes(plan)), "cleanup receipt belongs to another plan")
                    record.pop("reserve_sector_sha256", None)
                    record.pop("loader_sector_sha256", None)
                else:
                    record = journal.latest()
                eligible = record["phase"] in {"scheduled", "backed-up", "aborted"}
                if args.human:
                    print(f"Transaction {plan['transaction']}\nPhase {record['phase']}")
                    if "finished" in record:
                        print(f"Filesystems restored {len(record['finished'])}/{len(plan['filesystems'])}")
                    else:
                        print(f"Boot storage {record['status']}")
                    print(f"Original production fallback {'allowed' if eligible else 'closed'}")
                else:
                    print(json.dumps({**record, "transaction": plan["transaction"],
                                      "filesystems_total": len(plan["filesystems"]),
                                      "original_fallback_allowed": eligible}, indent=2))
            else:
                require(f"repart.maintenance={digest(json_bytes(plan))}" in Path("/proc/cmdline").read_text().split(),
                        "this kernel was not booted into maintenance with the selected plan")
                if args.action == "resume":
                    return resume(plan, disk, journal) or 0
                else:
                    record = journal.latest()
                    abort_original_fallback(plan, journal, record)
        return 0
    except (DonorError, OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"repart: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
