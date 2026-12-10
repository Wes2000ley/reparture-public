#!/usr/bin/env python3
"""Prepare disposable two-disk AL2023 layouts for the reconstruction matrix."""

import argparse
import contextlib
import json
from pathlib import Path
import subprocess
import tempfile
import uuid


MIB = 1024 * 1024
SECTORS = MIB // 512
# Number, mountpoint, source start and size, then reconstructed start and size in MiB.
SYSTEM = (
    (1, "/", 12, 6144, 2192, 7168),
    (2, "/home", 6172, 1024, 128, 1536),
    (3, "/tmp", 7212, 768, 1672, 512),
)
DATA = (
    (1, "/var", 1, 1536, 9552, 2048),
    (2, "/var/lib", 1552, 4096, 4928, 4608),
    (3, "/var/log", 5664, 1536, 3888, 1024),
    (4, "/var/log/audit", 7216, 768, 2848, 1024),
    (5, "/var/tmp", 8000, 768, 2320, 512),
    (6, "/srv", 8784, 1536, 1, 2304),
)
# The second profile separates boot and root and gives Docker and PostgreSQL
# their own filesystems. The requested layout reverses the data-disk order.
FULL_SYSTEM = (
    (1, "/", 12, 6144, 1536, 4096),
    (2, "/home", 6172, 2048, 5632, 768),
    (3, "/tmp", 8236, 1536, 6400, 384),
    (4, "/boot", 9784, 512, 6784, 512),
    (5, "/root", 10308, 1900, 7296, 384),
)
FULL_DATA = (
    (1, "/var", 1, 2048, 16897, 2560),
    (2, "/var/lib", 2065, 3584, 13313, 3584),
    (3, "/var/log", 5665, 1280, 11777, 1536),
    (4, "/var/log/audit", 6961, 768, 11009, 768),
    (5, "/var/tmp", 7745, 1792, 10241, 768),
    (6, "/srv", 9553, 2048, 8193, 2048),
    (7, "/var/lib/docker", 11617, 2560, 5121, 3072),
    (8, "/var/lib/pgsql", 14193, 2560, 2049, 3072),
    (9, "/var/lib/pgsql/wal", 16769, 1280, 1537, 512),
    (10, "/var/lib/pgsql/tablespaces", 18065, 2304, 1, 1536),
)
MIXED_XFS_MOUNTS = {
    "/", "/boot", "/tmp", "/var", "/var/log/audit", "/var/lib/docker",
    "/var/lib/pgsql/wal", "/srv",
}
FULL_SYSTEM_SIZE_MIB = 12 * 1024
FULL_DATA_SIZE_MIB = 20 * 1024
STOCK_DISK_GUID = "26caa87e-72f8-4cab-ac57-cd60213a1196"
STOCK_ROOT_UUID = "3601235f-2aff-4b21-afae-0d837701b2af"
STOCK_PARTITIONS = {
    1: "7e9cab39-d0ad-456c-9c21-71b3a9e89702",
    127: "68f2f85f-2e27-403d-baee-837892343c68",
    128: "29e76c95-cd1e-4b06-803b-a856f053a8e5",
}
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
BIOS_TYPE = "21686148-6449-6e6f-744e-656564454649"


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], text=True, check=True, **kwargs)


def capture(*args):
    return run(*args, stdout=subprocess.PIPE).stdout.strip()


def identity(name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "repart-fixture/" + name))


def filesystem_uuid(mountpoint):
    return STOCK_ROOT_UUID if mountpoint == "/" else identity(mountpoint)


def filesystem_label(mountpoint):
    return "r" + identity(mountpoint).replace("-", "")[:11]


def entries_for(topology):
    if topology == "full":
        return FULL_SYSTEM, FULL_DATA, FULL_SYSTEM_SIZE_MIB, FULL_DATA_SIZE_MIB
    return SYSTEM, DATA, 12 * 1024, 12 * 1024


def filesystems_for(kind, system, data):
    mounts = [entry[1] for entry in system + data]
    if kind == "mixed":
        return {mountpoint: "xfs" if mountpoint in MIXED_XFS_MOUNTS else "ext4"
                for mountpoint in mounts}
    return {mountpoint: kind for mountpoint in mounts}


def mount_order(system, data):
    entries = system + data
    mounts = [entry[1] for entry in entries]
    if len(set(mounts)) != len(mounts):
        raise ValueError("fixture mountpoints must be unique")
    if not any(entry[1] == "/" for entry in entries):
        raise ValueError("the fixture must contain a root filesystem")
    return sorted(entries, key=lambda entry: (entry[1].count("/"), entry[1]))


def validate_layout(system, data, system_size_mib, data_size_mib):
    for entries, size, label in ((system, system_size_mib, "system"),
                                 (data, data_size_mib, "data")):
        for start_index, size_index, description in ((2, 3, "source"), (4, 5, "target")):
            extents = sorted((entry[start_index], entry[start_index] + entry[size_index], entry[1])
                             for entry in entries)
            if label == "system":
                extents.extend([(1, 11, "EFI System Partition"), (11, 12, "BIOS Boot Partition")])
                extents.sort()
            previous_end = 0
            for start, end, mountpoint in extents:
                if start < previous_end or end > size:
                    raise ValueError(f"{description} {label} layout overlaps or exceeds the disk at {mountpoint}")
                previous_end = end
        numbers = [entry[0] for entry in entries]
        if len(set(numbers)) != len(numbers):
            raise ValueError(f"{label} partition numbers must be unique")
    mounts = {entry[1] for entry in system + data}
    if not {"/", "/var", "/var/lib", "/var/log", "/var/log/audit", "/var/tmp", "/srv"} <= mounts:
        raise ValueError("fixture is missing a required hardened workload mountpoint")
    if mounts == {entry[1] for entry in SYSTEM + DATA}:
        return
    required = {"/boot", "/root", "/home", "/tmp", "/var/lib/docker", "/var/lib/pgsql",
                "/var/lib/pgsql/wal", "/var/lib/pgsql/tablespaces"}
    if not required <= mounts:
        raise ValueError("full fixture lacks separate boot, root, Docker, or PostgreSQL filesystems")


def create_table(image, entries, disk_guid, size_mib, *, boot_source=None):
    with image.open("xb") as output:
        output.truncate(size_mib * MIB)
        if boot_source:
            with boot_source.open("rb") as stock:
                # Copy the vendor ESP and BIOS region at their original offsets.
                output.write(stock.read(12 * MIB))
    rows = [f"label: gpt\nlabel-id: {disk_guid}\nunit: sectors\n"]
    for number, mountpoint, start, size, _, _ in entries:
        guid = STOCK_PARTITIONS[1] if mountpoint == "/" else identity("partition" + mountpoint)
        rows.append(f'{image}{number} : start={start * SECTORS}, size={size * SECTORS}, '
                    f'type=linux, uuid={guid}, name="{mountpoint}"')
    if boot_source:
        rows.extend([
            f'{image}127 : start=22528, size=2048, type={BIOS_TYPE}, uuid={STOCK_PARTITIONS[127]}, name="BIOS Boot Partition"',
            f'{image}128 : start=2048, size=20480, type={ESP_TYPE}, uuid={STOCK_PARTITIONS[128]}, name="EFI System Partition"',
        ])
    run("sfdisk", "--quiet", "--wipe", "never", "--wipe-partitions", "never", image,
        input="\n".join(rows) + "\n")
    run("sfdisk", "--verify", image)


def loop(stack, image, *, read_only=False):
    args = ["--read-only"] if read_only else []
    device = capture("losetup", *args, "--find", "--show", "--partscan", image)
    stack.callback(run, "losetup", "-d", device)
    run("udevadm", "settle")
    return device


def mount(stack, device, path, options, *, kind):
    path.mkdir(parents=True, exist_ok=True)
    run("mount", "-t", kind, "-o", options, device, path)
    stack.callback(run, "umount", path)


def populated_mounts(stack, root, system_device, data_device, system, data, filesystems,
                     *, read_only=False, create=False):
    devices = []
    for entry in mount_order(system, data):
        number, mountpoint = entry[:2]
        disk = system_device if entry in system else data_device
        devices.append((f"{disk}p{number}", mountpoint))
    for device, mountpoint in devices:
        kind = filesystems[mountpoint]
        if create:
            label = filesystem_label(mountpoint)
            identifier = filesystem_uuid(mountpoint)
            if kind == "xfs":
                run("mkfs.xfs", "-q", "-f", "-L", label, "-m", f"uuid={identifier},rmapbt=0",
                    "-i", "nrext64=0,exchange=0", "-n", "parent=0", device)
            else:
                # The AL2023 guest uses e2fsprogs 1.46.5 to check root at boot.
                run("mkfs.ext4", "-q", "-F", "-m", "0", "-U", identifier,
                    "-L", label, "-O", "^orphan_file", "-E", "lazy_itable_init=0,lazy_journal_init=0", device)
        options = "ro,norecovery,nouuid" if read_only else "rw,noatime,nouuid"
        if kind != "xfs":
            options = "ro,noload" if read_only else "rw,noatime"
        mount(stack, device, root / mountpoint.lstrip("/"), options, kind=kind)


def write_fstab(root, system, data, filesystems):
    restrictive = {"nodev", "nosuid", "noexec"}
    lines = []
    for _, mountpoint, *_ in mount_order(system, data):
        kind = filesystems[mountpoint]
        if mountpoint == "/":
            options = "defaults,noatime"
        elif mountpoint in {"/var/lib", "/var/lib/docker", "/srv"}:
            options = "defaults,nodev,nosuid"
        else:
            options = "defaults," + ",".join(sorted(restrictive))
        check = "1" if mountpoint == "/" else "2"
        lines.append(f"UUID={filesystem_uuid(mountpoint)} {mountpoint} {kind} {options} 0 {check}")
    lines.append("UUID=2AB7-BD76 /boot/efi vfat "
                 "defaults,nodev,nosuid,noexec,uid=0,gid=0,umask=0077,shortname=winnt 0 2")
    (root / "etc/fstab").write_text("\n".join(lines) + "\n")


def grub_esp_config(boot_uuid):
    return (f"search.fs_uuid {boot_uuid} root\n"
            "set no_modules=y\n"
            "set prefix=($root)'/grub2'\n"
            "configfile $prefix/grub.cfg\n")


def write_grub_esp_config(stack, system_device, scratch):
    esp = scratch / "esp"
    mount(stack, f"{system_device}p128", esp, "rw,umask=0077", kind="vfat")
    config = esp / "EFI/amzn/grub.cfg"
    if not config.is_file():
        raise RuntimeError(f"vendor GRUB configuration is missing from the ESP: {config}")
    config.write_text(grub_esp_config(filesystem_uuid("/boot")))


def rewrite_bls_boot_paths(boot):
    entries = boot / "loader/entries"
    for entry in entries.glob("*.conf"):
        lines = entry.read_text().splitlines(keepends=True)
        for index, line in enumerate(lines):
            for directive in ("linux ", "initrd "):
                prefix = directive + "/boot"
                if line.startswith(prefix + "/"):
                    lines[index] = directive + line[len(prefix):]
                    break
        entry.write_text("".join(lines))


def prepare(source, output, *, kind, topology="basic", existing_data=None):
    output.mkdir()
    firmware = source.parent / "OVMF_VARS.fd" if existing_data else Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")
    (output / "OVMF_VARS.fd").write_bytes(firmware.read_bytes())
    system, data = output / "system.raw", output / "data.raw"
    system_entries, data_entries, system_size_mib, data_size_mib = entries_for(topology)
    filesystems = filesystems_for(kind, system_entries, data_entries)
    if existing_data:
        source_layout = json.loads((source.parent / "layout.json").read_bytes())
        if source_layout.get("topology", "basic") != topology:
            raise ValueError("source and destination fixture topologies must match")
    validate_layout(system_entries, data_entries, system_size_mib, data_size_mib)
    create_table(system, system_entries, STOCK_DISK_GUID, system_size_mib, boot_source=source)
    create_table(data, data_entries, identity("data-disk"), data_size_mib)
    with contextlib.ExitStack() as stack:
        scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="repart-layout-", dir=output)))
        old, new = scratch / "source", scratch / "target"
        source_loop = loop(stack, source, read_only=True)
        if existing_data:
            source_layout = json.loads((source.parent / "layout.json").read_bytes())
            source_system, source_data = source_layout["system"], source_layout["data"]
            source_filesystems = source_layout.get(
                "filesystems", filesystems_for(source_layout["family"], source_system, source_data))
            populated_mounts(stack, old, source_loop, loop(stack, existing_data, read_only=True),
                             source_system, source_data, source_filesystems, read_only=True)
        else:
            assert capture("blkid", "-s", "UUID", "-o", "value", f"{source_loop}p1") == STOCK_ROOT_UUID
            mount(stack, f"{source_loop}p1", old, "ro,norecovery,nouuid", kind="xfs")
        system_device = loop(stack, system)
        populated_mounts(stack, new, system_device, loop(stack, data),
                         system_entries, data_entries, filesystems, create=True)
        run("rsync", "-aHAXS", "--numeric-ids", "--filter=-x trusted.xfs.parent", f"{old}/", f"{new}/")
        write_fstab(new, system_entries, data_entries, filesystems)
        if topology == "full":
            # GRUB's config and BLS entries must use paths relative to separate /boot.
            rewrite_bls_boot_paths(new / "boot")
            write_grub_esp_config(stack, system_device, scratch)
        # Bind the parent alone, so each sentinel lives below a child mount.
        hidden = scratch / "parent"
        hidden.mkdir()
        witnesses = (("/", "var"), ("/var", "lib"), ("/var", "log"),
                     ("/var/log", "audit"), ("/var", "tmp"),
                     ("/var/lib", "docker"), ("/var/lib", "pgsql"),
                     ("/var/lib/pgsql", "wal"), ("/var/lib/pgsql", "tablespaces"))
        basic_witnesses = (("/", "var"), ("/var", "lib"), ("/var/log", "audit"))
        selected_witnesses = witnesses if topology == "full" else basic_witnesses
        for parent, child in selected_witnesses:
            parent = new / parent.lstrip("/")
            run("mount", "--bind", parent, hidden)
            try:
                (hidden / child / ".repart-parent-proof").write_text(f"hidden by {child}\n")
            finally:
                run("umount", hidden)
        run("sync")
    layout = {"family": kind, "topology": topology, "system": system_entries, "data": data_entries,
              "filesystems": filesystems,
              "sizes_mib": {"system": system_size_mib, "data": data_size_mib}}
    (output / "layout.json").write_text(json.dumps(layout, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=("xfs", "ext4", "mixed"),
                        help="format all filesystems as XFS or ext4, or mix both families")
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--data", type=Path,
                        help="an existing data disk to convert with a staged system disk")
    parser.add_argument("--topology", choices=("basic", "full"), default="basic",
                        help="full separates /boot, /root, Docker, PostgreSQL data, WAL, and tablespaces")
    args = parser.parse_args()
    if not args.source.is_file() or (args.data and not args.data.is_file()):
        parser.error("fixture sources must be regular files")
    prepare(args.source, args.output, kind=args.family, topology=args.topology, existing_data=args.data)
