#!/usr/bin/env python3
"""Build, install, and remove the protected firmware recovery selector."""

import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from uuid import UUID

from donors import Donor, DonorError, resolve_uuid
from filesystems import hash_stream, sync_filesystem as _sync_filesystem
from recovery_artifacts import classify_plan, ensure_unpublished, publish_generation, verified_generation
from repart import (
    BIOS_CORE_POINTER, BIOS_TYPE, EFI_GLOBAL_GUID, ESP_TYPE, Journal, LOCAL_IMAGE_LIMIT, MIB, SLOT_SIZE,
    bind_efi_boot_options, bios_guard_data, bios_guard_sector, capture,
    decode_slot, digest, disk_path, durable_file,
    apply_layout, discover_bios_production, efi_boot_options, efi_entry_digests, efi_order, existing_grub_core,
    firmware_secure_boot, geometry,
    grub_extent_digest, grub_first_stage_digest, mounted,
    json_bytes, load_plan, local_image_device, maintenance_kernel_arguments, partition_nodes, production_security,
    require, require_geometry, require_grub_first_stage, require_root_disk,
    resolved_members, root_growth_guard, run,
    read_sealed_efi_entry, selector_esp, signatures, target_members, verify_zero_extent,
    transaction_lock, verify_kernel_geometry, verify_running,
    verify_bios_write_qualification,
)


EFI_LIMIT = 2 * MIB
BIOS_LIMIT = 458240
MAX_ORIGINAL_HANDOFF_ATTEMPTS = 2
SECTOR = 512
FIRST_BLOCKLIST = SECTOR - 12
EFI_DIRECTORY = "EFI/repart"
EFI_VARIABLES = Path("/sys/firmware/efi/efivars")


def grub_quote(value, pattern, label):
    require(isinstance(value, str) and re.fullmatch(pattern, value), f"invalid {label}")
    return value


def grub_command(line, plan):
    return f"linux {line} {maintenance_kernel_arguments(plan)}"


def approved_bios_production(plan):
    descriptor = plan["boot"].get("production_grub")
    if descriptor is None:
        return None
    require(isinstance(descriptor, dict) and set(descriptor) == {"uuid", "config", "filesystem"},
            "the approved BIOS production GRUB descriptor is invalid")
    filesystem_uuid = descriptor["uuid"]
    require(isinstance(filesystem_uuid, str)
            and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", filesystem_uuid),
            "the approved BIOS production GRUB UUID is invalid")
    config = grub_quote(descriptor["config"], r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg",
                        "approved production GRUB config path")
    require(".." not in Path(config).parts and Path(config).as_posix() == config,
            "the approved production GRUB config path must be canonical")
    require(isinstance(descriptor["filesystem"], str) and descriptor["filesystem"] in {"xfs", "ext4"},
            "the approved BIOS production GRUB filesystem must be XFS or ext4")
    return descriptor


def bios_trial_environment(plan, production):
    require(isinstance(production, (tuple, list)) and len(production) == 3,
            "BIOS candidate handoff needs a discovered production GRUB filesystem")
    filesystem_uuid, config, filesystem = production
    require(isinstance(filesystem_uuid, str)
            and re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", filesystem_uuid),
            "the production GRUB filesystem UUID is invalid")
    config = grub_quote(config, r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", "production GRUB config path")
    require(".." not in Path(config).parts and Path(config).as_posix() == config,
            "the production GRUB config path must be canonical")
    require(isinstance(filesystem, str) and filesystem in {"xfs", "ext4"},
            f"BIOS candidate environment writes are qualified only on ext4 and XFS, not {filesystem!r}")
    approved = approved_bios_production(plan)
    if approved is not None:
        require(approved == {"uuid": filesystem_uuid.lower(), "config": config, "filesystem": filesystem},
                "the production GRUB filesystem or config changed since BIOS plan approval; recompile the plan")
    path = (Path(config).parent / f".repart-{plan['transaction']}.env").as_posix()
    require(len(path) <= 200, "the BIOS transaction trial-file path is too long for the protected install record")
    return {"uuid": filesystem_uuid.lower(), "filesystem": filesystem, "config": config, "path": path}


def validate_bios_trial_environment(plan, environment):
    require(isinstance(environment, dict) and set(environment) == {"uuid", "filesystem", "config", "path"},
            "the BIOS candidate environment description is invalid")
    expected = bios_trial_environment(
        plan, (environment["uuid"], environment["config"], environment["filesystem"]),
    )
    require(environment == expected, "the BIOS candidate environment path does not match its approved config")
    return expected


def normalize_bios_install_record(plan, saved):
    require(isinstance(saved, dict), "the BIOS install record is not an object")
    if "trial" not in saved:
        return saved
    trial = saved["trial"]
    require(isinstance(trial, list) and len(trial) == 3,
            "the compact BIOS trial filesystem record is invalid")
    saved = dict(saved)
    saved["trial_env"] = bios_trial_environment(plan, trial)
    return saved


def bios_trial_data(plan, state):
    require(state in {"once", "consumed"}, "the BIOS candidate environment state is invalid")
    data = f"# GRUB Environment Block\nrepart_trial={plan['transaction']}-{state}\n".encode("ascii")
    require(len(data) < 1024, "the BIOS candidate environment record is too large")
    return data.ljust(1024, b"#")


def approved_bios_first_stage(plan):
    recorded = plan["boot"].get("existing_grub", {})
    encoded = recorded.get("first_stage")
    if encoded is None:
        return None
    sector = base64.b64decode(encoded, validate=True)
    require(len(sector) == SECTOR and sector[-2:] == b"\x55\xaa"
            and grub_first_stage_digest(sector) == recorded["first_stage_sha256"]
            and struct.unpack_from("<Q", sector, BIOS_CORE_POINTER)[0] == recorded["core"],
            "the approved BIOS first-stage bytes do not match the installed core identity")
    return sector


def selector(plan, production, *, image_uuid=None, network=None, candidate_env=None):
    tx = plan["transaction"]
    boot = plan["boot"]
    txdir = f"/repart/{tx}"
    files, modules = [], ["normal", "test", "halt", "echo", "loadenv", "hashsum",
                          "gcry_sha256", "memdisk", "tar"]
    finish_load = "boot"
    modules += ["biosdisk", "linux", "serial", "terminal"]
    if image_uuid is not None or production is not None or candidate_env is not None:
        # The local image may be on an independently partitioned disk.
        modules += ["part_gpt", "part_msdos", "search"]
    head = "serial --unit=0 --speed=115200\nterminal_output console serial\n"
    end = boot["reserve_start"] + boot["reserve_size"]
    slot_sectors = SLOT_SIZE // SECTOR
    slots = [f"(hd0){end - (2 - i) * slot_sectors}+{slot_sectors}" for i in range(2)]
    if candidate_env is None:
        attempt = f"(hd0){end - 2 * slot_sectors - 1}+1"
        trial = f"""
if [ "$rp_a" = "{tx}-candidate" -a "$rp_b" = "{tx}-candidate" ]; then
    if hashsum --hash sha256 --check (memdisk)/candidate.sha; then
        set repart_trial=
        if load_env --file="{attempt}" repart_trial; then
            if [ "$repart_trial" = "{tx}-once" ]; then
                set repart_trial=consumed
                if save_env --file="{attempt}" repart_trial; then
                    set repart_trial=
                    if load_env --file="{attempt}" repart_trial; then
                        if [ "$repart_trial" = "consumed" ]; then
                            rp_production
                        fi
                    fi
                fi
            fi
        fi
    fi
fi
"""
    else:
        candidate_env = validate_bios_trial_environment(plan, candidate_env)
        modules.append({"ext4": "ext2", "xfs": "xfs"}[candidate_env["filesystem"]])
        env_path = f"($repart_trial_root){candidate_env['path']}"
        trial = f"""
if [ "$rp_a" = "{tx}-candidate" -a "$rp_b" = "{tx}-candidate" ]; then
    if hashsum --hash sha256 --check (memdisk)/candidate.sha; then
        if search --no-floppy --fs-uuid --set=repart_trial_root {candidate_env['uuid']}; then
            set repart_trial=
            if load_env --file="{env_path}" repart_trial; then
                if [ "$repart_trial" = "{tx}-once" ]; then
                    set repart_trial={tx}-consumed
                    if save_env --file="{env_path}" repart_trial; then
                        set repart_trial=
                        if load_env --file="{env_path}" repart_trial; then
                            if [ "$repart_trial" = "{tx}-consumed" ]; then
                                rp_production
                            fi
                        fi
                    fi
                fi
            fi
        fi
    fi
fi
"""
    if production is None:
        require(approved_bios_first_stage(plan) is not None, "recompile the plan to capture the original BIOS stage")
        modules.append("chain")
        prod = """set root=hd0
        if chainloader (memdisk)/production.mbr; then
            boot
        fi"""
    else:
        uuid, cfg, fs = production
        grub_quote(uuid, r"[a-fA-F0-9-]+", "production filesystem UUID")
        grub_quote(cfg, r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", "production GRUB config path")
        require(fs in {"xfs", "ext4", "vfat"}, "unsupported production boot filesystem")
        modules += ["configfile", {"xfs": "xfs", "ext4": "ext2", "vfat": "fat"}[fs]]
        prod = f"""if search --no-floppy --fs-uuid --set=production {uuid}; then
        set root=$production
        set prefix=($production){cfg.rsplit('/', 1)[0]}
        configfile ($production){cfg}
    fi"""
    if network is not None:
        modules.append("true")
        filename, grub_path = network
        files.append((filename, grub_path))
        search = "true"
        load = f"linux {grub_path}"
    else:
        grub_quote(image_uuid, r"[a-fA-F0-9-]+", "maintenance media UUID")
        modules.append("fat")
        search = f"search --no-floppy --fs-uuid --set=root {image_uuid}"
        files.extend((name, f"{txdir}/{name}") for name in ("vmlinuz", "initramfs.img"))
        load = grub_command(f"{txdir}/vmlinuz", plan)
        finish_load = f"""if initrd {txdir}/initramfs.img; then
                boot
            fi"""
    lines = head + f"""function rp_production {{
    echo 'repart: selecting production'
    {prod}
}}
set rp_a=unreadable
set rp_b=unreadable
set repart_boot=
set repart_checksum=
if load_env --file="{slots[0]}" repart_boot repart_checksum; then
    set rp_a=$repart_boot
    set rp_hash=$repart_checksum
fi
set repart_boot=
set repart_checksum=
if load_env --file="{slots[1]}" repart_boot repart_checksum; then
    if [ -n "$rp_hash" -a "$rp_hash" = "$repart_checksum" ]; then
        set rp_b=$repart_boot
    fi
fi
if [ "$rp_a" = "{tx}-production" -a "$rp_b" = "{tx}-production" ]; then
    if hashsum --hash sha256 --check (memdisk)/production.sha; then
        rp_production
    fi
fi
{trial}echo 'repart: selecting maintenance'
if {search}; then
    if hashsum --hash sha256 --check (memdisk)/checksums; then
        if {load}; then
            {finish_load}
        fi
    fi
fi
if [ "$rp_a" = "{tx}-safe" -a "$rp_b" = "{tx}-safe" ]; then
    if hashsum --hash sha256 --check (memdisk)/safe.sha; then
        rp_production
    fi
fi
echo 'repart: recovery unavailable; inspect media or network and restart'
halt
"""
    return lines, sorted(set(modules)), files


def hash_path(path):
    with path.open("rb") as file:
        return hash_stream(file)[0]


def build_grub(plan, directory, options, production, network, candidate_env=None):
    config, modules, asset_paths = selector(
        plan, production, image_uuid=options.image_uuid, network=network, candidate_env=candidate_env,
    )
    checksums = directory / "checksums"
    checksums.write_text("".join(f"{hash_path(options.images / path)}  {grub}\n" for path, grub in asset_paths),
                         encoding="ascii")
    state_checksums = []
    for state in ("candidate", "production", "safe"):
        filename = f"{state}.sha"
        state_checksums.append(filename)
        checksum = digest(bios_guard_data(plan, state))
        (directory / filename).write_text(f"{checksum}  (hd0){bios_guard_sector(plan)}+1\n", encoding="ascii")
    config_path = directory / "grub.cfg"
    config_path.write_text(config, encoding="ascii")
    script_check = shutil.which("grub2-script-check") or shutil.which("grub-script-check")
    mkimage = shutil.which("grub2-mkimage") or shutil.which("grub-mkimage")
    require(script_check and mkimage, "install your distribution's GRUB image and script-check tools")
    run(script_check, config_path)
    early = directory / "early.cfg"
    early.write_text("normal (memdisk)/grub.cfg\n", encoding="ascii")
    memdisk = directory / "checksums.tar"
    files = [checksums.name, config_path.name, *state_checksums]
    if production is None:
        (directory / "production.mbr").write_bytes(approved_bios_first_stage(plan))
        files.append("production.mbr")
    run("tar", "--format=ustar", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner",
        "-cf", memdisk, "-C", directory, *files)
    output = directory / "selector.bin"
    tool_directory = options.modules or Path("/usr/lib/grub/i386-pc")
    command = [mkimage, "-O", "i386-pc", "-d", tool_directory, "-c", early,
               "-m", memdisk, "-o", output]
    run(*command, *modules)
    return output


def ensure_local_source(plan, options, *, uefi, source_images=None):
    handoff = plan["boot"].get("handoff", {})
    number = handoff.get("image_partition")
    members = resolved_members(plan)
    handoff_disk = members[0][1] if number is not None else None
    loc = local_image_device(options.image_uuid, members, handoff_disk=handoff_disk)
    if number is not None:
        member = handoff.get("image_member", 0)
        require(type(member) is int and 0 <= member < len(members),
                "the approved local recovery image member is invalid")
        image_node = partition_nodes(members[member][1]).get(number)
        require(image_node is not None and loc == image_node,
                "local recovery image device differs from the approved UEFI handoff")
    mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", loc)
    source_images = options.images if source_images is None else Path(source_images)
    require(mountpoint and source_images.resolve() ==
            (Path(mountpoint) / "repart" / plan["transaction"]).resolve(),
            "mount the approved FAT image storage and use its /repart/<transaction> directory")
    names = ("maintenance.efi",) if uefi else ("vmlinuz", "initramfs.img")
    size = sum((options.images / name).stat().st_size for name in names)
    require(size <= LOCAL_IMAGE_LIMIT, "maintenance artifacts exceed the 256 MiB image budget")
    if number is not None:
        require(size + 4 * MIB <= handoff["size"] * plan["before"]["sector"],
                "local maintenance image and EFI metadata exceed the planned temporary ESP capacity")


def verify_local_source_assets(plan, options, private_images, source_images):
    ensure_local_source(plan, options, uefi=plan["boot"]["mode"] == "uefi",
                        source_images=source_images)
    names = ("maintenance.efi",) if plan["boot"]["mode"] == "uefi" else ("vmlinuz", "initramfs.img")
    manifest = json.loads((private_images / "activation.json").read_bytes())
    files = manifest.get("files")
    require(isinstance(files, dict), "verified activation has no local boot-artifact inventory")
    for name in names:
        approved = files.get(name)
        private = private_images / name
        live = Path(source_images) / name
        require(isinstance(approved, dict) and set(approved) == {"bytes", "sha256"},
                f"verified activation has no approved local boot artifact: {name}")
        for label, path in (("private", private), ("mounted FAT", live)):
            try:
                metadata = path.lstat()
            except OSError as exc:
                require(False, f"{label} local boot artifact {name} is unavailable: {exc}")
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                    and metadata.st_size == approved["bytes"] and hash_path(path) == approved["sha256"],
                    f"{label} local boot artifact {name} does not match the approved activation bytes")


def require_enrolled_certificate(path):
    raw = Path("/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f").read_bytes()[4:]
    certificate = subprocess.check_output(["openssl", "x509", "-in", path, "-outform", "DER"])
    x509 = UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
    offset = 0
    while offset < len(raw):
        require(len(raw) - offset >= 28, "firmware signature database has a truncated entry")
        signature, length, header, stride = struct.unpack_from("<16sIII", raw, offset)
        start = offset + 28 + header
        end = offset + length
        require(stride > 16 and start <= end <= len(raw) and (end - start) % stride == 0,
                "firmware signature database has an invalid entry")
        if signature == x509 and any(raw[item + 16:item + stride] == certificate for item in range(start, end, stride)):
            return
        offset = end
    raise ValueError("the selected Secure Boot signing certificate is absent from the firmware db")


def transaction_efi_entries(transaction, output):
    label = f"Repart {transaction}"
    return re.findall(rf"^Boot([0-9A-Fa-f]{{4}})\*?[ \t]+{label}(?:[ \t]|$)", output, re.MULTILINE)


def parse_efi_load_option(raw):
    """Decode an efivarfs Boot#### value and its single GPT selector path."""
    require(len(raw) >= 4 + 6, "EFI load option is truncated")
    variable_attributes, = struct.unpack_from("<I", raw)
    require(variable_attributes == 7, "EFI load option has unexpected efivarfs attributes")
    option = raw[4:]
    attributes, path_length = struct.unpack_from("<IH", option)
    known_attributes = 0x0001 | 0x0002 | 0x0008 | 0x1F00
    require(attributes & 0x0001 and not attributes & ~known_attributes,
            "EFI load option is inactive or has unsupported attributes")
    require((attributes & 0x1F00) in (0, 0x0100),
            "EFI selector load option has an unsupported firmware category")

    description_end = next((offset for offset in range(6, len(option) - 1, 2)
                            if option[offset:offset + 2] == b"\0\0"), None)
    require(description_end is not None, "EFI load option description is unterminated")
    try:
        description = option[6:description_end].decode("utf-16-le", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("EFI load option description is invalid UTF-16") from error
    path_start = description_end + 2
    path_end = path_start + path_length
    require(path_length >= 4 and path_end <= len(option) and path_end == len(option),
            "EFI load option device path length is invalid or has optional data")

    nodes = []
    path_nodes = []
    offset = path_start
    while offset < path_end:
        require(offset + 4 <= path_end, "EFI device path node header is truncated")
        kind, subtype, length = struct.unpack_from("<BBH", option, offset)
        require(length >= 4 and offset + length <= path_end, "EFI device path node length is invalid")
        path_nodes.append((kind, subtype))
        payload = option[offset + 4:offset + length]
        node = {"type": kind, "subtype": subtype}
        if kind == 0x04 and subtype == 0x01:
            require(length == 42, "EFI hard-drive device path node has an invalid length")
            number, start, size = struct.unpack_from("<IQQ", payload)
            signature = UUID(bytes_le=payload[20:36])
            mbr_type, signature_type = payload[36:38]
            require(mbr_type == 2 and signature_type == 2,
                    "EFI selector hard-drive path is not GPT")
            node["partition"] = {"number": number, "start": start, "size": size,
                                 "uuid": str(signature)}
        elif kind == 0x04 and subtype == 0x04:
            require(length > 4 and len(payload) % 2 == 0 and payload.endswith(b"\0\0"),
                    "EFI file-path device node is malformed")
            try:
                node["file_path"] = payload[:-2].decode("utf-16-le", errors="strict")
            except UnicodeDecodeError as error:
                raise ValueError("EFI file-path device node is invalid UTF-16") from error
        elif kind == 0x7F:
            require(subtype == 0xFF and length == 4 and offset + length == path_end,
                    "EFI device path has an invalid or multi-instance end node")
            nodes.append(node)
            offset += length
            break
        nodes.append(node)
        offset += length
    require(offset == path_end and nodes and nodes[-1] == {"type": 0x7F, "subtype": 0xFF},
            "EFI device path is missing its end node")
    partitions = [node["partition"] for node in nodes if "partition" in node]
    file_paths = [node["file_path"] for node in nodes if "file_path" in node]
    require(len(partitions) == 1 and len(file_paths) == 1,
            "EFI selector must have exactly one GPT partition and one file path")
    return {"variable_attributes": variable_attributes, "attributes": attributes,
            "description": description, "partition": partitions[0],
            "file_path": file_paths[0], "path_nodes": path_nodes, "sha256": digest(raw)}


def _efi_load_option(entry, transaction):
    require(isinstance(entry, str) and re.fullmatch(r"[A-Fa-f0-9]{4}", entry),
            "EFI selector entry number is invalid")
    label = f"Repart {transaction}"
    output = capture("efibootmgr", "--verbose")
    line = re.search(rf"^Boot{entry}\*?[ \t]+([^\r\n]+)$", output, re.MULTILINE)
    description = line.group(1) if line else ""
    require(line is not None and line.group(0).startswith(f"Boot{entry}*")
            and (description == label or description.startswith(label + " ")
                 or description.startswith(label + "\t")),
            f"EFI Boot{entry} is missing, inactive, or has the wrong transaction label")
    path = EFI_VARIABLES / f"Boot{entry}-{EFI_GLOBAL_GUID}"
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ValueError(f"EFI Boot{entry} load option is unavailable at {path}: {error}") from error
    option = parse_efi_load_option(raw)
    require(option["description"] == label,
            f"EFI Boot{entry} raw load-option label differs from its firmware listing")
    return option


def _selector_load_option(plan, entry):
    option = _efi_load_option(entry, plan["transaction"])
    require(option["attributes"] == 1,
            f"EFI Boot{entry} selector has unexpected LoadOption attributes")
    require(option["path_nodes"] == [(0x04, 0x01), (0x04, 0x04), (0x7F, 0xFF)],
            f"EFI Boot{entry} selector has an unsupported full device path")
    require(option["file_path"].replace("/", "\\").casefold() == r"\efi\repart\repart.efi",
            f"EFI Boot{entry} loads {option['file_path']!r}, not \\EFI\\repart\\repart.efi")
    return option


def _verify_selector_entry(plan, entry, disk, table, number, expected_uuid=None, expected_digest=None):
    partition = next((item for item in table["partitions"] if item["number"] == number), None)
    require(partition is not None and partition["type"] == ESP_TYPE,
            f"EFI Boot{entry} expected selector partition {number} is not present in the approved GPT")
    expected_uuid = (expected_uuid or partition["uuid"]).lower()
    require(partition["uuid"].lower() == expected_uuid,
            f"EFI Boot{entry} selector partition GUID differs from the approved GPT")
    option = _selector_load_option(plan, entry)
    expected = {"number": number, "start": partition["start"], "size": partition["size"],
                "uuid": expected_uuid}
    require(option["partition"] == expected,
            f"EFI Boot{entry} hard-drive path does not match disk {disk} partition geometry; "
            f"observed {option['partition']}, expected {expected}")
    if expected_digest:
        require(option["sha256"] == expected_digest,
                f"EFI Boot{entry} full device path or attributes changed since installation")
    return option["sha256"]


def _efi_boot_state():
    output = capture("efibootmgr")
    current = re.search(r"^BootCurrent: ([A-Fa-f0-9]{4})$", output, re.MULTILINE)
    next_entry = re.search(r"^BootNext: ([A-Fa-f0-9]{4})$", output, re.MULTILINE)
    require(current is not None, "firmware BootCurrent is unavailable in the maintenance environment")
    return current[1].lower(), next_entry[1].lower() if next_entry else None


def _efi_boot_order():
    output = capture("efibootmgr")
    order = re.search(r"^BootOrder: ([A-Fa-f0-9,]+)$", output, re.MULTILINE)
    require(order is not None, "firmware BootOrder is unavailable while replaying the UEFI handoff")
    return [entry.lower() for entry in order[1].split(",")]


def _require_booted_selector(plan, entry, disk, table, number, expected_uuid, expected_digest,
                             *, fallback_entry=None, expected_boot_next=None):
    current, boot_next = _efi_boot_state()
    if current != entry.lower() or (boot_next is not None and boot_next != expected_boot_next):
        fallback = f"; prior recovery entry Boot{fallback_entry} remains the fallback" if fallback_entry else ""
        raise ValueError(
            f"UEFI handoff proof failed: BootCurrent={current}, expected Boot{entry}; "
            f"BootNext={boot_next or 'absent'}{fallback}. Keep the prior recovery path and inspect "
            "firmware boot selection before explicitly retrying"
        )
    load_hash = _verify_selector_entry(plan, entry, disk, table, number, expected_uuid, expected_digest)
    partition = next(item for item in table["partitions"] if item["number"] == number)
    print(f"repart: firmware BootCurrent verified as Boot{current} on GPT partition {number} "
          f"({expected_uuid}, sectors {partition['start']}+{partition['size']}; "
          f"EFI/repart/repart.efi)", flush=True)
    return load_hash


def _previous_original_selector(install_data):
    entry = install_data.get("handoff_previous_entry") or install_data["entry"]
    load_hash = (install_data.get("handoff_previous_entry_load_option_sha256")
                 or install_data.get("entry_load_option_sha256"))
    return entry, load_hash


def _lower_optional_handoff_value(record, key):
    require(isinstance(record, dict), "the recorded EFI handoff state is invalid")
    value = record.get(key)
    require(value is None or isinstance(value, str),
            f"invalid EFI handoff field {key}: expected a string or null")
    return (value or "").lower()


def _require_original_or_proven_helper(plan, disk, table, install_data):
    """Accept the original only after BootCurrent proves it, or a previously proven helper."""
    current, boot_next = _efi_boot_state()
    previous_entry, previous_digest = _previous_original_selector(install_data)
    original = install_data.get("handoff_final_entry") or previous_entry
    original_digest = (install_data.get("handoff_final_entry_load_option_sha256")
                       if install_data.get("handoff_final_entry") else
                       previous_digest)
    if current == original.lower():
        load_hash = _require_booted_selector(
            plan, original, disk, table, plan["boot"]["esp"], plan["boot"]["partition_uuid"],
            original_digest,
            fallback_entry=install_data.get("handoff_entry"),
        )
        return "original", load_hash

    handoff = plan["boot"]["handoff"]
    helper = install_data.get("handoff_entry")
    if (install_data.get("handoff_final_entry") and current == previous_entry.lower()
            and current != original.lower()):
        old_table = plan["before"]
        _verify_selector_entry(
            plan, current, disk, old_table, plan["boot"]["esp"], plan["boot"]["partition_uuid"],
            previous_digest,
        )
        probe = install_data.get("handoff_probe")
        require(probe is None
                or (probe.get("target") == "temporary" and probe.get("status") == "passed")
                or (probe.get("target") == "original" and probe.get("entry") == original
                    and probe.get("status") in {"pending", "scheduled"}),
                "the old original recovery entry booted without a pending final-ESP proof")
        stale_probe_entry = _lower_optional_handoff_value(probe, "previous_entry") if probe else ""
        require(boot_next is None or boot_next == original.lower() or boot_next == stale_probe_entry,
                f"unrelated EFI BootNext=Boot{boot_next} is pending after the original recovery boot")
        helper_hash = _verify_selector_entry(
            plan, helper, disk, table, handoff["number"], handoff["partition_uuid"],
            install_data.get("handoff_entry_load_option_sha256"),
        )
        return "temporary", helper_hash

    proof = install_data.get("handoff_proofs", {}).get("original")
    if (install_data.get("handoff_final_entry") and current == (helper or "").lower()
            and boot_next is None and proof
            and proof.get("target") == "original" and proof.get("status") == "passed"
            and proof.get("entry") == original
            and proof.get("load_option_sha256") == original_digest):
        helper_partition = next((item for item in table["partitions"]
                                 if item["number"] == handoff["number"]), None)
        require(helper_partition is not None
                and helper_partition["start"] == handoff["start"]
                and helper_partition["size"] == handoff["size"]
                and helper_partition["uuid"].lower() == handoff["partition_uuid"].lower(),
                "BootCurrent names the temporary selector but its GPT partition is no longer available")
        original_hash = _verify_selector_entry(
            plan, original, disk, table, plan["boot"]["esp"], plan["boot"]["partition_uuid"],
            original_digest,
        )
        require(original_hash == proof["load_option_sha256"],
                "the previously proven original EFI LoadOption changed during recovery")
        helper_hash = _require_booted_selector(
            plan, helper, disk, table, handoff["number"],
            handoff["partition_uuid"], install_data.get("handoff_entry_load_option_sha256"),
            fallback_entry=original,
        )
        return "temporary", helper_hash

    if install_data.get("handoff_final_entry") and current == (helper or "").lower():
        probe = install_data.get("handoff_probe")
        require(probe is None
                or (probe.get("target") == "temporary" and probe.get("status") == "passed")
                or (probe.get("target") == "original" and probe.get("entry") == original
                    and probe.get("status") in {"pending", "scheduled"}),
                "the helper is active without a pending final-ESP proof")
        stale_probe_entry = _lower_optional_handoff_value(probe, "previous_entry") if probe else ""
        require(boot_next is None or boot_next == original.lower() or boot_next == stale_probe_entry,
                f"unrelated EFI BootNext=Boot{boot_next} is pending while the helper is active")
        helper_hash = _require_booted_selector(
            plan, helper, disk, table, handoff["number"],
            handoff["partition_uuid"], install_data.get("handoff_entry_load_option_sha256"),
            fallback_entry=helper, expected_boot_next=boot_next,
        )
        return "temporary", helper_hash

    _require_booted_selector(
        plan, original, disk, table, plan["boot"]["esp"], plan["boot"]["partition_uuid"],
        original_digest, fallback_entry=helper,
    )
    raise AssertionError("unreachable")


def _require_proven_temporary_path(plan, disk, table, install_data):
    """Verify the helper now, or verify its durable proof after a fallback reboot."""
    handoff = plan["boot"]["handoff"]
    helper = install_data["handoff_entry"]
    original, original_hash = _previous_original_selector(install_data)
    current, boot_next = _efi_boot_state()
    proof = install_data.get("handoff_proofs", {}).get("temporary")
    if current == helper.lower():
        require(boot_next is None,
                f"UEFI helper proof was booted but BootNext={boot_next} remains pending")
        helper_hash = _require_booted_selector(
            plan, helper, disk, table, handoff["number"], handoff["partition_uuid"],
            install_data.get("handoff_entry_load_option_sha256"), fallback_entry=original,
        )
        return "temporary", helper_hash

    if (current == original.lower() and boot_next is None and proof
            and proof.get("status") == "passed" and proof.get("entry") == helper
            and proof.get("load_option_sha256") == install_data.get("handoff_entry_load_option_sha256")):
        order = _efi_boot_order()
        require(order == [original.lower()],
                f"EFI BootNext helper proof was already committed but firmware returned to Boot{current}; "
                "hold the transaction and inspect the recovery entry before proceeding")
        helper_hash = _verify_selector_entry(
            plan, helper, disk, table, handoff["number"], handoff["partition_uuid"],
            install_data.get("handoff_entry_load_option_sha256"),
        )
        _require_booted_selector(
            plan, original, disk, table, plan["boot"]["esp"],
            plan["boot"]["partition_uuid"], original_hash,
            fallback_entry=helper,
        )
        return "original", helper_hash

    _require_booted_selector(
        plan, helper, disk, table, handoff["number"], handoff["partition_uuid"],
        install_data.get("handoff_entry_load_option_sha256"), fallback_entry=original,
    )
    raise AssertionError("unreachable")


def _persist_handoff_proof(plan, journal, install_data, target, entry, load_hash):
    probe = install_data.get("handoff_probe")
    require(probe is None or probe.get("target") == target,
            "UEFI handoff proof receipt targets a different recovery entry")
    if probe and probe.get("status") == "passed":
        require(probe.get("entry") == entry and probe.get("load_option_sha256") == load_hash,
                "UEFI handoff proof receipt differs from the active selector")
        return
    install_data["handoff_probe"] = {
        "target": target,
        "status": "passed",
        "entry": entry,
        "load_option_sha256": load_hash,
    }
    proofs = install_data.setdefault("handoff_proofs", {})
    proofs[target] = install_data["handoff_probe"].copy()
    _write_install_records(plan, journal, install_data)


def _original_handoff_attempts(probe):
    attempts = probe.get("attempts")
    if attempts is None:
        # Older pending records may already have armed BootNext before interruption.
        attempts = 1 if probe.get("status") in {"pending", "scheduled"} else 0
    require(type(attempts) is int and 0 <= attempts <= MAX_ORIGINAL_HANDOFF_ATTEMPTS,
            "the durable original-ESP proof attempt count is invalid; keep the recovery path")
    return attempts


def _schedule_handoff_probe(plan, journal, install_data, *, target, entry, fallback_order):
    existing = install_data.get("handoff_probe")
    require(existing is None or isinstance(existing, dict),
            "UEFI handoff proof state is invalid; keep the currently bootable recovery path")
    if target == "original":
        _lower_optional_handoff_value(install_data, "handoff_previous_entry")
        if existing is not None:
            _lower_optional_handoff_value(existing, "previous_entry")
            _lower_optional_handoff_value(existing, "previous_fallback_order")
    same_probe = (existing is not None and existing.get("target") == target
                  and existing.get("entry") == entry
                  and existing.get("fallback_order") == fallback_order
                  and existing.get("status") in {"pending", "scheduled"})
    retry_proven_original = (
        target == "original" and existing is not None
        and existing.get("target") == "original" and existing.get("status") == "passed"
        and existing.get("entry") == entry
        and existing.get("load_option_sha256") == install_data.get("handoff_final_entry_load_option_sha256")
        and install_data.get("handoff_proofs", {}).get("original") == existing
    )
    new_probe = (existing is None or (target == "original" and existing.get("target") == "temporary"
                                      and existing.get("status") == "passed")
                 or (target == "original" and existing.get("target") == "original"
                     and existing.get("status") == "pending"
                     and existing.get("entry") == install_data.get("entry")
                     and entry == install_data.get("handoff_final_entry"))
                 or retry_proven_original)
    require(same_probe or new_probe,
            "UEFI handoff proof state is inconsistent; keep the currently bootable recovery path")
    if retry_proven_original:
        current, boot_next = _efi_boot_state()
        require(fallback_order.lower() == _lower_optional_handoff_value(install_data, "handoff_entry")
                and current == fallback_order.lower() and boot_next is None,
                "a passed original proof can only be retried from the active helper with BootNext absent")
    if new_probe:
        install_data["handoff_probe"] = {
            "target": target,
            "status": "pending",
            "entry": entry,
            "fallback_order": fallback_order,
        }
        if target == "original":
            attempts = 0
            if (existing is not None and existing.get("target") == "original"
                    and existing.get("status") in {"pending", "scheduled"}):
                attempts = _original_handoff_attempts(existing)
            install_data["handoff_probe"]["attempts"] = attempts
        _write_install_records(plan, journal, install_data)
    current, boot_next = _efi_boot_state()
    probe = install_data.get("handoff_probe", {})
    probe_previous_entry = (_lower_optional_handoff_value(probe, "previous_entry")
                            if target == "original" else "")
    probe_previous_fallback_order = (_lower_optional_handoff_value(probe, "previous_fallback_order")
                                     if target == "original" else "")
    stale_original_probe = (target == "original" and boot_next is not None
                            and boot_next in {
                                install_data.get("entry", "").lower(),
                                probe_previous_entry,
                            }
                            and entry.lower() == (install_data.get("handoff_final_entry") or "").lower())
    require(boot_next is None or boot_next == entry.lower() or stale_original_probe,
            f"unrelated EFI BootNext=Boot{boot_next} is pending; current recovery is Boot{current}")
    safe_fallbacks = set(fallback_order.lower().split(","))
    if target == "original":
        # The caller has verified this selector before scheduling the proof.
        # When no separate previous entry was recorded, it is the staged entry.
        previous_entry, _ = _previous_original_selector(install_data)
        safe_fallbacks.update({
            _lower_optional_handoff_value(install_data, "handoff_previous_entry"),
            probe_previous_entry,
            probe_previous_fallback_order,
            previous_entry.lower(),
        })
        safe_fallbacks.discard("")
        require(current in safe_fallbacks,
                f"BootCurrent=Boot{current} is not an approved recovery fallback for "
                f"the original EFI proof")
    set_efi_variable("--bootorder", "BootOrder", fallback_order)
    require(_efi_boot_order() == fallback_order.lower().split(","),
            "firmware did not retain the protected EFI recovery fallback order")
    current, boot_next = _efi_boot_state()
    stale_original_probe = (target == "original" and boot_next is not None
                            and boot_next in {
                                install_data.get("entry", "").lower(),
                                probe_previous_entry,
                            }
                            and entry.lower() == (install_data.get("handoff_final_entry") or "").lower())
    if target == "original":
        probe = install_data["handoff_probe"]
        require(current in safe_fallbacks,
                f"BootCurrent=Boot{current} is not an approved recovery fallback for "
                f"the original EFI proof")
        attempts = _original_handoff_attempts(probe)
        require(probe["status"] != "scheduled" or attempts > 0,
                "a scheduled original-ESP proof has no recorded attempt; keep the recovery path")

        if boot_next != entry.lower():
            scheduled_retry = probe["status"] == "scheduled"
            if scheduled_retry:
                require(attempts < MAX_ORIGINAL_HANDOFF_ATTEMPTS,
                        f"the original EFI selector failed BootCurrent proof after "
                        f"{attempts} attempts; an approved recovery entry remains active for inspection")
            else:
                require(probe["status"] == "pending" or stale_original_probe,
                        f"EFI proof BootNext=Boot{entry} was consumed without BootCurrent proof; "
                        f"BootCurrent=Boot{current} remains on recovery")
                require(attempts < MAX_ORIGINAL_HANDOFF_ATTEMPTS,
                        "the original EFI selector proof retry limit is exhausted")

            # Persist the bounded attempt before requesting another firmware boot.
            probe["attempts"] = attempts + 1
            probe["status"] = "scheduled"
            _write_install_records(plan, journal, install_data)
            set_efi_variable("--bootnext", "BootNext", entry)
            current, boot_next = _efi_boot_state()
        elif probe["status"] != "scheduled" or attempts == 0:
            # Migrate old in-flight records and account for a BootNext that was
            # written before the previous maintenance boot persisted its receipt.
            probe["attempts"] = max(1, attempts)
            probe["status"] = "scheduled"
            _write_install_records(plan, journal, install_data)
    elif boot_next != entry.lower():
        require(install_data["handoff_probe"]["status"] == "pending" or stale_original_probe,
                f"EFI proof BootNext=Boot{entry} was consumed without BootCurrent proof; "
                f"BootCurrent=Boot{current} remains on recovery. Inspect firmware and explicitly retry")
        if stale_original_probe:
            install_data["handoff_probe"]["status"] = "pending"
            _write_install_records(plan, journal, install_data)
        set_efi_variable("--bootnext", "BootNext", entry)
        current, boot_next = _efi_boot_state()
        if install_data["handoff_probe"]["status"] != "scheduled":
            install_data["handoff_probe"]["status"] = "scheduled"
            _write_install_records(plan, journal, install_data)
    require(boot_next == entry.lower(),
            f"firmware did not retain BootNext=Boot{entry}; current recovery is Boot{current}")
    print(f"repart: UEFI {target} proof scheduled through Boot{entry}; "
          f"BootOrder fallback remains {fallback_order}; reboot required", flush=True)


def remove_efi_entry(transaction, entry):
    entries = transaction_efi_entries(transaction, capture("efibootmgr", "--verbose"))
    if not entries:
        return
    require(entry in entries, "the requested EFI boot option is not owned by this transaction")
    run("efibootmgr", "--bootnum", entry, "--delete-bootnum")
    require(entry not in transaction_efi_entries(transaction, capture("efibootmgr", "--verbose")),
            "EFI variable removal did not persist")


def resolve_efi_order(boot):
    order = bind_efi_boot_options(boot, efi_entry_digests())
    return order[boot["original"]], ",".join(dict.fromkeys(order.values()))


def original_efi_order(boot):
    return resolve_efi_order(boot)[1]


def merge_efi_orders(*orders):
    return ",".join(dict.fromkeys(entry for order in orders for entry in order.split(",") if entry))


def require_efi_handoff(plan):
    output = capture("efibootmgr")
    active = re.search(r"^BootOrder: ([0-9A-Fa-f,]+)$", output, re.MULTILINE)
    require(active, "the firmware BootOrder is unavailable")
    order = active[1].split(",")
    original = original_efi_order(plan["boot"]).split(",")
    require([entry for entry in order if entry in original] == original,
            "the original EFI entries are out of order")
    recovery_entries = {entry.upper() for entry in transaction_efi_entries(plan["transaction"], output)}
    pending = re.search(r"^BootNext: ([0-9A-Fa-f]{4})$", output, re.MULTILINE)
    require(not recovery_entries.intersection(entry.upper() for entry in order)
            and (not pending or pending[1].upper() not in recovery_entries),
            "the firmware still selects the transaction's recovery entry")


def fence_services(plan, *, udev_rules_sha256=None):
    claim_targets(plan, create=True)
    from production import install

    install(plan, expected_udev_rules_sha256=udev_rules_sha256)


def claim_targets(plan, *, create=False, release=False, directory=Path("/var/lib/repart/claims")):
    data = json_bytes({"transaction": plan["transaction"], "plan": digest(json_bytes(plan))})
    paths = [directory / digest(member["before"]["id"].encode()) for member in target_members(plan)]
    owned = []
    for path in paths:
        if path.exists() or path.is_symlink():
            if path.is_file() and not path.is_symlink() and path.read_bytes() == data:
                owned.append(path)
            else:
                require(release, f"a selected disk is already claimed by another transaction ({path.name})")
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        for path in paths:
            if not path.exists():
                durable_file(path, data)
        _fsync_directory(directory)
        _fsync_directory(directory.parent)
        _fsync_directory(directory.parent.parent)
    if release and directory.is_dir():
        for path in owned:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        _fsync_directory(directory)


def _fsync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def network_asset(plan, images, filename):
    manifest = json.loads((images / "ipxe-build.json").read_bytes())
    artifact = images / filename
    require(manifest.get("version") == 1 and manifest.get("plan_sha256") == digest(json_bytes(plan))
            and manifest.get("boot_mode") == plan["boot"]["mode"]
            and manifest.get("https_url") == plan["recovery"]["url"].rstrip("/")
            and Path(manifest.get("build_target", "")).stem == plan["recovery"]["driver"],
            "iPXE build does not match the approved driver, plan or endpoint")
    require(manifest["artifacts"][filename] == {"bytes": artifact.stat().st_size, "sha256": hash_path(artifact)},
            "iPXE bytes differ from the build manifest")
    return artifact


def uefi_asset(plan, images):
    if plan["recovery"]["source"] == "https":
        return "ipxe", network_asset(plan, images, "ipxe.efi")
    return "local", images / "maintenance.efi"


def bios_network_payload(plan, images, *, separate=False):
    if plan["recovery"]["source"] == "local":
        return None, b"", None, False
    loader = network_asset(plan, images, "ipxe.lkrn")
    payload = loader.read_bytes()
    require(len(payload) % SECTOR == 0,
            "pad ipxe.lkrn to a 512-byte boundary with build-net before installation")
    count = len(payload) // SECTOR
    require(count > 0, "iPXE recovery loader is empty")
    if not separate:
        start = bios_guard_sector(plan) - count
        separate = start <= plan["boot"]["reserve_start"]
    if separate:
        start = plan["boot"].get("loader_start")
        capacity = plan["boot"].get("loader_size")
        require(type(start) is int and type(capacity) is int and count <= capacity,
                "the approved separate BIOS loader extent is too small for iPXE")
    else:
        require(start > plan["boot"]["reserve_start"], "iPXE does not fit the approved BIOS recovery range")
    return ("ipxe.lkrn", f"(hd0){start}+{count}"), payload, start, separate


def bios_artifact_record(plan, images, image, *, loader_start=None, trial_env=None):
    names = ("vmlinuz", "initramfs.img") if plan["recovery"]["source"] == "local" else ("ipxe.lkrn",)
    record = {"version": 2 if trial_env is not None else 1, "plan": digest(json_bytes(plan)),
              "core": {"bytes": len(image), "sha256": digest(image)},
              "inputs": {name: hash_path(images / name) for name in names}}
    if trial_env is not None:
        record["trial_env"] = validate_bios_trial_environment(plan, trial_env)
    if loader_start is not None:
        require(loader_start == plan["boot"].get("loader_start"),
                "BIOS loader start differs from the approved plan")
        record["loader_start"] = loader_start
    return record


def require_bios_size(plan, core_bytes, payload_bytes, *, loader_start=None):
    padded_bytes = ((core_bytes + SECTOR - 1) // SECTOR) * SECTOR
    available = (bios_guard_sector(plan) - plan["boot"]["reserve_start"]) * SECTOR
    separate = loader_start is not None
    required = padded_bytes + (0 if separate else payload_bytes)
    require(SECTOR < core_bytes <= BIOS_LIMIT and required <= available,
            f"the BIOS core and loader need {required} bytes, "
            f"with {available} bytes available and a {BIOS_LIMIT}-byte GRUB core limit")
    if separate:
        _, payload_capacity = plan["boot"].get("loader_start"), plan["boot"].get("loader_size")
        require(loader_start == plan["boot"].get("loader_start")
                and type(payload_capacity) is int and payload_bytes <= payload_capacity * SECTOR,
                "iPXE does not fit the separately approved BIOS loader extent")


def compile_bios_selector(plan, options, production, directory, *, candidate_env=None):
    network, payload, payload_start, separate = bios_network_payload(plan, options.images)
    core = build_grub(plan, directory, options, production, network, candidate_env).read_bytes()
    padded_core = ((len(core) + SECTOR - 1) // SECTOR) * SECTOR
    available = (bios_guard_sector(plan) - plan["boot"]["reserve_start"]) * SECTOR
    if payload and not separate and padded_core + len(payload) > available:
        network, payload, payload_start, separate = bios_network_payload(
            plan, options.images, separate=True,
        )
        core = build_grub(plan, directory, options, production, network, candidate_env).read_bytes()
    loader_start = payload_start if separate else None
    require_bios_size(plan, len(core), len(payload), loader_start=loader_start)
    return core, payload, payload_start, loader_start


def build_bios(plan, options):
    require(plan["boot"]["mode"] == "bios", "a BIOS plan is required to build the GRUB selector")
    require(approved_bios_first_stage(plan) is not None, "recompile the BIOS plan to capture the original first stage")
    disk = disk_path(plan["target"])
    production = bios_production_spec(
        disk,
        getattr(options, "production_partition", None),
        getattr(options, "production_config", None),
        plan=plan,
    )
    trial_env = bios_trial_environment(plan, production)
    require_bios_trial_file_absent(plan, disk, trial_env)
    options.image_uuid = plan["recovery"].get("uuid")
    with tempfile.TemporaryDirectory(prefix="repart-grub-build-") as directory:
        core, payload, _, loader_start = compile_bios_selector(
            plan, options, None, Path(directory), candidate_env=trial_env,
        )
        if loader_start is not None:
            print(f"repart: BIOS selector uses separate iPXE extent at sector {loader_start}")
        durable_file(options.images / "bios-selector.bin", core)
        durable_file(options.images / "bios-selector.json",
                     json_bytes(bios_artifact_record(
                         plan, options.images, core, loader_start=loader_start, trial_env=trial_env,
                     )))
    print(f"repart: built BIOS selector ({len(core)} core bytes, {len(payload)} network bytes)")


def build_uefi(plan, options):
    require(plan["boot"]["mode"] == "uefi", "a UEFI plan is required to build the EFI selector")
    require(bool(options.sign_key) == bool(options.sign_cert), "provide both signing key and certificate")
    source, asset = uefi_asset(plan, options.images)
    target = options.images / "selector.efi"
    checksum = hash_path(asset)
    saved_entries = plan["boot"].get("entry_digests", {})
    require(plan["boot"].get("original") in saved_entries,
            "the approved UEFI plan is missing the original production EFI option identity")
    boot_digests = ",".join(
        f"{number}:{saved_entries[number]}" for number in plan["boot"]["order"].split(",")
        if number in saved_entries
    )
    with tempfile.TemporaryDirectory(prefix="repart-efi-") as work:
        output = Path(work) / "selector.efi"
        run("bash", Path(__file__).with_name("build-efi.sh"), "--transaction", plan["transaction"],
            "--source", source, "--sha256", checksum, "--boot-order", plan["boot"]["order"],
            "--original-entry", plan["boot"]["original"], "--boot-digests", boot_digests,
            "--output", output)
        if options.sign_key:
            signed = Path(work) / "signed.efi"
            run("sbsign", "--key", options.sign_key, "--cert", options.sign_cert, "--output", signed, output)
            output = signed
        durable_file(target, output.read_bytes())
    manifest = {"version": 1, "plan_sha256": digest(json_bytes(plan)), "asset": asset.name,
                "asset_sha256": checksum, "selector_sha256": hash_path(target), "bytes": target.stat().st_size}
    durable_file(options.images / "selector-manifest.json", json_bytes(manifest))
    print(f"repart: EFI selector built at {target} ({manifest['bytes']} bytes)")


def install_uefi(plan, disk, options, *, source_images=None, udev_rules_sha256=None):
    require(Path("/sys/firmware/efi/efivars").is_dir(), "run the EFI installer from UEFI-booted production")
    secure = firmware_secure_boot()
    if secure:
        require(options.sign_cert, "provide the certificate used to sign the EFI bundle")
        require_enrolled_certificate(options.sign_cert)
    elif secure is None:
        print("repart: firmware has no SecureBoot variable; the selector will pin the recovery image by SHA-256")
    boot = plan["boot"]
    selector_disk, number, esp = selector_esp(plan, disk)
    mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", esp)
    require(mountpoint, "mount the selected ESP before installing the EFI selector")
    firmware = Path(mountpoint) / EFI_DIRECTORY
    current_order, previous = efi_order(allow_pending=True)
    old_order = boot["order"]
    selector_table = geometry(selector_disk)
    selector_partition = next(item for item in selector_table["partitions"] if item["number"] == number)
    require(selector_partition["type"] == ESP_TYPE
            and selector_partition["uuid"].lower() == boot["partition_uuid"].lower(),
            "selected EFI recovery partition differs from the approved GPT identity")
    require(previous == boot["original"], "running EFI production entry changed after planning")
    expected_original = boot.get("entry_digests", {}).get(previous)
    require(expected_original and efi_entry_digests().get(previous) == expected_original,
            "the EFI production entry changed after planning; compile and approve a new plan")
    source, asset = uefi_asset(plan, options.images)
    image = options.images / "selector.efi"
    manifest = json.loads((options.images / "selector-manifest.json").read_bytes())
    require(manifest == {"version": 1, "plan_sha256": digest(json_bytes(plan)), "asset": asset.name,
                         "asset_sha256": hash_path(asset), "selector_sha256": hash_path(image),
                         "bytes": image.stat().st_size}, "EFI bundle differs from the approved build")
    if options.image_uuid:
        ensure_local_source(plan, options, uefi=True, source_images=source_images)
    if options.sign_cert:
        for executable in (image, asset):
            run("sbverify", "--cert", options.sign_cert, executable)
    assets = [(image, firmware / "repart.efi", manifest["selector_sha256"])]
    if source == "ipxe":
        assets.append((asset, firmware / asset.name, manifest["asset_sha256"]))
    size = sum(source_path.stat().st_size for source_path, _, _ in assets)
    install_record = firmware / "install.json"
    install_data = {"version": 1, "plan": digest(json_bytes(plan)), "entry": None, "order": old_order,
                    "original": previous, "transaction": plan["transaction"],
                    "entry_load_option_sha256": None,
                    "selector_sha256": manifest["selector_sha256"],
                    "asset": asset.name if source == "ipxe" else None,
                    "asset_sha256": manifest["asset_sha256"] if source == "ipxe" else None}
    if boot.get("handoff"):
        install_data.update({
            "partition_uuid": boot["partition_uuid"],
            "handoff_entry": None,
            "handoff_entry_load_option_sha256": None,
            "handoff_final_entry": None,
            "handoff_final_entry_load_option_sha256": None,
            "handoff_previous_entry": None,
            "handoff_previous_entry_load_option_sha256": None,
            "handoff_stage": "original",
            "handoff_probe": None,
            "handoff_proofs": {},
        })
        if boot["handoff"].get("image_partition") is not None:
            install_data["local_image_sha256"] = manifest["asset_sha256"]
    if install_record.is_file():
        old = json.loads(install_record.read_bytes())
        comparable = {**old, "entry": None, "entry_load_option_sha256": None}
        defaults = {key: install_data[key] for key in (
            "entry_load_option_sha256", "selector_sha256", "asset", "asset_sha256",
        )}
        if boot.get("handoff"):
            defaults.update({key: install_data[key] for key in (
                "handoff_entry", "handoff_entry_load_option_sha256", "handoff_stage",
                "handoff_final_entry", "handoff_final_entry_load_option_sha256",
                "handoff_previous_entry", "handoff_previous_entry_load_option_sha256",
                "handoff_probe", "handoff_proofs",
            )})
        for key, value in defaults.items():
            comparable.setdefault(key, value)
        if boot.get("handoff"):
            comparable.update(handoff_entry=None, handoff_entry_load_option_sha256=None,
                              handoff_final_entry=None, handoff_final_entry_load_option_sha256=None,
                              handoff_previous_entry=None,
                              handoff_previous_entry_load_option_sha256=None,
                              handoff_probe=None, handoff_proofs={})
        require(comparable == install_data,
                "the selector ESP belongs to another transaction")
        migrated_record = any(key not in old for key in defaults)
        install_data = old
        for key, value in defaults.items():
            install_data.setdefault(key, value)
    else:
        migrated_record = False
        require(not firmware.exists() or not any(firmware.iterdir()), "EFI/repart contains an unknown stage")
    entry = install_data["entry"]
    pending = [line for line in capture("efibootmgr").splitlines() if line.startswith("BootNext:")]
    require(not pending or (entry and pending == [f"BootNext: {entry}"]),
            "an unrelated EFI BootNext request must be completed first")
    require(current_order == old_order or (entry and current_order == f"{entry},{old_order}"),
            "EFI production boot order changed after planning")
    if entry and current_order == f"{entry},{old_order}":
        require(Journal(plan, disk).latest()["phase"] == "scheduled"
                and all(destination.is_file() and hash_path(destination) == checksum
                        for _, destination, checksum in assets),
                "the installed EFI recovery files or transaction state have changed")
        load_option_hash = _verify_selector_entry(
            plan, entry, selector_disk, selector_table, number, boot["partition_uuid"],
            install_data["entry_load_option_sha256"],
        )
        if install_data["entry_load_option_sha256"] is None or migrated_record:
            install_data["entry_load_option_sha256"] = load_option_hash
            durable_file(install_record, json_bytes(install_data))
            _sync_filesystem(firmware)
        set_efi_variable("--bootnext", "BootNext", entry)
        print(f"repart: EFI selector is already installed and scheduled (Boot{entry})")
        return
    state_bytes = 32 * 1024
    require(size + state_bytes <= EFI_LIMIT,
            f"EFI selector, loader and state need {size + state_bytes} bytes, exceeding the 2 MiB package budget")
    unstaged = [(source_path, destination) for source_path, destination, checksum in assets
                if not destination.is_file() or hash_path(destination) != checksum]
    required = sum(source_path.stat().st_size for source_path, _ in unstaged) + state_bytes
    available = shutil.disk_usage(mountpoint).free
    require(required <= available,
            f"EFI staging needs {required} bytes of free ESP space, but {available} bytes are available")
    firmware.mkdir(mode=0o700, parents=True, exist_ok=True)
    durable_file(install_record, json_bytes(install_data))
    for source_path, destination in unstaged:
        durable_file(destination, source_path.read_bytes())
    Journal(plan, disk).persist("scheduled", initial=True)
    require(all(hash_path(destination) == checksum for _, destination, checksum in assets),
            "EFI selector or network loader readback differs from the staged build")
    label = f"Repart {plan['transaction']}"
    entry = _ensure_selector_entry(plan, selector_disk, number,
                                   plan["boot"].get("partition_uuid"), selector_table)
    require(not install_data["entry"] or entry == install_data["entry"],
            "the transaction EFI selector entry changed during installation")
    install_data["entry"] = entry
    install_data["entry_load_option_sha256"] = _verify_selector_entry(
        plan, entry, selector_disk, selector_table, number, boot["partition_uuid"],
        install_data["entry_load_option_sha256"],
    )
    durable_file(install_record, json_bytes(install_data))
    _sync_filesystem(firmware)
    fence_services(plan, udev_rules_sha256=udev_rules_sha256)
    order = f"{entry},{old_order}"
    set_efi_variable("--bootorder", "BootOrder", order)
    set_efi_variable("--bootnext", "BootNext", entry)
    print(f"repart: EFI selector installed ({size} bytes, Boot{entry})")


def _ensure_selector_entry(plan, disk, number, partition_uuid, table, *, other_entries=()):
    ignored_entries = {str(entry).lower() for entry in other_entries}

    def matching_entries():
        entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
        return [entry for entry in entries if entry.lower() not in ignored_entries]

    entries = matching_entries()
    require(len(entries) <= 1, "multiple transaction EFI entries reference selector ESPs")
    if entries:
        _verify_selector_entry(plan, entries[0], disk, table, number, partition_uuid)
        return entries[0]
    run("efibootmgr", "--create-only", "--disk", disk, "--part", number,
        "--label", f"Repart {plan['transaction']}", "--loader", r"\EFI\repart\repart.efi")
    entries = matching_entries()
    require(len(entries) == 1, "could not identify the selector EFI entry after creation")
    _verify_selector_entry(plan, entries[0], disk, table, number, partition_uuid)
    return entries[0]


def _ensure_final_selector_entry(plan, disk, journal, install_data, table):
    """Create or recover the selector entry bound to the reconstructed ESP geometry."""
    disk = Path(disk)
    handoff = plan["boot"]["handoff"]
    from repart import _handoff_install_table

    original_number = plan["boot"]["esp"]
    original_uuid = plan["boot"]["partition_uuid"]
    original = next((item for item in table["partitions"]
                     if item["number"] == original_number), None)
    require(original is not None and original["type"] == ESP_TYPE
            and original.get("uuid", "").lower() == original_uuid.lower(),
            "the reconstructed ESP does not match its approved final partition identity")
    original_node = partition_nodes(disk).get(original_number)
    require(original_node and signatures(original_node).get("UUID") == plan["boot"]["uuid"],
            "the reconstructed ESP filesystem identity changed before selector proof")
    with contextlib.ExitStack() as stack:
        mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", original_node)
        root = Path(mountpoint) if mountpoint else stack.enter_context(
            mounted(original_node, "vfat", "ro,nodev,nosuid,noexec"))
        _verify_selector_files(root / EFI_DIRECTORY, install_data)

    previous_entry = install_data.get("handoff_previous_entry") or install_data["entry"]
    previous_hash = (install_data.get("handoff_previous_entry_load_option_sha256")
                     or install_data.get("entry_load_option_sha256"))
    helper_entry = install_data.get("handoff_entry")
    if helper_entry is None:
        proof = install_data.get("handoff_proofs", {}).get("original")
        require(proof and proof.get("status") == "passed",
                "the temporary recovery EFI entry disappeared before the final ESP was boot-proven")
        final_entry = install_data.get("handoff_final_entry") or proof.get("entry")
        final_hash = (install_data.get("handoff_final_entry_load_option_sha256")
                      or proof.get("load_option_sha256"))
        require(final_entry == proof.get("entry"),
                "the final ESP proof names a different EFI recovery entry")
        observed_hash = _verify_selector_entry(
            plan, final_entry, disk, table, original_number, original_uuid, final_hash,
        )
        require(observed_hash == proof.get("load_option_sha256"),
                "the final ESP selector differs from its durable firmware boot proof")
        if (install_data.get("handoff_final_entry") != final_entry
                or install_data.get("handoff_final_entry_load_option_sha256") != observed_hash):
            install_data["handoff_final_entry"] = final_entry
            install_data["handoff_final_entry_load_option_sha256"] = observed_hash
            _write_install_records(plan, journal, install_data)
        return final_entry, observed_hash
    helper_table = _handoff_install_table(plan)
    helper_number = handoff["number"]
    helper_uuid = handoff["partition_uuid"]
    helper_partition = next((item for item in helper_table["partitions"]
                             if item["number"] == helper_number), None)
    require(helper_partition is not None and helper_partition["type"] == ESP_TYPE
            and helper_partition["start"] == handoff["start"]
            and helper_partition["size"] == handoff["size"]
            and helper_partition["uuid"].lower() == helper_uuid.lower(),
            "the helper ESP differs from its approved install geometry")
    require(helper_entry is not None,
            "the temporary recovery EFI entry is unavailable before final-path proof")
    entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    options = {entry: _efi_load_option(entry, plan["transaction"]) for entry in entries}
    for entry, option in options.items():
        require(option["attributes"] == 1
                and option["path_nodes"] == [(0x04, 0x01), (0x04, 0x04), (0x7F, 0xFF)]
                and option["file_path"].replace("/", "\\").casefold() == r"\efi\repart\repart.efi",
                f"transaction EFI Boot{entry} has an unsupported selector LoadOption")

    final_entry = install_data.get("handoff_final_entry")
    final_hash = install_data.get("handoff_final_entry_load_option_sha256")
    recorded_final_entry = final_entry
    previous_record_changed = False
    previous_table = plan["before"]
    previous_partition = next((item for item in previous_table["partitions"]
                               if item["number"] == original_number), None)
    require(previous_partition is not None and previous_partition["type"] == ESP_TYPE
            and previous_partition.get("uuid", "").lower() == original_uuid.lower(),
            "the original ESP geometry is missing from the approved source GPT")
    previous_target = {"number": original_number, "start": previous_partition["start"],
                       "size": previous_partition["size"], "uuid": original_uuid.lower()}
    final_target = {"number": original_number, "start": original["start"],
                    "size": original["size"], "uuid": original_uuid.lower()}
    same_geometry = previous_target == final_target
    if previous_hash is None:
        require(not final_entry,
                "the recorded previous selector digest is missing during final ESP handoff")
    previous_found = False
    helper_found = False
    final_candidates = []
    for entry, option in options.items():
        target = option["partition"]
        if same_geometry and target == final_target:
            require(not previous_found and (previous_hash is None or option["sha256"] == previous_hash),
                    f"EFI Boot{entry} ambiguously replaces the original selector on an unchanged ESP")
            if entry.lower() != previous_entry.lower():
                previous_entry = entry
                install_data["handoff_previous_entry"] = entry
                install_data["handoff_previous_entry_load_option_sha256"] = option["sha256"]
                previous_record_changed = True
            if previous_hash is None:
                previous_hash = option["sha256"]
                install_data["entry_load_option_sha256"] = previous_hash
            previous_found = True
            final_candidates.append((entry, option["sha256"]))
        elif target == previous_target:
            require(not previous_found and (previous_hash is None or option["sha256"] == previous_hash),
                    f"EFI Boot{entry} conflicts with the recorded previous original selector")
            if entry.lower() != previous_entry.lower():
                previous_entry = entry
                install_data["handoff_previous_entry"] = entry
                install_data["handoff_previous_entry_load_option_sha256"] = option["sha256"]
                previous_record_changed = True
            if previous_hash is None:
                previous_hash = option["sha256"]
                install_data["entry_load_option_sha256"] = previous_hash
            previous_found = True
        elif target == {"number": helper_number, "start": helper_partition["start"],
                        "size": helper_partition["size"], "uuid": helper_uuid.lower()}:
            require(not helper_found
                    and option["sha256"] == install_data.get("handoff_entry_load_option_sha256"),
                    f"EFI Boot{entry} conflicts with the recorded temporary recovery selector")
            if entry.lower() != helper_entry.lower():
                install_data["handoff_entry"] = entry
                helper_entry = entry
                probe = install_data.get("handoff_probe")
                if probe and probe.get("target") == "original" and probe.get("status") in {"pending", "scheduled"}:
                    probe["previous_fallback_order"] = probe.get("fallback_order")
                    probe["fallback_order"] = entry
                previous_record_changed = True
            helper_found = True
        elif target == final_target:
            require(final_hash is None or option["sha256"] == final_hash,
                    f"EFI Boot{entry} final selector changed after it was recorded")
            final_candidates.append((entry, option["sha256"]))
        else:
            raise ValueError(f"transaction EFI Boot{entry} does not match an approved selector geometry")

    if same_geometry:
        require(len(final_candidates) <= 1, "multiple EFI entries match the unchanged ESP geometry")
        if final_candidates:
            chosen_entry, chosen_hash = final_candidates[0]
        else:
            require(helper_found, "the original ESP changed before a final recovery selector was available")
            chosen_entry = _ensure_selector_entry(
                plan, disk, original_number, original_uuid, table, other_entries=(helper_entry,),
            )
            chosen_hash = _verify_selector_entry(
                plan, chosen_entry, disk, table, original_number, original_uuid,
            )
    elif final_candidates:
        require(len(final_candidates) == 1, "multiple EFI entries match the final ESP geometry")
        chosen_entry, chosen_hash = final_candidates[0]
    else:
        require(helper_found, "the temporary recovery selector is unavailable for final ESP provisioning")
        chosen_entry = _ensure_selector_entry(
            plan, disk, original_number, original_uuid, table,
            other_entries=(previous_entry, helper_entry),
        )
        chosen_hash = _verify_selector_entry(
            plan, chosen_entry, disk, table, original_number, original_uuid,
        )

    require((same_geometry and (not previous_found or chosen_entry.lower() == previous_entry.lower()))
            or not same_geometry,
            "the final ESP selector unexpectedly differs from the existing LoadOption")
    require(helper_found or install_data.get("handoff_proofs", {}).get("original", {}).get("status") == "passed",
            "the temporary recovery EFI entry disappeared before final-path boot proof")
    final_gpt = table == plan["after"]
    if final_gpt:
        proof = install_data.get("handoff_proofs", {}).get("original")
        require(proof and proof.get("target") == "original" and proof.get("status") == "passed"
                and proof.get("entry") == chosen_entry
                and proof.get("load_option_sha256") == chosen_hash,
                "the reclaimed helper ESP can be ignored only after a durable original selector proof "
                "matches the final LoadOption")
    elif helper_found:
        helper_node = partition_nodes(disk).get(helper_number)
        require(helper_node and signatures(helper_node).get("UUID") == handoff["volume_id"],
                "the temporary recovery ESP filesystem is unavailable before final-path proof")
        with contextlib.ExitStack() as stack:
            mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", helper_node)
            root = Path(mountpoint) if mountpoint else stack.enter_context(
                mounted(helper_node, "vfat", "ro,nodev,nosuid,noexec"))
            _verify_selector_files(root / EFI_DIRECTORY, install_data)
    if recorded_final_entry and chosen_entry.lower() != recorded_final_entry.lower():
        probe = install_data.get("handoff_probe")
        if probe and probe.get("target") == "original" and probe.get("status") in {"pending", "scheduled"}:
            if probe.get("entry") == recorded_final_entry:
                probe["previous_entry"] = recorded_final_entry
                probe["entry"] = chosen_entry
            if probe.get("fallback_order") != helper_entry:
                probe["previous_fallback_order"] = probe.get("fallback_order")
                probe["fallback_order"] = helper_entry
            previous_record_changed = True
    if (previous_record_changed or final_entry != chosen_entry or final_hash != chosen_hash):
        install_data["handoff_final_entry"] = chosen_entry
        install_data["handoff_final_entry_load_option_sha256"] = chosen_hash
        _write_install_records(plan, journal, install_data)
    return chosen_entry, chosen_hash


def _reconcile_original_selector_entry(plan, disk, journal, install_data, table, helper_table):
    """Recover a firmware-renumbered original selector before helper activation."""
    handoff = plan["boot"]["handoff"]
    original_number = plan["boot"]["esp"]
    original_uuid = plan["boot"]["partition_uuid"]
    original_partition = next((item for item in table["partitions"]
                               if item["number"] == original_number), None)
    helper_partition = next((item for item in helper_table["partitions"]
                             if item["number"] == handoff["number"]), None)
    require(original_partition is not None and original_partition["type"] == ESP_TYPE
            and original_partition["uuid"].lower() == original_uuid.lower()
            and helper_partition is not None and helper_partition["type"] == ESP_TYPE
            and helper_partition["start"] == handoff["start"]
            and helper_partition["size"] == handoff["size"]
            and helper_partition["uuid"].lower() == handoff["partition_uuid"].lower(),
            "the approved original or helper ESP identity changed before activation")
    original_target = {"number": original_number, "start": original_partition["start"],
                       "size": original_partition["size"], "uuid": original_uuid.lower()}
    helper_target = {"number": handoff["number"], "start": handoff["start"],
                     "size": handoff["size"], "uuid": handoff["partition_uuid"].lower()}
    original_entries = []
    helper_entries = []
    for entry in transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose")):
        option = _selector_load_option(plan, entry)
        if option["partition"] == original_target:
            expected_hash = install_data.get("entry_load_option_sha256")
            require(expected_hash is None or option["sha256"] == expected_hash,
                    f"EFI Boot{entry} changed the original recovery LoadOption")
            original_entries.append((entry, option["sha256"]))
        elif option["partition"] == helper_target:
            expected_hash = install_data.get("handoff_entry_load_option_sha256")
            require(expected_hash is None or option["sha256"] == expected_hash,
                    f"EFI Boot{entry} changed the temporary recovery LoadOption")
            helper_entries.append((entry, option["sha256"]))
        else:
            raise ValueError(f"transaction EFI Boot{entry} does not match an approved original or helper ESP")
    require(len(original_entries) == 1 and len(helper_entries) <= 1,
            "the original or helper recovery EFI entry is missing or ambiguous")
    original_entry, original_hash = original_entries[0]
    if install_data.get("entry_load_option_sha256") is None:
        install_data["entry_load_option_sha256"] = original_hash
    saved_helper = install_data.get("handoff_entry")
    if helper_entries:
        helper_entry, helper_hash = helper_entries[0]
    else:
        helper_entry, helper_hash = None, None

    current, boot_next = _efi_boot_state()
    require(current == original_entry.lower() and boot_next is None,
            f"the original recovery selector must be active before helper installation; "
            f"BootCurrent={current}, BootNext={boot_next or 'absent'}")
    if original_entry.lower() != install_data["entry"].lower():
        install_data["handoff_previous_entry"] = original_entry
        install_data["handoff_previous_entry_load_option_sha256"] = original_hash
    elif install_data.get("handoff_previous_entry"):
        install_data["handoff_previous_entry"] = None
        install_data["handoff_previous_entry_load_option_sha256"] = None
    if saved_helper != helper_entry or install_data.get("handoff_entry_load_option_sha256") != helper_hash:
        install_data["handoff_entry"] = helper_entry
        install_data["handoff_entry_load_option_sha256"] = helper_hash
    return original_entry, helper_entry


def _reconcile_selector_entry(plan, disk, journal, install_data, table, number, partition_uuid):
    """Adopt a firmware-renumbered selector when it remains the exact approved path."""
    partition = next((item for item in table["partitions"] if item["number"] == number), None)
    require(partition is not None and partition["type"] == ESP_TYPE
            and partition["uuid"].lower() == partition_uuid.lower(),
            "the selector ESP differs from its approved partition identity")
    expected = {"number": number, "start": partition["start"], "size": partition["size"],
                "uuid": partition_uuid.lower()}
    entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    matches = []
    for entry in entries:
        option = _selector_load_option(plan, entry)
        if option["partition"] == expected:
            require(install_data.get("entry_load_option_sha256") is None
                    or option["sha256"] == install_data["entry_load_option_sha256"],
                    f"EFI Boot{entry} changed the approved recovery LoadOption")
            matches.append((entry, option["sha256"]))
        else:
            raise ValueError(f"transaction EFI Boot{entry} does not match the approved selector ESP")
    require(len(matches) == 1,
            "the approved recovery EFI selector is missing or ambiguous after firmware renumbering")
    entry, load_hash = matches[0]
    current, boot_next = _efi_boot_state()
    require(current == entry.lower() and boot_next is None,
            f"the approved recovery selector must be active before reconstruction; "
            f"BootCurrent={current}, BootNext={boot_next or 'absent'}")
    if install_data["entry"] != entry or install_data.get("entry_load_option_sha256") != load_hash:
        install_data["entry"] = entry
        install_data["entry_load_option_sha256"] = load_hash
        _write_install_records(plan, journal, install_data)
    return entry, load_hash


@contextlib.contextmanager
def _selector_directories(plan, journal):
    directories = []
    with journal.files() as locations:
        for path, _ in locations:
            if path.parent not in directories:
                directories.append(path.parent)
        yield directories


def _install_records(plan, journal):
    records = []
    with _selector_directories(plan, journal) as directories:
        for directory in directories:
            path = directory / "install.json"
            if path.is_file():
                record = json.loads(path.read_bytes())
                require(record.get("transaction") == plan["transaction"]
                        and record.get("plan") == digest(json_bytes(plan)),
                        "EFI handoff belongs to another plan")
                records.append(record)
    require(records, "transaction selector installation record is unavailable")
    first = records[0]
    require(all(record == first for record in records[1:]),
            "mirrored EFI installation records conflict in the active journal state")
    return first


def _write_install_records(plan, journal, install_data):
    with _selector_directories(plan, journal) as directories:
        if plan["boot"].get("handoff") and install_data.get("handoff_stage") == "temporary":
            # If power fails between copies, the selected stage must already exist on the helper ESP.
            directories.reverse()
        for directory in directories:
            durable_file(directory / "install.json", json_bytes(install_data))
            _sync_filesystem(directory)


def _selector_file_names(record):
    names = {"repart.efi", "slot0.env", "slot1.env"}
    if record.get("asset"):
        names.add(record["asset"])
    return names


def _verify_selector_files(directory, record):
    hashes = {"repart.efi": record["selector_sha256"]}
    if record.get("asset"):
        hashes[record["asset"]] = record["asset_sha256"]
    for name in _selector_file_names(record):
        path = directory / name
        require(path.is_file(), f"verified recovery selector file is missing: {name}")
        if name in hashes:
            require(hash_path(path) == hashes[name], f"recovery selector file changed before ESP handoff: {name}")


def _copy_selector_files(source, target, record):
    _verify_selector_files(source, record)
    for name in sorted(_selector_file_names(record)):
        path = source / name
        durable_file(target / name, path.read_bytes())
    _sync_filesystem(target)
    _verify_selector_files(target, record)


def _local_image_path(root, plan):
    return root / "repart" / plan["transaction"] / "maintenance.efi"


@contextlib.contextmanager
def _local_handoff_image(plan, disk, original_esp=None):
    handoff = plan["boot"]["handoff"]
    number = handoff["image_partition"]
    member = handoff.get("image_member", 0)
    members = resolved_members(plan)
    require(type(member) is int and 0 <= member < len(members),
            "the approved local recovery image member is invalid")
    if member == 0 and number == plan["boot"]["esp"] and original_esp is not None:
        yield _local_image_path(original_esp, plan)
        return
    target_disk = disk if member == 0 else members[member][1]
    node = partition_nodes(target_disk).get(number)
    require(node and signatures(node).get("UUID") == plan["recovery"]["uuid"],
            "the approved FAT partition for the local recovery image is unavailable")
    with mounted(node, "vfat", "ro,nodev,nosuid,noexec") as root:
        yield _local_image_path(root, plan)


def _verify_local_image(path, record):
    require(path.is_file() and hash_path(path) == record.get("local_image_sha256"),
            "the local maintenance image is missing or differs from the verified installation")


def verify_local_image_handoff(plan, disk, journal):
    record = _install_records(plan, journal)
    with _local_handoff_image(plan, disk) as image:
        _verify_local_image(image, record)


def _copy_local_image(source, target, record):
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    partial = target.with_name(".maintenance.efi.partial")
    try:
        with source.open("rb") as old, partial.open("wb") as new:
            shutil.copyfileobj(old, new, MIB)
            new.flush()
            os.fsync(new.fileno())
        _verify_local_image(partial, record)
        os.replace(partial, target)
        _sync_filesystem(target.parent)
        _verify_local_image(target, record)
    finally:
        with contextlib.suppress(FileNotFoundError):
            partial.unlink()


def filesystem_signatures(observed):
    return {name: value for name, value in observed.items()
            if name not in {"DEVNAME", "PTTYPE", "PTUUID"} and not name.startswith("PART_ENTRY_")}


def temporary_esp_needs_format(observed, volume_id):
    filesystem = filesystem_signatures(observed)
    if filesystem.get("TYPE") == "vfat" and filesystem.get("UUID") == volume_id:
        return False
    require(not filesystem, "temporary recovery extent contains an unrelated filesystem")
    return True


def install_temporary_esp(plan, disk, journal, *, verified_archives):
    """Install and select the helper while the original ESP is still intact."""
    handoff = plan["boot"].get("handoff")
    require(handoff is not None, "a UEFI handoff plan is required")
    install_data = _install_records(plan, journal)
    stage = install_data.get("handoff_stage")
    from partition_table import write_partition_table
    from repart import _handoff_during_table, _handoff_install_table

    install_table = _handoff_install_table(plan)
    during = _handoff_during_table(plan)
    proof_path = None
    proof_hash = None
    borrowed = handoff.get("borrowed_partition")
    if borrowed is not None and stage == "original":
        number = str(borrowed)
        require(number in verified_archives and verified_archives[number] is not None,
                f"borrowed recovery extent filesystem {number} has no verified archive object")
    if stage == "original":
        current = geometry(disk)
        require(current in (plan["before"], install_table),
                "the original ESP or planned recovery extent changed before helper proof")
        original_entry, _ = _reconcile_original_selector_entry(
            plan, disk, journal, install_data, current, install_table,
        )
        _, original_hash = _previous_original_selector(install_data)
        load_hash = _require_booted_selector(
            plan, original_entry, disk, current, plan["boot"]["esp"],
            plan["boot"]["partition_uuid"], original_hash,
        )
        if original_hash is None:
            if original_entry.lower() == install_data["entry"].lower():
                install_data["entry_load_option_sha256"] = load_hash
            else:
                install_data["handoff_previous_entry_load_option_sha256"] = load_hash
    elif stage == "temporary":
        current = geometry(disk)
        require(current in (install_table, during),
                "temporary recovery layout changed before firmware boot proof")
        proof_path, proof_hash = _require_proven_temporary_path(plan, disk, current, install_data)
    elif stage in {"original-ready", "final"}:
        current = geometry(disk)
        allowed = (during, plan["after"]) if stage == "original-ready" else (plan["after"],)
        require(current in allowed, "target GPT changed during UEFI recovery-path handoff")
        if stage == "original-ready":
            final_entry, final_hash = _ensure_final_selector_entry(
                plan, disk, journal, install_data, current,
            )
            path, load_hash = _require_original_or_proven_helper(plan, disk, current, install_data)
            if path == "original":
                _persist_handoff_proof(plan, journal, install_data, "original", final_entry, load_hash)
            else:
                _schedule_handoff_probe(
                    plan, journal, install_data, target="original", entry=final_entry,
                    fallback_order=install_data["handoff_entry"],
                )
                return "reboot"
        else:
            _require_booted_selector(
                plan, install_data["entry"], disk, current, plan["boot"]["esp"],
                plan["boot"]["partition_uuid"], install_data.get("entry_load_option_sha256"),
            )
        return stage
    else:
        require(False, "unexpected recovery ESP installation state")

    move_image = handoff.get("image_partition") is not None
    if handoff["number"] not in partition_nodes(disk):
        current = geometry(disk)
        require(stage == "original" and current == plan["before"],
                "the original ESP or planned recovery extent changed")
        if borrowed is None:
            verify_zero_extent(disk, handoff["start"], handoff["size"], current["sector"])
        protected = [(entry["start"], entry["size"]) for entry in plan["before"]["partitions"]]
        approved_states = plan.get("approved_gpt_states")
        require(isinstance(approved_states, list) and approved_states,
                "approved GPT copy fingerprints are missing; compile a new plan before UEFI handoff")
        result = write_partition_table(disk, install_table, protected_ranges=protected,
                                       approved_gpt_states=approved_states)
        print(f"repart: temporary ESP partition metadata written {json.dumps(result, sort_keys=True)}", flush=True)
        run("blockdev", "--rereadpt", disk)
        if Path("/run/udev/control").exists():
            run("udevadm", "settle")
        run("sfdisk", "--verify", disk)
        require(geometry(disk) == install_table,
                "temporary recovery ESP GPT entry differs from the approved geometry")
    info = geometry(disk)
    require(info == install_table or (stage == "temporary" and info == during),
            "the installed temporary recovery layout differs from the approved staging layouts")
    helper = verify_kernel_geometry(disk, info).get(handoff["number"])
    require(helper is not None, "temporary same-disk recovery ESP partition is unavailable")
    expected = next((entry for entry in info["partitions"] if entry["number"] == handoff["number"]), None)
    require(expected is not None and expected["start"] == handoff["start"]
            and expected["size"] == handoff["size"] and expected["type"] == ESP_TYPE
            and expected["uuid"] == handoff["partition_uuid"].lower()
            and info["id"] == handoff["table_id"],
            "temporary same-disk recovery ESP no longer matches its approved GPT geometry")
    if stage == "original" and (borrowed is not None
                                or temporary_esp_needs_format(signatures(helper), handoff["volume_id"])):
        run("mkfs.fat", "-F", "16", "-i", handoff["volume_id"].replace("-", ""), helper)
    observed = signatures(helper)
    require(observed.get("TYPE") == "vfat" and observed.get("UUID") == handoff["volume_id"],
            "temporary recovery ESP filesystem is missing or differs from the approved volume; "
            "keep the surviving recovery path and inspect the helper partition")
    with contextlib.ExitStack() as stack:
        helper_mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", helper)
        helper_root = Path(helper_mountpoint) if helper_mountpoint else stack.enter_context(
            mounted(helper, "vfat", "rw,nodev,nosuid,noexec"))
        helper_directory = helper_root / EFI_DIRECTORY
        if install_data.get("handoff_stage") == "temporary":
            record_path = helper_directory / "install.json"
            require(record_path.is_file(), "temporary ESP handoff record is missing")
            helper_record = json.loads(record_path.read_bytes())
            require(helper_record.get("transaction") == plan["transaction"]
                    and helper_record.get("plan") == digest(json_bytes(plan))
                    and helper_record.get("handoff_stage") == "temporary"
                    and helper_record.get("entry") == install_data["entry"]
                    and helper_record.get("handoff_entry") == install_data.get("handoff_entry"),
                    "temporary ESP handoff record differs from the approved transaction")
            _verify_selector_files(helper_directory, helper_record)
            if move_image:
                _verify_local_image(_local_image_path(helper_root, plan), helper_record)
        else:
            source_disk, source_number, source = selector_esp(plan, disk)
            require(source_disk == disk and source_number == plan["boot"]["esp"] and source != helper,
                    "the staged same-disk handoff requires the original ESP as its first selector")
            source_mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", source)
            source_root = Path(source_mountpoint) if source_mountpoint else stack.enter_context(
                mounted(source, "vfat", "rw,nodev,nosuid,noexec"))
            old_directory = source_root / EFI_DIRECTORY
            require((old_directory / "repart.efi").is_file()
                    and (old_directory / "install.json").is_file(),
                    "the original ESP selector files are unavailable for durable handoff")
            source_record = json.loads((old_directory / "install.json").read_bytes())
            require(source_record.get("transaction") == plan["transaction"]
                    and source_record.get("plan") == digest(json_bytes(plan))
                    and source_record.get("handoff_stage", "original") == "original"
                    and source_record.get("entry") == install_data["entry"]
                    and source_record.get("partition_uuid") == plan["boot"]["partition_uuid"]
                    and source_record.get("selector_sha256") == install_data.get("selector_sha256")
                    and source_record.get("asset") == install_data.get("asset")
                    and source_record.get("asset_sha256") == install_data.get("asset_sha256")
                    and source_record.get("local_image_sha256") == install_data.get("local_image_sha256"),
                    "original ESP selector installation record changed")
            helper_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            _copy_selector_files(old_directory, helper_directory, install_data)
            if move_image:
                with _local_handoff_image(plan, disk, source_root) as image:
                    _copy_local_image(image, _local_image_path(helper_root, plan), install_data)
            durable_file(helper_directory / "install.json", json_bytes(install_data))
            _sync_filesystem(helper_directory)
    if stage == "temporary":
        if install_data.get("handoff_entry_load_option_sha256") is None:
            install_data["handoff_entry_load_option_sha256"] = proof_hash
        if proof_path == "temporary":
            _persist_handoff_proof(plan, journal, install_data, "temporary",
                                   install_data["handoff_entry"], proof_hash)
        return "temporary"
    handoff_entry = install_data.get("handoff_entry")
    if not handoff_entry:
        original_entry, original_hash = _previous_original_selector(install_data)
        _verify_selector_entry(
            plan, original_entry, disk, install_table, plan["boot"]["esp"],
            plan["boot"]["partition_uuid"], original_hash,
        )
        handoff_entry = _ensure_selector_entry(plan, disk, handoff["number"],
                                               handoff["partition_uuid"], install_table,
                                               other_entries=(original_entry,))
    original_entry, _ = _previous_original_selector(install_data)
    handoff_hash = _verify_selector_entry(
        plan, handoff_entry, disk, install_table, handoff["number"], handoff["partition_uuid"],
        install_data.get("handoff_entry_load_option_sha256"),
    )
    require(handoff_entry.lower() != original_entry.lower(),
            "the temporary EFI selector unexpectedly reused the original recovery entry")
    install_data["handoff_entry"] = handoff_entry
    install_data["handoff_entry_load_option_sha256"] = handoff_hash
    install_data["handoff_stage"] = "temporary"
    install_data["handoff_probe"] = None
    _write_install_records(plan, journal, install_data)
    state = journal.latest()
    journal.persist("rebuilding", state["manifest"], layout=state["layout"], finished=state["finished"])
    fallback_order = original_entry
    _schedule_handoff_probe(plan, journal, install_data, target="temporary", entry=handoff_entry,
                            fallback_order=fallback_order)
    return "reboot"


def finish_temporary_esp_handoff(plan, disk, journal):
    """Restore the original ESP selector and journal before reclaiming the helper entry."""
    handoff = plan["boot"].get("handoff")
    if not handoff:
        return False
    install_data = _install_records(plan, journal)
    current = geometry(disk)
    stage = install_data.get("handoff_stage")
    from repart import _handoff_during_table, _handoff_install_table

    if stage == "final":
        require(current == plan["after"], "the final GPT changed after recovery ESP reclamation")
        final_entry = install_data["entry"]
        load_hash = _require_booted_selector(
            plan, final_entry, disk, current, plan["boot"]["esp"],
            plan["boot"]["partition_uuid"], install_data.get("entry_load_option_sha256"),
        )
        _persist_handoff_proof(plan, journal, install_data, "original", final_entry, load_hash)
        entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
        stale_entries = {install_data.get("handoff_entry"), install_data.get("handoff_previous_entry")}
        allowed = {final_entry, *[entry for entry in stale_entries if entry]}
        require(set(entries) <= allowed and len(entries) <= len(allowed),
                "unexpected transaction EFI option appeared during completed handoff replay")
        set_efi_variable("--bootorder", "BootOrder", final_entry)
        helper_entry = install_data.get("handoff_entry")
        previous_entry = install_data.get("handoff_previous_entry")
        if helper_entry and helper_entry in entries:
            _verify_selector_entry(plan, helper_entry, disk, _handoff_install_table(plan),
                                   handoff["number"], handoff["partition_uuid"],
                                   install_data.get("handoff_entry_load_option_sha256"))
            remove_efi_entry(plan["transaction"], helper_entry)
        if previous_entry and previous_entry in entries and previous_entry != final_entry:
            _verify_selector_entry(plan, previous_entry, disk, plan["before"],
                                   plan["boot"]["esp"], plan["boot"]["partition_uuid"],
                                   install_data.get("handoff_previous_entry_load_option_sha256"))
            remove_efi_entry(plan["transaction"], previous_entry)
        install_data["handoff_entry"] = None
        install_data["handoff_previous_entry"] = None
        install_data["handoff_previous_entry_load_option_sha256"] = None
        _write_install_records(plan, journal, install_data)
        return False

    during = _handoff_during_table(plan)
    require(stage in {"temporary", "original-ready"} and
            (current == during or (stage == "original-ready" and current == plan["after"])),
            "the target GPT changed during the protected ESP handoff")
    if stage == "temporary":
        proof_path, helper_hash = _require_proven_temporary_path(plan, disk, current, install_data)
        if proof_path == "temporary":
            _persist_handoff_proof(plan, journal, install_data, "temporary",
                                   install_data["handoff_entry"], helper_hash)
    else:
        final_entry, _ = _ensure_final_selector_entry(plan, disk, journal, install_data, current)
        path, active_hash = _require_original_or_proven_helper(plan, disk, current, install_data)
        if path != "original":
            _schedule_handoff_probe(
                plan, journal, install_data, target="original", entry=final_entry,
                fallback_order=install_data["handoff_entry"],
            )
            return True
        original_hash = active_hash
    nodes = partition_nodes(disk)
    original = nodes.get(plan["boot"]["esp"])
    require(original and signatures(original).get("UUID") == plan["boot"]["uuid"],
            "restored original ESP does not match its approved filesystem identity")
    with contextlib.ExitStack() as stack:
        original_mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", original)
        original_root = Path(original_mountpoint) if original_mountpoint else stack.enter_context(
            mounted(original, "vfat", "rw,nodev,nosuid,noexec"))
        original_directory = original_root / EFI_DIRECTORY
        if handoff.get("image_partition") is not None:
            image_member = handoff.get("image_member", 0)
            original_esp = original_root if image_member == 0 else None
            with _local_handoff_image(plan, disk, original_esp) as image:
                _verify_local_image(image, install_data)
        if stage == "temporary":
            helper = nodes.get(handoff["number"])
            require(helper and signatures(helper).get("UUID") == handoff["volume_id"],
                    "temporary recovery ESP is unavailable for the final handoff")
            helper_root = stack.enter_context(mounted(helper, "vfat", "ro,nodev,nosuid,noexec"))
            helper_directory = helper_root / EFI_DIRECTORY
            require(json.loads((helper_directory / "install.json").read_bytes()) == install_data,
                    "temporary ESP handoff record differs from the approved transaction")
            _copy_selector_files(helper_directory, original_directory, install_data)
            install_data["handoff_stage"] = "original-ready"
            install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("temporary")
            durable_file(original_directory / "install.json", json_bytes(install_data))
            _sync_filesystem(original_directory)
        else:
            _verify_selector_files(original_directory, install_data)
    state = journal.latest()
    journal.persist("rebuilding", state["manifest"], layout=state["layout"], finished=state["finished"])
    if stage == "temporary":
        final_entry, _ = _ensure_final_selector_entry(plan, disk, journal, install_data, during)
        _schedule_handoff_probe(
            plan, journal, install_data, target="original", entry=final_entry,
            fallback_order=install_data["handoff_entry"],
        )
        return True

    final_entry = install_data.get("handoff_final_entry") or install_data["entry"]
    final_hash = install_data.get("handoff_final_entry_load_option_sha256") or original_hash
    _persist_handoff_proof(plan, journal, install_data, "original", final_entry, original_hash)
    helper_entry = install_data.get("handoff_entry")
    previous_entry = install_data.get("handoff_previous_entry") or install_data["entry"]
    previous_hash = (install_data.get("handoff_previous_entry_load_option_sha256")
                     or install_data.get("entry_load_option_sha256"))
    if previous_entry == final_entry:
        previous_entry = None
    install_data["handoff_previous_entry"] = previous_entry
    install_data["handoff_previous_entry_load_option_sha256"] = previous_hash if previous_entry else None
    _write_install_records(plan, journal, install_data)
    entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    allowed_entries = {final_entry, install_data["entry"], helper_entry, previous_entry}
    allowed_entries.discard(None)
    require(set(entries) <= allowed_entries and len(entries) <= len(allowed_entries),
            "unexpected transaction EFI option appeared during protected handoff cleanup")
    if install_data["entry"] in entries and install_data["entry"] != final_entry:
        _verify_selector_entry(plan, install_data["entry"], disk, plan["before"],
                               plan["boot"]["esp"], plan["boot"]["partition_uuid"],
                               install_data.get("entry_load_option_sha256"))
    if helper_entry and helper_entry in entries:
        _verify_selector_entry(plan, helper_entry, disk, _handoff_install_table(plan), handoff["number"],
                               handoff["partition_uuid"],
                               install_data.get("handoff_entry_load_option_sha256"))
    _verify_selector_entry(plan, final_entry, disk, during, plan["boot"]["esp"],
                           plan["boot"]["partition_uuid"], final_hash)
    safe_order = merge_efi_orders(final_entry, helper_entry if helper_entry in entries else "")
    set_efi_variable("--bootorder", "BootOrder", safe_order)
    member = {"before": during, "after": plan["after"], "atomic": False,
              "approved_gpt_states": plan["approved_gpt_states"]}
    apply_layout(member, disk)
    require(geometry(disk) == plan["after"], "temporary recovery ESP partition was not reclaimed")
    set_efi_variable("--bootorder", "BootOrder", final_entry)
    live_entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    require(set(live_entries) <= allowed_entries and len(live_entries) <= len(allowed_entries),
            "unexpected transaction EFI option appeared during protected handoff cleanup")
    if helper_entry and helper_entry in live_entries:
        _verify_selector_entry(plan, helper_entry, disk, _handoff_install_table(plan), handoff["number"],
                               handoff["partition_uuid"],
                               install_data.get("handoff_entry_load_option_sha256"))
        remove_efi_entry(plan["transaction"], helper_entry)
    if previous_entry and previous_entry in live_entries and previous_entry != final_entry:
        _verify_selector_entry(plan, previous_entry, disk, plan["before"],
                               plan["boot"]["esp"], plan["boot"]["partition_uuid"], previous_hash)
        remove_efi_entry(plan["transaction"], previous_entry)
    install_data["entry"] = final_entry
    install_data["entry_load_option_sha256"] = final_hash
    install_data["handoff_entry"] = None
    install_data["handoff_stage"] = "final"
    install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("original")
    install_data["handoff_previous_entry"] = None
    install_data["handoff_previous_entry_load_option_sha256"] = None
    _write_install_records(plan, journal, install_data)
    print("repart: original ESP now provides the recovery path; temporary GPT entry reclaimed", flush=True)
    return False


def read_at(fd, count, offset):
    data = os.pread(fd, count, offset)
    require(len(data) == count, f"short boot-area read at offset {offset}")
    return data


def persist_at(fd, data, offset):
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        require(written > 0, f"short boot-area write at offset {offset}")
        view = view[written:]
        offset += written
    os.fsync(fd)
    require(read_at(fd, len(data), offset - len(data)) == data, "boot-area readback failed")


def switch_bios(fd, old, core):
    new = bytearray(old)
    struct.pack_into("<Q", new, BIOS_CORE_POINTER, core)
    require(os.pwrite(fd, new, 0) == SECTOR, "BIOS first-stage sector write was incomplete")
    os.fsync(fd)
    require(read_at(fd, SECTOR, 0) == new, "BIOS first-stage readback failed")


def efi_installation(plan, journal):
    saved = _install_records(plan, journal)
    require(isinstance(saved.get("entry"), str) and re.fullmatch(r"[a-fA-F0-9]{4}", saved["entry"]),
            "the staged EFI boot option has no recorded identity; resume the approved installation")
    require(isinstance(saved.get("order"), str) and isinstance(saved.get("original"), str)
            and re.fullmatch(r"[a-fA-F0-9]{4}(?:,[a-fA-F0-9]{4})*", saved["order"])
            and re.fullmatch(r"[a-fA-F0-9]{4}", saved["original"])
            and saved["order"] == plan["boot"]["order"] and saved["original"] == plan["boot"]["original"],
            "invalid protected EFI boot order")
    for key in ("entry_load_option_sha256", "handoff_entry_load_option_sha256"):
        value = saved.get(key)
        require(value is None or (isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value)),
                f"invalid protected EFI selector digest: {key}")
    return saved


def _validate_candidate_entry_reservation(plan, saved, manifest):
    reservation = saved.get("production_entry_restore")
    if reservation is None:
        return None
    boot = plan["boot"]
    original = boot["original"].upper()
    expected = boot.get("entry_digests", {}).get(original)
    require(isinstance(reservation, dict) and set(reservation) == {
        "entry", "source", "sha256", "manifest",
    } and isinstance(reservation.get("entry"), str)
            and re.fullmatch(r"[A-F0-9]{4}", reservation["entry"])
            and reservation["entry"] != original
            and reservation.get("source") == original
            and reservation.get("sha256") == expected
            and reservation.get("manifest") == manifest,
            "the reserved production EFI entry differs from this approved backup generation")
    return reservation


def _require_candidate_recovery_path(plan, disk, saved, *, allow_pending_entry=None):
    boot = plan["boot"]
    order, current = efi_order(allow_pending=allow_pending_entry is not None)
    boot_current, boot_next = _efi_boot_state()
    entry = saved.get("entry")
    load_hash = saved.get("entry_load_option_sha256")
    require(isinstance(entry, str) and re.fullmatch(r"[A-Fa-f0-9]{4}", entry)
            and current.upper() == entry.upper() and boot_current == entry.lower() and load_hash,
            "candidate authorization requires a persistent boot through the recorded recovery selector")
    allowed_boot_next = {None}
    if allow_pending_entry is not None:
        require(isinstance(allow_pending_entry, str)
                and re.fullmatch(r"[A-Fa-f0-9]{4}", allow_pending_entry),
                "candidate retry has an invalid pending EFI entry identity")
        allowed_boot_next.add(allow_pending_entry.lower())
    require(boot_next in allowed_boot_next,
            f"candidate authorization found unexpected BootNext={boot_next or 'absent'}; "
            "preserve the recovery path and inspect firmware selection")
    require(order.split(",")[0].upper() == entry.upper(),
            "candidate authorization requires recovery first in BootOrder; preserve the recovery path")

    if boot.get("handoff"):
        require(saved.get("handoff_stage") == "final" and geometry(disk) == plan["after"],
                "candidate authorization requires the proven final-ESP recovery path")
        selector_disk, number = disk, boot["esp"]
    else:
        selector_disk, number, _ = selector_esp(plan, disk)
        if selector_disk == disk:
            require(geometry(selector_disk) == plan["after"],
                    "candidate authorization requires the approved reconstructed recovery layout")

    table = geometry(selector_disk)
    _verify_selector_entry(
        plan, entry, selector_disk, table, number, boot["partition_uuid"], load_hash,
    )
    return order, current


def _unused_efi_entry(live, order, current, listing, *, exclude=()):
    used = set(live)
    used.update(entry.upper() for entry in order.split(","))
    used.add(current.upper())
    used.update(entry.upper() for entry in exclude)
    used.update(match.upper() for match in re.findall(
        r"^Boot([A-Fa-f0-9]{4})\*?[ \t]", listing, re.MULTILINE,
    ))
    for number in range(0x10000):
        entry = f"{number:04X}"
        if entry not in used:
            return entry
    raise ValueError("no unused EFI Boot#### number is available for the exact restored production entry")


def _write_new_efi_entry(entry, raw):
    path = EFI_VARIABLES / f"Boot{entry}-{EFI_GLOBAL_GUID}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        written = os.write(fd, raw)
        require(written == len(raw), "EFI production entry write was incomplete; keep the recovery path selected")
    finally:
        os.close(fd)
    # efivarfs acknowledges SetVariable through write(); fsync is unsupported on
    # some firmware-backed mounts. The byte-for-byte readback is the available
    # software check, not a claim of power-failure atomicity.
    require(path.read_bytes() == raw,
            "EFI production entry readback differs from the sealed original bytes; keep recovery selected")


def _candidate_efi_entry(plan, disk, journal, manifest, *, allow_pending_candidate=False):
    boot = plan["boot"]
    original = boot.get("original", "").upper()
    expected = boot.get("entry_digests", {}).get(original)
    require(re.fullmatch(r"[A-F0-9]{4}", original)
            and isinstance(expected, str) and re.fullmatch(r"[a-fA-F0-9]{64}", expected)
            and isinstance(manifest, str) and re.fullmatch(r"[a-f0-9]{64}", manifest),
            "the approved original EFI option or backup generation has no valid identity")
    saved = efi_installation(plan, journal)
    live_raw = efi_boot_options(EFI_VARIABLES)
    live = {entry: digest(raw) for entry, raw in live_raw.items()}
    reservation = _validate_candidate_entry_reservation(plan, saved, manifest)

    recovery_state = None
    if reservation is not None:
        entry = reservation["entry"]
        present = live_raw.get(entry)
        require(present is None or digest(present) == expected,
                f"reserved EFI Boot{entry} contains different bytes; refusing to overwrite it")
        if present is not None:
            resolved = bind_efi_boot_options(boot, live)
            require(resolved.get(original) == entry,
                    "the reserved production EFI option is not the unique approved identity")
            _require_candidate_recovery_path(
                plan, disk, saved,
                allow_pending_entry=entry if allow_pending_candidate else None,
            )
            return entry

    if reservation is None:
        try:
            return bind_efi_boot_options(boot, live)[original]
        except ValueError:
            exact = [entry for entry, checksum in live.items() if checksum == expected]
            require(not exact,
                    "the approved original EFI option is duplicated or ambiguous; preserve recovery and inspect firmware state")
            recovery_state = _require_candidate_recovery_path(plan, disk, saved)
    else:
        require(not any(checksum == expected for checksum in live.values()),
                "the reserved production EFI identity appeared under another Boot#### number; inspect firmware state")
        recovery_state = _require_candidate_recovery_path(plan, disk, saved)

    with Donor(plan, disk).open(read_only=True) as store:
        raw = read_sealed_efi_entry(store, plan, manifest, original)
    require(digest(raw) == expected,
            "sealed donor production EFI option differs from its approved plan identity")

    if reservation is None:
        entry = _unused_efi_entry(
            live_raw, recovery_state[0], recovery_state[1], capture("efibootmgr", "--verbose"),
            exclude=(original,),
        )
        reservation = {"entry": entry, "source": original, "sha256": expected,
                       "manifest": manifest}
        simulated = bind_efi_boot_options(boot, {**live, entry: expected})
        require(simulated.get(original) == entry,
                "the exact restored EFI option does not satisfy the approved production identity")
        saved["production_entry_restore"] = reservation
        _write_install_records(plan, journal, saved)
    else:
        entry = reservation["entry"]
        simulated = bind_efi_boot_options(boot, {**live, entry: expected})
        require(simulated.get(original) == entry,
                "the reserved EFI number does not satisfy the approved production identity")

    require(efi_boot_options(EFI_VARIABLES) == live_raw,
            "EFI entries changed while preparing the sealed production option; retry from recovery")
    order, current = efi_order()
    require(order == recovery_state[0] and current.upper() == recovery_state[1].upper()
            and order.split(",")[0].upper() == current.upper(),
            "firmware boot selection changed while preparing the production option; keep recovery selected")
    path = EFI_VARIABLES / f"Boot{entry}-{EFI_GLOBAL_GUID}"
    require(not path.exists(), f"EFI Boot{entry} appeared after reservation; refusing to overwrite it")
    order, current = efi_order()
    require(order == recovery_state[0] and current.upper() == recovery_state[1].upper()
            and order.split(",")[0].upper() == current.upper(),
            "firmware boot selection changed immediately before EFI registration; keep recovery selected")
    _write_new_efi_entry(entry, raw)

    updated_raw = efi_boot_options(EFI_VARIABLES)
    require(updated_raw == {**live_raw, entry: raw},
            "EFI variables changed unexpectedly while registering the approved production option")
    resolved = bind_efi_boot_options(boot, {number: digest(data) for number, data in updated_raw.items()})
    require(resolved.get(original) == entry,
            "the restored EFI production option failed the approved identity binder")
    order, current = efi_order()
    require(order == recovery_state[0] and current.upper() == recovery_state[1].upper()
            and order.split(",")[0].upper() == current.upper(),
            "firmware boot selection changed during EFI option registration; keep recovery selected")
    return entry


def set_efi_variable(command, label, value):
    if f"{label}: {value}" not in capture("efibootmgr").splitlines():
        run("efibootmgr", command, value)
    require(f"{label}: {value}" in capture("efibootmgr").splitlines(), f"EFI {label} readback failed")


def keep_recovery_first(plan, disk, journal):
    saved = efi_installation(plan, journal)
    handoff = plan["boot"].get("handoff")
    stage = saved.get("handoff_stage", "original")
    if handoff and stage == "temporary":
        from repart import _handoff_during_table, _handoff_install_table

        table = geometry(disk)
        require(table in (_handoff_during_table(plan), _handoff_install_table(plan)),
                "temporary recovery GPT is outside its approved handoff states")
        path, load_hash = _require_proven_temporary_path(plan, disk, table, saved)
        saved["handoff_entry_load_option_sha256"] = load_hash
        if path == "temporary":
            _persist_handoff_proof(plan, journal, saved, "temporary", saved["handoff_entry"], load_hash)
        entry = saved["handoff_entry"]
        order = entry
    elif handoff and stage in {"original-ready", "final"}:
        from repart import _handoff_during_table

        table = geometry(disk)
        allowed = (_handoff_during_table(plan), plan["after"]) if stage == "original-ready" else (plan["after"],)
        require(table in allowed, "original recovery GPT is outside its approved handoff states")
        final_entry = saved.get("entry")
        if stage == "original-ready":
            final_entry, _ = _ensure_final_selector_entry(plan, disk, journal, saved, table)
        path, load_hash = _require_original_or_proven_helper(plan, disk, table, saved)
        if stage == "final" and path == "original":
            saved["entry_load_option_sha256"] = load_hash
        if stage == "original-ready" and path == "original":
            _persist_handoff_proof(plan, journal, saved, "original", final_entry, load_hash)
        if stage == "original-ready":
            helper_entry = saved.get("handoff_entry")
            if path == "original":
                entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
                order = merge_efi_orders(final_entry, helper_entry if helper_entry in entries else "")
            else:
                _schedule_handoff_probe(
                    plan, journal, saved, target="original", entry=final_entry,
                    fallback_order=helper_entry,
                )
                order = helper_entry
        else:
            order = final_entry
        entry = final_entry
    else:
        selector_disk, selector_number, _ = selector_esp(plan, disk)
        table = geometry(selector_disk)
        partition = next((item for item in table["partitions"] if item["number"] == selector_number), None)
        require(partition is not None and partition["uuid"].lower() == plan["boot"]["partition_uuid"].lower(),
                "selected recovery ESP partition changed since planning")
        load_hash = _require_booted_selector(
            plan, saved["entry"], selector_disk, table, selector_number,
            plan["boot"]["partition_uuid"], saved.get("entry_load_option_sha256"),
        )
        had_digest = saved.get("entry_load_option_sha256") is not None
        saved["entry_load_option_sha256"] = load_hash
        if not had_digest:
            _write_install_records(plan, journal, saved)
        entry = saved["entry"]
        order = entry
    if not saved.get("entry_load_option_sha256"):
        saved["entry_load_option_sha256"] = load_hash
        _write_install_records(plan, journal, saved)
    set_efi_variable("--bootorder", "BootOrder", order)


def arm_recovery_only(plan, disk, journal):
    """Make the verified selector the only persistent choice before destructive intent."""
    saved = efi_installation(plan, journal)
    state = journal.latest()
    require(state["phase"] == "backed-up" and saved.get("handoff_stage", "original") == "original",
            "recovery-only BootOrder can only be armed before the first destructive checkpoint")
    selector_disk, number, _ = selector_esp(plan, disk)
    table = geometry(selector_disk)
    if plan["boot"].get("handoff"):
        require(selector_disk == disk and table == plan["before"],
                "the original GPT changed before recovery-only BootOrder was armed")
    partition = next((item for item in table["partitions"] if item["number"] == number), None)
    require(partition is not None and partition["uuid"].lower() == plan["boot"]["partition_uuid"].lower(),
            "the selected recovery ESP differs from the approved partition")
    if plan["boot"].get("handoff"):
        from repart import _handoff_install_table

        helper_table = _handoff_install_table(plan)
        entry, load_hash = _reconcile_original_selector_entry(
            plan, selector_disk, journal, saved, table, helper_table,
        )
    else:
        entry, load_hash = _reconcile_selector_entry(
            plan, selector_disk, journal, saved, table, number,
            plan["boot"]["partition_uuid"],
        )
    load_hash = _require_booted_selector(
        plan, entry, selector_disk, table, number, plan["boot"]["partition_uuid"], load_hash,
    )
    with _selector_directories(plan, journal) as directories:
        require(directories, "the persistent recovery selector files are unavailable")
        for directory in directories:
            _verify_selector_files(directory, saved)
    if saved.get("entry_load_option_sha256") is None:
        saved["entry_load_option_sha256"] = load_hash
        _write_install_records(plan, journal, saved)
    set_efi_variable("--bootorder", "BootOrder", entry)
    print(f"repart: persistent BootOrder armed with verified recovery Boot{entry} only", flush=True)


def authorize_candidate(plan, disk, journal, retry=False):
    record = journal.latest()
    phase = record["phase"]
    is_efi = plan["boot"]["mode"] == "uefi"
    if phase in {"aborted", "complete"}:
        if is_efi:
            efi_installation(plan, journal)
            set_efi_variable("--bootorder", "BootOrder", original_efi_order(plan["boot"]))
        return
    require(phase == "restored" or (retry and phase == "candidate"),
            "no newly restored candidate to start; use an explicitly authorized candidate retry after diagnosis")
    require_geometry(plan, "after")
    if is_efi:
        original = _candidate_efi_entry(
            plan, disk, journal, record["manifest"],
            allow_pending_candidate=phase == "candidate" and retry,
        )
        journal.persist("candidate", record["manifest"])
        if original != plan["boot"]["original"]:
            print(f"repart: original EFI path reappeared as Boot{original}", flush=True)
        set_efi_variable("--bootnext", "BootNext", original)
    else:
        saved = require_bios_recovery(plan, disk)
        if saved.get("trial_env") is not None:
            write_bios_trial_environment(plan, disk, saved["trial_env"], retry=retry)
        else:
            # Version 1 activations use the raw-sector marker until they are finalized.
            boot = plan["boot"]
            attempt = boot["reserve_start"] + boot["reserve_size"] - (2 * SLOT_SIZE // SECTOR) - 1
            data = bios_trial_data(plan, "once")[:SECTOR]
            fd = os.open(disk, os.O_RDWR | os.O_DSYNC)
            try:
                persist_at(fd, data, attempt * SECTOR)
            finally:
                os.close(fd)
        journal.persist("candidate", record["manifest"])


def existing_core(fd, before):
    return existing_grub_core(fd, before)


def saved_bios_loader(plan, saved, guard, spans=None):
    length = saved.get("loader_bytes", 0)
    require(type(length) is int and length >= 0 and length % SECTOR == 0,
            "the saved BIOS loader length is invalid")
    if not length:
        return None
    spans = saved.get("spans", spans)
    require(isinstance(spans, list) and spans,
            "the saved BIOS selector has no verified blocklist spans")
    boot = plan["boot"]
    if "loader_start" not in saved:
        free_bytes = (guard - max(high for _, high in spans)) * SECTOR
        require(length <= free_bytes, "the BIOS loader length is outside the protected extent")
        return guard - length // SECTOR, length

    start = saved["loader_start"]
    size = boot.get("loader_size")
    require(type(start) is int and start == boot.get("loader_start")
            and type(size) is int and length <= size * SECTOR
            and plan["recovery"]["source"] == "https",
            "the saved BIOS loader extent differs from the approved plan")
    if plan["before"]["label"] == "gpt":
        area = next(item for item in plan["before"]["partitions"] if item["type"] == BIOS_TYPE)
        area_start, area_end = area["start"], area["start"] + area["size"]
    else:
        area_start, area_end = 1, min(item["start"] for item in plan["before"]["partitions"])
    reserve_start = boot["reserve_start"]
    reserve_end = reserve_start + boot["reserve_size"]
    require(area_start <= start < start + size <= area_end
            and (start >= reserve_end or start + size <= reserve_start)
            and all(start + size <= low or start >= high for low, high in spans),
            "the saved BIOS loader extent overlaps protected boot storage")
    return start, length


def verify_bios_loader_extent(fd, plan, loader_start, payload, spans, *, replay):
    saved = {"loader_start": loader_start, "loader_bytes": len(payload), "spans": spans}
    approved_start, approved_bytes = saved_bios_loader(plan, saved, bios_guard_sector(plan))
    require(approved_start == loader_start and approved_bytes == len(payload),
            "the BIOS loader differs from the approved extent")
    capacity = plan["boot"]["loader_size"] * SECTOR
    current = read_at(fd, capacity, loader_start * SECTOR)
    if not replay:
        require(not any(current), "the approved separate BIOS loader extent is occupied")
        return
    expected = payload.ljust(capacity, b"\0")
    for offset in range(0, capacity, SECTOR):
        sector = current[offset:offset + SECTOR]
        require(sector == expected[offset:offset + SECTOR] or not any(sector),
                "the separate BIOS loader extent has unexpected data during activation replay")


def bios_sector_hashes(data):
    return [digest(data[offset:offset + SECTOR]) for offset in range(0, len(data), SECTOR)]


def require_bios_cleanup_sectors(data, checksums):
    require(isinstance(checksums, list) and len(checksums) * SECTOR == len(data),
            "cancellation receipt has an invalid BIOS storage inventory")
    for index, checksum in enumerate(checksums):
        sector = data[index * SECTOR:(index + 1) * SECTOR]
        require(not any(sector) or digest(sector) == checksum,
                "staged BIOS storage changed after cancellation began")


def clear_bios_loader(plan, disk, receipt_file, receipt):
    if receipt.get("loader_start") is None or receipt.get("loader_cleared"):
        return
    start, length = saved_bios_loader(plan, {
        "loader_start": receipt["loader_start"],
        "loader_bytes": receipt.get("loader_bytes"),
        "spans": plan["boot"]["existing_grub"]["extents"],
    }, bios_guard_sector(plan))
    checksum = receipt.get("loader_sha256")
    require(isinstance(checksum, str) and re.fullmatch(r"[a-f0-9]{64}", checksum),
            "cleanup receipt has an invalid BIOS loader checksum")
    started = receipt.get("loader_clear_started", False)
    require(type(started) is bool, "cleanup receipt has an invalid BIOS loader cleanup state")
    if not started:
        with disk.open("rb", buffering=0) as source:
            require(digest(read_at(source.fileno(), length, start * SECTOR)) == checksum,
                    "separate BIOS loader changed before its cleanup began")
        receipt["loader_clear_started"] = True
        durable_file(receipt_file, json_bytes(receipt))
    fd = os.open(disk, os.O_RDWR | os.O_DSYNC)
    try:
        if receipt.get("unactivated"):
            require_bios_cleanup_sectors(read_at(fd, length, start * SECTOR), receipt["loader_sector_sha256"])
        persist_at(fd, bytes(length), start * SECTOR)
    finally:
        os.close(fd)
    receipt["loader_cleared"] = True
    durable_file(receipt_file, json_bytes(receipt))


def clear_bios_boot_storage(plan, disk, receipt_file, receipt):
    verify_bios_write_qualification(plan, disk, maintenance=False)
    boot = plan["boot"]
    start, count = boot["reserve_start"], boot["reserve_size"]
    fd = os.open(disk, os.O_RDWR | os.O_DSYNC)
    try:
        mbr, core, spans, sha256 = existing_core(fd, plan["before"])
        require_grub_first_stage(plan, mbr)
        if receipt.get("unactivated"):
            require_original_bios(plan, mbr, core, spans, sha256)
            require_original_gpt_copies(plan)
            require_bios_cleanup_sectors(read_at(fd, count * SECTOR, start * SECTOR),
                                         receipt["reserve_sector_sha256"])
        require(core == receipt["original_core"] and sha256 == receipt["original_core_sha256"]
                and all(start + count <= low or start >= high for low, high in spans),
                "original BIOS bootloader changed; preserve the reserved area for review")
        clear_bios_loader(plan, disk, receipt_file, receipt)
        clear_bios_trial_environment(plan, disk, receipt_file, receipt)
        persist_at(fd, bytes(count * SECTOR), start * SECTOR)
    finally:
        os.close(fd)


def require_bios_recovery(plan, disk):
    start = plan["boot"]["reserve_start"]
    end = bios_guard_sector(plan)
    with disk.open("rb", buffering=0) as source:
        fd = source.fileno()
        mbr, core, spans, active_digest = existing_core(fd, plan["before"])
        require_grub_first_stage(plan, mbr)
        require(core == start and all(start <= low < high <= end for low, high in spans),
                "the persistent BIOS recovery core is no longer selected in the approved extent")
        saved = json.loads(read_at(fd, SECTOR, (end + 1) * SECTOR).rstrip(b"\0"))
        saved = normalize_bios_install_record(plan, saved)
        require(saved["transaction"] == plan["transaction"] and saved["selector"] == active_digest,
                "the installed BIOS recovery core differs from its durable installation record")
        original = plan["boot"]["existing_grub"]
        if "extents" in original:
            require(grub_extent_digest(fd, original["extents"]) == original["sha256"],
                    "the preserved production GRUB core changed after installation")
        loader = saved_bios_loader(plan, saved, end, spans)
        if loader:
            loader_start, length = loader
            require(digest(read_at(fd, length, loader_start * SECTOR)) == saved["loader"],
                    "the installed BIOS recovery loader differs from its durable installation record")
        if saved.get("trial_env") is not None:
            validate_bios_trial_environment(plan, saved["trial_env"])
        return saved


def bios_production_spec(disk, partition=None, config=None, plan=None):
    require((partition is None) == (config is None),
            "the BIOS production partition and config overrides must be provided together")
    approved = approved_bios_production(plan) if plan is not None else None
    if approved is not None and partition is None:
        node = resolve_uuid(approved["uuid"])
        matches = [number for number, candidate in partition_nodes(disk).items()
                   if candidate.resolve() == node.resolve()]
        require(len(matches) == 1,
                "the approved BIOS production GRUB UUID no longer identifies one target partition; recompile the plan")
        partition, config = matches[0], approved["config"]
    production = discover_bios_production(disk, partition, config)
    if approved is not None:
        bios_trial_environment(plan, production)
    return production


def bios_trial_device(plan, disk, environment):
    environment = validate_bios_trial_environment(plan, environment)
    node = resolve_uuid(environment["uuid"])
    target_nodes = {path.resolve() for path in partition_nodes(disk).values()}
    require(node.resolve() in target_nodes,
            "the BIOS trial filesystem UUID no longer identifies a partition on the target disk")
    signature = signatures(node)
    require(signature.get("UUID", "").lower() == environment["uuid"]
            and signature.get("TYPE") == environment["filesystem"],
            "the BIOS trial filesystem type or UUID changed after selector approval")
    return node


def require_bios_trial_file_absent(plan, disk, environment):
    node = bios_trial_device(plan, disk, environment)
    mountpoints = capture("findmnt", "--noheadings", "--output", "TARGET", "--source", node).splitlines()
    config = Path(environment["config"].lstrip("/"))
    for mountpoint in mountpoints:
        root = Path(mountpoint)
        if (root / config).is_file():
            _, _, path, _ = bios_trial_paths(root, environment)
            require(not os.path.lexists(path),
                    f"transaction-owned BIOS trial path already exists: {environment['path']}")
            return
    require(False, "the approved BIOS GRUB config is not present on its filesystem")


def bios_trial_paths(root, environment):
    root = Path(root).resolve(strict=True)
    config = root / environment["config"].lstrip("/")
    path = root / environment["path"].lstrip("/")
    parent = path.parent.resolve(strict=True)
    try:
        parent.relative_to(root)
    except ValueError as exc:
        raise ValueError("the BIOS trial environment directory escaped its filesystem") from exc
    require(config.is_file() and not config.is_symlink(),
            "the approved BIOS GRUB config is missing from its filesystem")
    return root, config, path, parent


@contextlib.contextmanager
def mounted_bios_trial_filesystem(node, environment, options):
    try:
        mountpoints = capture("findmnt", "--noheadings", "--output", "TARGET", "--source", node).splitlines()
    except subprocess.CalledProcessError:
        mountpoints = []
    config = Path(environment["config"].lstrip("/"))
    for mountpoint in mountpoints:
        root = Path(mountpoint)
        config_file = root / config
        if not config_file.is_file() or config_file.is_symlink():
            continue
        filesystem = capture("findmnt", "--noheadings", "--output", "FSTYPE", "--target", root)
        mount_options = set(capture("findmnt", "--noheadings", "--output", "OPTIONS", "--target", root).split(","))
        require(filesystem == environment["filesystem"] and "rw" in mount_options,
                f"the BIOS trial filesystem is mounted read-only or changed at {root}")
        yield root
        return
    with mounted(node, environment["filesystem"], options) as root:
        yield root


def write_bios_trial_environment(plan, disk, environment, *, retry=False):
    environment = validate_bios_trial_environment(plan, environment)
    node = bios_trial_device(plan, disk, environment)
    once = bios_trial_data(plan, "once")
    with mounted_bios_trial_filesystem(node, environment, "rw,nodev,nosuid,noexec") as root:
        root, config, path, parent = bios_trial_paths(root, environment)

        existing = b""
        flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        if os.path.lexists(path):
            require(not path.is_symlink(), "the BIOS transaction trial path is a symlink")
            fd = os.open(path, flags)
            created = False
        else:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        try:
            metadata = os.fstat(fd)
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                    and metadata.st_size <= len(once),
                    "the BIOS transaction trial path is not a private regular file")
            if not created and not retry:
                while len(existing) < metadata.st_size:
                    chunk = os.pread(fd, metadata.st_size - len(existing), len(existing))
                    require(chunk, "the BIOS transaction trial file returned a short read")
                    existing += chunk
                require(once.startswith(existing),
                        "the BIOS transaction trial file has unexpected contents; preserve it for review")
            offset = 0
            while offset < len(once):
                written = os.pwrite(fd, once[offset:], offset)
                require(written > 0, "could not write the complete BIOS transaction trial environment")
                offset += written
            os.ftruncate(fd, len(once))
            os.fchmod(fd, 0o600)
            try:
                label = os.getxattr(config, "security.selinux", follow_symlinks=False)
            except OSError as exc:
                if exc.errno not in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}:
                    raise
                label = None
            if label is not None:
                os.setxattr(fd, "security.selinux", label)
            os.fsync(fd)
            metadata = os.fstat(fd)
            require(metadata.st_size == len(once) and metadata.st_blocks * 512 >= len(once),
                    "the BIOS transaction trial file is not fully allocated")
            data_start = os.lseek(fd, 0, os.SEEK_DATA)
            hole_start = os.lseek(fd, 0, os.SEEK_HOLE)
            require(data_start == 0 and hole_start >= len(once),
                    "the BIOS transaction trial file contains a sparse extent")
        finally:
            os.close(fd)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        _sync_filesystem(root)


def read_bios_trial_file(path):
    require(not Path(path).is_symlink(), "the BIOS transaction trial path is a symlink")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(fd)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and metadata.st_size <= 1024,
                "the BIOS transaction trial path is not a private regular file")
        data = bytearray()
        while len(data) < metadata.st_size:
            chunk = os.pread(fd, metadata.st_size - len(data), len(data))
            require(chunk, "the BIOS transaction trial file returned a short read")
            data.extend(chunk)
        return bytes(data)
    finally:
        os.close(fd)


def clear_bios_trial_environment(plan, disk, receipt_file, receipt):
    environment = receipt.get("trial_env")
    if environment is None or receipt.get("trial_cleared"):
        return
    environment = validate_bios_trial_environment(plan, environment)
    node = bios_trial_device(plan, disk, environment)
    phase = receipt["phase"]
    started = receipt.get("trial_clear_started", False)
    require(type(started) is bool, "cleanup receipt has an invalid BIOS trial-file cleanup state")
    if not started:
        with mounted_bios_trial_filesystem(node, environment, "rw,nodev,nosuid,noexec") as root:
            _, _, path, _ = bios_trial_paths(root, environment)
            if os.path.lexists(path):
                content = read_bios_trial_file(path)
                valid = {bios_trial_data(plan, "once"), bios_trial_data(plan, "consumed")}
                require(any(value.startswith(content) for value in valid),
                        "the BIOS transaction trial file changed; preserve it for review")
                if phase == "complete":
                    require(content == bios_trial_data(plan, "consumed"),
                            "the admitted BIOS candidate did not consume its trial marker")
            else:
                require(phase == "aborted",
                        "the admitted BIOS candidate trial marker is missing before cleanup")
        receipt["trial_clear_started"] = True
        durable_file(receipt_file, json_bytes(receipt))
    with mounted_bios_trial_filesystem(node, environment, "rw,nodev,nosuid,noexec") as root:
        root, _, path, _ = bios_trial_paths(root, environment)
        if os.path.lexists(path):
            content = read_bios_trial_file(path)
            valid = {bios_trial_data(plan, "once"), bios_trial_data(plan, "consumed")}
            require(any(value.startswith(content) for value in valid),
                    "the BIOS transaction trial file changed during cleanup")
            path.unlink()
            parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            _sync_filesystem(root)
        receipt["trial_cleared"] = True
        durable_file(receipt_file, json_bytes(receipt))


def padded(data, sector=SECTOR):
    return data + bytes(-len(data) % sector)


def require_physical_bios_workspace(plan, disk, journal):
    boot = plan["boot"]
    profile = boot.get("write_qualification", {}).get("profile", {})
    if profile.get("scope") != "platform":
        return
    if boot.get("workspace_source") == "explicit":
        require(type(boot.get("reserve_start")) is int and type(boot.get("reserve_size")) is int
                and boot["reserve_size"] > 0,
                "physical BIOS plan has no explicitly approved recovery extent")
        require(not {"loader_start", "loader_size"} & boot.keys(),
                "physical BIOS loader must fit inside the explicitly approved recovery extent; re-plan")
        return

    with Path(disk).open("rb", buffering=0) as source:
        mbr = read_at(source.fileno(), SECTOR, 0)
    current, = struct.unpack_from("<Q", mbr, BIOS_CORE_POINTER)
    require(current == boot.get("reserve_start"),
            "physical BIOS activation requires explicitly approved reserve_start and reserve_size; re-plan")
    record = journal.latest()
    require(record.get("phase") == "scheduled",
            "physical BIOS activation requires explicitly approved reserve_start and reserve_size; re-plan")
    require_bios_recovery(plan, disk)


def install_bios(plan, disk, options, directory, *, source_images=None, udev_rules_sha256=None):
    require(not Path("/sys/firmware/efi").exists(), "the BIOS installer requires a legacy booted host")
    verify_bios_write_qualification(plan, disk, maintenance=False)
    has_production_override = bool(options.production_partition or options.production_config)
    if has_production_override:
        production = bios_production_spec(disk, options.production_partition, options.production_config, plan=plan)
    elif approved_bios_first_stage(plan) is None:
        production = bios_production_spec(disk, plan=plan)
    else:
        production = None
    boot = plan["boot"]
    start = boot["reserve_start"]
    end = start + boot["reserve_size"]
    payload_end = bios_guard_sector(plan)
    marker_offset = (payload_end + 1) * SECTOR
    if options.image_uuid:
        ensure_local_source(plan, options, uefi=False, source_images=source_images)
    artifact = options.images / "bios-selector.bin"
    manifest = options.images / "bios-selector.json"
    loader_start = None
    candidate_env = None
    if artifact.is_file() and manifest.is_file():
        core = artifact.read_bytes()
        artifact_record = json.loads(manifest.read_bytes())
        require(isinstance(artifact_record, dict), "BIOS selector build manifest is not an object")
        loader_start = artifact_record.get("loader_start")
        network, payload, payload_start, separate = bios_network_payload(
            plan, options.images, separate=loader_start is not None,
        )
        require(separate == (loader_start is not None) and
                (not separate or payload_start == loader_start),
                "prebuilt BIOS selector loader placement differs from its manifest")
        require_bios_size(plan, len(core), len(payload), loader_start=loader_start)
        if artifact_record.get("version") == 2:
            live_production = bios_production_spec(
                disk, options.production_partition, options.production_config, plan=plan,
            )
            candidate_env = bios_trial_environment(plan, live_production)
            require(artifact_record.get("trial_env") == candidate_env,
                    "the approved BIOS candidate filesystem, config path or type changed; rebuild the selector")
            require_bios_trial_file_absent(plan, disk, candidate_env)
            expected_record = bios_artifact_record(
                plan, options.images, core, loader_start=loader_start, trial_env=candidate_env,
            )
            require(artifact_record == expected_record,
                    "prebuilt BIOS selector or recovery payload differs from its build manifest")
        else:
            require(artifact_record == bios_artifact_record(
                plan, options.images, core, loader_start=loader_start,
            ), "prebuilt BIOS selector or recovery payload differs from its build manifest")
            if production is not None:
                core, payload, payload_start, loader_start = compile_bios_selector(
                    plan, options, production, directory,
                )
    else:
        require(production is not None,
                "build the BIOS selector on the production host before activation; the bundle needs "
                "bios-selector.bin and bios-selector.json")
        candidate_env = bios_trial_environment(plan, production)
        require_bios_trial_file_absent(plan, disk, candidate_env)
        core, payload, payload_start, loader_start = compile_bios_selector(
            plan, options, production, directory, candidate_env=candidate_env,
        )
    data = bytearray(padded(core))
    struct.pack_into("<QHH", data, FIRST_BLOCKLIST, start + 1, len(data) // SECTOR - 1, 0x820)
    struct.pack_into("<QHH", data, FIRST_BLOCKLIST - 12, 0, 0, 0)
    fd = os.open(disk, os.O_RDWR | os.O_DSYNC)
    try:
        current_sector = read_at(fd, SECTOR, 0)
        require_grub_first_stage(plan, current_sector)
        current, = struct.unpack_from("<Q", current_sector, BIOS_CORE_POINTER)
        marker = read_at(fd, SECTOR, marker_offset)
        journal = Journal(plan, disk)
        if current == start:
            record = journal.latest()
            saved_install = require_bios_recovery(plan, disk)
            if candidate_env is not None:
                require(saved_install.get("trial_env") == candidate_env,
                        "the active BIOS selector has a different candidate filesystem identity")
            if loader_start is not None:
                verify_bios_loader_extent(fd, plan, loader_start, payload, boot["existing_grub"]["extents"],
                                          replay=True)
            require(record["phase"] == "scheduled" and read_at(fd, len(data), start * SECTOR) == data
                    and (not payload or read_at(fd, len(payload), payload_start * SECTOR) == payload),
                    "the BIOS selector is already active with different bytes or transaction state")
            print("repart: BIOS selector is already installed and scheduled")
            return
        mbr, previous, spans, expected = existing_core(fd, plan["before"])
        captured = approved_bios_first_stage(plan)
        require(captured is None or captured == mbr,
                "the saved original BIOS sector differs from the running installation; recompile the plan")
        planned_grub = plan["boot"].get("existing_grub")
        observed_grub = {"core": previous, "extents": [list(span) for span in spans], "sha256": expected}
        require(planned_grub and all(planned_grub.get(key) == value for key, value in observed_grub.items()),
                "the installed GRUB allocation changed after planning; compile and approve a new plan")
        require(all(end <= low or start >= high for low, high in spans),
                "the reserved BIOS range intersects the installed GRUB blocklist")
        saved_record = {"transaction": plan["transaction"], "core": previous, "spans": spans, "sha256": expected,
                        "selector": digest(data), "loader": digest(payload), "loader_bytes": len(payload)}
        if loader_start is not None:
            saved_record["loader_start"] = loader_start
        if candidate_env is not None:
            saved_record["trial"] = [
                candidate_env["uuid"], candidate_env["config"], candidate_env["filesystem"],
            ]
        saved = json_bytes(saved_record) + b"\n"
        require(len(saved) <= SECTOR, "old bootloader and staged selector description exceed one sector")
        saved = saved.ljust(SECTOR, b"\0")
        if loader_start is not None:
            require(boot["existing_grub"].get("extents") == [list(span) for span in spans],
                    "the separate BIOS loader plan has stale GRUB blocklist spans")
            verify_bios_loader_extent(fd, plan, loader_start, payload, spans, replay=marker == saved)
        if marker != saved:
            require(not any(read_at(fd, (end - start) * SECTOR, start * SECTOR)),
                    "the reserved BIOS extent is occupied by an unknown stage")
        if plan["before"]["label"] == "gpt":
            from partition_table import verify_gpt_copy_state

            verify_gpt_copy_state(disk, plan["before"]["sector"], plan["before"]["blocks"],
                                  plan.get("approved_gpt_states"))
        if marker != saved:
            persist_at(fd, saved, marker_offset)
        if plan["before"]["label"] == "gpt":
            verify_gpt_copy_state(disk, plan["before"]["sector"], plan["before"]["blocks"],
                                  plan.get("approved_gpt_states"))
        persist_at(fd, data, start * SECTOR)
        if payload:
            persist_at(fd, payload, payload_start * SECTOR)
        journal.persist("scheduled", initial=True)
        fence_services(plan, udev_rules_sha256=udev_rules_sha256)
        if plan["before"]["label"] == "gpt":
            verify_gpt_copy_state(disk, plan["before"]["sector"], plan["before"]["blocks"],
                                  plan.get("approved_gpt_states"))
        verify_bios_write_qualification(plan, disk, maintenance=False)
        switch_bios(fd, mbr, start)
    finally:
        os.close(fd)
    if loader_start is not None:
        print(f"repart: BIOS selector uses separate iPXE extent at sector {loader_start}")
    print(f"repart: BIOS selector installed ({len(data)} core bytes, {len(payload)} network bytes)")


def finish_boot(plan, disk, journal):
    boot = plan["boot"]
    record = journal.latest()
    require(record["phase"] in {"scheduled", "backed-up", "candidate", "complete", "aborted"},
            "transaction is not ready for production")
    aborted = record["phase"] in {"scheduled", "backed-up", "aborted"}
    verify_running(plan, disk, aborted)
    if aborted:
        journal.persist("aborted", record["manifest"])
    else:
        journal.persist("complete", record["manifest"])
    if boot["mode"] == "uefi":
        efi_installation(plan, journal)
        set_efi_variable("--bootorder", "BootOrder", original_efi_order(boot))
    else:
        start = boot["reserve_start"]
        marker_offset = (bios_guard_sector(plan) + 1) * SECTOR
        fd = os.open(disk, os.O_RDWR | os.O_DSYNC)
        try:
            saved = json.loads(read_at(fd, SECTOR, marker_offset).rstrip(b"\0"))
            require(saved["transaction"] == plan["transaction"], "BIOS handoff has another transaction ID")
            loader = saved_bios_loader(plan, saved, bios_guard_sector(plan))
            if loader:
                loader_start, loader_bytes = loader
                require(digest(read_at(fd, loader_bytes, loader_start * SECTOR)) == saved["loader"],
                        "the BIOS recovery loader changed before production handoff")
            for low, high in saved["spans"]:
                require(high <= start or low >= start + boot["reserve_size"],
                        "saved bootloader blocks overlap the reserved area")
            require(grub_extent_digest(fd, saved["spans"]) == saved["sha256"],
                    "original GRUB core changed during the transaction")
            mbr = read_at(fd, SECTOR, 0)
            require_grub_first_stage(plan, mbr)
            current, = struct.unpack_from("<Q", mbr, BIOS_CORE_POINTER)
            require(current in {start, saved["core"]}, "unexpected BIOS first-stage pointer")
            if current != saved["core"]:
                verify_bios_write_qualification(plan, disk)
                switch_bios(fd, mbr, saved["core"])
        finally:
            os.close(fd)
    print("repart: original production boot path restored; donor backup retained")


def require_original_gpt_copies(plan):
    from partition_table import verify_gpt_copy_state

    for member, target in resolved_members(plan):
        before = member["before"]
        if before["label"] == "gpt":
            original = member["approved_gpt_states"][0]
            require(verify_gpt_copy_state(target, before["sector"], before["blocks"], [original]) == original,
                    "an original GPT copy is missing; preserve recovery storage")


def require_original_bios(plan, mbr, core, spans, checksum):
    approved = plan["boot"]["existing_grub"]
    require(mbr == approved_bios_first_stage(plan) and core == approved["core"]
            and [list(span) for span in spans] == approved["extents"] and checksum == approved["sha256"],
            "the original BIOS boot path differs from the approved sector and GRUB core")


def require_unactivated_install(plan, disk, record):
    from production import unactivated_fence

    require(record["phase"] == "scheduled"
            and record["sequence"] == 0 and record["manifest"] is None
            and not record["layout"] and not record["finished"] and not record.get("capacity_scratch"),
            "the transaction progressed beyond its initial installation; preserve recovery storage")
    verify_running(plan, disk, aborted=True)
    unactivated_fence(plan)
    require_original_gpt_copies(plan)


def require_unactivated_bios(plan, disk, record):
    require_unactivated_install(plan, disk, record)
    boot = plan["boot"]
    start = boot["reserve_start"]
    guard = bios_guard_sector(plan)
    guard_offset = (guard - start) * SECTOR
    with disk.open("rb", buffering=0) as source:
        fd = source.fileno()
        mbr, core, spans, checksum = existing_core(fd, plan["before"])
        require_original_bios(plan, mbr, core, spans, checksum)
        raw = read_at(fd, boot["reserve_size"] * SECTOR, start * SECTOR)
        require(decode_slot(plan, raw[-2 * SLOT_SIZE:-SLOT_SIZE]) == record
                and decode_slot(plan, raw[-SLOT_SIZE:]) == record,
                "the two initial BIOS journal copies do not agree; preserve recovery storage")
        require(raw[guard_offset:guard_offset + SECTOR] == bios_guard_data(plan, "safe"),
                "the BIOS boot guard does not authorize the original installation")
        saved = normalize_bios_install_record(
            plan, json.loads(raw[guard_offset + SECTOR:guard_offset + 2 * SECTOR].rstrip(b"\0")),
        )
        require(saved.get("transaction") == plan["transaction"] and saved.get("core") == core
                and saved.get("spans") == [list(span) for span in spans] and saved.get("sha256") == checksum,
                "the staged BIOS boot storage differs from the approved installation")
        next_sector, count, segment = struct.unpack_from("<QHH", raw, FIRST_BLOCKLIST)
        selector_end = (1 + count) * SECTOR
        require(next_sector == start + 1 and segment == 0x820 and 0 < count < guard - start
                and digest(raw[:selector_end]) == saved.get("selector"),
                "the staged BIOS selector changed; preserve recovery storage")
        loader = saved_bios_loader(plan, saved, guard)
        padding_end = guard_offset
        proof = {}
        if loader:
            loader_start, loader_bytes = loader
            if "loader_start" in saved:
                loader_data = read_at(fd, loader_bytes, loader_start * SECTOR)
                proof["loader_sector_sha256"] = bios_sector_hashes(loader_data)
            else:
                padding_end = (loader_start - start) * SECTOR
                require(selector_end <= padding_end and padding_end + loader_bytes == guard_offset,
                        "the staged BIOS loader overlaps other recovery data")
                loader_data = raw[padding_end:guard_offset]
            require(digest(loader_data) == saved.get("loader"),
                    "the staged BIOS loader changed; preserve recovery storage")
        require(not any(raw[selector_end:padding_end])
                and not any(raw[guard_offset + 2 * SECTOR:-2 * SLOT_SIZE]),
                "the staged BIOS extent has unowned data; preserve recovery storage")
    proof["reserve_sector_sha256"] = bios_sector_hashes(raw)
    return saved, loader, proof


def require_unactivated_efi_order(plan):
    boot = plan["boot"]
    order, current = efi_order()
    live = efi_entry_digests()
    selected = order.split(",")
    original = boot["order"].split(",")
    # Firmware can prune a removed disk's option and its order entry together.
    surviving = [entry for entry in original if entry in live or entry in selected]
    require(current == boot["original"] and selected == surviving,
            "the original EFI boot path is not exclusively selected; preserve recovery storage")
    approved = boot["entry_digests"]
    require(current in approved
            and all(live.get(entry) == approved.get(entry) for entry in selected),
            "the original EFI load options changed; preserve recovery storage")
    return live


@contextlib.contextmanager
def efi_cleanup_directory(plan, disk):
    selector_disk, number, node = selector_esp(plan, disk)
    table = geometry(selector_disk)
    partition = next((item for item in table["partitions"] if item["number"] == number), None)
    require(partition is not None and partition["type"] == ESP_TYPE
            and partition["uuid"].lower() == plan["boot"]["partition_uuid"].lower(),
            "the selector ESP changed; preserve recovery storage")
    mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", node)
    with contextlib.ExitStack() as stack:
        root = Path(mountpoint) if mountpoint else stack.enter_context(
            mounted(node, "vfat", "rw,nodev,nosuid,noexec"))
        yield root / EFI_DIRECTORY, selector_disk, table, number


def require_unactivated_uefi(plan, disk, journal, record):
    require_unactivated_install(plan, disk, record)
    require_unactivated_efi_order(plan)
    saved = efi_installation(plan, journal)
    require(saved.get("handoff_stage", "original") == "original"
            and not any(saved.get(key) for key in (
                "handoff_entry", "handoff_final_entry", "handoff_previous_entry",
                "handoff_probe", "handoff_proofs",
            )), "an EFI handoff has started; preserve recovery storage")
    entry = saved["entry"]
    require(transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose")) == [entry],
            "the staged EFI option is missing or ambiguous; preserve recovery storage")
    load_hash = saved.get("entry_load_option_sha256")
    require(load_hash, "the staged EFI load option has no recorded identity")
    with journal.files() as locations:
        require(len(locations) == 2 and journal.read_records(locations) == [record, record],
                "the two initial EFI journal copies do not agree; preserve recovery storage")
    with efi_cleanup_directory(plan, disk) as (directory, selector_disk, table, number):
        _verify_selector_entry(plan, entry, selector_disk, table, number,
                               plan["boot"]["partition_uuid"], load_hash)
        require(saved.get("asset") in (None, "ipxe.efi"), "unexpected staged EFI asset name")
        names = _selector_file_names(saved) | {"install.json"}
        require({file.name for file in directory.iterdir()} == names,
                "the staged EFI directory contains missing or unexpected files; preserve recovery storage")
        files = {name: hash_path(directory / name) for name in names}
        require(files["repart.efi"] == saved["selector_sha256"]
                and files.get("ipxe.efi") == saved.get("asset_sha256"),
                "the staged EFI selector or loader changed; preserve recovery storage")
    return {"efi_entry": entry, "efi_entry_sha256": load_hash, "efi_files": files}


def clear_unactivated_uefi(plan, disk, receipt):
    require_original_gpt_copies(plan)
    live = require_unactivated_efi_order(plan)
    entry = receipt["efi_entry"]
    entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    require(not entries or entries == [entry], "unexpected transaction EFI options; preserve recovery storage")
    if entry.upper() in live:
        require(entries == [entry] and live[entry.upper()] == receipt["efi_entry_sha256"],
                "the staged EFI option changed; preserve recovery storage")
    with efi_cleanup_directory(plan, disk) as (directory, _, _, _):
        files = receipt["efi_files"]
        allowed = {"repart.efi", "ipxe.efi", "install.json", "slot0.env", "slot1.env"}
        current = list(directory.iterdir()) if directory.exists() else []
        require(all(file.name in allowed and file.name in files
                    and file.is_file() and not file.is_symlink()
                    and hash_path(file) == files[file.name] for file in current),
                "the staged EFI directory changed; preserve recovery storage")
        if entries:
            remove_efi_entry(plan["transaction"], entry)
            require(entry.upper() not in require_unactivated_efi_order(plan),
                    "the staged EFI option was not removed")
        for file in current:
            file.unlink()
        if directory.exists():
            _sync_filesystem(directory)
            directory.rmdir()
        _sync_filesystem(directory.parent)


def clear_finalized_uefi(plan, disk, journal, receipt_file, receipt):
    require_efi_handoff(plan)
    entry = receipt["efi_entry"]
    expected = receipt.get("efi_entry_sha256")
    live = efi_entry_digests().get(entry.upper())
    entries = transaction_efi_entries(plan["transaction"], capture("efibootmgr", "--verbose"))
    require(entries == ([entry] if live else []),
            "unexpected transaction EFI options; preserve recovery storage")
    require(not live or expected is None or live == expected,
            "the finalized EFI option changed; preserve recovery storage")

    # The pending receipt must survive removal of the journal and install record.
    with efi_cleanup_directory(plan, disk) as (directory, selector_disk, table, number):
        owned = {"repart.efi", "ipxe.efi", "install.json", "slot0.env", "slot1.env"}
        if directory.exists():
            require({file.name for file in directory.iterdir()} <= owned,
                    "protected EFI directory has unexpected files; preserve it for review")
        if live and expected is None:
            saved = efi_installation(plan, journal)
            require(saved["entry"] == entry, "the finalized EFI option is no longer recorded by this transaction")
            confirmed = _verify_selector_entry(plan, entry, selector_disk, table, number,
                                               plan["boot"]["partition_uuid"],
                                               saved.get("entry_load_option_sha256"))
            require(confirmed == live, "the finalized EFI option changed during cleanup")
            receipt["efi_entry_sha256"] = confirmed
            durable_file(receipt_file, json_bytes(receipt))
        if live:
            remove_efi_entry(plan["transaction"], entry)
            require(entry.upper() not in efi_entry_digests(), "the finalized EFI option was not removed")
        if directory.exists():
            for name in owned:
                with contextlib.suppress(FileNotFoundError):
                    (directory / name).unlink()
            _sync_filesystem(directory)
            directory.rmdir()
        _sync_filesystem(directory.parent)


def cleanup_boot(plan, disk, journal):
    receipt_dir = Path("/var/lib/repart", plan["transaction"])
    receipt_file = receipt_dir / "boot-cleanup.json"
    fingerprint = digest(json_bytes(plan))
    if receipt_file.is_file():
        receipt = json.loads(receipt_file.read_bytes())
        require(receipt["plan"] == fingerprint, "cleanup receipt belongs to another plan")
        verify_running(plan, disk, receipt["phase"] == "aborted")
        if receipt["status"] == "complete":
            claim_targets(plan, release=True)
            print("repart: boot cleanup already complete")
            return
    else:
        record = journal.latest()
        unactivated = record["phase"] == "scheduled"
        bios = plan["boot"]["mode"] == "bios"
        if unactivated:
            if bios:
                saved, loader, proof = require_unactivated_bios(plan, disk, record)
            else:
                proof = require_unactivated_uefi(plan, disk, journal, record)
        else:
            require(record["phase"] in {"complete", "aborted"}, "only a finalized production generation can be cleaned up")
            finish_boot(plan, disk, journal)
        receipt = {"version": 1, "plan": fingerprint, "phase": "aborted" if unactivated else record["phase"],
                   "manifest": record["manifest"],
                   "status": "cleanup pending", "services_cleaned": False}
        if unactivated:
            receipt.update(proof, unactivated=True)
        if bios:
            if unactivated:
                core, sha256 = saved["core"], saved["sha256"]
            else:
                with disk.open("rb", buffering=0) as source:
                    fd = source.fileno()
                    _, core, _, sha256 = existing_core(fd, plan["before"])
                    marker_offset = (bios_guard_sector(plan) + 1) * SECTOR
                    saved = normalize_bios_install_record(
                        plan, json.loads(read_at(fd, SECTOR, marker_offset).rstrip(b"\0")),
                    )
                    loader = saved_bios_loader(plan, saved, bios_guard_sector(plan))
            receipt.update(original_core=core, original_core_sha256=sha256)
            if not unactivated and saved.get("trial_env") is not None:
                receipt["trial_env"] = validate_bios_trial_environment(plan, saved["trial_env"])
            if loader and "loader_start" in saved:
                loader_start, loader_bytes = loader
                receipt.update(loader_start=loader_start, loader_bytes=loader_bytes,
                               loader_sha256=saved["loader"], loader_clear_started=False)
        elif not unactivated:
            saved = efi_installation(plan, journal)
            receipt.update(efi_entry=saved["entry"], efi_entry_sha256=saved.get("entry_load_option_sha256"))
        receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        durable_file(receipt_file, json_bytes(receipt))
    _fsync_directory(receipt_dir)
    _fsync_directory(receipt_dir.parent)
    if not receipt["services_cleaned"]:
        from production import cleanup

        cleanup(plan, journal=journal, disk=disk, confirm_healthy=True,
                unactivated=receipt.get("unactivated", False))
        receipt["services_cleaned"] = True
        durable_file(receipt_file, json_bytes(receipt))
    if plan["boot"]["mode"] == "uefi":
        entry = receipt["efi_entry"]
        require(isinstance(entry, str) and re.fullmatch(r"[A-Fa-f0-9]{4}", entry), "invalid EFI cleanup entry")
        if receipt.get("unactivated"):
            clear_unactivated_uefi(plan, disk, receipt)
        else:
            clear_finalized_uefi(plan, disk, journal, receipt_file, receipt)
    else:
        clear_bios_boot_storage(plan, disk, receipt_file, receipt)
    receipt.pop("reserve_sector_sha256", None)
    receipt.pop("loader_sector_sha256", None)
    receipt.pop("efi_files", None)
    receipt["status"] = "complete"
    durable_file(receipt_file, json_bytes(receipt))
    claim_targets(plan, release=True)
    if receipt.get("unactivated"):
        print(f"repart: cancelled the unactivated {plan['boot']['mode'].upper()} install; receipt at {receipt_file}")
    else:
        print(f"repart: released transaction boot storage; retained donor and receipt at {receipt_file}")


def release_donor(plan, disk):
    require(plan["retention"] == "release-after-health-check", "the approved plan retains the donor generation")
    path = Path("/var/lib/repart", plan["transaction"], "boot-cleanup.json")
    receipt = json.loads(path.read_bytes())
    require(receipt["plan"] == digest(json_bytes(plan)) and receipt["status"] == "complete"
            and receipt["phase"] == "complete" and receipt["manifest"], "an admitted and cleaned production generation is required")
    verify_running(plan, disk)
    if receipt.get("donor_released"):
        print("repart: donor already released")
        return
    with Donor(plan, disk).open() as store:
        store.remove_transaction(plan["transaction"], plan)
    receipt["donor_released"] = True
    durable_file(path, json_bytes(receipt))
    print("repart: released this transaction's donor generation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    install = commands.add_parser("install")
    install.add_argument("plan")
    install.add_argument("--images", type=Path, required=True)
    install.add_argument("--local-source-images", type=Path,
                         help="mounted FAT transaction directory containing the verified local boot files")
    install.add_argument("--approve", required=True,
                         help="SHA-256 printed by publish-activation for the complete immutable generation")
    install.add_argument("--modules", type=Path)
    install.add_argument("--sign-cert", type=Path)
    install.add_argument("--production-partition", type=int)
    install.add_argument("--production-config")
    install.add_argument("--reboot", action="store_true", help="reboot cleanly after successful activation")
    build = commands.add_parser("build-uefi", help="build the compact EFI selector without changing a host")
    build.add_argument("plan")
    build.add_argument("--images", type=Path, required=True)
    build.add_argument("--sign-key", type=Path)
    build.add_argument("--sign-cert", type=Path)
    bios = commands.add_parser("build-bios", help="build the BIOS selector and bind it to the approved recovery bundle")
    bios.add_argument("plan")
    bios.add_argument("--images", type=Path, required=True)
    bios.add_argument("--modules", type=Path)
    bios.add_argument("--production-partition", type=int)
    bios.add_argument("--production-config")
    classify = commands.add_parser("classify-plan", help="print the pre-build plan identity; this is not install approval")
    classify.add_argument("plan")
    publish = commands.add_parser("publish-activation", help="verify and atomically publish a complete activation generation")
    publish.add_argument("plan")
    publish.add_argument("--images", type=Path, required=True, help="unpublished staging bundle")
    publish.add_argument("--output", type=Path, required=True, help="new immutable activation directory")
    finish = commands.add_parser("finish")
    finish.add_argument("plan")
    cleanup = commands.add_parser("cleanup", help="release protected bootstrap storage after checking production")
    cleanup.add_argument("plan")
    cleanup.add_argument("--confirm-healthy", action="store_true", required=True)
    release = commands.add_parser("release-donor", help="release the admitted transaction's backup when authorized")
    release.add_argument("plan")
    release.add_argument("--confirm-healthy", action="store_true", required=True)
    handoff = commands.add_parser("candidate", help="stage a one-time boot of verified production")
    handoff.add_argument("plan")
    handoff.add_argument("--retry-approved", metavar="PLAN_SHA256",
                         help="retry a candidate after diagnosing the previous boot attempt")
    options = parser.parse_args()
    try:
        plan = load_plan(options.plan)
        if options.action == "classify-plan":
            print(f"repart: plan classification SHA-256 {classify_plan(options.plan)}")
            return 0
        if options.action == "publish-activation":
            activation_digest = publish_generation(options.images, options.output, plan)
            print(f"repart: published activation SHA-256 {activation_digest} at {options.output}")
            return 0
        if options.action == "build-uefi":
            ensure_unpublished(options.images)
            build_uefi(plan, options)
            return 0
        if options.action == "build-bios":
            ensure_unpublished(options.images)
            build_bios(plan, options)
            return 0
        if options.action == "install":
            require(os.geteuid() == 0, "install requires root")
            activation_images = options.images
            if plan["recovery"]["source"] == "local":
                source_images = options.local_source_images or activation_images
            else:
                require(options.local_source_images is None,
                        "--local-source-images applies only to local recovery-image plans")
                source_images = activation_images
            scratch = os.environ.get("TMPDIR") or "/run"
            with verified_generation(activation_images, plan, options.approve, scratch=scratch) as private_images:
                options.images = private_images
                options.image_uuid = plan["recovery"].get("uuid")
                if plan["recovery"]["source"] == "local":
                    verify_local_source_assets(plan, options, private_images, source_images)
                from production import require_supported_udev_rules

                udev_rules_sha256 = require_supported_udev_rules(Path("/"), plan=plan)
                disk = disk_path(plan["target"])
                with transaction_lock(plan):
                    journal = Journal(plan, disk)
                    cleanup_receipt = Path("/var/lib/repart", plan["transaction"], "boot-cleanup.json")
                    require(not cleanup_receipt.exists() and not cleanup_receipt.is_symlink(),
                            "this transaction already began cleanup; prepare a new transaction to activate recovery")
                    require_geometry(plan, "before")
                    root_device = require_root_disk(disk)
                    production_security(plan)
                    guard = root_growth_guard(plan["before"], plan["after"], root_device, partition_nodes(disk))
                    require(guard == plan.get("security", {}).get("root_growth_guard"),
                            "cloud-init root growth policy changed; compile and approve a new plan")
                    require_physical_bios_workspace(plan, disk, journal)
                    claim_targets(plan)
                    if plan["boot"]["mode"] == "uefi":
                        install_uefi(plan, disk, options, source_images=source_images,
                                     udev_rules_sha256=udev_rules_sha256)
                    else:
                        with tempfile.TemporaryDirectory(prefix="repart-bootstrap-", dir=scratch) as directory:
                            install_bios(plan, disk, options, Path(directory), source_images=source_images,
                                         udev_rules_sha256=udev_rules_sha256)
                    if options.reboot:
                        run("systemctl", "reboot")
            return 0
        require(os.geteuid() == 0, "install and finish require root")
        disk = disk_path(plan["target"])
        with transaction_lock(plan):
            journal = Journal(plan, disk)
            if options.action == "finish":
                finish_boot(plan, disk, journal)
            elif options.action == "cleanup":
                cleanup_boot(plan, disk, journal)
            elif options.action == "release-donor":
                release_donor(plan, disk)
            elif options.action == "candidate":
                fingerprint = digest(json_bytes(plan))
                require(f"repart.maintenance={fingerprint}" in Path("/proc/cmdline").read_text().split(),
                        "candidate selection must run in this transaction's maintenance environment")
                require(options.retry_approved is None or options.retry_approved == fingerprint,
                        "candidate retry approval does not match the plan")
                authorize_candidate(plan, disk, journal, retry=options.retry_approved is not None)
        return 0
    except (DonorError, OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"repart: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
