#!/usr/bin/env python3
"""Write primary MBR or dual-copy GPT metadata with a recoverable order."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import uuid
import zlib


GPT_HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
GPT_SIGNATURE = b"EFI PART"
MBR_ENTRY_OFFSET = 446
MBR_ENTRY_BYTES = 64


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _run(*arguments, input_text=None):
    subprocess.run(
        [str(argument) for argument in arguments], input=input_text, text=True, check=True,
    )


def _table_script(table, image, table_length=None):
    label = table.get("label")
    sector_size = table.get("sector")
    require(label in {"gpt", "dos"}, "only GPT and primary MBR layouts are supported")
    require(type(sector_size) is int and sector_size >= 512 and sector_size & (sector_size - 1) == 0,
            "logical sector size must be a power of two of at least 512 bytes")
    label_id = table.get("id")
    require(isinstance(label_id, str) and label_id, "partition table ID is required")

    lines = [f"label: {label}", f"label-id: {label_id}", "unit: sectors"]
    if sector_size != 512:
        lines.append(f"sector-size: {sector_size}")
    if label == "gpt":
        first = table.get("first")
        last = table.get("last")
        require(type(first) is int and type(last) is int and 2 <= first <= last,
                "invalid GPT usable range")
        lines.extend((f"first-lba: {first}", f"last-lba: {last}"))
        if table_length is not None:
            lines.append(f"table-length: {table_length}")
    lines.append("")

    partitions = table.get("partitions")
    require(isinstance(partitions, list), "partitions must be a list")
    numbers = set()
    for entry in partitions:
        require(isinstance(entry, dict), "partition entry must be an object")
        number = entry.get("number")
        start, size = entry.get("start"), entry.get("size")
        require(type(number) is int and number > 0 and number not in numbers,
                "partition numbers must be unique positive integers")
        require(type(start) is int and type(size) is int and start >= 1 and size >= 1,
                f"partition {number} has invalid sector geometry")
        numbers.add(number)
        if label == "dos":
            require(number <= 4, "extended and logical MBR partitions are not supported")
            raw_type = entry.get("type")
            require(isinstance(raw_type, str), f"partition {number} has no type")
            partition_type = int(raw_type, 16)
            require(0 < partition_type <= 255, f"partition {number} has an invalid MBR type")
            values = [f"start={start}", f"size={size}", f"type={partition_type:02x}"]
            if entry.get("bootable"):
                values.append("bootable")
        else:
            part_type = entry.get("type")
            part_uuid = entry.get("uuid")
            require(isinstance(part_type, str) and re.fullmatch(r"[0-9a-fA-F-]{36}", part_type),
                    f"partition {number} has an invalid GPT type GUID")
            require(isinstance(part_uuid, str) and re.fullmatch(r"[0-9a-fA-F-]{36}", part_uuid),
                    f"partition {number} has an invalid GPT unique GUID")
            values = [f"start={start}", f"size={size}", f"type={part_type}", f"uuid={part_uuid}"]
            if entry.get("name"):
                require(isinstance(entry["name"], str) and "\n" not in entry["name"],
                        f"partition {number} has an invalid GPT name")
                values.append("name=" + json.dumps(entry["name"], ensure_ascii=False))
            if entry.get("attrs"):
                require(isinstance(entry["attrs"], str), f"partition {number} has invalid GPT attributes")
                values.append("attrs=" + json.dumps(entry["attrs"], ensure_ascii=False))
        separator = "p" if str(image)[-1:].isdigit() else ""
        lines.append(f"{image}{separator}{number} : {', '.join(values)}")
    return "\n".join(lines) + "\n"


def _device_geometry(fd, path, expected_sector):
    info = os.fstat(fd)
    if stat.S_ISREG(info.st_mode):
        require(info.st_size > 0 and info.st_size % expected_sector == 0,
                "disk image size must align to the logical sector size")
        return info.st_size // expected_sector
    require(stat.S_ISBLK(info.st_mode), f"{path} is not a block device or regular image")
    import fcntl

    size_bytes = struct.unpack("Q", fcntl.ioctl(fd, 0x80081272, bytes(8)))[0]
    sector_bytes = struct.unpack("I", fcntl.ioctl(fd, 0x1268, bytes(4)))[0]
    require(sector_bytes == expected_sector, "device logical sector size differs from the plan")
    require(size_bytes % sector_bytes == 0, "block device size is not sector aligned")
    return size_bytes // sector_bytes


def _read_exact(fd, offset, length):
    data = os.pread(fd, length, offset)
    require(len(data) == length, f"short read at byte offset {offset}")
    return data


def _write_exact(fd, offset, data, stage, path):
    view = memoryview(data)
    written_total = 0
    try:
        while view:
            count = os.pwrite(fd, view, offset + written_total)
            require(count > 0, f"short {stage} write to {path}")
            written_total += count
            view = view[count:]
        os.fsync(fd)
        require(_read_exact(fd, offset, len(data)) == data, f"{stage} readback failed on {path}")
    except OSError as error:
        raise OSError(error.errno, f"{stage} write, flush, or readback failed: {error.strerror}", str(path)) from error


def _parse_gpt_copy(fd, sector_size, blocks, header_lba):
    header_bytes = _read_exact(fd, header_lba * sector_size, sector_size)
    fields = GPT_HEADER.unpack_from(header_bytes)
    signature, revision, header_size, header_crc, reserved = fields[:5]
    current, backup, first, last, disk_guid = fields[5:10]
    entries_lba, entries_count, entry_size, entries_crc = fields[10:]
    require(signature == GPT_SIGNATURE and revision == 0x00010000, "invalid GPT header signature or revision")
    require(92 <= header_size <= sector_size and reserved == 0, "invalid GPT header size or reserved field")
    crc_bytes = bytearray(header_bytes[:header_size])
    struct.pack_into("<I", crc_bytes, 16, 0)
    require(zlib.crc32(crc_bytes) & 0xffffffff == header_crc, "GPT header CRC is invalid")
    require(current == header_lba and backup < blocks and backup != current,
            "GPT header locations are invalid")
    require(2 <= first <= last < blocks, "GPT usable range is invalid")
    require(0 < entries_count <= 4096 and entry_size == 128,
            "GPT entry array must contain at most 4096 standard 128-byte entries")
    entries_bytes = entries_count * entry_size
    entries_sectors = (entries_bytes + sector_size - 1) // sector_size
    require(entries_lba < blocks and entries_lba + entries_sectors <= blocks,
            "GPT entry array extends past the disk")
    if current == 1:
        require(backup == blocks - 1 and entries_lba >= 2 and entries_lba + entries_sectors <= first,
                "primary GPT metadata overlaps the usable range or has a misplaced backup header")
    else:
        require(current == blocks - 1 and backup == 1 and entries_lba > last and
                entries_lba + entries_sectors <= current,
                "backup GPT metadata overlaps the usable range or has a misplaced primary header")
    array = _read_exact(fd, entries_lba * sector_size, entries_sectors * sector_size)
    require(zlib.crc32(array[:entries_bytes]) & 0xffffffff == entries_crc,
            "GPT partition array CRC is invalid")
    return {
        "header": header_bytes, "array": array, "current": current, "backup": backup,
        "first": first, "last": last, "disk_guid": disk_guid,
        "entries_lba": entries_lba, "entries_count": entries_count,
        "entry_size": entry_size, "entries_crc": entries_crc,
        "entries_sectors": entries_sectors, "header_size": header_size,
    }


def _valid_gpt_copies(fd, sector_size, blocks):
    copies = {}
    errors = []
    for role, header_lba in (("primary", 1), ("backup", blocks - 1)):
        try:
            copies[role] = _parse_gpt_copy(fd, sector_size, blocks, header_lba)
        except (OSError, ValueError, struct.error) as error:
            errors.append(f"{role}: {error}")
    return copies, errors


def _gpt_copy_fingerprint(copy):
    return hashlib.sha256(copy["header"] + copy["array"]).hexdigest()


def _require_compatible_gpt_copies(copies, errors):
    require(copies, "neither GPT copy is valid: " + "; ".join(errors))
    if "primary" in copies and "backup" in copies:
        primary, backup = copies["primary"], copies["backup"]
        require(primary["backup"] == backup["current"] and
                backup["backup"] == primary["current"] and
                primary["disk_guid"] == backup["disk_guid"] and
                primary["first"] == backup["first"] and
                primary["last"] == backup["last"] and
                primary["entries_count"] == backup["entries_count"] and
                primary["entry_size"] == backup["entry_size"],
                "GPT copies have incompatible disk or entry-array identities")


def _existing_gpt(fd, sector_size, blocks):
    copies, errors = _valid_gpt_copies(fd, sector_size, blocks)
    _require_compatible_gpt_copies(copies, errors)
    return copies.get("primary", copies.get("backup"))


def gpt_copy_state(disk, sector_size, blocks):
    """Return exact fingerprints for the valid installed GPT copies."""
    descriptor = os.open(disk, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        require(_device_geometry(descriptor, disk, sector_size) == blocks,
                "target size changed during GPT inventory")
        copies, errors = _valid_gpt_copies(descriptor, sector_size, blocks)
        _require_compatible_gpt_copies(copies, errors)
        return {role: _gpt_copy_fingerprint(copy) for role, copy in copies.items()}
    finally:
        os.close(descriptor)


def gpt_entry_capacity(disk, sector_size, blocks):
    """Return the validated installed GPT entry count without changing the disk."""
    descriptor = os.open(disk, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        require(_device_geometry(descriptor, disk, sector_size) == blocks,
                "target size changed during GPT inventory")
        return _existing_gpt(descriptor, sector_size, blocks)["entries_count"]
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def _staged_table(table, blocks, table_length):
    with tempfile.TemporaryDirectory(prefix="repart-table-") as directory:
        path = Path(directory) / "staged.img"
        sector = table["sector"]
        with path.open("wb") as image:
            image.truncate(blocks * sector)
        # sfdisk defaults to 512-byte sectors for regular files. Older releases
        # accept that geometry without the newer --sector-size option.
        sector_option = ("--sector-size", str(sector)) if sector != 512 else ()
        _run("sfdisk", "--quiet", *sector_option, "--wipe", "never",
             "--wipe-partitions", "never", "--no-reread", "--no-tell-kernel", path,
             input_text=_table_script(table, path, table_length))
        staged_fd = os.open(path, os.O_RDONLY)
        try:
            yield staged_fd, path
        finally:
            os.close(staged_fd)


def _metadata_ranges(table, table_length=128):
    sector_size = table["sector"]
    if table["label"] == "dos":
        return [(0, 1)]
    count = max(table_length, max((entry["number"] for entry in table["partitions"]), default=0))
    sectors = (count * 128 + sector_size - 1) // sector_size
    return [(1, 1), (2, sectors), (table["blocks"] - sectors - 1, sectors + 1)]


def _overlaps(start, count, other_start, other_count):
    return start < other_start + other_count and other_start < start + count


def _check_protected(table, protected_ranges, table_length=128):
    for item in protected_ranges:
        require(isinstance(item, (tuple, list)) and len(item) == 2, "protected ranges use (start_lba, sector_count)")
        start, count = item
        require(type(start) is int and type(count) is int and start >= 0 and count > 0,
                "invalid protected range")
        end = start + count
        require(end <= table["blocks"], "protected range exceeds the disk")
        for meta_start, meta_count in _metadata_ranges(table, table_length):
            require(not _overlaps(start, count, meta_start, meta_count),
                    f"partition metadata overlaps protected sectors {start}..{end - 1}")


def _validate_partition_geometry(table):
    label = table["label"]
    sector = table.get("sector")
    require(type(sector) is int and sector >= 512 and sector & (sector - 1) == 0,
            "logical sector size must be a power of two of at least 512 bytes")
    blocks = table["blocks"]
    require(type(blocks) is int and blocks > 1, "disk sector count is invalid")
    first = table.get("first", 1)
    last = table.get("last", table["blocks"] - 1)
    require(type(first) is int and type(last) is int and first >= 1 and first <= last < table["blocks"],
            "invalid usable partition range")
    occupied = []
    numbers = set()
    for partition in table.get("partitions", []):
        number = partition.get("number")
        start = partition.get("start")
        size = partition.get("size")
        require(type(number) is int and number > 0 and number not in numbers,
                "partition numbers must be unique positive integers")
        require(type(start) is int and type(size) is int and size > 0,
                f"partition {number} has invalid geometry")
        require(first <= start and start + size - 1 <= last,
                f"partition {number} exceeds the usable disk range")
        numbers.add(number)
        occupied.append((start, start + size, number))
    occupied.sort()
    for previous, following in zip(occupied, occupied[1:]):
        require(previous[1] <= following[0],
                f"partitions {previous[2]} and {following[2]} overlap")
    if label == "dos":
        require(all(number <= 4 for number in numbers), "extended and logical MBR partitions are unsupported")


def _prepare_gpt_copies(disk, table, staged_fd, current, protected_ranges):
    sector = table["sector"]
    blocks = table["blocks"]
    primary = _parse_gpt_copy(staged_fd, sector, blocks, 1)
    backup = _parse_gpt_copy(staged_fd, sector, blocks, blocks - 1)
    require(primary["first"] == table["first"] and primary["last"] == table["last"],
            "staged GPT usable range differs from the approved plan")
    require(primary["disk_guid"] == current["disk_guid"],
            "staged GPT disk GUID differs from the installed disk")
    require(primary["backup"] == backup["current"] and backup["backup"] == primary["current"],
            "staged GPT headers do not point to each other")
    require(primary["entries_count"] == current["entries_count"] and
            primary["entry_size"] == current["entry_size"],
            "sfdisk cannot preserve this GPT's entry-array geometry")
    require(max((entry["number"] for entry in table["partitions"]), default=0) <= current["entries_count"],
            "a partition number exceeds the installed GPT entry array")
    _check_protected(table, protected_ranges, current["entries_count"])

    entries_bytes = current["entries_count"] * current["entry_size"]
    sectors = current["entries_sectors"]
    source_primary = primary["entries_lba"]
    source_backup = backup["entries_lba"]
    destination_primary = 2
    destination_backup = blocks - 1 - sectors
    require(destination_primary + sectors <= table["first"],
            "GPT primary entry array overlaps the first usable sector")
    require(destination_backup > table["last"],
            "GPT backup entry array overlaps the last usable sector")
    require(primary["first"] == current["first"] and primary["last"] == current["last"],
            "GPT usable boundaries changed during reconstruction")

    backup_array = _read_exact(staged_fd, source_backup * sector, sectors * sector)
    primary_array = _read_exact(staged_fd, source_primary * sector, sectors * sector)
    require(backup_array[:entries_bytes] == primary_array[:entries_bytes],
            "staged GPT copies disagree")
    for metadata_start, metadata_count in (
        (current["current"], 1),
        (current["entries_lba"], current["entries_sectors"]),
        (current["backup"], 1),
    ):
        for protected_start, protected_count in protected_ranges:
            require(not _overlaps(metadata_start, metadata_count, protected_start, protected_count),
                    "installed GPT metadata overlaps protected recovery or boot sectors")
    backup_header = bytearray(backup["header"])
    primary_header = bytearray(primary["header"])
    for header, lba, other, array_lba, array_bytes in (
        (backup_header, blocks - 1, 1, destination_backup, backup_array),
        (primary_header, 1, blocks - 1, destination_primary, primary_array),
    ):
        struct.pack_into("<Q", header, 24, lba)
        struct.pack_into("<Q", header, 32, other)
        struct.pack_into("<Q", header, 72, array_lba)
        struct.pack_into("<I", header, 88, zlib.crc32(array_bytes[:entries_bytes]) & 0xffffffff)
        header_size = struct.unpack_from("<I", header, 12)[0]
        struct.pack_into("<I", header, 16, 0)
        struct.pack_into("<I", header, 16, zlib.crc32(header[:header_size]) & 0xffffffff)

    return {
        "primary": (destination_primary, primary_array, 1, bytes(primary_header)),
        "backup": (destination_backup, backup_array, blocks - 1, bytes(backup_header)),
        "entries_bytes": entries_bytes,
        "sectors": sectors,
        "disk_guid": primary["disk_guid"],
    }


def _prepared_gpt_state(prepared):
    return {
        role: hashlib.sha256(payload[3] + payload[1]).hexdigest()
        for role, payload in prepared.items() if role in {"primary", "backup"}
    }


def planned_gpt_copy_state(disk, table):
    """Return exact fingerprints for the GPT copies this table write would publish."""
    require(table.get("label") == "gpt", "planned GPT state requires a GPT table")
    path = Path(disk)
    sector = table["sector"]
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        blocks = _device_geometry(fd, path, sector)
        require(blocks == table["blocks"], "target capacity differs from the planned GPT state")
        current = _existing_gpt(fd, sector, blocks)
        with _staged_table(table, blocks, current["entries_count"]) as (staged_fd, _):
            prepared = _prepare_gpt_copies(path, table, staged_fd, current, ())
            return _prepared_gpt_state(prepared)
    finally:
        os.close(fd)


def _approved_gpt_fingerprints(states):
    require(isinstance(states, list) and states,
            "GPT writes require plan-bound approved GPT copy states")
    approved = {"primary": set(), "backup": set(), "pairs": set()}
    ordered = []
    for state in states:
        require(isinstance(state, dict) and state and set(state) <= {"primary", "backup"},
                "approved GPT copy state must map primary and/or backup roles")
        for role, fingerprint in state.items():
            require(isinstance(fingerprint, str) and re.fullmatch(r"[a-f0-9]{64}", fingerprint),
                    f"approved {role} GPT fingerprint is invalid")
            approved[role].add(fingerprint)
        ordered.append(state)
        if {"primary", "backup"} <= state.keys():
            approved["pairs"].add((state["primary"], state["backup"]))

    # The plan lists layouts in publication order. A power cut during a normal
    # update can leave the old primary with the new backup. If only the backup
    # survived before a retry, the writer repairs the primary first, which can
    # leave the reverse pair. Only adjacent layouts can arise from one write.
    # In a two-state original/final plan, that recovery pair is indistinguishable
    # from a final primary paired with an externally restored original backup.
    for previous, following in zip(ordered, ordered[1:]):
        if "primary" in previous and "backup" in following:
            approved["pairs"].add((previous["primary"], following["backup"]))
        if "backup" in previous and "primary" in following:
            approved["pairs"].add((following["primary"], previous["backup"]))
    require(all(approved.values()), "approved GPT states must include both primary and backup copies")
    return approved


def _require_approved_gpt_pair(state, approved, context):
    if {"primary", "backup"} <= state.keys():
        require((state["primary"], state["backup"]) in approved["pairs"],
                f"valid primary and backup GPT copies form an unapproved plan-state pair before {context}")


def _require_approved_gpt_copies(copies, approved, context):
    fingerprints = {}
    for role, copy in copies.items():
        fingerprint = _gpt_copy_fingerprint(copy)
        require(fingerprint in approved[role],
                f"valid {role} GPT copy does not match any approved plan state before {context}")
        fingerprints[role] = fingerprint
    _require_approved_gpt_pair(fingerprints, approved, context)


def _require_approved_gpt_state(state, approved):
    for role, fingerprint in state.items():
        require(fingerprint in approved[role],
                f"planned {role} GPT copy differs from every approved plan state")
    _require_approved_gpt_pair(state, approved, "partition-table publication")


def verify_gpt_copy_state(disk, sector_size, blocks, approved_gpt_states):
    """Refuse if any valid installed GPT copy differs from the approved plan."""
    approved = _approved_gpt_fingerprints(approved_gpt_states)
    path = Path(disk)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        require(_device_geometry(fd, path, sector_size) == blocks,
                "target size changed during GPT state verification")
        copies, errors = _valid_gpt_copies(fd, sector_size, blocks)
        _require_compatible_gpt_copies(copies, errors)
        _require_approved_gpt_copies(copies, approved, "write")
        return {role: _gpt_copy_fingerprint(copy) for role, copy in copies.items()}
    finally:
        os.close(fd)


def _write_gpt(fd, disk, table, staged_fd, current, protected_ranges, approved):
    sector = table["sector"]
    blocks = table["blocks"]
    copies, errors = _valid_gpt_copies(fd, sector, blocks)
    _require_compatible_gpt_copies(copies, errors)
    _require_approved_gpt_copies(copies, approved, "write")
    current = copies.get("primary", copies.get("backup"))
    prepared = _prepare_gpt_copies(disk, table, staged_fd, current, protected_ranges)
    target_state = _prepared_gpt_state(prepared)
    _require_approved_gpt_state(target_state, approved)

    # Staging can take time; repeat the byte-exact check immediately before
    # the first target write so a changed valid copy cannot inherit authority.
    copies, errors = _valid_gpt_copies(fd, sector, blocks)
    _require_compatible_gpt_copies(copies, errors)
    _require_approved_gpt_copies(copies, approved, "write")
    current = copies.get("primary", copies.get("backup"))
    ordered = [
        ("backup", *prepared["backup"]),
        ("primary", *prepared["primary"]),
    ]
    if current["current"] == blocks - 1:
        # Repair the primary before replacing the only surviving backup copy.
        ordered.reverse()
    written = []
    for name, array_lba, array, header_lba, header in ordered:
        _write_exact(fd, array_lba * sector, array, f"{name} GPT entry array", disk)
        _write_exact(fd, header_lba * sector, header, f"{name} GPT header", disk)
        _parse_gpt_copy(fd, sector, blocks, header_lba)
        written.extend([[array_lba, prepared["sectors"]], [header_lba, 1]])
    primary = _parse_gpt_copy(fd, sector, blocks, 1)
    backup = _parse_gpt_copy(fd, sector, blocks, blocks - 1)
    require(primary["entries_crc"] == backup["entries_crc"],
            "primary and backup GPT differ after write")
    require(_read_exact(fd, prepared["primary"][0] * sector, prepared["sectors"] * sector) ==
            _read_exact(fd, prepared["backup"][0] * sector, prepared["sectors"] * sector),
            "primary and backup GPT arrays differ after write")
    require(_gpt_copy_fingerprint(primary) == target_state["primary"] and
            _gpt_copy_fingerprint(backup) == target_state["backup"],
            "GPT copies differ from their approved plan state after write")
    return {
        "label": "gpt", "sector_size": sector, "entries": prepared["entries_bytes"],
        "written_lbas": written,
        "disk_guid": str(uuid.UUID(bytes_le=prepared["disk_guid"])),
        "sha256": hashlib.sha256(prepared["primary"][1][:prepared["entries_bytes"]]).hexdigest(),
    }


def _write_mbr(fd, disk, table, staged_fd, protected_ranges, atomic_logical_sector_write):
    require(table["sector"] == 512, "MBR partition table updates require 512-byte logical sectors")
    require(atomic_logical_sector_write,
            "MBR update requires a confirmed atomic 512-byte logical-sector write or an independent recovery path")
    _check_protected(table, protected_ranges)
    previous = _read_exact(fd, 0, 512)
    proposed = _read_exact(staged_fd, 0, 512)
    require(previous[510:512] == b"\x55\xaa" and proposed[510:512] == b"\x55\xaa",
            "invalid MBR signature")
    identifier = table["id"]
    try:
        expected_id = int(identifier, 0)
    except ValueError:
        expected_id = int(identifier, 16)
    require(struct.unpack_from("<I", previous, 440)[0] == expected_id,
            "installed MBR disk signature differs from the approved plan")
    require(struct.unpack_from("<I", proposed, 440)[0] == expected_id,
            "staged MBR disk signature differs from the approved plan")
    new_mbr = bytearray(previous)
    new_mbr[MBR_ENTRY_OFFSET:MBR_ENTRY_OFFSET + MBR_ENTRY_BYTES] = \
        proposed[MBR_ENTRY_OFFSET:MBR_ENTRY_OFFSET + MBR_ENTRY_BYTES]
    if bytes(new_mbr) != previous:
        _write_exact(fd, 0, bytes(new_mbr), "MBR partition table", disk)
    return {
        "label": "dos", "sector_size": 512, "written_lbas": [[0, 1]] if bytes(new_mbr) != previous else [],
        "preserved_boot_code": new_mbr[:MBR_ENTRY_OFFSET] == previous[:MBR_ENTRY_OFFSET],
        "sha256": hashlib.sha256(new_mbr[MBR_ENTRY_OFFSET:510]).hexdigest(),
    }


def write_partition_table(disk, table, *, atomic_logical_sector_write=False, protected_ranges=(),
                          approved_gpt_states=None):
    """Replay a planned partition table, publishing both GPT copies safely.

    protected_ranges contains (start_lba, sector_count) extents for recovery
    state, bootloader code, or other sectors this transaction owns. GPT writes
    require fingerprints captured from the approved plan. Every valid installed
    copy and the proposed replacement must match those exact states. MBR updates
    fail closed unless the caller has established atomic writes for its sector.
    """
    path = Path(disk)
    require(isinstance(table, dict) and type(table.get("blocks")) is int,
            "planned disk geometry is incomplete")
    require(table.get("label") in {"gpt", "dos"}, "unsupported partition table format")
    require(isinstance(table.get("partitions"), list), "partitions must be a list")
    _validate_partition_geometry(table)
    approved = (_approved_gpt_fingerprints(approved_gpt_states)
                if table["label"] == "gpt" else None)
    sector = table.get("sector")
    fd = os.open(path, os.O_RDWR | os.O_DSYNC)
    try:
        blocks = _device_geometry(fd, path, sector)
        require(blocks == table["blocks"], "device capacity differs from the approved plan")
        if table["label"] == "gpt":
            current = _existing_gpt(fd, sector, blocks)
            require(current["first"] == table["first"] and current["last"] == table["last"],
                    "installed GPT usable boundaries differ from the approved plan")
            table_length = current["entries_count"]
        else:
            require(table["label"] == "dos", "unsupported partition table format")
            table_length = None

        with _staged_table(table, blocks, table_length) as (staged_fd, _):
            if table["label"] == "gpt":
                result = _write_gpt(fd, path, table, staged_fd, current, protected_ranges, approved)
            else:
                result = _write_mbr(fd, path, table, staged_fd,
                                    protected_ranges, atomic_logical_sector_write)
        return result
    finally:
        os.close(fd)


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disk")
    parser.add_argument("table", help="JSON file using the repart.py geometry schema")
    parser.add_argument("--atomic-logical-sector-write", action="store_true")
    args = parser.parse_args()
    try:
        table = json.loads(Path(args.table).read_text(encoding="utf-8"))
        result = write_partition_table(args.disk, table,
                                       atomic_logical_sector_write=args.atomic_logical_sector_write,
                                       approved_gpt_states=table.get("approved_gpt_states"))
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        parser.exit(1, f"partition_table: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
