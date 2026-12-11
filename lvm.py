#!/usr/bin/env python3
"""Discover and replay exact size changes for plain linear LVM volumes."""

import argparse
import contextlib
from decimal import Decimal, InvalidOperation
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


SCHEMA = "linux-storage-reconstruction/lvm-v1"
LVM = {
    "pvs": "pvs",
    "vgs": "vgs",
    "lvs": "lvs",
    "resize": "lvresize",
    "activate": "lvchange",
}


class LVMError(ValueError):
    """The requested LVM layout is unavailable or outside the qualified profile."""


def require(condition, message):
    if not condition:
        raise LVMError(message)


def _whole_number(value, label, *, minimum=0):
    try:
        number = Decimal(value)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise LVMError(f"LVM reported an invalid {label}: {value!r}") from exc
    require(number.is_finite() and number == number.to_integral_value() and number >= minimum,
            f"LVM reported an invalid {label}: {value!r}")
    return int(number)


def _device_paths(paths):
    require(paths, "select all physical volumes in each affected volume group")
    result = []
    resolved = []
    for value in paths:
        path = Path(value)
        require(path.is_absolute() and path.exists(), f"physical-volume path is unavailable: {value}")
        device = path.resolve(strict=True)
        require(stat.S_ISBLK(device.stat().st_mode), f"physical-volume path is not a block device: {value}")
        result.append(str(path.absolute()))
        resolved.append(str(device))
    require(len(resolved) == len(set(resolved)),
            "the selected physical-volume paths contain duplicate devices or aliases")
    return sorted(result)


def _run_lvm(command, devices, *arguments, read_only=True):
    executable = LVM[command]
    args = [executable]
    if read_only:
        args.append("--readonly")
    args.extend(("--nohints", "--reportformat", "json"))
    for device in devices:
        args.extend(("--devices", str(Path(device).resolve(strict=True))))
    args.extend(str(argument) for argument in arguments)
    environment = os.environ.copy()
    environment["LVM_SUPPRESS_FD_WARNINGS"] = "1"
    try:
        result = subprocess.run(args, check=True, capture_output=True, text=True, env=environment)
    except subprocess.CalledProcessError as exc:
        detail = _diagnostic(exc.stdout, exc.stderr) or f"exit status {exc.returncode}"
        raise LVMError(f"{executable} failed: {detail}") from exc
    except FileNotFoundError as exc:
        raise LVMError(f"{executable} is not installed") from exc
    # lvchange and lvresize print a status line, or nothing, on success.
    # --reportformat json only wraps pvs, vgs, and lvs reports.
    if command in {"resize", "activate"}:
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise LVMError(f"{executable} returned invalid JSON") from exc


def _diagnostic(stdout, stderr):
    for output in (stdout, stderr):
        try:
            document = json.loads(output)
        except (json.JSONDecodeError, TypeError):
            document = None
        if isinstance(document, dict):
            messages = [
                entry.get("log_message", "").strip()
                for entry in document.get("log", [])
                if entry.get("log_type") == "error" or entry.get("log_ret_code", "0") != "0"
            ]
            messages = [message for message in messages if message]
            if messages:
                return messages[-1]
        lines = [
            line.strip() for line in output.splitlines()
            if line.strip() and not line.startswith("File descriptor ")
            and line.strip() not in {"{", "}", "]", "[", ","}
        ]
        if lines:
            return lines[-1]
    return ""


PV_FIELDS = (
    "pv_name", "pv_uuid", "vg_name", "pv_size", "pv_free",
    "pv_pe_count", "pv_pe_alloc_count", "pv_attr",
)
VG_FIELDS = (
    "vg_name", "vg_uuid", "vg_seqno", "vg_attr", "vg_extent_size",
    "vg_extent_count", "vg_free_count", "pv_count", "vg_missing_pv_count",
    "vg_lock_type", "vg_clustered", "vg_shared",
)
LV_FIELDS = (
    "lv_name", "lv_uuid", "vg_name", "vg_uuid", "lv_size", "lv_attr",
    "lv_path", "pool_lv", "origin", "lv_role", "lv_layout",
)
SEGMENT_FIELDS = (
    "lv_name", "lv_uuid", "vg_name", "vg_uuid", "lv_attr",
    "segtype", "seg_start_pe", "seg_size_pe", "devices",
)


def _rows(document, section):
    reports = document.get("report")
    require(isinstance(reports, list), "LVM report omitted its report list")
    rows = []
    for report in reports:
        rows.extend(report.get(section, []))
    return [{key: value.strip() if isinstance(value, str) else value for key, value in row.items()}
            for row in rows]


def _report(command, section, fields, devices, *operands, units="s", read_only=True):
    arguments = [
        "--units", units,
        "--nosuffix",
        "--options", ",".join(fields),
        *operands,
    ]
    document = _run_lvm(command, devices, *arguments, read_only=read_only)
    return _rows(document, section)


def _pv_record(row, selected):
    try:
        resolved = str(Path(row["pv_name"]).resolve(strict=True))
    except OSError as exc:
        raise LVMError(
            f"LVM reported unavailable PV {row['pv_name']}; select every physical volume in its VG"
        ) from exc
    require(resolved in selected, f"LVM resolved a PV outside the selected devices: {row['pv_name']}")
    path = selected[resolved]
    extent_count = _whole_number(row["pv_pe_count"], "PV extent count")
    allocated = _whole_number(row["pv_pe_alloc_count"], "allocated PV extents")
    require(allocated <= extent_count, f"physical volume {path} has inconsistent extent counts")
    return {
        "path": path,
        "uuid": row["pv_uuid"],
        "vg_name": row["vg_name"],
        "size_sectors": _whole_number(row["pv_size"], "PV size", minimum=1),
        "free_sectors": _whole_number(row["pv_free"], "PV free space"),
        "extent_count": extent_count,
        "free_extents": extent_count - allocated,
        "attributes": row["pv_attr"],
    }


def inspect(pv_paths):
    """Return a read-only snapshot for complete VGs on the explicitly selected PVs.

    Callers must select every PV in each affected VG. The result contains stable
    PV, VG, and LV UUIDs so a later apply can detect stale plans and cloned names.
    """
    selected = _device_paths(pv_paths)
    pvs = _report("pvs", "pv", PV_FIELDS, selected)
    require(pvs, "none of the selected devices is an LVM physical volume")
    selected_map = {str(Path(path).resolve(strict=True)): path for path in selected}
    records = [_pv_record(row, selected_map) for row in pvs]
    seen = [str(Path(record["path"]).resolve(strict=True)) for record in records]
    selected_real = sorted(selected_map)
    require(sorted(seen) == selected_real, "the selected PV list is incomplete or LVM could not identify a device")
    require(len({record["uuid"] for record in records}) == len(records),
            "duplicate PV UUIDs make the selected storage identity ambiguous")
    pv_by_device = {
        str(Path(record["path"]).resolve(strict=True)): record["uuid"]
        for record in records
    }
    vg_names = sorted({record["vg_name"] for record in records if record["vg_name"]})
    require(len(vg_names) == len({record["vg_name"] for record in records}),
            "an unassigned physical volume is mixed with assigned volume groups")
    require(vg_names, "selected physical volumes are not assigned to a volume group")

    vgs = _report("vgs", "vg", VG_FIELDS, selected, *vg_names)
    require(len(vgs) == len(vg_names), "LVM returned an incomplete volume-group inventory")
    groups = {}
    for row in vgs:
        name = row["vg_name"]
        require(name in vg_names, "LVM returned an unexpected volume group")
        group_pvs = [record for record in records if record["vg_name"] == name]
        extent_sectors = _whole_number(row["vg_extent_size"], "VG extent size", minimum=1)
        extent_count = _whole_number(row["vg_extent_count"], "VG extent count", minimum=1)
        free_extents = _whole_number(row["vg_free_count"], "VG free extents")
        require(_whole_number(row["pv_count"], "VG PV count") == len(group_pvs)
                and _whole_number(row["vg_missing_pv_count"], "missing PV count") == 0,
                f"select every PV in volume group {name}; its reported PV count is incomplete")
        require(free_extents <= extent_count, f"volume group {name} reports inconsistent extent counts")
        lock_type = row["vg_lock_type"]
        require(not lock_type or lock_type == "none",
                f"shared-locking volume group {name} is outside the supported profile")
        require(row["vg_clustered"] != "clustered" and row["vg_shared"] != "shared",
                f"clustered/shared volume group {name} is outside the supported profile")
        groups[name] = {
            "name": name,
            "uuid": row["vg_uuid"],
            "sequence": _whole_number(row["vg_seqno"], "VG metadata sequence"),
            "attributes": row["vg_attr"],
            "extent_sectors": extent_sectors,
            "extent_bytes": extent_sectors * 512,
            "extent_count": extent_count,
            "free_extents": free_extents,
            "pv_uuids": sorted(record["uuid"] for record in group_pvs),
            "pvs": sorted(record["path"] for record in group_pvs),
            "lock_type": lock_type,
            "clustered": row["vg_clustered"],
            "shared": row["vg_shared"],
            "lvs": [],
        }

    all_vg_operands = [group["name"] for group in groups.values()]
    logical_volumes = _report("lvs", "lv", LV_FIELDS, selected, "--all", *all_vg_operands,
                              read_only=False)
    segments = _report("lvs", "seg", SEGMENT_FIELDS, selected, "--all", "--segments",
                       *all_vg_operands, read_only=False)
    lv_by_uuid = {row["lv_uuid"]: row for row in logical_volumes}
    require(len(lv_by_uuid) == len(logical_volumes), "LVM returned duplicate logical-volume identities")
    segment_map = {}
    for row in segments:
        key = row["lv_uuid"]
        require(key and key in lv_by_uuid, "LVM returned a segment without a matching logical volume")
        segment_map.setdefault(key, []).append(row)

    physical_paths = set(seen)
    for row in logical_volumes:
        vg_name = row["vg_name"]
        require(vg_name in groups and row["vg_uuid"] == groups[vg_name]["uuid"],
                "logical volume refers to an unexpected volume group")
        name = row["lv_name"]
        lv_uuid = row["lv_uuid"]
        require(lv_uuid, f"logical volume {vg_name}/{name} has no stable UUID")
        extent_sectors = groups[vg_name]["extent_sectors"]
        size_sectors = _whole_number(row["lv_size"], f"{vg_name}/{name} size", minimum=1)
        require(size_sectors % extent_sectors == 0,
                f"logical volume {vg_name}/{name} is not an exact number of extents")
        lv_segments = sorted(segment_map.get(lv_uuid, []),
                             key=lambda item: _whole_number(item["seg_start_pe"], "segment start"))
        require(lv_segments, f"LVM did not return segments for {vg_name}/{name}")
        cursor = 0
        plain_linear = True
        mapping_valid = True
        mapping = []
        for segment in lv_segments:
            require(segment["vg_uuid"] == groups[vg_name]["uuid"] and segment["lv_uuid"] == lv_uuid,
                    f"LVM returned a segment with a mismatched identity for {vg_name}/{name}")
            start = _whole_number(segment["seg_start_pe"], "segment start")
            size = _whole_number(segment["seg_size_pe"], "segment size", minimum=1)
            require(start == cursor, f"logical volume {vg_name}/{name} has a gap or overlapping segments")
            cursor += size
            if segment["segtype"] != "linear":
                plain_linear = False
            devices = segment["devices"].split(",")
            segment_mapping = {
                "start": start,
                "size": size,
                "type": segment["segtype"],
                "devices": [device.strip() for device in devices],
            }
            if len(devices) != 1:
                mapping_valid = False
            else:
                match = re.fullmatch(r"(.+)\((\d+)\)", devices[0].strip())
                physical = str(Path(match[1]).resolve()) if match else ""
                if not match or physical not in physical_paths:
                    mapping_valid = False
                else:
                    segment_mapping["pv_uuid"] = pv_by_device[physical]
                    segment_mapping["pv_start"] = _whole_number(match[2], "physical segment start")
            mapping.append(segment_mapping)
        lv_extents = size_sectors // extent_sectors
        require(cursor == lv_extents,
                f"logical volume {vg_name}/{name} has an inconsistent segment map")
        lv_attr = row["lv_attr"]
        reasons = []
        if name.startswith("["):
            reasons.append("internal or hidden logical volume")
        if len(lv_attr) < 6 or lv_attr[0] != "-":
            reasons.append("non-linear logical-volume type")
        if len(lv_attr) < 2 or lv_attr[1] != "w":
            reasons.append("read-only logical volume")
        if row["pool_lv"] or row["origin"]:
            reasons.append("thin-pool, cache, or snapshot dependency")
        if not plain_linear:
            reasons.append("non-linear segment type")
        if not mapping_valid:
            reasons.append("ambiguous or unselected PV mapping")
        eligible = not reasons
        groups[vg_name]["lvs"].append({
            "name": name,
            "uuid": lv_uuid,
            "path": row["lv_path"],
            "size_sectors": size_sectors,
            "size_bytes": size_sectors * 512,
            "extents": lv_extents,
            "attributes": lv_attr,
            "pool_lv": row["pool_lv"],
            "origin": row["origin"],
            "role": row["lv_role"],
            "layout": row["lv_layout"],
            "segments": len(lv_segments),
            "mapping": mapping,
            "eligible": eligible,
            "ineligible_reason": "; ".join(reasons),
            "active": lv_attr[4] == "a" if len(lv_attr) > 4 and lv_attr[4] in {"a", "-"} else None,
            "open": len(lv_attr) >= 6 and lv_attr[5] == "o",
        })
    for group in groups.values():
        group["lvs"].sort(key=lambda lv: (lv["name"], lv["uuid"]))
    return {
        "schema": SCHEMA,
        "pvs": sorted(records, key=lambda pv: pv["path"]),
        "vgs": sorted(groups.values(), key=lambda vg: (vg["name"], vg["uuid"])),
    }


def _canonical_hash(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def make_resize_plan(inventory, target_sizes):
    """Plan exact byte sizes, with every shrink before any extension.

    target_sizes maps LV UUIDs from inventory to target byte capacities.
    """
    require(inventory.get("schema") == SCHEMA, "unsupported LVM inventory version")
    require(isinstance(target_sizes, dict) and target_sizes,
            "select at least one logical volume and target size")
    selected = {}
    for group in inventory["vgs"]:
        for lv in group["lvs"]:
            selected[lv["uuid"]] = (group, lv)
    require(set(target_sizes) <= selected.keys(), "a target logical-volume UUID is missing from the inventory")
    operations = []
    groups = {}
    for lv_uuid, raw_size in target_sizes.items():
        group, lv = selected[lv_uuid]
        require(lv["eligible"],
                f"logical volume {group['name']}/{lv['name']} is not a plain writable linear volume: "
                f"{lv['ineligible_reason']}")
        require(all(item["eligible"] for item in group["lvs"]),
                f"volume group {group['name']} contains unsupported internal or non-linear volumes")
        target_bytes = raw_size
        require(type(target_bytes) is int and target_bytes > 0,
                f"target size for {group['name']}/{lv['name']} must be a positive byte count")
        require(target_bytes % group["extent_bytes"] == 0,
                f"target size for {group['name']}/{lv['name']} must be a multiple of "
                f"{group['extent_bytes']} bytes")
        target_extents = target_bytes // group["extent_bytes"]
        require(target_extents > 0, "a logical volume must occupy at least one physical extent")
        if target_extents == lv["extents"]:
            continue
        operations.append({
            "vg_uuid": group["uuid"],
            "vg_name": group["name"],
            "lv_uuid": lv_uuid,
            "lv_name": lv["name"],
            "before_extents": lv["extents"],
            "target_extents": target_extents,
            "before_bytes": lv["size_bytes"],
            "target_bytes": target_bytes,
            "planned_open": lv["open"],
            "planned_active": lv["active"],
        })
        groups[group["uuid"]] = group
    require(operations, "every requested logical volume already has its requested size")
    operations.sort(key=lambda operation: (
        operation["vg_uuid"],
        operation["target_extents"] >= operation["before_extents"],
        operation["lv_uuid"],
    ))
    by_vg = {}
    for operation in operations:
        by_vg.setdefault(operation["vg_uuid"], []).append(operation)
    for vg_uuid, vg_operations in by_vg.items():
        group = groups[vg_uuid]
        freed = sum(op["before_extents"] - op["target_extents"]
                    for op in vg_operations if op["target_extents"] < op["before_extents"])
        needed = sum(op["target_extents"] - op["before_extents"]
                     for op in vg_operations if op["target_extents"] > op["before_extents"])
        if needed > group["free_extents"] + freed:
            raise LVMError(
                f"volume group {group['name']} needs {needed} free extents after planned shrinks, "
                f"but only {group['free_extents'] + freed} will be available"
            )
    plan = {
        "schema": SCHEMA,
        "inventory_sha256": _canonical_hash(inventory),
        "pvs": [pv for pv in inventory["pvs"] if pv["vg_name"] in {group["name"] for group in groups.values()}],
        "vgs": [{key: group[key] for key in (
            "name", "uuid", "sequence", "attributes", "extent_sectors", "extent_bytes",
            "extent_count", "free_extents", "pv_uuids", "pvs",
            "lock_type", "clustered", "shared", "lvs",
        )} for group in groups.values()],
        "operations": operations,
    }
    plan["plan_sha256"] = _canonical_hash(plan)
    return plan


def _verify_plan(plan):
    require(plan.get("schema") == SCHEMA, "unsupported LVM resize plan version")
    expected = plan.get("plan_sha256")
    body = dict(plan)
    body.pop("plan_sha256", None)
    require(isinstance(expected, str) and _canonical_hash(body) == expected,
            "LVM resize plan checksum is invalid")
    require(plan.get("operations") and plan.get("vgs") and plan.get("pvs"),
            "LVM resize plan is incomplete")


def _mapping_prefix(mapping, extent_count):
    runs = []
    for segment in mapping:
        if segment["start"] >= extent_count:
            break
        require(segment["type"] == "linear" and "pv_uuid" in segment and "pv_start" in segment,
                "logical-volume mapping became non-linear or ambiguous")
        size = min(segment["size"], extent_count - segment["start"])
        if size == 0:
            continue
        run = [segment["start"], size, segment["pv_uuid"], segment["pv_start"]]
        if (runs and runs[-1][0] + runs[-1][1] == run[0]
                and runs[-1][2] == run[2]
                and runs[-1][3] + runs[-1][1] == run[3]):
            runs[-1][1] += run[1]
        else:
            runs.append(run)
    require(sum(run[1] for run in runs) == extent_count,
            "logical-volume mapping does not cover its reported size")
    return runs


def _stable_attributes(attributes):
    if len(attributes) < 10:
        return attributes
    return attributes[:4] + attributes[6:]


def _verify_snapshot(plan, actual, completed, *, require_closed=True):
    require(actual["schema"] == plan["schema"], "LVM inventory version changed")
    expected_pvs = {pv["uuid"]: pv for pv in plan["pvs"]}
    actual_pvs = {pv["uuid"]: pv for pv in actual["pvs"]}
    require(expected_pvs.keys() == actual_pvs.keys(), "the selected PV UUID set changed")
    for pv_uuid, expected in expected_pvs.items():
        observed = actual_pvs[pv_uuid]
        require((observed["path"], observed["vg_name"], observed["size_sectors"], observed["extent_count"])
                == (expected["path"], expected["vg_name"], expected["size_sectors"], expected["extent_count"]),
                f"physical volume {pv_uuid} identity or geometry changed")
    expected_vgs = {vg["uuid"]: vg for vg in plan["vgs"]}
    actual_vgs = {vg["uuid"]: vg for vg in actual["vgs"]}
    require(expected_vgs.keys() == actual_vgs.keys(), "the selected VG UUID set changed")
    completed_ids = set(completed)
    operation_map = {op["lv_uuid"]: op for op in plan["operations"]}
    for vg_uuid, expected in expected_vgs.items():
        observed = actual_vgs[vg_uuid]
        require((observed["name"], observed["attributes"], observed["extent_sectors"],
                 observed["extent_count"], observed["pv_uuids"], observed["lock_type"],
                 observed["clustered"], observed["shared"])
                == (expected["name"], expected["attributes"], expected["extent_sectors"],
                    expected["extent_count"], expected["pv_uuids"], expected["lock_type"],
                    expected["clustered"], expected["shared"]),
                f"volume group {expected['name']} identity or geometry changed")
        expected_lvs = {lv["uuid"]: lv for lv in expected["lvs"]}
        actual_lvs = {lv["uuid"]: lv for lv in observed["lvs"]}
        require(expected_lvs.keys() == actual_lvs.keys(), f"the logical-volume set in {expected['name']} changed")
        expected_free = expected["free_extents"]
        for lv_uuid, lv in expected_lvs.items():
            current = actual_lvs[lv_uuid]
            operation = operation_map.get(lv_uuid)
            require((current["name"], _stable_attributes(current["attributes"]), current["eligible"])
                    == (lv["name"], _stable_attributes(lv["attributes"]), lv["eligible"]),
                    f"logical volume {lv['name']} type or access changed")
            require(operation or current["segments"] == lv["segments"],
                    f"logical volume {lv['name']} segment count changed without a planned resize")
            expected_extents = (
                operation["target_extents"]
                if operation and (lv_uuid in completed_ids or current["extents"] == operation["target_extents"])
                else lv["extents"]
            )
            require(current["extents"] == expected_extents,
                    f"logical volume {expected['name']}/{lv['name']} has unplanned size drift")
            retained_extents = min(lv["extents"], current["extents"])
            require(_mapping_prefix(current["mapping"], retained_extents)
                    == _mapping_prefix(lv["mapping"], retained_extents),
                    f"logical volume {expected['name']}/{lv['name']} data extents moved unexpectedly")
            require(not require_closed or not current["open"],
                    f"logical volume {expected['name']}/{lv['name']} became open during maintenance")
            if operation and current["extents"] == operation["target_extents"]:
                expected_free += operation["before_extents"] - operation["target_extents"]
        require(observed["free_extents"] == expected_free,
                f"unplanned physical-extent allocation changed in volume group {expected['name']}")


@contextlib.contextmanager
def active_device(plan, operation):
    """Yield a verified, unmounted LV device and deactivate it on context exit.

    The LV must belong to the immutable plan and have either its planned old or
    target size. This helper changes the activation state only. It does not
    resize, mount, format, or modify the filesystem.
    """
    _verify_plan(plan)
    require(operation in plan["operations"], "operation is not part of the approved LVM plan")
    devices = [pv["path"] for pv in plan["pvs"]]
    expected_vg = next(vg for vg in plan["vgs"] if vg["uuid"] == operation["vg_uuid"])
    cleanup_needed = False
    try:
        actual = inspect(devices)
        _verify_snapshot(plan, actual, set(), require_closed=False)
        vg = next(vg for vg in actual["vgs"] if vg["uuid"] == operation["vg_uuid"])
        lv = next(lv for lv in vg["lvs"] if lv["uuid"] == operation["lv_uuid"])
        require(lv["extents"] in {operation["before_extents"], operation["target_extents"]},
                f"logical volume {operation['vg_name']}/{operation['lv_name']} has unexpected size")
        require(not lv["open"],
                f"logical volume {operation['vg_name']}/{operation['lv_name']} must be unmounted in maintenance")
        require(lv["active"] is not None,
                f"LVM could not determine the active state of {operation['vg_name']}/{operation['lv_name']}")
        cleanup_needed = True
        if not lv["active"]:
            _run_lvm(
                "activate",
                devices,
                "--activate", "y",
                f"{operation['vg_name']}/{operation['lv_name']}",
                read_only=False,
            )
        current_inventory = inspect(devices)
        _verify_snapshot(plan, current_inventory, set(), require_closed=False)
        current_vg = next(vg for vg in current_inventory["vgs"] if vg["uuid"] == operation["vg_uuid"])
        current_lv = next(lv for lv in current_vg["lvs"] if lv["uuid"] == operation["lv_uuid"])
        require(current_lv["active"], "LVM did not activate the selected logical volume")
        require(current_lv["extents"] in {operation["before_extents"], operation["target_extents"]},
                "logical volume size changed while it was being activated")
        device = Path(current_lv["path"] or f"/dev/{expected_vg['name']}/{operation['lv_name']}")
        require(device.exists() and stat.S_ISBLK(device.stat().st_mode),
                f"activated logical-volume device is unavailable: {device}")
        try:
            device_size = int(subprocess.run(
                ["blockdev", "--getsize64", str(device)],
                check=True, capture_output=True, text=True,
            ).stdout.strip())
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            raise LVMError(f"could not verify the block-device size for {device}") from exc
        require(device_size == current_lv["size_bytes"],
                f"block-device size for {device} differs from its LVM metadata")
        yield device
    finally:
        if cleanup_needed:
            _run_lvm(
                "activate",
                devices,
                "--activate", "n",
                f"{operation['vg_name']}/{operation['lv_name']}",
                read_only=False,
            )


def apply_resize_plan(plan, *, backup_sealed=False):
    """Replay the planned LV sizes after the coordinator sealed the donor backup.

    Exact-size lvresize actions can be safely repeated. A caller must run this
    only after it has sealed the affected filesystems and entered reconstruction.
    The filesystem must already be safe to recreate at each target size.
    """
    _verify_plan(plan)
    require(backup_sealed is True,
            "LVM reconstruction requires the coordinator's verified sealed-backup state")
    devices = [pv["path"] for pv in plan["pvs"]]
    completed = set()
    for operation in plan["operations"]:
        actual = inspect(devices)
        _verify_snapshot(plan, actual, completed)
        vg = next(vg for vg in actual["vgs"] if vg["uuid"] == operation["vg_uuid"])
        lv = next(lv for lv in vg["lvs"] if lv["uuid"] == operation["lv_uuid"])
        if lv["extents"] == operation["target_extents"]:
            completed.add(operation["lv_uuid"])
            continue
        require(lv["extents"] == operation["before_extents"],
                f"logical volume {operation['vg_name']}/{operation['lv_name']} is neither old nor target size")
        if operation["target_extents"] > operation["before_extents"]:
            for earlier in plan["operations"]:
                if earlier["vg_uuid"] != operation["vg_uuid"]:
                    continue
                if earlier["target_extents"] < earlier["before_extents"]:
                    current_earlier = next(
                        item for item in vg["lvs"] if item["uuid"] == earlier["lv_uuid"]
                    )
                    require(current_earlier["extents"] == earlier["target_extents"],
                            f"shrink {earlier['vg_name']}/{earlier['lv_name']} before extending "
                            f"{operation['vg_name']}/{operation['lv_name']}")
        _run_lvm(
            "resize",
            devices,
            "--yes",
            "--fs", "ignore",
            "--extents", operation["target_extents"],
            f"{operation['vg_name']}/{operation['lv_name']}",
            read_only=False,
        )
        verified = inspect(devices)
        _verify_snapshot(plan, verified, completed | {operation["lv_uuid"]})
        readback = next(vg for vg in verified["vgs"] if vg["uuid"] == operation["vg_uuid"])
        readback_lv = next(lv for lv in readback["lvs"] if lv["uuid"] == operation["lv_uuid"])
        require(readback_lv["extents"] == operation["target_extents"],
                f"LVM readback failed after resizing {operation['vg_name']}/{operation['lv_name']}")
        completed.add(operation["lv_uuid"])
        print(f"lvm: {operation['vg_name']}/{operation['lv_name']} "
              f"{operation['before_bytes']} -> {operation['target_bytes']} bytes", flush=True)
    return {"plan_sha256": plan["plan_sha256"], "completed": sorted(completed)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inspect", help="read selected PVs and complete VGs")
    inventory.add_argument("--pv", action="append", required=True)
    plan_command = commands.add_parser("plan", help="plan exact PV-backed LV size changes")
    plan_command.add_argument("inventory", type=Path)
    plan_command.add_argument("targets", type=Path, help="JSON object mapping LV UUIDs to target bytes")
    plan_command.add_argument("output", type=Path)
    apply_command = commands.add_parser(
        "apply", help="apply LV resizing only through the high-level reconstruction workflow",
    )
    apply_command.add_argument("plan", nargs="?", help=argparse.SUPPRESS)
    apply_command.add_argument("--backup-sealed", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.command == "inspect":
            result = inspect(args.pv)
        elif args.command == "plan":
            result = make_resize_plan(json.loads(args.inventory.read_text()), json.loads(args.targets.read_text()))
            args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        elif args.command == "apply":
            raise LVMError(
                "standalone LVM apply is disabled. Use reparture apply with an approved recipe, "
                "or reparture resume PLAN in maintenance, so LV resizing runs inside the "
                "verified transaction."
            )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (LVMError, OSError, json.JSONDecodeError) as exc:
        print(f"lvm: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
