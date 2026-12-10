#!/usr/bin/env python3
"""Bind BIOS raw-sector writes to an externally qualified storage platform."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


AUTHORITY_FILE = Path("/etc/repart/bios-qualification-ca.pem")
QUALIFICATION_DIRECTORY = Path("/etc/repart/bios-qualifications")
PROFILE_LIMIT = 64 * 1024
SIGNATURE_LIMIT = 16 * 1024
PCI_ADDRESS = re.compile(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]")
SHA256 = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate qualification JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def _parse_json(data, label):
    try:
        return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{label} is not valid canonical JSON") from exc


def _secure_directory(path):
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError(f"cannot inspect trusted BIOS qualification directory {path}: {exc}") from exc
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"BIOS qualification directory {path} must be a root-owned, non-writable directory")


def _read_root_file(path, maximum):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"cannot securely open BIOS qualification file {path}: {exc}") from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                f"BIOS qualification file {path} must be a root-owned regular file not writable by group or others")
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(descriptor, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        require(len(data) <= maximum, f"BIOS qualification file {path} exceeds {maximum} bytes")
        return bytes(data)
    finally:
        os.close(descriptor)


def _verify_signature(public_key, signature, content):
    try:
        with tempfile.TemporaryDirectory(prefix="repart-bios-qualification-") as directory:
            root = Path(directory)
            key_path = root / "authority.pem"
            signature_path = root / "profile.sig"
            content_path = root / "profile.json"
            key_path.write_bytes(public_key)
            signature_path.write_bytes(signature)
            content_path.write_bytes(content)
            for path in (key_path, signature_path, content_path):
                path.chmod(0o600)
            key_check = subprocess.run(
                ["openssl", "pkey", "-pubin", "-in", str(key_path), "-noout"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            require(key_check.returncode == 0, "BIOS qualification trust anchor is not a valid public key")
            verified = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(key_path), "-signature",
                 str(signature_path), str(content_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
    except FileNotFoundError as exc:
        raise ValueError("install OpenSSL to verify signed BIOS write qualification profiles") from exc
    except OSError as exc:
        raise ValueError(f"cannot verify BIOS qualification signature: {exc}") from exc
    require(verified.returncode == 0 and verified.stdout.strip() == b"Verified OK",
            "BIOS qualification profile signature is invalid for the configured trust anchor")


def _read_attribute(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def _required_attribute(path, label):
    value = _read_attribute(path)
    require(value and value.lower() not in {"none", "unknown", "to be filled by o.e.m."},
            f"cannot bind BIOS write qualification to {label}: {path} is missing or generic")
    return value


def _controller_chain(sysfs_device, sys_root, *, allow_duplicate_hardware=False, disk_serial=None):
    chain = []
    pci_devices = sys_root / "bus/pci/devices"
    for ancestor in sysfs_device.parents:
        if not PCI_ADDRESS.fullmatch(ancestor.name):
            continue
        values = {
            name: _read_attribute(ancestor / name).lower()
            for name in ("vendor", "device", "subsystem_vendor", "subsystem_device", "class")
        }
        require(all(values.values()), f"cannot identify PCI storage path component {ancestor.name}")
        slot = _read_attribute(ancestor / "physical_slot")
        if pci_devices.is_dir():
            identical = 0
            identity = tuple(values[name] for name in ("vendor", "device", "subsystem_vendor",
                                                          "subsystem_device", "class"))
            for candidate in pci_devices.iterdir():
                candidate_identity = tuple(_read_attribute(candidate / name).lower() for name in
                                           ("vendor", "device", "subsystem_vendor", "subsystem_device", "class"))
                identical += candidate_identity == identity
            require(identical == 1 or slot or (allow_duplicate_hardware and disk_serial),
                    f"PCI storage controller {ancestor.name} is not uniquely identifiable by hardware and has no physical slot or qualified serial")
        chain.append({**values, "pci_address": ancestor.name.lower(), "physical_slot": slot or None})
    require(chain, "the storage controller path has no discoverable PCI hardware identity")
    return chain


def _device_identifiers(disk):
    try:
        result = subprocess.run(["udevadm", "info", "--query=property", "--name", str(disk)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, text=True)
    except FileNotFoundError as exc:
        raise ValueError("install the distribution's udev tools to identify the qualified BIOS target") from exc
    except OSError as exc:
        raise ValueError(f"cannot inspect stable disk identifiers for {disk}: {exc}") from exc
    require(result.returncode == 0, f"udevadm could not identify the BIOS target {disk}")
    properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    names = ("ID_SERIAL", "ID_SERIAL_SHORT", "ID_WWN", "ID_WWN_WITH_EXTENSION",
             "ID_SCSI_SERIAL", "ID_ATA_SERIAL", "ID_NVME_UUID")
    identifiers = sorted({properties[name].strip() for name in names
                          if properties.get(name, "").strip()})
    require(identifiers, "udev does not expose a stable disk serial or WWN for the BIOS target")
    return identifiers, properties.get("ID_SERIAL", "").strip()


def _qemu_platform(platform):
    return ("qemu" in platform.get("system_vendor", "").lower() or
            "qemu" in platform.get("product_name", "").lower())


def _detect_virtual_machine():
    try:
        result = subprocess.run(
            ["systemd-detect-virt", "--vm"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, text=True, timeout=5,
        )
    except FileNotFoundError as exc:
        raise ValueError(
            "QEMU BIOS qualification needs the production distribution's systemd-detect-virt utility"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ValueError("systemd-detect-virt timed out while confirming the QEMU hypervisor") from exc
    except OSError as exc:
        raise ValueError(f"cannot confirm the QEMU hypervisor with systemd-detect-virt: {exc}") from exc
    if result.returncode != 0:
        return None
    identity = result.stdout.strip().lower()
    return identity if re.fullmatch(r"[a-z0-9_-]+", identity) else None


def _virtio_pci_block_identity(device):
    """Return the guest-visible PCI identity for a direct virtio-blk device."""
    try:
        virtio = device.resolve(strict=True)
    except OSError:
        return None
    if not re.fullmatch(r"virtio[0-9]+", virtio.name):
        return None
    if (_read_attribute(virtio / "vendor").lower() != "0x1af4" or
            _read_attribute(virtio / "device").lower() != "0x0002"):
        return None
    controller = virtio.parent
    if not PCI_ADDRESS.fullmatch(controller.name):
        return None
    attributes = {
        name: _read_attribute(controller / name).lower()
        for name in ("vendor", "device", "subsystem_vendor", "subsystem_device", "class", "revision")
    }
    if (not all(attributes.values()) or attributes["vendor"] != "0x1af4" or
            attributes["subsystem_vendor"] != "0x1af4" or attributes["subsystem_device"] != "0x0002" or
            attributes["class"] != "0x010000"):
        return None
    return {
        "transport": "virtio-pci",
        "virtio_device": "0x0002",
        "pci": {"address": controller.name.lower(), **attributes},
    }


def _device_firmware(block, device):
    paths = [device / "rev", device / "firmware_rev"]
    for ancestor in block.resolve(strict=True).parents:
        paths.extend((ancestor / "rev", ancestor / "firmware_rev"))
    for path in paths:
        value = _read_attribute(path)
        if value:
            return value
    return ""


def observe(stable_disk, disk, logical_sector_bytes, physical_sector_bytes, *, sys_root=Path("/sys"),
            by_id_root=Path("/dev/disk/by-id")):
    """Return stable platform, controller, and disk identity without device enumeration numbers."""
    locator = Path(stable_disk)
    try:
        require(locator.parent == by_id_root and locator.is_symlink() and
                locator.resolve(strict=True) == Path(disk).resolve(strict=True),
                f"{stable_disk} no longer resolves to the selected whole disk")
    except OSError as exc:
        raise ValueError(f"cannot resolve the stable BIOS target identifier {stable_disk}: {exc}") from exc

    block = sys_root / "class/block" / Path(disk).name
    try:
        block.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"cannot locate the selected disk in sysfs: {exc}") from exc
    queue = block / "queue"
    logical = int(_required_attribute(queue / "logical_block_size", "logical sector size"))
    physical = int(_required_attribute(queue / "physical_block_size", "physical sector size"))
    require(logical == logical_sector_bytes and physical == physical_sector_bytes,
            "Linux sector-size reports changed while checking BIOS write qualification")
    capacity = int(_required_attribute(block / "size", "disk capacity")) * 512
    require(capacity > 0, "the selected disk reports an invalid capacity")

    dmi = sys_root / "class/dmi/id"
    platform = {
        "system_vendor": _required_attribute(dmi / "sys_vendor", "system vendor"),
        "product_name": _required_attribute(dmi / "product_name", "system product"),
        "product_uuid": _required_attribute(dmi / "product_uuid", "system UUID").lower(),
        "board_vendor": _read_attribute(dmi / "board_vendor"),
        "board_name": _read_attribute(dmi / "board_name"),
        "bios_vendor": _required_attribute(dmi / "bios_vendor", "firmware vendor"),
        "bios_version": _required_attribute(dmi / "bios_version", "firmware version"),
        "hypervisor": _read_attribute(sys_root / "hypervisor/type").lower() or None,
    }
    qemu = _qemu_platform(platform)
    if qemu and platform["hypervisor"] is None:
        platform["hypervisor"] = _detect_virtual_machine()
    device = block / "device"
    firmware = _device_firmware(block, device)
    virtual_storage = None
    if qemu and platform["hypervisor"] == "kvm":
        virtual_storage = _virtio_pci_block_identity(device)
    vendor = _read_attribute(device / "vendor")
    model = _read_attribute(device / "model")
    needs_virtual_binding = not firmware or not model
    if not firmware:
        require(virtual_storage is not None,
                "the storage device does not expose a firmware revision that can be qualified")
    if not model:
        require(virtual_storage is not None,
                "the storage device does not expose a vendor and model in sysfs")
    hardware_identifiers, serial = _device_identifiers(disk)
    if needs_virtual_binding:
        require(serial,
                "QEMU/KVM virtio BIOS qualification needs the target disk's stable udev ID_SERIAL")
    stable_identifier = locator.name
    device_fingerprint = {
        "stable_identifier": stable_identifier,
        "hardware_identifiers": hardware_identifiers,
        "vendor": vendor,
        "model": model,
        "firmware": firmware,
        "capacity_bytes": capacity,
        "logical_sector_bytes": logical,
        "physical_sector_bytes": physical,
    }
    if needs_virtual_binding:
        device_fingerprint["virtual_storage"] = {**virtual_storage, "serial": serial}
    fingerprint = {
        "platform": platform,
        "device": device_fingerprint,
        "controller_path": _controller_chain(
            block.resolve(strict=True), sys_root,
            allow_duplicate_hardware=virtual_storage is not None, disk_serial=serial,
        ),
    }
    require(fingerprint["device"]["vendor"] and
            (fingerprint["device"]["model"] or fingerprint["device"].get("virtual_storage")),
            "the storage device does not expose a vendor and model in sysfs")
    return fingerprint


def _validate_profile(profile, expected_id=None):
    require(isinstance(profile, dict) and set(profile) ==
            {"version", "id", "scope", "fingerprint", "write_contract", "evidence"},
            "BIOS qualification profile has an unsupported schema")
    require(type(profile["version"]) is int and profile["version"] == 1,
            "BIOS qualification profile version is unsupported")
    require(isinstance(profile["id"], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", profile["id"]),
            "BIOS qualification profile ID is invalid")
    require(expected_id is None or profile["id"] == expected_id,
            "BIOS qualification profile ID differs from the selected profile")
    require(isinstance(profile["scope"], str) and profile["scope"] in {"platform", "emulator"},
            "BIOS qualification profile scope must be platform or emulator")
    contract = profile["write_contract"]
    require(isinstance(contract, dict) and set(contract) == {"atomic_power_loss_bytes", "flush_durable"}
            and type(contract["atomic_power_loss_bytes"]) is int
            and contract["atomic_power_loss_bytes"] == 512 and contract["flush_durable"] is True,
            "BIOS qualification must attest durable flushes and power-loss atomic 512-byte writes")
    evidence = profile["evidence"]
    require(isinstance(evidence, dict) and set(evidence) == {"sha256", "summary"}
            and isinstance(evidence["sha256"], str) and SHA256.fullmatch(evidence["sha256"])
            and isinstance(evidence["summary"], str) and len(evidence["summary"]) >= 20,
            "BIOS qualification must identify its external test evidence and method")
    require(isinstance(profile["fingerprint"], dict), "BIOS qualification omits the platform fingerprint")
    platform = profile["fingerprint"].get("platform", {})
    require(isinstance(platform, dict), "BIOS qualification platform fingerprint is invalid")
    emulator = _qemu_platform(platform)
    require((profile["scope"] == "emulator") == emulator,
            "QEMU platforms require emulator scope and emulator profiles cannot qualify physical platforms")
    if profile["scope"] == "emulator":
        require(platform.get("hypervisor") == "kvm",
                "emulator scope requires QEMU DMI identity and a confirmed KVM hypervisor identity")


def _load_profile(profile_id, *, directory=QUALIFICATION_DIRECTORY, authority_file=AUTHORITY_FILE):
    require(isinstance(profile_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", profile_id),
            "boot.write_qualification must select a configured signed profile ID")
    _secure_directory(directory)
    _secure_directory(authority_file.parent)
    profile_path = directory / f"{profile_id}.json"
    signature_path = directory / f"{profile_id}.sig"
    profile_bytes = _read_root_file(profile_path, PROFILE_LIMIT)
    signature_text = _read_root_file(signature_path, SIGNATURE_LIMIT).strip()
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except ValueError as exc:
        raise ValueError(f"BIOS qualification signature {signature_path} must be base64 encoded") from exc
    require(signature and len(signature) <= SIGNATURE_LIMIT,
            "BIOS qualification signature is empty or too large")
    profile = _parse_json(profile_bytes, f"BIOS qualification profile {profile_path}")
    require(profile_bytes == canonical_json(profile),
            f"BIOS qualification profile {profile_path} is not canonical JSON")
    _validate_profile(profile, profile_id)
    authority = _read_root_file(authority_file, SIGNATURE_LIMIT)
    _verify_signature(authority, signature, profile_bytes)
    return profile, signature, authority


def load_authorization(profile_id, stable_disk, disk, logical_sector_bytes, physical_sector_bytes, *,
                       directory=QUALIFICATION_DIRECTORY, authority_file=AUTHORITY_FILE,
                       sys_root=Path("/sys"), by_id_root=Path("/dev/disk/by-id")):
    """Load, authenticate, and bind an externally signed profile to this target."""
    profile, signature, authority = _load_profile(
        profile_id, directory=directory, authority_file=authority_file,
    )
    actual = observe(stable_disk, disk, logical_sector_bytes, physical_sector_bytes,
                     sys_root=sys_root, by_id_root=by_id_root)
    require(profile["fingerprint"] == actual,
            "signed BIOS qualification does not match the current platform, controller, target identity, and sector sizes")
    return {
        "version": 1,
        "profile": profile,
        "signature": base64.b64encode(signature).decode("ascii"),
        "authority_sha256": hashlib.sha256(authority).hexdigest(),
        "authority_pem": authority.decode("ascii"),
    }


def verify_authorization(authorization, stable_disk, disk, logical_sector_bytes, physical_sector_bytes, *,
                         authority_file=None, sys_root=Path("/sys"), by_id_root=Path("/dev/disk/by-id")):
    """Recheck signed evidence where the trusted key is available and always recheck machine identity."""
    require(isinstance(authorization, dict) and set(authorization) ==
            {"version", "profile", "signature", "authority_sha256", "authority_pem"}
            and type(authorization["version"]) is int and authorization["version"] == 1,
            "approved BIOS write qualification is missing or has an unsupported schema")
    profile = authorization["profile"]
    _validate_profile(profile)
    try:
        signature = base64.b64decode(authorization["signature"], validate=True)
        authority = authorization["authority_pem"].encode("ascii")
    except (ValueError, UnicodeError, AttributeError) as exc:
        raise ValueError("approved BIOS write qualification has invalid signature data") from exc
    require(hashlib.sha256(authority).hexdigest() == authorization["authority_sha256"],
            "approved BIOS qualification trust-anchor digest changed")
    if authority_file is not None:
        _secure_directory(Path(authority_file).parent)
        configured = _read_root_file(Path(authority_file), SIGNATURE_LIMIT)
        require(configured == authority,
                "configured BIOS qualification trust anchor changed; regenerate and approve the plan")
        _verify_signature(authority, signature, canonical_json(profile))
    actual = observe(stable_disk, disk, logical_sector_bytes, physical_sector_bytes,
                     sys_root=sys_root, by_id_root=by_id_root)
    require(profile["fingerprint"] == actual,
            "BIOS-qualified platform, controller, target identity, or sector sizes changed")


def _main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(dest="action", required=True).add_parser(
        "observe", help="print the exact hardware identity needed for an external BIOS write qualification")
    command.add_argument("disk", help="stable whole-disk /dev/disk/by-id path")
    args = parser.parse_args()
    resolved = Path(args.disk).resolve(strict=True)
    fingerprint = observe(args.disk, resolved,
                          int(_required_attribute(Path("/sys/class/block", resolved.name,
                                                       "queue/logical_block_size"), "logical sector size")),
                          int(_required_attribute(Path("/sys/class/block", resolved.name,
                                                       "queue/physical_block_size"), "physical sector size")))
    print(json.dumps(fingerprint, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
