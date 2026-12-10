#!/usr/bin/env python3
"""Publish and verify immutable activation artifact generations."""

import base64
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import tarfile
import tempfile


MANIFEST_NAME = "activation.json"
PLAN_NAME = "plan.json"
IMAGE_MANIFEST = "image.json"
SHA256SUMS = "SHA256SUMS"
_HEX = re.compile(r"[a-f0-9]{64}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_CHUNK_SIZE = 1024 * 1024
_MAINTENANCE_RUNTIME_FILES = (
    "bootstrap.py", "donors.py", "filesystems.py", "inventory.py", "prepare.py",
    "lvm.py", "partition_table.py", "production.py", "repart.py", "s3_store.py",
    "bios_platform.py", "recovery_artifacts.py", "maintenance-init", "dhcp",
    "reparture", "VERSION",
)
_NATIVE_BASE_FILES = {"base.img", "image.json", "SHA256SUMS", "vmlinuz"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def plan_digest(plan):
    require(isinstance(plan, dict), "the activation plan must be a JSON object")
    return _sha256(_json_bytes(plan))


def _open_uki_input(value, label, stack):
    try:
        if isinstance(value, (bytes, bytearray, memoryview)):
            stream = io.BytesIO(bytes(value))
            stack.callback(stream.close)
        else:
            stream = stack.enter_context(open(os.fspath(value), "rb"))
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(0)
        return stream, size
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(f"cannot read UKI {label}: {exc}") from exc


def _read_uki_stream(stream, size, label):
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        require(chunk, f"UKI {label} is truncated")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_uki_bytes(stream, offset, size, image_size, label):
    require(type(offset) is int and type(size) is int and offset >= 0 and size >= 0
            and offset <= image_size and size <= image_size - offset,
            f"UKI {label} exceeds the image bounds")
    stream.seek(offset)
    return _read_uki_stream(stream, size, label)


def _uki_sections(stream, image_size):
    dos = _read_uki_bytes(stream, 0, 64, image_size, "DOS header")
    require(dos[:2] == b"MZ", "maintenance UKI has no DOS header")
    pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
    require(pe_offset >= 64, "maintenance UKI has an invalid PE header offset")

    pe_and_coff = _read_uki_bytes(stream, pe_offset, 24, image_size, "PE and COFF headers")
    require(pe_and_coff[:4] == b"PE\x00\x00", "maintenance UKI has no PE signature")
    machine, section_count = struct.unpack_from("<HH", pe_and_coff, 4)
    optional_size = struct.unpack_from("<H", pe_and_coff, 20)[0]
    require(machine == 0x8664, "maintenance UKI is not x86-64")
    require(0 < section_count <= 96, "maintenance UKI has an invalid section count")
    require(70 <= optional_size <= 4096,
            "maintenance UKI has an invalid PE32+ optional header size")

    optional_offset = pe_offset + 24
    optional = _read_uki_bytes(stream, optional_offset, optional_size, image_size,
                               "PE32+ optional header")
    require(struct.unpack_from("<H", optional, 0)[0] == 0x20B,
            "maintenance UKI is not a PE32+ image")
    require(struct.unpack_from("<H", optional, 68)[0] == 10,
            "maintenance UKI is not an EFI application")
    headers_size = struct.unpack_from("<I", optional, 60)[0]
    section_table_offset = optional_offset + optional_size
    table_size = section_count * 40
    table_end = section_table_offset + table_size
    require(table_end <= headers_size <= image_size,
            "maintenance UKI has invalid PE header bounds")
    section_table = _read_uki_bytes(stream, section_table_offset, table_size,
                                    image_size, "section table")

    wanted = {b".linux", b".initrd", b".cmdline"}
    sections = {}
    for index in range(section_count):
        header = section_table[index * 40:(index + 1) * 40]
        name = header[:8].split(b"\x00", 1)[0]
        _, _, raw_size, raw_offset = struct.unpack_from("<IIII", header, 8)
        if raw_size:
            require(raw_offset >= headers_size and raw_offset <= image_size
                    and raw_size <= image_size - raw_offset,
                    f"UKI section {name!r} exceeds the image bounds")
        if name not in wanted:
            continue
        require(name not in sections, f"maintenance UKI has duplicate {name.decode('ascii')} sections")
        virtual_size = struct.unpack_from("<I", header, 8)[0]
        require(virtual_size > 0 and raw_size > 0 and virtual_size <= raw_size,
                f"maintenance UKI has an invalid {name.decode('ascii')} section size")
        sections[name] = {"offset": raw_offset, "size": virtual_size}

    for name in wanted:
        require(name in sections, f"maintenance UKI is missing the {name.decode('ascii')} section")
    return sections


def _compare_uki_section(stream, section, source, source_size, name):
    require(section["size"] == source_size,
            f"UKI {name} section size differs from its input")
    stream.seek(section["offset"])
    source.seek(0)
    remaining = source_size
    while remaining:
        size = min(_CHUNK_SIZE, remaining)
        actual = _read_uki_stream(stream, size, f"{name} section")
        expected = _read_uki_stream(source, size, f"{name} input")
        require(actual == expected, f"UKI {name} section differs from its input")
        remaining -= size


def verify_uki_payload(image, kernel, initrd, cmdline):
    """Check that a PE32+ x86-64 EFI image contains the supplied UKI payloads."""
    if isinstance(cmdline, str):
        try:
            expected_cmdline = cmdline.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("UKI command line is not valid UTF-8") from exc
    elif isinstance(cmdline, (bytes, bytearray, memoryview)):
        expected_cmdline = bytes(cmdline)
        try:
            expected_cmdline.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("UKI command line is not valid UTF-8") from exc
    else:
        raise ValueError("UKI command line must be UTF-8 text or bytes")
    require(b"\x00" not in expected_cmdline, "UKI command line input contains a NUL byte")

    with contextlib.ExitStack() as stack:
        image_stream, image_size = _open_uki_input(image, "image", stack)
        kernel_stream, kernel_size = _open_uki_input(kernel, "kernel", stack)
        initrd_stream, initrd_size = _open_uki_input(initrd, "initrd", stack)
        require(kernel_size > 0 and initrd_size > 0,
                "UKI kernel and initrd inputs must not be empty")
        sections = _uki_sections(image_stream, image_size)

        _compare_uki_section(image_stream, sections[b".linux"], kernel_stream,
                             kernel_size, ".linux")
        _compare_uki_section(image_stream, sections[b".initrd"], initrd_stream,
                             initrd_size, ".initrd")

        cmdline_section = sections[b".cmdline"]
        size = cmdline_section["size"]
        require(size in {len(expected_cmdline), len(expected_cmdline) + 1},
                "UKI .cmdline section size differs from its input")
        actual_cmdline = _read_uki_bytes(image_stream, cmdline_section["offset"], size,
                                         image_size, ".cmdline section")
        require(actual_cmdline in {expected_cmdline, expected_cmdline + b"\x00"},
                "UKI .cmdline section differs from its input")


def classify_plan(path):
    """Return the plan identity used to classify build artifacts, not to authorize install."""
    try:
        plan = json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("could not read the compiled plan for classification") from exc
    return plan_digest(plan)


def _directory_flags():
    require(hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"),
            "activation artifact verification requires Linux O_DIRECTORY and O_NOFOLLOW support")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_directory(path):
    path = Path(path)
    try:
        require(stat.S_ISDIR(path.lstat().st_mode), f"activation generation is not a real directory: {path}")
        return os.open(os.fspath(path), _directory_flags())
    except OSError as exc:
        raise ValueError(f"cannot open activation directory {path}: {exc}") from exc


def _safe_name(name):
    require(isinstance(name, str) and _NAME.fullmatch(name) is not None,
            f"activation contains an unsafe filename: {name!r}")


def _names(directory_fd):
    names = os.listdir(directory_fd)
    require(len(names) == len(set(names)), "activation directory contains duplicate filenames")
    for name in names:
        _safe_name(name)
        metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1,
                f"activation entry is not a standalone regular file: {name}")
    return sorted(names)


def _identity(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_nlink)


def _open_file(directory_fd, name):
    try:
        file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    except OSError as exc:
        raise ValueError(f"cannot safely open activation file {name}: {exc}") from exc
    metadata = os.fstat(file_fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        os.close(file_fd)
        raise ValueError(f"activation entry is not a standalone regular file: {name}")
    return file_fd, metadata


def _read_file(directory_fd, name):
    file_fd, before = _open_file(directory_fd, name)
    try:
        chunks = []
        while True:
            chunk = os.read(file_fd, _CHUNK_SIZE)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(file_fd)
        path_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        require(_identity(before) == _identity(after) == _identity(path_after),
                f"activation file changed while being read: {name}")
        return b"".join(chunks), _identity(before)
    finally:
        os.close(file_fd)


def _scan_file(directory_fd, name, destination=None, *, capture=False, output_mode=0o400):
    source_fd, before = _open_file(directory_fd, name)
    output_fd = None
    try:
        if destination is not None:
            output_fd = os.open(os.fspath(destination),
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        hasher = hashlib.sha256()
        total = 0
        chunks = [] if capture else None
        while True:
            chunk = os.read(source_fd, _CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
            if chunks is not None:
                chunks.append(chunk)
            if output_fd is not None:
                view = memoryview(chunk)
                while view:
                    written = os.write(output_fd, view)
                    view = view[written:]
        after = os.fstat(source_fd)
        path_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        require(_identity(before) == _identity(after) == _identity(path_after),
                f"activation file changed while being verified: {name}")
        if output_fd is not None:
            os.fchmod(output_fd, output_mode)
            os.fsync(output_fd)
        data = b"".join(chunks) if chunks is not None else None
        return {"bytes": total, "sha256": hasher.hexdigest()}, _identity(before), data
    finally:
        os.close(source_fd)
        if output_fd is not None:
            os.close(output_fd)


def _write_file(path, data, mode=0o444):
    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def _json_object(data, label):
    try:
        value = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"{label} is not valid JSON") from exc
    require(isinstance(value, dict), f"{label} must be a JSON object")
    return value


def _valid_record(record, label):
    require(isinstance(record, dict) and set(record) == {"bytes", "sha256"},
            f"invalid activation checksum record for {label}")
    require(type(record["bytes"]) is int and record["bytes"] >= 0
            and isinstance(record["sha256"], str) and _HEX.fullmatch(record["sha256"]),
            f"invalid activation checksum record for {label}")


def _runtime_source_paths():
    root = Path(__file__).resolve().parent
    paths = {name: root / name for name in _MAINTENANCE_RUNTIME_FILES
             if name not in {"reparture", "VERSION"}}
    packaging = root / "packaging"
    if packaging.is_dir():
        paths["reparture"] = packaging / "reparture"
        paths["VERSION"] = packaging / "VERSION"
    else:
        prefix = root.parents[1]
        paths["reparture"] = prefix / "bin/reparture"
        paths["VERSION"] = prefix / "share/reparture/VERSION"
    return paths


def _source_record(path, name):
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValueError(f"current maintenance runtime source is unavailable: {name}: {exc}") from exc
    require(stat.S_ISREG(metadata.st_mode),
            f"current maintenance runtime source is not a regular file: {name}")
    checksum = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(_CHUNK_SIZE), b""):
            checksum.update(block)
            size += len(block)
    require(size == metadata.st_size,
            f"current maintenance runtime source changed while hashing: {name}")
    return {"bytes": size, "sha256": checksum.hexdigest()}


def _expected_files(plan):
    boot = plan.get("boot", {})
    recovery = plan.get("recovery", {})
    mode = boot.get("mode")
    source = recovery.get("source")
    require(mode in {"bios", "uefi"} and source in {"local", "https"},
            "activation plan has an unsupported boot mode or recovery source")
    files = {PLAN_NAME, IMAGE_MANIFEST, "base-SHA256SUMS", "vmlinuz", "initramfs.img", SHA256SUMS}
    if mode == "uefi":
        files.update(("selector.efi", "selector-manifest.json"))
        if source == "local":
            files.add("maintenance.efi")
        else:
            files.update(("maintenance.efi", "ipxe.efi", "ipxe-build.json", "maintenance.efi.sig",
                          "ipxe-source.json", "ipxe-source.tar.gz"))
    else:
        files.update(("bios-selector.bin", "bios-selector.json"))
        if source == "https":
            files.update(("ipxe.lkrn", "ipxe-build.json", "vmlinuz.sig", "initramfs.img.sig",
                          "ipxe-source.json", "ipxe-source.tar.gz"))
    return files


def _base_manifest(plan, image_data, image_manifest_sha256, kernel_record):
    require(image_data.get("version") == 1, "unknown native image manifest format")
    sources = image_data.get("sources")
    require(isinstance(sources, dict) and sources, "base image manifest has no source digest manifest")
    distribution = image_data.get("native_distribution")
    approved_distribution = plan.get("production_distribution")
    require(isinstance(distribution, dict) and isinstance(approved_distribution, dict)
            and set(distribution) <= {"id", "version_id", "id_like", "platform_id"}
            and isinstance(distribution.get("id"), str) and isinstance(distribution.get("version_id"), str)
            and distribution.get("id") == approved_distribution.get("id")
            and distribution.get("version_id") == approved_distribution.get("version_id")
            and isinstance(approved_distribution.get("running_kernel"), str)
            and approved_distribution["running_kernel"],
            "native image distribution does not match the approved production distribution")
    require(all(isinstance(value, str) for name, value in distribution.items()
                if name in {"id_like", "platform_id"}),
            "native image distribution has an invalid optional platform identifier")
    kernel_release = image_data.get("kernel_release")
    package_receipt = image_data.get("kernel_packages")
    require(isinstance(kernel_release, str) and kernel_release
            and isinstance(package_receipt, dict)
            and package_receipt.get("kernel_release") == kernel_release
            and isinstance(package_receipt.get("packages"), list) and package_receipt["packages"],
            "base image kernel does not match its package receipt")
    package_source = package_receipt.get("source")
    if package_source == "installed":
        require(all(isinstance(package, str) and package for package in package_receipt["packages"]),
                "installed native kernel package receipt is invalid")
    else:
        source_candidates = (package_source.get("candidate_repositories")
                             if isinstance(package_source, dict) else None)
        require(isinstance(package_source, dict)
                and isinstance(package_source.get("distribution"), str)
                and isinstance(package_source.get("manager"), str)
                and package_source.get("distribution") == distribution.get("id")
                and "repositories" not in package_source
                and isinstance(source_candidates, list)
                and all(isinstance(repository, str) and repository for repository in source_candidates)
                and source_candidates == sorted(set(source_candidates))
                and isinstance(package_source.get("authentication"), str)
                and package_receipt.get("release") == kernel_release
                and package_receipt.get("receipt") == ".native-repository-receipt.json"
                and isinstance(package_receipt.get("extracted"), list)
                and all(isinstance(path, str) and path and not path.startswith("/")
                        and ".." not in path.split("/") for path in package_receipt["extracted"])
                and (package_receipt.get("requested_release") is None
                     or isinstance(package_receipt.get("requested_release"), str)),
                "native repository kernel package receipt is invalid")
        for package in package_receipt["packages"]:
            require(isinstance(package, dict) and isinstance(package.get("artifact"), str)
                    and re.fullmatch(r"packages/[A-Za-z0-9._+:-]+", package["artifact"])
                    and isinstance(package.get("sha256"), str) and _HEX.fullmatch(package["sha256"])
                    and isinstance(package.get("signature"), dict)
                    and package["signature"].get("verified") is True
                    and isinstance(package["signature"].get("method"), str)
                    and package["signature"]["method"]
                    and "repositories" not in package
                    and isinstance(package.get("candidate_repositories"), list)
                    and all(isinstance(repository, str) and repository
                            for repository in package["candidate_repositories"])
                    and len(package["candidate_repositories"])
                    == len(set(package["candidate_repositories"])),
                    "native repository package digest or signature receipt is invalid")
        package_candidates = sorted({repository for package in package_receipt["packages"]
                                     for repository in package["candidate_repositories"]})
        require(source_candidates == package_candidates,
                "native repository summary differs from package candidate repositories")
        require("native_repositories.py" in sources,
                "native repository package acquisition source is missing from image.json")
    config = image_data.get("kernel_config")
    _valid_record(config, "kernel_config")
    userspace = image_data.get("userspace")
    userspace_distribution = userspace.get("distribution") if isinstance(userspace, dict) else None
    require(isinstance(userspace_distribution, dict)
            and userspace_distribution.get("id") == distribution.get("id")
            and userspace_distribution.get("version_id") == distribution.get("version_id"),
            "native maintenance userspace does not match the target distribution")
    programs = userspace.get("programs") if isinstance(userspace, dict) else None
    udevadm = programs.get("udevadm") if isinstance(programs, dict) else None
    require(isinstance(udevadm, dict) and isinstance(udevadm.get("path"), str)
            and udevadm["path"].startswith("/") and isinstance(udevadm.get("sha256"), str)
            and _HEX.fullmatch(udevadm["sha256"]),
            "native maintenance userspace does not include the udevadm program receipt")
    modules = image_data.get("modules")
    require(isinstance(modules, list) and all(isinstance(module, str) and module for module in modules)
            and modules == sorted(set(modules)),
            "base image module manifest is invalid")
    require(isinstance(image_data.get("compression"), str) and image_data["compression"],
            "base image manifest has no compression format")
    require(type(image_data.get("expanded_initramfs_bytes")) is int
            and image_data["expanded_initramfs_bytes"] > 0,
            "base image manifest has no expanded initramfs size")
    required_sources = {"repart.py", "bootstrap.py", "recovery_artifacts.py", "bios_platform.py",
                        "native_image.py", "native_payload.py", "maintenance-init"}
    require(required_sources <= set(sources),
            "base image source manifest omits required runtime or native builder code")
    for name, record in sources.items():
        _safe_name(name)
        _valid_record(record, name)
    base_artifacts = image_data.get("artifacts")
    require(isinstance(base_artifacts, dict), "base image manifest has no artifact digests")
    for name in ("vmlinuz", "base.img"):
        record = base_artifacts.get(name)
        _valid_record(record, name)
    require(kernel_record == base_artifacts["vmlinuz"],
            "activation kernel differs from the base image manifest")
    return {
        "manifest": IMAGE_MANIFEST,
        "manifest_sha256": image_manifest_sha256,
        "native_distribution": distribution,
        "kernel_release": kernel_release,
        "kernel_packages": package_receipt,
        "kernel_config": config,
        "userspace": userspace,
        "modules": modules,
        "compression": image_data["compression"],
        "expanded_initramfs_bytes": image_data["expanded_initramfs_bytes"],
        "sources": sources,
        "artifacts": base_artifacts,
    }


def _checksum_lines(data, label):
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not an ASCII SHA-256 manifest") from exc
    result = {}
    for line in lines:
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,127})", line)
        require(match is not None, f"invalid checksum line in {label}")
        require(match[2] not in result, f"duplicate filename in {label}: {match[2]}")
        result[match[2]] = match[1]
    return result


def copy_verified_native_base(source, destination, plan, image_sha256, *,
                              required_modules, required_programs, required_python_modules):
    """Verify a separately built native base and snapshot its exact bytes privately."""
    require(isinstance(image_sha256, str) and _HEX.fullmatch(image_sha256),
            "native base image.json SHA-256 must be 64 lowercase hexadecimal characters")
    required_modules = _required_names(required_modules, "native module")
    required_programs = _required_names(required_programs, "native program")
    required_python_modules = _required_names(required_python_modules, "native Python module")

    source_fd = _open_directory(source)
    destination = Path(destination)
    try:
        require(set(_names(source_fd)) == _NATIVE_BASE_FILES,
                "native base directory must contain only base.img, image.json, SHA256SUMS, and vmlinuz")
        manifest_record, _, manifest_bytes = _scan_file(
            source_fd, IMAGE_MANIFEST, capture=True,
        )
        require(manifest_record["sha256"] == image_sha256,
                "native base image.json differs from the independently supplied SHA-256")
        image = _json_object(manifest_bytes, IMAGE_MANIFEST)
        artifacts = image.get("artifacts")
        require(isinstance(artifacts, dict), "native base image.json has no artifact records")
        kernel_record = artifacts.get("vmlinuz")
        _base_manifest(plan, image, manifest_record["sha256"], kernel_record)

        approved_distribution = plan["production_distribution"]
        require(image.get("kernel_release") == approved_distribution.get("running_kernel"),
                "native base kernel does not match the approved stock release")
        maintenance = plan.get("maintenance")
        require(isinstance(maintenance, dict)
                and image.get("crypto_profile") == maintenance.get("crypto_policy"),
                "native base crypto profile does not match the approved maintenance policy")
        for name, path in _runtime_source_paths().items():
            require(image["sources"].get(name) == _source_record(path, name),
                    f"native base runtime source differs from the installed package: {name}")

        modules = {name.replace("-", "_") for name in image["modules"]}
        missing_modules = sorted(name for name in required_modules if name.replace("-", "_") not in modules)
        require(not missing_modules,
                "native base lacks target filesystem or hardware modules: " + ", ".join(missing_modules))

        userspace = image["userspace"]
        programs = userspace["programs"]
        missing_programs = sorted(required_programs - set(programs))
        require(not missing_programs,
                "native base lacks plan-required commands: " + ", ".join(missing_programs))
        for name in required_programs:
            record = programs[name]
            require(isinstance(record, dict) and isinstance(record.get("path"), str)
                    and record["path"].startswith("/")
                    and isinstance(record.get("sha256"), str) and _HEX.fullmatch(record["sha256"]),
                    f"native base has an invalid program receipt for {name}")

        python = userspace.get("python")
        match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?", python or "")
        require(match is not None and tuple(map(int, match.groups()[:2])) >= (3, 7),
                "native base Python must be version 3.7 or newer")
        python_modules = userspace.get("python_modules")
        require(isinstance(python_modules, list)
                and all(isinstance(name, str) and name for name in python_modules)
                and len(python_modules) == len(set(python_modules)),
                "native base Python module receipt is invalid")
        missing_python_modules = sorted(required_python_modules - set(python_modules))
        require(not missing_python_modules,
                "native base lacks plan-required Python modules: " + ", ".join(missing_python_modules))

        sums_record, _, sums_bytes = _scan_file(source_fd, SHA256SUMS, capture=True)
        _valid_record(sums_record, SHA256SUMS)
        base_sums = _checksum_lines(sums_bytes, SHA256SUMS)
        require(set(base_sums) == {"vmlinuz", "base.img", IMAGE_MANIFEST}
                and base_sums.get(IMAGE_MANIFEST) == image_sha256,
                "native base SHA256SUMS differs from image.json")
        for name in ("vmlinuz", "base.img"):
            _valid_record(artifacts.get(name), name)
            require(base_sums.get(name) == artifacts[name]["sha256"],
                    f"native base SHA256SUMS differs from image.json for {name}")

        parent = destination.parent
        parent_stat = parent.stat()
        require(parent_stat.st_uid == os.geteuid() and stat.S_IMODE(parent_stat.st_mode) == 0o700,
                "native base snapshot parent must be a private directory owned by the current user")
        require(not destination.exists() and not destination.is_symlink(),
                f"native base snapshot destination already exists: {destination}")
        destination.mkdir(mode=0o700)
        for name in ("vmlinuz", "base.img"):
            copied, _, _ = _scan_file(
                source_fd, name, destination / name, output_mode=0o400,
            )
            require(copied == artifacts[name],
                    f"native base {name} changed while creating the private snapshot")
        _write_file(destination / IMAGE_MANIFEST, manifest_bytes, mode=0o400)
        _write_file(destination / SHA256SUMS, sums_bytes, mode=0o400)
        directory_fd = os.open(os.fspath(destination), _directory_flags())
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return image_sha256
    finally:
        os.close(source_fd)


def _required_names(values, label):
    require(not isinstance(values, (str, bytes))
            and isinstance(values, (list, tuple, set, frozenset))
            and all(isinstance(name, str) and name for name in values),
            f"required {label} names are invalid")
    return set(values)


def _validate_ipxe_source_archive(data, entries):
    require(isinstance(entries, list) and entries,
            "iPXE source tree manifest has no entries")
    expected = {}
    paths = []
    for entry in entries:
        require(isinstance(entry, dict), "iPXE source tree entry is invalid")
        name = entry.get("path")
        require(isinstance(name, str) and name and not name.startswith("/")
                and all(part not in {"", ".", ".."} for part in name.split("/"))
                and "\0" not in name,
                "iPXE source tree contains an unsafe path")
        require(name not in expected, f"duplicate iPXE source tree path: {name}")
        kind = entry.get("type")
        mode = entry.get("mode")
        require(type(mode) is int and 0 <= mode <= 0o7777,
                f"iPXE source tree has an invalid mode: {name}")
        if kind == "directory":
            require(set(entry) == {"path", "type", "mode"},
                    f"iPXE source directory record is invalid: {name}")
        elif kind == "file":
            require(set(entry) == {"path", "type", "mode", "bytes", "sha256"}
                    and type(entry["bytes"]) is int and entry["bytes"] >= 0
                    and isinstance(entry["sha256"], str) and _HEX.fullmatch(entry["sha256"]),
                    f"iPXE source file record is invalid: {name}")
        else:
            require(False, f"iPXE source tree has an unsupported entry type: {name}")
        expected[name] = entry
        paths.append(name)
    require(paths == sorted(paths), "iPXE source tree entries are not in canonical order")
    require(expected.get("Makefile", {}).get("type") == "file",
            "iPXE source snapshot does not contain src/Makefile")
    for name in paths:
        parts = name.split("/")
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index])
            require(expected.get(parent, {}).get("type") == "directory",
                    f"iPXE source tree is missing its parent directory: {parent}")

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            require(len(names) == len(set(names)), "iPXE source archive contains duplicate members")
            for name in names:
                require(isinstance(name, str) and name and not name.startswith("/")
                        and all(part not in {"", ".", ".."} for part in name.split("/"))
                        and "\0" not in name,
                        "iPXE source archive contains an unsafe member name")
            expected_names = {"src", *(f"src/{name}" for name in expected)}
            require(set(names) == expected_names,
                    "iPXE source archive members differ from its digest manifest")
            root = next(member for member in members if member.name == "src")
            require(root.isdir() and root.size == 0,
                    "iPXE source archive root is not a directory")
            for member in members:
                if member.name == "src":
                    continue
                name = member.name[4:]
                entry = expected[name]
                require(stat.S_IMODE(member.mode) == entry["mode"],
                        f"iPXE source archive mode differs from its digest manifest: {name}")
                if entry["type"] == "directory":
                    require(member.isdir() and member.size == 0,
                            f"iPXE source archive contains a non-directory entry: {name}")
                    continue
                require(member.isfile() and member.size == entry["bytes"],
                        f"iPXE source archive contains an invalid file entry: {name}")
                source = archive.extractfile(member)
                require(source is not None, f"iPXE source archive file is unreadable: {name}")
                hasher = hashlib.sha256()
                total = 0
                with source:
                    while True:
                        block = source.read(_CHUNK_SIZE)
                        if not block:
                            break
                        total += len(block)
                        hasher.update(block)
                require(total == entry["bytes"] and hasher.hexdigest() == entry["sha256"],
                        f"iPXE source archive file differs from its digest manifest: {name}")
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise ValueError("iPXE source archive is not a valid gzip tar snapshot") from exc


def _validate_ipxe(plan, files, read_json, read_bytes):
    manifest = read_json("ipxe-build.json")
    mode = plan["boot"]["mode"]
    output = "ipxe.efi" if mode == "uefi" else "ipxe.lkrn"
    expected_signatures = {"maintenance.efi.sig"} if mode == "uefi" else {
        "vmlinuz.sig", "initramfs.img.sig"
    }
    expected_artifacts = {output} | expected_signatures
    require(manifest.get("version") == 1
            and manifest.get("plan_sha256") == plan_digest(plan)
            and manifest.get("boot_mode") == mode
            and manifest.get("https_url") == plan["recovery"].get("url", "").rstrip("/"),
            "iPXE build manifest does not match the activation plan")
    require(manifest.get("build_target", "").split("/")[-1].split(".")[0]
            == plan["recovery"].get("driver"),
            "iPXE build target differs from the activation plan")
    artifacts = manifest.get("artifacts")
    require(isinstance(artifacts, dict) and set(artifacts) == expected_artifacts,
            "iPXE build manifest has an unexpected artifact set")
    for name, record in artifacts.items():
        _valid_record(record, name)
        require(files.get(name) == record, f"iPXE artifact differs from its build manifest: {name}")
    embedded = manifest.get("embedded_signatures")
    require(isinstance(embedded, dict) and set(embedded) == expected_signatures,
            "iPXE build manifest has an unexpected embedded signature set")
    for name, record in embedded.items():
        _valid_record(record, name)
        require(files.get(name) == record, f"embedded CMS signature differs from its build manifest: {name}")
    source = read_json("ipxe-source.json")
    snapshot = source.get("snapshot")
    entries = source.get("entries")
    require(isinstance(entries, list) and source.get("tree_sha256") == _sha256(_json_bytes(entries)),
            "iPXE source tree manifest does not match its digest")
    status_b64 = source.get("working_tree_status_base64")
    try:
        status_bytes = base64.b64decode(status_b64, validate=True)
    except (TypeError, ValueError) as exc:
        raise ValueError("iPXE working-tree status snapshot is invalid") from exc
    require(hashlib.sha256(status_bytes).hexdigest() == source.get("working_tree_status_sha256"),
            "iPXE working-tree status snapshot does not match its digest")
    require(source.get("version") == 1 and isinstance(source.get("commit"), str)
            and re.fullmatch(r"[a-f0-9]{40}", source["commit"])
            and isinstance(source.get("tree_sha256"), str) and _HEX.fullmatch(source["tree_sha256"])
            and type(source.get("tracked_src_diff_bytes")) is int
            and source["tracked_src_diff_bytes"] >= 0
            and isinstance(source.get("tracked_src_diff_sha256"), str)
            and _HEX.fullmatch(source["tracked_src_diff_sha256"])
            and isinstance(snapshot, dict) and snapshot.get("file") == "ipxe-source.tar.gz"
            and snapshot.get("bytes") == files["ipxe-source.tar.gz"]["bytes"]
            and snapshot.get("sha256") == files["ipxe-source.tar.gz"]["sha256"],
            "iPXE source snapshot provenance is incomplete or mismatched")
    require(manifest.get("source_commit") == source["commit"]
            and manifest.get("source_tree_sha256") == source["tree_sha256"]
            and manifest.get("source_snapshot_sha256") == snapshot["sha256"]
            and manifest.get("source_status_sha256") == source["working_tree_status_sha256"],
            "iPXE source snapshot differs from its build manifest")
    _validate_ipxe_source_archive(read_bytes("ipxe-source.tar.gz"), entries)
    generated = manifest.get("generated_inputs")
    expected_inputs = {"config/local/general.h", "config/local/console.h", "repart.ipxe",
                       "certificate-store.pem"}
    require(isinstance(generated, dict) and set(generated) == expected_inputs,
            "iPXE build manifest has an incomplete generated-input manifest")
    for name, record in generated.items():
        _valid_record(record, name)
    require(manifest.get("embedded_script_sha256") == generated["repart.ipxe"]["sha256"],
            "embedded iPXE script differs from its generated-input manifest")
    tools = manifest.get("builder_tools")
    require(isinstance(tools, dict) and tools
            and all(isinstance(name, str) and isinstance(version, str) and version
                    for name, version in tools.items()),
            "iPXE build manifest has no toolchain versions")


def _validate_bundle(plan, files, read_json, read_bytes):
    required = _expected_files(plan)
    require(set(files) == required, "activation contains missing or unexpected files")
    require(read_bytes(PLAN_NAME) and plan_digest(_json_object(read_bytes(PLAN_NAME), PLAN_NAME)) == plan_digest(plan),
            "activation plan does not match the compiled plan")

    image = read_json(IMAGE_MANIFEST)
    image_digest = files[IMAGE_MANIFEST]["sha256"]
    base = _base_manifest(plan, image, image_digest, files["vmlinuz"])
    base_sums = _checksum_lines(read_bytes("base-SHA256SUMS"), "base-SHA256SUMS")
    for name in ("vmlinuz", "base.img"):
        record = image["artifacts"].get(name)
        _valid_record(record, name)
        require(base_sums.get(name) == record["sha256"],
                f"base checksum manifest differs from image.json for {name}")
    require(base_sums.get(IMAGE_MANIFEST) == files[IMAGE_MANIFEST]["sha256"],
            "base checksum manifest differs from image.json bytes")
    require(set(base_sums) == {"vmlinuz", "base.img", IMAGE_MANIFEST},
            "base checksum manifest contains unexpected files")

    checksums = _checksum_lines(read_bytes(SHA256SUMS), SHA256SUMS)
    expected_checksums = {name: record["sha256"] for name, record in files.items()
                          if name != SHA256SUMS}
    require(checksums == expected_checksums, "activation SHA256SUMS does not match the generation files")

    if plan["boot"]["mode"] == "uefi":
        selector = read_json("selector-manifest.json")
        asset = "maintenance.efi" if plan["recovery"]["source"] == "local" else "ipxe.efi"
        expected = {
            "version": 1,
            "plan_sha256": plan_digest(plan),
            "asset": asset,
            "asset_sha256": files[asset]["sha256"],
            "selector_sha256": files["selector.efi"]["sha256"],
            "bytes": files["selector.efi"]["bytes"],
        }
        require(selector == expected, "EFI selector manifest does not match the activation artifacts")
    else:
        selector = read_json("bios-selector.json")
        require(isinstance(selector, dict) and type(selector.get("version")) is int
                and selector["version"] in {1, 2},
                "BIOS selector manifest has an unsupported format")
        production_grub = plan["boot"].get("production_grub")
        if production_grub is not None:
            require(isinstance(production_grub, dict)
                    and set(production_grub) == {"uuid", "config", "filesystem"}
                    and isinstance(production_grub.get("uuid"), str)
                    and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",
                                     production_grub["uuid"])
                    and isinstance(production_grub.get("filesystem"), str)
                    and production_grub["filesystem"] in {"xfs", "ext4"}
                    and isinstance(production_grub.get("config"), str)
                    and re.fullmatch(r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", production_grub["config"])
                    and ".." not in Path(production_grub["config"]).parts
                    and Path(production_grub["config"]).as_posix() == production_grub["config"],
                    "the approved BIOS production GRUB descriptor is invalid")
            require(selector["version"] == 2,
                    "BIOS selector lacks the plan-approved production GRUB trial environment")
        inputs = (("vmlinuz", "initramfs.img") if plan["recovery"]["source"] == "local"
                  else ("ipxe.lkrn",))
        version = selector["version"]
        expected = {
            "version": version,
            "plan": plan_digest(plan),
            "core": files["bios-selector.bin"],
            "inputs": {name: files[name]["sha256"] for name in inputs},
        }
        if version == 2:
            environment = selector.get("trial_env")
            require(isinstance(environment, dict) and set(environment) == {"uuid", "filesystem", "config", "path"},
                    "BIOS selector trial filesystem description is invalid")
            require(isinstance(environment["uuid"], str)
                    and re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",
                                     environment["uuid"])
                    and isinstance(environment["filesystem"], str)
                    and environment["filesystem"] in {"xfs", "ext4"},
                    "BIOS selector trial filesystem identity is invalid")
            config = environment["config"]
            path = environment["path"]
            require(isinstance(config, str) and re.fullmatch(r"/[A-Za-z0-9/_.-]+/[^/]+\.cfg", config)
                    and ".." not in Path(config).parts
                    and Path(config).as_posix() == config
                    and isinstance(path, str)
                    and len(path) <= 200
                    and path == (Path(config).parent / f".repart-{plan['transaction']}.env").as_posix(),
                    "BIOS selector trial-file path does not match the transaction and config")
            if production_grub is not None:
                require(environment["uuid"] == production_grub["uuid"]
                        and environment["filesystem"] == production_grub["filesystem"]
                        and environment["config"] == production_grub["config"],
                        "BIOS selector trial filesystem differs from the plan-approved GRUB storage")
            expected["trial_env"] = environment
        else:
            require(version == 1, "BIOS selector manifest has an unsupported version")
        if "loader_start" in selector:
            expected["loader_start"] = plan["boot"].get("loader_start")
        require(selector == expected, "BIOS selector manifest does not match the activation artifacts")

    if plan["recovery"]["source"] == "https":
        _validate_ipxe(plan, files, read_json, read_bytes)
    return base


def ensure_unpublished(directory, *, allow_missing=False, require_empty=False):
    """Refuse builder writes into a published generation."""
    path = Path(directory)
    if not path.exists() and not path.is_symlink():
        require(allow_missing, f"staging bundle directory does not exist: {path}")
        return
    require(not path.is_symlink() and path.is_dir(), f"staging bundle must be a real directory: {path}")
    require(not (path / MANIFEST_NAME).exists() and not (path / MANIFEST_NAME).is_symlink(),
            "published activation generations are immutable; build into a new staging directory")
    if require_empty:
        require(not any(path.iterdir()), f"bundle staging directory must be empty: {path}")


def publish_generation(staging, output, plan):
    """Copy, verify, and atomically publish a complete immutable generation."""
    ensure_unpublished(staging)
    source_fd = _open_directory(staging)
    temp_directory = None
    try:
        names = _names(source_fd)
        require(MANIFEST_NAME not in names, "staging bundle already contains an activation manifest")
        require(SHA256SUMS in names and PLAN_NAME in names and IMAGE_MANIFEST in names,
                "staging bundle needs plan.json, image.json, and SHA256SUMS before publication")
        plan_bytes, _ = _read_file(source_fd, PLAN_NAME)
        stage_plan = _json_object(plan_bytes, PLAN_NAME)
        require(plan_digest(stage_plan) == plan_digest(plan),
                "staging bundle plan differs from the requested compiled plan")

        target = Path(output)
        parent = target.parent.resolve(strict=False)
        parent.mkdir(parents=True, exist_ok=True)
        target = parent / target.name
        require(not target.exists() and not target.is_symlink(),
                f"activation generation output already exists: {target}")
        temp_directory = Path(tempfile.mkdtemp(prefix="." + target.name + ".", dir=parent))
        copied = {}
        metadata_bytes = {}
        identities = {}
        metadata_names = {PLAN_NAME, IMAGE_MANIFEST, "base-SHA256SUMS", SHA256SUMS,
                          "selector-manifest.json", "bios-selector.json", "ipxe-build.json",
                          "ipxe-source.json", "ipxe-source.tar.gz"}
        for name in names:
            if name == SHA256SUMS:
                continue
            destination = temp_directory / name
            record, identity, data = _scan_file(source_fd, name, destination,
                                                 capture=name in metadata_names, output_mode=0o444)
            copied[name] = record
            identities[name] = identity
            if data is not None:
                metadata_bytes[name] = data
        require(metadata_bytes[PLAN_NAME] == plan_bytes,
                "staging plan changed while publishing the activation generation")
        copied_image = metadata_bytes[IMAGE_MANIFEST]

        sums = "".join(f"{record['sha256']}  {name}\n" for name, record in sorted(copied.items())).encode("ascii")
        _write_file(temp_directory / SHA256SUMS, sums)
        copied[SHA256SUMS] = {"bytes": len(sums), "sha256": _sha256(sums)}
        metadata_bytes[SHA256SUMS] = sums
        image_data = _json_object(copied_image, IMAGE_MANIFEST)
        base = _base_manifest(plan, image_data, copied[IMAGE_MANIFEST]["sha256"], copied["vmlinuz"])
        _validate_bundle(plan, copied,
                         lambda name: _json_object(metadata_bytes[name], name),
                         lambda name: metadata_bytes[name])
        activation = {
            "version": 1,
            "plan": {"file": PLAN_NAME, "sha256": plan_digest(plan)},
            "base_image": base,
            "files": copied,
        }
        activation_bytes = _json_bytes(activation) + b"\n"
        activation_digest = _sha256(activation_bytes)
        _write_file(temp_directory / MANIFEST_NAME, activation_bytes)
        _verify_generation(temp_directory, plan, activation_digest, snapshot_directory=None)

        directory_fd = os.open(os.fspath(temp_directory), _directory_flags())
        try:
            os.fchmod(directory_fd, 0o555)
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        os.rename(temp_directory, target)
        temp_directory = None
        parent_fd = os.open(os.fspath(parent), _directory_flags())
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        return activation_digest
    except OSError as exc:
        if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            raise ValueError(
                f"insufficient space to publish activation at {output}; atomic publication needs room "
                "for a complete generation on the output filesystem. Choose an output with more space."
            ) from exc
        raise
    finally:
        os.close(source_fd)
        if temp_directory is not None:
            os.chmod(temp_directory, 0o700)
            shutil.rmtree(temp_directory, ignore_errors=True)


def _manifest_object(data, approval):
    require(isinstance(approval, str) and _HEX.fullmatch(approval),
            "activation approval must be a lowercase SHA-256 digest")
    require(_sha256(data) == approval, "approval does not match the complete activation generation")
    manifest = _json_object(data, MANIFEST_NAME)
    require(data == _json_bytes(manifest) + b"\n", "activation manifest is not in canonical JSON form")
    require(set(manifest) == {"version", "plan", "base_image", "files"}
            and manifest.get("version") == 1,
            "unknown activation manifest format")
    require(isinstance(manifest.get("plan"), dict)
            and set(manifest["plan"]) == {"file", "sha256"}
            and manifest["plan"]["file"] == PLAN_NAME
            and isinstance(manifest["plan"]["sha256"], str)
            and _HEX.fullmatch(manifest["plan"]["sha256"]),
            "activation manifest has an invalid plan identity")
    files = manifest.get("files")
    require(isinstance(files, dict) and files, "activation manifest has no artifact inventory")
    for name, record in files.items():
        _safe_name(name)
        require(name != MANIFEST_NAME, "activation manifest cannot hash itself")
        _valid_record(record, name)
    return manifest


def _verify_generation(directory, plan, approval, snapshot_directory):
    directory_fd = _open_directory(directory)
    try:
        names = _names(directory_fd)
        require(MANIFEST_NAME in names, "activation generation has no activation.json manifest")
        manifest_bytes, manifest_identity = _read_file(directory_fd, MANIFEST_NAME)
        manifest = _manifest_object(manifest_bytes, approval)
        require(manifest["plan"]["sha256"] == plan_digest(plan),
                "activation approval belongs to a different compiled plan")
        files = manifest["files"]
        require(set(names) == set(files) | {MANIFEST_NAME},
                "activation directory has missing or unexpected files")
        if snapshot_directory is not None:
            _write_file(Path(snapshot_directory) / MANIFEST_NAME, manifest_bytes, 0o400)
        observed = {MANIFEST_NAME: manifest_identity}
        actual = {}
        runtime_names = _runtime_files(plan)
        metadata_names = {PLAN_NAME, IMAGE_MANIFEST, "base-SHA256SUMS", SHA256SUMS,
                          "selector-manifest.json", "bios-selector.json", "ipxe-build.json",
                          "ipxe-source.json", "ipxe-source.tar.gz"}
        metadata_bytes = {}
        for name in sorted(files):
            destination = (Path(snapshot_directory) / name
                           if snapshot_directory is not None and name in runtime_names else None)
            record, identity, data = _scan_file(directory_fd, name, destination,
                                                 capture=name in metadata_names)
            require(record == files[name], f"activation artifact does not match its approved manifest: {name}")
            observed[name] = identity
            actual[name] = record
            if data is not None:
                metadata_bytes[name] = data
        require(_names(directory_fd) == names, "activation directory changed during verification")
        for name, identity in observed.items():
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            require(_identity(current) == identity,
                    f"activation path changed during verification: {name}")

        def read_bytes(name):
            require(name in metadata_bytes, f"activation is missing required metadata file {name}")
            return metadata_bytes[name]

        def read_json(name):
            return _json_object(read_bytes(name), name)

        stage_plan = read_json(PLAN_NAME)
        require(plan_digest(stage_plan) == plan_digest(plan),
                "activation plan file does not match the requested compiled plan")
        base = _validate_bundle(plan, files, read_json, read_bytes)
        require(manifest["base_image"] == base,
                "activation base image, dependencies, kernel, or source manifests changed")
        return manifest
    finally:
        os.close(directory_fd)


def _runtime_files(plan):
    names = {PLAN_NAME, IMAGE_MANIFEST}
    if plan["boot"]["mode"] == "uefi":
        names.update(("selector.efi", "selector-manifest.json"))
        names.add("maintenance.efi" if plan["recovery"]["source"] == "local" else "ipxe.efi")
        if plan["recovery"]["source"] == "https":
            names.add("ipxe-build.json")
    else:
        names.update(("bios-selector.bin", "bios-selector.json"))
        if plan["recovery"]["source"] == "local":
            names.update(("vmlinuz", "initramfs.img"))
        else:
            names.update(("ipxe.lkrn", "ipxe-build.json"))
    return names


@contextlib.contextmanager
def verified_generation(directory, plan, approval, *, scratch=None):
    """Verify the complete generation and expose a private snapshot to installer code."""
    scratch = scratch or tempfile.gettempdir()
    with contextlib.ExitStack() as work:
        try:
            temporary = work.enter_context(
                tempfile.TemporaryDirectory(prefix="repart-activation-", dir=scratch)
            )
            _verify_generation(directory, plan, approval, snapshot_directory=temporary)
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise
            raise ValueError(
                f"insufficient space to stage the verified activation bundle under {scratch}. "
                "Set TMPDIR to a writable directory with enough free space."
            ) from exc
        yield Path(temporary)
