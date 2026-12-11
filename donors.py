#!/usr/bin/env python3
"""Durable streaming donor storage for a single reconstruction transaction."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import tempfile
import uuid


OWNER = "_repart-owner.json"
MANIFEST = "manifest.json"
OBJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
TRANSACTION = re.compile(r"[a-f0-9]{32}\Z")
# Filesystem entries may contain large inode-flag and runtime-socket inventories.
MAX_MANIFEST = 64 * 1024 * 1024
ARCHIVE_SEGMENT_BYTES = 64 * 1024 * 1024
SEGMENT_INDEX_MAGIC = b"RPTSEG01"
SEGMENT_INDEX_VERSION = 2
LEGACY_SEGMENT_INDEX_VERSION = 1
SEGMENT_INDEX_HEADER_BYTES = 8 + 4 + 8 + 8 + 8 + 32
MAX_SEGMENT_INDEX_BYTES = 32 * 1024 * 1024
MAX_SEGMENT_COUNT = (MAX_SEGMENT_INDEX_BYTES - SEGMENT_INDEX_HEADER_BYTES) // 32
RCLONE_OPTIONS = (
    "--config", "/dev/null",
    "--contimeout", "15s",
    "--timeout", "2m",
    "--retries", "3",
    "--low-level-retries", "3",
    "--retries-sleep", "5s",
    "--log-level", "ERROR",
)


def filesystem_archive_name(number, filesystem):
    kind = filesystem.get("type", "")
    if kind == "crypto_LUKS":
        suffix = ".luks"
    elif filesystem.get("preserve_inode_identity") is True and kind in {"ext4", "xfs"}:
        suffix = ".fsraw"
    elif isinstance(kind, str) and kind.lower() == "xfs":
        suffix = ".xfsdump"
    else:
        suffix = ".tar"
    if filesystem.get("archive_compression") == "zstd" and suffix in {".xfsdump", ".tar"}:
        suffix += ".zst"
    return f"{number}{suffix}"


class DonorError(RuntimeError):
    """A donor is unavailable, unsafe to use, or returned invalid data."""


def _require(condition, message):
    if not condition:
        raise DonorError(message)


def _timestamp_archive_format(filesystem, archive):
    if archive.endswith((".xfsdump", ".xfsdump.zst")):
        return "xfsdump"
    if filesystem["type"] == "ext4" and archive.endswith((".tar", ".tar.zst")):
        return "tar-pax"
    return None


def _timestamp_reference(number, filesystem, archive, entry):
    archive_format = _timestamp_archive_format(filesystem, archive)
    timestamp = entry.get("timestamps")
    if timestamp is None and archive_format != "xfsdump":
        return None
    _require(archive_format is not None, f"filesystem {number} references an unsupported sidecar")
    _require(isinstance(timestamp, dict)
             and timestamp.get("archive") == f"{number}.times.zlib"
             and isinstance(timestamp.get("sha256"), str)
             and SHA256.fullmatch(timestamp["sha256"])
             and type(timestamp.get("archive_bytes")) is int
             and timestamp["archive_bytes"] > 0,
             f"filesystem {number} has missing or invalid timestamp metadata")
    if archive_format == "tar-pax":
        _require(entry.get("filesystem_type") == "ext4"
                 and entry.get("archive_format") == archive_format
                 and timestamp.get("version", 0) == 0,
                 f"filesystem {number} has invalid ext4 timestamp metadata")
    return timestamp


def _plan_archive_objects(plan):
    allowed = {"plan.json", "boot.bin"}
    for number, filesystem in plan["filesystems"].items():
        archive = filesystem_archive_name(number, filesystem)
        allowed.update((archive, f"{number}.segments"))
        if _timestamp_archive_format(filesystem, archive) is not None:
            allowed.update((f"{number}.times.zlib", f"{number}.times.segments"))
    return allowed


def _segment_index_reference(number, descriptor, expected_name):
    index = descriptor.get("segment_index") if isinstance(descriptor, dict) else None
    if index is None:
        return None
    _require(isinstance(index, dict) and set(index) == {
        "version", "object", "sha256", "index_bytes", "content_sha256",
        "content_bytes", "segment_bytes", "segment_count",
    } and type(index.get("version")) is int
             and index["version"] in {LEGACY_SEGMENT_INDEX_VERSION, SEGMENT_INDEX_VERSION},
        f"filesystem {number} has an unsupported segment index")
    _require(isinstance(index["object"], str) and OBJECT_NAME.fullmatch(index["object"])
             and index["object"] == expected_name
             and isinstance(index["sha256"], str) and SHA256.fullmatch(index["sha256"])
             and isinstance(index["content_sha256"], str)
             and SHA256.fullmatch(index["content_sha256"])
             and index["content_sha256"] == descriptor.get("sha256")
             and type(index["content_bytes"]) is int and index["content_bytes"] > 0
             and type(descriptor.get("archive_bytes")) is int
             and index["content_bytes"] == descriptor.get("archive_bytes")
             and index["segment_bytes"] == ARCHIVE_SEGMENT_BYTES
             and type(index["segment_count"]) is int
             and 0 < index["segment_count"] <= MAX_SEGMENT_COUNT
             and type(index["index_bytes"]) is int
             and index["index_bytes"] == SEGMENT_INDEX_HEADER_BYTES + index["segment_count"] * 32
             and index["index_bytes"] <= MAX_SEGMENT_INDEX_BYTES
             and index["segment_count"] == ((index["content_bytes"] + ARCHIVE_SEGMENT_BYTES - 1)
                                             // ARCHIVE_SEGMENT_BYTES),
             f"filesystem {number} segment index does not match its archive")
    return index["object"], index["sha256"]


def archive_part_name(archive, number):
    _require(isinstance(archive, str) and OBJECT_NAME.fullmatch(archive)
             and type(number) is int and 0 <= number < MAX_SEGMENT_COUNT,
             "archive segment name is invalid")
    name = f"{archive}.part{number:08d}"
    _require(OBJECT_NAME.fullmatch(name) is not None,
             "archive segment name exceeds the donor object-name limit")
    return name


def _archive_part_for_plan(name, plan):
    if not isinstance(name, str):
        return False
    for number, filesystem in plan["filesystems"].items():
        archive = filesystem_archive_name(number, filesystem)
        match = re.fullmatch(re.escape(archive) + r"\.part([0-9]{8})", name)
        if match and int(match[1]) < MAX_SEGMENT_COUNT:
            return True
    return False


def _archive_part_references(archive, segment_count):
    return [archive_part_name(archive, number) for number in range(segment_count)]


def _add_archive_references(names, number, archive, checksum, descriptor, index_name):
    segment_index = _segment_index_reference(number, descriptor, index_name)
    if segment_index is None:
        _require(archive not in names, f"donor object {archive} is referenced more than once")
        names[archive] = checksum
        return

    object_name, index_checksum = segment_index
    if descriptor["segment_index"]["version"] == LEGACY_SEGMENT_INDEX_VERSION:
        _require(archive not in names, f"donor object {archive} is referenced more than once")
        names[archive] = checksum
    else:
        for part_name in _archive_part_references(
                archive, descriptor["segment_index"]["segment_count"]):
            _require(part_name not in names,
                     f"donor archive segment {part_name} is referenced more than once")
            names[part_name] = None
    _require(object_name not in names,
             f"donor object {object_name} is referenced more than once")
    names[object_name] = index_checksum


def _read_segment_index(store, number, descriptor, expected_name):
    _segment_index_reference(number, descriptor, expected_name)
    index = descriptor["segment_index"]
    data = bytearray()
    with store.read(index["object"]) as source:
        while len(data) <= MAX_SEGMENT_INDEX_BYTES:
            chunk = source.read(min(64 * 1024, MAX_SEGMENT_INDEX_BYTES + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
    _require(len(data) == index["index_bytes"]
             and _digest(data) == index["sha256"],
             f"donor segment index {index['object']} failed integrity verification")
    magic, version, segment_bytes, content_bytes, count, content_digest = struct.unpack_from(
        ">8sIQQQ32s", data
    )
    _require(magic == SEGMENT_INDEX_MAGIC and version == index["version"]
             and segment_bytes == index["segment_bytes"]
             and content_bytes == index["content_bytes"]
             and count == index["segment_count"]
             and content_digest.hex() == index["content_sha256"]
             and len(data) == SEGMENT_INDEX_HEADER_BYTES + count * 32,
             f"donor segment index {index['object']} does not match its sealed metadata")
    return bytes(data[SEGMENT_INDEX_HEADER_BYTES:])


def _verify_v2_part_pins(store, manifest):
    versions = manifest.get("object_versions")
    if not isinstance(versions, dict):
        return
    for number, entry in manifest["filesystems"].items():
        archive = entry.get("archive")
        index = entry.get("segment_index")
        descriptors = [(archive, entry, f"{number}.segments")]
        timestamp = entry.get("timestamps")
        if isinstance(timestamp, dict):
            descriptors.append((timestamp.get("archive"), timestamp,
                                f"{number}.times.segments"))
        for object_name, descriptor, index_name in descriptors:
            index = descriptor.get("segment_index")
            if index is None or index.get("version") != SEGMENT_INDEX_VERSION:
                continue
            hashes = _read_segment_index(store, number, descriptor, index_name)
            part_names = _archive_part_references(object_name, index["segment_count"])
            for part_number, part_name in enumerate(part_names):
                expected_size = min(
                    index["segment_bytes"],
                    index["content_bytes"] - part_number * index["segment_bytes"],
                )
                expected_hash = hashes[part_number * 32:(part_number + 1) * 32].hex()
                pin = versions.get(part_name)
                _require(isinstance(pin, dict) and pin.get("sha256") == expected_hash
                         and pin.get("size") == expected_size,
                         f"S3 pin for archive part {part_name} does not match its sealed segment index")


def _verify_v2_part_readbacks(store, manifest):
    for number, entry in manifest["filesystems"].items():
        descriptors = [(entry.get("archive"), entry, f"{number}.segments")]
        timestamp = entry.get("timestamps")
        if isinstance(timestamp, dict):
            descriptors.append((timestamp.get("archive"), timestamp,
                                f"{number}.times.segments"))
        for archive, descriptor, index_name in descriptors:
            index = descriptor.get("segment_index")
            if index is None or index.get("version") != SEGMENT_INDEX_VERSION:
                continue
            hashes = _read_segment_index(store, number, descriptor, index_name)
            for part_number, part_name in enumerate(
                    _archive_part_references(archive, index["segment_count"])):
                expected = hashes[part_number * 32:(part_number + 1) * 32].hex()
                _require(store._written.get(part_name) == expected
                         and store._verified.get(part_name) == expected,
                         f"donor archive part {part_name} failed readback against its segment index")


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _capture(*argv, timeout=30):
    try:
        completed = subprocess.run(
            [str(argument) for argument in argv], check=True, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise DonorError(f"required donor utility is missing: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise DonorError(f"{argv[0]} exceeded its {timeout}-second timeout") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        if len(detail) > 1000:
            detail = detail[-1000:]
        raise DonorError(f"{argv[0]} failed with exit code {exc.returncode}"
                         + (f": {detail}" if detail else "")) from exc
    return completed.stdout.strip()


def resolve_uuid(identifier, *, role="donor"):
    _require(isinstance(identifier, str) and re.fullmatch(r"[A-Fa-f0-9-]{8,64}", identifier),
             f"{role} UUID is malformed")
    try:
        result = subprocess.run(
            ["blkid", "--cache-file", "/dev/null", "--match-tag", "UUID", "--match-token",
             f"UUID={identifier}", "--output", "device"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        )
    except FileNotFoundError as exc:
        raise DonorError(f"blkid is required to resolve the {role} UUID") from exc
    except subprocess.TimeoutExpired as exc:
        raise DonorError("blkid exceeded its 30-second UUID lookup timeout") from exc
    if result.returncode == 2:
        raise DonorError(f"{role} UUID {identifier} is not attached")
    _require(result.returncode == 0, f"blkid could not resolve {role} UUID {identifier}")
    output = result.stdout.strip()
    matches = [Path(line).resolve(strict=True) for line in output.splitlines() if line]
    _require(len(matches) == 1, f"{role} UUID {identifier} matches {len(matches)} devices")
    _require(stat.S_ISBLK(matches[0].stat().st_mode), f"{role} UUID {identifier} is not a block device")
    return matches[0]


def leaf_disks(device):
    try:
        result = json.loads(_capture("lsblk", "--json", "--paths", "--inverse",
                                    "--output", "NAME,TYPE,MAJ:MIN", device))
    except (ValueError, DonorError) as exc:
        raise DonorError(f"cannot resolve physical devices behind {device}: {exc}") from exc
    leaves = set()

    def walk(node):
        if node.get("type") == "disk":
            leaves.add(node["maj:min"])
        for child in node.get("children") or ():
            walk(child)

    for node in result.get("blockdevices", ()):
        walk(node)
    _require(leaves, f"could not identify physical disks behind {device}")
    return leaves


def _settings(kind, settings):
    required = {
        "local": {"uuid"},
        "usb": {"uuid"},
        "nfs": {"server", "export"},
        "smb": {"server", "share", "credentials"},
        "ssh": {"server", "user", "path", "known_hosts", "key_file"},
        "s3": {"bucket", "region"},
    }
    optional = {"s3": {"endpoint", "auth_source_uuid", "ca_bundle"},
                "ssh": {"auth_source_uuid", "port", "durable_server"},
                "smb": {"auth_source_uuid"}}
    _require(kind in required, f"unsupported donor type {kind!r}")
    _require(settings.get("type") == kind and
             set(required[kind]) <= settings.keys() <= required[kind] | optional.get(kind, set()) | {"type"},
             f"donor {kind} has missing or unexpected fields")
    return settings


def validate_settings(settings):
    """Validate a donor section before resolving host devices or opening mounts."""
    _require(isinstance(settings, dict) and isinstance(settings.get("type"), str),
             "donor must be an object with a type")
    kind = settings["type"]
    _settings(kind, settings)
    if kind in {"local", "usb"}:
        _require(re.fullmatch(r"[A-Fa-f0-9-]{8,64}", settings["uuid"]) is not None,
                 "donor uuid is malformed")
    if "auth_source_uuid" in settings:
        _require(re.fullmatch(r"[A-Fa-f0-9-]{8,64}", settings["auth_source_uuid"]) is not None,
                 "authentication source uuid is malformed")
        _require(settings["auth_source_uuid"].lower() != settings.get("uuid", "").lower(),
                 "donor data and authentication sources must be separate filesystems")
    if kind == "nfs":
        _safe_server(settings["server"])
        _require(_safe_remote_path(settings["export"], "NFS export").startswith("/"),
                 "NFS export must be an absolute server path")
    if kind == "smb":
        _safe_server(settings["server"])
        share = settings["share"]
        _require(re.fullmatch(r"[A-Za-z0-9._$-]{1,80}", share or "") is not None
                 and not share.startswith("-"), "SMB share name is malformed")
        _validate_credential_reference(settings["credentials"], settings.get("auth_source_uuid"), "SMB credentials")
    if kind == "ssh":
        _require(settings.get("durable_server") is True,
                 "SFTP requires durable_server: true after verifying synchronous server writes and renames")
        _safe_server(settings["server"])
        _require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", settings["user"] or "") is not None,
                 "SSH donor user is malformed")
        _safe_remote_path(settings["path"], "SSH donor path")
        _validate_credential_reference(settings["key_file"], settings.get("auth_source_uuid"), "SSH key")
        _validate_credential_reference(settings["known_hosts"], settings.get("auth_source_uuid"),
                                       "SSH known_hosts file")
        if "port" in settings:
            _require(re.fullmatch(r"[0-9]{1,5}", settings["port"]) is not None
                     and 1 <= int(settings["port"]) <= 65535,
                     "SSH donor port must be between 1 and 65535")
    if kind == "s3":
        bucket, region = settings["bucket"], settings["region"]
        _require(re.fullmatch(r"(?=.{3,63}\Z)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", bucket or "") is not None
                 and not re.search(r"\.\.|\.-|-\.|\.\d+\.\d+\.\d+\.\d+\Z", bucket),
                 "S3 bucket name is malformed")
        _require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", region or "") is not None,
                 "S3 region is malformed")
        if "endpoint" in settings:
            from urllib.parse import urlsplit

            try:
                parsed = urlsplit(settings["endpoint"])
                valid_endpoint = (parsed.scheme == "https" and bool(parsed.hostname)
                                  and not parsed.username and not parsed.password
                                  and not parsed.query and not parsed.fragment)
            except ValueError:
                valid_endpoint = False
            _require(valid_endpoint, "custom S3 endpoint must use HTTPS and contain no credentials, query, or fragment")
        if "ca_bundle" in settings:
            _require("auth_source_uuid" in settings,
                     "a custom S3 trust bundle must use a separate protected authentication filesystem")
            _validate_credential_reference(settings["ca_bundle"], settings["auth_source_uuid"], "S3 CA bundle")
    return dict(settings)


def validate_capacity_scratch(settings):
    """Validate an explicitly configured NFS filesystem for sparse fit rehearsal."""
    if settings is None:
        return None
    _require(isinstance(settings, dict) and set(settings) == {"server", "export"},
             "capacity_scratch requires only an NFS server and absolute export")
    server = _safe_server(settings["server"])
    export = _safe_remote_path(settings["export"], "NFS export")
    _require(export.startswith("/"), "NFS capacity scratch export must be absolute")
    return {"server": server, "export": export}


def _validate_credential_reference(value, auth_source_uuid, label):
    _require(isinstance(value, str), f"{label} reference must be a path")
    if auth_source_uuid is not None:
        path = _safe_remote_path(value, label)
        _require(not path.startswith("/"), f"{label} must be relative to the protected authentication filesystem")
    else:
        path = Path(value)
        _require(path.is_absolute() and ".." not in path.parts and "," not in value and "=" not in value,
                 f"{label} reference must be an absolute path without mount-option separators")


def _safe_server(value):
    _require(isinstance(value, str) and len(value) <= 253 and
             re.fullmatch(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])", value)
             and not value.startswith("-"), "donor server must be a hostname or IP address")
    return value


def _safe_remote_path(value, label):
    _require(isinstance(value, str) and value and not value.startswith("-") and
             re.fullmatch(r"/?[A-Za-z0-9._/-]+", value), f"{label} is malformed")
    path = PurePosixPath(value)
    _require(".." not in path.parts and "." not in path.parts and
             (path.as_posix() == value.rstrip("/") or
              (value == "/" and label in {"SSH path", "NFS export"})),
             f"{label} must not contain . or .. components")
    return value.rstrip("/") or "/"


def _root_file(path, *, secret):
    candidate = Path(path)
    _require(candidate.is_absolute(), f"credential reference must be absolute: {candidate}")
    try:
        _require(candidate.resolve(strict=True) == candidate,
                 f"credential reference must not traverse symlinks: {candidate}")
        info = candidate.lstat()
    except FileNotFoundError as exc:
        raise DonorError(f"credential reference does not exist: {candidate}") from exc
    _require(stat.S_ISREG(info.st_mode), f"credential reference must be a regular file: {candidate}")
    _require(info.st_uid == 0, f"credential reference must be owned by root: {candidate}")
    _require(not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH),
             f"credential reference must not be writable by other users: {candidate}")
    if secret:
        _require(not info.st_mode & (stat.S_IRGRP | stat.S_IROTH),
                 f"private credential must not be readable by other users: {candidate}")
    return str(candidate)


def _auth_path(root, value, label):
    path = _safe_remote_path(value, label)
    _require(not path.startswith("/"), f"{label} must be relative to its protected authentication filesystem")
    return str(Path(root, *PurePosixPath(path).parts))


def _rclone_remote(settings, transaction):
    _require(TRANSACTION.fullmatch(transaction or "") is not None, "transaction ID is malformed")
    _require(settings["type"] == "ssh", "rclone is used for the SFTP donor")
    server = _safe_server(settings["server"])
    path = _safe_remote_path(settings["path"], "SSH donor path")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/usr/sbin:/bin:/sbin"),
        "HOME": "/run/repart/home",
        "TMPDIR": "/run/repart/tmp",
        "RCLONE_CONFIG": "/dev/null",
        "RCLONE_CONFIG_DIR": "/run/repart/rclone",
        "RCLONE_CACHE_DIR": "/run/repart/rclone-cache",
        "RCLONE_CONFIG_BACKUP_TYPE": "sftp",
        "RCLONE_CONFIG_BACKUP_HOST": server,
        "RCLONE_CONFIG_BACKUP_USER": settings["user"],
        "RCLONE_CONFIG_BACKUP_PORT": settings.get("port", "22"),
        "RCLONE_CONFIG_BACKUP_SHELL_TYPE": "none",
        "RCLONE_CONFIG_BACKUP_KEY_FILE": _root_file(settings["key_file"], secret=True),
        "RCLONE_CONFIG_BACKUP_KNOWN_HOSTS_FILE": _root_file(settings["known_hosts"], secret=False),
    }
    return f"backup:{path.rstrip('/')}/repart/{transaction}", env


def donor_capabilities(settings):
    """Describe donor features without claiming that a donor can boot Linux."""
    kind = settings["type"]
    return {
        "image_delivery": False,
        "linux_backup_write": True,
        "linux_backup_read": True,
        "transaction_journal": False,
        "list_transaction_objects": True,
        "delete_transaction_objects": True,
        "immutable_object_versions": kind == "s3",
        "authentication": {
            "local": "device identity and filesystem access",
            "usb": "device identity and filesystem access",
            "nfs": "NFSv4.2 sec=sys",
            "smb": "root-owned SMB 3.1.1 credentials reference with encryption",
            "ssh": "pinned SSH host key and root-owned private key",
            "s3": "refreshable EC2 instance role through IMDSv2",
        }[kind],
    }


class _DigestWriter:
    def __init__(self):
        self._hash = hashlib.sha256()
        self.size = 0

    def write(self, data):
        self._hash.update(data)
        self.size += len(data)
        return len(data)

    def hexdigest(self):
        return self._hash.hexdigest()


class _HashingWriter:
    def __init__(self, stream):
        self.stream = stream
        self._hash = hashlib.sha256()

    def write(self, data):
        result = self.stream.write(data)
        count = len(data) if result is None else result
        self._hash.update(data[:count])
        return result

    def flush(self):
        return self.stream.flush()

    def hexdigest(self):
        return self._hash.hexdigest()


class _ArchivePartReader:
    def __init__(self, store, archive, index):
        self.store = store
        self.archive = archive
        self.segment_bytes = index["segment_bytes"]
        self.content_bytes = index["content_bytes"]
        self.count = index["segment_count"]
        self.number = 0
        self.source = None
        self.context = None
        self.part_remaining = 0

    def _close_part(self):
        if self.context is not None:
            self.context.__exit__(None, None, None)
            self.context = None
            self.source = None
            self.part_remaining = 0

    def read(self, size=-1):
        _require(type(size) is int and size >= 0,
                 "archive readers require bounded, non-negative read sizes")
        if size == 0:
            return b""
        while self.number < self.count:
            if self.source is None:
                self.context = self.store.read(archive_part_name(self.archive, self.number))
                self.source = self.context.__enter__()
                self.part_remaining = min(
                    self.segment_bytes,
                    self.content_bytes - self.number * self.segment_bytes,
                )
            data = self.source.read(min(size, self.part_remaining))
            if data:
                self.part_remaining -= len(data)
                if self.part_remaining == 0:
                    _require(not self.source.read(1),
                             f"archive part {self.number} has an invalid size")
                    self._close_part()
                    self.number += 1
                return data
            raise DonorError(f"archive part {self.number} ended before its indexed size")
        return b""

    def close(self):
        self._close_part()


class _ArchivePartWriter:
    def __init__(self, store, archive, *, index_version=SEGMENT_INDEX_VERSION,
                 compare_source=None, expected_sha256=None, expected_bytes=None,
                 expected_segments=None):
        self.store = store
        self.archive = archive
        self.segment_bytes = ARCHIVE_SEGMENT_BYTES
        self.index_version = index_version
        self.compare_source = compare_source
        self.expected_sha256 = expected_sha256
        self.expected_bytes = expected_bytes
        self.expected_segments = expected_segments
        self.buffer = bytearray()
        self._hash = hashlib.sha256()
        self.size = 0
        self.segment_count = 0
        self.segment_hashes = bytearray()
        self.finished = False

    @property
    def sha256(self):
        return self._hash.hexdigest()

    def _emit(self, data):
        _require(self.segment_count < MAX_SEGMENT_COUNT,
                 "archive exceeds the supported segment-index count limit")
        checksum = hashlib.sha256(data).digest()
        part_name = archive_part_name(self.archive, self.segment_count)
        self.store._write_archive_part(part_name, data, checksum.hex())
        self.segment_hashes.extend(checksum)
        self.segment_count += 1

    def write(self, data):
        original = data
        view = memoryview(data)
        if not view:
            return 0
        if self.compare_source is not None:
            _require(_compare_exactly(self.compare_source, view),
                    f"replayed archive {self.archive} differs from the sealed backup generation")
            self._hash.update(view)
            self.size += len(view)
            self._record_segments(view)
            return len(view)

        self._hash.update(view)
        self.size += len(view)
        while view:
            if not self.buffer and len(view) >= self.segment_bytes:
                part = (original if len(data) == self.segment_bytes
                        and len(view) == self.segment_bytes else view[:self.segment_bytes])
                self._emit(part)
                view = view[self.segment_bytes:]
                continue
            count = min(self.segment_bytes - len(self.buffer), len(view))
            self.buffer.extend(view[:count])
            view = view[count:]
            if len(self.buffer) == self.segment_bytes:
                self._emit(self.buffer)
                self.buffer.clear()
        return len(data)

    def flush(self):
        return None

    def _record_segments(self, view):
        while view:
            if not self.buffer and len(view) >= self.segment_bytes:
                _require(self.segment_count < MAX_SEGMENT_COUNT,
                         "archive exceeds the supported segment-index count limit")
                self.segment_hashes.extend(hashlib.sha256(view[:self.segment_bytes]).digest())
                self.segment_count += 1
                view = view[self.segment_bytes:]
                continue
            count = min(self.segment_bytes - len(self.buffer), len(view))
            self.buffer.extend(view[:count])
            view = view[count:]
            if len(self.buffer) == self.segment_bytes:
                _require(self.segment_count < MAX_SEGMENT_COUNT,
                         "archive exceeds the supported segment-index count limit")
                self.segment_hashes.extend(hashlib.sha256(self.buffer).digest())
                self.segment_count += 1
                self.buffer.clear()

    def finish(self):
        if self.finished:
            return
        if self.compare_source is not None:
            _require(not self.compare_source.read(1),
                    f"replayed archive {self.archive} is shorter than its sealed generation")
            if self.buffer:
                _require(self.segment_count < MAX_SEGMENT_COUNT,
                         "archive exceeds the supported segment-index count limit")
                self.segment_hashes.extend(hashlib.sha256(self.buffer).digest())
                self.segment_count += 1
                self.buffer.clear()
            _require((self.expected_bytes is None or self.size == self.expected_bytes)
                    and self.sha256 == self.expected_sha256,
                    f"replayed archive {self.archive} differs from the sealed backup generation")
            _require(self.expected_segments is None or self.segment_count == self.expected_segments,
                    f"replayed archive {self.archive} has a different segment count")
        else:
            if self.buffer:
                self._emit(self.buffer)
                self.buffer.clear()
            _require(self.segment_count > 0, "filesystem archive is empty")
            _require(self.segment_count == (self.size + self.segment_bytes - 1) // self.segment_bytes,
                    "archive part count does not cover the complete archive")
            self.store._remove_stale_archive_parts(self.archive, self.segment_count)
        self.finished = True


def _compare_exactly(source, expected):
    offset = 0
    while offset < len(expected):
        chunk = source.read(min(1024 * 1024, len(expected) - offset))
        if not chunk:
            return False
        if chunk != expected[offset:offset + len(chunk)]:
            return False
        offset += len(chunk)
    return True


@contextlib.contextmanager
def _write_archive(store, name):
    _require(not store.read_only, "read-only donor handle cannot write archives")
    name = store._name(name)
    plan = getattr(store, "_plan", None)
    if plan is None:
        plan = getattr(store, "plan", None)
    _require(isinstance(plan, dict) and isinstance(plan.get("filesystems"), dict),
             "donor ownership must be verified before writing filesystem archives")
    _require(name in {
        filesystem_archive_name(number, filesystem)
        for number, filesystem in plan["filesystems"].items()
    }, "logical archive name is not part of the owned plan")
    sealed = store._sealed_manifest()
    if sealed is not None:
        manifest, _ = sealed
        entry = next((value for value in manifest["filesystems"].values()
                      if value.get("archive") == name), None)
        _require(entry is not None,
                 f"archive object {name} is not listed in the sealed backup generation")
        index = entry.get("segment_index")
        index_version = None
        expected_segments = None
        expected_bytes = entry.get("archive_bytes")
        if index is not None:
            number = name.split(".", 1)[0]
            _segment_index_reference(number, entry, f"{number}.segments")
            index_version = index["version"]
            expected_segments = index["segment_count"]
            expected_bytes = index["content_bytes"]
        expected_sha256 = entry["sha256"]

        with contextlib.ExitStack() as stack:
            if index is not None and index_version == SEGMENT_INDEX_VERSION:
                source = _ArchivePartReader(store, name, index)
                stack.callback(source.close)
            else:
                source = stack.enter_context(store.read(name))
            writer = _ArchivePartWriter(
                store, name, index_version=index_version, compare_source=source,
                expected_sha256=expected_sha256, expected_bytes=expected_bytes,
                expected_segments=expected_segments,
            )
            yield writer
            writer.finish()
        return

    writer = _ArchivePartWriter(store, name)
    yield writer
    writer.finish()


def _remove_stale_archive_parts(store, archive, keep_count):
    _require(not store.read_only and store._sealed_manifest() is None,
             "cannot replace parts after the donor generation is sealed")
    pattern = re.compile(re.escape(archive) + r"\.part([0-9]{8})\Z")
    for name in store._list():
        match = pattern.fullmatch(name)
        if name == archive or match and int(match[1]) >= keep_count:
            store.remove(name)


class _ArchivePartStore:
    def write_archive(self, name):
        return _write_archive(self, name)

    def _remove_stale_archive_parts(self, archive, keep_count):
        return _remove_stale_archive_parts(self, archive, keep_count)


class _HashingReader:
    def __init__(self, stream):
        self.stream = stream
        self._hash = hashlib.sha256()
        self.eof = False

    def read(self, size=-1):
        data = self.stream.read(size)
        if data:
            self._hash.update(data)
        elif size != 0:
            self.eof = True
        return data

    def readinto(self, buffer):
        if not buffer:
            return 0
        data = self.stream.read(len(buffer))
        if not data:
            self.eof = True
            return 0
        buffer[:len(data)] = data
        self._hash.update(data)
        return len(data)

    def hexdigest(self):
        return self._hash.hexdigest()

    def readable(self):
        return True

    @property
    def mode(self):
        return "rb"


class ArchiveStore(_ArchivePartStore):
    """Transaction-owned, streaming archive storage.

    A manifest seals all object names and byte digests. Replaying an already
    sealed write consumes and compares the new stream without mutating storage.
    """

    def __init__(self, directory, env=None, *, read_only=False):
        self.directory = str(directory)
        self.env = env
        self.remote = env is not None
        self.read_only = read_only
        self._plan = None
        self._plan_digest = None
        self._written = {}
        self._verified = {}
        self._latest_names = None
        self._listed_sizes = None
        if self.remote:
            _require(self.directory.startswith("backup:"), "remote archive root must use the backup alias")
            if not self.read_only:
                self._run("mkdir", self.directory)
        else:
            self.directory = Path(directory)

    def _rclone(self, command, *arguments):
        return ["rclone", *RCLONE_OPTIONS, command, *map(str, arguments)]

    def _run(self, command, *arguments):
        try:
            result = subprocess.run(
                self._rclone(command, *arguments), check=False, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, timeout=45,
            )
        except FileNotFoundError as exc:
            raise DonorError("rclone is required for the SFTP donor") from exc
        except subprocess.TimeoutExpired as exc:
            raise DonorError(f"rclone {command} exceeded its 45-second control-operation timeout") from exc
        if result.returncode:
            detail = (result.stderr or result.stdout or "").strip()
            if len(detail) > 1000:
                detail = detail[-1000:]
            raise DonorError(f"rclone {command} failed with exit code {result.returncode}"
                             + (f": {detail}" if detail else ""))
        return result.stdout

    def _name(self, name, *, allow_owner=False):
        valid = isinstance(name, str) and (OBJECT_NAME.fullmatch(name) is not None or
                                           (allow_owner and name == OWNER))
        _require(valid and (allow_owner or name != OWNER) and name not in {".", ".."},
                 "archive object name is invalid or reserved")
        return name

    def _local_path(self, name, *, allow_owner=False):
        path = self.directory / self._name(name, allow_owner=allow_owner)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path, None
        _require(stat.S_ISREG(info.st_mode), f"archive object is not a regular file: {name}")
        return path, info

    def _read_remote_process(self, name, *, allow_owner=False):
        self._name(name, allow_owner=allow_owner)
        errors = tempfile.TemporaryFile(mode="w+b")
        try:
            process = subprocess.Popen(
                self._rclone("cat", f"{self.directory}/{name}"),
                env=self.env, stdout=subprocess.PIPE, stderr=errors,
            )
        except FileNotFoundError as exc:
            errors.close()
            raise DonorError("rclone is required for the SFTP donor") from exc
        return process, errors

    @contextlib.contextmanager
    def read(self, name, *, allow_owner=False):
        name = self._name(name, allow_owner=allow_owner)
        if not self.remote:
            path, info = self._local_path(name, allow_owner=allow_owner)
            _require(info is not None, f"archive object is missing: {name}")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            try:
                actual = os.fstat(fd)
                _require(stat.S_ISREG(actual.st_mode), f"archive object is not a regular file: {name}")
                with os.fdopen(fd, "rb") as source:
                    fd = -1
                    stream = _HashingReader(source)
                    yield stream
                    if stream.eof:
                        self._verified[name] = stream.hexdigest()
            finally:
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            return
        process, errors = self._read_remote_process(name, allow_owner=allow_owner)
        stream = _HashingReader(process.stdout)
        try:
            yield stream
        except BaseException:
            process.stdout.close()
            if process.poll() is None:
                process.terminate()
            process.wait()
            errors.close()
            raise
        else:
            process.stdout.close()
            returncode = process.wait()
            errors.seek(0)
            detail = errors.read(1000).decode(errors="replace").strip()
            errors.close()
            _require(returncode == 0, f"rclone could not read {name} (exit {returncode})"
                     + (f": {detail}" if detail else ""))
            if stream.eof:
                self._verified[name] = stream.hexdigest()

    def _list(self):
        if self.remote:
            output = self._run("lsf", "--recursive", "--files-only", "--format", "ps",
                               "--separator", "|", self.directory)
            sizes = {}
            for line in output.splitlines():
                name, separator, size_text = line.rpartition("|")
                _require(separator and name and size_text.isdecimal() and "|" not in name,
                         "rclone returned a malformed SFTP name/size listing")
                _require(name not in sizes, f"SFTP donor returned duplicate object listing for {name}")
                sizes[name] = int(size_text)
            names = set(sizes)
        else:
            names = set()
            for entry in self.directory.iterdir():
                info = entry.lstat()
                if stat.S_ISREG(info.st_mode):
                    names.add(entry.name)
                elif stat.S_ISDIR(info.st_mode):
                    continue
                else:
                    raise DonorError(f"unexpected object in transaction directory: {entry.name}")
        _require(all("/" not in name and name not in {".", ".."} for name in names),
                 "transaction donor contains nested or malformed objects")
        if self.remote:
            self._latest_names = names.copy()
            self._listed_sizes = sizes
        return names

    def list_objects(self):
        return sorted(self._list() - {OWNER})

    def _read_limited(self, name, limit):
        result = bytearray()
        with self.read(name, allow_owner=name == OWNER) as stream:
            while True:
                chunk = stream.read(min(64 * 1024, limit + 1 - len(result)))
                if not chunk:
                    break
                result.extend(chunk)
                _require(len(result) <= limit, f"{name} exceeds its {limit:,}-byte limit")
        return bytes(result)

    def _manifest_references(self, manifest):
        _require(isinstance(manifest, dict) and set(manifest) == {"version", "plan", "filesystems", "metadata"}
                 and manifest.get("version") == 1 and type(manifest.get("version")) is int
                 and isinstance(manifest.get("plan"), str)
                 and SHA256.fullmatch(manifest["plan"]),
                 "sealed donor manifest has an unsupported envelope")
        _require(self._plan_digest is not None and manifest["plan"] == self._plan_digest,
                 "sealed donor manifest belongs to another plan")
        filesystems = manifest["filesystems"]
        metadata = manifest["metadata"]
        _require(isinstance(filesystems, dict) and filesystems and isinstance(metadata, dict),
                 "sealed donor manifest must describe filesystem archives and metadata")
        _require(set(filesystems) == set(self._plan["filesystems"]) and
                 set(metadata) == {"plan.json", "boot.bin"},
                 "sealed donor manifest does not cover the planned filesystems and metadata")
        names = {}

        for number, entry in filesystems.items():
            _require(isinstance(number, str) and re.fullmatch(r"[1-9][0-9]*", number)
                     and isinstance(entry, dict)
                     and set(entry) >= {"archive", "sha256"}
                     and all(isinstance(key, str) and OBJECT_NAME.fullmatch(key) for key in entry),
                     f"filesystem archive entry {number!r} is malformed")
            archive = entry["archive"]
            filesystem = self._plan["filesystems"][number]
            expected_archive = filesystem_archive_name(number, filesystem)
            _require(isinstance(archive, str) and OBJECT_NAME.fullmatch(archive)
                     and archive == expected_archive
                     and entry.get("archive_compression", "none") == filesystem.get("archive_compression", "none")
                     and isinstance(entry["sha256"], str)
                     and SHA256.fullmatch(entry["sha256"]),
                     f"filesystem archive entry {number!r} has an invalid filename or digest")
            if filesystem["type"] == "crypto_LUKS":
                _require(entry.get("filesystem_type") == "crypto_LUKS"
                         and entry.get("archive_format") == "luks-raw",
                         f"LUKS archive {number} must declare its raw LUKS format")
            if expected_archive.endswith(".fsraw"):
                _require(entry.get("filesystem_type") == filesystem["type"]
                         and entry.get("archive_format") == "fs-raw"
                         and entry.get("filesystem_uuid") == filesystem["uuid"]
                         and entry.get("archive_bytes") == filesystem["device_bytes"],
                         f"byte-exact filesystem archive {number} differs from the approved plan")
            timestamp = _timestamp_reference(number, filesystem, expected_archive, entry)
            _add_archive_references(
                names, number, archive, entry["sha256"], entry, f"{number}.segments"
            )
            pending = [entry]
            while pending:
                value = pending.pop()
                if isinstance(value, dict):
                    if value is not entry and {"archive", "sha256"} <= value.keys():
                        sidecar = value["archive"]
                        checksum = value["sha256"]
                        _require(isinstance(sidecar, str) and OBJECT_NAME.fullmatch(sidecar)
                                 and isinstance(checksum, str)
                                 and SHA256.fullmatch(checksum),
                                 f"filesystem {number} sidecar has an invalid name or digest")
                        _require(value is timestamp,
                                 f"filesystem {number} references an unsupported sidecar")
                        _add_archive_references(
                            names, number, sidecar, checksum, value,
                            f"{number}.times.segments",
                        )
                    pending.extend(item for item in value.values() if isinstance(item, (dict, list)))
                elif isinstance(value, list):
                    pending.extend(value)
        for name, checksum in metadata.items():
            _require(isinstance(name, str) and OBJECT_NAME.fullmatch(name)
                     and name not in {OWNER, MANIFEST} and isinstance(checksum, str)
                     and SHA256.fullmatch(checksum),
                     f"metadata object {name!r} has an invalid filename or digest")
            _require(name not in names, f"donor object {name} is referenced more than once")
            names[name] = checksum
        _require(metadata["plan.json"] == manifest["plan"],
                 "plan.json digest differs from the sealed plan identity")
        allowed = _plan_archive_objects(self._plan)
        _require(all(name in allowed or _archive_part_for_plan(name, self._plan)
                     for name in names),
                 "manifest references an unsupported donor object")
        return names

    def _check_manifest_readbacks(self, manifest):
        for name, checksum in self._manifest_references(manifest).items():
            written = self._written.get(name)
            _require(written is not None and self._verified.get(name) == written
                     and (checksum is None or written == checksum),
                     f"donor object {name} has not been read back and verified against the manifest")
        _verify_v2_part_readbacks(self, manifest)

    def _sealed_manifest(self):
        if MANIFEST not in self._list():
            return None
        data = self._read_limited(MANIFEST, MAX_MANIFEST)
        try:
            manifest = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DonorError("sealed donor manifest is not valid JSON") from exc
        references = self._manifest_references(manifest)
        expected = set(references) | {OWNER, MANIFEST}
        actual = self._list()
        _require(actual == expected, "sealed donor generation contains missing or unreferenced objects")
        return manifest, _digest(data)

    def read_sealed_manifest(self, plan=None):
        """Return the validated envelope and its digest without changing donor data."""
        if plan is not None:
            expected = _digest(_json_bytes(plan))
            _require(self._plan_digest == expected, "donor ownership has not been verified for this plan")
        sealed = self._sealed_manifest()
        if sealed is None:
            return None
        return sealed

    @contextlib.contextmanager
    def _write_stream(self, name):
        if not self.remote:
            path, _ = self._local_path(name)
            temporary = self.directory / f".{name}.partial-{uuid.uuid4().hex}"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as output:
                    yield output
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, path)
                parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    temporary.unlink()
            return
        temporary = f"{self.directory}/{name}.partial-{uuid.uuid4().hex}"
        process, errors = self._start_remote_write(temporary)
        published = False
        try:
            yield process.stdin
            process.stdin.close()
            returncode = process.wait()
            errors.seek(0)
            detail = errors.read(1000).decode(errors="replace").strip()
            _require(returncode == 0, f"rclone could not write {name} (exit {returncode})"
                     + (f": {detail}" if detail else ""))
            self._run("moveto", temporary, f"{self.directory}/{name}")
            published = True
        except (BrokenPipeError, OSError) as exc:
            if process.poll() is None:
                process.terminate()
                process.wait()
            raise DonorError(f"streaming {name} to the donor failed: {exc}") from exc
        except BaseException:
            if process.poll() is None:
                process.terminate()
                process.wait()
            raise
        finally:
            errors.close()
            if process.poll() is None:
                process.terminate()
                process.wait()
            if not published:
                self._delete_partial_if_present(temporary)

    def _start_remote_write(self, remote):
        errors = tempfile.TemporaryFile(mode="w+b")
        try:
            process = subprocess.Popen(
                self._rclone("rcat", remote), env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=errors,
            )
        except FileNotFoundError as exc:
            errors.close()
            raise DonorError("rclone is required for the SFTP donor") from exc
        return process, errors

    def _delete_partial_if_present(self, remote):
        name = remote.rsplit("/", 1)[-1]
        with contextlib.suppress(DonorError):
            if name in self._list():
                self._run("deletefile", remote)

    @contextlib.contextmanager
    def _write_sealed(self, name, sealed):
        manifest, manifest_digest = sealed
        references = self._manifest_references(manifest)
        expected = manifest_digest if name == MANIFEST else references.get(name)
        _require(expected is not None, f"archive object {name} is not listed in the sealed manifest")
        actual = _DigestWriter()
        yield actual
        _require(actual.hexdigest() == expected, f"replayed {name} differs from the sealed backup generation")

    @contextlib.contextmanager
    def write(self, name):
        _require(not self.read_only, "read-only donor handle cannot write objects")
        name = self._name(name)
        _require(name != OWNER, "transaction ownership record cannot be replaced")
        sealed = self._sealed_manifest()
        if sealed is not None:
            with self._write_sealed(name, sealed) as stream:
                yield stream
            return
        if name == MANIFEST:
            with tempfile.SpooledTemporaryFile(max_size=MAX_MANIFEST, mode="w+b") as stream:
                yield stream
                size = stream.tell()
                _require(size <= MAX_MANIFEST,
                         f"donor manifest exceeds its {MAX_MANIFEST:,}-byte limit")
                stream.seek(0)
                data = stream.read()
                try:
                    manifest = json.loads(data)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise DonorError("donor manifest is not valid JSON") from exc
                references = self._manifest_references(manifest)
                expected = set(references) | {OWNER}
                _require(self._list() == expected, "backup cannot be sealed until every referenced archive is present")
                self._check_manifest_readbacks(manifest)
                for object_name, checksum in references.items():
                    written = self._written.get(object_name)
                    _require(written is not None and (checksum is None or written == checksum),
                             f"donor write stream for {object_name} differs from its manifest digest")
                stream.seek(0)
                with self._write_stream(name) as output:
                    for chunk in iter(lambda: stream.read(64 * 1024), b""):
                        output.write(chunk)
            return
        with self._write_stream(name) as output:
            writer = _HashingWriter(output)
            yield writer
        self._written[name] = writer.hexdigest()

    def _write_archive_part(self, name, data, checksum):
        self._name(name)
        _require(not self.read_only and name not in {OWNER, MANIFEST}
                 and len(data) <= ARCHIVE_SEGMENT_BYTES
                 and SHA256.fullmatch(checksum),
                 "archive part write is invalid")
        if self.remote:
            if self._latest_names is None or self._listed_sizes is None:
                self._list()
            if (name in self._latest_names
                    and self._listed_sizes.get(name) == len(data)):
                self._written.pop(name, None)
                self._verified.pop(name, None)
                observed = hashlib.sha256()
                length = 0
                with self.read(name) as source:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        observed.update(chunk)
                        length += len(chunk)
                if length == len(data) and observed.hexdigest() == checksum:
                    self._written[name] = checksum
                    self._verified[name] = checksum
                    return
            self._written.pop(name, None)
            self._verified.pop(name, None)
        with self._write_stream(name) as output:
            written = output.write(data)
            if written is None:
                written = len(data)
            _require(written == len(data), f"short write while saving archive part {name}")
        self._written[name] = checksum
        observed = hashlib.sha256()
        length = 0
        with self.read(name) as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                observed.update(chunk)
                length += len(chunk)
        _require(length == len(data) and observed.hexdigest() == checksum,
                 f"donor readback does not match archive part {name}")
        if self.remote:
            self._latest_names.add(name)
            self._listed_sizes[name] = len(data)

    def verified_sha256(self, name):
        """Return a digest only after a complete readback in this store session."""
        return self._verified.get(self._name(name))

    def ensure_owned(self, transaction, plan):
        _require(not self.read_only, "read-only donor handle cannot reserve a transaction")
        _require(TRANSACTION.fullmatch(transaction or "") is not None, "transaction ID must be 32 lowercase hex digits")
        record = {"format": 1, "transaction": transaction, "plan": _digest(_json_bytes(plan))}
        expected = _json_bytes(record) + b"\n"
        names = self._list()
        if OWNER in names:
            _require(self._read_limited(OWNER, 4096) == expected,
                     "donor transaction directory belongs to another plan")
        else:
            _require(not names, "refusing to adopt a non-empty donor transaction directory")
            if self.remote:
                self._publish_owner_remote(expected)
            else:
                path = self.directory / OWNER
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 getattr(os, "O_NOFOLLOW", 0), 0o600)
                except FileExistsError as exc:
                    raise DonorError("donor ownership changed during reservation") from exc
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(expected)
                        output.flush()
                        os.fsync(output.fileno())
                    parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(parent)
                    finally:
                        os.close(parent)
                except BaseException:
                    with contextlib.suppress(FileNotFoundError):
                        path.unlink()
                    raise
        self._plan = plan
        self._plan_digest = _digest(_json_bytes(plan))
        self._remove_partials(self._require_plan_objects(plan))

    def verify_owned(self, transaction, plan):
        """Verify an existing namespace without writing or removing anything."""
        _require(TRANSACTION.fullmatch(transaction or "") is not None, "transaction ID must be 32 lowercase hex digits")
        expected = _json_bytes({"format": 1, "transaction": transaction,
                                "plan": _digest(_json_bytes(plan))}) + b"\n"
        _require(OWNER in self._list(), "donor namespace has no transaction owner record")
        _require(self._read_limited(OWNER, 4096) == expected,
                 "donor transaction directory belongs to another plan")
        self._plan = plan
        self._plan_digest = _digest(_json_bytes(plan))
        self._require_plan_objects(plan)

    def _publish_owner_remote(self, data):
        temporary = f"{self.directory}/{OWNER}.partial-{uuid.uuid4().hex}"
        process, errors = self._start_remote_write(temporary)
        published = False
        try:
            process.stdin.write(data)
            process.stdin.close()
            returncode = process.wait()
            errors.seek(0)
            detail = errors.read(1000).decode(errors="replace").strip()
            _require(returncode == 0, f"rclone could not reserve donor namespace (exit {returncode})"
                     + (f": {detail}" if detail else ""))
            self._run("moveto", temporary, f"{self.directory}/{OWNER}")
            published = True
        finally:
            errors.close()
            if process.poll() is None:
                process.terminate()
                process.wait()
            if not published:
                self._delete_partial_if_present(temporary)

    def _require_plan_objects(self, plan):
        allowed = _plan_archive_objects(plan) | {OWNER, MANIFEST}
        partials = []
        for name in self._list() - allowed:
            if _archive_part_for_plan(name, plan):
                continue
            base, separator, suffix = name.rpartition(".partial-")
            if self.remote:
                recognized = ((base in allowed or _archive_part_for_plan(base, plan))
                              and re.fullmatch(r"[a-f0-9]{32}", suffix))
            else:
                # Earlier local writers used tempfile.mkstemp's eight-character suffix.
                local_base = base[1:] if base.startswith(".") else ""
                recognized = (local_base and
                              (local_base in allowed - {OWNER}
                               or _archive_part_for_plan(local_base, plan)) and
                              re.fullmatch(r"[a-f0-9]{32}|[a-z0-9_]{8}", suffix))
            _require(separator and recognized, f"unrelated object in transaction donor namespace: {name}")
            partials.append(name)
        return partials

    def _remove_partials(self, partials):
        for name in partials:
            if self.remote:
                self._run("deletefile", f"{self.directory}/{name}")
            else:
                self._unlink_local(self.directory / name)

    def _unlink_local(self, path):
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def remove(self, name):
        """Remove one owned archive object after the caller's retention decision."""
        _require(not self.read_only, "read-only donor handle cannot remove objects")
        name = self._name(name)
        _require(name != OWNER, "transaction owner record cannot be removed per-object")
        if self.remote:
            self._run("deletefile", f"{self.directory}/{name}")
        else:
            path, _ = self._local_path(name)
            self._unlink_local(path)
        if self._latest_names is not None:
            self._latest_names.discard(name)
        if self._listed_sizes is not None:
            self._listed_sizes.pop(name, None)
        self._written.pop(name, None)
        self._verified.pop(name, None)

    def remove_transaction(self, transaction, plan):
        """Remove this transaction's files after the caller approves retention cleanup."""
        _require(not self.read_only, "read-only donor handle cannot remove a transaction")
        self.verify_owned(transaction, plan)
        self._remove_partials(self._require_plan_objects(plan))
        for name in sorted(self._list() - {OWNER}):
            self.remove(name)
        if self.remote:
            self._run("deletefile", f"{self.directory}/{OWNER}")
            self._run("rmdir", self.directory)
            return
        owner, _ = self._local_path(OWNER, allow_owner=True)
        owner.unlink()
        directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        self.directory.rmdir()
        parent_fd = os.open(self.directory.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)


class Donor:
    def __init__(self, plan, disk):
        self.plan = plan
        self.settings = validate_settings(plan["donor"])
        self.disk = Path(disk).resolve()
        self.transaction = plan["transaction"]

    @contextlib.contextmanager
    def open(self, *, read_only=False):
        with contextlib.ExitStack() as stack:
            protected_disks = self._protected_disks()
            settings = stack.enter_context(self._settings_with_auth_source(stack, protected_disks))
            kind = settings["type"]
            if kind == "s3":
                from s3_store import S3ArchiveStore

                store = S3ArchiveStore(settings, self.transaction, self.plan, read_only=read_only)
                stack.callback(store.close)
            elif kind == "ssh":
                remote, env = _rclone_remote(settings, self.transaction)
                store = ArchiveStore(remote, env, read_only=read_only)
            elif kind in {"local", "usb"}:
                store = self._open_local(stack, settings, protected_disks, read_only)
            elif kind == "nfs":
                store = self._open_nfs(stack, settings, read_only)
            elif kind == "smb":
                store = self._open_smb(stack, settings, read_only)
            else:
                raise DonorError(f"unsupported donor type {kind!r}")
            if read_only:
                store.verify_owned(self.transaction, self.plan)
            else:
                store.ensure_owned(self.transaction, self.plan)
            yield store

    @contextlib.contextmanager
    def open_capacity_scratch(self):
        """Mount the separately authorized NFS scratch export for one fit rehearsal."""
        settings = validate_capacity_scratch(self.plan.get("capacity_scratch"))
        if settings is None:
            yield None
            return
        if (self.settings["type"] == "nfs"
                and settings["server"].casefold() == self.settings["server"].casefold()
                and settings["export"] == _safe_remote_path(self.settings["export"], "NFS export")):
            raise DonorError("capacity scratch must use a separate export from the NFS backup donor")

        source = f"{settings['server']}:{settings['export']}"
        options = "rw,vers=4.2,proto=tcp,hard,timeo=600,retrans=2,sec=sys,nodev,nosuid,noexec"
        with self._mounted(source, "nfs4", options, expected_source=source, read_only=False) as root:
            metadata = root.stat()
            _require(stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) & 0o022 == 0,
                     "NFS capacity scratch root must not be group- or world-writable")
            probe = root / f".repart-scratch-probe-{self.transaction}-{uuid.uuid4().hex}"
            descriptor = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                with os.fdopen(descriptor, "wb") as output:
                    output.write(b"\0")
                    output.flush()
                    os.fsync(output.fileno())
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    probe.unlink()
                raise
            probe.unlink()
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            yield root

    def _protected_disks(self):
        result = set(leaf_disks(self.disk))
        for member in self.plan.get("additional_disks", []):
            target = member.get("target") if isinstance(member, dict) else None
            _require(isinstance(target, str) and re.fullmatch(r"/dev/disk/by-id/[\w.+:-]+", target),
                     "additional target disk must use a stable /dev/disk/by-id path")
            path = Path(target).resolve(strict=True)
            _require(stat.S_ISBLK(path.stat().st_mode) and
                     _capture("lsblk", "--noheadings", "--nodeps", "--output", "TYPE", path) == "disk",
                     f"additional target {target} is not a whole disk")
            result.update(leaf_disks(path))
        return result

    @staticmethod
    def _require_separate(source, protected_disks, role):
        _require(not (leaf_disks(source) & protected_disks),
                 f"{role} shares a physical disk with a target disk")

    @staticmethod
    def _require_unmounted(source, role):
        try:
            result = subprocess.run(
                ["findmnt", "--json", "--evaluate", "--source", source, "--output", "TARGET"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            )
        except FileNotFoundError as exc:
            raise DonorError("findmnt is required to establish donor mount state") from exc
        except subprocess.TimeoutExpired as exc:
            raise DonorError(f"findmnt could not resolve {role} mount state within 30 seconds") from exc
        _require(result.returncode == 1, f"{role} is already mounted or its mount state is unknown")
        swap_devices = {Path(line.split()[0]).resolve() for line in
                        Path("/proc/swaps").read_text().splitlines()[1:]}
        _require(source not in swap_devices, f"{role} is active swap")

    @contextlib.contextmanager
    def _settings_with_auth_source(self, stack, protected_disks):
        settings = dict(self.settings)
        identifier = settings.get("auth_source_uuid")
        if identifier is None:
            yield settings
            return
        source = resolve_uuid(identifier)
        self._require_separate(source, protected_disks, "authentication source")
        self._require_unmounted(source, "authentication source")
        filesystem = self._device_signatures(source).get("TYPE")
        _require(filesystem in {"xfs", "ext4", "vfat"},
                 "authentication source must use XFS, ext4, or FAT")
        mode = ("ro,norecovery" if filesystem == "xfs" else "ro,noload") \
            if filesystem in {"xfs", "ext4"} else "ro"
        options = f"{mode},nodev,nosuid,noexec"
        if filesystem == "vfat":
            options += ",uid=0,gid=0,fmask=0177,dmask=0077"
        root = stack.enter_context(self._mounted(
            source, filesystem, options, expected_source=str(source), read_only=True
        ))
        for field in ("key_file", "known_hosts", "credentials", "ca_bundle"):
            if field in settings:
                secret = field not in {"known_hosts", "ca_bundle"}
                settings[field] = _root_file(_auth_path(root, settings[field], field), secret=secret)
        yield settings

    def _open_local(self, stack, settings, protected_disks, read_only):
        source = resolve_uuid(settings["uuid"])
        filesystem = self._device_signatures(source).get("TYPE")
        _require(filesystem in {"xfs", "ext4", "vfat"},
                 "local donor must use XFS, ext4, or FAT")
        self._require_separate(source, protected_disks, "donor")
        self._require_unmounted(source, "local donor")
        if settings["type"] == "usb":
            transports = _capture("lsblk", "--inverse", "--noheadings", "--output", "TRAN", source).lower()
            _require("usb" in transports.split(), "USB donor selector does not resolve to USB-attached storage")
        # Allow XFS or ext4 crash recovery on the donor while keeping its
        # filesystem mount read-only. Suppressing replay can hide sealed data.
        mode = "ro" if read_only else "rw"
        options = f"{mode},nodev,nosuid,noexec"
        root = stack.enter_context(self._mounted(
            source, filesystem, options, expected_source=str(source), read_only=read_only
        ))
        directory = self._directory_store(root, create=not read_only).for_transaction(
            self.transaction, create=not read_only, read_only=read_only
        )
        return directory

    def _open_nfs(self, stack, settings, read_only):
        server = _safe_server(settings["server"])
        export = _safe_remote_path(settings["export"], "NFS export")
        _require(export.startswith("/"), "NFS export must be an absolute server path")
        source = f"{server}:{export}"
        mode = "ro" if read_only else "rw"
        options = f"{mode},vers=4.2,proto=tcp,hard,timeo=600,retrans=2,sec=sys,nodev,nosuid,noexec"
        root = stack.enter_context(self._mounted(
            source, "nfs4", options, expected_source=source, read_only=read_only
        ))
        directory = self._directory_store(root, create=not read_only).for_transaction(
            self.transaction, create=not read_only, read_only=read_only
        )
        return directory

    def _open_smb(self, stack, settings, read_only):
        server = _safe_server(settings["server"])
        share = settings["share"]
        _require(re.fullmatch(r"[A-Za-z0-9._$-]{1,80}", share or "") is not None
                 and not share.startswith("-"), "SMB share name is malformed")
        credentials = _root_file(settings["credentials"], secret=True)
        source = f"//{server}/{share}"
        mode = "ro" if read_only else "rw"
        options = f"{mode},vers=3.1.1,sec=ntlmssp,seal,credentials={credentials},nodev,nosuid,noexec"
        root = stack.enter_context(self._mounted(
            source, "cifs", options, expected_source=source, read_only=read_only
        ))
        directory = self._directory_store(root, create=not read_only).for_transaction(
            self.transaction, create=not read_only, read_only=read_only
        )
        return directory

    @staticmethod
    def _device_signatures(device):
        output = _capture("blkid", "--probe", "--output", "export", device)
        return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)

    @contextlib.contextmanager
    def _mounted(self, source, filesystem, options, expected_source, *, read_only):
        root_base = Path("/run/repart/mounts")
        root_base.mkdir(mode=0o700, parents=True, exist_ok=True)
        mountpoint = root_base / f"{self.transaction}-{uuid.uuid4().hex[:8]}"
        mountpoint.mkdir(mode=0o700)
        mounted = False
        try:
            _capture("mount", "--types", filesystem, "--options", options, "--",
                     source, mountpoint, timeout=60)
            mounted = True
            observed = json.loads(_capture("findmnt", "--json", "--mountpoint", mountpoint,
                                           "--output", "SOURCE,TARGET,FSTYPE,OPTIONS"))
            entries = observed.get("filesystems", [])
            _require(len(entries) == 1, "donor mount was not uniquely visible in findmnt")
            entry = entries[0]
            observed_source = entry.get("source", "")
            if filesystem == "nfs4":
                source_matches = observed_source == expected_source
            elif filesystem == "cifs":
                source_matches = observed_source.casefold() == expected_source.casefold()
            else:
                source_matches = Path(observed_source).resolve() == Path(expected_source).resolve()
            _require(source_matches and entry.get("target") == str(mountpoint) and
                     entry.get("fstype") in ({filesystem, "nfs"} if filesystem == "nfs4" else {filesystem}),
                     "donor mount source, target, or filesystem differs from the selected backend")
            mount_mode = "ro" if read_only else "rw"
            _require(mount_mode in entry.get("options", "").split(","),
                     f"donor mount did not come up {mount_mode}")
            yield mountpoint
        finally:
            if mounted:
                _capture("umount", "--", mountpoint, timeout=60)
            mountpoint.rmdir()

    @staticmethod
    def _directory_store(root, *, create):
        root_info = root.lstat()
        _require(stat.S_ISDIR(root_info.st_mode), "mounted donor root is not a directory")
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        try:
            name = "repart"
            if create:
                try:
                    os.mkdir(name, mode=0o700, dir_fd=root_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
                              dir_fd=root_fd)
            os.close(root_fd)
            root_fd = next_fd
            return _LocalStoreParent(root, root_fd)
        except BaseException:
            os.close(root_fd)
            raise


class _LocalStoreParent:
    """Create the UUID-scoped subdirectory and hand it to ArchiveStore."""

    def __init__(self, root, fd):
        self.root = Path(root)
        self.fd = fd

    def for_transaction(self, transaction, *, create, read_only=False):
        _require(TRANSACTION.fullmatch(transaction or "") is not None, "transaction ID is malformed")
        if create:
            try:
                os.mkdir(transaction, mode=0o700, dir_fd=self.fd)
            except FileExistsError:
                pass
        directory_fd = os.open(transaction, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
                               dir_fd=self.fd)
        info = os.fstat(directory_fd)
        _require(stat.S_ISDIR(info.st_mode) and info.st_dev == os.fstat(self.fd).st_dev,
                 "donor transaction path crosses a filesystem boundary")
        os.close(directory_fd)
        if create:
            os.fsync(self.fd)
        os.close(self.fd)
        return ArchiveStore(self.root / "repart" / transaction, read_only=read_only)
