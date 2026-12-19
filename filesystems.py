"""Metadata-preserving archives and filesystem reconstruction primitives."""

import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

from donors import (ARCHIVE_SEGMENT_BYTES, LEGACY_SEGMENT_INDEX_VERSION, MAX_SEGMENT_COUNT,
                    MAX_SEGMENT_INDEX_BYTES,
                    SEGMENT_INDEX_HEADER_BYTES, SEGMENT_INDEX_MAGIC, SEGMENT_INDEX_VERSION,
                    _ArchivePartReader, _segment_index_reference, filesystem_archive_name)


MIB = 1024 * 1024
ROOT_GROWTH_GUARD_PATH = "etc/growroot-disabled"
ROOT_GROWTH_GUARD_CONTENT = b"# Retain the partition geometry approved for offline reconstruction.\n"
ROOT_GROWTH_GUARD_RECEIPT_VERSION = 1
TAR_METADATA = (
    "--acls",
    "--xattrs",
    "--xattrs-include=*",
    "--selinux",
    "--numeric-owner",
)
ARCHIVE_VERSION = 1
INODE_FLAGS_VERSION = 1
SPARSE_TREE_DIGEST_VERSION = 1
XFS_PROJECT_TREE_DIGEST_VERSION = 2
XFS_INODE_FLAGS_VERSION = 2
XFS_PROJECT_METADATA_VERSION = 1
XFS_TIMESTAMP_METADATA_VERSION = 2
TREE_DIGEST_BLOCK_BYTES = 1024 * 1024
TREE_DIGEST_ZERO_BLOCK = bytes(TREE_DIGEST_BLOCK_BYTES)
LUKS_MAGIC = b"LUKS\xba\xbe"
CANONICAL_UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\Z")
FS_IOC_FSGETXATTR = 0x801C581F
FS_IOC_FSSETXATTR = 0x401C5820
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
EXT4_LAYOUT_FLAGS = 0x00080000 | 0x00001000
XFS_PHYSICAL_FLAGS = 0x80000000 | 0x00000002
EXT4_INODE_FLAGS = {"immutable": 0x00000010, "append_only": 0x00000020}
XFS_INODE_FLAGS_V1 = {"immutable": 0x00000008, "append_only": 0x00000010}
XFS_INODE_FLAGS = {**XFS_INODE_FLAGS_V1, "project_inherit": 0x00000200}
XFS_QUOTA_FLAGS = {
    "user_accounting": 0x0001,
    "user_enforcement": 0x0002,
    "user_checked": 0x0004,
    "project_accounting": 0x0008,
    "group_project_enforcement": 0x0010,
    "group_project_checked": 0x0020,
    "group_accounting": 0x0040,
}
MAX_MANIFEST_ENTRIES = 10_000_000
SEGMENT_INDEX_HEADER = struct.Struct(">8sIQQQ32s")
LEGACY_SNAPSHOT_DIRECTORY = "/run"

if SEGMENT_INDEX_HEADER.size != SEGMENT_INDEX_HEADER_BYTES:
    raise RuntimeError("archive segment-index header size is inconsistent")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*arguments, **kwargs):
    return subprocess.run([str(argument) for argument in arguments], check=True, **kwargs)


def capture(*arguments):
    return subprocess.run(
        [str(argument) for argument in arguments],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    ).stdout.strip()


def canonical_json(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def copy_and_hash(source, destination):
    checksum = hashlib.sha256()
    length = 0
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        written = destination.write(chunk)
        require(written == len(chunk), "short write while saving filesystem archive")
        checksum.update(chunk)
        length += written
    return checksum.hexdigest(), length


def _read_up_to(source, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = source.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _write_all(destination, data):
    written = destination.write(data)
    if written is None:
        written = len(data)
    require(written == len(data), "short write while saving archive verification data")


def _copy_and_hash_segmented(source, destination=None, *, segment_bytes=ARCHIVE_SEGMENT_BYTES):
    require(type(segment_bytes) is int and segment_bytes > 0,
            "archive verification segment size must be positive")
    checksum = hashlib.sha256()
    segment_hashes = bytearray()
    length = 0
    while True:
        chunk = _read_up_to(source, segment_bytes)
        if not chunk:
            break
        require(len(segment_hashes) // 32 < MAX_SEGMENT_COUNT,
                "archive exceeds the supported 64 TiB per-filesystem verified-index limit")
        if destination is not None:
            _write_all(destination, chunk)
        checksum.update(chunk)
        segment_hashes.extend(hashlib.sha256(chunk).digest())
        length += len(chunk)
    require(length > 0, "filesystem archive is empty")
    return checksum.hexdigest(), length, bytes(segment_hashes)


def _encode_segment_index(content_sha256, content_bytes, segment_hashes,
                          *, segment_bytes=ARCHIVE_SEGMENT_BYTES,
                          version=LEGACY_SEGMENT_INDEX_VERSION):
    count = len(segment_hashes) // 32
    require(type(version) is int and version in {
                LEGACY_SEGMENT_INDEX_VERSION, SEGMENT_INDEX_VERSION,
            } and len(segment_hashes) == count * 32 and 0 < count <= MAX_SEGMENT_COUNT
            and count == (content_bytes + segment_bytes - 1) // segment_bytes,
            "archive segment hashes do not cover the complete archive")
    header = SEGMENT_INDEX_HEADER.pack(
        SEGMENT_INDEX_MAGIC, version, segment_bytes, content_bytes,
        count, bytes.fromhex(content_sha256),
    )
    data = header + segment_hashes
    require(len(data) <= MAX_SEGMENT_INDEX_BYTES,
            "archive segment index exceeds its 32 MiB limit")
    return data


def _write_segment_index(store, index_name, content_sha256, content_bytes, segment_hashes,
                         *, version=LEGACY_SEGMENT_INDEX_VERSION):
    data = _encode_segment_index(content_sha256, content_bytes, segment_hashes, version=version)
    index_sha256 = hashlib.sha256(data).hexdigest()
    with store.write(index_name) as output:
        _write_all(output, data)
    with store.read(index_name) as saved:
        observed_sha256, observed_bytes = hash_stream(saved)
    require(observed_sha256 == index_sha256 and observed_bytes == len(data),
            f"donor readback does not match the segment index {index_name}")
    return {
        "version": version,
        "object": index_name,
        "sha256": index_sha256,
        "index_bytes": len(data),
        "content_sha256": content_sha256,
        "content_bytes": content_bytes,
        "segment_bytes": ARCHIVE_SEGMENT_BYTES,
        "segment_count": len(segment_hashes) // 32,
    }


def _create_segment_index(store, content_name, index_name, content_sha256, content_bytes):
    with store.read(content_name) as source:
        observed_sha256, observed_bytes, segment_hashes = _copy_and_hash_segmented(source)
    require(observed_sha256 == content_sha256 and observed_bytes == content_bytes,
            f"donor readback does not match {content_name} before indexing")
    return _write_segment_index(store, index_name, content_sha256, content_bytes, segment_hashes,
                                version=LEGACY_SEGMENT_INDEX_VERSION)


def _read_segment_index(store, index):
    require(isinstance(index, dict) and type(index.get("version")) is int
            and index["version"] in {LEGACY_SEGMENT_INDEX_VERSION, SEGMENT_INDEX_VERSION}
            and type(index.get("index_bytes")) is int
            and SEGMENT_INDEX_HEADER_BYTES <= index["index_bytes"] <= MAX_SEGMENT_INDEX_BYTES,
            "archive segment index metadata is invalid")
    with store.read(index["object"]) as source:
        data = _read_up_to(source, index["index_bytes"] + 1)
    require(len(data) == index["index_bytes"]
            and hashlib.sha256(data).hexdigest() == index["sha256"],
            f"donor segment index {index['object']} failed integrity verification")
    magic, version, segment_bytes, content_bytes, count, content_digest = SEGMENT_INDEX_HEADER.unpack_from(data)
    require(magic == SEGMENT_INDEX_MAGIC and version == index["version"]
            and version in {LEGACY_SEGMENT_INDEX_VERSION, SEGMENT_INDEX_VERSION}
            and segment_bytes == index["segment_bytes"]
            and content_bytes == index["content_bytes"]
            and count == index["segment_count"]
            and content_digest.hex() == index["content_sha256"]
            and len(data) == SEGMENT_INDEX_HEADER_BYTES + count * 32,
            f"donor segment index {index['object']} does not match its sealed metadata")
    return data[SEGMENT_INDEX_HEADER_BYTES:]


def _snapshot_legacy_object(store, name, descriptor):
    expected_sha256 = descriptor.get("sha256")
    expected_bytes = descriptor.get("archive_bytes")
    require(isinstance(expected_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", expected_sha256)
            and type(expected_bytes) is int and expected_bytes > 0,
            f"legacy donor object {name} has invalid integrity metadata")
    statvfs = os.statvfs(LEGACY_SNAPSHOT_DIRECTORY)
    free_bytes = statvfs.f_bavail * statvfs.f_frsize
    require(expected_bytes <= free_bytes,
            f"legacy donor object {name} has no segment index and requires {expected_bytes} bytes of "
            f"private staging space in {LEGACY_SNAPSHOT_DIRECTORY}; {free_bytes} bytes are available")
    snapshot = tempfile.TemporaryFile(mode="w+b", prefix="repart-legacy-archive-",
                                     dir=LEGACY_SNAPSHOT_DIRECTORY)
    try:
        with store.read(name) as source:
            actual_sha256, actual_bytes, segment_hashes = _copy_and_hash_segmented(source, snapshot)
        require(actual_sha256 == expected_sha256 and actual_bytes == expected_bytes,
                f"legacy donor object {name} failed integrity verification")
        if descriptor.get("archive_format") == "luks-raw":
            snapshot.seek(0)
            _, version_bytes, observed_version = hash_luks_archive(snapshot)
            require(version_bytes == expected_bytes and observed_version == descriptor.get("luks_version"),
                    f"legacy LUKS archive {name} does not match its planned header")
        snapshot.flush()
        return {
            "kind": "snapshot",
            "file": snapshot,
            "sha256": expected_sha256,
            "archive_bytes": expected_bytes,
            "segment_bytes": ARCHIVE_SEGMENT_BYTES,
            "segment_hashes": segment_hashes,
        }
    except BaseException:
        snapshot.close()
        raise


def _verified_object(store, number, name, descriptor, index_name):
    if descriptor.get("segment_index") is None:
        return _snapshot_legacy_object(store, name, descriptor)
    _segment_index_reference(number, descriptor, index_name)
    index = descriptor["segment_index"]
    segment_hashes = _read_segment_index(store, index)
    with _open_segmented_archive(store, name, index) as source:
        reader = _VerifiedSegmentReader(
            source, segment_hashes, descriptor["sha256"], descriptor["archive_bytes"],
            index["segment_bytes"],
        )
        if descriptor.get("archive_format") == "luks-raw":
            actual_sha256, actual_bytes, version = hash_luks_archive(reader)
            require(version == descriptor["luks_version"],
                    f"raw archive LUKS version differs for partition {number}")
        else:
            actual_sha256, actual_bytes = hash_stream(reader)
        reader.finish()
    require(actual_sha256 == descriptor["sha256"] and actual_bytes == descriptor["archive_bytes"],
            f"donor archive {number} failed integrity verification")
    return {
        "kind": "segments",
        "segment_index": index,
        "sha256": descriptor["sha256"],
        "archive_bytes": descriptor["archive_bytes"],
        "segment_bytes": index["segment_bytes"],
    }


@contextlib.contextmanager
def _open_segmented_archive(store, name, index):
    if index["version"] == SEGMENT_INDEX_VERSION:
        reader = _ArchivePartReader(store, name, index)
        try:
            yield reader
        finally:
            reader.close()
        return
    with store.read(name) as source:
        yield source


class _VerifiedSegmentReader:
    def __init__(self, source, segment_hashes, content_sha256, content_bytes, segment_bytes):
        count = len(segment_hashes) // 32
        require(len(segment_hashes) == count * 32 and 0 < count <= MAX_SEGMENT_COUNT
                and count == (content_bytes + segment_bytes - 1) // segment_bytes,
                "archive segment index does not cover the complete archive")
        self.source = source
        self.segment_hashes = segment_hashes
        self.content_sha256 = content_sha256
        self.content_bytes = content_bytes
        self.segment_bytes = segment_bytes
        self.segment_count = count
        self.segment_number = 0
        self.pending = b""
        self.checksum = hashlib.sha256()
        self.length = 0
        self.eof = False

    def _next_segment(self):
        if self.segment_number == self.segment_count:
            extra = _read_up_to(self.source, 1)
            require(not extra, "donor archive has bytes after its sealed segment index")
            require(self.length == self.content_bytes and self.checksum.hexdigest() == self.content_sha256,
                    "donor archive final length or SHA-256 differs from its sealed segment index")
            self.eof = True
            return b""
        size = min(self.segment_bytes, self.content_bytes - self.length)
        segment = _read_up_to(self.source, size)
        require(len(segment) == size,
                "donor archive ended before a complete verified segment was available")
        start = self.segment_number * 32
        expected = self.segment_hashes[start:start + 32]
        require(hashlib.sha256(segment).digest() == expected,
                f"donor archive segment {self.segment_number} failed integrity verification")
        self.checksum.update(segment)
        self.length += len(segment)
        self.segment_number += 1
        return segment

    def read(self, size=-1):
        require(type(size) is int and size >= 0,
                "archive readers require bounded, non-negative read sizes")
        if size == 0:
            return b""
        if not self.pending and not self.eof:
            self.pending = self._next_segment()
        if not self.pending:
            return b""
        length = min(size, len(self.pending))
        data = self.pending[:length]
        self.pending = self.pending[length:]
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def readable(self):
        return True

    def finish(self):
        while self.read(1024 * 1024):
            pass
        require(self.eof, "donor archive was not read through its verified end")


class VerifiedArchive:
    """A sealed archive whose extractor input is verified before each segment is yielded."""

    def __init__(self, number, entry, objects):
        self.number = str(number)
        self.archive = entry["archive"]
        self.entry_sha256 = hashlib.sha256(json.dumps(
            entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")).hexdigest()
        self.objects = objects
        self.closed = False

    def matches(self, number, entry):
        digest = hashlib.sha256(json.dumps(
            entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")).hexdigest()
        return str(number) == self.number and digest == self.entry_sha256

    @contextlib.contextmanager
    def open(self, store, name=None):
        require(not self.closed, "verified archive has already been closed")
        name = self.archive if name is None else name
        spec = self.objects.get(name)
        require(spec is not None, f"{name} is not part of verified filesystem {self.number}")
        if spec["kind"] == "snapshot":
            source = spec["file"]
            source.seek(0)
            reader = _VerifiedSegmentReader(
                source, spec["segment_hashes"], spec["sha256"], spec["archive_bytes"],
                spec["segment_bytes"],
            )
            try:
                yield reader
            except BaseException:
                raise
            else:
                reader.finish()
            return
        segment_hashes = _read_segment_index(store, spec["segment_index"])
        with _open_segmented_archive(store, name, spec["segment_index"]) as source:
            reader = _VerifiedSegmentReader(
                source, segment_hashes, spec["sha256"], spec["archive_bytes"],
                spec["segment_bytes"],
            )
            try:
                yield reader
            except BaseException:
                raise
            else:
                reader.finish()

    def store_view(self, store):
        return _VerifiedArchiveStoreView(self, store)

    def close(self):
        if self.closed:
            return
        snapshots = {id(spec["file"]): spec["file"] for spec in self.objects.values()
                     if spec["kind"] == "snapshot"}
        for snapshot in snapshots.values():
            snapshot.close()
        self.closed = True

    def __enter__(self):
        require(not self.closed, "verified archive has already been closed")
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


class _VerifiedArchiveStoreView:
    def __init__(self, archive, store):
        self.archive = archive
        self.store = store

    def read(self, name, *, allow_owner=False):
        require(not allow_owner, "verified archive view cannot open donor ownership records")
        return self.archive.open(self.store, name)


@contextlib.contextmanager
def mounted(node, kind, options):
    with tempfile.TemporaryDirectory(prefix="repart-filesystem-", dir="/run") as root:
        run("mount", "-t", kind, "-o", options, "--", node, root)
        try:
            yield Path(root)
        finally:
            run("umount", "--", root)


def filesystem_features(node, filesystem):
    kind = filesystem["type"]
    if kind == "xfs":
        return xfs_options(node)
    if kind == "ext4":
        return ext4_options(node)
    if kind == "vfat":
        require(filesystem.get("version") in {"FAT16", "FAT32"},
                "FAT recovery supports FAT16 and FAT32 volumes")
        serial = filesystem.get("uuid", "")
        require(re.fullmatch(r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}", serial),
                "FAT volume serial must use the probed XXXX-XXXX form")
        return ["-F", filesystem["version"][3:]]
    raise ValueError(f"unsupported filesystem type {kind!r}")


def parse_xfs_quota_flags(value):
    require(type(value) is int and value >= 0,
            "XFS superblock quota flags are invalid")
    return {
        "qflags": value,
        **{name: bool(value & bit) for name, bit in XFS_QUOTA_FLAGS.items()},
        "unknown_flags": value & ~sum(XFS_QUOTA_FLAGS.values()),
    }


def xfs_quota_state(node):
    db = capture("xfs_db", "-r", "-c", "sb 0", "-c", "p qflags", node)
    match = re.search(r"^qflags\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)\s*$", db, re.MULTILINE)
    require(match is not None, "xfs_db omitted XFS superblock field qflags")
    return parse_xfs_quota_flags(int(match.group(1), 0))


def xfs_options(node):
    info = capture("xfs_info", node)
    require("external" not in info, "XFS has an external log or realtime device")
    require(re.search(r"^realtime\s*=\s*none\b", info, re.MULTILINE),
            "XFS realtime devices are not supported by file reconstruction")

    db = capture("xfs_db", "-r", "-c", "sb 0", "-c", "p", node)

    def field(name):
        match = re.search(
            rf"^{re.escape(name)}\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)\s*$",
            db,
            re.MULTILINE,
        )
        require(match is not None, f"xfs_db omitted XFS superblock field {name}")
        return int(match.group(1), 0)

    version = field("versionnum")
    features2 = field("features2")
    require(features2 == field("bad_features2"),
            "XFS features2 copies disagree; filesystem feature state is ambiguous")
    quota_flags = field("qflags")
    require(quota_flags == 0,
            f"XFS quota accounting or enforcement is enabled (superblock qflags=0x{quota_flags:x})")

    version_number = version & 0x000f
    require(version_number in {4, 5},
            f"XFS superblock version {version_number} cannot be reconstructed safely")
    # Decode the superblock directly because older xfs_info releases omit newer fields.
    version_flags = {
        "attr": 0x0010,
        "nlink": 0x0020,
        "quota": 0x0040,
        "align": 0x0080,
        "dalign": 0x0100,
        "shared": 0x0200,
        "logv2": 0x0400,
        "sector": 0x0800,
        "extflg": 0x1000,
        "dirv2": 0x2000,
        "ascii-ci": 0x4000,
        "morebits": 0x8000,
    }
    require(not version & version_flags["shared"],
            "shared XFS filesystems are not supported by file reconstruction")

    feature2_bits = {
        "lazy-count": 0x00000002,
        "attr2": 0x00000008,
        "projid32bit": 0x00000080,
        "crc": 0x00000100,
        "ftype": 0x00000200,
    }
    ro_compat_bits = {
        "finobt": 0x00000001,
        "rmapbt": 0x00000002,
        "reflink": 0x00000004,
        "inobtcount": 0x00000008,
    }
    incompat_bits = {
        "ftype": 0x00000001,
        "sparse": 0x00000002,
        "meta_uuid": 0x00000004,
        "bigtime": 0x00000008,
        "needsrepair": 0x00000010,
        "nrext64": 0x00000020,
        "exchange": 0x00000040,
        "parent": 0x00000080,
        "metadir": 0x00000100,
        "zoned": 0x00000200,
        "zone-gaps": 0x00000400,
    }
    morebits = bool(version & version_flags["morebits"])
    if version_number == 4:
        allowed_features2 = sum(feature2_bits[name] for name in
                                ("lazy-count", "attr2", "projid32bit", "ftype"))
        require(morebits or features2 == 0,
                "XFS features2 is set without the superblock morebits flag")
        require(not features2 & ~allowed_features2,
                "XFS v4 superblock has unknown features2 bits")
        require(version & version_flags["extflg"] and version & version_flags["dirv2"],
                "XFS v4 superblock is missing required extent or directory features")
        features_ro_compat = 0
        features_incompat = 0
        features_compat = 0
        features_log_incompat = 0
    else:
        required_version_bits = sum(version_flags[name] for name in
                                    ("nlink", "align", "logv2", "extflg", "dirv2", "morebits"))
        require(version & required_version_bits == required_version_bits,
                "XFS v5 superblock is missing required version features")
        allowed_features2 = sum(feature2_bits.values())
        require(not features2 & ~allowed_features2,
                "XFS v5 superblock has unknown features2 bits")
        required_features2 = sum(feature2_bits[name] for name in
                                 ("lazy-count", "projid32bit", "crc"))
        require(features2 & required_features2 == required_features2,
                "XFS v5 superblock is missing required features2 bits")
        features_compat = field("features_compat")
        features_ro_compat = field("features_ro_compat")
        features_incompat = field("features_incompat")
        features_log_incompat = field("features_log_incompat")
        require(features_compat == 0,
                "XFS has compatible features with no reconstruction policy")
        require(not features_ro_compat & ~sum(ro_compat_bits.values()),
                "XFS has unknown read-only compatible feature bits")
        require(not features_incompat & ~sum(incompat_bits.values()),
                "XFS has unknown incompatible feature bits")
        require(not features_log_incompat & ~0x00000001,
                "XFS has unknown log-incompatible feature bits")
        # The known log-xattrs bit describes transient journal state, not format.

    features = {
        "crc": int(version_number == 5),
        "finobt": int(bool(features_ro_compat & ro_compat_bits["finobt"])),
        "sparse": int(bool(features_incompat & incompat_bits["sparse"])),
        "rmapbt": int(bool(features_ro_compat & ro_compat_bits["rmapbt"])),
        "reflink": int(bool(features_ro_compat & ro_compat_bits["reflink"])),
        "bigtime": int(bool(features_incompat & incompat_bits["bigtime"])),
        "inobtcount": int(bool(features_ro_compat & ro_compat_bits["inobtcount"])),
        "nrext64": int(bool(features_incompat & incompat_bits["nrext64"])),
        "exchange": int(bool(features_incompat & incompat_bits["exchange"])),
        "parent": int(bool(features_incompat & incompat_bits["parent"])),
        "metadir": int(bool(features_incompat & incompat_bits["metadir"])),
        "projid32bit": int(bool(features2 & feature2_bits["projid32bit"])),
        "ftype": int(bool(features2 & feature2_bits["ftype"])
                      or bool(features_incompat & incompat_bits["ftype"])),
        "ascii-ci": int(bool(version & version_flags["ascii-ci"])),
        "lazy-count": int(bool(features2 & feature2_bits["lazy-count"])),
        "meta_uuid": int(bool(features_incompat & incompat_bits["meta_uuid"])),
        "needsrepair": int(bool(features_incompat & incompat_bits["needsrepair"])),
        "zoned": int(bool(features_incompat & incompat_bits["zoned"])),
        "zone-gaps": int(bool(features_incompat & incompat_bits["zone-gaps"])),
    }
    features["attr"] = (2 if features2 & feature2_bits["attr2"] else
                        int(bool(version & version_flags["attr"])))
    if version_number == 5:
        require(features["meta_uuid"] == 0,
                "XFS metadata UUIDs need a filesystem-native migration")
        require(features["needsrepair"] == 0,
                "XFS superblock is marked as needing repair")
        require(features["zone-gaps"] == 0,
                "zoned XFS with allocation gaps needs a separate reconstruction policy")
        require(features["zoned"] == 0,
                "zoned XFS requires a separate reconstruction policy")
    require(features["metadir"] == 0,
            "XFS metadata directories need a filesystem-native migration")

    info_values = dict(
        (key, value)
        for key, value in re.findall(r"\b([a-z][a-z0-9-]*)=(\d+)\b", info)
    )
    for name in features:
        reported = info_values.get(name)
        if reported is not None:
            require(reported == str(features[name]),
                    f"xfs_info {name} disagrees with the XFS superblock feature bits")
    if "spinodes" in info_values and "sparse" not in info_values:
        require(info_values["spinodes"] == str(features["sparse"]),
                "xfs_info spinodes disagrees with the XFS superblock feature bits")
    if "attr" in info_values:
        require(info_values["attr"] == str(features["attr"]),
                "xfs_info attr disagrees with the XFS superblock feature bits")

    metadata = re.search(r"^meta-data=.*\bisize=(\d+)\b", info, re.MULTILINE)
    data = re.search(
        r"^data\s*=\s*bsize=(\d+)\b.*\bimaxpct=(\d+)\b",
        info,
        re.MULTILINE,
    )
    data_sector = re.search(r"^\s*=\s*sectsz=(\d+)\s+attr=", info, re.MULTILINE)
    require(metadata and data and data_sector,
            "xfs_info omitted required XFS geometry")
    stripe = re.search(
        r"^\s*=\s*sunit=(\d+)\s+swidth=(\d+)\s+blks\s*$",
        info,
        re.MULTILINE,
    )
    require(stripe, "xfs_info omitted data-device stripe geometry")
    size = int(data.group(1))
    max_inode_percent = int(data.group(2))
    inode_size = int(metadata.group(1))
    sector = int(data_sector.group(1))
    require(size in {512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
            and inode_size in {256, 512} and sector in {512, 1024, 2048, 4096},
            "XFS block or sector size is not supported by mkfs.xfs")
    log = re.search(
        r"^\s*=\s*sectsz=(\d+)\s+sunit=(\d+)\s+blks,\s*lazy-count=(\d+)\s*$",
        info,
        re.MULTILINE,
    )
    require(log, "xfs_info omitted internal log sector or stripe geometry")
    log_sector, log_sunit, reported_lazy_count = log.groups()
    require(reported_lazy_count == str(features["lazy-count"]),
            "xfs_info lazy-count disagrees with the XFS superblock feature bits")

    usage = subprocess.run(
        ["mkfs.xfs", "-m", "help"], check=False, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ).stdout
    require("Usage: mkfs.xfs" in usage,
            "could not discover the installed mkfs.xfs feature options")

    def supports(section, option):
        section_text = re.search(
            rf"(?ms)^\s*/\*\s*{re.escape(section)}\s*\*/(.*?)(?=^\s*/\*|\Z)",
            usage,
        )
        return (section_text is not None and
                re.search(rf"\b{re.escape(option)}=", section_text.group(1)) is not None)

    def feature_option(section, option, value):
        if supports(section, option):
            return f"{option}={value}"
        require(not value,
                f"XFS feature {option} is enabled but the installed mkfs.xfs cannot reproduce it")
        return None

    require(supports("blocksize", "size") and supports("sectorsize", "size"),
            "installed mkfs.xfs cannot explicitly preserve XFS block and sector sizes")
    require(supports("inode size", "size") and supports("inode size", "maxpct")
            and supports("inode size", "attr"),
            "installed mkfs.xfs cannot explicitly preserve XFS inode geometry and attributes")
    require(supports("naming", "version") and supports("naming", "ftype"),
            "installed mkfs.xfs cannot explicitly preserve XFS directory format")
    require(supports("log subvol", "version"),
            "installed mkfs.xfs cannot explicitly preserve XFS log format")

    metadata_options = [feature_option("metadata", name, features[name]) for name in
                        ("crc", "finobt", "rmapbt", "reflink", "bigtime",
                         "inobtcount", "metadir")]
    inode_options = [feature_option("inode size", name, features[name]) for name in
                     ("sparse", "projid32bit", "nrext64", "exchange")]
    inode_options.extend((f"attr={features['attr']}", f"size={inode_size}",
                          f"maxpct={max_inode_percent}"))
    naming_options = [f"version={'ci' if features['ascii-ci'] else '2'}",
                      f"ftype={features['ftype']}",
                      feature_option("naming", "parent", features["parent"])]
    log_options = [f"version={2 if version & version_flags['logv2'] else 1}",
                   feature_option("log subvol", "lazy-count", features["lazy-count"])]
    if log_sector != str(sector):
        require(supports("log subvol", "sectsize"),
                "XFS log sector size differs from the data sector but mkfs.xfs cannot preserve it")
        log_options.append(f"sectsize={log_sector}")
    # xfs_info reports filesystem blocks, while mkfs.xfs uses 512-byte units.
    stripe_unit_scale = size // 512
    if log_sunit != "0":
        require(supports("log subvol", "sunit"),
                "XFS internal log stripe geometry is enabled but mkfs.xfs cannot reproduce it")
        log_options.append(f"sunit={int(log_sunit) * stripe_unit_scale}")

    options = ["-b", f"size={size}", "-s", f"size={sector}",
               "-m", ",".join(item for item in metadata_options if item is not None),
               "-i", ",".join(item for item in inode_options if item is not None),
               "-n", ",".join(item for item in naming_options if item is not None),
               "-l", ",".join(item for item in log_options if item is not None)]
    sunit, swidth = stripe.groups()
    if sunit != "0" or swidth != "0":
        require(sunit != "0" and swidth != "0",
                "XFS stripe geometry is incomplete")
        require(supports("data subvol", "sunit") and supports("data subvol", "swidth"),
                "XFS data stripe geometry is enabled but mkfs.xfs cannot reproduce it")
        options.extend(("-d", f"sunit={int(sunit) * stripe_unit_scale},"
                        f"swidth={int(swidth) * stripe_unit_scale}"))
    return options


def ext4_options(node):
    report = capture("tune2fs", "-l", node)
    features = re.search(r"^Filesystem features:\s*(.+)$", report, re.MULTILINE)
    block_size = re.search(r"^Block size:\s*(\d+)$", report, re.MULTILINE)
    inode_size = re.search(r"^Inode size:\s*(\d+)$", report, re.MULTILINE)
    block_count = re.search(r"^Block count:\s*(\d+)$", report, re.MULTILINE)
    reserved_count = re.search(r"^Reserved block count:\s*(\d+)$", report, re.MULTILINE)
    require(features and block_size and inode_size and block_count and reserved_count,
            "could not read ext4 format features and geometry")
    enabled = set(features.group(1).split())
    unsupported = {
        "encrypt", "verity", "project", "quota", "shared_blocks", "bigalloc",
        "ea_inode", "orphan_present", "journal_dev", "inline_data",
    }
    require(not enabled & unsupported,
            "ext4 uses unsupported features: " + ", ".join(sorted(enabled & unsupported)))
    unknown = enabled - {
        "has_journal", "ext_attr", "resize_inode", "dir_index", "orphan_file",
        "filetype", "extent", "64bit", "flex_bg", "metadata_csum_seed",
        "sparse_super", "large_file", "huge_file", "uninit_bg", "dir_nlink",
        "extra_isize", "metadata_csum", "stable_inodes", "fast_commit", "mmp",
        "inline_data",
    }
    require(not unknown,
            "ext4 features have no approved reconstruction semantics: " + ", ".join(sorted(unknown)))
    block = int(block_size.group(1))
    require(block in {1024, 2048, 4096},
            "the maintenance kernel supports ext4 blocks only at 1, 2, or 4 KiB")
    require(int(inode_size.group(1)) in {128, 256, 512, 1024},
            "the ext4 inode size is not supported by mke2fs")
    blocks = int(block_count.group(1))
    reserved_blocks = int(reserved_count.group(1))
    require(0 <= reserved_blocks <= blocks,
            "ext4 reserved block count is outside the filesystem")
    # mke2fs -m is an integer percent and drops sub-percent / off-percent
    # reserves. Format with -m 0; make_filesystem applies the exact count
    # with tune2fs -r. Do not pass mke2fs -r (that is the filesystem revision).
    options = ["-b", str(block), "-I", inode_size.group(1), "-m", "0"]
    ordered = sorted(enabled - {"has_journal", "orphan_present"})
    if "has_journal" in enabled:
        ordered.insert(0, "has_journal")
    options.extend(("-O", "none," + ",".join(ordered)))
    options.extend(("reserved_blocks", str(reserved_blocks)))
    return options


def _split_ext4_reserved_blocks(options):
    filtered = []
    reserved_blocks = None
    index = 0
    while index < len(options):
        if options[index] == "reserved_blocks" and index + 1 < len(options):
            value = options[index + 1]
            require(re.fullmatch(r"0|[1-9][0-9]*", value),
                    "ext4 reserved block count is invalid")
            reserved_blocks = int(value)
            index += 2
            continue
        filtered.append(options[index])
        index += 1
    return filtered, reserved_blocks


def source_identity(filesystem):
    kind = filesystem.get("type")
    require(kind in {"xfs", "ext4", "vfat"}, f"unsupported filesystem type {kind!r}")
    serial = filesystem.get("uuid")
    require(isinstance(serial, str) and serial, "filesystem identity is missing")
    if kind == "vfat":
        require(filesystem.get("version") in {"FAT16", "FAT32"},
                "FAT recovery supports FAT16 and FAT32")
        require(re.fullmatch(r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}", serial),
                "invalid FAT volume serial")
    else:
        require(re.fullmatch(r"[0-9a-fA-F-]{36}", serial), f"invalid {kind} filesystem UUID")
    label = filesystem.get("label")
    require(label is None or isinstance(label, str), "filesystem label must be text or null")
    return kind, serial.lower(), label or ""


def vfat_mount_options(filesystem):
    options = filesystem.get("mount_options")
    require(isinstance(options, dict),
            "FAT backup needs the source mount uid, gid, and mode options in the plan")
    allowed = {"uid", "gid", "umask", "fmask", "dmask", "utf8", "shortname", "codepage",
               "iocharset", "time_offset", "check", "flush"}
    require(options and options.keys() <= allowed,
            "FAT mount options contain fields that are not safe to reproduce")
    for name, value in options.items():
        require(isinstance(value, (str, int)) and re.fullmatch(
            r"[A-Za-z0-9_.+-]+", str(value)
        ), f"invalid FAT mount option {name}")
    # The FAT driver applies umask to both modes before the individual overrides.
    order = sorted(options, key=lambda name: (name != "umask", name))
    return ",".join(f"{name}={options[name]}" for name in order)


def _fat_dirty_only(output, node):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    # Minimal native images can use dosfstools' built-in CP850 table.
    to_local = "Cannot initialize conversion from codepage 850 to ANSI_X3.4-1968: Invalid argument"
    from_local = "Cannot initialize conversion from ANSI_X3.4-1968 to codepage 850: Invalid argument"
    fallback = "Using internal CP850 conversion table"
    if lines[:3] == [to_local, from_local, fallback]:
        lines = lines[3:]
    elif lines[:2] in ([to_local, fallback], [from_local, fallback]):
        lines = lines[2:]
    if (len(lines) < 5 or not lines[0].startswith("fsck.fat ")
            or not re.fullmatch(rf"{re.escape(str(node))}: \d+ files, \d+/\d+ clusters", lines[-1])):
        return False
    messages = lines[1:-1]
    if messages[-3:] != [
        "Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.",
        "Automatically removing dirty bit.",
        "Leaving filesystem unchanged.",
    ]:
        return False
    differences = messages[:-3]
    if not differences:
        return True
    if (len(differences) != 4 or differences[:2] != [
        "There are differences between boot sector and its backup.",
        "This is mostly harmless. Differences: (offset:original/backup)",
    ] or differences[-1] != "Not automatically fixing this."):
        return False
    # A FAT32 backup boot sector can still have the clear dirty bit at byte 65.
    dirty = re.fullmatch(r"65:([0-9a-fA-F]{2})/([0-9a-fA-F]{2})", differences[2])
    if dirty is None:
        return False
    primary, backup = (int(value, 16) for value in dirty.groups())
    return primary == (backup | 1) and not (backup & 1)


def source_check(node, kind, *, allow_dirty_fat=False):
    if kind == "xfs":
        run("xfs_repair", "-n", node)
    elif kind == "ext4":
        run("e2fsck", "-fn", node)
    elif not allow_dirty_fat:
        run("fsck.fat", "-n", node)
    else:
        try:
            result = run("fsck.fat", "-n", node, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env={**os.environ, "LC_ALL": "C"})
            print(result.stdout, end="", flush=True)
        except subprocess.CalledProcessError as exc:
            print(exc.stdout, end="", file=sys.stderr, flush=True)
            if exc.returncode != 1 or not _fat_dirty_only(exc.stdout, node):
                raise
            print(f"repart: FAT filesystem {node} reported only its dirty bit. Continuing read-only checks.",
                  flush=True)


def integrity_signature(value, signature_type):
    # Linux signature_v2_hdr: type, version, hash ID, key ID, signature length.
    return (value is not None and len(value) > 9 and value[:2] == bytes((signature_type, 2))
            and int.from_bytes(value[7:9], "big") == len(value) - 9)


def inode_xattrs(path, integrity_probes=None):
    internal = {"trusted.xfs.parent"}
    names = set(os.listxattr(path, follow_symlinks=False))
    integrity = names & {"security.ima", "security.evm"}
    values = {key: os.getxattr(path, key, follow_symlinks=False) for key in sorted(names - internal)}
    if integrity:
        ima, evm = values.get("security.ima"), values.get("security.evm")
        require(integrity_signature(ima, 3) and (evm is None or integrity_signature(evm, 5))
                and stat.S_ISREG(path.lstat().st_mode),
                f"{path} has {', '.join(sorted(integrity))} metadata requiring a qualified integrity restore policy; "
                "use preserve_inode_identity for an eligible same-size data partition or supply external re-signing")
        # The tree digest binds the file content and all protected metadata.
        # Portable EVM leaves the filesystem UUID, inode and generation out of its signature.
        if integrity_probes is not None:
            # Install IMA first so it is present when the EVM attribute is written.
            attributes = [(key, values[key]) for key in ("security.ima", "security.evm") if key in integrity]
            profile = tuple(value[:3] for _, value in attributes)
            if profile not in integrity_probes:
                try:
                    with tempfile.TemporaryFile(dir="/run") as probe:
                        for key, value in attributes:
                            os.setxattr(probe.fileno(), key, value)
                            require(os.getxattr(probe.fileno(), key) == value,
                                    f"maintenance changed {key} during the integrity write probe")
                except OSError as exc:
                    raise ValueError(f"maintenance cannot preserve integrity attributes on {path}: {exc}") from exc
                integrity_probes.add(profile)
    return [[key, value.hex()] for key, value in values.items()]


def xfs_inode_metadata_fd(fd):
    xflags, extent_size, _, project_id, cow_extent_size, _ = struct.unpack(
        "=5I8s", fcntl.ioctl(fd, FS_IOC_FSGETXATTR, bytes(28))
    )
    allowed = XFS_PHYSICAL_FLAGS | sum(XFS_INODE_FLAGS.values())
    require(xflags & ~allowed == 0 and extent_size == 0 and cow_extent_size == 0,
            "XFS has flags or allocation hints that cannot be reconstructed")
    flags = [name for name, value in XFS_INODE_FLAGS.items() if xflags & value]
    return flags, project_id


def inode_flags_fd(fd, kind):
    if kind == "xfs":
        flags, project_id = xfs_inode_metadata_fd(fd)
        require(project_id == 0,
                "XFS project IDs require versioned project metadata")
        return flags
    if kind == "ext4":
        flags, = struct.unpack("=I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, bytes(4)))
        allowed = EXT4_LAYOUT_FLAGS | sum(EXT4_INODE_FLAGS.values())
        require(flags & ~allowed == 0,
                "ext4 has inode flags that cannot be reconstructed")
        return [name for name, value in EXT4_INODE_FLAGS.items() if flags & value]
    return []


def inode_flags(path, kind):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return inode_flags_fd(fd, kind)
    finally:
        os.close(fd)


def validate_inode_flag_records(kind, records, *, version=INODE_FLAGS_VERSION):
    require(kind in {"xfs", "ext4"} and isinstance(records, list),
            "inode flags can only be restored on XFS and ext4")
    if kind == "xfs":
        require(type(version) is int and version in {INODE_FLAGS_VERSION, XFS_INODE_FLAGS_VERSION},
                "unsupported XFS inode-flag metadata version")
        supported = set(XFS_INODE_FLAGS_V1 if version == INODE_FLAGS_VERSION else XFS_INODE_FLAGS)
    else:
        require(version == INODE_FLAGS_VERSION,
                "unsupported ext4 inode-flag metadata version")
        supported = set(EXT4_INODE_FLAGS)
    names = set()
    for record in records:
        require(isinstance(record, list) and len(record) == 2 and isinstance(record[0], str)
                and isinstance(record[1], list) and record[1]
                and all(isinstance(flag, str) and flag in supported for flag in record[1])
                and len(record[1]) == len(set(record[1])),
                "invalid archived inode flags")
        relative = PurePosixPath(record[0])
        require(not relative.is_absolute() and ".." not in relative.parts
                and str(relative) == record[0] and record[0] not in names,
                "archived inode-flag path is unsafe or repeated")
        names.add(record[0])


def check_inode_metadata(path, kind, mode, mount_options=None, *, include_xfs_project_id=False):
    if stat.S_ISSOCK(mode):
        return []
    if kind == "vfat":
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode),
                f"FAT volume contains unsupported special file {path}")
        require(not os.listxattr(path, follow_symlinks=False),
                f"FAT file {path} has extended attributes")
        options = mount_options or {}
        uid = int(options.get("uid", 0))
        gid = int(options.get("gid", 0))
        require(os.stat(path, follow_symlinks=False).st_uid == uid and
                os.stat(path, follow_symlinks=False).st_gid == gid,
                f"FAT ownership on {path} does not match its planned mount options")
        def mask(name, default):
            value = options.get(name, default)
            result = int(value) if isinstance(value, int) else int(str(value), 8)
            require(0 <= result <= 0o777, f"invalid FAT {name}")
            return result

        umask = mask("umask", 0)
        fmask = mask("fmask", umask)
        dmask = mask("dmask", umask)
        expected_mode = (0o777 & ~(dmask if stat.S_ISDIR(mode) else fmask))
        require(stat.S_IMODE(mode) == expected_mode,
                f"FAT permissions on {path} do not match its planned mount options")
        return []

    if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if kind == "xfs":
                flags, project_id = xfs_inode_metadata_fd(fd)
                if include_xfs_project_id:
                    return flags, project_id
                require(project_id == 0,
                        "XFS project IDs require versioned project metadata")
                return flags
            return inode_flags_fd(fd, kind)
        finally:
            os.close(fd)
    return []


def _tree_digest_version(entry):
    version = entry.get("tree_digest_version", 0)
    require(type(version) is int and version in {
                0, SPARSE_TREE_DIGEST_VERSION, XFS_PROJECT_TREE_DIGEST_VERSION,
            },
            "sealed archive has an unsupported filesystem digest version")
    require(not version or entry.get("archive_format") in {"tar-pax", "xfsdump"},
            "only logical archives can contain a filesystem digest version")
    if version == XFS_PROJECT_TREE_DIGEST_VERSION:
        require(entry.get("filesystem_type") == "xfs"
                and entry.get("xfs_project_metadata_version") == XFS_PROJECT_METADATA_VERSION
                and isinstance(entry.get("timestamps"), dict)
                and entry["timestamps"].get("version") == XFS_TIMESTAMP_METADATA_VERSION,
                "XFS project digest is missing its versioned project metadata")
    else:
        require(entry.get("xfs_project_metadata_version", 0) == 0,
                "XFS project metadata requires its matching filesystem digest version")
    return version


def inode_flag_metadata_version(kind, entry, tree_digest_version=None):
    version = entry.get("inode_flags_version", 0)
    allowed = ({0, INODE_FLAGS_VERSION, XFS_INODE_FLAGS_VERSION}
               if kind == "xfs" else {0, INODE_FLAGS_VERSION})
    require(type(version) is int and version in allowed,
            "unsupported inode-flag metadata version")
    if version:
        require(kind in {"xfs", "ext4"},
                "inode-flag metadata does not match the filesystem type")
        validate_inode_flag_records(kind, entry.get("inode_flags"), version=version)
    if tree_digest_version is None:
        tree_digest_version = _tree_digest_version(entry)
    if kind == "xfs":
        require((version == XFS_INODE_FLAGS_VERSION) ==
                (tree_digest_version == XFS_PROJECT_TREE_DIGEST_VERSION),
                "XFS project and inode-flag metadata versions do not match")
    return version


def _file_content_digest(path, metadata, version):
    with path.open("rb", buffering=0) as source:
        if version == 0:
            return hash_stream(source)[0]

        # Bind the logical size and the offset of every nonzero block. The
        # resulting digest is independent of how the filesystem allocates zeros.
        size = metadata.st_size
        checksum = hashlib.sha256(struct.pack(">Q", size))
        block_size = TREE_DIGEST_BLOCK_BYTES
        offset = 0
        data_end = 0 if metadata.st_blocks * 512 < size else size
        while offset < size:
            if offset >= data_end:
                data_start = None
                try:
                    data_start = os.lseek(source.fileno(), offset, os.SEEK_DATA)
                    require(offset <= data_start < size, f"invalid data extent in {path}")
                    data_end = os.lseek(source.fileno(), data_start, os.SEEK_HOLE)
                    require(data_start < data_end <= size, f"invalid hole extent in {path}")
                    offset = data_start // block_size * block_size
                except OSError as exc:
                    if data_start is None and exc.errno == errno.ENXIO:
                        break
                    if exc.errno not in {errno.EINVAL, errno.EOPNOTSUPP}:
                        raise
                    data_end = size
                source.seek(offset)
            length = min(block_size, size - offset)
            data = _read_up_to(source, length)
            require(len(data) == length, f"file became shorter during verification: {path}")
            zeros = TREE_DIGEST_ZERO_BLOCK if length == block_size else TREE_DIGEST_ZERO_BLOCK[:length]
            if data != zeros:
                checksum.update(struct.pack(">Q", offset))
                checksum.update(data)
            offset += length
        require(os.fstat(source.fileno()).st_size == size, f"file size changed during verification: {path}")
        return checksum.hexdigest()


def measured_tree(root, kind, mount_options=None, details=None, *, include_inode_flags=False,
                  probe_integrity_writes=False, tree_digest_version=0, efi_checkpoint=False,
                  root_growth_guard_receipt=None):
    require(not efi_checkpoint or kind == "vfat", "an EFI checkpoint tree requires FAT")
    include_xfs_project_id = tree_digest_version == XFS_PROJECT_TREE_DIGEST_VERSION
    require(not include_xfs_project_id or kind == "xfs" and include_inode_flags,
            "XFS project digests require XFS inode metadata")
    guard_marker = None
    guard_mtime_ns = None
    if root_growth_guard_receipt is not None:
        validate_root_growth_guard_receipt(root_growth_guard_receipt)
        require(kind in {"xfs", "ext4"} and not efi_checkpoint,
                "the root growth guard applies only to a logical Linux root filesystem")
        etc = root / "etc"
        require(etc.is_dir() and not etc.is_symlink(),
                "the restored root growth guard has no regular /etc directory")
        guard_marker = root / ROOT_GROWTH_GUARD_PATH
        try:
            guard_marker.lstat()
        except FileNotFoundError:
            guard_marker = None
        else:
            _verify_root_growth_guard_file(
                etc, guard_marker, kind, include_xfs_project_id=include_xfs_project_id)
            guard_mtime_ns = root_growth_guard_receipt["etc_mtime_ns"]
    checksum = hashlib.sha256()
    checkpoint = hashlib.sha256() if efi_checkpoint else None
    links = {}
    result = {"entries": 0, "unique_inodes": 0, "logical_bytes": 0, "allocated_bytes": 0,
              "pathname_bytes": 0, "directory_entry_bytes": 0, "xattr_bytes": 0,
              "xattr_inodes": 0, "symlink_bytes": 0, "archive_estimate": 0,
              "unsupported_runtime_sockets": 0,
              "runtime_socket_paths": [], "inode_flags": []}
    root_device = root.stat().st_dev

    integrity_probes = set() if probe_integrity_writes else None

    def record(fields):
        if details is not None:
            details.append(fields)
        encoded = canonical_json(fields) + b"\n"
        checksum.update(encoded)
        if checkpoint is None:
            return
        name = fields[0].casefold()
        # The journal and install record have independent transaction checks.
        # Selector copies keep their bytes but can change FAT modification times.
        if name in {"efi/repart", "efi/repart/install.json", "efi/repart/slot0.env",
                    "efi/repart/slot1.env"}:
            encoded = canonical_json(fields[:2]) + b"\n"
        elif name in {"efi/repart/repart.efi", "efi/repart/ipxe.efi"}:
            encoded = canonical_json(fields[:2] + fields[3:]) + b"\n"
        checkpoint.update(encoded)

    def add(path):
        metadata = path.lstat()
        if metadata.st_dev != root_device:
            raise ValueError(f"nested mount inside affected filesystem at {path}")
        mode = metadata.st_mode
        name = path.relative_to(root).as_posix()
        if guard_marker is not None and name == ROOT_GROWTH_GUARD_PATH:
            return None
        if stat.S_ISSOCK(mode):
            result["unsupported_runtime_sockets"] += 1
            require(result["unsupported_runtime_sockets"] <= MAX_MANIFEST_ENTRIES,
                    "filesystem contains too many runtime sockets to record safely")
            result["runtime_socket_paths"].append(name)
            return None
        inode_metadata = check_inode_metadata(
            path, kind, mode, mount_options,
            include_xfs_project_id=include_xfs_project_id,
        )
        if include_xfs_project_id and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            inode_flag_names, project_id = inode_metadata
        else:
            inode_flag_names = inode_metadata
            project_id = None
        result["entries"] += 1
        require(result["entries"] <= MAX_MANIFEST_ENTRIES,
                "filesystem exceeds the supported manifest entry limit")
        result["pathname_bytes"] += len(os.fsencode(name)) + 1

        # FAT stores file modification times in two-second units and has no
        # per-file POSIX ownership, mode, link, or xattr storage.
        if kind == "vfat":
            xattrs = []
            fields = [name, stat.S_IFMT(mode)]
            if name != ".":
                fields.append(metadata.st_mtime_ns // 2_000_000_000 * 2_000_000_000)
                require_fat_name(Path(name).name)
        else:
            xattrs = inode_xattrs(path, integrity_probes)
            fields = [
                name, mode, metadata.st_uid, metadata.st_gid, metadata.st_mtime_ns,
                xattrs,
            ]
            if name == "etc" and guard_mtime_ns is not None:
                fields[4] = guard_mtime_ns
            if include_inode_flags:
                fields.append(inode_flag_names)
            if include_xfs_project_id:
                fields.append(project_id)

        if stat.S_ISDIR(mode):
            result["unique_inodes"] += 1
            if xattrs:
                result["xattr_inodes"] += 1
                result["xattr_bytes"] += sum(
                    len(os.fsencode(key)) + len(bytes.fromhex(value)) + 16
                    for key, value in xattrs
                )
            if include_inode_flags and inode_flag_names:
                result["inode_flags"].append([name, inode_flag_names])
            record(fields)
            children = sorted(path.iterdir(), key=lambda entry: entry.name)
            if kind == "vfat":
                result["directory_entry_bytes"] += 32 * (len(children) + 2)
            else:
                result["directory_entry_bytes"] += sum(
                    (len(os.fsencode(child.name)) + 11) & ~3 for child in children
                ) + 24
            if kind == "vfat":
                seen_names = set()
                for child in children:
                    name_folded = child.name.casefold()
                    require(name_folded not in seen_names,
                            f"FAT names in {path} collide after case folding")
                    seen_names.add(name_folded)
            return children

        inode_key = (metadata.st_dev, metadata.st_ino)
        previous_link = links.get(inode_key) if metadata.st_nlink > 1 else None
        if metadata.st_nlink > 1:
            fields.append(previous_link[0] if previous_link else name)
        new_inode = previous_link is None
        if include_inode_flags:
            fields.append(inode_flag_names)
            if new_inode and inode_flag_names:
                result["inode_flags"].append([name, inode_flag_names])
        if include_xfs_project_id:
            fields.append(project_id)
        if new_inode:
            result["unique_inodes"] += 1
            if xattrs:
                result["xattr_inodes"] += 1
                result["xattr_bytes"] += sum(
                    len(os.fsencode(key)) + len(bytes.fromhex(value)) + 16
                    for key, value in xattrs
                )
        content_digest = None
        if stat.S_ISREG(mode):
            require(kind != "vfat" or metadata.st_size <= 0xFFFFFFFF,
                    f"FAT cannot store a file larger than 4 GiB at {path}")
            if new_inode:
                result["logical_bytes"] += metadata.st_size
                result["allocated_bytes"] += metadata.st_blocks * 512
                result["archive_estimate"] += metadata.st_size
            content_digest = (previous_link[1] if previous_link else
                              _file_content_digest(path, metadata, tree_digest_version))
            fields.extend((metadata.st_size, content_digest))
        elif stat.S_ISLNK(mode):
            target = os.readlink(path)
            if new_inode:
                result["symlink_bytes"] += len(os.fsencode(target))
            fields.append(target)
        else:
            fields.append(metadata.st_rdev)
        if metadata.st_nlink > 1 and new_inode:
            links[inode_key] = name, content_digest
        record(fields)

    pending = [root]
    while pending:
        path = pending.pop()
        children = add(path)
        if children is not None:
            pending.extend(reversed(children))
    result["tree_sha256"] = checksum.hexdigest()
    if checkpoint is not None:
        result["efi_checkpoint_tree_sha256"] = checkpoint.hexdigest()
    result["archive_estimate"] += result["entries"] * 4096
    return result


def validate_root_growth_guard_receipt(receipt):
    require(isinstance(receipt, dict) and set(receipt) == {"version", "etc_mtime_ns"}
            and type(receipt["version"]) is int
            and receipt["version"] == ROOT_GROWTH_GUARD_RECEIPT_VERSION
            and type(receipt["etc_mtime_ns"]) is int
            and -(1 << 63) <= receipt["etc_mtime_ns"] < (1 << 63),
            "sealed root growth guard receipt is invalid")


def capture_root_growth_guard_receipt(root):
    etc = Path(root) / "etc"
    require(etc.is_dir() and not etc.is_symlink(),
            "the cloud-init root growth guard requires a regular /etc directory")
    marker = etc / "growroot-disabled"
    try:
        metadata = marker.lstat()
    except FileNotFoundError:
        return {"version": ROOT_GROWTH_GUARD_RECEIPT_VERSION,
                "etc_mtime_ns": etc.lstat().st_mtime_ns}
    require(stat.S_ISREG(metadata.st_mode),
            "the cloud-init root growth guard path must be a regular file")
    return None


def _xattr_or_none(path, name):
    try:
        return os.getxattr(path, name, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in {errno.ENODATA, errno.ENOTSUP}:
            return None
        raise


def _verify_root_growth_guard_file(etc, marker, kind, *, include_xfs_project_id):
    metadata = marker.lstat()
    require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600
            and metadata.st_uid == 0 and metadata.st_gid == 0 and metadata.st_nlink == 1,
            "the generated root growth guard has unexpected ownership or permissions")
    require(marker.read_bytes() == ROOT_GROWTH_GUARD_CONTENT,
            "the generated root growth guard contents differ from the approved marker")
    require(_xattr_or_none(marker, "security.selinux") == _xattr_or_none(etc, "security.selinux"),
            "the generated root growth guard does not inherit the approved SELinux label")
    names = set(os.listxattr(marker, follow_symlinks=False))
    require(names <= {"security.selinux", "system.posix_acl_access", "trusted.xfs.parent"},
            "the generated root growth guard has unexpected extended attributes")
    marker_inode = check_inode_metadata(marker, kind, metadata.st_mode,
                                        include_xfs_project_id=include_xfs_project_id)
    etc_metadata = etc.lstat()
    etc_inode = check_inode_metadata(etc, kind, etc_metadata.st_mode,
                                     include_xfs_project_id=include_xfs_project_id)
    if include_xfs_project_id:
        marker_flags, marker_project = marker_inode
        _, etc_project = etc_inode
        require(not marker_flags and marker_project == etc_project,
                "the generated root growth guard has unexpected XFS project metadata")
    else:
        require(not marker_inode, "the generated root growth guard has unexpected inode flags")


def require_fat_name(name):
    require(name not in {"", ".", ".."} and
            not re.search(r'[:*?"<>|]', name) and
            not name.endswith((" ", ".")),
            f"FAT cannot represent the path component {name!r}")
    require(len(name.encode("utf-16le")) // 2 <= 255,
            f"FAT path component is too long: {name!r}")
    require(name.split(".", 1)[0].upper() not in {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }, f"FAT cannot represent the reserved name {name!r}")


def destination_capacity(filesystem, measurement, capacity, options):
    require(type(capacity) is int and capacity > 0, "destination capacity must be positive bytes")
    kind = filesystem["type"]
    # Both Linux archive formats preserve holes. The scan counts allocated
    # blocks per inode, so reflink copies still contribute their full data
    # footprint if restoration de-shares them.
    data = measurement["allocated_bytes"] if kind in {"xfs", "ext4"} else measurement["logical_bytes"]
    symlink_bytes = measurement.get("symlink_bytes", 0)
    block_size = _option_integer(options, "-b", 4096)
    if kind == "xfs":
        inode_size = _option_group_integer(options, "-i", "size", 256)
        reserve = max(64 * MIB, math.ceil(data * 0.10))
    elif kind == "ext4":
        inode_size = _option_integer(options, "-I", 256)
        reserve = max(32 * MIB, math.ceil(data * 0.10))
    else:
        inode_size = 0
        reserve = max(MIB, math.ceil(data * 0.03))

    inode_bytes = measurement["unique_inodes"] * inode_size
    directory_bytes = _round_up(measurement.get("directory_entry_bytes", 0), block_size)
    xattr_bytes = measurement.get("xattr_bytes", 0)
    xattr_block_bytes = measurement.get("xattr_inodes", 0) * block_size
    estimated_metadata = inode_bytes + directory_bytes + xattr_bytes + xattr_block_bytes + symlink_bytes
    estimated_minimum = data + estimated_metadata + reserve
    # The allocated data count is a necessary lower bound. The remaining
    # components estimate filesystem metadata, allocator space, and format
    # overhead. Only an exact rehearsal of the sealed archive can qualify fit.
    require(data <= capacity,
            f"destination needs at least {data} bytes of allocated file data, but has only {capacity} bytes")
    with tempfile.NamedTemporaryFile(prefix="repart-capacity-", dir="/run") as trial:
        trial.truncate(capacity)
        make_filesystem(trial.name, filesystem, options, dry_run=True)
    return {
        "destination_bytes": capacity,
        "estimated_minimum_bytes": estimated_minimum,
        "estimated_data_bytes": data,
        "estimated_inode_bytes": inode_bytes,
        "estimated_directory_bytes": directory_bytes,
        "estimated_xattr_bytes": xattr_bytes,
        "estimated_xattr_block_bytes": xattr_block_bytes,
        "estimated_symlink_bytes": symlink_bytes,
        "estimated_filesystem_reserve_bytes": reserve,
        "capacity_status": "estimate",
        "rehearsal_required": True,
    }


def _option_integer(options, key, default):
    for index, item in enumerate(options):
        if item == key and index + 1 < len(options):
            value = options[index + 1]
            match = re.fullmatch(r"(?:size=)?([0-9]+)", value)
            if match:
                return int(match[1])
        if key.endswith("="):
            for part in item.split(","):
                match = re.fullmatch(re.escape(key) + r"([0-9]+)", part)
                if match:
                    return int(match[1])
    return default


def _option_group_integer(options, group, key, default):
    try:
        value = options[options.index(group) + 1]
    except (ValueError, IndexError):
        return default
    match = re.search(rf"(?:^|,){re.escape(key)}=([0-9]+)(?:,|$)", value)
    return int(match[1]) if match else default


def _round_up(value, block_size):
    return (value + block_size - 1) // block_size * block_size


def _scratch_mount(path):
    output = capture("findmnt", "--noheadings", "--raw", "--target", path,
                     "--output", "SOURCE,FSTYPE,OPTIONS")
    fields = output.split(None, 2)
    require(len(fields) == 3, f"cannot identify the mounted filesystem for scratch path {path}")
    return fields


def _scratch_is_independent(mount, target_disks):
    from donors import leaf_disks

    source, filesystem, _ = mount
    if filesystem in {"nfs", "nfs4", "cifs"}:
        return True
    device = Path(source)
    require(device.exists() and stat.S_ISBLK(device.stat().st_mode),
            f"scratch filesystem {filesystem} has no independently verifiable block device")
    require(target_disks, "selected target devices are required to qualify independent scratch")
    donor_leaves = leaf_disks(device)
    target_leaves = set()
    for target in target_disks:
        target_leaves.update(leaf_disks(target))
    return not donor_leaves.intersection(target_leaves)


def sync_filesystem(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        syncfs = ctypes.CDLL(None, use_errno=True).syncfs
        syncfs.argtypes = [ctypes.c_int]
        syncfs.restype = ctypes.c_int
        if syncfs(fd) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), os.fspath(directory))
    finally:
        os.close(fd)


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _prepare_capacity_scratch(parent, transaction, *, owner_uid=0):
    parent = Path(parent).resolve(strict=True)
    parent_stat = parent.stat()
    require(stat.S_ISDIR(parent_stat.st_mode) and parent_stat.st_uid == owner_uid
            and stat.S_IMODE(parent_stat.st_mode) & 0o022 == 0,
            f"capacity scratch parent {parent} must be owned by UID {owner_uid} and not group/world-writable")
    scratch = parent / f".repart-capacity-{transaction}"
    created = False
    try:
        scratch.mkdir(mode=0o700)
        created = True
    except FileExistsError:
        pass
    metadata = scratch.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == owner_uid
            and stat.S_IMODE(metadata.st_mode) == 0o700,
            f"capacity scratch path {scratch} is not a private directory owned by UID {owner_uid}")
    if created:
        _sync_directory(parent)
    return scratch


class CapacityScratchRecoveryError(RuntimeError):
    """A durable source scratch receipt needs recovery before another path can run."""


def _capacity_scratch_owner_path(parent, transaction):
    return Path(parent) / f".repart-capacity-{transaction}.owner"


def _source_capacity_scratch(parent, transaction, owner):
    parent = Path(parent).resolve(strict=True)
    marker = _capacity_scratch_owner_path(parent, transaction)
    scratch = parent / f".repart-capacity-{transaction}"
    data = json.dumps(owner, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    try:
        marker_metadata = marker.lstat()
    except FileNotFoundError:
        require(not scratch.exists() and not scratch.is_symlink(),
                f"source capacity scratch path {scratch} already exists without its transaction receipt")
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(data)
            while view:
                written = os.write(descriptor, view)
                require(written > 0, f"short source capacity receipt write to {marker}")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        _sync_directory(parent)
    else:
        require(stat.S_ISREG(marker_metadata.st_mode) and marker_metadata.st_uid == 0
                and stat.S_IMODE(marker_metadata.st_mode) == 0o600
                and marker.read_bytes() == data,
                f"source capacity receipt {marker} does not match this transaction")
    return _prepare_capacity_scratch(parent, transaction)


def cleanup_source_capacity_scratch(parent, transaction, number, owner):
    """Remove only the transaction-owned rehearsal image recorded on a source filesystem."""
    parent = Path(parent).resolve(strict=True)
    marker = _capacity_scratch_owner_path(parent, transaction)
    scratch = parent / f".repart-capacity-{transaction}"
    try:
        marker_metadata = marker.lstat()
    except FileNotFoundError:
        require(not scratch.exists() and not scratch.is_symlink(),
                f"source capacity scratch path {scratch} has no durable ownership receipt")
        return

    expected = json.dumps(owner, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    require(stat.S_ISREG(marker_metadata.st_mode) and marker_metadata.st_uid == 0
            and stat.S_IMODE(marker_metadata.st_mode) == 0o600
            and marker.read_bytes() == expected,
            f"source capacity receipt {marker} is invalid; preserve it for recovery inspection")
    try:
        scratch_metadata = scratch.lstat()
    except FileNotFoundError:
        marker.unlink()
        _sync_directory(parent)
        return
    require(stat.S_ISDIR(scratch_metadata.st_mode) and scratch_metadata.st_uid == 0
            and stat.S_IMODE(scratch_metadata.st_mode) == 0o700,
            f"source capacity scratch path {scratch} is not a private root-owned directory")
    _clean_capacity_rehearsal_work(scratch, transaction, number)
    require(not any(scratch.iterdir()),
            f"source capacity scratch path {scratch} contains unrecognized data; preserve it for inspection")
    scratch.rmdir()
    _sync_directory(parent)
    marker.unlink()
    _sync_directory(parent)


def _remove_empty_capacity_scratch(scratch):
    try:
        scratch.rmdir()
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST}:
            return
        raise
    _sync_directory(scratch.parent)


def _clean_capacity_rehearsal_work(root, transaction, number, *, owner_uid=0):
    prefix = f".repart-capacity-{transaction}-{number}-"
    removed = False
    for stale in root.iterdir():
        if not stale.name.startswith(prefix):
            continue
        stale_stat = stale.lstat()
        require(stat.S_ISDIR(stale_stat.st_mode) and stale_stat.st_uid == owner_uid
                and stat.S_IMODE(stale_stat.st_mode) == 0o700,
                f"stale capacity rehearsal path {stale} is not tool-owned scratch")
        for child in stale.iterdir():
            child_stat = child.lstat()
            require(child.name == "target.img" and stat.S_ISREG(child_stat.st_mode)
                    and child_stat.st_uid == owner_uid and stat.S_IMODE(child_stat.st_mode) == 0o600,
                    f"stale capacity rehearsal contains an unexpected path at {child}")
            require(not capture("losetup", "--associated", child),
                    f"stale capacity rehearsal image is still attached to a loop device: {child}")
            child.unlink()
        _sync_directory(stale)
        stale.rmdir()
        removed = True
    if removed:
        _sync_directory(root)


def _remove_capacity_trial(work, image, loop, scratch_filesystem):
    network_scratch = scratch_filesystem in {"nfs", "nfs4", "cifs"}
    deadline = time.monotonic() + 5
    if loop is not None:
        run("losetup", "--detach", loop)
        if network_scratch:
            while capture("losetup", "--associated", image):
                require(time.monotonic() < deadline,
                        f"rehearsal loop {loop} is still closing; scratch image retained at {image}")
                time.sleep(0.1)
    if image.exists():
        image.unlink()

    # NFS can defer removal while a detached loop's file reference is closing.
    while True:
        try:
            work.rmdir()
            break
        except OSError as exc:
            if not network_scratch or exc.errno != errno.ENOTEMPTY or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)
    _sync_directory(work.parent)


def _restore_space_lower_bound(entry):
    capacity = entry.get("capacity", {})
    if not isinstance(capacity, dict):
        capacity = {}
    if "estimated_data_bytes" in capacity:
        data = capacity["estimated_data_bytes"]
        require(type(data) is int and data >= 0,
                "sealed archive contains an invalid estimated data size")
    else:
        data = entry.get("allocated_bytes", 0)
        if entry.get("filesystem_type") == "vfat":
            data = entry.get("logical_bytes", data)
    components = (
        "estimated_inode_bytes",
        "estimated_directory_bytes",
        "estimated_xattr_bytes",
        "estimated_xattr_block_bytes",
        "estimated_symlink_bytes",
    )
    values = [capacity.get(name, 0) for name in components]
    require(all(type(value) is int and value >= 0 for value in values),
            "sealed archive contains invalid filesystem metadata estimates")
    metadata = sum(values)
    if not any(name in capacity for name in components):
        archive_estimate = entry.get("archive_estimate_bytes", 0)
        require(type(archive_estimate) is int and archive_estimate >= 0,
                "sealed archive contains an invalid archive size estimate")
        metadata = max(0, archive_estimate - data)
    require(type(data) is int and data >= 0 and type(metadata) is int and metadata >= 0,
            "sealed archive lacks a valid restore-space measurement")
    return data + metadata


def _restore_space_preflight(entry):
    capacity = entry.get("capacity", {})
    required = _restore_space_lower_bound(entry)
    if isinstance(capacity, dict):
        reserve = capacity.get(
            "estimated_filesystem_reserve_bytes",
            capacity.get("filesystem_reserve_bytes", 0),
        )
    else:
        reserve = 0
    require(type(reserve) is int and reserve >= 0,
            "sealed archive contains an invalid filesystem-space reserve")
    legacy_required = capacity.get("destination_required_bytes", 0) if isinstance(capacity, dict) else 0
    require(type(legacy_required) is int and legacy_required >= 0,
            "sealed archive contains an invalid legacy capacity estimate")
    return max(required + reserve, legacy_required)


def _scratch_required_bytes(entry, filesystem):
    required = _restore_space_preflight(entry)
    if filesystem not in {"vfat", "msdos"}:
        return required
    capacity_record = entry.get("capacity", {})
    capacity = capacity_record.get("destination_bytes") if isinstance(capacity_record, dict) else None
    require(type(capacity) is int and capacity > 0,
            f"{filesystem} scratch needs the exact target image size")
    return max(required, capacity)


def _source_partition_number(node):
    name = Path(node).resolve(strict=True).name
    path = Path("/sys/class/block", name, "partition")
    require(path.is_file(), f"source scratch candidate {node} is not a direct partition")
    value = path.read_text().strip()
    require(re.fullmatch(r"[1-9][0-9]*", value),
            f"source scratch candidate {node} has an invalid partition number")
    return int(value)


def _open_source_scratch_candidate(candidate, target_disks, target_leaves, required, capacity,
                                   transaction, number, owner, record_source_scratch):
    require(isinstance(candidate, dict) and
            set(candidate) == {"number", "node", "filesystem", "entry", "verified_archive"},
            "source scratch candidate does not match the sealed-plan record")
    candidate_number = candidate["number"]
    filesystem = candidate["filesystem"]
    entry = candidate["entry"]
    proof = candidate["verified_archive"]
    require(isinstance(candidate_number, str) and re.fullmatch(r"[0-9]+", candidate_number)
            and isinstance(filesystem, dict) and "lv" not in filesystem
            and filesystem.get("type") in {"xfs", "ext4", "vfat"}
            and isinstance(entry, dict) and entry.get("filesystem_type") == filesystem["type"]
            and isinstance(proof, VerifiedArchive) and proof.matches(candidate_number, entry),
            "source scratch candidate is not covered by a verified archive generation")
    mountpoint = filesystem.get("mountpoint")
    require(mountpoint is None or isinstance(mountpoint, str)
            and mountpoint not in {"/boot", "/efi", "/boot/efi"}
            and not mountpoint.startswith(("/boot/", "/efi/")),
            "source scratch candidate is an active boot filesystem")
    kind, _, _ = source_identity(filesystem)
    if kind == "vfat":
        require(type(capacity) is int and capacity > 0,
                "FAT source scratch needs an exact target capacity")
        require(capacity <= 0xFFFFFFFF,
                "FAT source scratch cannot store a rehearsal image larger than 4 GiB")
        required = max(required, capacity)
    node = Path(candidate["node"])
    require(stat.S_ISBLK(node.stat().st_mode), f"source scratch candidate {node} is not a block device")
    member = filesystem.get("member")
    partition = filesystem.get("partition")
    require(type(member) is int and 0 <= member < len(target_disks)
            and type(partition) is int and partition > 0,
            "source scratch candidate has no planned member and partition")
    require(_source_partition_number(node) == partition,
            "source scratch candidate does not match its sealed-plan partition number")
    from donors import leaf_disks

    planned_leaves = leaf_disks(target_disks[member])
    candidate_leaves = leaf_disks(node)
    require(candidate_leaves == planned_leaves,
            "source scratch candidate does not match its sealed-plan partition")
    require_block_device_offline(node)
    require(candidate_leaves <= target_leaves,
            f"source scratch candidate {node} is outside the approved target disks")
    verify_identity(node, filesystem)
    mount_options = "rw,noatime,nodev,nosuid,noexec"
    if kind == "vfat":
        mount_options += ",uid=0,gid=0,fmask=0177,dmask=0077"

    stack = contextlib.ExitStack()
    scratch = None
    registered = False
    try:
        root = stack.enter_context(mounted(node, kind, mount_options))
        record_source_scratch(owner)
        registered = True
        scratch = _source_capacity_scratch(root, transaction, owner)
        _clean_capacity_rehearsal_work(scratch, transaction, number)
        space = os.statvfs(scratch)
        available = space.f_bavail * space.f_frsize
        require(available >= required,
                f"source scratch filesystem {node} has {available} free bytes after stale rehearsal cleanup, "
                f"but at least {required} are required")
        return stack, scratch
    except BaseException as exc:
        try:
            if registered:
                cleanup_source_capacity_scratch(root, transaction, number, owner)
            stack.close()
            if registered:
                record_source_scratch(None)
        except BaseException as cleanup_error:
            raise CapacityScratchRecoveryError(
                f"source capacity scratch for filesystem {number} needs recovery: {cleanup_error}"
            ) from exc
        raise


@contextlib.contextmanager
def capacity_rehearsal_scratch(store, entry, target_disks, transaction, number, source_candidates=(), *,
                               source_scratch_owner=None, record_source_scratch=None,
                               remote_scratch=None, approved_rehearsal_numbers=None):
    """Select private transaction scratch outside the sealed archive namespace."""
    require(isinstance(transaction, str) and re.fullmatch(r"[a-f0-9]{32}", transaction),
            "capacity rehearsal requires a transaction ID")
    require(isinstance(number, str) and re.fullmatch(r"[0-9]+", number),
            "capacity rehearsal requires a filesystem number")
    if approved_rehearsal_numbers is None:
        approved_rehearsal_numbers = (number,)
    else:
        require(isinstance(approved_rehearsal_numbers, (list, tuple))
                and all(isinstance(item, str) and re.fullmatch(r"[0-9]+", item)
                        for item in approved_rehearsal_numbers)
                and len(set(approved_rehearsal_numbers)) == len(approved_rehearsal_numbers)
                and number in approved_rehearsal_numbers,
                "approved capacity rehearsal numbers are invalid")
    require(isinstance(source_candidates, (list, tuple)), "source scratch candidates must be a list")
    require(source_scratch_owner is None or callable(source_scratch_owner),
            "source scratch owner must be callable")
    require(record_source_scratch is None or callable(record_source_scratch),
            "source scratch recorder must be callable")
    required = _restore_space_preflight(entry)
    reasons = []
    remote_trial = None
    if remote_scratch is not None:
        parent = Path(remote_scratch)
        try:
            require(parent.is_absolute() and not parent.is_symlink() and parent.is_dir(),
                    "configured NFS capacity scratch is not a mounted directory")
            source, scratch_filesystem, options = _scratch_mount(parent)
            require(scratch_filesystem in {"nfs", "nfs4"} and "rw" in options.split(","),
                    f"configured capacity scratch {source} is not writable NFSv4")
            parent_stat = parent.stat()
            require(stat.S_ISDIR(parent_stat.st_mode) and stat.S_IMODE(parent_stat.st_mode) & 0o022 == 0,
                    f"configured NFS capacity scratch {source} is group- or world-writable")
            owner_uid = parent_stat.st_uid
            remote_trial = _prepare_capacity_scratch(parent, transaction, owner_uid=owner_uid)
            for approved_number in approved_rehearsal_numbers:
                _clean_capacity_rehearsal_work(
                    remote_trial, transaction, approved_number, owner_uid=owner_uid,
                )
            require(not any(remote_trial.iterdir()),
                    f"configured NFS capacity scratch {remote_trial} contains unrecognized data")
            available = os.statvfs(remote_trial).f_bavail * os.statvfs(remote_trial).f_frsize
            needed = _scratch_required_bytes(entry, scratch_filesystem)
            if available < needed:
                _remove_empty_capacity_scratch(remote_trial)
                remote_trial = None
                reasons.append(f"configured NFS capacity scratch has {available} free bytes")
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            if remote_trial is not None:
                _remove_empty_capacity_scratch(remote_trial)
                remote_trial = None
            reasons.append(f"configured NFS capacity scratch is unavailable: {exc}")
    if remote_trial is not None:
        try:
            yield remote_trial
        finally:
            _remove_empty_capacity_scratch(remote_trial)
        return

    donor_scratch = None
    directory = getattr(store, "directory", None)
    if isinstance(directory, Path) and not getattr(store, "read_only", False):
        try:
            transaction_path = directory
            metadata = transaction_path.lstat()
            if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0
                    or stat.S_IMODE(metadata.st_mode) & 0o022):
                reasons.append("the transaction directory is not root-owned and protected from untrusted writes")
            else:
                parent = transaction_path.parent.resolve(strict=True)
                mount = _scratch_mount(parent)
                source, scratch_filesystem, options = mount
                capacity_record = entry.get("capacity", {})
                target_capacity = (capacity_record.get("destination_bytes")
                                   if isinstance(capacity_record, dict) else None)
                if (scratch_filesystem in {"vfat", "msdos"} and type(target_capacity) is int
                        and target_capacity > 0xFFFFFFFF):
                    reasons.append("the FAT donor cannot store a scratch image larger than 4 GiB")
                elif "rw" not in options.split(","):
                    reasons.append(f"scratch filesystem {source} is mounted read-only")
                elif not _scratch_is_independent(mount, target_disks):
                    reasons.append("the mounted donor shares physical storage with a selected target")
                else:
                    donor_scratch = _prepare_capacity_scratch(parent, transaction)
                    _clean_capacity_rehearsal_work(donor_scratch, transaction, number)
                    space = os.statvfs(donor_scratch)
                    available = space.f_bavail * space.f_frsize
                    try:
                        donor_required = _scratch_required_bytes(entry, scratch_filesystem)
                    except ValueError as exc:
                        _remove_empty_capacity_scratch(donor_scratch)
                        donor_scratch = None
                        reasons.append(f"donor scratch is unavailable: {exc}")
                        donor_required = None
                    if donor_required is not None and available < donor_required:
                        _remove_empty_capacity_scratch(donor_scratch)
                        donor_scratch = None
                        reasons.append(f"the independent donor has {available} free bytes")
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            if donor_scratch is not None:
                _remove_empty_capacity_scratch(donor_scratch)
                donor_scratch = None
            reasons.append(f"donor scratch is unavailable: {exc}")
    elif directory is not None:
        reasons.append("the archive store is remote or read-only")
    else:
        reasons.append("the archive store has no writable local directory")
    if donor_scratch is not None:
        try:
            yield donor_scratch
        finally:
            _remove_empty_capacity_scratch(donor_scratch)
        return

    source_scratch = None
    source_stack = None
    source_owner = None
    if source_candidates:
        from donors import leaf_disks

        target_leaves = set()
        try:
            for target in target_disks:
                target_leaves.update(leaf_disks(target))
            require(target_leaves, "selected target disks are required to qualify source scratch")
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            reasons.append(f"selected target disks could not be verified for source scratch: {exc}")
        else:
            capacity_record = entry.get("capacity", {})
            target_capacity = (capacity_record.get("destination_bytes")
                               if isinstance(capacity_record, dict) else 0)
            for candidate in source_candidates:
                if source_scratch_owner is None or record_source_scratch is None:
                    reasons.append("source scratch has no durable transaction journal")
                    break
                try:
                    owner = source_scratch_owner(candidate, number)
                    source_stack, candidate_scratch = _open_source_scratch_candidate(
                        candidate, target_disks, target_leaves, required, target_capacity,
                        transaction, number, owner, record_source_scratch,
                    )
                except CapacityScratchRecoveryError:
                    raise
                except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
                    reasons.append(f"source scratch candidate is unavailable: {exc}")
                    continue
                source_scratch = candidate_scratch
                source_owner = owner
                break
    if source_scratch is not None:
        try:
            yield source_scratch
        finally:
            try:
                cleanup_source_capacity_scratch(
                    source_scratch.parent, transaction, number, source_owner,
                )
                source_stack.close()
                record_source_scratch(None)
            except BaseException as exc:
                raise CapacityScratchRecoveryError(
                    f"source capacity scratch for filesystem {number} needs recovery: {exc}"
                ) from exc
        return

    run_directory = Path("/run")
    run_scratch = None
    try:
        _, filesystem, options = _scratch_mount(run_directory)
        require(filesystem == "tmpfs" and "rw" in options.split(","),
                "/run is not a writable tmpfs")
        run_scratch = _prepare_capacity_scratch(run_directory, transaction)
        _clean_capacity_rehearsal_work(run_scratch, transaction, number)
        space = os.statvfs(run_scratch)
        available = space.f_bavail * space.f_frsize
        require(available >= required,
                f"/run tmpfs has {available} free bytes, but at least {required} are required")
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        if run_scratch is not None:
            _remove_empty_capacity_scratch(run_scratch)
            run_scratch = None
        reasons.append(f"/run scratch is unavailable: {exc}")
    if run_scratch is not None:
        try:
            yield run_scratch
        finally:
            _remove_empty_capacity_scratch(run_scratch)
        return
    raise ValueError(
        f"exact restore rehearsal needs at least {required} bytes of pre-destructive writable scratch; "
        + "; ".join(reasons)
        + "; provide the required free space on a separate writable donor filesystem, a backed-up selected source filesystem, or /run tmpfs before reconstruction"
    )


def qualify_restore_capacity(store, number, filesystem, entry, capacity, scratch_directory, *, transaction,
                             verified_archive=None, scratch_owner_uid=0):
    """Restore the sealed archive on an exact-size image in caller-qualified scratch."""
    require(type(capacity) is int and capacity > 0, "destination capacity must be positive bytes")
    require(isinstance(transaction, str) and re.fullmatch(r"[a-f0-9]{32}", transaction),
            "capacity rehearsal requires a transaction ID")
    kind, _, _ = source_identity(filesystem)
    require(kind in {"xfs", "ext4", "vfat"},
            "exact capacity rehearsal supports logical XFS, ext4, and FAT restores")
    require(isinstance(entry, dict) and entry.get("filesystem_type") == kind,
            "sealed archive type differs from the planned filesystem")
    if "capacity" in entry:
        planned = entry["capacity"].get("destination_bytes")
        require(planned == capacity, "rehearsal capacity differs from the archived target capacity")
    owns_verified_archive = verified_archive is None
    if verified_archive is not None:
        require(isinstance(verified_archive, VerifiedArchive)
                and verified_archive.matches(number, entry),
                f"capacity rehearsal for filesystem {number} lacks its matching verified archive")

    root = Path(scratch_directory)
    require(root.is_absolute() and not root.is_symlink() and root.is_dir(),
            "capacity rehearsal needs an existing independent scratch directory")
    root = root.resolve(strict=True)
    root_stat = root.stat()
    require(stat.S_ISDIR(root_stat.st_mode) and root_stat.st_uid == scratch_owner_uid
            and stat.S_IMODE(root_stat.st_mode) & 0o022 == 0,
            f"capacity rehearsal scratch must be owned by UID {scratch_owner_uid} and not writable by others")
    prefix = f".repart-capacity-{transaction}-{number}-"
    _clean_capacity_rehearsal_work(root, transaction, str(number), owner_uid=scratch_owner_uid)
    _, scratch_filesystem, _ = _scratch_mount(root)
    dense_fat_scratch = scratch_filesystem in {"vfat", "msdos"}
    if dense_fat_scratch:
        require(capacity <= 0xFFFFFFFF,
                f"{scratch_filesystem} scratch cannot store a rehearsal image larger than 4 GiB")
        available = os.statvfs(root).f_bavail * os.statvfs(root).f_frsize
        require(available >= capacity,
                f"{scratch_filesystem} scratch has {available} free bytes, but the exact target image "
                f"requires {capacity} bytes")

    work = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
    os.chmod(work, 0o700)
    image = work / "target.img"
    loop = None
    failed = False
    try:
        if owns_verified_archive:
            verified_archive = verify_archive(store, str(number), entry)
        require(isinstance(verified_archive, VerifiedArchive)
                and verified_archive.matches(number, entry),
                f"capacity rehearsal for filesystem {number} lacks its matching verified archive")
        fd = os.open(image, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                os.ftruncate(fd, capacity)
                os.fsync(fd)
            except OSError as exc:
                raise ValueError(
                    f"{scratch_filesystem} scratch cannot create the exact {capacity}-byte "
                    f"restore-capacity image: {exc}"
                ) from exc
        finally:
            os.close(fd)
        allocated_after_truncate = image.stat().st_blocks * 512
        image_sparse = allocated_after_truncate < capacity
        restore_lower_bound = _restore_space_lower_bound(entry)
        available = os.statvfs(root).f_bavail * os.statvfs(root).f_frsize
        require(not image_sparse or available >= restore_lower_bound,
                f"sparse {scratch_filesystem} rehearsal image has {available} free bytes after "
                f"allocating {allocated_after_truncate} of {capacity} image bytes, but the restored "
                f"archive needs at least {restore_lower_bound} bytes; free more pre-destructive scratch space")
        try:
            loop = capture("losetup", "--find", "--show", image)
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError(
                "exact restore-capacity rehearsal requires working losetup and kernel loop-device support"
            ) from exc
        options = entry.get("options")
        require(isinstance(options, list) and all(isinstance(item, str) for item in options),
                f"filesystem recreation options for partition {number} are invalid")
        try:
            make_filesystem(loop, filesystem, options)
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError(
                f"pre-destructive exact restore rehearsal could not format the {capacity}-byte "
                f"{kind} image for filesystem {number}; {scratch_filesystem} scratch had "
                f"{available} free bytes before formatting: {exc}"
            ) from exc
        verify_identity(loop, filesystem)
        allocated_after_format = image.stat().st_blocks * 512
        format_overhead = max(0, allocated_after_format - allocated_after_truncate)
        space = os.statvfs(root)
        available = space.f_bavail * space.f_frsize
        image_sparse = allocated_after_format < capacity
        require(not image_sparse or available >= restore_lower_bound,
                f"exact restore rehearsal scratch at {root} has {available} free bytes after "
                f"allocating {allocated_after_format} of {capacity} image bytes, including "
                f"{format_overhead} format bytes; the restored archive requires at least "
                f"{restore_lower_bound} bytes; free more pre-destructive scratch space")
        try:
            restore_fs(store, str(number), loop, filesystem, entry,
                       verified_archive=verified_archive, preformatted=True)
        except (OSError, subprocess.CalledProcessError, ValueError) as exc:
            raise ValueError(
                f"pre-destructive exact restore rehearsal failed for filesystem {number}: {exc}"
            ) from exc
        return {
            "capacity_status": "verified",
            "destination_bytes": capacity,
            "archive_sha256": entry["sha256"],
            "filesystem_type": kind,
            "format_overhead_bytes": format_overhead,
            "restore_space_lower_bound_bytes": restore_lower_bound,
            "scratch_image_allocated_bytes": allocated_after_format,
            "scratch_image_sparse": image_sparse,
        }
    except BaseException:
        failed = True
        raise
    finally:
        try:
            _remove_capacity_trial(work, image, loop, scratch_filesystem)
        except (OSError, subprocess.CalledProcessError, ValueError) as cleanup_error:
            if not failed:
                raise
            print(f"repart: could not remove rehearsal scratch {work}: {cleanup_error}",
                  file=sys.stderr, flush=True)
        finally:
            if owns_verified_archive and verified_archive is not None:
                verified_archive.close()


def make_filesystem(node, filesystem, options, dry_run=False):
    kind, serial, label = source_identity(filesystem)
    reserved_blocks = None
    if kind == "xfs":
        command = ["mkfs.xfs", "-q", "-f", "-m", f"uuid={serial}", "-L", label]
        if dry_run:
            command.append("-N")
        command.extend((*options, node))
    elif kind == "ext4":
        format_options, reserved_blocks = _split_ext4_reserved_blocks(options)
        command = ["mke2fs", "-q", "-F", "-t", "ext4", "-U", serial,
                   "-L", label]
        if dry_run:
            command.append("-n")
        command.extend((*format_options, node))
    else:
        command = ["mkfs.fat", "-i", serial.replace("-", "")]
        if label:
            command.extend(("-n", label))
        command.extend((*options, node))
    run(*command)
    if kind == "vfat" and not dry_run and label:
        run("fatlabel", node, label)
    if kind == "ext4" and reserved_blocks is not None and not dry_run:
        run("tune2fs", "-r", str(reserved_blocks), node)


def verify_identity(node, filesystem):
    kind, serial, label = source_identity(filesystem)
    actual = capture("blkid", "-p", "-o", "export", node)
    values = dict(line.split("=", 1) for line in actual.splitlines())
    actual_type = values.get("TYPE")
    require(actual_type == kind, f"restored filesystem type is {actual_type!r}, expected {kind}")
    if kind == "vfat":
        require(values.get("UUID", "").lower() == serial,
                "restored FAT volume serial differs from the source")
    else:
        require(values.get("UUID", "").lower() == serial,
                "restored filesystem UUID differs from the source")
    actual_label = values.get("LABEL", "")
    require(actual_label == label, "restored filesystem label differs from the source")


def verify_restored_filesystem(node, filesystem, entry, *, efi_checkpoint=False,
                              root_growth_guard=False, store=None, number=None):
    """Revalidate a durable restore checkpoint against its sealed filesystem state."""
    require(isinstance(filesystem, dict) and isinstance(entry, dict)
            and entry.get("archive_version") == ARCHIVE_VERSION,
            "completed filesystem checkpoint has invalid sealed metadata")
    if filesystem.get("type") == "crypto_LUKS":
        serial, version, device_bytes = validate_luks_filesystem(filesystem)
        luks_uuid = entry.get("luks_uuid")
        require(entry.get("filesystem_type") == "crypto_LUKS"
                and entry.get("archive_format") == "luks-raw"
                and isinstance(luks_uuid, str) and luks_uuid.lower() == serial
                and type(entry.get("luks_version")) is int and entry["luks_version"] == version
                and type(entry.get("device_bytes")) is int and entry["device_bytes"] == device_bytes
                and type(entry.get("archive_bytes")) is int and entry["archive_bytes"] == device_bytes,
                "completed LUKS checkpoint does not match the planned device")
        expected_sha256 = entry.get("sha256")
        require(isinstance(expected_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", expected_sha256),
                "completed LUKS checkpoint has an invalid sealed checksum")
        require_block_device_offline(node)
        luks_block_identity(node, filesystem, capacity=device_bytes)
        with Path(node).open("rb", buffering=0) as source:
            actual_sha256, actual_bytes = hash_stream(source)
        require(actual_bytes == device_bytes and actual_sha256 == expected_sha256,
                "completed LUKS checkpoint differs from the sealed raw archive")
        return

    kind, _, _ = source_identity(filesystem)
    if filesystem.get("preserve_inode_identity"):
        size = inode_identity_size(node, filesystem)
        expected_sha256 = entry.get("sha256")
        require(entry.get("filesystem_type") == kind
                and entry.get("archive_format") == "fs-raw"
                and entry.get("filesystem_uuid") == filesystem["uuid"]
                and entry.get("archive_bytes") == size
                and isinstance(expected_sha256, str)
                and re.fullmatch(r"[a-f0-9]{64}", expected_sha256),
                "completed byte-exact filesystem checkpoint does not match the sealed archive")
        verify_identity(node, filesystem)
        source_check(node, kind)
        with Path(node).open("rb", buffering=0) as source:
            actual_sha256, actual_bytes = hash_stream(source)
        require(actual_bytes == size and actual_sha256 == expected_sha256,
                "completed byte-exact filesystem checkpoint differs from the sealed archive")
        return

    expected_format = "xfsdump" if kind == "xfs" else "tar-pax"
    tree_sha256 = entry.get("tree_sha256")
    guard_receipt = entry.get("root_growth_guard")
    require(guard_receipt is None or root_growth_guard,
            "sealed root growth guard receipt is not authorized for this filesystem")
    if guard_receipt is not None:
        validate_root_growth_guard_receipt(guard_receipt)
        require(kind in {"xfs", "ext4"} and filesystem.get("mountpoint") == "/",
                "sealed root growth guard receipt does not belong to a Linux root filesystem")
    checkpoint_sha256 = entry.get("efi_checkpoint_tree_sha256")
    require(checkpoint_sha256 is None or (efi_checkpoint and kind == "vfat"
            and isinstance(checkpoint_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", checkpoint_sha256)),
            "completed EFI checkpoint tree does not match the approved FAT handoff")
    tree_digest_version = _tree_digest_version(entry)
    flag_version = inode_flag_metadata_version(kind, entry, tree_digest_version)
    require(kind in {"xfs", "ext4", "vfat"}
            and entry.get("filesystem_type") == kind
            and entry.get("archive_format") == expected_format
            and isinstance(tree_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", tree_sha256)
            and (not flag_version or kind in {"xfs", "ext4"}),
            "completed filesystem checkpoint has invalid sealed metadata")

    require_block_device_offline(node)
    verify_identity(node, filesystem)
    source_check(node, kind, allow_dirty_fat=checkpoint_sha256 is not None)
    if kind == "xfs":
        mount_options = "ro,norecovery,noatime,nodev,nosuid,noexec"
    elif kind == "ext4":
        mount_options = "ro,noload,noatime,nodev,nosuid,noexec"
    else:
        mount_options = "ro,noatime,nodev,nosuid,noexec," + vfat_mount_options(filesystem)
    with mounted(node, kind, mount_options) as root:
        restored = measured_tree(root, kind, filesystem.get("mount_options"),
                                  include_inode_flags=bool(flag_version),
                                  tree_digest_version=tree_digest_version,
                                  efi_checkpoint=checkpoint_sha256 is not None,
                                  root_growth_guard_receipt=guard_receipt)
        observed = (restored["efi_checkpoint_tree_sha256"] if checkpoint_sha256 is not None
                    else restored["tree_sha256"])
        require(observed == (checkpoint_sha256 or tree_sha256),
                f"completed filesystem checkpoint differs from the sealed tree on {node}")
        timestamps = entry.get("timestamps")
        if kind in {"xfs", "ext4"} and timestamps is not None:
            require(store is not None and number is not None,
                    f"{kind} checkpoint timestamp verification needs its sealed donor archive")
            verify_restored_timestamp_metadata(
                store, number, root, timestamps, filesystem_type=kind,
            )
    verify_identity(node, filesystem)
    return restored


def block_device_size(node):
    path = Path(node)
    require(stat.S_ISBLK(path.stat().st_mode), f"{path} is not a block device")
    return int(capture("blockdev", "--getsize64", path))


def require_block_device_offline(node):
    path = Path(node)
    metadata = path.stat()
    require(stat.S_ISBLK(metadata.st_mode), f"{path} is not a block device")
    device = f"{os.major(metadata.st_rdev)}:{os.minor(metadata.st_rdev)}"
    mounts = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    require(device not in mounts, f"raw archive device {path} is mounted")
    holders = Path("/sys/class/block", path.name, "holders")
    require(holders.is_dir() and not any(holders.iterdir()),
            f"raw archive device {path} has an active block holder")
    with Path("/proc/swaps").open() as swaps:
        active_swap = {Path(line.split()[0]).resolve() for line in list(swaps)[1:]}
    require(path.resolve() not in active_swap, f"raw archive device {path} is active swap")


def validate_luks_filesystem(filesystem):
    require(isinstance(filesystem, dict) and filesystem.get("type") == "crypto_LUKS",
            "raw reconstruction requires a crypto_LUKS partition")
    serial = filesystem.get("uuid")
    version = filesystem.get("version")
    device_bytes = filesystem.get("device_bytes")
    mapping = filesystem.get("mapping")
    mountpoint = mapping.get("mountpoint") if isinstance(mapping, dict) else None
    canonical_mountpoint = (isinstance(mountpoint, str) and Path(mountpoint).is_absolute()
                           and str(Path(mountpoint)) == mountpoint and ".." not in Path(mountpoint).parts)
    boot_mount = isinstance(mountpoint, str) and (
        mountpoint in {"/boot", "/efi"} or mountpoint.startswith(("/boot/", "/efi/")))
    mapping_uuid_valid = (isinstance(mapping, dict) and isinstance(mapping.get("uuid"), str)
                          and (re.fullmatch(r"[a-fA-F0-9]{4}-[a-fA-F0-9]{4}", mapping["uuid"])
                               if mapping.get("type") == "vfat" else CANONICAL_UUID.fullmatch(mapping["uuid"])))
    require(isinstance(serial, str) and CANONICAL_UUID.fullmatch(serial), "LUKS UUID is invalid")
    require(isinstance(version, str) and version in {"1", "2"},
            "only LUKS1 and LUKS2 partitions are supported")
    require(type(device_bytes) is int and device_bytes > 0, "planned LUKS device size is invalid")
    require(isinstance(mapping, dict) and set(mapping) == {"type", "uuid", "mountpoint"}
            and isinstance(mapping.get("type"), str) and mapping["type"] in {"xfs", "ext4", "vfat"}
            and mapping_uuid_valid
            and canonical_mountpoint
            and mountpoint != "/" and not boot_mount and "\x00" not in mountpoint,
            "LUKS relocation requires one directly mapped data filesystem outside root and boot mountpoints")
    return serial.lower(), int(version), device_bytes


def luks_block_identity(node, filesystem, *, capacity=None):
    serial, version, device_bytes = validate_luks_filesystem(filesystem)
    actual_size = block_device_size(node)
    require(actual_size == device_bytes and (capacity is None or capacity == device_bytes),
            "LUKS relocation requires the same planned source and target byte count")
    values = dict(line.split("=", 1) for line in capture("blkid", "-p", "-o", "export", node).splitlines())
    require(values.get("TYPE") == "crypto_LUKS" and values.get("UUID", "").lower() == serial
            and values.get("VERSION") == str(version) and values.get("LABEL") == filesystem.get("label"),
            f"LUKS identity or version changed on {node}")
    with Path(node).open("rb", buffering=0) as source:
        header = source.read(8)
    require(len(header) == 8 and header[:6] == LUKS_MAGIC
            and int.from_bytes(header[6:8], "big") == version,
            f"LUKS header does not match the planned identity on {node}")
    return serial, version, device_bytes


def hash_luks_archive(stream):
    header = stream.read(8)
    require(len(header) == 8 and header[:6] == LUKS_MAGIC,
            "raw archive does not contain a LUKS header")
    version = int.from_bytes(header[6:8], "big")
    require(version in {1, 2}, "raw archive has an unsupported LUKS header version")
    checksum = hashlib.sha256()
    checksum.update(header)
    length = len(header)
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
        length += len(chunk)
    return checksum.hexdigest(), length, version


def _finish_archive_index(store, number, checksum, length, segment_hashes, writer):
    require(writer.size == length and writer.sha256 == checksum
            and bytes(writer.segment_hashes) == segment_hashes,
            f"archive writer accounting differs for filesystem {number}")
    if writer.index_version is None:
        return None
    return _write_segment_index(
        store, f"{number}.segments", checksum, length, segment_hashes,
        version=writer.index_version,
    )


def archive_luks(store, number, node, filesystem, capacity):
    serial, version, device_bytes = validate_luks_filesystem(filesystem)
    require(capacity == device_bytes, "LUKS resize is not supported; source and requested byte counts must match")
    luks_block_identity(node, filesystem, capacity=capacity)
    require_block_device_offline(node)
    name = f"{number}.luks"
    with Path(node).open("rb", buffering=0) as source, store.write_archive(name) as backup:
        archive_sha256, archive_bytes, segment_hashes = _copy_and_hash_segmented(source, backup)
    segment_index = _finish_archive_index(
        store, number, archive_sha256, archive_bytes, segment_hashes, backup
    )
    _verified_object(store, number, name, {
        "archive_format": "luks-raw", "sha256": archive_sha256,
        "archive_bytes": archive_bytes, "luks_version": version,
        "segment_index": segment_index,
    }, f"{number}.segments")
    require(archive_bytes == device_bytes,
            f"donor readback does not match the full LUKS device archive for partition {number}")
    return {
        "archive_version": ARCHIVE_VERSION,
        "filesystem_type": "crypto_LUKS",
        "archive_format": "luks-raw",
        "archive": name,
        "sha256": archive_sha256,
        "archive_bytes": archive_bytes,
        "segment_index": segment_index,
        "device_bytes": device_bytes,
        "luks_uuid": serial,
        "luks_version": version,
    }


def inode_identity_size(node, filesystem):
    size = filesystem.get("device_bytes")
    mountpoint = filesystem.get("mountpoint")
    require(filesystem.get("preserve_inode_identity") is True and filesystem.get("type") in {"ext4", "xfs"}
            and isinstance(mountpoint, str) and mountpoint.startswith("/") and mountpoint not in {"/", "/boot", "/efi"}
            and not mountpoint.startswith(("/boot/", "/efi/")),
            "inode-identity archives require a planned XFS or ext4 data partition")
    require(type(size) is int and size > 0 and block_device_size(node) == size,
            "inode-identity preservation requires the original partition byte count")
    require_block_device_offline(node)
    return size


def archive_with_inode_identity(store, number, node, filesystem, capacity):
    size = inode_identity_size(node, filesystem)
    require(capacity == size, "inode-identity preservation requires a same-size relocation")
    verify_identity(node, filesystem)
    source_check(node, filesystem["type"])
    name = f"{number}.fsraw"
    with Path(node).open("rb", buffering=0) as source, store.write_archive(name) as backup:
        checksum, length, segment_hashes = _copy_and_hash_segmented(source, backup)
    segment_index = _finish_archive_index(
        store, number, checksum, length, segment_hashes, backup
    )
    _verified_object(store, number, name, {
        "archive_format": "fs-raw", "sha256": checksum,
        "archive_bytes": length, "segment_index": segment_index,
    }, f"{number}.segments")
    require(length == size,
            f"donor readback failed for the byte-exact filesystem archive {number}")
    return {"archive_version": ARCHIVE_VERSION, "filesystem_type": filesystem["type"],
            "archive_format": "fs-raw", "archive": name, "sha256": checksum,
            "archive_bytes": length, "segment_index": segment_index,
            "filesystem_uuid": filesystem["uuid"]}


def archive_fs(store, number, node, filesystem, capacity, *, efi_checkpoint=False,
               root_growth_guard=False):
    if filesystem.get("type") == "crypto_LUKS":
        return archive_luks(store, number, node, filesystem, capacity)
    if filesystem.get("preserve_inode_identity"):
        return archive_with_inode_identity(store, number, node, filesystem, capacity)
    kind, _, _ = source_identity(filesystem)
    compression = filesystem.get("archive_compression", "none")
    require(compression == "none" or compression == "zstd" and kind in {"xfs", "ext4"},
            "zstd archive compression requires logical XFS or ext4")
    archive_name = filesystem_archive_name(number, filesystem)
    options = filesystem_features(node, filesystem)
    fat_options = vfat_mount_options(filesystem) if kind == "vfat" else None
    source_check(node, kind, allow_dirty_fat=True)
    mount_options = {
        "xfs": "ro,norecovery,noatime,nodev,nosuid,noexec",
        "ext4": "ro,noload,noatime,nodev,nosuid,noexec",
        "vfat": f"ro,noatime,nodev,nosuid,noexec,{fat_options}",
    }[kind]
    with mounted(node, kind, mount_options) as root:
        guard_receipt = None
        if root_growth_guard:
            require(kind in {"xfs", "ext4"} and filesystem.get("mountpoint") == "/",
                    "the root growth guard receipt requires the selected XFS or ext4 root")
            guard_receipt = capture_root_growth_guard_receipt(root)
        preserves_inode_flags = kind in {"xfs", "ext4"}
        tree_digest_version = (XFS_PROJECT_TREE_DIGEST_VERSION if kind == "xfs"
                               else SPARSE_TREE_DIGEST_VERSION)
        measurement = measured_tree(root, kind, filesystem.get("mount_options"),
                                    include_inode_flags=preserves_inode_flags, probe_integrity_writes=True,
                                    tree_digest_version=tree_digest_version,
                                     efi_checkpoint=efi_checkpoint)
        if kind == "ext4":
            required_inodes = max(16, math.ceil(measurement["unique_inodes"] * 1.10))
            options = ["-N", str(required_inodes), *options]
        sizing = destination_capacity(filesystem, measurement, capacity, options)
        timestamps = None
        if kind in {"xfs", "ext4"}:
            timestamps = write_timestamp_metadata(
                root, store, number, include_project_ids=kind == "xfs",
            )
            timestamps["segment_index"] = _create_segment_index(
                store, timestamps["archive"], f"{number}.times.segments",
                timestamps["sha256"], timestamps["archive_bytes"],
            )
            timestamp_spec = _verified_object(
                store, number, timestamps["archive"], timestamps,
                f"{number}.times.segments",
            )
            timestamp_archive = VerifiedArchive(
                number, {"archive": timestamps["archive"]},
                {timestamps["archive"]: timestamp_spec},
            )
            try:
                verify_timestamp_metadata(
                    timestamp_archive.store_view(store), timestamps, filesystem_type=kind,
                )
            finally:
                timestamp_archive.close()
        if kind == "xfs":
            command = [
                "xfsdump", "-J", "-F", "-l", "0", "-v", "silent",
                "-", root,
            ]
            archive_format = "xfsdump"
        else:
            metadata_flags = [] if kind == "vfat" else [
                "--acls", "--xattrs", "--xattrs-include=*", "--selinux",
                "--xattrs-exclude=trusted.xfs.parent",
            ]
            command = ["tar", *metadata_flags, "--numeric-owner", "--format=pax",
                       "--sparse", "--sparse-version=1.0", "--one-file-system",
                       "-cf", "-", "-C", root, "."]
            archive_format = "tar-pax"
        with store.write_archive(archive_name) as backup, contextlib.ExitStack() as processes:
            archiver = processes.enter_context(subprocess.Popen(command, stdout=subprocess.PIPE))
            stream = archiver.stdout
            if compression == "zstd":
                compressor = processes.enter_context(subprocess.Popen(
                    ["zstd", "-q", "-1", "-T2"], stdin=stream, stdout=subprocess.PIPE))
                stream.close()
                stream = compressor.stdout
            archive_sha256, archive_bytes, segment_hashes = _copy_and_hash_segmented(stream, backup)
            require(archiver.wait() == 0, f"{command[0]} could not archive filesystem {number}")
            if compression == "zstd":
                require(compressor.wait() == 0, f"zstd could not compress filesystem {number}")
        segment_index = _finish_archive_index(
            store, number, archive_sha256, archive_bytes, segment_hashes, backup
        )
        _verified_object(store, number, archive_name, {
            "archive_format": archive_format, "sha256": archive_sha256,
            "archive_bytes": archive_bytes, "segment_index": segment_index,
        }, f"{number}.segments")
    return {
        "archive_version": ARCHIVE_VERSION,
        "filesystem_type": kind,
        "archive_format": archive_format,
        "archive": archive_name,
        "segment_index": segment_index,
        **({"archive_compression": "zstd"} if compression == "zstd" else {}),
        "timestamps": timestamps,
        "sha256": archive_sha256,
        "archive_bytes": archive_bytes,
        "tree_sha256": measurement["tree_sha256"],
        **({"efi_checkpoint_tree_sha256": measurement["efi_checkpoint_tree_sha256"]}
           if efi_checkpoint else {}),
        "tree_digest_version": tree_digest_version,
        **({"xfs_project_metadata_version": XFS_PROJECT_METADATA_VERSION}
           if kind == "xfs" else {}),
        "entries": measurement["entries"],
        "unsupported_runtime_sockets": measurement["unsupported_runtime_sockets"],
        "runtime_socket_paths": measurement["runtime_socket_paths"],
        "logical_bytes": measurement["logical_bytes"],
        "allocated_bytes": measurement["allocated_bytes"],
        "archive_estimate_bytes": measurement["archive_estimate"],
        "inode_flags_version": (XFS_INODE_FLAGS_VERSION if kind == "xfs" else INODE_FLAGS_VERSION)
        if preserves_inode_flags else 0,
        "inode_flags": measurement["inode_flags"],
        "capacity": sizing,
        "options": options,
        **({"root_growth_guard": guard_receipt} if guard_receipt is not None else {}),
    }


def hash_stream(stream):
    checksum = hashlib.sha256()
    length = 0
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
        length += len(chunk)
    return checksum.hexdigest(), length


class CompressedWriter:
    def __init__(self, destination):
        self.destination = destination
        self.compressor = zlib.compressobj(level=6)
        self.checksum = hashlib.sha256()
        self.length = 0

    def write(self, data):
        chunk = self.compressor.compress(data)
        if chunk:
            written = self.destination.write(chunk)
            require(written == len(chunk), "short timestamp metadata write")
            self.checksum.update(chunk)
            self.length += written
            require(self.length <= 1024 * 1024 * 1024,
                    "filesystem timestamp metadata exceeds the 1 GiB limit")

    def finish(self):
        chunk = self.compressor.flush()
        if chunk:
            written = self.destination.write(chunk)
            require(written == len(chunk), "short timestamp metadata write")
            self.checksum.update(chunk)
            self.length += written
            require(self.length <= 1024 * 1024 * 1024,
                    "filesystem timestamp metadata exceeds the 1 GiB limit")


def write_timestamp_metadata(root, store, number, *, include_project_ids=False):
    require(type(include_project_ids) is bool, "XFS project metadata option must be a boolean")
    name = f"{number}.times.zlib"
    with store.write(name) as output:
        compressed = CompressedWriter(output)
        pending = [root]
        while pending:
            path = pending.pop()
            metadata = path.lstat()
            if stat.S_ISSOCK(metadata.st_mode):
                continue
            project_id = None
            if include_project_ids and (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                             (os.O_DIRECTORY if stat.S_ISDIR(metadata.st_mode) else 0))
                try:
                    _, project_id = xfs_inode_metadata_fd(fd)
                finally:
                    os.close(fd)
            record = [path.relative_to(root).as_posix(), metadata.st_atime_ns, metadata.st_mtime_ns]
            if include_project_ids:
                record.append(project_id)
            compressed.write(canonical_json(record) + b"\n")
            if stat.S_ISDIR(metadata.st_mode):
                pending.extend(sorted(path.iterdir(), key=lambda entry: entry.name, reverse=True))
        compressed.finish()
    return {
        **({"version": XFS_TIMESTAMP_METADATA_VERSION} if include_project_ids else {}),
        "archive": name,
        "sha256": compressed.checksum.hexdigest(),
        "archive_bytes": compressed.length,
    }


def _parse_timestamp_record(raw, version=0):
    try:
        record = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError(f"invalid filesystem timestamp record {raw[:120]!r}") from error
    require(isinstance(record, list), "invalid filesystem timestamp record")
    if version == XFS_TIMESTAMP_METADATA_VERSION:
        require(len(record) == 4, "invalid versioned XFS project metadata record")
    else:
        require(version in {0, 1} and len(record) in {2, 3},
                "invalid filesystem timestamp record")
    if len(record) == 2:
        # Legacy sidecars stored mtime only; retain their previous replay behavior.
        name, mtime = record
        atime = mtime
        project_id = None
    elif len(record) == 3:
        name, atime, mtime = record
        project_id = None
    else:
        name, atime, mtime, project_id = record
        require(project_id is None or type(project_id) is int and 0 <= project_id <= 0xFFFFFFFF,
                "invalid project ID in filesystem timestamp metadata")
    require(isinstance(name, str) and
            (name == "." or name != "" and not Path(name).is_absolute()
             and ".." not in Path(name).parts and "\x00" not in name),
            "invalid path in filesystem timestamp metadata")
    for timestamp in (atime, mtime):
        require(type(timestamp) is int,
                "invalid timestamp in filesystem timestamp metadata")
        require(-(1 << 63) <= timestamp < (1 << 63),
                "filesystem timestamp is outside the supported nanosecond range")
    return name, atime, mtime, project_id


def _read_timestamp_metadata(store, timestamp_record):
    archive = timestamp_record.get("archive") if isinstance(timestamp_record, dict) else None
    require(isinstance(archive, str) and re.fullmatch(r"[0-9]+\.times\.zlib", archive),
            "filesystem nanosecond timestamp metadata is missing")
    version = timestamp_record.get("version", 0)
    require(type(version) is int and version in {0, 1, XFS_TIMESTAMP_METADATA_VERSION},
            "unsupported filesystem timestamp metadata version")
    expected = timestamp_record.get("sha256")
    require(isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{64}", expected),
            "invalid filesystem timestamp metadata checksum")
    checksum = hashlib.sha256()
    length = 0
    records = 0
    decompressor = zlib.decompressobj()
    pending = b""
    # Allow PATH_MAX bytes under ASCII JSON's six-byte escape sequences.
    max_record_bytes = 32 * 1024
    with store.read(archive) as source:
        for chunk in iter(lambda: source.read(MIB), b""):
            checksum.update(chunk)
            length += len(chunk)
            require(length <= 1024 * MIB,
                    "filesystem timestamp metadata exceeds the 1 GiB limit")
            while chunk:
                try:
                    decoded = decompressor.decompress(chunk, MIB)
                except zlib.error as exc:
                    raise ValueError("invalid compressed filesystem timestamp metadata") from exc
                require(not decompressor.unused_data, "unexpected data after filesystem timestamp metadata")
                chunk = decompressor.unconsumed_tail
                lines = (pending + decoded).split(b"\n")
                pending = lines.pop()
                require(len(pending) <= max_record_bytes, "filesystem timestamp record is too large")
                records += len(lines)
                require(records <= MAX_MANIFEST_ENTRIES,
                        "filesystem timestamp metadata exceeds the supported entry count")
                for raw in lines:
                    require(len(raw) <= max_record_bytes, "filesystem timestamp record is too large")
                    yield _parse_timestamp_record(raw, version)
    require(decompressor.eof and not pending, "truncated filesystem timestamp metadata")
    require(checksum.hexdigest() == expected and
            length == timestamp_record.get("archive_bytes"),
            "filesystem timestamp metadata failed integrity verification")


def verify_timestamp_metadata(store, timestamp_record, *, filesystem_type):
    require(filesystem_type in {"xfs", "ext4"},
            "timestamp metadata only supports logical XFS and ext4 filesystems")
    for _, _, _, project_id in _read_timestamp_metadata(store, timestamp_record):
        require(filesystem_type == "xfs" or project_id is None,
                "ext4 timestamp metadata cannot contain XFS project IDs")


def _timestamp_path(root, resolved_root, relative):
    path = root / relative
    if relative != ".":
        resolved_parent = path.parent.resolve()
        require(resolved_parent == resolved_root or resolved_root in resolved_parent.parents,
                "filesystem timestamp path resolves outside the filesystem root")
    return path


def _verify_timestamp_project_id(path, relative, project_id):
    if project_id is None:
        return
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 (os.O_DIRECTORY if path.is_dir() else 0))
    try:
        _, actual_project_id = xfs_inode_metadata_fd(fd)
    finally:
        os.close(fd)
    require(actual_project_id == project_id,
            f"restored XFS project ID differs at {relative}")


def restore_timestamp_metadata(store, root, timestamp_record, *, verify_readback=False):
    require(type(verify_readback) is bool, "timestamp readback option must be a boolean")
    resolved_root = root.resolve()
    with contextlib.closing(_read_timestamp_metadata(store, timestamp_record)) as records:
        for relative, atime, mtime, project_id in records:
            path = _timestamp_path(root, resolved_root, relative)
            _verify_timestamp_project_id(path, relative, project_id)
            os.utime(path, ns=(atime, mtime), follow_symlinks=False)
            if verify_readback:
                metadata = path.lstat()
                require(metadata.st_atime_ns == atime and metadata.st_mtime_ns == mtime,
                        f"filesystem timestamp readback differs at {relative}")


def verify_restored_timestamp_metadata(store, number, root, timestamp_record, *, filesystem_type):
    number = str(number)
    require(re.fullmatch(r"[0-9]+", number), "timestamp metadata needs a filesystem number")
    require(filesystem_type in {"xfs", "ext4"},
            "timestamp metadata only supports logical XFS and ext4 filesystems")
    name = timestamp_record.get("archive") if isinstance(timestamp_record, dict) else None
    require(name == f"{number}.times.zlib", "filesystem timestamp metadata archive name is invalid")
    spec = _verified_object(
        store, number, name, timestamp_record, f"{number}.times.segments",
    )
    archive = VerifiedArchive(number, {"archive": name}, {name: spec})
    try:
        resolved_root = root.resolve()
        with contextlib.closing(_read_timestamp_metadata(archive.store_view(store), timestamp_record)) as records:
            for relative, atime, _, project_id in records:
                require(filesystem_type == "xfs" or project_id is None,
                        "ext4 timestamp metadata contains an XFS project ID")
                path = _timestamp_path(root, resolved_root, relative)
                if filesystem_type == "xfs":
                    _verify_timestamp_project_id(path, relative, project_id)
                metadata = path.lstat()
                require(metadata.st_atime_ns == atime,
                        f"restored {filesystem_type} access time differs at {relative}")
    finally:
        archive.close()


def restore_fat_archive(stream, destination, mount_options):
    """Extract only FAT-representable files without applying POSIX metadata."""
    uid = int(mount_options.get("uid", 0))
    gid = int(mount_options.get("gid", 0))
    umask = mount_options.get("umask", 0)
    umask = int(umask) if isinstance(umask, int) else int(str(umask), 8)
    fmask = mount_options.get("fmask", umask)
    dmask = mount_options.get("dmask", umask)
    fmask = int(fmask) if isinstance(fmask, int) else int(str(fmask), 8)
    dmask = int(dmask) if isinstance(dmask, int) else int(str(dmask), 8)
    expected_file_mode = 0o777 & ~fmask
    expected_dir_mode = 0o777 & ~dmask
    directories = []

    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            path = Path(member.name)
            require(not path.is_absolute() and ".." not in path.parts,
                    "archive contains a path outside the FAT destination")
            if path == Path("."):
                continue
            for component in path.parts:
                require_fat_name(component)
            target = destination.joinpath(*path.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                directories.append((target, member.mtime))
                continue
            require(member.isfile(),
                    f"FAT archive contains an unsupported {member.type!r} entry at {path}")
            source = archive.extractfile(member)
            require(source is not None, f"could not read FAT archive entry {path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with source, target.open("wb") as output:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    output.write(chunk)
            os.utime(target, (member.mtime, member.mtime))
            actual = target.stat()
            require(actual.st_uid == uid and actual.st_gid == gid and
                    stat.S_IMODE(actual.st_mode) == expected_file_mode,
                    f"restored FAT mount properties differ for {path}")

    for path, mtime in reversed(directories):
        os.utime(path, (mtime, mtime))
        actual = path.stat()
        require(actual.st_uid == uid and actual.st_gid == gid and
                stat.S_IMODE(actual.st_mode) == expected_dir_mode,
                f"restored FAT mount properties differ for {path}")


def remove_runtime_sockets(root, paths):
    require(isinstance(paths, list), "runtime socket paths must be a list")
    for name in paths:
        require(isinstance(name, str) and name not in {"", "."} and "\x00" not in name,
                "invalid runtime socket path in the archive manifest")
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts,
                "runtime socket path escapes the filesystem root")
        path = root.joinpath(*relative.parts)
        resolved_parent = path.parent.resolve()
        resolved_root = root.resolve()
        require(resolved_parent == resolved_root or resolved_root in resolved_parent.parents,
                "runtime socket path resolves outside the filesystem root")
        if not path.exists() and not path.is_symlink():
            continue
        require(stat.S_ISSOCK(path.lstat().st_mode),
                f"runtime socket path {name!r} now names another file type")
        path.unlink()


class HashingReader:
    def __init__(self, source):
        self.source = source
        self.checksum = hashlib.sha256()
        self.length = 0

    def read(self, size=-1):
        chunk = self.source.read(size)
        self.checksum.update(chunk)
        self.length += len(chunk)
        return chunk


def verify_archive(store, number, entry):
    require(isinstance(entry, dict), f"invalid archive manifest for partition {number}")
    require(entry.get("archive_version") == ARCHIVE_VERSION,
            f"unsupported archive format for partition {number}")
    _tree_digest_version(entry)
    name = entry.get("archive")
    archive_format = entry.get("archive_format")
    compression = entry.get("archive_compression", "none")
    require(compression == "none" or compression == "zstd" and entry.get("filesystem_type") in {"xfs", "ext4"}
            and archive_format in {"tar-pax", "xfsdump"}, f"invalid compression for partition {number}")
    if archive_format == "luks-raw":
        require(name == f"{number}.luks" and entry.get("filesystem_type") == "crypto_LUKS",
                f"invalid raw LUKS archive name or type for partition {number}")
        require(type(entry.get("inode_flags_version", 0)) is int
                and entry.get("inode_flags_version", 0) == 0,
                f"raw LUKS archive {number} cannot contain inode-flag metadata")
        require(type(entry.get("luks_version")) is int and entry["luks_version"] in {1, 2}
                and isinstance(entry.get("luks_uuid"), str)
                and CANONICAL_UUID.fullmatch(entry["luks_uuid"])
                and type(entry.get("device_bytes")) is int and entry["device_bytes"] > 0
                and type(entry.get("archive_bytes")) is int
                and entry["archive_bytes"] == entry["device_bytes"],
                f"raw LUKS archive metadata is invalid for partition {number}")
        expected_format = "luks-raw"
    elif archive_format == "fs-raw":
        require(name == f"{number}.fsraw" and entry.get("filesystem_type") in {"ext4", "xfs"}
                and isinstance(entry.get("filesystem_uuid"), str) and CANONICAL_UUID.fullmatch(entry["filesystem_uuid"])
                and type(entry.get("archive_bytes")) is int and entry["archive_bytes"] > 0,
                f"invalid byte-exact filesystem archive metadata for partition {number}")
        expected_format = "fs-raw"
    else:
        extension = ".zst" if compression == "zstd" else ""
        require(name in (f"{number}.tar{extension}", f"{number}.xfsdump{extension}"),
                f"invalid archive name for partition {number}")
        expected_format = "xfsdump" if name.endswith(f".xfsdump{extension}") else "tar-pax"
        require(archive_format == expected_format,
                f"archive format does not match {name}")
    flag_version = inode_flag_metadata_version(entry.get("filesystem_type"), entry)
    if flag_version:
        filesystem_type = entry.get("filesystem_type")
        require(filesystem_type in {"xfs", "ext4"}
                and expected_format == ("xfsdump" if filesystem_type == "xfs" else "tar-pax"),
                f"invalid inode-flag filesystem type for partition {number}")
    expected = entry.get("sha256")
    require(isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{64}", expected),
            f"invalid archive checksum for partition {number}")
    require(type(entry.get("archive_bytes")) is int and entry["archive_bytes"] > 0,
            f"archive length is invalid for partition {number}")
    verified = VerifiedArchive(number, entry, {})
    try:
        verified.objects[name] = _verified_object(store, number, name, entry, f"{number}.segments")
        timestamps = entry.get("timestamps")
        if expected_format == "xfsdump" or timestamps is not None:
            require(isinstance(timestamps, dict)
                    and timestamps.get("archive") == f"{number}.times.zlib"
                    and isinstance(timestamps.get("sha256"), str)
                    and re.fullmatch(r"[a-f0-9]{64}", timestamps["sha256"])
                    and type(timestamps.get("archive_bytes")) is int
                    and timestamps["archive_bytes"] > 0
                    and ((entry.get("filesystem_type") == "xfs" and expected_format == "xfsdump")
                         or (entry.get("filesystem_type") == "ext4" and expected_format == "tar-pax"
                             and timestamps.get("version", 0) == 0)),
                    f"filesystem {number} has invalid timestamp metadata")
            timestamp_name = timestamps["archive"]
            verified.objects[timestamp_name] = _verified_object(
                store, number, timestamp_name, timestamps, f"{number}.times.segments"
            )
            verify_timestamp_metadata(
                verified.store_view(store), timestamps, filesystem_type=entry["filesystem_type"],
            )
        return verified
    except BaseException:
        verified.close()
        raise


def restore_inode_flags(root, kind, records, *, clear=False, version=INODE_FLAGS_VERSION):
    validate_inode_flag_records(kind, records, version=version)
    prepared = []
    inode_flags = {}
    for record in records:
        relative = PurePosixPath(record[0])
        path = root.joinpath(*relative.parts) if relative.parts else root
        metadata = path.lstat()
        require(stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode),
                f"cannot restore inode flags on unsupported file type {record[0]!r}")
        expected = set() if clear else set(record[1])
        prepared.append((len(relative.parts), record[0], path, expected))

    # Restore descendants before directories, so immutable parents cannot block
    # setting the flags of their children.
    prepared.sort(key=lambda item: (-item[0], item[1]))
    for _, name, path, expected in prepared:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     (os.O_DIRECTORY if path.is_dir() else 0))
        try:
            info = os.fstat(fd)
            identity = (info.st_dev, info.st_ino)
            previous = inode_flags.get(identity)
            require(previous is None or previous == expected,
                    f"hard links disagree about inode flags at {name}")
            if previous is not None:
                continue
            if kind == "xfs":
                xflags = sum(XFS_INODE_FLAGS[flag] for flag in expected)
                _, project_id = xfs_inode_metadata_fd(fd)
                data = struct.pack("=5I8s", xflags, 0, 0, project_id, 0, bytes(8))
                fcntl.ioctl(fd, FS_IOC_FSSETXATTR, data)
                actual_flags, actual_project_id = xfs_inode_metadata_fd(fd)
                require(set(actual_flags) == expected and actual_project_id == project_id,
                        f"XFS inode metadata readback differs at {name}")
            else:
                flags, = struct.unpack("=I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, bytes(4)))
                mask = sum(EXT4_INODE_FLAGS.values())
                desired = sum(EXT4_INODE_FLAGS[flag] for flag in expected)
                fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("=I", (flags & ~mask) | desired))
                actual = set(inode_flags_fd(fd, kind))
                require(actual == expected, f"inode-flag readback differs at {name}")
            inode_flags[identity] = expected
        finally:
            os.close(fd)


def restore_luks(store, number, node, filesystem, entry, verified_archive):
    serial, version, device_bytes = validate_luks_filesystem(filesystem)
    luks_uuid = entry.get("luks_uuid")
    expected_sha256 = entry.get("sha256")
    require(entry.get("filesystem_type") == "crypto_LUKS"
            and entry.get("archive_format") == "luks-raw"
            and entry.get("archive") == f"{number}.luks"
            and isinstance(luks_uuid, str) and CANONICAL_UUID.fullmatch(luks_uuid)
            and luks_uuid.lower() == serial and type(entry.get("luks_version")) is int
            and entry["luks_version"] == version
            and type(entry.get("device_bytes")) is int and entry["device_bytes"] == device_bytes
            and type(entry.get("archive_bytes")) is int and entry["archive_bytes"] == device_bytes
            and isinstance(expected_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", expected_sha256),
            f"raw LUKS archive does not match the planned device {number}")
    require(block_device_size(node) == device_bytes,
            "LUKS resize is not supported; source and target byte counts must match")
    require_block_device_offline(node)
    restore_block_bytes(store, number, node, entry, device_bytes, verified_archive)
    luks_block_identity(node, filesystem, capacity=device_bytes)


def restore_block_bytes(store, number, node, entry, device_bytes, verified_archive):
    expected_sha256 = entry["sha256"]
    with verified_archive.open(store) as saved, Path(node).open("r+b", buffering=0) as target:
        streamed_sha256, streamed_bytes = copy_and_hash(saved, target)
        require(streamed_bytes == device_bytes,
                f"raw archive {number} does not match the complete planned device length")
        os.fsync(target.fileno())
    run("blockdev", "--flushbufs", node)
    with Path(node).open("rb", buffering=0) as restored:
        readback_sha256, readback_bytes = hash_stream(restored)
    require(streamed_sha256 == expected_sha256 and readback_sha256 == expected_sha256
            and readback_bytes == device_bytes,
            f"complete block readback failed for partition {number}")


def restore_fs(store, number, node, filesystem, entry, *, verified_archive=None, preformatted=False):
    owns_verified_archive = verified_archive is None
    if owns_verified_archive:
        verified_archive = verify_archive(store, number, entry)
    require(isinstance(verified_archive, VerifiedArchive)
            and verified_archive.matches(number, entry),
            f"restore of filesystem {number} lacks its matching verified archive")
    try:
        return _restore_fs_verified(store, number, node, filesystem, entry,
                                    verified_archive, preformatted=preformatted)
    finally:
        if owns_verified_archive:
            verified_archive.close()


def _restore_fs_verified(store, number, node, filesystem, entry, verified_archive, *, preformatted):
    if filesystem.get("type") == "crypto_LUKS":
        require(not preformatted, "raw LUKS archives do not use filesystem formatting")
        restore_luks(store, number, node, filesystem, entry, verified_archive)
        return
    if filesystem.get("preserve_inode_identity"):
        require(not preformatted, "byte-exact filesystem archives do not use filesystem formatting")
        size = inode_identity_size(node, filesystem)
        require(entry.get("archive_format") == "fs-raw" and entry.get("archive") == f"{number}.fsraw"
                and entry.get("filesystem_type") == filesystem["type"]
                and entry.get("filesystem_uuid") == filesystem["uuid"] and entry.get("archive_bytes") == size,
                f"byte-exact archive does not match the planned filesystem {number}")
        restore_block_bytes(store, number, node, entry, size, verified_archive)
        verify_identity(node, filesystem)
        source_check(node, filesystem["type"])
        return
    kind, _, _ = source_identity(filesystem)
    compression = entry.get("archive_compression", "none")
    tree_digest_version = _tree_digest_version(entry)
    require(compression == filesystem.get("archive_compression", "none"),
            f"archive compression differs from the approved plan for partition {number}")
    flag_version = inode_flag_metadata_version(kind, entry, tree_digest_version)
    require(not flag_version or entry.get("filesystem_type") == kind and kind in {"xfs", "ext4"},
            f"inode-flag metadata does not match partition {number}")
    options = entry.get("options")
    require(isinstance(options, list) and all(isinstance(item, str) for item in options),
            f"filesystem recreation options for partition {number} are invalid")
    require(type(preformatted) is bool, "preformatted must be a boolean")
    if not preformatted:
        make_filesystem(node, filesystem, options)
    verify_identity(node, filesystem)
    if preformatted:
        source_check(node, kind)
    mount_options = "rw,noatime,nodev,nosuid,noexec"
    if kind == "xfs" and preformatted:
        mount_options += ",nouuid"
    if kind == "vfat":
        mount_options += "," + vfat_mount_options(filesystem)
    with mounted(node, kind, mount_options) as root:
        if kind == "xfs":
            require(entry.get("archive_format") == "xfsdump",
                    f"XFS partition {number} requires a native XFS dump archive")
            command = ["xfsrestore", "-J", "-F", "-B", "-", root]
        elif kind == "vfat":
            require(entry.get("archive_format") == "tar-pax",
                    f"FAT partition {number} requires a PAX archive")
            with verified_archive.open(store) as saved:
                reader = HashingReader(saved)
                restore_fat_archive(reader, root, filesystem["mount_options"])
                # The tar reader stops at the end marker, before any remaining padding.
                while reader.read(MIB):
                    pass
                archive_sha256 = reader.checksum.hexdigest()
                archive_bytes = reader.length
            status = 0
        else:
            require(entry.get("archive_format") == "tar-pax",
                    f"{kind} partition {number} requires a PAX archive")
            command = [
                "tar", *TAR_METADATA, "--xattrs-exclude=trusted.xfs.parent",
                "--same-owner", "--same-permissions", "--delay-directory-restore",
                "-xf", "-", "-C", root,
            ]
        if kind != "vfat":
            with verified_archive.open(store) as saved, contextlib.ExitStack() as processes:
                extractor = processes.enter_context(subprocess.Popen(command, stdin=subprocess.PIPE))
                stream = extractor.stdin
                if compression == "zstd":
                    decoder = processes.enter_context(subprocess.Popen(
                        ["zstd", "-q", "-d"], stdin=subprocess.PIPE, stdout=stream))
                    stream.close()
                    stream = decoder.stdin
                with stream:
                    archive_sha256, archive_bytes = copy_and_hash(saved, stream)
                status = extractor.wait()
                if compression == "zstd":
                    require(decoder.wait() == 0, f"zstd could not decompress filesystem {number}")
        require(status == 0, f"archive could not restore partition {number}")
        remove_runtime_sockets(root, entry.get("runtime_socket_paths", []))
        flag_version = entry.get("inode_flags_version", 0)
        if flag_version:
            if kind == "xfs":
                # xfsrestore applies inode flags itself. Clear them before
                # timestamp replay, then install and verify them again.
                restore_inode_flags(root, kind, entry["inode_flags"], clear=True,
                                    version=flag_version)
        if kind == "xfs":
            restore_timestamp_metadata(
                verified_archive.store_view(store), root, entry["timestamps"], verify_readback=True,
            )
        elif kind == "ext4" and entry.get("timestamps") is not None:
            restore_timestamp_metadata(
                verified_archive.store_view(store), root, entry["timestamps"], verify_readback=True,
            )
        if flag_version:
            restore_inode_flags(root, kind, entry["inode_flags"], version=flag_version)
        require(archive_sha256 == entry["sha256"] and archive_bytes == entry["archive_bytes"],
                f"donor archive {number} changed during restore")
        restored = measured_tree(root, kind, filesystem.get("mount_options"),
                                 include_inode_flags=bool(flag_version),
                                 tree_digest_version=tree_digest_version)
        require(restored["tree_sha256"] == entry["tree_sha256"],
                f"restored data or declared metadata differs on partition {number}")
        sync_filesystem(root)
    source_check(node, kind)
    verify_identity(node, filesystem)
