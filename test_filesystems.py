"""Disposable mounted-filesystem tests for the donor archive interface."""

import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import zlib
import unittest
from unittest import mock

import donors
import filesystems
import repart


FORMATS = (
    ("ext4", 320 * filesystems.MIB, "archive-ext4", None),
    ("xfs", 512 * filesystems.MIB, "archive-xfs", None),
    ("vfat", 64 * filesystems.MIB, "RECOVERY", {"uid": 0, "gid": 0, "umask": "022",
                                              "fmask": "0077", "dmask": "0077", "codepage": "437"}),
)


class FileStore(donors._ArchivePartStore):
    def __init__(self, root):
        self.root = Path(root)
        self._plan = {"filesystems": {}}
        self.read_only = False
        self._written = {}
        self._verified = {}

    def _name(self, name):
        if not isinstance(name, str) or not donors.OBJECT_NAME.fullmatch(name):
            raise donors.DonorError("archive object name is invalid")
        return name

    def _list(self):
        return {path.name for path in self.root.iterdir() if path.is_file()}

    def _sealed_manifest(self):
        return None

    def write_archive(self, name):
        number = name.split(".", 1)[0]
        if name.endswith((".xfsdump", ".xfsdump.zst")):
            filesystem = {"type": "xfs"}
            if name.endswith(".xfsdump.zst"):
                filesystem["archive_compression"] = "zstd"
        elif name.endswith(".luks"):
            filesystem = {"type": "crypto_LUKS"}
        elif name.endswith(".fsraw"):
            filesystem = {"type": "ext4", "preserve_inode_identity": True}
        else:
            filesystem = {"type": "ext4"}
            if name.endswith(".tar.zst"):
                filesystem["archive_compression"] = "zstd"
        self._plan = {"filesystems": {number: filesystem}}
        return super().write_archive(name)

    def _write_archive_part(self, name, data, checksum):
        with (self.root / name).open("wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        self._written[name] = checksum
        self._verified[name] = checksum

    def remove(self, name):
        try:
            (self.root / self._name(name)).unlink()
        except FileNotFoundError:
            pass

    @contextlib.contextmanager
    def write(self, name):
        with (self.root / name).open("wb") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())

    @contextlib.contextmanager
    def read(self, name):
        with (self.root / name).open("rb") as source:
            yield source


class MeasuredTreeTraversalTest(unittest.TestCase):
    def test_sparse_digest_matches_allocated_zeros_and_rejects_changed_bytes(self):
        block = filesystems.TREE_DIGEST_BLOCK_BYTES
        version = filesystems.SPARSE_TREE_DIGEST_VERSION
        with tempfile.TemporaryDirectory(prefix="sparse-digest-") as temporary:
            sparse = Path(temporary) / "sparse"
            dense = Path(temporary) / "dense"
            content = b"first" + bytes(3 * block - 5) + b"last" + bytes(block + 47)
            dense.write_bytes(content)
            with sparse.open("wb") as target:
                target.write(b"first")
                target.seek(3 * block)
                target.write(b"last")
                target.truncate(len(content))

            expected = filesystems._file_content_digest(dense, dense.stat(), version)
            self.assertEqual(filesystems._file_content_digest(sparse, sparse.stat(), version), expected)
            self.assertEqual(filesystems._file_content_digest(sparse, sparse.stat(), 0),
                             hashlib.sha256(content).hexdigest())
            with mock.patch.object(os, "lseek", side_effect=OSError(errno.EINVAL, "unsupported seek")):
                self.assertEqual(filesystems._file_content_digest(sparse, sparse.stat(), version), expected)
            with mock.patch.object(os, "lseek", side_effect=[0, OSError(errno.EOPNOTSUPP, "no hole seek")]):
                self.assertEqual(filesystems._file_content_digest(sparse, sparse.stat(), version), expected)

            with sparse.open("r+b") as target:
                target.seek(2 * block + 3)
                target.write(b"changed hole")
            self.assertNotEqual(filesystems._file_content_digest(sparse, sparse.stat(), version), expected)

    def test_deep_directory_tree_does_not_use_python_recursion(self):
        with tempfile.TemporaryDirectory(prefix="deep-tree-") as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            (root / "z").write_bytes(b"")

            current = root / "a"
            current.mkdir()
            depth = 1100
            for _ in range(depth):
                current = current / "d"
                current.mkdir()

            options = {
                "uid": os.getuid(), "gid": os.getgid(), "umask": "022",
                "fmask": "0133", "dmask": "0022",
            }
            details = []
            measured = filesystems.measured_tree(root, "vfat", options, details)

            self.assertEqual(measured["entries"], depth + 3)
            self.assertEqual(measured["unique_inodes"], depth + 3)
            self.assertEqual(details[0][0], ".")
            self.assertEqual(details[1][0], "a")
            self.assertEqual(details[-1][0], "z")


class XfsTimestampCompatibilityTest(unittest.TestCase):
    def test_timestamp_sidecar_verifies_expansion_and_compression_boundary(self):
        with tempfile.TemporaryDirectory(prefix="timestamp-stream-") as temporary:
            store = FileStore(temporary)
            line = filesystems.canonical_json(["name", 11, 22]) + b"\n"
            count = 2 * filesystems.MIB // len(line) + 1
            archive = zlib.compress(line * count)
            self.assertLess(len(archive), filesystems.MIB)

            def write_sidecar(payload):
                name = "1.times.zlib"
                with store.write(name) as output:
                    output.write(payload)
                return {"archive": name, "sha256": hashlib.sha256(payload).hexdigest(),
                        "archive_bytes": len(payload)}

            record = write_sidecar(archive)
            self.assertEqual(sum(1 for _ in filesystems._read_timestamp_metadata(store, record)), count)
            with self.assertRaisesRegex(ValueError, "truncated filesystem timestamp metadata"):
                filesystems.verify_timestamp_metadata(
                    store, write_sidecar(archive[:-1]), filesystem_type="xfs",
                )
            with self.assertRaisesRegex(ValueError, "unexpected data after filesystem timestamp metadata"):
                filesystems.verify_timestamp_metadata(
                    store, write_sidecar(archive + b"trailing"), filesystem_type="xfs",
                )

    def test_timestamp_sidecar_walks_deep_trees_without_following_symlinks(self):
        with tempfile.TemporaryDirectory(prefix="timestamp-tree-") as temporary:
            root = Path(temporary) / "root"
            donor = Path(temporary) / "donor"
            root.mkdir()
            donor.mkdir()
            (root / "loop").symlink_to(root)
            directories = []
            current = root
            try:
                for _ in range(1100):
                    current = current / "d"
                    current.mkdir()
                    directories.append(current)
                timestamp = (1_700_000_000_123_456_789, 1_700_000_000_987_654_321)
                os.utime(current, ns=timestamp)
                store = FileStore(donor)
                with socket.socket(socket.AF_UNIX) as listener:
                    listener.bind(str(root / "sock"))
                    record = filesystems.write_timestamp_metadata(root, store, "1")
                filesystems.verify_timestamp_metadata(store, record, filesystem_type="xfs")
                with store.read(record["archive"]) as source:
                    records = {name: (atime, mtime) for name, atime, mtime in map(
                        json.loads, zlib.decompress(source.read()).splitlines()
                    )}
                self.assertEqual(len(records), 1102)
                self.assertEqual(records[current.relative_to(root).as_posix()], timestamp)
                self.assertIn("loop", records)
                self.assertNotIn("sock", records)
            finally:
                for directory in reversed(directories):
                    directory.rmdir()

    def test_legacy_sidecar_restores_mtime_as_both_timestamps(self):
        with tempfile.TemporaryDirectory(prefix="timestamps-") as temporary:
            root = Path(temporary) / "root"
            donor = Path(temporary) / "donor"
            root.mkdir()
            donor.mkdir()
            target = root / "legacy"
            target.write_bytes(b"legacy timestamp record")

            mtime = 1_700_000_000_123_456_789
            archive = zlib.compress(filesystems.canonical_json(["legacy", mtime]) + b"\n")
            store = FileStore(donor)
            with store.write("1.times.zlib") as output:
                output.write(archive)
            record = {
                "archive": "1.times.zlib",
                "sha256": hashlib.sha256(archive).hexdigest(),
                "archive_bytes": len(archive),
            }

            filesystems.verify_timestamp_metadata(store, record, filesystem_type="xfs")
            filesystems.restore_timestamp_metadata(store, root, record)

            metadata = target.lstat()
            self.assertEqual(metadata.st_atime_ns, mtime)
            self.assertEqual(metadata.st_mtime_ns, mtime)

    def test_xfs_checkpoint_revalidates_atime_and_versioned_project_ids(self):
        # The mocked mount needs the host's usual disk-backed relatime behavior.
        with tempfile.TemporaryDirectory(prefix="xfs-checkpoint-atime-", dir="/var/tmp") as temporary:
            root = Path(temporary) / "root"
            donor = Path(temporary) / "donor"
            root.mkdir()
            donor.mkdir()
            payload = root / "payload"
            payload.write_bytes(b"XFS checkpoint atime")
            root_times = (1_900_000_000_123_456_789, 1_600_000_000_987_654_321)
            payload_times = (1_900_000_001_123_456_789, 1_600_000_001_987_654_321)
            os.utime(root, ns=root_times)
            os.utime(payload, ns=payload_times)
            store = FileStore(donor)
            filesystem = {
                "type": "xfs", "uuid": "12345678-1234-1234-1234-123456789abc",
                "label": "xfs-atime-test", "mount_options": {},
            }
            tree_digest_version = filesystems.XFS_PROJECT_TREE_DIGEST_VERSION

            @contextlib.contextmanager
            def mounted_tree(*_args, **_kwargs):
                yield root

            with mock.patch.object(filesystems, "xfs_inode_metadata_fd", return_value=([], 42)):
                timestamps = filesystems.write_timestamp_metadata(
                    root, store, "1", include_project_ids=True,
                )
                timestamps["segment_index"] = filesystems._create_segment_index(
                    store, timestamps["archive"], "1.times.segments",
                    timestamps["sha256"], timestamps["archive_bytes"],
                )
                measurement = filesystems.measured_tree(
                    root, "xfs", filesystem["mount_options"], include_inode_flags=True,
                    tree_digest_version=tree_digest_version,
                )
                entry = {
                    "archive_version": filesystems.ARCHIVE_VERSION,
                    "filesystem_type": "xfs",
                    "archive_format": "xfsdump",
                    "tree_sha256": measurement["tree_sha256"],
                    "tree_digest_version": tree_digest_version,
                    "xfs_project_metadata_version": filesystems.XFS_PROJECT_METADATA_VERSION,
                    "timestamps": timestamps,
                    "inode_flags_version": filesystems.XFS_INODE_FLAGS_VERSION,
                    "inode_flags": measurement["inode_flags"],
                }

                def verify_checkpoint():
                    with (mock.patch.object(filesystems, "require_block_device_offline"),
                          mock.patch.object(filesystems, "source_check"),
                          mock.patch.object(filesystems, "verify_identity"),
                          mock.patch.object(filesystems, "mounted", side_effect=mounted_tree)):
                        return filesystems.verify_restored_filesystem(
                            "/dev/target", filesystem, entry, store=store, number="1",
                        )

                verify_checkpoint()
                original = payload.lstat()
                os.utime(payload, ns=(original.st_atime_ns - 1, original.st_mtime_ns),
                         follow_symlinks=False)
                self.assertEqual(payload.lstat().st_mtime_ns, original.st_mtime_ns)
                self.assertEqual(
                    filesystems.measured_tree(
                        root, "xfs", filesystem["mount_options"], include_inode_flags=True,
                        tree_digest_version=tree_digest_version,
                    )["tree_sha256"],
                    entry["tree_sha256"],
                )
                with self.assertRaisesRegex(ValueError, "restored xfs access time differs at payload"):
                    verify_checkpoint()

    def test_versioned_sidecar_binds_project_ids_and_keeps_symlinks_explicit(self):
        with tempfile.TemporaryDirectory(prefix="project-timestamps-") as temporary:
            root = Path(temporary) / "root"
            donor = Path(temporary) / "donor"
            root.mkdir()
            donor.mkdir()
            (root / "payload").write_bytes(b"project data")
            (root / "link").symlink_to("payload")
            store = FileStore(donor)

            with mock.patch.object(filesystems, "xfs_inode_metadata_fd", return_value=([], 42)):
                record = filesystems.write_timestamp_metadata(
                    root, store, "1", include_project_ids=True,
                )

            self.assertEqual(record["version"], filesystems.XFS_TIMESTAMP_METADATA_VERSION)
            filesystems.verify_timestamp_metadata(store, record, filesystem_type="xfs")
            with store.read(record["archive"]) as source:
                rows = {row[0]: row for row in map(json.loads, zlib.decompress(source.read()).splitlines())}
            self.assertEqual(len(rows["."]), 4)
            self.assertIsNone(rows["link"][3])
            self.assertEqual(rows["payload"][3], 42)
            self.assertEqual(
                filesystems._parse_timestamp_record(
                    filesystems.canonical_json(["payload", 1, 2, 42]),
                    filesystems.XFS_TIMESTAMP_METADATA_VERSION,
                ),
                ("payload", 1, 2, 42),
            )
            with self.assertRaisesRegex(ValueError, "project ID"):
                filesystems._parse_timestamp_record(
                    filesystems.canonical_json(["payload", 1, 2, -1]),
                    filesystems.XFS_TIMESTAMP_METADATA_VERSION,
                )

    def test_ext4_pax_restore_preserves_and_revalidates_distinct_atime_and_mtime(self):
        with tempfile.TemporaryDirectory(prefix="ext4-pax-atime-", dir="/run") as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "destination"
            donor = root / "donor"
            source.mkdir()
            destination.mkdir()
            donor.mkdir()
            nested = source / "nested"
            nested.mkdir()
            payload = nested / "payload"
            payload.write_bytes(b"ext4 access time sidecar")
            os.link(payload, nested / "hardlink")
            (nested / "symlink").symlink_to("payload")

            expected = {
                ".": (1_900_000_000_123_456_789, 1_600_000_000_987_654_321),
                "nested": (1_900_000_001_123_456_789, 1_600_000_001_987_654_321),
                "nested/payload": (1_900_000_002_123_456_789, 1_600_000_002_987_654_321),
                "nested/hardlink": (1_900_000_002_123_456_789, 1_600_000_002_987_654_321),
                "nested/symlink": (1_900_000_003_123_456_789, 1_600_000_003_987_654_321),
            }
            for relative, timestamps in expected.items():
                path = source if relative == "." else source / relative
                os.utime(path, ns=timestamps, follow_symlinks=False)

            store = FileStore(donor)
            measurement = {
                "entries": len(expected), "unique_inodes": len(expected) - 1,
                "logical_bytes": 64, "allocated_bytes": 64,
                "pathname_bytes": 0, "directory_entry_bytes": 0,
                "xattr_bytes": 0, "xattr_inodes": 0, "symlink_bytes": 0,
                "archive_estimate": 0, "unsupported_runtime_sockets": 0,
                "runtime_socket_paths": [], "inode_flags": [],
                "tree_sha256": "a" * 64,
            }
            filesystem = {
                "type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc",
                "label": "atime-test", "mount_options": {},
            }

            @contextlib.contextmanager
            def mounted_tree(node, *_args, **_kwargs):
                yield source if str(node) == "/dev/source" else destination

            def verify_checkpoint():
                with (mock.patch.object(filesystems, "require_block_device_offline"),
                      mock.patch.object(filesystems, "source_check"),
                      mock.patch.object(filesystems, "verify_identity"),
                      mock.patch.object(filesystems, "mounted", side_effect=mounted_tree),
                      mock.patch.object(filesystems, "measured_tree", return_value=measurement)):
                    return filesystems.verify_restored_filesystem(
                        "/dev/target", filesystem, entry, store=store, number="1",
                    )

            with (mock.patch.object(filesystems, "filesystem_features", return_value=[]),
                  mock.patch.object(filesystems, "source_check"),
                  mock.patch.object(filesystems, "mounted", side_effect=mounted_tree),
                  mock.patch.object(filesystems, "measured_tree", return_value=measurement),
                  mock.patch.object(filesystems, "destination_capacity",
                                    return_value={"destination_bytes": 64 * filesystems.MIB}),
                  mock.patch.object(filesystems, "verify_identity"),
                  mock.patch.object(filesystems, "sync_filesystem")):
                entry = filesystems.archive_fs(store, "1", "/dev/source", filesystem,
                                               64 * filesystems.MIB)
                self.assertEqual(entry["archive_format"], "tar-pax")
                self.assertIsNotNone(entry["timestamps"])
                with filesystems.verify_archive(store, "1", entry):
                    pass
                filesystems.restore_fs(store, "1", "/dev/target", filesystem, entry,
                                       preformatted=True)
                verify_checkpoint()

            restored = {
                relative: ((destination if relative == "." else destination / relative).lstat().st_atime_ns,
                           (destination if relative == "." else destination / relative).lstat().st_mtime_ns)
                for relative in expected
            }
            self.assertEqual(restored, expected)
            self.assertEqual((destination / "nested" / "payload").stat().st_ino,
                             (destination / "nested" / "hardlink").stat().st_ino)
            self.assertEqual((destination / "nested" / "payload").read_bytes(),
                             b"ext4 access time sidecar")

            legacy = dict(entry)
            legacy.pop("timestamps")
            with filesystems.verify_archive(store, "1", legacy):
                pass
            with self.assertRaisesRegex(ValueError, "access time differs"):
                wrong = destination / "nested" / "payload"
                os.utime(wrong, ns=(expected["nested/payload"][0] - 1,
                                    expected["nested/payload"][1]), follow_symlinks=False)
                verify_checkpoint()


class Ext4CheckpointAtimeTests(unittest.TestCase):
    def test_root_growth_guard_mtime_normalization_keeps_atime_checkpoint(self):
        with tempfile.TemporaryDirectory(prefix="ext4-guard-atime-", dir="/run") as temporary:
            root = Path(temporary) / "rootfs"
            donor = Path(temporary) / "donor"
            etc = root / "etc"
            root.mkdir()
            donor.mkdir()
            etc.mkdir()
            (etc / "policy.conf").write_text("approved policy\n")
            for path, offset in ((root, 0), (etc, 1), (etc / "policy.conf", 2)):
                os.utime(path, ns=(1_900_000_000_123_456_789 + offset,
                                   1_600_000_000_987_654_321 + offset))

            filesystem = {
                "type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc",
                "label": "root-atime-test", "mountpoint": "/", "mount_options": {},
            }
            receipt = filesystems.capture_root_growth_guard_receipt(root)
            with mock.patch.object(filesystems, "check_inode_metadata", return_value=[]):
                measured = filesystems.measured_tree(
                    root, "ext4", tree_digest_version=filesystems.SPARSE_TREE_DIGEST_VERSION,
                    root_growth_guard_receipt=receipt,
                )

            store = FileStore(donor)
            timestamps = filesystems.write_timestamp_metadata(root, store, "1")
            timestamps["segment_index"] = filesystems._create_segment_index(
                store, timestamps["archive"], "1.times.segments",
                timestamps["sha256"], timestamps["archive_bytes"],
            )
            entry = {
                "archive_version": filesystems.ARCHIVE_VERSION,
                "filesystem_type": "ext4", "archive_format": "tar-pax",
                "tree_digest_version": filesystems.SPARSE_TREE_DIGEST_VERSION,
                "inode_flags_version": 0, "tree_sha256": measured["tree_sha256"],
                "root_growth_guard": receipt, "timestamps": timestamps,
            }

            repart.install_root_growth_guard(root)
            self.assertNotEqual(etc.lstat().st_mtime_ns, receipt["etc_mtime_ns"])

            with contextlib.closing(filesystems._read_timestamp_metadata(store, timestamps)) as records:
                expected_atimes = {relative: atime for relative, atime, _, _ in records}
            measure_tree = filesystems.measured_tree

            @contextlib.contextmanager
            def mounted_noatime(node, kind, options):
                self.assertEqual(kind, "ext4")
                self.assertTrue({"ro", "noload", "noatime"} <= set(options.split(",")))
                yield root

            def measure_without_atime_updates(*args, **kwargs):
                measured = measure_tree(*args, **kwargs)
                for relative, atime in expected_atimes.items():
                    path = root if relative == "." else root / relative
                    metadata = path.lstat()
                    os.utime(path, ns=(atime, metadata.st_mtime_ns), follow_symlinks=False)
                return measured

            with (mock.patch.object(filesystems, "require_block_device_offline"),
                  mock.patch.object(filesystems, "verify_identity"),
                  mock.patch.object(filesystems, "source_check"),
                  mock.patch.object(filesystems, "check_inode_metadata", return_value=[]),
                  mock.patch.object(filesystems, "mounted", side_effect=mounted_noatime),
                  mock.patch.object(filesystems, "measured_tree", side_effect=measure_without_atime_updates)):
                restored = filesystems.verify_restored_filesystem(
                    "/dev/test-root", filesystem, entry, root_growth_guard=True,
                    store=store, number="1",
                )

            self.assertEqual(restored["tree_sha256"], entry["tree_sha256"])


def command(*arguments, capture=False):
    result = subprocess.run(
        [str(argument) for argument in arguments],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        text=True if capture else False,
    )
    return result.stdout.strip() if capture else None


def wait_for_device(loop):
    command("udevadm", "settle")
    if not Path(loop).exists():
        raise AssertionError(f"loop device did not appear: {loop}")


class IntegrityPolicyTest(unittest.TestCase):
    def test_reconstruction_refuses_ima_and_evm_without_a_qualified_restore_policy(self):
        for attribute in ("security.ima", "security.evm"):
            with self.subTest(attribute=attribute), \
                    mock.patch.object(filesystems.os, "listxattr", return_value=[attribute]), \
                    mock.patch.object(filesystems.os, "getxattr", return_value=b"unsupported"):
                with self.assertRaisesRegex(ValueError, "requiring a qualified integrity restore policy"):
                    filesystems.inode_xattrs(Path("/source/protected"))

    def test_logical_reconstruction_accepts_only_portable_v2_evm_with_ima(self):
        ima = b"\x03\x02\x04\x11\x22\x33\x44\x00\x01s"
        portable = b"\x05" + ima[1:]
        with tempfile.NamedTemporaryFile() as source, \
                mock.patch.object(filesystems.os, "listxattr", return_value=["security.ima", "security.evm"]), \
                mock.patch.object(filesystems.os, "getxattr", side_effect=[portable, ima, ima, ima]):
            path = Path(source.name)
            self.assertEqual(filesystems.inode_xattrs(path), [["security.evm", portable.hex()],
                                                            ["security.ima", ima.hex()]])
            with self.assertRaisesRegex(ValueError, "requiring a qualified integrity restore policy"):
                filesystems.inode_xattrs(path)
        self.assertFalse(filesystems.integrity_signature(ima[:-1], 3))


class InodeFlagsTest(unittest.TestCase):
    def test_supported_immutable_and_append_only_flags_are_decoded(self):
        xfs = filesystems.XFS_PHYSICAL_FLAGS | filesystems.XFS_INODE_FLAGS["immutable"]
        ext4 = filesystems.EXT4_LAYOUT_FLAGS | filesystems.EXT4_INODE_FLAGS["append_only"]
        with mock.patch.object(filesystems.fcntl, "ioctl", side_effect=[
                struct.pack("=5I8s", xfs, 0, 1, 0, 0, bytes(8)),
                struct.pack("=I", ext4),
        ]):
            self.assertEqual(filesystems.inode_flags_fd(10, "xfs"), ["immutable"])
            self.assertEqual(filesystems.inode_flags_fd(10, "ext4"), ["append_only"])

    def test_unknown_filesystem_flags_are_rejected(self):
        with mock.patch.object(filesystems.fcntl, "ioctl", return_value=
                               struct.pack("=5I8s", 0x00000004, 0, 0, 0, 0, bytes(8))):
            with self.assertRaisesRegex(ValueError, "cannot be reconstructed"):
                filesystems.inode_flags_fd(10, "xfs")
        with mock.patch.object(filesystems.fcntl, "ioctl", return_value=struct.pack("=I", 0x00000008)):
            with self.assertRaisesRegex(ValueError, "cannot be reconstructed"):
                filesystems.inode_flags_fd(10, "ext4")

    def test_manifest_inode_flag_paths_are_safe_and_filesystem_specific(self):
        filesystems.validate_inode_flag_records("ext4", [[".", ["immutable"]]])
        for path, flags in (("../outside", ["immutable"]),
                            ("etc/passwd", ["unknown"]),
                            ("etc/passwd", ["immutable", "immutable"])):
            with self.subTest(path=path, flags=flags), self.assertRaisesRegex(ValueError, "archived inode"):
                filesystems.validate_inode_flag_records("ext4", [[path, flags]])


class XfsProjectMetadataTest(unittest.TestCase):
    def test_project_id_and_inheritance_are_decoded_from_fsgetxattr(self):
        xflags = (filesystems.XFS_PHYSICAL_FLAGS | filesystems.XFS_INODE_FLAGS["immutable"]
                  | filesystems.XFS_INODE_FLAGS["project_inherit"])
        with mock.patch.object(filesystems.fcntl, "ioctl", return_value=
                               struct.pack("=5I8s", xflags, 0, 0, 42, 0, bytes(8))):
            self.assertEqual(filesystems.xfs_inode_metadata_fd(10),
                             (["immutable", "project_inherit"], 42))
        with mock.patch.object(filesystems.fcntl, "ioctl", return_value=
                               struct.pack("=5I8s", xflags, 0, 0, 42, 0, bytes(8))):
            with self.assertRaisesRegex(ValueError, "versioned project metadata"):
                filesystems.inode_flags_fd(10, "xfs")

    def test_project_inherit_is_additive_to_the_existing_xfs_flag_version(self):
        records = [["project", ["project_inherit"]]]
        with self.assertRaisesRegex(ValueError, "invalid archived inode flags"):
            filesystems.validate_inode_flag_records("xfs", records, version=1)
        filesystems.validate_inode_flag_records("xfs", records, version=2)
        filesystems.validate_inode_flag_records("xfs", [["old", ["immutable"]]], version=1)

    def test_flag_replay_preserves_project_id_while_clearing_and_restoring_inheritance(self):
        with tempfile.TemporaryDirectory(prefix="xfs-project-flags-") as temporary:
            root = Path(temporary)
            target = root / "project-dir"
            target.mkdir()
            state = {"xflags": 0, "project_id": 42}

            def ioctl(_fd, operation, data):
                if operation == filesystems.FS_IOC_FSGETXATTR:
                    return struct.pack("=5I8s", state["xflags"], 0, 0,
                                       state["project_id"], 0, bytes(8))
                self.assertEqual(operation, filesystems.FS_IOC_FSSETXATTR)
                state["xflags"], _, _, state["project_id"], _, _ = struct.unpack("=5I8s", data)
                return 0

            with mock.patch.object(filesystems.fcntl, "ioctl", side_effect=ioctl):
                filesystems.restore_inode_flags(
                    root, "xfs", [["project-dir", ["project_inherit"]]], clear=True, version=2,
                )
                self.assertEqual(state, {"xflags": 0, "project_id": 42})
                filesystems.restore_inode_flags(
                    root, "xfs", [["project-dir", ["project_inherit"]]], version=2,
                )
                self.assertEqual(state, {
                    "xflags": filesystems.XFS_INODE_FLAGS["project_inherit"], "project_id": 42,
                })

    def test_tree_digest_changes_when_an_xfs_project_id_changes(self):
        with tempfile.TemporaryDirectory(prefix="xfs-project-digest-") as temporary:
            root = Path(temporary)
            (root / "payload").write_bytes(b"same data")
            project_ids = {".": 0, "payload": 0}

            def inode_metadata(path, _kind, _mode, _mount_options, *, include_xfs_project_id=False):
                self.assertTrue(include_xfs_project_id)
                return [], project_ids[path.relative_to(root).as_posix()]

            with mock.patch.object(filesystems, "check_inode_metadata", side_effect=inode_metadata):
                before = filesystems.measured_tree(
                    root, "xfs", include_inode_flags=True,
                    tree_digest_version=filesystems.XFS_PROJECT_TREE_DIGEST_VERSION,
                )["tree_sha256"]
                project_ids["payload"] = 42
                after = filesystems.measured_tree(
                    root, "xfs", include_inode_flags=True,
                    tree_digest_version=filesystems.XFS_PROJECT_TREE_DIGEST_VERSION,
                )["tree_sha256"]
            self.assertNotEqual(before, after)

    def test_discovery_records_xfs_quota_flags_in_the_filesystem_descriptor(self):
        node = Path("/dev/repart-test")
        with mock.patch.object(repart, "signatures", return_value={
                "TYPE": "xfs", "UUID": "01234567-89ab-cdef-0123-456789abcdef"}), \
                mock.patch.object(repart, "resolve_uuid", return_value=node.resolve()), \
                mock.patch.object(repart, "capture", return_value=""), \
                mock.patch.object(filesystems, "capture", return_value="qflags = 0x8"):
            descriptor = repart.describe_filesystem(node, 1)
        self.assertEqual(descriptor["xfs_quota"]["qflags"], 8)
        self.assertTrue(descriptor["xfs_quota"]["project_accounting"])


class LuksPlanningTest(unittest.TestCase):
    def test_luks_size_may_move_but_may_not_change(self):
        filesystem = {"type": "crypto_LUKS", "device_bytes": 64 * filesystems.MIB}
        before = {"sector": 512, "partitions": [{"number": 2, "start": 2048, "size": 131072}]}
        moved = {"sector": 512, "partitions": [{"number": 2, "start": 147456, "size": 131072}]}
        repart.require_luks_same_size(filesystem, 2, before, moved)

        resized = {"sector": 512, "partitions": [{"number": 2, "start": 147456, "size": 131071}]}
        with self.assertRaisesRegex(ValueError, "encrypted resize is not supported"):
            repart.require_luks_same_size(filesystem, 2, before, resized)

    def test_luks_profile_refuses_root_boot_and_noncanonical_mountpoints(self):
        filesystem = {
            "type": "crypto_LUKS",
            "uuid": "5ec0a955-41c6-405e-82a3-e9c681456e4a",
            "version": "2",
            "device_bytes": 64 * filesystems.MIB,
            "mapping": {"type": "ext4", "uuid": "8c58a412-f209-4660-bf70-b3cd46fc1e30",
                        "mountpoint": "/home"},
        }
        filesystems.validate_luks_filesystem(filesystem)
        for mountpoint in ("/", "/boot", "/efi", "/var/../etc"):
            invalid = {**filesystem, "mapping": {**filesystem["mapping"], "mountpoint": mountpoint}}
            with self.subTest(mountpoint=mountpoint), self.assertRaisesRegex(ValueError, "outside root and boot"):
                filesystems.validate_luks_filesystem(invalid)


class InodeIdentityPlanningTest(unittest.TestCase):
    def test_byte_exact_relocation_requires_same_size_and_mounted_data(self):
        size = 512 * filesystems.MIB
        source = {"sector": 512, "partitions": [{"number": 1, "start": 2048, "size": size // 512}]}
        moved = {"sector": 512, "partitions": [{"number": 1, "start": 4096, "size": size // 512}]}
        recipe = [{"number": 1, "start": 4096, "preserve_inode_identity": True}]
        with mock.patch("repart.describe_filesystem", return_value={"type": "xfs", "mountpoint": "/srv"}), \
                mock.patch("repart.capture", return_value=str(size)):
            plan = repart.describe_changed_partition(Path("/dev/test1"), 1, recipe, source, moved)
            self.assertIs(plan["preserve_inode_identity"], True)
            self.assertEqual(plan["device_bytes"], size)
            moved["partitions"][0]["size"] -= 1
            with self.assertRaisesRegex(ValueError, "requires a same-size relocation"):
                repart.describe_changed_partition(Path("/dev/test1"), 1, recipe, source, moved)
        with mock.patch("repart.describe_filesystem", return_value={"type": "xfs", "mountpoint": "/"}):
            with self.assertRaisesRegex(ValueError, "directly mounted XFS or ext4 data filesystem"):
                repart.describe_changed_partition(Path("/dev/test1"), 1, recipe, source, source)


@unittest.skipUnless(shutil.which("mkfs.fat") and shutil.which("fsck.fat"), "requires native dosfstools")
class FatSourceCheckTest(unittest.TestCase):
    def test_efi_checkpoint_accepts_only_known_recovery_record_updates(self):
        with tempfile.TemporaryDirectory(prefix="repart-efi-checkpoint-") as directory:
            root = Path(directory) / "esp"
            selector = root / "EFI" / "repart"
            vendor = root / "EFI" / "vendor"
            selector.mkdir(parents=True)
            vendor.mkdir()
            options = {"uid": os.geteuid(), "gid": os.getegid(), "fmask": "0133", "dmask": "0022"}
            for path in (root, root / "EFI", selector, vendor):
                path.chmod(0o755)
            records = [selector / name for name in ("install.json", "slot0.env", "slot1.env")]
            selector_file = selector / "repart.efi"
            vendor_file = vendor / "shimx64.efi"
            for path in [*records, selector_file, vendor_file]:
                path.write_bytes(b"before handoff")
                path.chmod(0o644)
                os.utime(path, (1_000, 1_000))
            os.utime(selector, (1_000, 1_000))
            before = filesystems.measured_tree(root, "vfat", options, efi_checkpoint=True)

            for path in records:
                path.write_bytes(b"durable recovery state after handoff proof")
            os.utime(selector_file, (2_000, 2_000))
            os.utime(selector, (2_000, 2_000))
            after = filesystems.measured_tree(root, "vfat", options, efi_checkpoint=True)
            self.assertNotEqual(after["tree_sha256"], before["tree_sha256"])
            self.assertEqual(after["efi_checkpoint_tree_sha256"], before["efi_checkpoint_tree_sha256"])

            filesystem = {"type": "vfat", "version": "FAT16", "uuid": "aabb-ccdd",
                          "label": "ESP", "mount_options": options}
            entry = {**before, "archive_version": filesystems.ARCHIVE_VERSION,
                     "filesystem_type": "vfat", "archive_format": "tar-pax"}
            with mock.patch.multiple(filesystems, require_block_device_offline=mock.DEFAULT,
                                     verify_identity=mock.DEFAULT, source_check=mock.DEFAULT,
                                     mounted=mock.Mock(return_value=contextlib.nullcontext(root))) as checks:
                with self.assertRaisesRegex(ValueError, "approved FAT handoff"):
                    filesystems.verify_restored_filesystem("/dev/esp", filesystem, entry)
                filesystems.verify_restored_filesystem("/dev/esp", filesystem, entry, efi_checkpoint=True)
                checks["source_check"].assert_called_once_with("/dev/esp", "vfat", allow_dirty_fat=True)

                vendor_file.write_bytes(b"changed vendor executable")
                with self.assertRaisesRegex(ValueError, "differs from the sealed tree"):
                    filesystems.verify_restored_filesystem("/dev/esp", filesystem, entry, efi_checkpoint=True)
                vendor_file.write_bytes(b"before handoff")
                os.utime(vendor_file, (1_000, 1_000))

            for changed in (selector_file, vendor_file):
                with self.subTest(changed=changed.name):
                    timestamp = changed.stat().st_mtime_ns
                    changed.write_bytes(b"unexpected bootloader data")
                    os.utime(changed, ns=(timestamp, timestamp))
                    observed = filesystems.measured_tree(root, "vfat", options, efi_checkpoint=True)
                    self.assertNotEqual(observed["efi_checkpoint_tree_sha256"],
                                        before["efi_checkpoint_tree_sha256"])
                    changed.write_bytes(b"before handoff")
                    os.utime(changed, ns=(timestamp, timestamp))

            records[1].unlink()
            missing = filesystems.measured_tree(root, "vfat", options, efi_checkpoint=True)
            self.assertNotEqual(missing["efi_checkpoint_tree_sha256"], before["efi_checkpoint_tree_sha256"])

    def test_native_cp850_fallback_does_not_hide_other_checker_findings(self):
        reverse = "Cannot initialize conversion from ANSI_X3.4-1968 to codepage 850: Invalid argument\n"
        forward = "Cannot initialize conversion from codepage 850 to ANSI_X3.4-1968: Invalid argument\n"
        fallback = "Using internal CP850 conversion table\n"
        report = (
            "fsck.fat 4.2 (2021-01-31)\n"
            "Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.\n"
            " Automatically removing dirty bit.\n\nLeaving filesystem unchanged.\n"
            "/dev/vda2: 28 files, 11074/51078 clusters\n"
        )
        for prefix in (forward, reverse, forward + reverse):
            with self.subTest(prefix=prefix):
                self.assertTrue(filesystems._fat_dirty_only(prefix + fallback + report, "/dev/vda2"))
                self.assertFalse(filesystems._fat_dirty_only(prefix + report, "/dev/vda2"))
                self.assertFalse(filesystems._fat_dirty_only(prefix + fallback + "Read error\n" + report, "/dev/vda2"))

    def test_dirty_flag_alone_can_be_archived_without_writing_the_source(self):
        with tempfile.TemporaryDirectory(prefix="fat-readonly-") as temporary:
            for bits, offset in ((16, 0x25), (32, 0x41)):
                with self.subTest(bits=bits):
                    image = Path(temporary) / f"fat{bits}.img"
                    with image.open("wb") as stream:
                        stream.truncate(64 * filesystems.MIB)
                    command("mkfs.fat", "-F", str(bits), image)
                    with image.open("r+b") as stream:
                        stream.seek(offset)
                        flags = stream.read(1)[0]
                        stream.seek(offset)
                        stream.write(bytes([flags | 1]))
                    with image.open("rb") as stream:
                        before = filesystems.hash_stream(stream)
                    with self.assertRaises(subprocess.CalledProcessError):
                        filesystems.source_check(image, "vfat")
                    filesystems.source_check(image, "vfat", allow_dirty_fat=True)
                    with image.open("rb") as stream:
                        self.assertEqual(filesystems.hash_stream(stream), before)

                    if bits == 32:
                        with image.open("r+b") as stream:
                            stream.seek(offset)
                            stream.write(bytes([flags | 3]))
                        with self.assertRaises(subprocess.CalledProcessError):
                            filesystems.source_check(image, "vfat", allow_dirty_fat=True)


class RebuildCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("mounted filesystem tests require the Fedora WSL root account")
        for item in ("mkfs.ext4", "mkfs.xfs", "mkfs.fat", "setfacl", "setfattr", "chattr",
                     "xfs_io", "xfsdump", "xfsrestore", "losetup", "mount", "cryptsetup", "sfdisk"):
            command("sh", "-c", f"command -v {item}")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="run-")
        self.root = Path(self.temporary.name)
        self.loop_devices = []
        self.mountpoints = []
        self.mappers = []

    def tearDown(self):
        for path in reversed(self.mountpoints):
            subprocess.run(["umount", str(path)], check=False, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        for mapper in reversed(self.mappers):
            subprocess.run(["cryptsetup", "close", mapper], check=False, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        for loop in self.loop_devices:
            subprocess.run(["losetup", "-d", loop], check=False)
        self.temporary.cleanup()

    def make_partitioned_disk(self, name, disk_bytes, partition_bytes):
        image = self.root / f"{name}.img"
        with image.open("wb") as output:
            output.truncate(disk_bytes)
        disk = command("losetup", "--show", "--find", "--partscan", image, capture=True)
        self.loop_devices.append(disk)
        sectors = disk_bytes // 512
        table = (
            "label: gpt\n"
            "unit: sectors\n"
            "first-lba: 2048\n"
            f"last-lba: {sectors - 34}\n\n"
            f"{disk}p1 : start=2048, size={partition_bytes // 512}, "
            "type=0FC63DAF-8483-4772-8E79-3D69D8477DE4\n"
        )
        subprocess.run(["sfdisk", disk], input=table, text=True, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        command("udevadm", "settle")
        partition = Path(f"{disk}p1")
        wait_for_device(partition)
        self.assertEqual(int(command("blockdev", "--getsize64", partition, capture=True)), partition_bytes)
        return image, disk, partition

    def move_partition(self, disk, partition, start):
        table = command("sfdisk", "--dump", disk, capture=True)
        lines = table.splitlines()
        matches = [index for index, line in enumerate(lines) if line.startswith(f"{partition} :")]
        self.assertEqual(len(matches), 1, "the disposable GPT image must contain only the expected partition entry")
        index = matches[0]
        lines[index], substitutions = re.subn(r"(start=\s*)[0-9]+", rf"\g<1>{start}", lines[index])
        self.assertEqual(substitutions, 1)
        subprocess.run(["sfdisk", disk], input="\n".join(lines) + "\n", text=True, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        command("udevadm", "settle")
        kernel_start = Path("/sys/class/block") / Path(partition).name / "start"
        self.assertEqual(int(kernel_start.read_text()), start)

    def open_mapper(self, key, device, name):
        command("cryptsetup", "open", "--key-file", key, device, name)
        self.mappers.append(name)

    def close_mapper(self, name):
        command("cryptsetup", "close", name)
        self.mappers.remove(name)

    def make_loop(self, name, kind, size, label, mount_options, *, fat_bits=16):
        image = self.root / f"{name}.img"
        with image.open("wb") as output:
            output.truncate(size)
        loop = command("losetup", "--show", "-f", image, capture=True)
        self.loop_devices.append(loop)
        wait_for_device(loop)

        if kind == "ext4":
            filesystem_uuid = "3a6f903b-1bf3-4761-a5cf-06494e0cc179"
            command("mkfs.ext4", "-q", "-F", "-U", filesystem_uuid, "-L", label, loop)
            descriptor = {"type": kind, "uuid": filesystem_uuid, "label": label}
        elif kind == "xfs":
            filesystem_uuid = "00366aa0-5aee-4160-8075-96977eb31cad"
            command("mkfs.xfs", "-q", "-f", "-m", f"uuid={filesystem_uuid}",
                    "-L", label, loop)
            descriptor = {"type": kind, "uuid": filesystem_uuid, "label": label}
        else:
            serial = "2e5a-7c91"
            command("mkfs.fat", "-F", str(fat_bits), "-i", serial.replace("-", ""),
                    "-n", label, loop)
            descriptor = {
                "type": kind,
                "version": f"FAT{fat_bits}",
                "uuid": serial,
                "label": label,
                "mount_options": mount_options,
            }
        return image, loop, descriptor

    def mount(self, loop, kind, path, writable, mount_options):
        path.mkdir()
        flags = "rw" if writable else "ro"
        suffix = f",{mount_options}" if mount_options else ""
        command("mount", "-t", kind, "-o", f"{flags},noatime,nodev,nosuid,noexec{suffix}",
                loop, path)
        self.mountpoints.append(path)

    def unmount(self, path):
        command("umount", path)
        self.mountpoints.remove(path)

    def xfs_inode_metadata(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     (os.O_DIRECTORY if path.is_dir() else 0))
        try:
            return filesystems.xfs_inode_metadata_fd(fd)
        finally:
            os.close(fd)

    def seed_xfs_project_metadata(self, root):
        project = root / "srv/project"
        project.mkdir()
        command("xfs_io", "-c", "chproj 42", project)
        command("xfs_io", "-c", "chattr +P", project)
        (project / "inherited.bin").write_bytes(b"inherited project ID")
        (project / "inherited-link").symlink_to("inherited.bin")

        nested = project / "nested"
        nested.mkdir()
        command("xfs_io", "-c", "chattr +P", nested)
        (nested / "nested-inherited.bin").write_bytes(b"nested inherited project ID")
        return project, nested

    def create_seed(self, root, kind):
        if kind == "vfat":
            directory = root / "EFI"
            directory.mkdir()
            boot = directory / "BOOT"
            boot.mkdir()
            (boot / "BOOTX64.EFI").write_bytes(b"firmware-test-payload\0" * 4096)
            return

        directory = root / "srv"
        directory.mkdir()
        payload = directory / "payload.bin"
        payload.write_bytes(bytes(range(256)) * 256)
        os.chmod(payload, 0o640)
        os.utime(payload, ns=(1_750_000_000_123_456_789, 1_750_000_000_123_456_789))
        os.setxattr(payload, "user.repart-test", b"extended attribute")
        command("setfacl", "-m", "u:12345:r--", payload)
        os.link(payload, directory / "payload-link.bin")
        (directory / "payload-symlink").symlink_to("payload.bin")
        with (directory / "sparse.bin").open("wb") as output:
            output.seek(8 * filesystems.MIB)
            output.write(b"terminal")
        os.mkfifo(directory / "queue")
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(directory / "stale.sock"))
        listener.close()
        if kind != "vfat":
            immutable = directory / "immutable"
            immutable.write_bytes(b"protected against changes")
            os.link(immutable, directory / "immutable-hardlink")
            append_only = directory / "append-only"
            append_only.write_bytes(b"only appends are allowed")
            immutable_dir = directory / "immutable-directory"
            immutable_dir.mkdir()
            (immutable_dir / "child").write_bytes(b"preserved below an immutable directory")
            append_only_dir = directory / "append-only-directory"
            append_only_dir.mkdir()
            (append_only_dir / "child").write_bytes(b"preserved below an append-only directory")
            command("chattr", "+i", immutable)
            command("chattr", "+a", append_only)
            command("chattr", "+i", immutable_dir)
            command("chattr", "+a", append_only_dir)

    def test_raw_filesystem_moves_remain_byte_exact_with_inode_metadata(self):
        store_dir = self.root / "raw-donor"
        store_dir.mkdir()
        store = FileStore(store_dir)
        for number, kind, size, serial in (
            (1, "ext4", 320 * filesystems.MIB, "268e7342-079c-4b7f-a77e-ee7f59371637"),
            (2, "xfs", 384 * filesystems.MIB, "980b6de8-c610-48c7-9d63-afdff8d6fa3c"),
        ):
            with self.subTest(kind=kind):
                _, disk, partition = self.make_partitioned_disk(kind, size + 64 * filesystems.MIB, size)
                if kind == "ext4":
                    command("mkfs.ext4", "-q", "-U", serial, "-L", "inode-test", partition)
                else:
                    command("mkfs.xfs", "-q", "-m", f"uuid={serial}", "-L", "inode-test", partition)
                filesystem = {"type": kind, "uuid": serial, "label": "inode-test", "mountpoint": "/srv",
                              "preserve_inode_identity": True, "device_bytes": size}
                source = self.root / f"before-{kind}"
                self.mount(partition, kind, source, True, None)
                payload = source / "inode-bound"
                payload.write_bytes(b"inode identity is part of the signed input\n")
                os.setxattr(payload, "user.repart-inode-bound", b"bound metadata")
                os.link(payload, source / "also-inode-bound")
                inode = payload.stat().st_ino
                self.unmount(source)

                entry = filesystems.archive_fs(store, str(number), partition, filesystem, size)
                self.assertEqual(entry["archive_format"], "fs-raw")
                self.assertEqual(entry["archive_bytes"], size)
                self.move_partition(disk, partition, 65536)
                filesystems.restore_fs(store, str(number), partition, filesystem, entry)

                destination = self.root / f"after-{kind}"
                self.mount(partition, kind, destination, False, None)
                restored = destination / payload.name
                self.assertEqual(restored.stat().st_ino, inode)
                self.assertEqual((destination / "also-inode-bound").stat().st_ino, inode)
                self.assertEqual(os.getxattr(restored, "user.repart-inode-bound"), b"bound metadata")
                self.assertEqual(restored.read_bytes(), b"inode identity is part of the signed input\n")
                self.unmount(destination)

    def test_fat32_rebuild_preserves_the_serial_and_efi_content(self):
        store_dir = self.root / "fat32-donor"
        store_dir.mkdir()
        store = FileStore(store_dir)
        capacity = 128 * filesystems.MIB
        options = next(options for kind, _, _, options in FORMATS if kind == "vfat")
        _, source, filesystem = self.make_loop("fat32-source", "vfat", capacity, "FAT32-ESP", options, fat_bits=32)
        source_mount = self.root / "fat32-before"
        mount_options = filesystems.vfat_mount_options(filesystem)
        self.mount(source, "vfat", source_mount, True, mount_options)
        self.create_seed(source_mount, "vfat")
        relative = Path("EFI/BOOT/BOOTX64.EFI")
        expected = (source_mount / relative).read_bytes()
        self.unmount(source_mount)
        entry = filesystems.archive_fs(store, "1", source, filesystem, capacity)
        destination_disk = self.root / "fat32-destination.raw"
        with destination_disk.open("wb") as disk:
            disk.truncate(capacity)
        destination = command("losetup", "--show", "--find", destination_disk, capture=True)
        self.loop_devices.append(destination)
        wait_for_device(destination)
        filesystems.restore_fs(store, "1", destination, filesystem, entry)
        self.assertEqual(command("blkid", "-p", "-s", "VERSION", "-o", "value", destination, capture=True), "FAT32")
        output = self.root / "fat32-after"
        self.mount(destination, "vfat", output, False, mount_options)
        self.assertEqual((output / relative).read_bytes(), expected)
        self.unmount(output)

    def test_archive_recreate_restore_and_integrity(self):
        store_dir = self.root / "donor"
        store_dir.mkdir()
        store = FileStore(store_dir)
        for index, (kind, size, label, mount_options) in enumerate(FORMATS, start=1):
            with self.subTest(filesystem=kind):
                source_image, source, descriptor = self.make_loop(
                    f"source-{kind}", kind, size, label, mount_options
                )
                source_mount = self.root / f"source-mount-{kind}"
                self.mount(source, kind, source_mount, True,
                           filesystems.vfat_mount_options(descriptor) if kind == "vfat" else None)
                self.create_seed(source_mount, kind)
                project_paths = self.seed_xfs_project_metadata(source_mount) if kind == "xfs" else None
                if project_paths:
                    project, nested_project = project_paths
                    self.assertEqual(self.xfs_inode_metadata(project)[1], 42)
                    self.assertIn("project_inherit", self.xfs_inode_metadata(project)[0])
                    self.assertEqual(self.xfs_inode_metadata(project / "inherited.bin")[1], 42)
                    self.assertEqual(self.xfs_inode_metadata(nested_project)[1], 42)
                    self.assertIn("project_inherit", self.xfs_inode_metadata(nested_project)[0])
                    self.assertEqual(self.xfs_inode_metadata(
                        nested_project / "nested-inherited.bin")[1], 42)
                observed = descriptor
                expected_details = []
                digest_version = (filesystems.XFS_PROJECT_TREE_DIGEST_VERSION if kind == "xfs"
                                  else filesystems.SPARSE_TREE_DIGEST_VERSION)
                expected_tree = filesystems.measured_tree(
                    source_mount, kind, descriptor.get("mount_options"), expected_details,
                    include_inode_flags=kind in {"xfs", "ext4"},
                    tree_digest_version=digest_version,
                )["tree_sha256"]
                command("sync", "-f", source_mount)
                self.unmount(source_mount)

                entry = filesystems.archive_fs(
                    store, index, source, observed, size
                )
                if kind == "vfat":
                    old_archive = b"".join(
                        (store_dir / f"{entry['archive']}.part{part:08d}").read_bytes()
                        for part in range(entry["segment_index"]["segment_count"])
                    )
                    with store.write_archive(entry["archive"]) as archive:
                        archive.write(old_archive + bytes(2 * 10240))
                    entry["sha256"] = archive.sha256
                    entry["archive_bytes"] = archive.size
                    entry["segment_index"] = filesystems._write_segment_index(
                        store, f"{index}.segments", archive.sha256, archive.size,
                        bytes(archive.segment_hashes), version=archive.index_version,
                    )
                self.assertEqual(entry["tree_sha256"], expected_tree)
                with filesystems.verify_archive(store, index, entry) as verified:
                    self.assertTrue(verified.matches(index, entry))
                self.assertEqual(entry["archive_format"],
                                 "xfsdump" if kind == "xfs" else "tar-pax")
                self.assertEqual(entry["inode_flags_version"],
                                 (filesystems.XFS_INODE_FLAGS_VERSION if kind == "xfs" else
                                  filesystems.INODE_FLAGS_VERSION if kind == "ext4" else 0))
                self.assertGreater(entry["archive_bytes"], 0)
                self.assertGreaterEqual(entry["archive_estimate_bytes"], entry["logical_bytes"])
                self.assertEqual(entry["unsupported_runtime_sockets"],
                                 0 if kind == "vfat" else 1)

                destination_image, destination, _ = self.make_loop(
                    f"destination-{kind}", kind, size, "empty", mount_options
                )
                destination_mount = self.root / f"destination-mount-{kind}"
                try:
                    filesystems.restore_fs(store, index, destination, observed, entry)
                except ValueError:
                    if kind == "xfs":
                        debug_mount = self.root / "xfs-debug-mount"
                        self.mount(destination, kind, debug_mount, False, None)
                        actual_details = []
                        filesystems.measured_tree(
                            debug_mount, kind, None, actual_details, include_inode_flags=True,
                            tree_digest_version=entry["tree_digest_version"],
                        )
                        self.unmount(debug_mount)
                        differences = [
                            (expected, actual)
                            for expected, actual in zip(expected_details, actual_details)
                            if expected != actual
                        ]
                        raise AssertionError(
                            f"XFS metadata differences {differences!r}; "
                            f"expected={expected_details!r}; actual={actual_details!r}"
                        )
                    raise
                if kind == "ext4":
                    # The transaction already verified this archive at its
                    # backup boundary. Restoration still checks the stream and
                    # the reconstructed tree without downloading it twice.
                    with filesystems.verify_archive(store, index, entry) as verified:
                        with mock.patch.object(filesystems, "verify_archive",
                                               side_effect=AssertionError("archive was verified twice")):
                            filesystems.restore_fs(store, index, destination, observed, entry,
                                                   verified_archive=verified)
                self.mount(destination, kind, destination_mount, False,
                           filesystems.vfat_mount_options(observed) if kind == "vfat" else None)
                if kind in {"xfs", "ext4"}:
                    command("mount", "-o", "remount,rw", destination_mount)
                restored_tree = filesystems.measured_tree(
                    destination_mount, kind, observed.get("mount_options"),
                    include_inode_flags=kind in {"xfs", "ext4"},
                    tree_digest_version=entry["tree_digest_version"],
                )
                self.assertEqual(restored_tree["tree_sha256"], expected_tree)
                if project_paths:
                    project = destination_mount / "srv/project"
                    nested_project = project / "nested"
                    self.assertEqual(self.xfs_inode_metadata(project)[1], 42)
                    self.assertIn("project_inherit", self.xfs_inode_metadata(project)[0])
                    self.assertEqual(self.xfs_inode_metadata(project / "inherited.bin")[1], 42)
                    self.assertEqual(self.xfs_inode_metadata(nested_project)[1], 42)
                    self.assertIn("project_inherit", self.xfs_inode_metadata(nested_project)[0])
                    self.assertEqual(self.xfs_inode_metadata(
                        nested_project / "nested-inherited.bin")[1], 42)
                if kind != "vfat":
                    payload = destination_mount / "srv/payload.bin"
                    self.assertTrue(payload.samefile(destination_mount / "srv/payload-link.bin"))
                    self.assertEqual(os.getxattr(payload, "user.repart-test"), b"extended attribute")
                    self.assertIn("12345", command("getfacl", "-cp", payload, capture=True))
                    self.assertLess(
                        (destination_mount / "srv/sparse.bin").stat().st_blocks * 512,
                        (destination_mount / "srv/sparse.bin").stat().st_size,
                    )
                    self.assertFalse((destination_mount / "srv/stale.sock").exists())
                    immutable = destination_mount / "srv/immutable"
                    append_only = destination_mount / "srv/append-only"
                    immutable_dir = destination_mount / "srv/immutable-directory"
                    append_only_dir = destination_mount / "srv/append-only-directory"
                    self.assertEqual(filesystems.inode_flags(immutable, kind), ["immutable"])
                    self.assertEqual(filesystems.inode_flags(append_only, kind), ["append_only"])
                    self.assertEqual(filesystems.inode_flags(immutable_dir, kind), ["immutable"])
                    self.assertEqual(filesystems.inode_flags(append_only_dir, kind), ["append_only"])
                    self.assertTrue(immutable.samefile(destination_mount / "srv/immutable-hardlink"))
                    self.assertEqual(filesystems.inode_flags(
                        destination_mount / "srv/immutable-hardlink", kind), ["immutable"])
                    with self.assertRaises(PermissionError):
                        immutable.write_bytes(b"must remain immutable")
                    with self.assertRaises(PermissionError):
                        (immutable_dir / "rejected-child").write_bytes(b"must remain immutable")
                    with self.assertRaises(PermissionError):
                        (append_only_dir / "child").unlink()
                    with append_only.open("ab") as output:
                        output.write(b" appended")
                    with append_only.open("rb") as source_file:
                        self.assertEqual(source_file.read(), b"only appends are allowed appended")
                self.unmount(destination_mount)

    def exercise_luks_raw_relocation(self, version):
        loop_mark = len(self.loop_devices)
        mount_mark = len(self.mountpoints)
        mapper_mark = len(self.mappers)
        try:
            partition_bytes = 64 * filesystems.MIB
            disk_bytes = 160 * filesystems.MIB
            _, disk, partition = self.make_partitioned_disk(
                f"luks{version}-disk", disk_bytes, partition_bytes
            )
            key = self.root / f"luks{version}.key"
            key.write_bytes(os.urandom(32))
            mapper_name = f"repart-luks-test-{version}-{os.getpid()}"
            command("cryptsetup", "luksFormat", "--batch-mode", "--type", f"luks{version}",
                    "--key-file", key, partition)
            command("udevadm", "settle")
            self.open_mapper(key, partition, mapper_name)
            mapped = Path("/dev/mapper", mapper_name)
            command("mkfs.ext4", "-q", "-F", mapped)
            command("udevadm", "settle")
            mountpoint = self.root / f"luks{version}-mount"
            self.mount(mapped, "ext4", mountpoint, True, None)
            payload = bytes(range(256)) * 2048
            (mountpoint / "database.bin").write_bytes(payload)
            command("sync", "-f", mountpoint)
            command("udevadm", "settle")

            filesystem = repart.describe_filesystem(partition, 1)
            self.assertEqual(filesystem["type"], "crypto_LUKS")
            self.assertEqual(filesystem["version"], str(version))
            self.assertEqual(filesystem["device_bytes"], partition_bytes)
            self.assertEqual(filesystem["mapping"]["type"], "ext4")
            self.assertEqual(filesystem["mapping"]["mountpoint"], str(mountpoint))
            self.assertEqual(filesystem["restricted_mount_flags"], ["nodev", "noexec", "nosuid"])
            donor = self.root / f"donor-luks{version}"
            donor.mkdir()
            store = FileStore(donor)
            with self.assertRaisesRegex(ValueError, "active block holder"):
                filesystems.archive_fs(store, version, partition, filesystem, partition_bytes)
            self.assertEqual(list(donor.iterdir()), [])
            self.unmount(mountpoint)
            self.close_mapper(mapper_name)

            entry = filesystems.archive_fs(store, version, partition, filesystem, partition_bytes)
            self.assertEqual(entry["archive_format"], "luks-raw")
            self.assertEqual(entry["archive"], f"{version}.luks")
            self.assertEqual(entry["luks_uuid"], filesystem["uuid"].lower())
            self.assertEqual(entry["luks_version"], version)
            self.assertEqual(entry["archive_bytes"], partition_bytes)
            with filesystems.verify_archive(store, version, entry) as verified:
                self.assertTrue(verified.matches(version, entry))

            small_image = self.root / f"luks{version}-small-target.img"
            sentinel = b"same-size-refusal-preserves-target\0" * 128
            with small_image.open("wb") as target:
                target.write(sentinel)
                target.truncate(partition_bytes // 2)
            small_loop = command("losetup", "--show", "--find", small_image, capture=True)
            self.loop_devices.append(small_loop)
            with self.assertRaisesRegex(ValueError, "LUKS resize is not supported"):
                filesystems.restore_fs(store, version, small_loop, filesystem, entry)
            with small_image.open("rb") as target:
                self.assertEqual(target.read(len(sentinel)), sentinel)

            before = json.loads(command("sfdisk", "--json", disk, capture=True))["partitiontable"]
            self.assertEqual(before["partitions"][0]["start"], 2048)
            partition_uuid = before["partitions"][0]["uuid"]
            partition_path = before["partitions"][0]["node"]
            self.move_partition(disk, partition, 147456)
            after = json.loads(command("sfdisk", "--json", disk, capture=True))["partitiontable"]
            self.assertEqual(after["partitions"][0]["start"], 147456)
            self.assertEqual(after["partitions"][0]["uuid"], partition_uuid)
            self.assertEqual(after["partitions"][0]["node"], partition_path)
            self.assertEqual(int(command("blockdev", "--getsize64", partition, capture=True)),
                             partition_bytes)
            filesystems.restore_fs(store, version, partition, filesystem, entry)
            with partition.open("rb", buffering=0) as restored:
                self.assertEqual(hashlib.file_digest(restored, "sha256").hexdigest(), entry["sha256"])
            with filesystems.verify_archive(store, version, entry) as verified:
                with mock.patch.object(filesystems, "verify_archive",
                                       side_effect=AssertionError("archive was verified twice")):
                    filesystems.restore_fs(store, version, partition, filesystem, entry,
                                           verified_archive=verified)

            archive_path = donor / f"{entry['archive']}.part00000000"
            with archive_path.open("r+b") as archive:
                archive.seek(8)
                original = archive.read(1)
                archive.seek(8)
                archive.write(bytes([original[0] ^ 0xFF]))
            with self.assertRaisesRegex(ValueError, "failed integrity verification"):
                filesystems.restore_fs(store, version, partition, filesystem, entry)
            with partition.open("rb", buffering=0) as restored:
                self.assertEqual(hashlib.file_digest(restored, "sha256").hexdigest(), entry["sha256"])

            self.open_mapper(key, partition, mapper_name)
            mountpoint.rmdir()
            self.mount(mapped, "ext4", mountpoint, True, None)
            repart.verify_luks_mapping(partition, 1, filesystem)
            self.assertEqual((mountpoint / "database.bin").read_bytes(), payload)
            self.unmount(mountpoint)
            self.close_mapper(mapper_name)
        finally:
            for path in reversed(self.mountpoints[mount_mark:]):
                subprocess.run(["umount", str(path)], check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            del self.mountpoints[mount_mark:]
            for mapper in reversed(self.mappers[mapper_mark:]):
                subprocess.run(["cryptsetup", "close", mapper], check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            del self.mappers[mapper_mark:]
            for loop in self.loop_devices[loop_mark:]:
                subprocess.run(["losetup", "-d", loop], check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            del self.loop_devices[loop_mark:]

    def test_luks_raw_archive_relocates_luks1_and_luks2_without_unlocking_in_maintenance(self):
        for version in (1, 2):
            with self.subTest(luks_version=version):
                self.exercise_luks_raw_relocation(version)

    def test_archive_rejects_insufficient_restore_capacity_before_donor_write(self):
        _, loop, descriptor = self.make_loop(
            "too-small", "ext4", 320 * filesystems.MIB, "archive-ext4", None
        )
        mountpoint = self.root / "too-small-mount"
        self.mount(loop, "ext4", mountpoint, True, None)
        self.create_seed(mountpoint, "ext4")
        command("sync", "-f", mountpoint)
        self.unmount(mountpoint)
        donor = self.root / "empty-donor"
        donor.mkdir()
        with self.assertRaisesRegex(ValueError, "needs at least"):
            filesystems.archive_fs(FileStore(donor), 9, loop, descriptor, 1)
        self.assertEqual(list(donor.iterdir()), [])

    def test_sparse_file_can_exceed_the_destination_partition_size(self):
        donor = self.root / "sparse-donor"
        donor.mkdir()
        store = FileStore(donor)
        sparse_offset = 64 * 1024 * filesystems.MIB
        for number, (kind, size, label, _) in enumerate(FORMATS[:2], 1):
            with self.subTest(kind=kind):
                _, source, filesystem = self.make_loop(f"sparse-source-{kind}", kind, size, label, None)
                mountpoint = self.root / f"sparse-before-{kind}"
                self.mount(source, kind, mountpoint, True, None)
                with (mountpoint / "payload").open("wb") as stream:
                    stream.write(b"first extent")
                    stream.seek(sparse_offset)
                    stream.write(b"last extent")
                self.unmount(mountpoint)

                capacity = (128 if kind == "ext4" else 384) * filesystems.MIB
                entry = filesystems.archive_fs(store, number, source, filesystem, capacity)
                self.assertGreater(entry["logical_bytes"], capacity)
                self.assertLess(entry["archive_bytes"], filesystems.MIB)
                self.assertEqual(entry["tree_digest_version"],
                                 filesystems.XFS_PROJECT_TREE_DIGEST_VERSION if kind == "xfs" else
                                 filesystems.SPARSE_TREE_DIGEST_VERSION)
                _, destination, _ = self.make_loop(f"sparse-target-{kind}", kind, capacity, "empty", None)
                filesystems.restore_fs(store, number, destination, filesystem, entry)
                restored = self.root / f"sparse-after-{kind}"
                self.mount(destination, kind, restored, False, None)
                file = restored / "payload"
                self.assertEqual(file.stat().st_size, sparse_offset + len(b"last extent"))
                self.assertLess(file.stat().st_blocks * 512, filesystems.MIB)
                with file.open("rb") as stream:
                    self.assertEqual(stream.read(len(b"first extent")), b"first extent")
                    stream.seek(sparse_offset)
                    self.assertEqual(stream.read(), b"last extent")
                self.unmount(restored)
                filesystems.verify_restored_filesystem(
                    destination, filesystem, entry, store=store, number=number,
                )

    def test_zstd_archives_stream_and_restore_real_ext4_and_xfs(self):
        store_dir = self.root / "compressed-donor"
        store_dir.mkdir()
        store = FileStore(store_dir)
        for number, (kind, size, label, _) in enumerate(FORMATS[:2], 1):
            with self.subTest(kind=kind):
                _, source, filesystem = self.make_loop(f"source-{kind}", kind, size, label, None)
                root = self.root / f"source-mount-{kind}"
                self.mount(source, kind, root, True, None)
                self.create_seed(root, kind)
                payload = b"same archive data across many disk blocks\n" * 100_000
                (root / "batch.log").write_bytes(payload)
                self.unmount(root)
                filesystem["archive_compression"] = "zstd"
                entry = filesystems.archive_fs(store, number, source, filesystem, size)
                self.assertTrue(entry["archive"].endswith(".zst"))
                self.assertEqual(entry["archive_compression"], "zstd")
                self.assertLess(entry["archive_bytes"], len(payload) // 2)
                self.assertEqual(
                    (store_dir / f"{entry['archive']}.part00000000").read_bytes()[:4],
                    b"\x28\xb5\x2f\xfd",
                )
                _, destination, _ = self.make_loop(f"destination-{kind}", kind, size, "empty", None)
                with self.assertRaisesRegex(ValueError, "compression differs"):
                    filesystems.restore_fs(store, number, destination, {**filesystem, "archive_compression": "none"}, entry)
                filesystems.restore_fs(store, number, destination, filesystem, entry)
                restored = self.root / f"restored-{kind}"
                self.mount(destination, kind, restored, False, None)
                self.assertEqual((restored / "batch.log").read_bytes(), payload)
                self.unmount(restored)

    def test_corrupt_archive_is_rejected_before_target_is_formatted(self):
        image, loop, descriptor = self.make_loop(
            "integrity-source", "ext4", 320 * filesystems.MIB, "archive-ext4", None
        )
        mountpoint = self.root / "integrity-mount"
        self.mount(loop, "ext4", mountpoint, True, None)
        self.create_seed(mountpoint, "ext4")
        self.unmount(mountpoint)
        donor = self.root / "integrity-donor"
        donor.mkdir()
        store = FileStore(donor)
        entry = filesystems.archive_fs(store, 3, loop, descriptor, image.stat().st_size)

        target = self.root / "sentinel-target.img"
        sentinel = b"preserve-until-archive-verification\0" * 64
        target.write_bytes(sentinel)
        with (donor / f"{entry['archive']}.part00000000").open("r+b") as archive:
            archive.seek(0)
            archive.write(b"X")
        with self.assertRaisesRegex(ValueError, "failed integrity verification"):
            filesystems.restore_fs(store, 3, target, descriptor, entry)
        self.assertEqual(target.read_bytes(), sentinel)

    def test_rejects_ext4_project_quota_and_inline_features(self):
        feature_lists = (
            "Filesystem features: has_journal ext_attr extent project",
            "Filesystem features: has_journal ext_attr extent inline_data",
        )
        for listing, expected in zip(feature_lists, ("project", "inline_data"), strict=True):
            with self.subTest(feature=expected), mock.patch(
                "filesystems.capture",
                return_value=listing + "\nBlock size: 4096\nInode size: 256\n"
                "Block count: 1000\nReserved block count: 50",
            ):
                with self.assertRaisesRegex(ValueError, expected):
                    filesystems.ext4_options("/dev/null")

    def test_xfs_archive_restores_distinct_nanosecond_atime_and_mtime(self):
        store_dir = self.root / "xfs-timestamp-donor"
        store_dir.mkdir()
        store = FileStore(store_dir)
        _, source, filesystem = self.make_loop(
            "xfs-timestamp-source", "xfs", 512 * filesystems.MIB, "timestamps", None
        )
        source_mount = self.root / "xfs-timestamp-source-mount"
        self.mount(source, "xfs", source_mount, True, None)
        self.create_seed(source_mount, "xfs")
        expected = {
            ".": (1_700_000_000_123_456_789, 1_701_000_000_987_654_321),
            "srv": (1_702_000_000_234_567_891, 1_703_000_000_876_543_219),
            "srv/payload.bin": (1_704_000_000_345_678_912, 1_705_000_000_765_432_198),
            "srv/payload-symlink": (1_706_000_000_456_789_123, 1_707_000_000_654_321_987),
        }
        for relative, timestamps in expected.items():
            path = source_mount if relative == "." else source_mount / relative
            os.utime(path, ns=timestamps, follow_symlinks=False)
        self.unmount(source_mount)

        entry = filesystems.archive_fs(
            store, 1, source, filesystem, 512 * filesystems.MIB
        )
        _, destination, _ = self.make_loop(
            "xfs-timestamp-destination", "xfs", 512 * filesystems.MIB, "empty", None
        )
        with mock.patch.object(
                filesystems, "restore_timestamp_metadata",
                wraps=filesystems.restore_timestamp_metadata) as restore_timestamps:
            filesystems.restore_fs(store, 1, destination, filesystem, entry)
        self.assertTrue(restore_timestamps.call_args.kwargs["verify_readback"])
        destination_mount = self.root / "xfs-timestamp-destination-mount"
        self.mount(destination, "xfs", destination_mount, False, None)

        for relative, timestamps in expected.items():
            path = destination_mount if relative == "." else destination_mount / relative
            metadata = path.lstat()
            with self.subTest(path=relative):
                self.assertEqual((metadata.st_atime_ns, metadata.st_mtime_ns), timestamps)
        self.unmount(destination_mount)


class FilesystemOptionTests(unittest.TestCase):
    def test_fat_cluster_size_comes_from_the_boot_sector(self):
        sector = bytearray(512)
        sector[13] = 4
        sector[510:512] = b"\x55\xaa"
        with tempfile.NamedTemporaryFile() as image:
            image.write(sector)
            image.flush()
            options = filesystems.filesystem_features(image.name, {
                "type": "vfat", "version": "FAT32", "uuid": "1234-ABCD",
            })
        self.assertEqual(options, ["-F", "32", "-s", "4"])

    def test_fat_cluster_size_rejects_non_power_of_two(self):
        sector = bytearray(512)
        sector[13] = 3
        sector[510:512] = b"\x55\xaa"
        with tempfile.NamedTemporaryFile() as image:
            image.write(sector)
            image.flush()
            with self.assertRaisesRegex(ValueError, "cluster size"):
                filesystems.filesystem_features(image.name, {
                    "type": "vfat", "version": "FAT16", "uuid": "1234-ABCD",
                })


if __name__ == "__main__":
    unittest.main(verbosity=2)
