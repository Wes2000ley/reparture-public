"""Capacity estimates and exact disposable restore rehearsals."""

import contextlib
import errno
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
import uuid
from unittest import mock

import filesystems
from donors import ArchiveStore, DonorError, OBJECT_NAME, _ArchivePartStore




class FileStore(_ArchivePartStore):
    def __init__(self, root):
        self.root = Path(root)
        self.directory = self.root
        self.read_only = False
        self._plan = {"filesystems": {}}
        self._written = {}
        self._verified = {}

    def _name(self, name):
        if not isinstance(name, str) or not OBJECT_NAME.fullmatch(name):
            raise DonorError("archive object name is invalid")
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


class RemoteStoreView:
    def __init__(self, backing):
        self.directory = "backup:capacity-test"
        self.read_only = True
        self.backing = backing

    def read(self, name, **kwargs):
        return self.backing.read(name, **kwargs)


class CapacityEstimateTest(unittest.TestCase):
    def test_capacity_result_reports_measured_components_as_an_estimate(self):
        measurement = {
            "entries": 4,
            "unique_inodes": 3,
            "allocated_bytes": 2 * filesystems.MIB,
            "logical_bytes": 4 * filesystems.MIB,
            "directory_entry_bytes": 5000,
            "xattr_bytes": 300,
            "xattr_inodes": 1,
            "symlink_bytes": 24,
        }
        filesystem = {"type": "ext4", "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179"}
        options = ["-b", "4096", "-I", "256", "-N", "4"]

        with mock.patch.object(filesystems, "make_filesystem") as make:
            result = filesystems.destination_capacity(
                filesystem, measurement, 256 * filesystems.MIB, options
            )

        self.assertEqual(result["capacity_status"], "estimate")
        self.assertTrue(result["rehearsal_required"])
        self.assertEqual(result["estimated_data_bytes"], 2 * filesystems.MIB)
        self.assertEqual(result["estimated_inode_bytes"], 3 * 256)
        self.assertEqual(result["estimated_directory_bytes"], 8192)
        self.assertEqual(result["estimated_xattr_bytes"], 300)
        self.assertEqual(result["estimated_xattr_block_bytes"], 4096)
        self.assertGreater(result["estimated_minimum_bytes"], result["estimated_data_bytes"])
        make.assert_called_once()
        self.assertTrue(make.call_args.kwargs["dry_run"])

    def test_allocated_data_lower_bound_refuses_before_formatter_probe(self):
        measurement = {
            "unique_inodes": 1,
            "allocated_bytes": 4096,
            "logical_bytes": 4096,
            "directory_entry_bytes": 0,
            "xattr_bytes": 0,
            "symlink_bytes": 0,
        }
        filesystem = {"type": "ext4", "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179"}
        with mock.patch.object(filesystems, "make_filesystem") as make:
            with self.assertRaisesRegex(ValueError, "needs at least 4096 bytes of allocated file data"):
                filesystems.destination_capacity(filesystem, measurement, 2048, ["-I", "256"])
        make.assert_not_called()

    def test_xfs_inode_size_is_read_from_combined_formatter_options(self):
        options = ["-b", "size=4096", "-s", "size=512", "-i",
                   "sparse=1,projid32bit=1,size=256,maxpct=25"]
        self.assertEqual(filesystems._option_group_integer(options, "-i", "size", 512), 256)


class CapacityRehearsalUnitTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="unit-")
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)

    def tearDown(self):
        self.temporary.cleanup()

    def filesystem(self):
        return {"type": "ext4", "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179", "label": "test"}

    def test_rehearsal_formats_exact_bytes_restores_and_removes_its_image(self):
        image_bytes = 96 * filesystems.MIB
        entry = {"filesystem_type": "ext4", "sha256": "a" * 64,
                 "archive": "9.tar", "options": []}
        verified = filesystems.VerifiedArchive("9", entry, {})
        transaction = "1234567890abcdef1234567890abcdef"
        observed = {}

        def attach(*arguments):
            self.assertEqual(arguments[:3], ("losetup", "--find", "--show"))
            image = Path(arguments[3])
            self.assertEqual(image.stat().st_size, image_bytes)
            self.assertEqual(stat.S_IMODE(image.stat().st_mode), 0o600)
            observed["image"] = image
            return "/dev/loop-repart-test"

        with mock.patch.object(filesystems, "_scratch_mount", return_value=("/dev/scratch", "ext4", "rw")), \
                mock.patch.object(filesystems, "capture", side_effect=attach) as capture, \
                mock.patch.object(filesystems, "restore_fs") as restore, \
                mock.patch.object(filesystems, "make_filesystem") as make, \
                mock.patch.object(filesystems, "verify_identity"), \
                mock.patch.object(filesystems, "run") as run:
            result = filesystems.qualify_restore_capacity(
                FileStore(self.root), "9", self.filesystem(), entry, image_bytes,
                self.root, transaction=transaction, verified_archive=verified,
            )

        self.assertEqual(result, {
            "capacity_status": "verified",
            "destination_bytes": image_bytes,
            "archive_sha256": "a" * 64,
            "filesystem_type": "ext4",
            "format_overhead_bytes": 0,
            "restore_space_lower_bound_bytes": 0,
            "scratch_image_allocated_bytes": 0,
            "scratch_image_sparse": True,
        })
        restore.assert_called_once_with(
            mock.ANY, "9", "/dev/loop-repart-test", self.filesystem(), entry,
            verified_archive=verified, preformatted=True,
        )
        run.assert_called_once_with("losetup", "--detach", "/dev/loop-repart-test")
        make.assert_called_once_with("/dev/loop-repart-test", self.filesystem(), [])
        capture.assert_called_once()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_restore_detaches_loop_and_removes_only_private_scratch(self):
        image_bytes = 64 * filesystems.MIB
        entry = {"filesystem_type": "ext4", "sha256": "a" * 64,
                 "archive": "9.tar", "options": []}
        verified = filesystems.VerifiedArchive("9", entry, {})
        with mock.patch.object(filesystems, "_scratch_mount",
                               return_value=("/dev/scratch", "ext4", "rw")), \
                mock.patch.object(filesystems, "capture", return_value="/dev/loop-repart-test"), \
                mock.patch.object(filesystems, "make_filesystem"), \
                mock.patch.object(filesystems, "verify_identity"), \
                mock.patch.object(filesystems, "restore_fs", side_effect=ValueError("archive did not fit")), \
                mock.patch.object(filesystems, "run") as run:
            with self.assertRaisesRegex(ValueError, "archive did not fit"):
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "9", self.filesystem(), entry, image_bytes,
                    self.root, transaction="1234567890abcdef1234567890abcdef",
                    verified_archive=verified,
                )
        run.assert_called_once_with("losetup", "--detach", "/dev/loop-repart-test")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_network_formatter_error_survives_deferred_scratch_removal(self):
        entry = {"filesystem_type": "ext4", "sha256": "a" * 64,
                 "archive": "9.tar", "options": []}
        verified = filesystems.VerifiedArchive("9", entry, {})
        remove = Path.rmdir
        delays = []

        def retry_once(path):
            if not delays:
                delays.append(path)
                raise OSError(errno.ENOTEMPTY, "NFS retained a closing file reference")
            remove(path)

        result = subprocess.CalledProcessError(1, ["mke2fs"])
        with mock.patch.object(filesystems, "_scratch_mount", return_value=("server:/", "nfs4", "rw")), \
                mock.patch.object(filesystems, "capture", side_effect=["/dev/loop-repart-test",
                                                                        "/dev/loop-repart-test", ""]) as capture, \
                mock.patch.object(filesystems, "make_filesystem", side_effect=result), \
                mock.patch.object(filesystems, "run") as run, \
                mock.patch.object(Path, "rmdir", retry_once):
            with self.assertRaisesRegex(ValueError, "could not format .* nfs4 scratch had .* free bytes") as error:
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "9", self.filesystem(), entry, 64 * filesystems.MIB,
                    self.root, transaction="1234567890abcdef1234567890abcdef", verified_archive=verified,
                )
        self.assertIs(error.exception.__cause__, result)
        run.assert_called_once_with("losetup", "--detach", "/dev/loop-repart-test")
        image = delays[0] / "target.img"
        self.assertEqual(capture.call_args_list, [mock.call("losetup", "--find", "--show", image),
                                                  mock.call("losetup", "--associated", image),
                                                  mock.call("losetup", "--associated", image)])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_sparse_network_scratch_accepts_an_image_larger_than_free_space(self):
        image_bytes = 8 * 1024**3
        entry = {
            "filesystem_type": "ext4",
            "sha256": "a" * 64,
            "archive": "9.tar",
            "options": [],
            "capacity": {
                "destination_bytes": image_bytes,
                "estimated_data_bytes": 4096,
                "estimated_inode_bytes": 256,
                "estimated_directory_bytes": 4096,
                "estimated_xattr_bytes": 0,
                "estimated_xattr_block_bytes": 0,
                "estimated_symlink_bytes": 0,
                "estimated_filesystem_reserve_bytes": 4096,
            },
        }
        verified = filesystems.VerifiedArchive("9", entry, {})
        transaction = "1234567890abcdef1234567890abcdef"
        observed = {}

        def attach(*arguments):
            if arguments[:2] == ("losetup", "--associated"):
                return ""
            image = Path(arguments[3])
            observed["image_bytes"] = image.stat().st_size
            observed["allocated_bytes"] = image.stat().st_blocks * 512
            self.assertEqual(observed["image_bytes"], image_bytes)
            return "/dev/loop-repart-test"

        limited_space = mock.Mock(f_bavail=128 * filesystems.MIB, f_frsize=1)
        with mock.patch.object(filesystems, "_scratch_mount",
                               return_value=("server:/export", "nfs4", "rw,relatime")), \
                mock.patch.object(filesystems, "capture", side_effect=attach), \
                mock.patch.object(filesystems, "restore_fs") as restore, \
                mock.patch.object(filesystems, "make_filesystem"), \
                mock.patch.object(filesystems, "verify_identity"), \
                mock.patch.object(filesystems, "run"), \
                mock.patch.object(filesystems.os, "statvfs", return_value=limited_space):
            result = filesystems.qualify_restore_capacity(
                FileStore(self.root), "9", self.filesystem(), entry, image_bytes,
                self.root, transaction=transaction, verified_archive=verified,
            )

        self.assertLess(observed["allocated_bytes"], image_bytes)
        self.assertLess(limited_space.f_bavail * limited_space.f_frsize, image_bytes)
        self.assertTrue(result["scratch_image_sparse"])
        self.assertEqual(result["scratch_image_allocated_bytes"], 0)
        restore.assert_called_once_with(
            mock.ANY, "9", "/dev/loop-repart-test", self.filesystem(), entry,
            verified_archive=verified, preformatted=True,
        )
        self.assertEqual(list(self.root.iterdir()), [])

    def test_dense_network_scratch_reports_enospc_before_formatting(self):
        image_bytes = 8 * 1024**3
        entry = {
            "filesystem_type": "ext4",
            "sha256": "a" * 64,
            "archive": "9.tar",
            "options": [],
            "capacity": {"destination_bytes": image_bytes},
        }
        verified = filesystems.VerifiedArchive("9", entry, {})
        with mock.patch.object(filesystems, "_scratch_mount",
                               return_value=("server:/export", "cifs", "rw,relatime")), \
                mock.patch.object(filesystems.os, "ftruncate",
                                  side_effect=OSError(28, "No space left on device")), \
                mock.patch.object(filesystems, "capture") as capture, \
                mock.patch.object(filesystems, "make_filesystem") as make:
            with self.assertRaisesRegex(ValueError, "cifs scratch cannot create the exact"):
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "9", self.filesystem(), entry, image_bytes,
                    self.root, transaction="1234567890abcdef1234567890abcdef",
                    verified_archive=verified,
                )

        capture.assert_not_called()
        make.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_fat_backing_scratch_requires_the_full_target_image_size(self):
        image_bytes = 64 * filesystems.MIB
        filesystem = {
            "type": "vfat",
            "uuid": "ABCD-1234",
            "version": "FAT16",
            "label": "CAPACITY",
            "mount_options": {"uid": "0", "gid": "0", "fmask": "0177", "dmask": "0077"},
        }
        entry = {
            "filesystem_type": "vfat",
            "sha256": "a" * 64,
            "archive": "9.tar",
            "capacity": {
                "destination_bytes": image_bytes,
                "estimated_data_bytes": 4096,
                "estimated_inode_bytes": 0,
                "estimated_directory_bytes": 4096,
                "estimated_xattr_bytes": 0,
                "estimated_xattr_block_bytes": 0,
                "estimated_symlink_bytes": 0,
                "estimated_filesystem_reserve_bytes": filesystems.MIB,
            },
        }
        verified = filesystems.VerifiedArchive("9", entry, {})
        with mock.patch("filesystems._scratch_mount", return_value=("/dev/donor", "vfat", "rw")), \
                mock.patch("filesystems.os.statvfs", return_value=mock.Mock(
                    f_bavail=32 * filesystems.MIB, f_frsize=1)), \
                mock.patch.object(filesystems, "capture") as capture, \
                mock.patch.object(filesystems, "make_filesystem") as make:
            with self.assertRaisesRegex(ValueError, "vfat scratch has .* exact target image"):
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "9", filesystem, entry, image_bytes,
                    self.root, transaction="1234567890abcdef1234567890abcdef",
                    verified_archive=verified,
                )
        capture.assert_not_called()
        make.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_rehearsal_preserves_unexpected_stale_scratch(self):
        transaction = "1234567890abcdef1234567890abcdef"
        stale = self.root / f".repart-capacity-{transaction}-9-old"
        stale.mkdir(mode=0o700)
        (stale / "operator-data").write_text("keep")
        with self.assertRaisesRegex(ValueError, "unexpected path"):
            filesystems.qualify_restore_capacity(
                FileStore(self.root), "9", self.filesystem(),
                {"filesystem_type": "ext4", "sha256": "a" * 64},
                64 * filesystems.MIB, self.root, transaction=transaction,
            )
        self.assertEqual((stale / "operator-data").read_text(), "keep")

    def test_rehearsal_preserves_stale_image_attached_to_a_loop(self):
        transaction = "1234567890abcdef1234567890abcdef"
        stale = self.root / f".repart-capacity-{transaction}-9-old"
        stale.mkdir(mode=0o700)
        image = stale / "target.img"
        image.write_bytes(b"in-use image")
        image.chmod(0o600)
        with mock.patch.object(filesystems, "capture", return_value="/dev/loop-test") as capture:
            with self.assertRaisesRegex(ValueError, "still attached to a loop device"):
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "9", self.filesystem(),
                    {"filesystem_type": "ext4", "sha256": "a" * 64},
                    64 * filesystems.MIB, self.root, transaction=transaction,
                )
        capture.assert_called_once_with("losetup", "--associated", image)
        self.assertEqual(image.read_bytes(), b"in-use image")


class ScratchSelectionTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="scratch-")
        self.root = Path(self.temporary.name) / "donor"
        self.root.mkdir(mode=0o700)
        self.entry = {
            "filesystem_type": "ext4",
            "allocated_bytes": 4096,
            "capacity": {
                "destination_bytes": 8 * 1024**3,
                "estimated_data_bytes": 4096,
                "estimated_inode_bytes": 1024,
                "estimated_directory_bytes": 4096,
                "estimated_xattr_bytes": 128,
                "estimated_xattr_block_bytes": 0,
                "estimated_symlink_bytes": 0,
                "estimated_filesystem_reserve_bytes": 4096,
            },
        }

    def tearDown(self):
        self.temporary.cleanup()

    @staticmethod
    def free_space(bytes_available):
        return mock.Mock(f_bavail=bytes_available, f_frsize=1)

    def test_prefers_a_writable_donor_on_a_separate_physical_disk(self):
        store = mock.Mock(directory=self.root, read_only=False)
        donor_mount = ("/dev/donor1", "ext4", "rw,relatime")
        transaction = "11111111111111111111111111111111"
        with mock.patch("filesystems._scratch_mount", return_value=donor_mount), \
                mock.patch("filesystems._scratch_is_independent", return_value=True), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(1024 * 1024)), \
                mock.patch("donors.leaf_disks"):
            with filesystems.capacity_rehearsal_scratch(
                    store, self.entry, ["/dev/target"], transaction, "9") as scratch:
                self.assertEqual(scratch, self.root.parent / f".repart-capacity-{transaction}")

    def test_shared_donor_disk_falls_back_to_sized_run_tmpfs(self):
        store = mock.Mock(directory=self.root, read_only=False)
        mounts = iter((
            ("/dev/donor1", "ext4", "rw,relatime"),
            ("tmpfs", "tmpfs", "rw,nosuid,nodev"),
        ))
        transaction = "22222222222222222222222222222222"
        with mock.patch("filesystems._scratch_mount", side_effect=lambda path: next(mounts)), \
                mock.patch("filesystems._scratch_is_independent", return_value=False), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(1024 * 1024)), \
                mock.patch("donors.leaf_disks"):
            with filesystems.capacity_rehearsal_scratch(
                    store, self.entry, ["/dev/target"], transaction, "9") as scratch:
                self.assertEqual(scratch, Path("/run") / f".repart-capacity-{transaction}")

    def test_insufficient_donor_and_run_space_fails_with_required_bytes(self):
        store = mock.Mock(directory=self.root, read_only=False)
        mounts = iter((
            ("/dev/donor1", "ext4", "rw,relatime"),
            ("tmpfs", "tmpfs", "rw,nosuid,nodev"),
        ))
        transaction = "33333333333333333333333333333333"
        with mock.patch("filesystems._scratch_mount", side_effect=lambda path: next(mounts)), \
                mock.patch("filesystems._scratch_is_independent", return_value=True), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(1)), \
                mock.patch("donors.leaf_disks"):
            with self.assertRaisesRegex(ValueError, "needs at least 13440 bytes"):
                with filesystems.capacity_rehearsal_scratch(
                        store, self.entry, ["/dev/target"], transaction, "9"):
                    self.fail("scratch selection should not yield")

    def test_remote_store_uses_run_when_tmpfs_has_room(self):
        store = mock.Mock(directory="backup:transaction", remote=True, read_only=False)
        transaction = "44444444444444444444444444444444"
        with mock.patch("filesystems._scratch_mount",
                        return_value=("tmpfs", "tmpfs", "rw,nosuid,nodev")), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(1024 * 1024)):
            with filesystems.capacity_rehearsal_scratch(
                    store, self.entry, [], transaction, "9") as scratch:
                self.assertEqual(scratch, Path("/run") / f".repart-capacity-{transaction}")

    def test_sparse_nfs_and_cifs_donors_need_only_measured_restore_space(self):
        required = filesystems._restore_space_preflight(self.entry)
        self.assertLess(required, self.entry["capacity"]["destination_bytes"])
        for number, filesystem in (("6", "nfs4"), ("7", "cifs")):
            with self.subTest(filesystem=filesystem):
                store = mock.Mock(directory=self.root, read_only=False)
                transaction = f"{int(number):032x}"
                scratch_parent = self.root.parent / f".repart-capacity-{transaction}"
                try:
                    with mock.patch("filesystems._scratch_mount",
                                    return_value=("server:/export", filesystem, "rw,relatime")), \
                            mock.patch("filesystems.os.statvfs",
                                       return_value=self.free_space(required + 1024)):
                        with filesystems.capacity_rehearsal_scratch(
                                store, self.entry, [], transaction, number) as scratch:
                            self.assertEqual(scratch, scratch_parent)
                            self.assertLess(
                                os.statvfs(scratch).f_bavail * os.statvfs(scratch).f_frsize,
                                self.entry["capacity"]["destination_bytes"],
                            )
                finally:
                    if scratch_parent.exists():
                        scratch_parent.rmdir()

    def test_remote_scratch_replay_cleans_interrupted_later_approved_filesystem(self):
        transaction = "77777777777777777777777777777777"
        remote_root = self.root / "nfs-scratch"
        remote_root.mkdir(mode=0o700)
        remote_trial = remote_root / f".repart-capacity-{transaction}"
        remote_trial.mkdir(mode=0o700)
        stale = remote_trial / f".repart-capacity-{transaction}-2-interrupted"
        stale.mkdir(mode=0o700)
        image = stale / "target.img"
        image.write_bytes(b"partial later-filesystem rehearsal")
        image.chmod(0o600)
        store = mock.Mock(directory="backup:transaction", remote=True, read_only=True)

        with mock.patch("filesystems._scratch_mount",
                        return_value=("server:/scratch", "nfs4", "rw,relatime")), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(1024 * 1024)), \
                mock.patch.object(filesystems, "capture", return_value="") as capture:
            with filesystems.capacity_rehearsal_scratch(
                    store, self.entry, [], transaction, "1", remote_scratch=remote_root,
                    approved_rehearsal_numbers=("1", "2")) as scratch:
                self.assertEqual(scratch, remote_trial)
                self.assertFalse(stale.exists())
                self.assertEqual(list(remote_trial.iterdir()), [])

        self.assertFalse(remote_trial.exists())
        capture.assert_called_once_with("losetup", "--associated", image)

    def test_remote_scratch_preserves_unapproved_stale_data_and_falls_back_safely(self):
        transaction = "88888888888888888888888888888888"
        remote_root = self.root / "nfs-scratch"
        remote_root.mkdir(mode=0o700)
        remote_trial = remote_root / f".repart-capacity-{transaction}"
        remote_trial.mkdir(mode=0o700)
        approved_stale = remote_trial / f".repart-capacity-{transaction}-2-interrupted"
        approved_stale.mkdir(mode=0o700)
        image = approved_stale / "target.img"
        image.write_bytes(b"partial approved rehearsal")
        image.chmod(0o600)
        unapproved_stale = remote_trial / f".repart-capacity-{transaction}-9-operator"
        unapproved_stale.mkdir(mode=0o700)
        operator_data = unapproved_stale / "operator-data"
        operator_data.write_text("preserve unknown content")
        run_trial = self.root / "run" / f".repart-capacity-{transaction}"
        run_trial.parent.mkdir(mode=0o700)
        run_trial.mkdir(mode=0o700)
        store = mock.Mock(directory="backup:transaction", remote=True, read_only=True)
        prepare_scratch = filesystems._prepare_capacity_scratch

        def prepare_for_test(parent, candidate_transaction, *, owner_uid=0):
            if Path(parent) == Path("/run"):
                return run_trial
            return prepare_scratch(parent, candidate_transaction, owner_uid=owner_uid)

        def mounted_filesystem(path):
            if Path(path) == remote_root:
                return "server:/scratch", "nfs4", "rw,relatime"
            return "tmpfs", "tmpfs", "rw,nosuid,nodev"

        with mock.patch("filesystems._scratch_mount", side_effect=mounted_filesystem) as mount, \
                mock.patch("filesystems._prepare_capacity_scratch", side_effect=prepare_for_test), \
                mock.patch("filesystems.os.statvfs", return_value=self.free_space(1)), \
                mock.patch.object(filesystems, "capture", return_value="") as capture:
            with self.assertRaisesRegex(
                    ValueError, "configured NFS capacity scratch is unavailable:.*contains unrecognized data"):
                with filesystems.capacity_rehearsal_scratch(
                        store, self.entry, [], transaction, "1", remote_scratch=remote_root,
                        approved_rehearsal_numbers=("1", "2")):
                    self.fail("unknown remote scratch content must not be used")

        self.assertFalse(approved_stale.exists())
        self.assertEqual(operator_data.read_text(), "preserve unknown content")
        self.assertEqual(capture.call_args_list,
                         [mock.call("losetup", "--associated", image)])
        self.assertEqual([call.args[0] for call in mount.call_args_list],
                         [remote_root, Path("/run")])
        self.assertFalse(run_trial.exists())

    def test_fat_donor_uses_run_for_scratch_images_over_4gib(self):
        store = mock.Mock(directory=self.root, read_only=False)
        mounts = iter((
            ("/dev/donor1", "vfat", "rw,relatime"),
            ("tmpfs", "tmpfs", "rw,nosuid,nodev"),
        ))
        transaction = "55555555555555555555555555555555"
        with mock.patch("filesystems._scratch_mount", side_effect=lambda path: next(mounts)), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(16 * 1024**3)):
            with filesystems.capacity_rehearsal_scratch(
                    store, self.entry, ["/dev/target"], transaction, "9") as scratch:
                self.assertEqual(scratch, Path("/run") / f".repart-capacity-{transaction}")

    def test_fat_donor_needs_free_space_for_the_complete_loop_image(self):
        store = mock.Mock(directory=self.root, read_only=False)
        entry = {**self.entry, "capacity": {
            **self.entry["capacity"],
            "destination_bytes": 64 * filesystems.MIB,
        }}
        mounts = iter((
            ("/dev/donor1", "vfat", "rw,relatime"),
            ("tmpfs", "tmpfs", "rw,nosuid,nodev"),
        ))
        transaction = "66666666666666666666666666666666"
        with mock.patch("filesystems._scratch_mount", side_effect=lambda path: next(mounts)), \
                mock.patch("filesystems._scratch_is_independent", return_value=True), \
                mock.patch("filesystems.os.statvfs", side_effect=(
                    self.free_space(32 * filesystems.MIB),
                    self.free_space(128 * filesystems.MIB),
                )), \
                mock.patch("donors.leaf_disks"):
            with filesystems.capacity_rehearsal_scratch(
                    store, entry, ["/dev/target"], transaction, "9") as scratch:
                self.assertEqual(scratch, Path("/run") / f".repart-capacity-{transaction}")

    def test_interrupted_rehearsal_scratch_is_outside_reopened_archive_namespace(self):
        transaction = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        number = "7"
        donor_root = self.root / "donor"
        donor_root.mkdir(mode=0o700)
        archive_parent = donor_root / "repart"
        archive_parent.mkdir(mode=0o700)
        archive_directory = archive_parent / transaction
        archive_directory.mkdir(mode=0o700)
        plan = {"filesystems": {}}
        ArchiveStore(archive_directory).ensure_owned(transaction, plan)

        scratch = archive_parent / f".repart-capacity-{transaction}"
        scratch.mkdir(mode=0o700)
        stale = scratch / f".repart-capacity-{transaction}-{number}-interrupted"
        stale.mkdir(mode=0o700)
        (stale / "target.img").write_bytes(b"partial rehearsal image")
        os.chmod(stale / "target.img", 0o600)

        # A simulated power cut leaves only the sibling scratch tree. Opening
        # the sealed namespace again must still validate the transaction.
        ArchiveStore(archive_directory, read_only=True).verify_owned(transaction, plan)
        reopened = ArchiveStore(archive_directory)
        reopened.ensure_owned(transaction, plan)
        entry = {
            "filesystem_type": "ext4",
            "archive_format": "tar-pax",
            "archive": f"{number}.tar",
            "sha256": "a" * 64,
            "archive_bytes": 1,
            "options": [],
            "capacity": {
                "destination_bytes": 64 * filesystems.MIB,
                "estimated_data_bytes": 4096,
                "estimated_inode_bytes": 256,
                "estimated_directory_bytes": 4096,
                "estimated_xattr_bytes": 0,
                "estimated_xattr_block_bytes": 0,
                "estimated_symlink_bytes": 0,
                "estimated_filesystem_reserve_bytes": 4096,
            },
        }
        filesystem = {"type": "ext4", "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179"}
        verified = filesystems.VerifiedArchive(number, entry, {})
        with mock.patch("filesystems._scratch_mount",
                        return_value=("/dev/donor1", "ext4", "rw,relatime")), \
                mock.patch("filesystems._scratch_is_independent", return_value=True), \
                mock.patch("filesystems.os.statvfs",
                           return_value=self.free_space(128 * filesystems.MIB)), \
                mock.patch.object(filesystems, "capture", side_effect=["", "/dev/loop-test"]) as capture, \
                mock.patch.object(filesystems, "make_filesystem"), \
                mock.patch.object(filesystems, "verify_identity"), \
                mock.patch.object(filesystems, "restore_fs") as restore, \
                mock.patch.object(filesystems, "run"):
            with filesystems.capacity_rehearsal_scratch(
                    reopened, entry, ["/dev/target"], transaction, number) as scratch_path:
                self.assertEqual(scratch_path, scratch)
                filesystems.qualify_restore_capacity(
                    reopened, number, filesystem, entry, 64 * filesystems.MIB,
                    scratch_path, transaction=transaction, verified_archive=verified,
                )
                self.assertFalse(stale.exists())
        restore.assert_called_once()
        self.assertEqual(capture.call_args_list[0], mock.call("losetup", "--associated", stale / "target.img"))
        self.assertFalse(scratch.exists())
        ArchiveStore(archive_directory, read_only=True).verify_owned(transaction, plan)


class SourceScratchOwnershipTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="source-scratch-")
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)
        self.transaction = "0123456789abcdef0123456789abcdef"
        self.owner = {
            "transaction": self.transaction,
            "plan": "a" * 64,
            "source_number": "2",
            "target_number": "9",
            "member": 0,
            "partition": 4,
            "partition_uuid": "b" * 36,
            "partition_start": 2048,
            "partition_size": 8192,
            "filesystem_type": "ext4",
            "filesystem_uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179",
        }

    def tearDown(self):
        self.temporary.cleanup()

    def test_durable_owner_receipt_precedes_source_scratch_directory(self):
        original_prepare = filesystems._prepare_capacity_scratch

        def prepare_after_receipt(parent, transaction):
            marker = filesystems._capacity_scratch_owner_path(parent, transaction)
            self.assertTrue(marker.is_file())
            self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
            return original_prepare(parent, transaction)

        with mock.patch.object(filesystems, "_prepare_capacity_scratch", side_effect=prepare_after_receipt):
            scratch = filesystems._source_capacity_scratch(self.root, self.transaction, self.owner)

        self.assertTrue(scratch.is_dir())
        filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", self.owner)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_source_selection_journals_before_scratch_and_clears_after_cleanup(self):
        entry = {
            "filesystem_type": "ext4",
            "allocated_bytes": 4096,
            "capacity": {"estimated_data_bytes": 4096},
            "archive": "2.tar",
            "sha256": "a" * 64,
            "options": [],
        }
        filesystem = {
            "type": "ext4",
            "uuid": self.owner["filesystem_uuid"],
            "label": "source",
            "member": 0,
            "partition": 4,
            "mountpoint": "/home",
        }
        node = self.root / "fake-device"
        node.write_bytes(b"device")
        candidate = {
            "number": "2",
            "node": node,
            "filesystem": filesystem,
            "entry": entry,
            "verified_archive": filesystems.VerifiedArchive("2", entry, {}),
        }
        events = []
        original_prepare = filesystems._prepare_capacity_scratch

        def record(owner):
            events.append(owner)

        def prepare_after_receipt(parent, transaction):
            self.assertEqual(events, [self.owner])
            self.assertTrue(filesystems._capacity_scratch_owner_path(parent, transaction).is_file())
            return original_prepare(parent, transaction)

        store = RemoteStoreView(self.root)
        with mock.patch("filesystems.stat.S_ISBLK", return_value=True), \
                mock.patch("filesystems._source_partition_number", return_value=4), \
                mock.patch("filesystems.require_block_device_offline"), \
                mock.patch("filesystems.verify_identity"), \
                mock.patch("filesystems.mounted", return_value=contextlib.nullcontext(self.root)), \
                mock.patch("filesystems._prepare_capacity_scratch", side_effect=prepare_after_receipt), \
                mock.patch("filesystems.os.statvfs", return_value=mock.Mock(f_bavail=1024 * 1024, f_frsize=1)), \
                mock.patch("donors.leaf_disks", return_value={"target"}):
            with filesystems.capacity_rehearsal_scratch(
                    store, entry, ["/dev/target"], self.transaction, "9", [candidate],
                    source_scratch_owner=lambda _candidate, _target: self.owner,
                    record_source_scratch=record) as scratch:
                self.assertEqual(scratch, self.root / f".repart-capacity-{self.transaction}")
                self.assertTrue(filesystems._capacity_scratch_owner_path(self.root, self.transaction).is_file())

        self.assertEqual(events, [self.owner, None])
        self.assertEqual(list(self.root.iterdir()), [node])

    def test_power_loss_after_owner_receipt_but_before_work_cleans_idempotently(self):
        with mock.patch.object(filesystems, "_prepare_capacity_scratch", side_effect=OSError("simulated cut")):
            with self.assertRaisesRegex(OSError, "simulated cut"):
                filesystems._source_capacity_scratch(self.root, self.transaction, self.owner)

        marker = filesystems._capacity_scratch_owner_path(self.root, self.transaction)
        self.assertTrue(marker.is_file())
        self.assertFalse((self.root / f".repart-capacity-{self.transaction}").exists())
        filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", self.owner)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_recovery_removes_only_a_receipted_trial_and_syncs_it_before_release(self):
        scratch = filesystems._source_capacity_scratch(self.root, self.transaction, self.owner)
        work = scratch / f".repart-capacity-{self.transaction}-9-interrupted"
        work.mkdir(mode=0o700)
        image = work / "target.img"
        image.write_bytes(b"interrupted image")
        image.chmod(0o600)
        order = []
        original_sync = filesystems._sync_directory

        def record_sync(path):
            order.append(("sync", Path(path)))
            original_sync(path)

        with mock.patch.object(filesystems, "capture", return_value=""), \
                mock.patch.object(filesystems, "_sync_directory", side_effect=record_sync):
            filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", self.owner)

        self.assertFalse(image.exists())
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertIn(("sync", work), order)
        self.assertLess(order.index(("sync", work)), order.index(("sync", self.root)))

    def test_wrong_receipt_preserves_the_source_scratch(self):
        scratch = filesystems._source_capacity_scratch(self.root, self.transaction, self.owner)
        (scratch / "user-data").write_text("preserve")
        wrong = {**self.owner, "source_number": "3"}

        with self.assertRaisesRegex(ValueError, "receipt .* is invalid"):
            filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", wrong)

        self.assertEqual((scratch / "user-data").read_text(), "preserve")
        self.assertTrue(filesystems._capacity_scratch_owner_path(self.root, self.transaction).exists())

    def test_unreceipted_directory_and_unknown_trial_content_are_preserved(self):
        scratch = self.root / f".repart-capacity-{self.transaction}"
        scratch.mkdir(mode=0o700)
        (scratch / "user-data").write_text("preserve")
        with self.assertRaisesRegex(ValueError, "has no durable ownership receipt"):
            filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", self.owner)
        self.assertEqual((scratch / "user-data").read_text(), "preserve")

        (scratch / "user-data").unlink()
        scratch.rmdir()
        filesystems._source_capacity_scratch(self.root, self.transaction, self.owner)
        work = scratch / f".repart-capacity-{self.transaction}-9-interrupted"
        work.mkdir(mode=0o700)
        (work / "unexpected").write_text("preserve")
        with self.assertRaisesRegex(ValueError, "unexpected path"):
            filesystems.cleanup_source_capacity_scratch(self.root, self.transaction, "9", self.owner)
        self.assertEqual((work / "unexpected").read_text(), "preserve")


class CapacityRehearsalIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("loop-mounted restore rehearsal requires Fedora WSL root")
        commands = ("losetup", "mount", "umount", "mkfs.ext4", "mkfs.xfs",
                    "mkfs.fat", "fsck.fat", "xfsdump", "xfsrestore", "e2fsck", "xfs_repair")
        for command in commands:
            if subprocess.run(["sh", "-c", f"command -v {command}"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
                raise unittest.SkipTest(f"{command} is unavailable")
        if not Path("/dev/loop-control").exists():
            raise unittest.SkipTest("the Fedora WSL kernel has no loop-control device")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="integration-")
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)
        self.mountpoints = []
        self.loops = []

    def tearDown(self):
        for mountpoint in reversed(self.mountpoints):
            subprocess.run(["umount", str(mountpoint)], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for loop in reversed(self.loops):
            subprocess.run(["losetup", "--detach", loop], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.temporary.cleanup()

    def attach(self, name, size):
        image = self.root / name
        with image.open("wb") as stream:
            stream.truncate(size)
        result = subprocess.run(["losetup", "--find", "--show", image],
                                check=True, text=True, stdout=subprocess.PIPE)
        loop = result.stdout.strip()
        self.loops.append(loop)
        return loop

    def mount(self, loop, kind, name, extra_options=""):
        mountpoint = self.root / name
        mountpoint.mkdir()
        options = "rw,noatime,nodev,nosuid,noexec"
        if extra_options:
            options += "," + extra_options
        subprocess.run(["mount", "-t", kind, "-o", options, loop, str(mountpoint)], check=True)
        self.mountpoints.append(mountpoint)
        return mountpoint

    def unmount(self, mountpoint):
        subprocess.run(["umount", str(mountpoint)], check=True)
        self.mountpoints.remove(mountpoint)

    def test_sealed_ext4_and_xfs_archives_fit_the_exact_target_image(self):
        profiles = (
            ("ext4", 128 * filesystems.MIB),
            ("xfs", 320 * filesystems.MIB),
        )
        donor_path = self.root / "donor"
        donor_path.mkdir(mode=0o700)
        store = FileStore(donor_path)

        for number, (kind, size) in enumerate(profiles, 1):
            with self.subTest(filesystem=kind):
                identifier = str(uuid.uuid4())
                source_loop = self.attach(f"source-{kind}.img", size)
                filesystem = {"type": kind, "uuid": identifier, "label": f"capacity-{kind}"}
                if kind == "ext4":
                    subprocess.run(["mkfs.ext4", "-q", "-F", "-U", identifier,
                                    "-L", filesystem["label"], source_loop], check=True)
                else:
                    subprocess.run(["mkfs.xfs", "-q", "-f", "-m", f"uuid={identifier}",
                                    "-L", filesystem["label"], source_loop], check=True)
                source = self.mount(source_loop, kind, f"source-{kind}")
                payload = source / "payload.bin"
                payload.write_bytes(os.urandom(256 * 1024))
                (source / "nested").mkdir()
                (source / "nested" / "link").symlink_to("../payload.bin")
                subprocess.run(["sync", "-f", str(source)], check=True)
                self.unmount(source)

                entry = filesystems.archive_fs(store, str(number), source_loop,
                                               filesystem, size)
                self.assertEqual(entry["capacity"]["capacity_status"], "estimate")
                verified = filesystems.verify_archive(store, str(number), entry)
                target_source, _, _ = filesystems._scratch_mount(self.root)
                target_disk = Path(target_source)
                self.assertTrue(target_disk.exists() and stat.S_ISBLK(target_disk.stat().st_mode))
                transaction = f"{number:032x}"
                remote_store = RemoteStoreView(store)
                candidate = {
                    "number": str(number),
                    "node": source_loop,
                    "filesystem": {**filesystem, "member": 0, "partition": number},
                    "entry": entry,
                    "verified_archive": verified,
                }
                try:
                    with mock.patch("donors.leaf_disks", return_value={"lab-disk"}):
                        with mock.patch.object(
                                filesystems, "_source_partition_number", return_value=number):
                            with filesystems.capacity_rehearsal_scratch(
                                    remote_store, entry, [target_disk], transaction, str(number),
                                    [candidate]) as scratch_path:
                                result = filesystems.qualify_restore_capacity(
                                    remote_store, str(number), filesystem, entry, size, scratch_path,
                                    transaction=transaction, verified_archive=verified,
                                )
                finally:
                    verified.close()
                self.assertEqual(result["capacity_status"], "verified")
                self.assertEqual(result["destination_bytes"], size)
                self.assertGreaterEqual(result["format_overhead_bytes"], 0)
                self.assertGreaterEqual(
                    result["restore_space_lower_bound_bytes"],
                    entry["capacity"]["estimated_data_bytes"],
                )
                self.assertFalse(list(scratch_path.glob(
                    f".repart-capacity-{transaction}-{number}-*"
                )))

    def test_exact_restore_fits_a_sparse_target_larger_than_its_scratch_filesystem(self):
        source_bytes = 128 * filesystems.MIB
        target_bytes = 2 * 1024**3
        scratch_bytes = 96 * filesystems.MIB
        identifier = "3a6f903b-1bf3-4761-a5cf-06494e0cc179"
        filesystem = {"type": "ext4", "uuid": identifier, "label": "sparse-capacity"}
        source_loop = self.attach("sparse-source.img", source_bytes)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", identifier,
                        "-L", filesystem["label"], source_loop], check=True)
        source = self.mount(source_loop, "ext4", "sparse-source")
        (source / "payload.bin").write_bytes(os.urandom(256 * 1024))
        (source / "nested").mkdir()
        (source / "nested" / "state.txt").write_text("sparse target restore\n")
        subprocess.run(["sync", "-f", str(source)], check=True)
        self.unmount(source)

        scratch_loop = self.attach("small-ext4-scratch.img", scratch_bytes)
        subprocess.run(["mkfs.ext4", "-q", "-F", scratch_loop], check=True)
        scratch = self.mount(scratch_loop, "ext4", "small-ext4-scratch")
        self.assertLess(os.statvfs(scratch).f_blocks * os.statvfs(scratch).f_frsize, target_bytes)

        donor_path = self.root / "sparse-donor"
        donor_path.mkdir(mode=0o700)
        store = FileStore(donor_path)
        entry = filesystems.archive_fs(store, "19", source_loop, filesystem, target_bytes)
        verified = filesystems.verify_archive(store, "19", entry)
        try:
            result = filesystems.qualify_restore_capacity(
                store, "19", filesystem, entry, target_bytes, scratch,
                transaction="19" * 16, verified_archive=verified,
            )
        finally:
            verified.close()

        self.assertEqual(result["capacity_status"], "verified")
        self.assertEqual(result["destination_bytes"], target_bytes)
        self.assertTrue(result["scratch_image_sparse"])
        self.assertLess(result["scratch_image_allocated_bytes"], target_bytes)
        self.assertLess(os.statvfs(scratch).f_blocks * os.statvfs(scratch).f_frsize, target_bytes)

    def test_dense_fat_scratch_refuses_when_target_image_exceeds_free_bytes(self):
        scratch_loop = self.attach("dense-fat-scratch.img", 32 * filesystems.MIB)
        subprocess.run(["mkfs.fat", "-F", "16", scratch_loop], check=True)
        scratch = self.mount(
            scratch_loop, "vfat", "dense-fat-scratch",
            "uid=0,gid=0,fmask=0177,dmask=0077",
        )
        target_bytes = 64 * filesystems.MIB
        self.assertLess(os.statvfs(scratch).f_bavail * os.statvfs(scratch).f_frsize, target_bytes)
        entry = {
            "filesystem_type": "ext4",
            "sha256": "a" * 64,
            "archive": "20.tar",
            "options": [],
            "capacity": {"destination_bytes": target_bytes},
        }
        filesystem = {
            "type": "ext4",
            "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179",
            "label": "dense-target",
        }
        verified = filesystems.VerifiedArchive("20", entry, {})
        with mock.patch.object(filesystems, "capture", wraps=filesystems.capture) as capture, \
                mock.patch.object(filesystems, "make_filesystem") as make:
            with self.assertRaisesRegex(ValueError, "vfat scratch has .* exact target image"):
                filesystems.qualify_restore_capacity(
                    FileStore(self.root), "20", filesystem, entry, target_bytes, scratch,
                    transaction="20" * 16, verified_archive=verified,
                )

        self.assertEqual([call.args[0] for call in capture.call_args_list], ["findmnt"])
        make.assert_not_called()
        self.assertEqual(list(scratch.iterdir()), [])

    def test_sealed_fat16_and_fat32_archives_fit_the_exact_target_image(self):
        profiles = (
            ("FAT16", 64 * filesystems.MIB, "ABCD-1601", "CAPACITY16"),
            ("FAT32", 128 * filesystems.MIB, "ABCD-3201", "CAPACITY32"),
        )
        donor_path = self.root / "fat-donor"
        donor_path.mkdir(mode=0o700)
        backing_store = FileStore(donor_path)
        remote_store = RemoteStoreView(backing_store)
        target_source, _, _ = filesystems._scratch_mount(self.root)
        target_disk = Path(target_source)
        self.assertTrue(target_disk.exists() and stat.S_ISBLK(target_disk.stat().st_mode))

        for number, (version, size, serial, label) in enumerate(profiles, 5):
            with self.subTest(filesystem=version):
                source_loop = self.attach(f"source-{version.lower()}.img", size)
                filesystem = {
                    "type": "vfat",
                    "uuid": serial,
                    "version": version,
                    "label": label,
                    "mount_options": {
                        "uid": "0",
                        "gid": "0",
                        "fmask": "0177",
                        "dmask": "0077",
                    },
                }
                subprocess.run([
                    "mkfs.fat", "-F", version[3:], "-i", serial.replace("-", ""),
                    "-n", label, source_loop,
                ], check=True)
                source = self.mount(
                    source_loop, "vfat", f"source-{version.lower()}",
                    "uid=0,gid=0,fmask=0177,dmask=0077",
                )
                (source / "payload.bin").write_bytes(os.urandom(256 * 1024))
                (source / "nested").mkdir()
                (source / "nested" / "state.txt").write_text(f"{version} restore payload\n")
                subprocess.run(["sync", "-f", str(source)], check=True)
                self.unmount(source)

                entry = filesystems.archive_fs(backing_store, str(number), source_loop,
                                               filesystem, size)
                self.assertEqual(entry["capacity"]["capacity_status"], "estimate")
                verified = filesystems.verify_archive(backing_store, str(number), entry)
                transaction = f"{number:032x}"
                try:
                    with filesystems.capacity_rehearsal_scratch(
                            remote_store, entry, [target_disk], transaction, str(number)) as scratch_path:
                        result = filesystems.qualify_restore_capacity(
                            remote_store, str(number), filesystem, entry, size, scratch_path,
                            transaction=transaction, verified_archive=verified,
                        )
                finally:
                    verified.close()
                self.assertEqual(result["capacity_status"], "verified")
                self.assertEqual(result["destination_bytes"], size)
                self.assertEqual(result["filesystem_type"], "vfat")
                self.assertFalse(list(scratch_path.glob(
                    f".repart-capacity-{transaction}-{number}-*"
                )))


if __name__ == "__main__":
    unittest.main()
