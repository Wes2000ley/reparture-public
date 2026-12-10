import contextlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import filesystems
import native_image
import native_payload
import repart
from donors import Donor, DonorError, validate_capacity_scratch
from test_restore_capacity import FileStore, RemoteStoreView


SCRATCH_SETTINGS = {"server": "nfs.example.test", "export": "/exports/repart-scratch"}


class CapacityScratchConfigurationTest(unittest.TestCase):
    def test_validates_a_separate_absolute_nfs_export(self):
        self.assertEqual(validate_capacity_scratch(SCRATCH_SETTINGS), SCRATCH_SETTINGS)
        self.assertIsNone(validate_capacity_scratch(None))

    def test_rejects_unknown_fields_and_unsafe_nfs_paths(self):
        invalid = (
            {**SCRATCH_SETTINGS, "username": "root"},
            {"server": "-nfs.example.test", "export": "/exports/scratch"},
            {"server": "nfs.example.test", "export": "relative/path"},
            {"server": "nfs.example.test", "export": "/exports/../donor"},
        )
        for settings in invalid:
            with self.subTest(settings=settings), self.assertRaises(DonorError):
                validate_capacity_scratch(settings)

    def test_invalid_scratch_is_rejected_before_target_discovery(self):
        recipe = {
            "version": 1,
            "target": "/dev/not-inspected",
            "partitions": [],
            "donor": {},
            "recovery": {},
            "capacity_scratch": {"server": "nfs.example.test", "export": "relative"},
        }
        with mock.patch.object(repart, "disk_path") as disk_path:
            with self.assertRaisesRegex(DonorError, "absolute"):
                repart.make_plan(recipe)
        disk_path.assert_not_called()

    def test_same_nfs_donor_export_is_rejected_before_target_discovery(self):
        recipe = {
            "version": 1,
            "target": "/dev/not-inspected",
            "partitions": [],
            "donor": {"type": "nfs", "server": SCRATCH_SETTINGS["server"],
                      "export": SCRATCH_SETTINGS["export"] + "/"},
            "recovery": {},
            "capacity_scratch": SCRATCH_SETTINGS,
        }
        with mock.patch.object(repart, "disk_path") as disk_path:
            with self.assertRaisesRegex(ValueError, "separate export"):
                repart.make_plan(recipe)
        disk_path.assert_not_called()

    def test_fips_maintenance_refuses_nfs_sys_scratch(self):
        settings = {"crypto_policy": "fips", "approved_fips_base": "a" * 64}
        with self.assertRaisesRegex(ValueError, "sec=sys"):
            repart.maintenance_policy(
                settings,
                {"fips_enabled": False},
                {"source": "local"},
                {"type": "local"},
                SCRATCH_SETTINGS,
            )


class CapacityScratchMountTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mount-")
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)

    def tearDown(self):
        self.temporary.cleanup()

    def make_donor(self, donor_settings=None, scratch_settings=SCRATCH_SETTINGS):
        return Donor({
            "transaction": "a" * 32,
            "target": "/dev/unopened-test-target",
            "donor": donor_settings or {"type": "s3", "bucket": "repart-test", "region": "us-east-1"},
            "capacity_scratch": scratch_settings,
        }, "/dev/unopened-test-target")

    def test_mounts_a_private_writable_nfs_v4_scratch_and_removes_its_probe(self):
        donor = self.make_donor()
        observed = {}

        @contextlib.contextmanager
        def mounted(_donor, source, filesystem, options, expected_source, *, read_only):
            observed.update(source=source, filesystem=filesystem, options=options,
                            expected_source=expected_source, read_only=read_only)
            yield self.root

        with mock.patch.object(Donor, "_mounted", new=mounted):
            with donor.open_capacity_scratch() as scratch:
                self.assertEqual(scratch, self.root)
                self.assertEqual(list(scratch.iterdir()), [])

        self.assertEqual(observed, {
            "source": "nfs.example.test:/exports/repart-scratch",
            "filesystem": "nfs4",
            "options": "rw,vers=4.2,proto=tcp,hard,timeo=600,retrans=2,sec=sys,nodev,nosuid,noexec",
            "expected_source": "nfs.example.test:/exports/repart-scratch",
            "read_only": False,
        })

    def test_writable_export_must_not_be_group_or_world_writable(self):
        self.root.chmod(0o777)
        donor = self.make_donor()

        @contextlib.contextmanager
        def mounted(*_args, **_kwargs):
            yield self.root

        with mock.patch.object(Donor, "_mounted", new=mounted):
            with self.assertRaisesRegex(DonorError, "group- or world-writable"):
                with donor.open_capacity_scratch():
                    self.fail("insecure scratch export must not be yielded")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_scratch_export_cannot_be_the_nfs_backup_export(self):
        donor = self.make_donor({
            "type": "nfs", "server": SCRATCH_SETTINGS["server"],
            "export": SCRATCH_SETTINGS["export"] + "/",
        })
        with mock.patch.object(Donor, "_mounted") as mount:
            with self.assertRaisesRegex(DonorError, "separate export"):
                with donor.open_capacity_scratch():
                    self.fail("backup and rehearsal must have separate namespaces")
        mount.assert_not_called()

    def test_absent_configuration_yields_no_scratch_mount(self):
        donor = self.make_donor(scratch_settings=None)
        with mock.patch.object(Donor, "_mounted") as mount:
            with donor.open_capacity_scratch() as scratch:
                self.assertIsNone(scratch)
        mount.assert_not_called()


class NativeCapacityScratchRequirementsTest(unittest.TestCase):
    def plan(self, donor_type="s3"):
        return {
            "filesystems": {"1": {"type": "ext4"}},
            "security": {},
            "boot": {"mode": "bios"},
            "recovery": {"source": "https"},
            "donor": {"type": donor_type},
            "capacity_scratch": SCRATCH_SETTINGS,
            "network": {},
        }

    def test_native_image_includes_nfs_kernel_modules_for_any_remote_donor(self):
        modules = native_image.plan_modules(self.plan("s3"))
        self.assertTrue({"nfs", "nfsv4"} <= modules)

    def test_native_userspace_includes_nfs_mount_and_network_tools(self):
        names = native_payload.required_program_names(self.plan("ssh"))
        self.assertIn("mount.nfs4", names)
        self.assertIn("dhclient", names)

    def test_local_donor_still_selects_the_ethernet_driver_for_nfs_scratch(self):
        class FakePath:
            def __init__(self, value):
                self.value = str(value)

            def __truediv__(self, name):
                return FakePath(f"{self.value}/{name}")

            def exists(self):
                return self.value.endswith("/device")

            def read_text(self):
                return "52:54:00:12:34:56"

            def iterdir(self):
                return [FakePath("/sys/class/net/eth0")]

            def __lt__(self, other):
                return self.value < other.value

        plan = self.plan("local")
        plan["donor"]["uuid"] = "abcd-1234"
        with (mock.patch.object(native_image, "resolved_members", return_value=[]),
              mock.patch.object(native_image, "Path", FakePath),
              mock.patch.object(native_image, "resolve_uuid", return_value=FakePath("/dev/donor")),
              mock.patch.object(native_image, "block_sysfs_path", side_effect=lambda path: path),
              mock.patch.object(native_image, "signatures", return_value={}),
              mock.patch.object(native_image, "active_drivers", return_value={"virtio_net"})):
            extra_filesystems, drivers = native_image.host_requirements(plan)

        self.assertEqual(extra_filesystems, set())
        self.assertEqual(drivers, {"virtio_net"})


class NfsCapacityScratchIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("REPART_NFS_CAPACITY_SCRATCH_E2E") != "1":
            raise unittest.SkipTest("enable REPART_NFS_CAPACITY_SCRATCH_E2E inside isolated-nfs.sh")
        if os.geteuid() != 0:
            raise unittest.SkipTest("loop-mounted NFS restore rehearsal requires Fedora WSL root")
        for command in ("losetup", "mount", "umount", "mkfs.ext4", "tar", "e2fsck"):
            if subprocess.run(["sh", "-c", f"command -v {command}"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
                raise unittest.SkipTest(f"{command} is unavailable")
        if not Path("/dev/loop-control").exists():
            raise unittest.SkipTest("the Fedora WSL kernel has no loop-control device")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nfs-exact-fit-")
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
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

    def mount(self, loop, name):
        mountpoint = self.root / name
        mountpoint.mkdir()
        subprocess.run(["mount", "-t", "ext4", "-o", "rw,noatime,nodev,nosuid,noexec",
                        loop, str(mountpoint)], check=True)
        self.mountpoints.append(mountpoint)
        return mountpoint

    def unmount(self, mountpoint):
        subprocess.run(["umount", str(mountpoint)], check=True)
        self.mountpoints.remove(mountpoint)

    def test_sparse_nfs_scratch_fits_and_restores_larger_than_the_export(self):
        transaction = "19" * 16
        number = "1"
        filesystem_uuid = "3a6f903b-1bf3-4761-a5cf-06494e0cc179"
        filesystem = {"type": "ext4", "uuid": filesystem_uuid, "label": "nfs-capacity"}
        source_loop = self.attach("source.img", 128 * filesystems.MIB)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", filesystem_uuid,
                        "-L", filesystem["label"], source_loop], check=True)
        source = self.mount(source_loop, "source")
        (source / "payload.bin").write_bytes(os.urandom(512 * 1024))
        (source / "nested").mkdir()
        (source / "nested" / "state.txt").write_text("nfs sparse capacity witness\n")
        subprocess.run(["sync", "-f", str(source)], check=True)
        self.unmount(source)

        donor_root = self.root / "donor"
        donor_root.mkdir(mode=0o700)
        backing_store = FileStore(donor_root)
        target_bytes = 2 * 1024**3
        entry = filesystems.archive_fs(backing_store, number, source_loop, filesystem, target_bytes)
        verified = filesystems.verify_archive(backing_store, number, entry)
        remote_store = RemoteStoreView(backing_store)
        plan = {
            "transaction": transaction,
            "target": "/dev/test-target",
            "donor": {"type": "s3", "bucket": "repart-test", "region": "us-east-1"},
            "capacity_scratch": {"server": "127.0.0.1", "export": "/"},
        }
        donor = Donor(plan, "/dev/test-target")
        try:
            with donor.open_capacity_scratch() as remote_scratch:
                scratch_bytes = os.statvfs(remote_scratch).f_blocks * os.statvfs(remote_scratch).f_frsize
                self.assertLess(scratch_bytes, target_bytes)
                owner_uid = remote_scratch.stat().st_uid
                transaction_scratch = filesystems._prepare_capacity_scratch(
                    remote_scratch, transaction, owner_uid=owner_uid,
                )
                stale = transaction_scratch / f".repart-capacity-{transaction}-2-interrupted"
                stale.mkdir(mode=0o700)
                image = stale / "target.img"
                image.touch(mode=0o600)
                with filesystems.capacity_rehearsal_scratch(
                        remote_store, entry, [], transaction, number,
                        remote_scratch=remote_scratch,
                        approved_rehearsal_numbers=(number, "2")) as scratch:
                    self.assertEqual(scratch, transaction_scratch)
                    self.assertFalse(stale.exists())
                    result = filesystems.qualify_restore_capacity(
                        remote_store, number, filesystem, entry, target_bytes, scratch,
                        transaction=transaction, verified_archive=verified,
                        scratch_owner_uid=scratch.stat().st_uid,
                    )
                self.assertEqual(list(remote_scratch.iterdir()), [])
                print(f"NFS scratch filesystem bytes {scratch_bytes}; target bytes {target_bytes}; "
                      f"formatted image allocation {result['scratch_image_allocated_bytes']}")
        finally:
            verified.close()

        self.assertEqual(result["capacity_status"], "verified")
        self.assertEqual(result["destination_bytes"], target_bytes)
        self.assertTrue(result["scratch_image_sparse"])
        self.assertLess(result["scratch_image_allocated_bytes"], target_bytes)


if __name__ == "__main__":
    unittest.main()
