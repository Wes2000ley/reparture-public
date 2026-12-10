import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from native_image import stage_reparture
from native_payload import (
    COMMON_PROGRAMS, UDEV_RULES, _copy_entry, _copy_native_rules, _copy_python_runtime, _copy_root_layout,
    _copy_staged_library_links, required_program_names, required_programs,
    required_python_modules, stage_userspace, _stage_fips_configuration,
)


def sample_plan(*, donor="local", filesystems=None, boot="bios", network=None, lvm=None):
    return {
        "filesystems": filesystems or {"1": {"type": "ext4"}},
        "boot": {"mode": boot},
        "donor": {"type": donor},
        "network": network or {},
        "maintenance": {},
        "lvm": lvm,
    }


def add_program(root, name):
    for directory in ("usr/bin", "usr/sbin", "bin", "sbin", "usr/libexec", "usr/lib/udev"):
        path = root / directory / name
        if path.parent.exists() or directory == "usr/bin":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            return path
    raise AssertionError(f"could not add {name}")


class NativeProgramSelectionTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        for name in COMMON_PROGRAMS:
            add_program(self.root, name)
        for name in ("mke2fs", "e2fsck", "tune2fs"):
            add_program(self.root, name)
        (self.root / "usr/lib/systemd").mkdir(parents=True)
        (self.root / "usr/lib/systemd/systemd-udevd").touch()

    def test_programs_follow_the_declared_filesystems_and_boot_adapter(self):
        plan = sample_plan(
            donor="nfs",
            filesystems={"1": {"type": "ext4"}, "2": {"type": "vfat"}},
            boot="uefi",
            network={"address": "192.0.2.5/24"},
        )
        for name in ("mke2fs", "e2fsck", "tune2fs", "mkfs.fat", "fsck.fat", "fatlabel",
                     "mount.nfs4", "efibootmgr"):
            add_program(self.root, name)
        names = required_programs(plan, self.root)
        self.assertIn("efibootmgr", names)
        self.assertIn("mount.nfs4", names)
        self.assertNotIn("udhcpc", names)
        self.assertNotIn("xfsdump", names)

    def test_remote_donor_requires_a_native_dhcp_client(self):
        plan = sample_plan(donor="smb")
        add_program(self.root, "mount.cifs")
        with self.assertRaisesRegex(ValueError, "udhcpc or dhclient"):
            required_programs(plan, self.root)
        dhclient = add_program(self.root, "dhclient")
        names = required_programs(plan, self.root)
        self.assertEqual(names["dhclient"], dhclient)
        self.assertNotIn("rclone", names)

    def test_static_s3_plan_requires_native_python_packages_but_no_dhcp(self):
        plan = sample_plan(
            donor="s3",
            network={"address": "192.0.2.5/24"},
        )
        self.assertEqual(
            required_python_modules(plan),
            ["boto3", "botocore", "s3transfer", "jmespath", "dateutil", "urllib3", "six", "certifi"],
        )
        self.assertEqual(required_python_modules(sample_plan()), [])

    def test_missing_selected_formatter_has_an_actionable_error(self):
        plan = sample_plan(filesystems={"1": {"type": "xfs"}})
        with self.assertRaisesRegex(ValueError, "mkfs.xfs"):
            required_programs(plan, self.root)

    def test_zstd_is_staged_only_for_compressed_archives(self):
        plan = sample_plan(filesystems={"1": {"type": "ext4", "archive_compression": "zstd"}})
        self.assertNotIn("zstd", required_program_names(sample_plan()))
        with self.assertRaisesRegex(ValueError, "zstd"):
            required_programs(plan, self.root)
        zstd = add_program(self.root, "zstd")
        self.assertEqual(required_programs(plan, self.root)["zstd"], zstd)

    def test_luks_layout_requires_native_cryptsetup(self):
        plan = sample_plan(filesystems={"1": {"type": "crypto_LUKS"}})
        with self.assertRaisesRegex(ValueError, "cryptsetup"):
            required_programs(plan, self.root)
        cryptsetup = add_program(self.root, "cryptsetup")
        self.assertEqual(required_programs(plan, self.root)["cryptsetup"], cryptsetup)

    def test_systemd_virtualization_probe_is_staged_only_for_bios_emulator_profiles(self):
        emulator = sample_plan()
        emulator["boot"]["write_qualification"] = {"profile": {"scope": "emulator"}}
        self.assertIn("systemd-detect-virt", required_program_names(emulator))
        with self.assertRaisesRegex(ValueError, "systemd-detect-virt"):
            required_programs(emulator, self.root)
        detector = add_program(self.root, "systemd-detect-virt")
        self.assertEqual(required_programs(emulator, self.root)["systemd-detect-virt"], detector)

        physical = sample_plan()
        physical["boot"]["write_qualification"] = {"profile": {"scope": "platform"}}
        self.assertNotIn("systemd-detect-virt", required_program_names(physical))

        uefi = sample_plan(boot="uefi")
        uefi["boot"]["write_qualification"] = {"profile": {"scope": "emulator"}}
        self.assertNotIn("systemd-detect-virt", required_program_names(uefi))


class NativeRootSymlinkTest(unittest.TestCase):
    def test_existing_loader_link_must_resolve_to_the_native_staged_file(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-loader-") as temporary:
            source = Path(temporary) / "source"
            destination = Path(temporary) / "initramfs"
            loader = "ld-linux-x86-64.so.2"
            library = Path("usr/lib/x86_64-linux-gnu") / loader
            for root in (source, destination):
                (root / library).parent.mkdir(parents=True)
                (root / library).write_bytes(b"native loader")
                (root / "usr/lib64").mkdir()
                (root / "lib").symlink_to("usr/lib")
            (source / "usr/lib64" / loader).symlink_to(f"/lib/x86_64-linux-gnu/{loader}")
            staged_link = destination / "usr/lib64" / loader
            relative_target = f"../lib/x86_64-linux-gnu/{loader}"
            staged_link.symlink_to(relative_target)

            _copy_staged_library_links(source, destination)
            self.assertEqual(os.readlink(staged_link), relative_target)

            staged_link.unlink()
            (staged_link.parent / "other.so").write_bytes(b"other staged file")
            staged_link.symlink_to("other.so")
            with self.assertRaisesRegex(ValueError, "conflicting native symlink"):
                _copy_staged_library_links(source, destination)

    def test_copied_shared_library_keeps_its_required_soname_link(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-soname-") as temporary:
            base = Path(temporary)
            source = base / "source"
            destination = base / "initramfs"
            (source / "usr/lib64").mkdir(parents=True)
            (destination / "usr/lib64").mkdir(parents=True)
            library = "libssl.so.4.0.3"
            (source / "usr/lib64" / library).write_bytes(b"native library")
            (source / "usr/lib64/libssl.so.4").symlink_to(library)
            (destination / "usr/lib64" / library).write_bytes(b"native library")
            (source / "usr/lib64/libunused.so.1.0").write_bytes(b"not staged")
            (source / "usr/lib64/libunused.so.1").symlink_to("libunused.so.1.0")
            (source / "usr/lib/x86_64-linux-gnu").mkdir(parents=True)
            (destination / "usr/lib/x86_64-linux-gnu").mkdir(parents=True)
            (source / "usr/lib/x86_64-linux-gnu/libsqlite.so.0.8").write_bytes(b"debian library")
            (source / "usr/lib/x86_64-linux-gnu/libsqlite.so.0").symlink_to("libsqlite.so.0.8")
            (destination / "usr/lib/x86_64-linux-gnu/libsqlite.so.0.8").write_bytes(b"debian library")

            _copy_staged_library_links(source, destination)

            self.assertEqual(os.readlink(destination / "usr/lib64/libssl.so.4"), library)
            self.assertEqual(os.readlink(destination / "usr/lib/x86_64-linux-gnu/libsqlite.so.0"),
                             "libsqlite.so.0.8")
            self.assertFalse((destination / "usr/lib64/libunused.so.1").is_symlink())

    def test_absolute_and_relative_root_links_are_resolved_inside_both_roots(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-links-") as temporary:
            base = Path(temporary)
            source = base / "source"
            destination = base / "initramfs"
            (source / "usr/lib").mkdir(parents=True)
            (source / "usr/bin").mkdir(parents=True)
            (source / "usr/lib/sentinel").write_text("inside source root")
            shell = source / "usr/bin/sh"
            shell.write_text("inside relative link")
            source.joinpath("lib").symlink_to("/usr/lib")
            source.joinpath("bin").symlink_to("usr/bin")
            destination.mkdir()

            _copy_root_layout(source, destination)
            _copy_entry(source / "lib/sentinel", destination / "lib/sentinel", source, destination)
            _copy_entry(source / "bin/sh", destination / "bin/sh", source, destination)

            self.assertEqual(os.readlink(destination / "lib"), "/usr/lib")
            self.assertEqual(os.readlink(destination / "bin"), "usr/bin")
            self.assertEqual((destination / "usr/lib/sentinel").read_text(), "inside source root")
            self.assertEqual((destination / "usr/bin/sh").read_text(), "inside relative link")

    def test_fips_configuration_includes_follow_absolute_sysroot_links(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-fips-") as temporary:
            base = Path(temporary)
            root = base / "source"
            destination = base / "initramfs"
            (root / "etc/pki/tls/openssl.d").mkdir(parents=True)
            (root / "usr/share/crypto-policies/back-ends").mkdir(parents=True)
            (root / "usr/lib64/ossl-modules").mkdir(parents=True)
            (root / "etc/crypto-policies").mkdir(parents=True)
            (root / "etc/crypto-policies/back-ends").symlink_to(
                "/usr/share/crypto-policies/back-ends")
            (root / "etc/pki/tls/openssl.cnf").write_text(
                ".include = /etc/pki/tls/openssl.d\n"
                ".include = /etc/crypto-policies/back-ends/openssl_fips.cnf\n")
            (root / "etc/pki/tls/openssl.d/fipsmodule.cnf").write_text("activate = 1\n")
            (root / "usr/share/crypto-policies/back-ends/openssl_fips.cnf").write_text(
                "[provider_sect]\n")
            (root / "usr/lib64/ossl-modules/fips.so").write_bytes(b"qualified provider fixture")
            destination.mkdir()

            receipt = _stage_fips_configuration(root, destination)

            self.assertEqual((destination / "etc/pki/tls/openssl.d/fipsmodule.cnf").read_text(),
                             "activate = 1\n")
            self.assertEqual((destination / "etc/crypto-policies/back-ends/openssl_fips.cnf").read_text(),
                             "[provider_sect]\n")
            self.assertEqual((destination / "usr/lib64/ossl-modules/fips.so").read_bytes(),
                             b"qualified provider fixture")
            self.assertEqual(receipt["provider"], "/usr/lib64/ossl-modules/fips.so")


@unittest.skipUnless(os.geteuid() == 0, "native initramfs staging requires root")
class NativeDestinationTest(unittest.TestCase):
    def test_destination_must_be_private_and_empty(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-destination-") as temporary:
            destination = Path(temporary) / "initramfs"
            destination.mkdir(mode=0o755)
            with self.assertRaisesRegex(ValueError, "mode 0700"):
                stage_userspace("/", destination, sample_plan())

            destination.chmod(0o700)
            (destination / "existing").touch()
            with self.assertRaisesRegex(ValueError, "must be empty"):
                stage_userspace("/", destination, sample_plan())


class NativeUdevRuleCompatibilityTest(unittest.TestCase):
    def _copy_rules(self, *, include_block_rule, omit_rule=None):
        temporary = tempfile.TemporaryDirectory(prefix="repart-native-udev-rules-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "root"
        source = root / "usr/lib/udev/rules.d"
        source.mkdir(parents=True)
        for name in UDEV_RULES:
            if name == omit_rule:
                continue
            (source / name).write_text(f"# {name}\n", encoding="ascii")
        if include_block_rule:
            (source / "60-block.rules").write_text("# newer block rules\n", encoding="ascii")
        destination = Path(temporary.name) / "initramfs"
        destination.mkdir(mode=0o700)
        copied = _copy_native_rules(root, destination, sample_plan())
        return destination / "usr/lib/udev/rules.d", copied

    def test_systemd_219_rule_set_does_not_require_60_block(self):
        rules, copied = self._copy_rules(include_block_rule=False)

        self.assertEqual(copied, sorted(UDEV_RULES))
        self.assertFalse((rules / "60-block.rules").exists())
        self.assertEqual((rules / "60-persistent-storage.rules").read_text(),
                         "# 60-persistent-storage.rules\n")
        self.assertEqual((rules / "99-repart-no-watch.rules").read_text(),
                         'SUBSYSTEM=="block", OPTIONS:="nowatch"\n')

    def test_60_block_rule_is_preserved_when_available(self):
        rules, copied = self._copy_rules(include_block_rule=True)

        self.assertEqual(copied, sorted((*UDEV_RULES, "60-block.rules")))
        self.assertEqual((rules / "60-block.rules").read_text(), "# newer block rules\n")

    def test_persistent_storage_rule_remains_required(self):
        with self.assertRaisesRegex(ValueError, "60-persistent-storage.rules"):
            self._copy_rules(include_block_rule=False, omit_rule="60-persistent-storage.rules")


@unittest.skipUnless(os.geteuid() == 0, "native chroot inspection requires root")
class NativePayloadIntegrationTest(unittest.TestCase):
    def test_live_fedora_userspace_can_be_staged_without_changing_host_files(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory(prefix="repart-native-payload-") as temporary:
            destination = Path(temporary) / "initramfs"
            destination.mkdir(mode=0o700)
            result = stage_userspace("/", destination, plan)
            self.assertIn("python3", result["programs"])
            self.assertEqual(result["python"], ".".join(map(str, __import__("sys").version_info[:3])))
            python = destination / "usr/bin/python3"
            rules = destination / "usr/lib/udev/rules.d/60-persistent-storage.rules"
            self.assertTrue(python.is_file())
            self.assertTrue(rules.is_file())
            self.assertEqual(os.readlink(destination / "etc/mtab"), "/proc/self/mounts")
            self.assertEqual(result["udev_rules"]["60-persistent-storage.rules"],
                             __import__("hashlib").sha256(rules.read_bytes()).hexdigest())
            self.assertNotIn("boto3", result["python_modules"])
            cli_sources = stage_reparture(destination)
            self.assertEqual(set(cli_sources), {"reparture", "VERSION"})


class NativePythonExtensionTest(unittest.TestCase):
    def test_resolves_non_executable_extension_dependencies_in_separate_directory(self):
        with tempfile.TemporaryDirectory(prefix="repart-python-extension-") as temporary:
            base = Path(temporary)
            root = base / "sysroot"
            destination = base / "initramfs"
            destination.mkdir()
            stdlib = "/usr/lib/python3.10"
            extensions = "/usr/lib64/python3.10/lib-dynload"
            (root / stdlib.lstrip("/")).mkdir(parents=True)
            extension = root / extensions.lstrip("/") / "_ctypes.so"
            extension.parent.mkdir(parents=True)
            extension.write_bytes(b"packaged extension")
            extension.chmod(0o644)
            command = ["dracut-install", "-D", str(destination), "-r", str(root)]

            with mock.patch("native_payload.dracut_install_command", return_value=command), \
                    mock.patch("native_payload.subprocess.run") as run:
                _copy_python_runtime(root, destination, {
                    "stdlib": stdlib, "extensions": extensions, "modules": {},
                })

            source = f"{extensions}/{extension.name}"
            self.assertEqual(run.call_args_list, [
                mock.call([*command, "-a", source], check=True),
                mock.call([*command, "-R", source], check=True),
            ])


if __name__ == "__main__":
    unittest.main()
