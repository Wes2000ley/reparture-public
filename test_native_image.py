#!/usr/bin/env python3
"""Focused tests for native maintenance hardware-module staging."""

from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import os
import tempfile
import unittest
from unittest.mock import patch

import native_image


class NativeHardwareDriverStagingTest(unittest.TestCase):
    def test_bios_trial_grub_filesystem_is_a_planned_native_module(self):
        for filesystem in ("xfs", "ext4"):
            with self.subTest(filesystem=filesystem):
                plan = {
                    "filesystems": {},
                    "boot": {"mode": "bios", "production_grub": {
                        "uuid": "12345678-1234-1234-1234-123456789abc",
                        "config": "/boot/grub2/grub.cfg", "filesystem": filesystem,
                    }},
                    "recovery": {"source": "https"},
                    "donor": {"type": "ssh"},
                }
                self.assertEqual(native_image.plan_modules(plan), {"loop", filesystem})

        legacy = {
            "filesystems": {}, "boot": {"mode": "bios"},
            "recovery": {"source": "https"}, "donor": {"type": "ssh"},
        }
        self.assertEqual(native_image.plan_modules(legacy), {"loop"})

    def test_native_fat_defaults_and_planned_mount_encodings_are_staged(self):
        plan = {
            "filesystems": {"1": {"type": "vfat", "mount_options": {
                "codepage": "850", "iocharset": "iso8859-15",
            }}},
            "boot": {"mode": "uefi"},
            "recovery": {"source": "local"},
            "donor": {"type": "local"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "modules.dep.bin").touch()
            config = root / "config"
            config.write_text('CONFIG_FAT_DEFAULT_CODEPAGE=437\nCONFIG_FAT_DEFAULT_IOCHARSET="ascii"\n')
            kernel = native_image.Kernel(root, "6.1-al2023-test", root / "vmlinuz", root, config)
            probe = SimpleNamespace(returncode=0, stdout="insmod")
            with patch.object(native_image, "module_probe", return_value=probe) as modprobe:
                selected = native_image.kernel_dependencies(kernel, native_image.plan_modules(plan), ())
        self.assertEqual(selected, {
            "efivarfs", "loop", "vfat", "nls_ascii", "nls_cp437", "nls_cp850", "nls_iso8859-15",
        })
        self.assertEqual({call.args[-1] for call in modprobe.call_args_list}, selected)

    def test_fat_discovered_on_unplanned_media_also_uses_native_defaults(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "modules.dep.bin").touch()
            config = root / "config"
            config.write_text('CONFIG_FAT_DEFAULT_CODEPAGE=850\nCONFIG_FAT_DEFAULT_IOCHARSET="utf8"\n')
            kernel = native_image.Kernel(root, "6.1-test", root / "vmlinuz", root, config)
            probe = SimpleNamespace(returncode=0, stdout="insmod")
            with patch.object(native_image, "module_probe", return_value=probe):
                self.assertEqual(native_image.kernel_dependencies(kernel, {"vfat"}, ()),
                                 {"vfat", "nls_cp850", "nls_utf8"})
                config.write_text('CONFIG_FAT_DEFAULT_CODEPAGE=850\n')
                with self.assertRaisesRegex(ValueError, "does not record its default FAT encodings"):
                    native_image.kernel_dependencies(kernel, {"vfat"}, ())

    def test_oracle_repository_stage_receives_required_kernel_modules(self):
        release = "6.12.0-204.92.4.2.el9uek.x86_64"
        distribution = {"id": "ol", "version_id": "9.8"}
        plan = {"production_distribution": {**distribution, "running_kernel": release},
                "maintenance": {"crypto_policy": "standard"}, "boot": {"mode": "bios"}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "config"
            config.write_text('CONFIG_FAT_DEFAULT_CODEPAGE=437\nCONFIG_FAT_DEFAULT_IOCHARSET="iso8859-1"\n')
            kernel = native_image.Kernel(root, release, root / "vmlinuz", root, config)
            with (patch.object(native_image, "load_plan", return_value=plan),
                  patch.object(native_image, "native_distribution", return_value=distribution),
                  patch.object(native_image, "plan_modules", return_value={"ext4", "loop"}),
                  patch.object(native_image, "host_requirements", return_value=(
                      {"vfat"}, {("virtio_blk", None), ("usb_storage", None)})),
                  patch.object(native_image, "installed_candidates", return_value=[release]),
                  patch.object(native_image, "discover_kernel", return_value=kernel),
                  patch.object(native_image, "package_owner", return_value={"source": "installed"}),
                  patch.object(native_image, "kernel_dependencies", side_effect=ValueError("missing FAT NLS")),
                  patch.object(native_image, "stage_kernel", side_effect=ValueError("repository probe")) as stage):
                with self.assertRaisesRegex(ValueError, "repository probe"):
                    native_image.build("plan.json", root / "generation", Path("/"), running_release=release)
            self.assertEqual(stage.call_args.kwargs["required_modules"], {
                "ext4", "loop", "vfat", "nls_cp437", "nls_iso8859-1", "virtio_blk", "usb_storage",
            })
            self.assertFalse((root / "generation").exists())

    def test_resolved_driver_modules_load_early_and_builtins_stay_builtin(self):
        release = "6.12.0-test"
        with tempfile.TemporaryDirectory(prefix="repart-native-driver-") as temporary:
            root = Path(temporary)
            modules = root / "lib/modules" / release
            modules.mkdir(parents=True)
            (modules / "modules.dep.bin").touch()
            (modules / "modules.builtin").write_text(
                "kernel/drivers/net/builtin_net.ko\n", encoding="ascii")
            kernel = native_image.Kernel(
                root, release, modules / "vmlinuz", modules, modules / "config")
            destination = root / "initramfs"

            def module_probe(_kernel, *arguments):
                if arguments[0] == "--resolve-alias":
                    return SimpleNamespace(returncode=0, stdout="ahci\nbuiltin_net\n")
                name = arguments[-1]
                if name == "alias_driver":
                    return SimpleNamespace(returncode=1, stdout="")
                if name == "usb_storage":
                    return SimpleNamespace(
                        returncode=0,
                        stdout="insmod scsi_mod.ko\ninsmod usb-storage.ko\n",
                    )
                return SimpleNamespace(returncode=0, stdout=f"insmod {name}.ko\n")

            with patch.object(native_image, "module_probe", side_effect=module_probe):
                selected = native_image.kernel_dependencies(
                    kernel,
                    {"ext4", "loop"},
                    {("alias_driver", "pci:v00008086"), ("usb_storage", None)},
                )

            self.assertEqual(selected, {"ext4", "loop", "ahci", "builtin_net", "usb_storage"})

            installer = Path("/usr/lib/dracut/dracut-install")
            with (patch.object(native_image, "dracut_installer_path", return_value=installer),
                  patch.object(native_image, "dracut_installer_help", return_value="--kerneldir"),
                  patch.object(native_image, "dracut_install_command", return_value=[installer, "-D", destination]),
                  patch.object(native_image, "run", return_value=SimpleNamespace(
                      returncode=0, stdout="insmod /lib/modules/driver.ko\n", stderr="")) as run):
                native_image.stage_modules(kernel, destination, selected)

            staged = run.call_args_list[0].args
            self.assertEqual(staged[-5:], ("-m", "ahci", "ext4", "loop", "usb_storage"))
            early_modules = (destination / "etc/repart/early-modules").read_text(encoding="ascii")
            self.assertEqual(early_modules, "ahci\next4\nloop\nusb_storage\n")
            self.assertNotIn("builtin_net", early_modules)
            self.assertNotIn("scsi_mod", early_modules)

    def test_legacy_installer_stages_exact_kmod_files_and_firmware(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-legacy-") as temporary:
            root = Path(temporary)
            release = "4.14.181-test"
            modules = root / "lib/modules" / release
            modules.mkdir(parents=True)
            (modules / "modules.builtin").write_text("kernel/ext4.ko\n", encoding="ascii")
            driver = modules / "vendor.ko"
            dependency = modules / "dependency.ko"
            driver.write_bytes(b"native driver")
            dependency.write_bytes(b"native dependency")
            firmware = root / "lib/firmware/vendor/device.bin"
            firmware.parent.mkdir(parents=True)
            firmware.write_bytes(b"native firmware")
            kernel = native_image.Kernel(root, release, root / "vmlinuz", modules, root / "config")
            destination = root / "initramfs"
            probe = SimpleNamespace(returncode=0, stdout=f"insmod {dependency} \ninsmod {driver} \n")

            def command(*args, **_kwargs):
                if args[0] == "modinfo":
                    return SimpleNamespace(stdout="vendor/*.bin\n" if args[-1] == driver else "")
                if args[0] == "chroot":
                    return SimpleNamespace(returncode=0, stdout="insmod /lib/modules/vendor.ko\n", stderr="")
                self.assertEqual(args, ("depmod", "-b", destination, release))

            with (patch.object(native_image, "dracut_installer_path", return_value="dracut-install"),
                  patch.object(native_image, "dracut_installer_help", return_value="--destrootdir"),
                  patch.object(native_image, "module_probe", return_value=probe) as modprobe,
                  patch.object(native_image, "run", side_effect=command)):
                native_image.stage_modules(kernel, destination, {"vendor", "ext4"})

            modprobe.assert_called_once_with(kernel, "--ignore-install", "--show-depends", "vendor")
            for file in (driver, dependency, firmware):
                self.assertEqual((destination / file.relative_to(root)).read_bytes(), file.read_bytes())
            self.assertEqual((destination / "etc/repart/early-modules").read_text(), "vendor\n")

    def test_native_userspace_must_resolve_staged_loadable_modules(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-module-check-") as temporary:
            root = Path(temporary)
            release = "5.15.0-test"
            modules = root / "lib/modules" / release
            modules.mkdir(parents=True)
            (modules / "modules.builtin").write_text("kernel/fs/ext4/ext4.ko\n", encoding="ascii")
            kernel = native_image.Kernel(root, release, root / "vmlinuz", modules, root / "config")
            destination = root / "initramfs"
            missing = SimpleNamespace(returncode=1, stdout="", stderr="Module usb_storage not found")
            with (patch.object(native_image, "dracut_installer_path", return_value="dracut-install"),
                  patch.object(native_image, "dracut_installer_help", return_value="--kerneldir"),
                  patch.object(native_image, "dracut_install_command", return_value=["dracut-install"]),
                  patch.object(native_image, "run", side_effect=[None, None, missing]) as run):
                with self.assertRaisesRegex(ValueError, "staged native userspace cannot resolve loadable module usb_storage"):
                    native_image.stage_modules(kernel, destination, {"ext4", "usb_storage"})
            self.assertEqual(run.call_args[0], ("chroot", destination, "modprobe", "-S", release,
                                                "--show-depends", "usb_storage"))
            self.assertFalse((destination / "etc/repart/early-modules").exists())


class NativeBuildRequirementsTest(unittest.TestCase):
    def test_executable_workspace_reports_unusable_scratch_without_allocating(self):
        output = Path("/mnt/restricted")
        mounts = {
            output: SimpleNamespace(f_flag=os.ST_NOEXEC, f_bavail=1024),
            Path("/run"): SimpleNamespace(f_flag=os.ST_NOEXEC, f_bavail=1024),
            Path("/var/tmp"): SimpleNamespace(f_flag=0, f_bavail=0),
            Path("/var/lib"): SimpleNamespace(f_flag=os.ST_RDONLY, f_bavail=1024),
            Path("/tmp"): SimpleNamespace(f_flag=os.ST_NOEXEC, f_bavail=1024),
        }
        with (ExitStack() as cleanup,
              patch.object(native_image.os, "statvfs", side_effect=mounts.__getitem__),
              patch.object(native_image.tempfile, "TemporaryDirectory") as allocate):
            with self.assertRaisesRegex(ValueError, "/var/tmp has no available space"):
                native_image.executable_workspace(cleanup, output / "publication", output)
        allocate.assert_not_called()

    def test_live_media_requirements_stage_on_exec_scratch_with_noexec_output_and_run(self):
        with tempfile.TemporaryDirectory(prefix="repart-native-host-build-") as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            for name in (*native_image.RUNTIME_FILES, "maintenance-init", "dhcp",
                         "bios_platform.py", "recovery_artifacts.py"):
                (source / name).write_text("pass\n", encoding="utf-8")
            packaging = source / "packaging"
            packaging.mkdir()
            launcher = packaging / "reparture"
            launcher.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            version = packaging / "VERSION"
            version.write_text("0.1.0\n", encoding="ascii")

            release = "7.2.11-test"
            kernel = SimpleNamespace(
                root=Path("/"), release=release, image=Path("/vmlinuz"),
                modules=Path(f"/lib/modules/{release}"), config=Path("/config"),
            )
            plan = {
                "production_distribution": {
                    "id": "fedora", "version_id": "45", "running_kernel": release,
                },
                "maintenance": {"crypto_policy": "standard"},
                "boot": {"mode": "uefi"},
            }
            expected_drivers = {("usb_storage", None), ("virtio_blk", None)}
            expected_modules = {"ext4", "xfs", "vfat"}
            staged = {}
            scratch = root / "exec-scratch"
            scratch.mkdir()
            temporary_directory = tempfile.TemporaryDirectory

            def allocate_workspace(*, prefix, dir):
                return temporary_directory(prefix=prefix, dir=scratch if dir == Path("/var/lib") else dir)

            def mount_flags(path):
                flags = os.ST_NOEXEC if path in {root, Path("/run"), Path("/var/tmp")} else 0
                return SimpleNamespace(f_flag=flags, f_bavail=1024)

            def resolve_dependencies(_kernel, modules, drivers):
                self.assertEqual(modules, expected_modules)
                self.assertEqual(drivers, expected_drivers)
                return set(modules) | {name for name, _alias in drivers}

            def record_staged_modules(_kernel, _destination, modules):
                staged["modules"] = set(modules)
                self.assertIn(scratch, _destination.parents)

            def write_base(generation, staged_root, *arguments):
                self.assertEqual(generation.parent.parent, root)
                staged_launcher = staged_root / "usr/bin/reparture"
                staged_version = staged_root / "usr/share/reparture/VERSION"
                self.assertEqual(staged_launcher.read_bytes(), launcher.read_bytes())
                self.assertTrue(os.access(staged_launcher, os.X_OK))
                self.assertEqual(staged_version.read_bytes(), version.read_bytes())
                self.assertEqual(arguments[-1], {
                    "reparture": native_image.measured(launcher), "VERSION": native_image.measured(version),
                })
                (generation / "vmlinuz").write_bytes(b"kernel")
                (generation / "base.img").write_bytes(b"initramfs")

            output = root / "generation"
            with (
                patch.object(native_image, "SOURCE", source),
                patch.object(native_image, "load_plan", return_value=plan),
                patch.object(native_image, "native_distribution",
                             return_value={"id": "fedora", "version_id": "45"}),
                patch.object(native_image, "plan_modules", return_value={"ext4"}),
                patch.object(native_image, "host_requirements",
                             return_value=(expected_modules - {"ext4"}, expected_drivers)),
                patch.object(native_image, "installed_candidates", return_value=[release]),
                patch.object(native_image, "discover_kernel", return_value=kernel),
                patch.object(native_image, "package_owner", return_value={"source": "installed"}),
                patch.object(native_image, "kernel_dependencies", side_effect=resolve_dependencies),
                patch.object(native_image, "missing_userspace_requirements", return_value=[]),
                patch.object(native_image, "stage_modules", side_effect=record_staged_modules),
                patch.object(native_image, "write_base", side_effect=write_base),
                patch.object(native_image, "run") as run,
                patch.object(native_image.os, "statvfs", side_effect=mount_flags),
                patch.object(native_image.tempfile, "TemporaryDirectory", side_effect=allocate_workspace),
                patch("native_payload.required_program_names", return_value=[]),
                patch("native_payload.required_python_modules", return_value=[]),
                patch("native_payload.stage_userspace", return_value={}),
            ):
                native_image.build("plan.json", output, Path("/"), running_release=release)

            self.assertEqual(staged["modules"], expected_modules | {"usb_storage", "virtio_blk"})
            self.assertEqual([call[0][2:] for call in run.call_args_list], [
                ("/usr/bin/reparture", "version"), ("/usr/bin/reparture", "status", "--help"),
                ("/usr/bin/reparture", "resume", "--help"),
                ("/usr/bin/reparture", "cleanup", "--help"),
                ("/usr/bin/reparture", "apply", "--help"),
                ("/usr/bin/reparture", "bootstrap", "candidate", "--help"),
            ])
            self.assertTrue((output / "base.img").is_file())
            self.assertEqual(list(scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
