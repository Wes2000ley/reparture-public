import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import production
from test_production import plan_fixture


GROWFS_EXEC = "/usr/lib/systemd/systemd-growfs"
GROWFS_ROOT_SERVICE = "systemd-growfs-root.service"
NVME_COMMAND = f"echo add > {production.NVMEFC_DISCOVERY_PATH}"


class EarlyStorageServiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-early-services-")
        self.root = Path(self.temporary.name)
        self.plan = plan_fixture()

    def tearDown(self):
        self.temporary.cleanup()

    def _growfs_fixture(self):
        fstab = self.root / "etc/fstab"
        fstab.parent.mkdir(parents=True)
        fstab.write_text("UUID=root / ext4 defaults,x-systemd.growfs 0 1\n")
        generated = self.root / "run/systemd/generator/systemd-growfs@-.service"
        generated.parent.mkdir(parents=True)
        generated.write_text(
            "[Unit]\n"
            "Description=Grow File System on %f\n"
            "Documentation=man:systemd-growfs@.service(8)\n"
            "DefaultDependencies=no\n"
            "BindsTo=%i.mount\n"
            "Conflicts=shutdown.target\n"
            "After=systemd-repart.service %i.mount\n"
            "After=systemd-remount-fs.service\n"
            "Before=shutdown.target local-fs.target\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            f"ExecStart={GROWFS_EXEC} /\n"
            "TimeoutSec=0\n")
        mount_wants = self.root / "run/systemd/generator/-.mount.wants" / production.ROOT_GROWFS_SERVICE
        mount_wants.parent.mkdir(parents=True)
        mount_wants.symlink_to(generated)
        executable = self.root / GROWFS_EXEC.lstrip("/")
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        properties = {
            "LoadState": "loaded",
            "FragmentPath": "/run/systemd/generator/systemd-growfs@-.service",
            "DropInPaths": "",
            "NeedDaemonReload": "no",
            "ExecStart": f"{{ path={GROWFS_EXEC} ; argv[]={GROWFS_EXEC} / ; ignore_errors=no }}",
            "Before": "shutdown.target local-fs.target",
            "After": "systemd-repart.service -.mount systemd-remount-fs.service",
            "BindsTo": "-.mount",
            "WantedBy": "-.mount",
        }
        return properties

    def _root_special_growfs_fixture(self):
        fstab = self.root / "etc/fstab"
        fstab.parent.mkdir(parents=True)
        fstab.write_text("UUID=root / ext4 defaults,x-systemd.growfs 0 1\n")

        vendor_unit = self.root / "usr/lib/systemd/system" / GROWFS_ROOT_SERVICE
        vendor_unit.parent.mkdir(parents=True)
        vendor_unit.write_text(
            "[Unit]\n"
            "Description=Grow Root File System\n"
            "Documentation=man:systemd-growfs-root.service(8)\n"
            "DefaultDependencies=no\n"
            "After=systemd-repart.service systemd-remount-fs.service\n"
            "Conflicts=shutdown.target\n"
            "Before=shutdown.target\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "ExecStart=/lib/systemd/systemd-growfs /\n"
            "TimeoutSec=infinity\n")

        executable = self.root / "usr/lib/systemd/systemd-growfs"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        (self.root / "lib").symlink_to("usr/lib")

        mount_wants = (
            self.root / "run/systemd/generator/-.mount.wants" / GROWFS_ROOT_SERVICE
        )
        mount_wants.parent.mkdir(parents=True)
        mount_wants.symlink_to(vendor_unit)
        local_fs_order = (
            self.root / "run/systemd/generator/local-fs.target.d"
            / f"50-order-{GROWFS_ROOT_SERVICE}.conf"
        )
        local_fs_order.parent.mkdir(parents=True)
        local_fs_order.write_text(f"[Unit]\nAfter={GROWFS_ROOT_SERVICE}\n")

        properties = {
            "LoadState": "loaded",
            "FragmentPath": f"/usr/lib/systemd/system/{GROWFS_ROOT_SERVICE}",
            "DropInPaths": "",
            "NeedDaemonReload": "no",
            "ExecStart": (
                "{ path=/lib/systemd/systemd-growfs ; "
                "argv[]=/lib/systemd/systemd-growfs / ; ignore_errors=no }"),
            "Before": "shutdown.target",
            "After": "systemd-repart.service systemd-remount-fs.service",
            "BindsTo": "",
            "WantedBy": "-.mount",
        }
        return properties, vendor_unit, mount_wants, local_fs_order

    def _nvme_fixture(self):
        fragment = self.root / production.NVMEFC_BOOT_FRAGMENT.lstrip("/")
        fragment.parent.mkdir(parents=True)
        fragment.write_text(
            "[Unit]\n"
            "Description=Auto-connect to subsystems on FC-NVME devices found during boot\n"
            f"ConditionPathExists={production.NVMEFC_DISCOVERY_PATH}\n"
            "DefaultDependencies=no\n"
            "After=systemd-udevd.service\n"
            "Before=local-fs-pre.target\n"
            "[Service]\n"
            "ProtectSystem=full\n"
            "ProtectHome=true\n"
            "Type=oneshot\n"
            f'ExecStart=/bin/sh -c "{NVME_COMMAND}"\n'
            "[Install]\n"
            "WantedBy=default.target\n")
        shell = self.root / "bin/sh"
        shell.parent.mkdir(parents=True)
        shell.write_text("#!/bin/sh\nexit 0\n")
        shell.chmod(0o755)
        vendor_target = self.root / "usr/lib/systemd/system/multi-user.target"
        vendor_target.parent.mkdir(parents=True, exist_ok=True)
        vendor_target.write_text("[Unit]\nDescription=Multi-user\n")
        default = self.root / "etc/systemd/system/default.target"
        default.parent.mkdir(parents=True)
        default.symlink_to("../../../usr/lib/systemd/system/multi-user.target")
        link = self.root / "etc/systemd/system/default.target.wants" / production.NVMEFC_BOOT_SERVICE
        link.parent.mkdir(parents=True)
        link.symlink_to(os.path.relpath(fragment, link.parent))
        properties = {
            "LoadState": "loaded",
            "UnitFileState": "enabled",
            "FragmentPath": production.NVMEFC_BOOT_FRAGMENT,
            "DropInPaths": "",
            "NeedDaemonReload": "no",
            "ExecStart": (f"{{ path=/bin/sh ; argv[]=/bin/sh -c {NVME_COMMAND} ; "
                           "ignore_errors=no }}"),
            "ExecStartPre": "",
            "ExecStartPost": "",
            "ExecCondition": "",
            "ExecStop": "",
            "ExecStopPost": "",
            "ExecReload": "",
            "Environment": "",
            "EnvironmentFiles": "",
            "PassEnvironment": "",
            "UnsetEnvironment": "",
            "WorkingDirectory": "",
            "RootDirectory": "",
            "RootImage": "",
            "User": "",
            "Group": "",
            "After": "systemd-udevd.service",
            "Before": "local-fs-pre.target",
        }
        return properties

    def test_systemd_unit_properties_terminates_options_before_root_mount_name(self):
        names = ("LoadState", "Wants", "NeedDaemonReload")
        output = "LoadState=loaded\nWants=systemd-growfs-root.service\nNeedDaemonReload=no\n"
        with mock.patch.object(production, "capture", return_value=output) as capture:
            properties = production._systemd_unit_properties("-.mount", names)

        self.assertEqual(properties, {
            "LoadState": "loaded",
            "Wants": "systemd-growfs-root.service",
            "NeedDaemonReload": "no",
        })
        capture.assert_called_once_with(
            "systemctl", "show", "--property=LoadState", "--property=Wants",
            "--property=NeedDaemonReload", "--", "-.mount")

    def test_dpkg_vendor_lookup_accepts_usrmerge_lib_alias(self):
        usr_lib = Path("/usr/lib")
        lib = Path("/lib")
        path = usr_lib / "systemd/system/systemd-fsck@.service"
        if not path.is_file() or not lib.is_symlink():
            self.skipTest("requires a merged-/usr system with the systemd fsck template")
        if lib.resolve(strict=True) != usr_lib.resolve(strict=True):
            self.skipTest("/lib does not resolve to /usr/lib")
        alias = lib / path.relative_to(usr_lib)
        self.assertEqual(alias.resolve(strict=True), path.resolve(strict=True))

        checksums = self.root / "systemd.md5sums"
        checksums.write_text("0" * 32 + " lib/systemd/system/systemd-fsck@.service\n")
        ownership_paths = []

        def capture(*arguments):
            if arguments[:2] == ("rpm", "-qf"):
                return ""
            if arguments[:2] == ("dpkg-query", "-S"):
                ownership_paths.append(arguments[2])
                if arguments[2] == str(alias):
                    return f"systemd: {alias}\n"
                raise production.subprocess.CalledProcessError(1, arguments)
            if arguments == ("dpkg-query", "--control-path", "systemd", "md5sums"):
                return str(checksums)
            raise AssertionError(arguments)

        with mock.patch.object(production, "capture", side_effect=capture), \
                mock.patch.object(production, "_require_trusted_system_path"), \
                mock.patch.object(production.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout="")) as verify:
            production._require_verified_vendor_file(path, {})

        self.assertEqual(ownership_paths, [str(path), str(alias)])
        verify.assert_called_once_with(
            ["dpkg", "--verify", "--verify-format=rpm", "systemd"],
            capture_output=True, text=True, check=False)

    def test_unrequested_loaded_root_growfs_template_remains_fenced(self):
        with mock.patch.object(production, "_root_fstab_requests_growfs", return_value=False), \
                mock.patch.object(production, "_systemd_unit_properties",
                                  return_value={"LoadState": "loaded"}) as unit_properties, \
                mock.patch.object(production, "_default_target_wants_nvmefc", return_value=False):
            early = production._qualified_early_storage_services(self.plan, Path("/"))

        self.assertEqual(early, set())
        unit_properties.assert_not_called()

        def capture(*arguments):
            if arguments[:2] == ("systemctl", "list-unit-files"):
                return "systemd-growfs@.service static\nsystemd-udevd.service static\n"
            if arguments[:2] == ("systemctl", "show"):
                return "\n".join(f"Names={unit}" for unit in arguments[3:])
            raise AssertionError(arguments)

        with mock.patch.object(production, "capture", side_effect=capture):
            discovered = production._discover_service_fence(self.plan)

        paths = production._unit_paths(self.plan, self.root, discovered)
        self.assertIn("systemd-growfs@.service", discovered)
        self.assertIn("systemd-growfs@.service", paths["dropins"])

    def test_requested_root_growfs_is_validated_before_exemption(self):
        with mock.patch.object(production, "_root_fstab_requests_growfs", return_value=True), \
                mock.patch.object(production, "_verify_root_growfs_service",
                                  return_value=production.ROOT_GROWFS_SERVICE) as verify, \
                mock.patch.object(production, "_default_target_wants_nvmefc", return_value=False):
            early = production._qualified_early_storage_services(
                self.plan, Path("/"), systemd_version=252)

        self.assertEqual(early, {production.ROOT_GROWFS_SERVICE})
        verify.assert_called_once_with(Path("/"), self.plan, 252)

    def test_unqualified_root_growfs_instance_is_rejected_from_admission_graph(self):
        units = [
            "local-fs.target",
            "systemd-remount-fs.service",
            "systemd-udevd.service",
            "systemd-udev-trigger.service",
            f"repart-admission-{self.plan['transaction']}.service",
            production.ROOT_GROWFS_SERVICE,
        ]
        with self.assertRaisesRegex(
                ValueError,
                f"unapproved unit before admission: {production.ROOT_GROWFS_SERVICE}"):
            production._check_admission_graph(self.plan, self.plan["transaction"], units)

    def test_missing_or_unrelated_fstab_does_not_activate_growfs_qualification(self):
        self.assertFalse(production._root_fstab_requests_growfs(self.root))
        fstab = self.root / "etc/fstab"
        fstab.parent.mkdir(parents=True)
        fstab.write_text("UUID=home /home ext4 defaults 0 2\n")
        self.assertFalse(production._root_fstab_requests_growfs(self.root))
        fstab.write_text("UUID=root / ext4 defaults 0 1\nUUID=home /home ext4 defaults 0 2\n")
        self.assertFalse(production._root_fstab_requests_growfs(self.root))

    def test_ambiguous_fstab_fails_only_when_root_growfs_is_requested(self):
        fstab = self.root / "etc/fstab"
        fstab.parent.mkdir(parents=True)
        fstab.write_text(
            "UUID=root1 / ext4 defaults,x-systemd.growfs 0 1\n"
            "UUID=root2 / ext4 defaults 0 1\n")
        with self.assertRaisesRegex(ValueError, "duplicate root entries"):
            production._root_fstab_requests_growfs(self.root)

    def test_v252_generated_root_growfs_service_is_qualified_by_fstab_and_command(self):
        properties = self._growfs_fixture()

        def unit_properties(unit, names):
            if unit == production.ROOT_GROWFS_SERVICE:
                values = properties
            elif unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": production.ROOT_GROWFS_SERVICE,
                          "NeedDaemonReload": "no"}
            elif unit == "local-fs.target":
                values = {"After": production.ROOT_GROWFS_SERVICE, "DropInPaths": "",
                          "NeedDaemonReload": "no"}
            else:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties):
            service = production._verify_root_growfs_service(self.root, self.plan, 252)

        self.assertEqual(service, production.ROOT_GROWFS_SERVICE)

        generated = self.root / "run/systemd/generator/systemd-growfs@-.service"
        generated.write_text(generated.read_text().replace(GROWFS_EXEC, "/usr/local/bin/resize-root"))
        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties):
            with self.assertRaisesRegex(ValueError, "root growfs unit differs"):
                production._verify_root_growfs_service(self.root, self.plan, 252)

    def test_v254_root_growfs_vendor_unit_is_bound_to_generated_fstab_edges(self):
        properties, vendor_unit, mount_wants, local_fs_order = self._root_special_growfs_fixture()

        def unit_properties(unit, names):
            if unit == GROWFS_ROOT_SERVICE:
                values = properties
            if unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": GROWFS_ROOT_SERVICE,
                          "NeedDaemonReload": "no"}
            if unit == "local-fs.target":
                values = {"After": GROWFS_ROOT_SERVICE,
                          "DropInPaths": "/run/systemd/generator/local-fs.target.d/"
                          f"50-order-{GROWFS_ROOT_SERVICE}.conf", "NeedDaemonReload": "no"}
            if unit not in {GROWFS_ROOT_SERVICE, "-.mount", "local-fs.target"}:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        verified_vendor_files = []

        def verify_vendor_file(path, cache):
            verified_vendor_files.append(Path(path))

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties), \
                mock.patch.object(production, "_require_verified_vendor_file",
                                  side_effect=verify_vendor_file):
            service = production._verify_root_growfs_service(self.root, self.plan, 254)

        self.assertEqual(service, GROWFS_ROOT_SERVICE)
        self.assertTrue(mount_wants.is_symlink())
        self.assertEqual(mount_wants.resolve(strict=True), vendor_unit)
        self.assertEqual(local_fs_order.read_text(), f"[Unit]\nAfter={GROWFS_ROOT_SERVICE}\n")
        self.assertIn(vendor_unit, verified_vendor_files)

    def test_v254_root_growfs_requires_package_verified_vendor_unit(self):
        properties, vendor_unit, _, _ = self._root_special_growfs_fixture()

        def unit_properties(unit, names):
            if unit == GROWFS_ROOT_SERVICE:
                values = properties
            elif unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": GROWFS_ROOT_SERVICE,
                          "NeedDaemonReload": "no"}
            elif unit == "local-fs.target":
                values = {"After": GROWFS_ROOT_SERVICE,
                          "DropInPaths": "/run/systemd/generator/local-fs.target.d/"
                          f"50-order-{GROWFS_ROOT_SERVICE}.conf", "NeedDaemonReload": "no"}
            else:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties), \
                mock.patch.object(
                    production, "_require_verified_vendor_file",
                    side_effect=ValueError("vendor root growfs unit is not package verified")):
            with self.assertRaisesRegex(ValueError, "not package verified"):
                production._verify_root_growfs_service(self.root, self.plan, 254)

        self.assertTrue(vendor_unit.is_file())

    def test_v254_root_growfs_refuses_missing_generated_mount_wants_link(self):
        properties, _, mount_wants, _ = self._root_special_growfs_fixture()
        mount_wants.unlink()

        def unit_properties(unit, names):
            if unit == GROWFS_ROOT_SERVICE:
                values = properties
            elif unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": GROWFS_ROOT_SERVICE,
                          "NeedDaemonReload": "no"}
            elif unit == "local-fs.target":
                values = {"After": GROWFS_ROOT_SERVICE,
                          "DropInPaths": "/run/systemd/generator/local-fs.target.d/"
                          f"50-order-{GROWFS_ROOT_SERVICE}.conf", "NeedDaemonReload": "no"}
            else:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties), \
                mock.patch.object(production, "_require_verified_vendor_file"):
            with self.assertRaisesRegex(ValueError, "root mount.*growfs.*link"):
                production._verify_root_growfs_service(self.root, self.plan, 254)

    def test_v254_root_growfs_refuses_missing_local_fs_ordering(self):
        properties, _, _, local_fs_order = self._root_special_growfs_fixture()
        local_fs_order.write_text("[Unit]\nAfter=unrelated.service\n")

        def unit_properties(unit, names):
            if unit == GROWFS_ROOT_SERVICE:
                values = properties
            elif unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": GROWFS_ROOT_SERVICE,
                          "NeedDaemonReload": "no"}
            elif unit == "local-fs.target":
                values = {"After": GROWFS_ROOT_SERVICE,
                          "DropInPaths": "/run/systemd/generator/local-fs.target.d/"
                          f"50-order-{GROWFS_ROOT_SERVICE}.conf", "NeedDaemonReload": "no"}
            else:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties), \
                mock.patch.object(production, "_require_verified_vendor_file"):
            with self.assertRaisesRegex(ValueError, "local-fs.target.*growfs.*order"):
                production._verify_root_growfs_service(self.root, self.plan, 254)

    def test_v254_root_growfs_name_is_pinned_through_admission(self):
        self.assertIn(GROWFS_ROOT_SERVICE, production.EARLY_STORAGE_SERVICES)
        with mock.patch.object(production, "_root_fstab_requests_growfs", return_value=True), \
                mock.patch.object(production, "_verify_root_growfs_service",
                                  return_value=GROWFS_ROOT_SERVICE), \
                mock.patch.object(production, "_default_target_wants_nvmefc", return_value=False):
            early = production._qualified_early_storage_services(
                self.plan, Path("/"), systemd_version=254)

        self.assertEqual(early, {GROWFS_ROOT_SERVICE})
        exemptions = production._admission_exemptions(
            self.plan, [GROWFS_ROOT_SERVICE], early_services=early)
        self.assertIn(GROWFS_ROOT_SERVICE, exemptions)
        self.assertIn(GROWFS_ROOT_SERVICE, production._admission_target(self.plan, early).decode())

    def test_v254_root_growfs_is_verified_by_vendor_unit_name(self):
        admission = self.root / "etc/systemd/system/repart-admission-test.service"
        with mock.patch.object(production, "capture", return_value="--root=PATH"):
            arguments = production.verification_arguments(
                Path("/"), admission, [GROWFS_ROOT_SERVICE])

        self.assertEqual(arguments, (
            "--root=/", "verify", admission.with_suffix(".target").name,
            admission.name, GROWFS_ROOT_SERVICE,
        ))

    def test_root_growfs_revalidation_accepts_only_the_owned_same_name_exemption(self):
        properties = self._growfs_fixture()
        paths = production._unit_paths(
            self.plan, self.root, type_dropins=True,
            admission_exemptions=(production.ROOT_GROWFS_SERVICE,))
        exemption = paths["exemptions"][production.ROOT_GROWFS_SERVICE]
        exemption.parent.mkdir(parents=True)
        exemption.write_bytes(production._type_dropin_exemption())
        properties["DropInPaths"] = str(exemption)

        def unit_properties(unit, names):
            if unit == production.ROOT_GROWFS_SERVICE:
                values = properties
            elif unit == "-.mount":
                values = {"LoadState": "loaded", "Wants": production.ROOT_GROWFS_SERVICE,
                          "NeedDaemonReload": "no"}
            elif unit == "local-fs.target":
                values = {"After": production.ROOT_GROWFS_SERVICE, "DropInPaths": "",
                          "NeedDaemonReload": "no"}
            else:
                raise AssertionError(unit)
            return {name: values.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties):
            production._verify_root_growfs_service(self.root, self.plan, 252)

        properties["DropInPaths"] = str(exemption.parent / "unexpected.conf")
        with mock.patch.object(production, "_systemd_unit_properties", side_effect=unit_properties):
            with self.assertRaisesRegex(ValueError, "unapproved systemd drop-in"):
                production._verify_root_growfs_service(self.root, self.plan, 252)

    def test_disabled_nvme_vendor_unit_is_ignored_until_a_default_target_link_exists(self):
        self._nvme_fixture()
        link = self.root / "etc/systemd/system/default.target.wants" / production.NVMEFC_BOOT_SERVICE
        link.unlink()
        self.assertFalse(production._default_target_wants_nvmefc(self.root))

    def test_nvme_fc_service_uses_only_the_qualified_early_command(self):
        properties = self._nvme_fixture()

        def capture(*arguments):
            if arguments[:2] == ("rpm", "-qf"):
                return "nvme-cli\n"
            if arguments[:2] == ("rpm", "-Vf"):
                return ""
            if arguments == ("systemctl", "show-environment"):
                return ""
            raise AssertionError(arguments)

        requested_properties = []

        def collect_properties(unit, names):
            requested_properties.extend(names)
            return {name: properties.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=collect_properties), \
                mock.patch.object(production, "capture", side_effect=capture):
            production._verify_nvmefc_boot_service(self.root, self.plan)
        self.assertIn("ExecReload", requested_properties)

        paths = production._unit_paths(
            self.plan, self.root, admission_exemptions=(production.NVMEFC_BOOT_SERVICE,))
        exemption = paths["exemptions"][production.NVMEFC_BOOT_SERVICE]
        exemption.parent.mkdir(parents=True)
        exemption.write_bytes(production._type_dropin_exemption())
        properties["DropInPaths"] = str(exemption)
        with mock.patch.object(production, "_systemd_unit_properties", side_effect=collect_properties), \
                mock.patch.object(production, "capture", side_effect=capture):
            production._verify_nvmefc_boot_service(self.root, self.plan)

        changed = dict(properties)
        changed["ExecStart"] = "{ path=/bin/sh ; argv[]=/bin/sh -c echo unsafe ; ignore_errors=no }"

        def collect_changed(unit, names):
            return {name: changed.get(name, "") for name in names}

        with mock.patch.object(production, "_systemd_unit_properties", side_effect=collect_changed), \
                mock.patch.object(production, "capture", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "effective NVMe-FC shell command"):
                production._verify_nvmefc_boot_service(self.root, self.plan)

    def test_nvme_fc_shell_startup_environment_is_rejected(self):
        with mock.patch.object(production, "capture", return_value="BASH_ENV=/tmp/startup\n"):
            with self.assertRaisesRegex(ValueError, "manager environment can alter"):
                production._verify_nvmefc_shell_environment()

    def test_named_gate_binds_early_units_without_weakening_default_deny(self):
        early = sorted((production.ROOT_GROWFS_SERVICE, production.NVMEFC_BOOT_SERVICE))
        target = production._admission_target(self.plan, early).decode()
        self.assertIn("Wants=" + " ".join(early) + "\n", target)
        after = next(line for line in target.splitlines() if line.startswith("After="))
        self.assertTrue(all(unit in after.split() for unit in early))
        self.assertNotIn("demo.service", target)

        units = [
            "local-fs.target", "systemd-remount-fs.service", "systemd-udevd.service",
            "systemd-udev-trigger.service", f"repart-admission-{self.plan['transaction']}.service",
            *early,
        ]
        production._check_admission_graph(
            self.plan, self.plan["transaction"], units, admission_exemptions=early)
        with self.assertRaisesRegex(ValueError, "unapproved unit before admission: demo.service"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], units + ["demo.service"],
                admission_exemptions=early)

    def test_stock_fstab_reload_is_qualified_before_admission(self):
        unit = production.FSTAB_RELOAD_SERVICE
        fragment = self.root / "usr/lib/systemd/system" / unit
        fragment.parent.mkdir(parents=True)
        fragment.write_text(
            "[Unit]\n"
            "Description=Reload fstab targets\n"
            "DefaultDependencies=no\n"
            "Wants=local-fs-pre.target\n"
            "After=local-fs-pre.target\n"
            "Before=local-fs.target\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            'ExecStart=/bin/sh -c "/bin/systemctl daemon-reload"\n'
            "[Install]\n"
            "WantedBy=local-fs.target\n")
        for name in ("sh", "systemctl"):
            executable = self.root / "bin" / name
            executable.parent.mkdir(parents=True, exist_ok=True)
            executable.write_text("#!/bin/sh\nexit 0\n")
        properties = {
            "FragmentPath": f"/usr/lib/systemd/system/{unit}", "DropInPaths": "",
            "LoadState": "loaded", "NeedDaemonReload": "no", "Type": "oneshot",
            "RemainAfterExit": "yes", "ExecStart": (
                "{ path=/bin/sh ; argv[]=/bin/sh -c /bin/systemctl daemon-reload ; "
                "ignore_errors=no }"),
            "Requires": "system.slice", "Wants": "local-fs-pre.target",
            "Requisite": "", "BindsTo": "", "PartOf": "",
            "Before": "local-fs.target",
            "After": "local-fs-pre.target systemd-journald.socket system.slice",
            "Conflicts": "", "OnFailure": "",
        }
        children = {"system.slice", "-.slice", "local-fs-pre.target"}
        with mock.patch.object(production, "_systemd_unit_properties", return_value=properties), \
                mock.patch.object(production, "_systemd_unit_children", return_value=children):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [unit], root=self.root,
                admission_exemptions=[unit])
            fragment.write_text(fragment.read_text().replace(
                '/bin/systemctl daemon-reload', '/bin/sh -c "touch /tmp/early-writer"'))
            with self.assertRaisesRegex(ValueError, "qualified stock unit"):
                production._check_admission_graph(
                    self.plan, self.plan["transaction"], [unit], root=self.root,
                    admission_exemptions=[unit])

    def test_admission_graph_requires_each_pinned_early_unit(self):
        early = sorted((production.ROOT_GROWFS_SERVICE, production.NVMEFC_BOOT_SERVICE))
        target = f"repart-admission-{self.plan['transaction']}.target"
        base = [
            "local-fs.target", "systemd-remount-fs.service", "systemd-udevd.service",
            "systemd-udev-trigger.service", f"repart-admission-{self.plan['transaction']}.service",
        ]
        output = "\n".join([target, *base, *early])
        with mock.patch.object(production, "capture", return_value=output):
            graph = production._admission_graph(
                self.plan, target, admission_exemptions=early)
        self.assertTrue(set(early).issubset(graph))

        with mock.patch.object(production, "capture", return_value="\n".join([target, *base])):
            with self.assertRaisesRegex(ValueError, "did not load the full production admission target"):
                production._admission_graph(
                    self.plan, target, admission_exemptions=early)

    def test_early_unit_names_are_persisted_with_same_name_exemptions(self):
        vendor = self.root / "usr/lib/systemd/system/multi-user.target"
        vendor.parent.mkdir(parents=True)
        vendor.write_text("[Unit]\nDescription=Multi-user\n")
        systemd = self.root / "etc/systemd/system"
        systemd.mkdir(parents=True)
        (systemd / "default.target").symlink_to(os.path.relpath(vendor, systemd))
        early = sorted((production.ROOT_GROWFS_SERVICE, production.NVMEFC_BOOT_SERVICE))
        admitted = [
            f"repart-admission-{self.plan['transaction']}.service",
            "systemd-udevd.service",
            *early,
        ]
        exemptions = production._admission_exemptions(self.plan, admitted, early_services=early)
        paths = production._prepare_paths(
            self.plan, self.root, ["unlisted.service"], type_dropins=True,
            admission_exemptions=exemptions, early_services=early)
        production._stage_activation_hooks(paths, self.plan)

        manifest = json.loads(paths["manifest"].read_text())
        self.assertEqual(manifest["early_storage_services"], early)
        self.assertIn("Wants=" + " ".join(early), paths["target"].read_text())
        self.assertEqual(paths["exemptions"].keys() & set(early), set(early))
        self.assertEqual(
            paths["exemptions"][production.NVMEFC_BOOT_SERVICE].name,
            paths["dropins"]["service.d"].name)
        for service in early:
            self.assertEqual(paths["exemptions"][service].read_bytes(),
                             production._type_dropin_exemption())


if __name__ == "__main__":
    unittest.main()
