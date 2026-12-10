import contextlib
import os
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock
from uuid import uuid4

import production
from test_production import plan_fixture


class TypeDropInTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-type-dropins-")
        self.root = Path(self.temporary.name)
        self.plan = plan_fixture()
        units = self.root / "usr/lib/systemd/system"
        units.mkdir(parents=True)
        (units / "multi-user.target").write_text("[Unit]\nDescription=Multi-user\n")
        default = self.root / "etc/systemd/system"
        default.mkdir(parents=True)
        (default / "default.target").symlink_to("../../../usr/lib/systemd/system/multi-user.target")

    def tearDown(self):
        self.temporary.cleanup()

    def test_admission_exemptions_are_pinned_services_and_required_templates(self):
        services = production._admission_exemptions(self.plan, [
            "systemd-udevd.service",
            "lvm2-pvscan@.service",
            "systemd-ask-password-plymouth.service",
            f"repart-admission-{self.plan['transaction']}.service",
        ])

        self.assertIn("systemd-udevd.service", services)
        self.assertIn("systemd-fsck@.service", services)
        self.assertIn("systemd-cryptsetup@.service", services)
        self.assertIn("lvm2-pvscan@.service", services)
        self.assertIn("init.scope", services)
        self.assertNotIn("demo.service", services)
        self.assertIn(f"repart-admission-{self.plan['transaction']}.service", services)
        self.assertEqual(services, sorted(set(services)))

    def test_type_gate_and_same_name_exemptions_are_recorded_and_durable(self):
        exemptions = production._admission_exemptions(self.plan, [
            "systemd-udevd.service",
            f"repart-admission-{self.plan['transaction']}.service",
        ])
        paths = production._prepare_paths(
            self.plan, self.root, ["generated-workload.service"],
            type_dropins=True, admission_exemptions=exemptions)
        production._stage_activation_hooks(paths, self.plan)

        type_gate = paths["dropins"]["service.d"]
        scope_gate = paths["dropins"]["scope.d"]
        udev_exception = paths["exemptions"]["systemd-udevd.service"]
        init_exception = paths["exemptions"]["init.scope"]
        self.assertEqual(type_gate.name, udev_exception.name)
        self.assertEqual(scope_gate.name, init_exception.name)
        self.assertIn(f"Requisite=repart-admission-{self.plan['transaction']}.service",
                      type_gate.read_text())
        self.assertIn(f"After=repart-admission-{self.plan['transaction']}.service",
                      scope_gate.read_text())
        self.assertNotIn("Requisite=", udev_exception.read_text())
        self.assertNotIn("Requisite=", init_exception.read_text())
        self.assertIn(f"AssertPathExists=/etc/repart/{self.plan['transaction']}/admitted.json",
                      paths["dropins"]["generated-workload.service"].read_text())

        manifest = paths["manifest"]
        record = json.loads(manifest.read_text())
        self.assertTrue(record["type_dropins"])
        self.assertEqual(record["admission_exemptions"], exemptions)
        verified_paths, verified_record = production._assert_installed(
            self.plan, self.root, allow_missing_link=True)
        self.assertEqual(verified_paths["dropins"]["service.d"], type_gate)
        self.assertEqual(verified_record, record)

    def test_old_fence_manifests_remain_per_unit_only(self):
        paths = production._prepare_paths(
            self.plan, self.root, ["generated-workload.service"],
            type_dropins=False)
        self.assertNotIn("service.d", paths["dropins"])
        self.assertNotIn("scope.d", paths["dropins"])
        self.assertEqual(paths["exemptions"], {})
        record = json.loads(paths["manifest"].read_text())
        self.assertNotIn("type_dropins", record)
        self.assertNotIn("admission_exemptions", record)

    def test_legacy_fuse_exception_keeps_other_module_instances_fenced(self):
        exemptions = production._admission_exemptions(
            self.plan, [f"repart-admission-{self.plan['transaction']}.service"],
            fuse_modprobe_required=True)
        paths = production._prepare_paths(
            self.plan, self.root, ["modprobe@.service", "modprobe@other.service"],
            admission_exemptions=exemptions)
        production._stage_activation_hooks(paths, self.plan)

        self.assertIn("modprobe@.service", paths["dropins"])
        self.assertIn("modprobe@other.service", paths["dropins"])
        self.assertNotIn(production.FUSE_MODPROBE_SERVICE, paths["dropins"])
        self.assertIn(production.FUSE_MODPROBE_SERVICE, paths["exemptions"])
        self.assertEqual(paths["exemptions"][production.FUSE_MODPROBE_SERVICE].read_bytes(),
                         production._type_dropin_exemption())
        self.assertIn("modprobe@.service", json.loads(paths["manifest"].read_text())["discovered_services"])

    def test_required_early_fuse_loader_cannot_be_declared_as_workload(self):
        plan = plan_fixture()
        plan["production"]["units"] = [production.FUSE_MODPROBE_SERVICE]
        with mock.patch.object(production.os, "geteuid", return_value=0), \
                mock.patch.object(production, "_default_target",
                                  return_value=(None, "multi-user.target")), \
                mock.patch.object(production, "_require_live_systemd", return_value=262), \
                mock.patch.object(production, "_fuse_modprobe_boot_required", return_value=True):
            with self.assertRaisesRegex(ValueError, "required before admission"):
                production.install(plan, root=Path("/"))


class PreAdmissionServiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-early-unit-")
        self.root = Path(self.temporary.name)
        self.plan = plan_fixture()
        self.unit = "systemd-udevd.service"
        self.fragment = self.root / "usr/lib/systemd/system" / self.unit
        self.fragment.parent.mkdir(parents=True)
        self.fragment.write_text("[Service]\nExecStart=/usr/lib/systemd/systemd-udevd\n")
        self.vendor_checked = []
        self.properties = {
            "LoadState": "loaded", "NeedDaemonReload": "no",
            "FragmentPath": f"/usr/lib/systemd/system/{self.unit}",
            "DropInPaths": "",
        }

    def tearDown(self):
        self.temporary.cleanup()

    def check(self, *dropins, units=None, type_dropins=True, systemd_version=None,
              admission_exemptions=(), vendor_verifier=None):
        self.properties["DropInPaths"] = " ".join(dropins)
        self.vendor_checked = []

        def verify_vendor_file(path, cache):
            path = Path(path)
            self.vendor_checked.append(path)
            if vendor_verifier is not None:
                return vendor_verifier(path, cache)
            self.assertTrue(path.exists(), f"synthetic vendor file does not exist: {path}")
            self.assertIn(self.root, path.parents,
                          f"synthetic vendor file escaped the fixture root: {path}")

        def unit_properties(unit, _properties):
            if unit == self.unit:
                return self.properties
            return {
                "LoadState": "not-found", "NeedDaemonReload": "no",
                "FragmentPath": "", "DropInPaths": "",
            }

        with mock.patch.object(production, "_systemd_unit_properties",
                               side_effect=unit_properties), \
                mock.patch.object(production, "_require_verified_vendor_file",
                                  side_effect=verify_vendor_file):
            production._qualify_pre_admission_services(
                self.plan, [self.unit] if units is None else units, root=self.root,
                admission_exemptions=admission_exemptions,
                type_dropins=type_dropins, systemd_version=systemd_version,
            )

    def dropin(self, relative, contents):
        path = self.root / relative.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        return relative

    def root_remount_dropin(self, contents=(
            "# Automatically generated by systemd-gpt-auto-generator\n\n"
            "[Service]\nEnvironment=SYSTEMD_REMOUNT_ROOT_RW=1\n"),
            relative="/run/systemd/generator.late/systemd-remount-fs.service.d/50-remount-rw.conf"):
        self.unit = "systemd-remount-fs.service"
        self.fragment = self.root / "usr/lib/systemd/system" / self.unit
        self.fragment.parent.mkdir(parents=True, exist_ok=True)
        self.fragment.write_text(
            "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n"
            "[Service]\nType=oneshot\nExecStart=/usr/lib/systemd/systemd-remount-fs\n")
        self.properties["FragmentPath"] = f"/usr/lib/systemd/system/{self.unit}"
        generator = self.root / "usr/lib/systemd/system-generators/systemd-gpt-auto-generator"
        generator.parent.mkdir(parents=True, exist_ok=True)
        generator.write_text("#!/bin/sh\nexit 0\n")
        generator.chmod(0o755)
        self.dropin(relative, contents)
        return relative, generator

    def root_growfs_template_dropin(self, contents=None):
        self.unit = "systemd-growfs@-.service"
        template = "systemd-growfs@.service"
        self.fragment = self.root / "usr/lib/systemd/system" / template
        self.fragment.parent.mkdir(parents=True, exist_ok=True)
        self.fragment.write_text(
            "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n"
            "[Service]\nType=oneshot\nExecStart=/usr/lib/systemd/systemd-growfs\n")
        self.properties["FragmentPath"] = f"/usr/lib/systemd/system/{template}"
        vendor_default = self.root / "usr/lib/systemd/system/multi-user.target"
        vendor_default.write_text("[Unit]\nDescription=Multi-user\n")
        default = self.root / "etc/systemd/system/default.target"
        default.parent.mkdir(parents=True, exist_ok=True)
        default.symlink_to("../../../usr/lib/systemd/system/multi-user.target")
        paths = production._prepare_paths(
            self.plan, self.root, [template], type_dropins=True)
        production._stage_activation_hooks(paths, self.plan)
        dropin = paths["dropins"][template]
        if contents is not None:
            dropin.write_text(contents)
        return "/" + dropin.relative_to(self.root).as_posix()

    def root_fsck_template_exemption(self, contents=None):
        self.unit = r"systemd-fsck@dev-disk-by\x2duuid-00112233.service"
        template = "systemd-fsck@.service"
        self.fragment = self.root / "usr/lib/systemd/system" / template
        self.fragment.parent.mkdir(parents=True, exist_ok=True)
        self.fragment.write_text(
            "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n"
            "[Service]\nType=oneshot\nExecStart=/usr/lib/systemd/systemd-fsck\n")
        self.properties["FragmentPath"] = f"/usr/lib/systemd/system/{template}"
        vendor_default = self.root / "usr/lib/systemd/system/multi-user.target"
        vendor_default.write_text("[Unit]\nDescription=Multi-user\n")
        default = self.root / "etc/systemd/system/default.target"
        default.parent.mkdir(parents=True, exist_ok=True)
        default.symlink_to("../../../usr/lib/systemd/system/multi-user.target")
        exemptions = production._admission_exemptions(self.plan, [])
        paths = production._prepare_paths(
            self.plan, self.root, [], type_dropins=True,
            admission_exemptions=exemptions)
        production._stage_activation_hooks(paths, self.plan)
        dropin = paths["exemptions"][template]
        if contents is not None:
            dropin.write_text(contents)
        return "/" + dropin.relative_to(self.root).as_posix(), exemptions

    def test_transaction_owned_template_dropin_is_accepted_for_concrete_instance(self):
        name = self.root_growfs_template_dropin()

        self.check(name)

        self.assertIn(self.fragment, self.vendor_checked)

    def test_modified_transaction_template_dropin_is_refused_for_concrete_instance(self):
        name = self.root_growfs_template_dropin(
            "[Unit]\nAfter=site-writer.service\nRequisite=site-writer.service\n")

        with self.assertRaisesRegex(
                ValueError, "changed transaction-owned template admission gate"):
            self.check(name)

    def test_transaction_owned_fsck_template_exemption_is_accepted_for_instance(self):
        name, exemptions = self.root_fsck_template_exemption()

        self.check(name, admission_exemptions=exemptions)

        self.assertIn(self.fragment, self.vendor_checked)

    def test_modified_transaction_fsck_template_exemption_is_refused(self):
        name, exemptions = self.root_fsck_template_exemption(
            "[Unit]\nAfter=site-writer.service\nRequisite=site-writer.service\n")

        with self.assertRaises(ValueError):
            self.check(name, admission_exemptions=exemptions)

    def test_verified_gpt_auto_remount_dropin_is_accepted(self):
        name, generator = self.root_remount_dropin()

        self.check(name)

        self.assertEqual(self.vendor_checked, [self.fragment, generator])

    def test_verified_rocky_gpt_remount_dropin_is_accepted(self):
        name, generator = self.root_remount_dropin(
            "# Automatically generated by systemd-gpt-generator\n\n"
            "[Service]\nEnvironment=SYSTEMD_REMOUNT_ROOT_RW=1\n")

        self.check(name)

        self.assertEqual(self.vendor_checked, [self.fragment, generator])

    def test_generated_remount_dropin_with_modified_contents_is_refused(self):
        name, _ = self.root_remount_dropin(
            "# Automatically generated by systemd-gpt-generator\n\n"
            "[Service]\nEnvironment=SYSTEMD_REMOUNT_ROOT_RW=0\n")

        with self.assertRaises(ValueError):
            self.check(name)

    def test_generated_remount_dropin_at_a_site_path_is_refused(self):
        name, _ = self.root_remount_dropin(
            relative="/etc/systemd/system/systemd-remount-fs.service.d/50-remount-rw.conf")

        with self.assertRaises(ValueError):
            self.check(name)

    def test_generated_remount_dropin_symlink_is_refused(self):
        name, _ = self.root_remount_dropin(contents="")
        link = self.root / name.lstrip("/")
        link.unlink()
        target = self.root / "run/systemd/generator.late/approved-remount-rw.conf"
        target.write_text(
            "# Automatically generated by systemd-gpt-auto-generator\n\n"
            "[Service]\nEnvironment=SYSTEMD_REMOUNT_ROOT_RW=1\n")
        link.symlink_to(target)

        with self.assertRaises(ValueError):
            self.check(name)

    def test_unowned_gpt_auto_generator_is_refused(self):
        name, generator = self.root_remount_dropin()

        def reject_generator(path, _cache):
            if path == generator:
                raise ValueError(f"generator is not owned by an installed package: {path}")

        with self.assertRaisesRegex(ValueError, "not owned by an installed package"):
            self.check(name, vendor_verifier=reject_generator)
        self.assertIn(generator, self.vendor_checked)

    def test_modified_gpt_auto_generator_package_is_refused(self):
        name, generator = self.root_remount_dropin()

        def reject_modified_generator(path, _cache):
            if path == generator:
                raise ValueError(f"generator differs from its installed package: {path}")

        with self.assertRaisesRegex(ValueError, "differs from its installed package"):
            self.check(name, vendor_verifier=reject_modified_generator)
        self.assertIn(generator, self.vendor_checked)

    def test_per_unit_command_hook_is_refused_before_activation(self):
        name = self.dropin(
            "/etc/systemd/system/systemd-udevd.service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        with self.assertRaisesRegex(ValueError, "systemd-udevd.service.*Service.ExecStartPost.*70-site.conf"):
            self.check(name)

    def test_global_service_command_hook_is_refused(self):
        name = self.dropin(
            "/etc/systemd/system/service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        with self.assertRaisesRegex(ValueError, "Service.ExecStartPost"):
            self.check(name)

    def test_failure_handler_outside_dependency_graph_is_refused(self):
        name = self.dropin(
            "/etc/systemd/system/systemd-udevd.service.d/70-site.conf",
            "[Unit]\nOnFailure=site-writer.service\n",
        )
        with self.assertRaisesRegex(ValueError, "Unit.OnFailure"):
            self.check(name)

    def test_hardening_only_site_dropin_remains_qualified(self):
        name = self.dropin(
            "/etc/systemd/system/systemd-udevd.service.d/70-site.conf",
            "[Service]\nProtectSystem=strict\nNoNewPrivileges=true\nPrivateTmp=on\n",
        )
        self.check(name)

    def test_site_setting_cannot_reset_or_widen_confinement(self):
        for directive in ("ProtectSystem=no", "NoNewPrivileges=no",
                          "ReadWritePaths=/etc", "AmbientCapabilities=CAP_DAC_OVERRIDE"):
            with self.subTest(directive=directive):
                name = self.dropin(
                    "/etc/systemd/system/systemd-udevd.service.d/70-site.conf",
                    f"[Service]\n{directive}\n",
                )
                with self.assertRaisesRegex(ValueError, "unqualified pre-admission Service"):
                    self.check(name)

    def test_owned_type_gate_and_exemption_remain_qualified(self):
        transaction = self.plan["transaction"]
        global_gate = self.dropin(
            f"/etc/systemd/system/service.d/90-repart-{transaction}.conf",
            production._type_dropin(self.plan).decode(),
        )
        exemption = self.dropin(
            f"/etc/systemd/system/{self.unit}.d/90-repart-{transaction}.conf",
            production._type_dropin_exemption().decode(),
        )
        self.check(global_gate, exemption)

    def test_vendor_symlink_cannot_hide_a_site_command(self):
        site = self.dropin(
            "/etc/systemd/system/site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        vendor_dropin = self.root / "usr/lib/systemd/system/systemd-udevd.service.d/10-site.conf"
        vendor_dropin.parent.mkdir(parents=True)
        vendor_dropin.symlink_to(self.root / site.lstrip("/"))
        with self.assertRaisesRegex(ValueError, "vendor drop-in outside"):
            self.check("/usr/lib/systemd/system/systemd-udevd.service.d/10-site.conf")

    def test_unowned_vendor_fragment_is_refused(self):
        def reject(path, _cache):
            raise ValueError(f"vendor unit file is not owned by an installed package: {path}")

        with self.assertRaisesRegex(ValueError, "not owned by an installed package"):
            self.check(vendor_verifier=reject)
        self.assertEqual(self.vendor_checked, [self.fragment])

    def test_modified_vendor_dropin_is_refused(self):
        name = self.dropin(
            "/usr/lib/systemd/system/systemd-udevd.service.d/70-vendor.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        vendor_dropin = self.root / name.lstrip("/")

        def reject_modified(path, _cache):
            if path == vendor_dropin:
                raise ValueError(f"vendor unit file differs from its installed package: {path}")

        with self.assertRaisesRegex(ValueError, "differs from its installed package"):
            self.check(name, vendor_verifier=reject_modified)
        self.assertEqual(self.vendor_checked[:2], [self.fragment, vendor_dropin])

    def test_package_verified_stock_vendor_dropin_is_accepted(self):
        name = self.dropin(
            "/usr/lib/systemd/system/systemd-udevd.service.d/70-stock.conf",
            "[Service]\nProtectSystem=strict\nNoNewPrivileges=true\n",
        )
        vendor_dropin = self.root / name.lstrip("/")

        self.check(name)

        self.assertEqual(self.vendor_checked[:2], [self.fragment, vendor_dropin])

    def test_host_fedora_stock_systemd_fragment_passes_package_verification(self):
        if shutil.which("rpm") is None:
            self.skipTest("RPM package verification is unavailable")
        fragment = Path("/usr/lib/systemd/system/systemd-udevd.service")
        if not fragment.is_file():
            self.skipTest("Fedora stock systemd-udevd unit is unavailable")
        production._require_verified_vendor_file(fragment, {})

    def test_final_component_vendor_symlink_verifies_both_package_paths(self):
        target = self.root / "usr/lib/systemd/system/shared-vendor.conf"
        target.write_text("[Service]\nProtectSystem=strict\n")
        link = self.root / "usr/lib/systemd/system/systemd-udevd.service.d/60-shared.conf"
        link.parent.mkdir(parents=True)
        link.symlink_to(target)

        self.check("/usr/lib/systemd/system/systemd-udevd.service.d/60-shared.conf")

        self.assertEqual(self.vendor_checked[:3], [self.fragment, link, target])

    def test_unowned_vendor_symlink_cannot_launder_a_package_owned_target(self):
        target = self.root / "usr/lib/systemd/system/shared-vendor.conf"
        target.write_text("[Service]\nProtectSystem=strict\n")
        link = self.root / "usr/lib/systemd/system/systemd-udevd.service.d/60-shared.conf"
        link.parent.mkdir(parents=True)
        link.symlink_to(target)

        def reject_alias(path, _cache):
            if path == link:
                raise ValueError(f"vendor unit file is not owned by an installed package: {path}")

        with self.assertRaisesRegex(ValueError, "not owned by an installed package"):
            self.check(
                "/usr/lib/systemd/system/systemd-udevd.service.d/60-shared.conf",
                vendor_verifier=reject_alias,
            )
        self.assertEqual(self.vendor_checked, [self.fragment, link])

    def test_merged_usr_ancestor_symlink_keeps_lexical_package_path(self):
        (self.root / "lib").symlink_to("usr/lib", target_is_directory=True)
        self.properties["FragmentPath"] = f"/lib/systemd/system/{self.unit}"
        lexical = self.root / "lib/systemd/system" / self.unit

        self.check()

        self.assertFalse(lexical.is_symlink())
        self.assertEqual(lexical.resolve(), self.fragment)
        self.assertEqual(self.vendor_checked[0], lexical)

    def test_systemd_v239_ignores_inert_type_dropins_but_checks_per_unit_dropins(self):
        self.dropin(
            "/etc/systemd/system/service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        self.check(units=[], type_dropins=False, systemd_version=239)

        per_unit = self.dropin(
            "/etc/systemd/system/systemd-udevd.service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        with self.assertRaisesRegex(ValueError, "Service.ExecStartPost"):
            self.check(per_unit, type_dropins=False, systemd_version=239)

    def test_systemd_v244_checks_and_refuses_global_type_dropins(self):
        self.dropin(
            "/etc/systemd/system/service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )

        with self.assertRaisesRegex(ValueError, "Service.ExecStartPost"):
            self.check(units=[], type_dropins=True, systemd_version=244)

    def test_socket_triggered_exempt_service_is_checked_outside_graph(self):
        self.dropin(
            "/etc/systemd/system/systemd-journald.service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        with self.assertRaisesRegex(ValueError, "systemd-journald.service.*Service.ExecStartPost"):
            self.check(units=[])

    def test_dynamic_cryptsetup_instance_is_checked_outside_graph(self):
        self.dropin(
            "/etc/systemd/system/systemd-cryptsetup@secret.service.d/70-site.conf",
            "[Unit]\nOnFailure=site-writer.service\n",
        )
        with self.assertRaisesRegex(ValueError, "systemd-cryptsetup@secret.service.*Unit.OnFailure"):
            self.check(units=[])

    def test_dash_prefix_dropin_is_checked_outside_graph(self):
        self.dropin(
            "/etc/systemd/system/systemd-.service.d/70-site.conf",
            "[Service]\nExecStartPost=/usr/local/bin/site-writer\n",
        )
        with self.assertRaisesRegex(ValueError, "systemd-.service.*Service.ExecStartPost"):
            self.check(units=[])

    def test_site_dropin_symlink_is_refused(self):
        target = self.root / "site.conf"
        target.write_text("[Service]\nProtectSystem=strict\n")
        name = "/etc/systemd/system/systemd-udevd.service.d/70-site.conf"
        path = self.root / name.lstrip("/")
        path.parent.mkdir(parents=True)
        path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "site drop-in symlink"):
            self.check(name)

    def test_empty_writable_dropin_directories_are_refused(self):
        systemd = self.root / "etc/systemd/system"
        global_dropins = systemd / "service.d"
        global_dropins.mkdir(parents=True)
        global_dropins.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "global systemd service drop-ins are writable"):
            self.check(units=[])
        global_dropins.chmod(0o755)

        unit_dropins = systemd / "systemd-udevd.service.d"
        unit_dropins.mkdir()
        unit_dropins.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "writable or unowned site drop-in directory"):
            self.check(units=[])

    def test_dangling_global_dropin_directory_symlink_is_refused(self):
        systemd = self.root / "etc/systemd/system"
        systemd.mkdir(parents=True)
        (systemd / "service.d").symlink_to(self.root / "future-dropins")
        with self.assertRaisesRegex(ValueError, "not a regular directory"):
            self.check(units=[])

    def test_dangling_site_unit_directory_symlink_is_refused(self):
        systemd = self.root / "etc/systemd"
        systemd.mkdir(parents=True)
        (systemd / "system").symlink_to(self.root / "future-systemd")
        with self.assertRaisesRegex(ValueError, "not a regular directory"):
            self.check(units=[])


class VendorPackageVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-vendor-package-")
        self.root = Path(self.temporary.name)
        self.vendor_file = self.root / "usr/lib/systemd/system/test.service"
        self.vendor_file.parent.mkdir(parents=True)
        self.vendor_file.write_text("[Service]\nExecStart=/usr/bin/true\n")

    def tearDown(self):
        self.temporary.cleanup()

    def test_vendor_file_without_package_owner_is_refused(self):
        def no_owner(*arguments):
            raise subprocess.CalledProcessError(1, arguments)

        with mock.patch.object(production, "capture", side_effect=no_owner) as capture:
            with self.assertRaisesRegex(ValueError, "not owned by an installed package"):
                production._require_verified_vendor_file(self.vendor_file, {})

        self.assertEqual(capture.call_count, 2)
        self.assertEqual(capture.call_args_list[1],
                         mock.call("dpkg-query", "-S", str(self.vendor_file)))

    def test_rpm_verification_ignores_unrelated_drift_and_rejects_target_drift(self):
        package_name = "systemd-udev"
        package_nevra = "systemd-udev-262.1-1.fc45.x86_64"

        def rpm_owner(*arguments):
            self.assertEqual(
                arguments,
                ("rpm", "-qf", "--qf", "%{NAME}\\n%{NEVRA}\\n",
                 str(self.vendor_file)),
            )
            return f"{package_name}\n{package_nevra}\n"

        unrelated = mock.Mock(
            returncode=1,
            stdout="S.5....T. /usr/lib/systemd/system/unrelated.service\n",
        )
        target = mock.Mock(
            returncode=1,
            stdout=f"S.5....T. {self.vendor_file}\n",
        )

        with mock.patch.object(production, "capture", side_effect=rpm_owner), \
                mock.patch.object(production.subprocess, "run", return_value=unrelated):
            production._require_verified_vendor_file(self.vendor_file, {})

        with mock.patch.object(production, "capture", side_effect=rpm_owner), \
                mock.patch.object(production.subprocess, "run", return_value=target):
            with self.assertRaisesRegex(ValueError, "differs from its installed RPM package"):
                production._require_verified_vendor_file(self.vendor_file, {})

    def test_dpkg_verification_preserves_merged_usr_lexical_path(self):
        lexical = Path("/lib/systemd/system/systemd-udevd.service")
        if not Path("/lib").is_symlink() or not lexical.is_file():
            self.skipTest("merged-/usr stock systemd unit is unavailable")
        self.assertFalse(lexical.is_symlink())
        self.assertNotEqual(str(lexical), str(lexical.resolve()))

        checksums = self.root / "systemd-udev.md5sums"
        checksums.write_text(
            "0123456789abcdef0123456789abcdef "
            "lib/systemd/system/systemd-udevd.service\n",
            encoding="ascii",
        )

        def dpkg_metadata(*arguments):
            if arguments[0] == "rpm":
                raise subprocess.CalledProcessError(1, arguments)
            if arguments[:2] == ("dpkg-query", "-S"):
                self.assertEqual(arguments[2], str(lexical))
                return f"systemd-udev: {lexical}\n"
            if arguments[:2] == ("dpkg-query", "--control-path"):
                self.assertEqual(arguments[2:], ("systemd-udev", "md5sums"))
                return str(checksums)
            raise AssertionError(f"unexpected package query: {arguments!r}")

        verify_results = [
            mock.Mock(
                returncode=1,
                stdout="..5...... /usr/share/doc/other-package/copyright\n",
            ),
            mock.Mock(returncode=1, stdout=f"..5...... {lexical}\n"),
        ]
        verify = mock.Mock(side_effect=verify_results)
        with mock.patch.object(production, "_require_trusted_system_path"), \
                mock.patch.object(production, "capture", side_effect=dpkg_metadata) as capture, \
                mock.patch.object(production.subprocess, "run", verify):
            production._require_verified_vendor_file(lexical, {})
            with self.assertRaisesRegex(
                    ValueError, "differs from its installed Debian package"):
                production._require_verified_vendor_file(lexical, {})

        ownership_queries = [
            call for call in capture.call_args_list
            if call.args[:2] == ("dpkg-query", "-S")
        ]
        self.assertEqual(ownership_queries, [
            mock.call("dpkg-query", "-S", str(lexical)),
            mock.call("dpkg-query", "-S", str(lexical)),
        ])
        self.assertEqual(verify.call_count, 2)


class FuseModprobeQualificationTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan_fixture()
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-fuse-modprobe-")
        self.root = Path(self.temporary.name)
        self.mount_unit = Path("/usr/lib/systemd/system/sys-fs-fuse-connections.mount")
        self.service_unit = Path("/usr/lib/systemd/system/modprobe@.service")
        if not self.mount_unit.is_file() or not self.service_unit.is_file():
            self.skipTest("Fedora stock FUSE systemd units are unavailable")
        result = subprocess.run(
            ["systemd-path", "search-binaries-default"], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            self.skipTest("systemd default executable search path is unavailable")
        self.search_path = result.stdout.strip()
        self.executable = None
        for directory in self.search_path.split(os.pathsep):
            candidate = Path(directory) / "modprobe"
            if candidate.is_file() and os.access(str(candidate), os.X_OK):
                self.executable = candidate
                break
        if self.executable is None:
            self.skipTest("stock modprobe is unavailable in systemd's executable search path")
        self.mount_properties = {
            "FragmentPath": str(self.mount_unit),
            "Requires": production.FUSE_MODPROBE_SERVICE,
        }
        self.service_properties = {
            "FragmentPath": str(self.service_unit),
            "DropInPaths": "",
            "ExecStart": "{ path=modprobe ; argv[]=modprobe -abq fuse ; ignore_errors=yes }",
            "ExecStartPre": "[]",
            "ExecStartPost": "[]",
            "Environment": "",
            "EnvironmentFiles": "[]",
            "RootDirectory": "",
            "User": "",
            "Group": "",
            "PassEnvironment": "",
            "RootImage": "",
            "ExecCondition": "[]",
            "ExecSearchPath": "",
        }

    def tearDown(self):
        self.temporary.cleanup()

    def _run_check(self, *, mount_requires=None, service_changes=None,
                   manager_environment=None, modprobe_config="", modprobe_dry_run=""):
        mount = dict(self.mount_properties)
        service = dict(self.service_properties)
        if mount_requires is not None:
            mount["Requires"] = mount_requires
        if service_changes:
            service.update(service_changes)
        if manager_environment is None:
            manager_environment = "PATH=" + self.search_path

        def capture(*arguments):
            if arguments[:2] == ("systemctl", "show"):
                unit = arguments[-1]
                values = mount if unit == production.FUSE_CONTROL_MOUNT else service
                names = [argument.partition("=")[2]
                         for argument in arguments[2:-1]
                         if argument.startswith("--property=")]
                return "\n".join(f"{name}={values[name]}" for name in names)
            if arguments == ("systemctl", "show-environment"):
                return manager_environment
            if arguments == ("systemd-path", "search-binaries-default"):
                return self.search_path
            if arguments[0] == str(self.executable):
                if arguments[1:] == ("--showconfig",):
                    return modprobe_config
                if arguments[1:] == ("--dry-run", "--verbose", "--use-blacklist", "fuse"):
                    return modprobe_dry_run
            raise AssertionError("unexpected qualification command: " + repr(arguments))

        with mock.patch.object(production, "capture", side_effect=capture):
            with mock.patch.dict(os.environ):
                os.environ.pop("MODPROBE_OPTIONS", None)
                return production._fuse_modprobe_boot_required(262, self.plan)

    def test_stock_fuse_mount_and_module_loader_are_qualified(self):
        self.assertTrue(self._run_check())

    def test_absent_fuse_mount_dependency_needs_no_loader_exception(self):
        self.assertFalse(self._run_check(mount_requires=""))

    def test_multiple_execstart_commands_are_rejected(self):
        multiple = self.service_properties["ExecStart"] + "; { path=modprobe ; argv[]=modprobe -abq fuse }"
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self._run_check(service_changes={"ExecStart": multiple})

    def test_prestart_hooks_and_passed_manager_environment_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "ExecStartPre"):
            self._run_check(service_changes={"ExecStartPre": "{ path=/usr/bin/true }"})
        with self.assertRaisesRegex(ValueError, "PassEnvironment"):
            self._run_check(service_changes={"PassEnvironment": "MODPROBE_OPTIONS"})

    def test_manager_modprobe_options_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "MODPROBE_OPTIONS"):
            self._run_check(manager_environment="MODPROBE_OPTIONS=--config=/tmp/modprobe.conf")

    def test_install_directive_for_fuse_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "install command for fuse"):
            self._run_check(modprobe_config="install fuse /usr/bin/false\n",
                            modprobe_dry_run="install fuse /usr/bin/false\n")

    def test_non_system_modprobe_path_is_rejected(self):
        executable = self.root / "modprobe"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        command = str(executable)
        custom = "{ path=" + command + " ; argv[]=" + command + " -abq fuse ; ignore_errors=yes }"
        with self.assertRaisesRegex(ValueError, "trusted native"):
            self._run_check(service_changes={"ExecStart": custom})


@unittest.skipUnless(os.geteuid() == 0 and Path("/run/systemd/system").is_dir()
                     and os.environ.get("REPART_TEST_LIVE_SYSTEMD") == "1",
                     "opt-in live systemd test requires disposable VM or namespace")
class LiveTypeDropInTests(unittest.TestCase):
    def setUp(self):
        output = subprocess.check_output(
            ["systemd-analyze", "--version"], text=True, stderr=subprocess.STDOUT)
        match = re.search(r"^systemd\s+([0-9]+)", output, re.MULTILINE)
        if not match or int(match[1]) < production.TYPE_DROPIN_SYSTEMD_VERSION:
            self.skipTest("systemd type drop-ins require systemd v244 or newer")
        try:
            init = Path("/proc/1/comm").read_text().strip()
        except OSError:
            init = None
        if init != "systemd":
            self.skipTest("live systemd manager is not PID 1")
        virtualization = subprocess.run(
            ["systemd-detect-virt", "--vm"], capture_output=True, text=True, check=False)
        if virtualization.returncode != 0 or virtualization.stdout.strip() not in {"kvm", "qemu"}:
            self.skipTest("live systemd unit tests are limited to disposable QEMU/KVM guests")

        self.transaction = uuid4().hex
        self.directory = Path(f"/run/repart-type-dropin-{self.transaction}")
        self.marker = self.directory / "admitted"
        self.service_gate = Path("/run/systemd/system/service.d") / f"90-repart-{self.transaction}.conf"
        self.scope_gate = Path("/run/systemd/system/scope.d") / f"90-repart-{self.transaction}.conf"
        self.admission_dropin = (
            Path("/run/systemd/system") / f"repart-admission-{self.transaction}.service.d"
            / f"90-repart-{self.transaction}.conf"
        )
        directories = {path.parent for path in (self.service_gate, self.scope_gate, self.admission_dropin)}
        self.preexisting_directories = {path for path in directories if path.exists()}
        for path in (self.service_gate, self.scope_gate, self.admission_dropin):
            path.parent.mkdir(parents=True, exist_ok=True)
            self.assertFalse(path.exists(), f"unexpected live unit drop-in already exists: {path}")
        self.directory.mkdir(mode=0o700)
        gate = (
            "[Unit]\n"
            f"After=repart-admission-{self.transaction}.service\n"
            f"Requisite=repart-admission-{self.transaction}.service\n"
            f"AssertPathExists={self.marker}\n"
        ).encode()
        self.service_gate.write_bytes(gate)
        self.scope_gate.write_bytes(gate)
        self.admission_dropin.write_bytes(production._type_dropin_exemption())
        self._manager("daemon-reload")

    def tearDown(self):
        admission = f"repart-admission-{self.transaction}.service"
        for unit in (admission,):
            subprocess.run(["systemctl", "stop", unit], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)
        for path in (self.service_gate, self.scope_gate, self.admission_dropin):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        for directory in {path.parent for path in (self.service_gate, self.scope_gate, self.admission_dropin)}:
            if directory not in self.preexisting_directories:
                with contextlib.suppress(OSError):
                    directory.rmdir()
        import shutil
        shutil.rmtree(self.directory, ignore_errors=True)
        subprocess.run(["systemctl", "daemon-reload"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)

    @staticmethod
    def _manager(*arguments):
        subprocess.run(["systemctl", *arguments], check=True, capture_output=True, text=True)

    def _wait_for(self, path):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if path.exists():
                return
            time.sleep(0.05)
        self.fail(f"unit did not create its admitted marker: {path}")

    def test_transient_service_queued_before_admission_waits_for_marker(self):
        admission = f"repart-admission-{self.transaction}.service"
        workload = f"repart-udev-queued-{self.transaction}.service"
        wait_for_marker = (
            "/usr/bin/bash", "-c",
            f"while test ! -e {self.marker}; do /usr/bin/sleep 0.05; done",
        )
        subprocess.run([
            "systemd-run", "--quiet", "--no-block", f"--unit={admission}",
            "--property=RemainAfterExit=yes", *wait_for_marker,
        ], check=True)
        workload_started = self.directory / "workload-started"
        subprocess.run([
            "systemd-run", "--quiet", "--no-block", f"--unit={workload}",
            "/usr/bin/touch", str(workload_started),
        ], check=True)
        time.sleep(0.25)
        self.assertFalse(workload_started.exists())

        self.marker.touch()
        self._wait_for(workload_started)
        subprocess.run(["systemctl", "stop", admission, workload], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)

    def test_transient_scope_is_rejected_before_admission_and_runs_after(self):
        admission = f"repart-admission-{self.transaction}.service"
        wait_for_marker = (
            "/usr/bin/bash", "-c",
            f"while test ! -e {self.marker}; do /usr/bin/sleep 0.05; done",
        )
        subprocess.run([
            "systemd-run", "--quiet", "--no-block", f"--unit={admission}",
            "--property=RemainAfterExit=yes", *wait_for_marker,
        ], check=True)
        blocked = self.directory / "scope-before-admission"
        result = subprocess.run([
            "systemd-run", "--quiet", "--scope",
            f"--unit=repart-udev-scope-before-{self.transaction}.scope",
            "/usr/bin/touch", str(blocked),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(blocked.exists())

        self.marker.touch()
        admitted = self.directory / "scope-after-admission"
        subprocess.run([
            "systemd-run", "--quiet", "--scope",
            f"--unit=repart-udev-scope-after-{self.transaction}.scope",
            "/usr/bin/touch", str(admitted),
        ], check=True)
        self.assertTrue(admitted.exists())
        subprocess.run(["systemctl", "stop", admission], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
