import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import production
from test_production import plan_fixture


AL2_UNIT = b"""[Unit]
Description=Configure read-only root support
DefaultDependencies=no
Conflicts=shutdown.target
Before=shutdown.target emergency.service emergency.target systemd-tmpfiles-setup.service local-fs.target systemd-random-seed.service
After=systemd-remount-fs.service

[Service]
ExecStart=/usr/lib/systemd/rhel-readonly
Type=oneshot
TimeoutSec=0
RemainAfterExit=yes

[Install]
WantedBy=local-fs.target
"""
AL2_HELPER = b"#!/bin/bash\n# Test fixture for the pinned initscripts helper.\n"
AL2_FUNCTIONS = b"#!/bin/bash\n# Test fixture for the pinned initscripts functions.\n"
AL2_CONFIG = b"READONLY=no\nTEMPORARY_STATE=no\n"
AL2_LANG = b"# Stock locale helper fixture.\n"
AL2_INIT = b"BOOTUP=color\nRES_COL=60\n"
AL2_CONSOLETYPE = b"stock consoletype fixture\n"
AL2_FILES = {
    "usr/lib/systemd/system/rhel-readonly.service": AL2_UNIT,
    "usr/lib/systemd/rhel-readonly": AL2_HELPER,
    "etc/init.d/functions": AL2_FUNCTIONS,
    "etc/sysconfig/readonly-root": AL2_CONFIG,
    "etc/profile.d/lang.sh": AL2_LANG,
    "etc/sysconfig/init": AL2_INIT,
    "sbin/consoletype": AL2_CONSOLETYPE,
}


class AmazonLinux2ReadOnlyInfrastructureTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-al2-readonly-")
        self.root = Path(self.temporary.name)
        for relative, data in AL2_FILES.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        command_line = self.root / "proc/cmdline"
        command_line.parent.mkdir(parents=True, exist_ok=True)
        command_line.write_text("BOOT_IMAGE=/vmlinuz root=UUID=test ro\n")
        locale = self.root / "etc/locale.conf"
        locale.write_text("# Created by cloud-init at fixture time\nLANG=en_US.UTF-8\n")
        systemd_locale = self.root / "etc/sysconfig/i18n"
        systemd_locale.write_text('LANG="en_US.UTF-8"\n')
        self.hashes = {
            relative: hashlib.sha256(data).hexdigest()
            for relative, data in AL2_FILES.items()
        }
        self.stock_hashes = dict(production.AL2_READONLY_FILE_HASHES)
        self.stock_file_owner = production.AL2_READONLY_FILE_OWNER
        self.hash_patch = mock.patch.object(production, "AL2_READONLY_FILE_HASHES", self.hashes)
        self.hash_patch.start()
        self.owner_patch = mock.patch.object(production, "AL2_READONLY_FILE_OWNER", os.geteuid())
        self.owner_patch.start()
        self.plan = plan_fixture()

    def tearDown(self):
        self.owner_patch.stop()
        self.hash_patch.stop()
        self.temporary.cleanup()

    def test_live_fingerprint_is_the_verified_amazon_linux_2_build(self):
        self.assertEqual(self.stock_hashes, {
            "usr/lib/systemd/system/rhel-readonly.service":
                "557f893b858aef57fdac6eecd1afe42bbc4e2891f8312a55f15c59e8260d4e17",
            "usr/lib/systemd/rhel-readonly":
                "e2bf4e1540748a3ec8ec6a28ddfd9925aa44b330a451110bf75ae902e1aca361",
            "etc/init.d/functions":
                "c0d0cf8fb3ee8cf15d356e39ce648e4ccac8db3bff1f04d7fbc37c26d2b6af78",
            "etc/sysconfig/readonly-root":
                "d6e6a3dcca7e2ac24036cf156cfc51f474f23167a8de6a7c363684f1bdd151dd",
            "etc/profile.d/lang.sh":
                "8fe9598bbd0dbefa312815ee87d13aa418f41c61b1ba3f4674d52d41dd38f083",
            "etc/sysconfig/init":
                "a92cd720304005e6c6e3173f2d6d521acbe0ac86c0c7fc5e1b92eaae11b036ec",
            "sbin/consoletype":
                "38208229fe57c48c640c243483af2b8384d3635cc8862d5e4c34269929c7ae2c",
        })
        self.assertEqual(self.stock_file_owner, 0)

    def test_verified_inert_service_is_allowed_without_a_per_unit_gate(self):
        service = production.AL2_READONLY_SERVICE
        production._check_admission_graph(self.plan, self.plan["transaction"], [service], root=self.root)

        with mock.patch.object(production, "capture", side_effect=(
                f"{service} enabled", f"Names={service}")):
            discovered, admitted = production._discover_service_fence(
                self.plan, include_admission_services=True, root=self.root)

        self.assertNotIn(service, discovered)
        self.assertIn(service, admitted)

    def test_readonly_kernel_option_prevents_the_infrastructure_exception(self):
        (self.root / "proc/cmdline").write_text("BOOT_IMAGE=/vmlinuz root=UUID=test readonlyroot\n")

        with self.assertRaisesRegex(ValueError, "read-only-root behavior"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_noreadonlyroot_switch_keeps_the_script_inert(self):
        (self.root / "proc/cmdline").write_text("BOOT_IMAGE=/vmlinuz root=UUID=test noreadonlyroot\n")

        production._check_admission_graph(
            self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_locale_data_with_shell_code_refuses_the_exception(self):
        (self.root / "etc/locale.conf").write_text("LANG=$(touch /tmp/repart-unsafe)\n")

        with self.assertRaisesRegex(ValueError, "unsupported locale setting"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_home_i18n_shell_file_refuses_the_exception(self):
        path = self.root / "root/.i18n"
        path.parent.mkdir(parents=True)
        path.write_text("LANG=unsafe\n")

        with self.assertRaisesRegex(ValueError, "unverified shell file"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_changed_configuration_is_not_trusted_or_allowlisted(self):
        (self.root / "etc/sysconfig/readonly-root").write_text(
            "READONLY=yes\nTEMPORARY_STATE=no\n")
        service = production.AL2_READONLY_SERVICE
        with mock.patch.object(production, "capture", side_effect=(
                f"{service} enabled", f"Names=repart-admission-{self.plan['transaction']}.service")):
            discovered = production._discover_service_fence(self.plan, root=self.root)

        self.assertIn(service, discovered)
        with self.assertRaisesRegex(ValueError, "verified AL2 stock file"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [service], root=self.root)

    def test_systemd_dropins_refuse_the_exception(self):
        dropin = self.root / "etc/systemd/system/rhel-readonly.service.d/override.conf"
        dropin.parent.mkdir(parents=True)
        dropin.write_text("[Service]\nExecStart=/usr/local/bin/custom-readonly\n")

        with self.assertRaisesRegex(ValueError, "unqualified systemd drop-in"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_systemd_unit_override_refuses_the_exception(self):
        override = self.root / "etc/systemd/system/rhel-readonly.service"
        override.parent.mkdir(parents=True)
        override.write_text("[Service]\nExecStart=/usr/local/bin/custom-readonly\n")

        with self.assertRaisesRegex(ValueError, "unqualified unit override"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_group_or_world_writable_dependencies_refuse_the_exception(self):
        dependency = self.root / "etc/init.d/functions"
        dependency.chmod(0o666)

        with self.assertRaisesRegex(ValueError, "root-owned or is group/world writable"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    @unittest.skipUnless(os.geteuid() == 0, "changing fixture file ownership requires root")
    def test_non_root_owned_dependency_refuses_the_exception(self):
        dependency = self.root / "etc/init.d/functions"
        os.chown(dependency, 65534, 65534)

        with self.assertRaisesRegex(ValueError, "not root-owned"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_etc_init_d_symlink_to_rc_d_remains_supported(self):
        source = self.root / "etc/init.d/functions"
        target = self.root / "etc/rc.d/init.d/functions"
        target.parent.mkdir(parents=True)
        source.rename(target)
        source.parent.rmdir()
        source.parent.symlink_to("rc.d/init.d", target_is_directory=True)

        production._check_admission_graph(
            self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)

    def test_live_systemd_environment_is_narrow_and_unit_has_no_overrides(self):
        properties = "\n".join((
            "FragmentPath=" + production.AL2_READONLY_FRAGMENT,
            "DropInPaths=", "Environment=", "EnvironmentFiles=", "WorkingDirectory=",
            "RootDirectory=", "User=", "Group=",
        ))
        with mock.patch.object(production, "capture", side_effect=(
                properties, "LANG=en_US.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin")):
            production._verify_al2_readonly_systemd_context()

        with mock.patch.object(production, "capture", side_effect=(
                properties, "LANG=en_US.UTF-8\nBASH_ENV=/tmp/injected\nPATH=/usr/bin")):
            with self.assertRaisesRegex(ValueError, "unsupported environment.*BASH_ENV"):
                production._verify_al2_readonly_systemd_context()

    def test_no_rhel_prefix_allowlist_and_declared_workload_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unapproved unit"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], ["rhel-custom.service"], root=self.root)

        self.plan["production"]["units"].append(production.AL2_READONLY_SERVICE)
        with self.assertRaisesRegex(ValueError, "cannot be fenced as a workload"):
            production._check_admission_graph(
                self.plan, self.plan["transaction"], [production.AL2_READONLY_SERVICE], root=self.root)


class AmazonLinux2DefaultAliasTests(unittest.TestCase):
    def test_readahead_jobs_only_leave_the_early_graph_with_loaded_fences(self):
        plan = plan_fixture()
        transaction = plan["transaction"]
        target = f"repart-admission-{transaction}.target"
        admission = f"repart-admission-{transaction}.service"
        timer = production.READAHEAD_TIMER
        active = sorted(production.READAHEAD_SERVICES - {"systemd-readahead-done.service"})
        before = ["local-fs.target", "systemd-remount-fs.service", "systemd-udevd.service",
                  "systemd-udev-trigger.service", admission]
        graph = [*before, *active, timer]
        timer_after = target
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = production._unit_paths(plan, root, production.READAHEAD_SERVICES)
            for service in production.READAHEAD_SERVICES:
                dropin = paths["dropins"][service]
                dropin.parent.mkdir(parents=True)
                dropin.write_bytes(production._dropin(plan))

            def capture(*arguments):
                if arguments[1] == "list-dependencies":
                    return "\n".join(graph)
                service = arguments[-1]
                if service == timer:
                    return f"After={timer_after}\nUnit=systemd-readahead-done.service\n"
                return (f"After={admission}\nRequisite={admission}\n"
                        f"DropInPaths={paths['dropins'][service]}\n")

            with mock.patch.object(production, "capture", side_effect=capture):
                self.assertEqual(production._admission_graph(plan, "default.target", root=root), sorted(before))
                with self.assertRaisesRegex(ValueError, "unapproved unit before admission: systemd-readahead"):
                    production._admission_graph(plan, target, root=root)
                graph.append("unexpected.service")
                with self.assertRaisesRegex(ValueError, "unapproved unit before admission: unexpected.service"):
                    production._admission_graph(plan, "default.target", root=root)
                graph.pop()
                timer_after = "sysinit.target"
                with self.assertRaisesRegex(ValueError, "read-ahead timer is not ordered"):
                    production._admission_graph(plan, "default.target", root=root)
                timer_after = target
                paths["dropins"]["systemd-readahead-done.service"].unlink()
                with self.assertRaisesRegex(ValueError, "done.service without its production admission fence"):
                    production._admission_graph(plan, "default.target", root=root)


if __name__ == "__main__":
    unittest.main()
