import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import production
from repart import digest, json_bytes
from test_production import plan_fixture


class ProductionUdevRulesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-udev-rules-")
        self.root = Path(self.temporary.name)
        self.outside = tempfile.TemporaryDirectory(prefix="repart-udev-executable-outside-")
        self.plan = plan_fixture()
        default_directory = self.root / "etc/systemd/system"
        default_directory.mkdir(parents=True)
        vendor_target = self.root / "usr/lib/systemd/system/multi-user.target"
        vendor_target.parent.mkdir(parents=True)
        vendor_target.write_text("[Unit]\nDescription=Multi-user\n")
        (default_directory / "default.target").symlink_to(
            "../../../usr/lib/systemd/system/multi-user.target")

    def tearDown(self):
        self.temporary.cleanup()
        self.outside.cleanup()

    def rules(self, directory="etc/udev/rules.d"):
        result = self.root / directory
        result.mkdir(parents=True, exist_ok=True)
        return result

    def executable(self, path, contents=b"fixture executable"):
        result = self.root / path.lstrip("/")
        result.parent.mkdir(parents=True, exist_ok=True)
        result.write_bytes(contents)
        result.chmod(0o755)
        return result

    def stock_legacy_udev_systemd(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rules.joinpath("99-systemd.rules").write_text(
            'SUBSYSTEM=="bluetooth", ENV{SYSTEMD_WANTS}="bluetooth.target"\n'
            'ENV{SYSTEMD_WANTS}="smartcard.target"\n'
            'ENV{SYSTEMD_WANTS}="sound.target"\n'
            'ENV{SYSTEMD_WANTS}="printer.target"\n'
            'ENV{SYSTEMD_WANTS}="systemd-rfkill.socket"\n'
            'ENV{SYSTEMD_WANTS}="sys-fs-fuse-connections.mount"\n'
            'ENV{SYSTEMD_WANTS}="sys-kernel-config.mount"\n'
        )
        units = (
            *production.STOCK_SYSTEMD_PASSIVE_TARGET_WANTS,
            production.STOCK_SYSTEMD_RFKILL_SOCKET,
            *production.STOCK_SYSTEMD_PSEUDO_MOUNT_WANTS,
            production.STOCK_SYSTEMD_RFKILL_SERVICE,
        )
        vendor = self.root / "usr/lib/systemd/system"
        vendor.mkdir(parents=True, exist_ok=True)
        root_requirements = "system.slice -.mount"
        unit_roots = {"system.slice", "-.mount", "-.slice"}
        device = production.STOCK_SYSTEMD_RFKILL_DEVICE
        properties = {}
        children = {}
        for unit in units:
            (vendor / unit).write_text("[Unit]\nDescription=Stock fixture\n")
            properties[unit] = {
                "FragmentPath": f"/usr/lib/systemd/system/{unit}",
                "DropInPaths": "",
                "LoadState": "loaded",
                "Requires": "",
                "Wants": "",
                "Requisite": "",
                "BindsTo": "",
                "PartOf": "",
                "Before": "",
                "After": "",
                "Conflicts": "",
                "Listen": "",
                "Triggers": "",
                "Accept": "",
                "ExecStartPre": "",
                "ExecStartPost": "",
                "ExecStopPre": "",
                "ExecStopPost": "",
                "OnFailure": "",
            }
            children[unit] = set()

        properties[production.STOCK_SYSTEMD_RFKILL_SOCKET].update({
            "Requires": root_requirements,
            "BindsTo": device,
            "Before": "shutdown.target systemd-rfkill.service",
            "After": f"-.mount system.slice {device}",
            "Conflicts": "shutdown.target",
            "Listen": "/dev/rfkill (Special)",
            "Triggers": production.STOCK_SYSTEMD_RFKILL_SERVICE,
            "Accept": "no",
        })
        children[production.STOCK_SYSTEMD_RFKILL_SOCKET] = unit_roots | {device}
        service = properties[production.STOCK_SYSTEMD_RFKILL_SERVICE]
        service.update({
            "Requires": root_requirements,
            "BindsTo": device,
            "Before": "shutdown.target",
            "After": (f"system.slice systemd-journald.socket systemd-remount-fs.service "
                      f"-.mount {device} {production.STOCK_SYSTEMD_RFKILL_SOCKET}"),
            "Conflicts": "shutdown.target",
            "Type": "notify",
            "TriggeredBy": production.STOCK_SYSTEMD_RFKILL_SOCKET,
        })
        children[production.STOCK_SYSTEMD_RFKILL_SERVICE] = (
            unit_roots | {device, production.STOCK_SYSTEMD_RFKILL_SOCKET})
        for unit, (what, where, fs_type) in production.STOCK_SYSTEMD_PSEUDO_MOUNT_WANTS.items():
            properties[unit].update({
                "Requires": root_requirements,
                "Before": "sysinit.target",
                "After": "systemd-journald.socket system.slice -.mount systemd-modules-load.service",
                "What": what,
                "Where": where,
                "Type": fs_type,
            })
            children[unit] = unit_roots
        return properties, children

    def legacy_capture(self, properties, children):
        def capture(*arguments):
            if arguments[1] == "show":
                unit = arguments[-1]
                if unit not in properties:
                    return "FragmentPath=\nDropInPaths=\nLoadState=not-found"
                names = [argument.partition("=")[2]
                         for argument in arguments if argument.startswith("--property=")]
                return "\n".join(f"{name}={properties[unit].get(name, '')}" for name in names)
            if arguments[1] == "list-dependencies":
                unit = arguments[-1]
                return "\n".join([unit, *sorted(children[unit])])
            raise AssertionError(arguments)
        return capture

    def legacy_stock_check(self, properties, children, services=None,
                           *, allow_missing_admission_service=False):
        if services is None:
            services = {production.STOCK_SYSTEMD_RFKILL_SERVICE}
        real_lstat = Path.lstat

        def root_owned_lstat(path):
            metadata = real_lstat(path)
            try:
                path.relative_to(self.root)
            except ValueError:
                return metadata
            return SimpleNamespace(st_uid=0, st_mode=metadata.st_mode)

        with mock.patch.object(Path, "lstat", new=root_owned_lstat):
            with mock.patch.object(production, "capture",
                                   side_effect=self.legacy_capture(properties, children)):
                return production._require_supported_udev_rules(
                    self.root, systemd_version=239, fenced_services=services, plan=self.plan,
                    allow_missing_admission_service=allow_missing_admission_service)

    def test_custom_program_actions_are_reported_with_source_line(self):
        rules = self.rules()
        (rules / "80-custom.rules").write_text(
            '# PROGRAM=="/ignored"\n'
            'ACTION=="add", \\\n'
            '  IMPORT{program}="/usr/local/libexec/import-device"\n'
            'ACTION=="change", PROGRAM=="/usr/local/libexec/probe"\n'
            'ACTION=="remove", RUN+="/usr/local/libexec/cleanup"\n'
            'ACTION=="move", RUN{program}:="/usr/local/libexec/move"\n'
            'ACTION=="bind", RUN{builtin}+="kmod load"\n'
        )

        digest, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertRegex(digest, r"^[a-f0-9]{64}$")
        self.assertEqual(wants, [])
        self.assertEqual(findings, [
            ("/etc/udev/rules.d/80-custom.rules", 2, "IMPORT{program}",
             'IMPORT{program}="/usr/local/libexec/import-device"', True),
            ("/etc/udev/rules.d/80-custom.rules", 4, "PROGRAM",
             'PROGRAM=="/usr/local/libexec/probe"', True),
            ("/etc/udev/rules.d/80-custom.rules", 5, "RUN",
             'RUN+="/usr/local/libexec/cleanup"', True),
            ("/etc/udev/rules.d/80-custom.rules", 6, "RUN{program}",
             'RUN{program}:="/usr/local/libexec/move"', True),
        ])

        with self.assertRaisesRegex(
                ValueError,
                r"/etc/udev/rules\.d/80-custom\.rules:2 executes IMPORT\{program\} directly"):
            production.require_supported_udev_rules(self.root)

    def test_builtin_actions_and_comments_remain_allowed(self):
        rules = self.rules()
        (rules / "80-builtins.rules").write_text(
            '# ACTION=="add", RUN+="/tmp/ignored"\n'
            'ACTION=="add", RUN{builtin}+="usb_id", IMPORT{builtin}="path_id" '
            '# RUN+="/tmp/also-ignored"\n'
        )

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [])
        self.assertEqual(wants, [])
        self.assertEqual(production.require_supported_udev_rules(self.root),
                         production._udev_rule_inventory(self.root)[0])

    def test_vendor_probe_run_action_is_refused_before_installing_fence(self):
        rules = self.rules("usr/lib/udev/rules.d")
        (rules / "99-reparture-vendor-direct-probe.rules").write_text(
            'ACTION=="add", SUBSYSTEM=="block", '
            'RUN+="/usr/lib/udev/reparture-vendor-direct-probe"\n')
        default = self.root / "etc/systemd/system/default.target"
        original = default.readlink()

        with self.assertRaisesRegex(
                ValueError,
                r"vendor udev rule /usr/lib/udev/rules\.d/99-reparture-vendor-direct-probe\.rules:1 "
                r"executes RUN directly.*not been qualified"):
            production.install(self.plan, root=self.root, command=lambda *args: self.fail(args))

        self.assertFalse((self.root / "etc/repart" / self.plan["transaction"]).exists())
        self.assertEqual(default.readlink(), original)

    def test_stock_fedora_device_mapper_actions_require_exact_package_and_values(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "10-dm.rules"
        self.executable("/usr/bin/dmsetup")
        rule.write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n'
            'IMPORT{program}="/usr/bin/dmsetup info -j %M -m %m -c --nameprefixes --noheadings --rows -o name,uuid,suspended"\n'
            'IMPORT{program}="/usr/bin/dmsetup info -j %M -m %m -c --nameprefixes --noheadings --rows -o suspended"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper")) as verify:
            rules_digest = production.require_supported_udev_rules(self.root)

        self.assertRegex(rules_digest, r"^[a-f0-9]{64}$")
        self.assertEqual(verify.call_count, 4)

        rule.write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n'
            'IMPORT{program}="/usr/bin/dmsetup info --unsafe $devnode"\n')
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper")):
            with self.assertRaisesRegex(ValueError, r"10-dm\.rules:2 executes IMPORT\{program\}.*not been qualified"):
                production.require_supported_udev_rules(self.root)

    def test_stock_fedora_kpartx_rule_uses_qualified_executable(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "66-kpartx.rules"
        self.executable("/usr/sbin/kpartx")
        rule.write_text('RUN+="/usr/sbin/kpartx -un /dev/$name"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "kpartx")):
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")

        rule.write_text('RUN+="/usr/sbin/kpartx --run-unqualified"\n')
        with self.assertRaisesRegex(ValueError, r"66-kpartx\.rules:1 executes RUN.*not been qualified"):
            production.require_supported_udev_rules(self.root)

    def test_modified_executable_is_refused_even_when_its_rule_is_stock(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rules.joinpath("10-dm.rules").write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n')
        executable = self.executable("/usr/bin/dmsetup")

        def verify(path, cache):
            if Path(path) == executable:
                raise ValueError("vendor file differs from its installed RPM package")
            return "rpm", "device-mapper"

        with mock.patch.object(production, "_require_verified_vendor_file", side_effect=verify):
            with self.assertRaisesRegex(
                    ValueError, r"cannot verify executable .*/usr/bin/dmsetup used by vendor udev action"):
                production.require_supported_udev_rules(self.root)

    def test_executable_content_is_bound_to_the_udev_digest(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rules.joinpath("10-dm.rules").write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n')
        executable = self.executable("/usr/bin/dmsetup", b"package generation one")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper")):
            first = production.require_supported_udev_rules(self.root)
            executable.write_bytes(b"package generation two")
            second = production.require_supported_udev_rules(self.root)

        self.assertNotEqual(first, second)

    def test_executable_path_may_not_escape_the_production_root(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rules.joinpath("10-dm.rules").write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n')
        executable = self.root / "usr/bin/dmsetup"
        executable.parent.mkdir(parents=True)
        external = Path(self.outside.name) / "dmsetup"
        external.write_bytes(b"executable outside the production root")
        external.chmod(0o755)
        executable.symlink_to(external)

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper")):
            with self.assertRaisesRegex(ValueError, "udev executable escapes the production root"):
                production.require_supported_udev_rules(self.root)

    def test_shell_action_verifies_its_fixed_helper_executables(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "61-scsi-sg3_id.rules"
        action = next(value for (path, value) in production.STOCK_UDEV_DIRECT_ACTIONS
                      if path == "/usr/lib/udev/rules.d/61-scsi-sg3_id.rules"
                      and "ID_WWN_WITH_EXTENSION" in value)
        rule.write_text(action + "\n")
        shell = self.executable("/bin/sh")
        sed = self.executable("/bin/sed")
        verified = []

        def verify(path, cache):
            verified.append(Path(path))
            return "rpm", "sg3_utils"

        with mock.patch.object(production, "_require_verified_vendor_file", side_effect=verify):
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")

        self.assertIn(shell, verified)
        self.assertIn(sed, verified)
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                side_effect=lambda path, cache: (
                    (_ for _ in ()).throw(ValueError("changed executable"))
                    if Path(path) == sed else ("rpm", "sg3_utils"))):
            with self.assertRaisesRegex(
                    ValueError, r"cannot verify executable .*/bin/sed used by vendor udev action"):
                production.require_supported_udev_rules(self.root)

    def test_networkmanager_optional_ethtool_absence_is_pinned_and_rechecked(self):
        rule_path, action = next(
            (path, action) for path, action in production.OPTIONAL_ABSENT_UDEV_EXECUTABLES)
        rule = self.rules("usr/lib/udev/rules.d") / Path(rule_path).name
        rule.write_text(action + "\n")
        self.executable("/bin/sh")
        self.executable("/usr/bin/sed")
        self.executable("/usr/bin/ethtool")
        (self.root / "usr/sbin").mkdir(parents=True)
        digest_inputs = []
        real_digest = production.digest

        def record_digest(data):
            try:
                digest_inputs.append(json.loads(data))
            except (TypeError, ValueError):
                pass
            return real_digest(data)

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "NetworkManager")):
            with mock.patch.object(production, "digest", side_effect=record_digest):
                absent_digest = production.require_supported_udev_rules(self.root)
            ethtool = self.executable("/usr/sbin/ethtool")
            present_digest = production.require_supported_udev_rules(self.root)

        self.assertNotEqual(absent_digest, present_digest)
        self.assertTrue(ethtool.exists())
        absent_identity = {
            "path": "/usr/sbin/ethtool",
            "state": "absent",
            "reason": production.OPTIONAL_ABSENT_UDEV_EXECUTABLES[(rule_path, action)][
                "/usr/sbin/ethtool"],
        }
        self.assertTrue(any(
            executable == absent_identity
            for digest_input in digest_inputs
            if isinstance(digest_input, dict)
            for action_record in digest_input.get("executable_identities", [])
            for executable in action_record["executables"]
        ))

    def test_missing_required_absolute_udev_executable_is_refused(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rules.joinpath("10-dm.rules").write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n')
        (self.root / "usr/bin").mkdir(parents=True)

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"cannot resolve executable /usr/bin/dmsetup used by vendor udev action.*"
                    r"required udev executable is missing"):
                production.require_supported_udev_rules(self.root)

    def test_kexec_shell_action_includes_each_external_command(self):
        action = next(
            action for path, action in production.STOCK_UDEV_DIRECT_ACTIONS
            if path == "/usr/lib/udev/rules.d/98-kexec.rules")

        self.assertEqual(
            production._udev_shell_action_commands(action),
            ["/usr/bin/systemctl", "/usr/bin/systemd-run"],
        )

    def test_bare_udev_program_resolves_only_from_udev_libexec(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "56-dm-parts.rules"
        rule.write_text('IMPORT{program}=="kpartx_id %M %m $env{DM_UUID}"\n')
        helper = self.executable("/usr/lib/udev/kpartx_id")
        self.executable("/usr/bin/kpartx_id")
        verified = []

        def verify(path, cache):
            verified.append(Path(path))
            return "rpm", "kpartx"

        with mock.patch.object(production, "_require_verified_vendor_file", side_effect=verify):
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")
        self.assertIn(helper, verified)

        helper.unlink()
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "kpartx")):
            with self.assertRaisesRegex(ValueError, "cannot resolve qualified udev helper 'kpartx_id'"):
                production.require_supported_udev_rules(self.root)

    def test_nested_shell_bare_commands_use_verified_shell_default_path(self):
        rules = self.rules("usr/lib/udev/rules.d")
        action = next(value for (path, value) in production.STOCK_UDEV_DIRECT_ACTIONS
                      if path == "/usr/lib/udev/rules.d/60-mdevctl.rules")
        rules.joinpath("60-mdevctl.rules").write_text(action + "\n")
        self.executable("/bin/sh")
        self.executable("/usr/sbin/mdevctl")
        logger = self.executable("/usr/bin/logger")
        verified = []

        def verify(path, cache):
            verified.append(Path(path))
            return "rpm", "mdevctl"

        with mock.patch.object(production, "_require_verified_vendor_file", side_effect=verify):
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")
        self.assertIn(logger, verified)

    def test_shell_path_assignment_is_rejected_before_executable_resolution(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        custom = self.rules()
        action = next(value for (path, value) in production.STOCK_UDEV_DIRECT_ACTIONS
                      if path == "/usr/lib/udev/rules.d/60-mdevctl.rules")
        vendor.joinpath("60-mdevctl.rules").write_text(action + "\n")
        custom.joinpath("90-local-path.rules").write_text('ENV{PATH}="/tmp"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "mdevctl")):
            with self.assertRaisesRegex(
                    ValueError, r"custom udev rule /etc/udev/rules\.d/90-local-path\.rules:1 assigns PATH"):
                production.require_supported_udev_rules(self.root)

    def test_rpm_package_prefix_does_not_match_qualified_owner(self):
        rules = self.rules("usr/lib/udev/rules.d")
        (rules / "10-dm.rules").write_text(
            'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "device-mapper-evil")):
            with self.assertRaisesRegex(ValueError, "owned by an unqualified package"):
                production.require_supported_udev_rules(self.root)

    def test_stock_al2023_lvm_actions_are_package_and_value_qualified(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "69-dm-lvm.rules"
        self.executable("/usr/sbin/lvm")
        self.executable("/usr/bin/systemd-run")
        rule.write_text(
            'IMPORT{program}="/usr/sbin/lvm pvscan --cache --listvg --checkcomplete --vgonline '
            '--autoactivation event --udevoutput --journal=output $env{DEVNAME}"\n'
            'ENV{LVM_VG_NAME_COMPLETE}=="?*", RUN+="/usr/bin/systemd-run --no-block '
            '--property DefaultDependencies=no --unit lvm-activate-$env{LVM_VG_NAME_COMPLETE} '
            '/usr/sbin/lvm vgchange -aay --autoactivation event $env{LVM_VG_NAME_COMPLETE}"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "lvm2")) as verify:
            rules_digest = production.require_supported_udev_rules(self.root)

        self.assertRegex(rules_digest, r"^[a-f0-9]{64}$")
        self.assertEqual(verify.call_count, 4)

    def test_stock_ubuntu_multipath_executable_and_assignments_are_qualified(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "56-dm-mpath.rules"
        self.executable("/sbin/multipath")
        self.executable("/usr/sbin/multipath")
        rule.write_text(
            'ENV{MPATH_SBIN_PATH}="/sbin"\n'
            'ENV{MPATH_SBIN_PATH}="/usr/sbin"\n'
            'PROGRAM=="$env{MPATH_SBIN_PATH}/multipath -U -v1 %k"\n')

        verified = []

        def verify(path, cache):
            verified.append(Path(path))
            return "dpkg", "multipath-tools"

        with mock.patch.object(
                production, "_require_verified_vendor_file", side_effect=verify):
            rules_digest = production.require_supported_udev_rules(self.root)

        self.assertRegex(rules_digest, r"^[a-f0-9]{64}$")
        self.assertIn(self.root / "sbin/multipath", verified)
        self.assertIn(self.root / "usr/sbin/multipath", verified)
        rule.write_text(
            'ENV{MPATH_SBIN_PATH}="/tmp"\n'
            'PROGRAM=="$env{MPATH_SBIN_PATH}/multipath -U -v1 %k"\n')
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("dpkg", "multipath-tools")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"56-dm-mpath\.rules:1 assigns MPATH_SBIN_PATH.*not qualified"):
                production.require_supported_udev_rules(self.root)

    def test_only_executable_position_variables_are_scanned_for_commands(self):
        self.assertEqual(
            production._udev_rule_command_environment('RUN+="$env{REMOVE_CMD}"'),
            ("REMOVE_CMD",))
        self.assertEqual(
            production._udev_rule_command_environment(
                'PROGRAM=="$env{MPATH_SBIN_PATH}/multipath -U %k"'),
            ("MPATH_SBIN_PATH",))
        self.assertEqual(
            production._udev_rule_command_environment(
                'IMPORT{program}="/usr/bin/dmsetup udevflags $env{DM_COOKIE}"'),
            ())

    def test_unqualified_env_assignment_cannot_feed_stock_remove_command(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        local = self.rules("etc/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        (local / "90-local-command.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}="/usr/bin/touch /run/unfenced"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"custom udev rule /etc/udev/rules\.d/90-local-command\.rules:1 assigns REMOVE_CMD"):
                production.require_supported_udev_rules(self.root)

    def test_vendor_env_assignment_cannot_feed_stock_remove_command(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        (vendor / "99-third-party.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}="/usr/bin/touch /run/unfenced"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"vendor udev rule /usr/lib/udev/rules\.d/99-third-party\.rules:1 "
                    r"assigns REMOVE_CMD.*not qualified"):
                production.require_supported_udev_rules(self.root)

    def test_stock_remove_command_action_is_allowed_without_unqualified_inputs(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")) as verify:
            rules_digest = production.require_supported_udev_rules(self.root)

        self.assertRegex(rules_digest, r"^[a-f0-9]{64}$")
        verify.assert_called_once()

    def test_property_imports_cannot_feed_stock_remove_command(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        local = self.rules("etc/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        rule = local / "40-property-import.rules"
        imports = (
            ("file", "/etc/repart/udev.env"),
            ("db", "REMOVE_CMD"),
            ("parent", "*"),
            ("cmdline", "REMOVE_CMD"),
        )
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            for source, value in imports:
                with self.subTest(source=source):
                    rule.write_text(
                        f'ACTION=="remove", IMPORT{{{source}}}="{value}"\n')
                    with self.assertRaises(ValueError) as error:
                        production.require_supported_udev_rules(self.root)
                    self.assertIn(f"IMPORT{{{source}}}", str(error.exception))
                    self.assertIn("/etc/udev/rules.d/40-property-import.rules:1",
                                  str(error.exception))

            rule.write_text(
                'ACTION=="remove", IMPORT{db}="DM_UDEV_DISABLE_DM_RULES_FLAG"\n')
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")

    def test_hwdb_cannot_supply_stock_remove_command(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        hwdb = self.root / "etc/udev/hwdb.d"
        hwdb.mkdir(parents=True)
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        (hwdb / "90-local.hwdb").write_text(
            "usb:v1234p5678*\n"
            " REMOVE_CMD=/usr/bin/touch /run/unfenced\n")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"custom udev hwdb entry at /etc/udev/hwdb\.d/90-local\.hwdb:2 assigns REMOVE_CMD"):
                production.require_supported_udev_rules(self.root)

    def test_compiled_hwdb_that_contains_remove_command_is_refused(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        compiled = self.root / "etc/udev/hwdb.bin"
        compiled.parent.mkdir(parents=True)
        compiled.write_bytes(
            b"compiled hwdb record\x00 REMOVE_CMD\x00/usr/bin/touch /run/unfenced\x00")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"active compiled hwdb /etc/udev/hwdb\.bin contains REMOVE_CMD"):
                production.require_supported_udev_rules(self.root)

    def test_runtime_hwdb_source_and_compiled_database_are_checked(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        runtime_source = self.root / "run/udev/hwdb.d/90-runtime.hwdb"
        runtime_source.parent.mkdir(parents=True)
        runtime_source.write_text("usb:v1234p5678*\n REMOVE_CMD=/usr/bin/touch /run/unfenced\n")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"custom udev hwdb entry at /run/udev/hwdb\.d/90-runtime\.hwdb:2 assigns REMOVE_CMD"):
                production.require_supported_udev_rules(self.root)

        runtime_source.unlink()
        compiled = self.root / "run/udev/hwdb.bin"
        compiled.parent.mkdir(parents=True, exist_ok=True)
        compiled.write_bytes(b"runtime compiled hwdb\x00 REMOVE_CMD\x00value\x00")
        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            with self.assertRaisesRegex(
                    ValueError,
                    r"active compiled hwdb /run/udev/hwdb\.bin contains REMOVE_CMD"):
                production.require_supported_udev_rules(self.root)

    def test_compiled_hwdb_matches_exact_path_property_key(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        action = next(
            action for path, action in production.STOCK_UDEV_DIRECT_ACTIONS
            if path == "/usr/lib/udev/rules.d/60-mdevctl.rules")
        (vendor / "60-mdevctl.rules").write_text(action + "\n")
        self.executable("/bin/sh")
        self.executable("/usr/sbin/mdevctl")
        self.executable("/usr/bin/logger")
        compiled = self.root / "etc/udev/hwdb.bin"
        compiled.parent.mkdir(parents=True)
        compiled.write_bytes(
            b"\x00 PATHLIGHT\x00 PATHWAY\x00 ROCK PATH\x00 NEOPATH\x00 cPATH\x00")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "mdevctl")):
            self.assertRegex(production.require_supported_udev_rules(self.root),
                             r"^[a-f0-9]{64}$")

            compiled.write_bytes(b"\x00 PATH\x00/usr/bin\x00")
            with self.assertRaisesRegex(
                    ValueError,
                    r"active compiled hwdb /etc/udev/hwdb\.bin contains PATH"):
                production.require_supported_udev_rules(self.root)

    def test_safe_hwdb_sources_and_binary_are_bound_to_udev_digest(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "50-udev-default.rules").write_text(
            'ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"\n')
        hwdb = self.root / "etc/udev/hwdb.d/90-local.hwdb"
        hwdb.parent.mkdir(parents=True)
        hwdb.write_text("usb:v1234p5678*\n KEYBOARD_KEY_70005=leftmeta\n")
        compiled = self.root / "etc/udev/hwdb.bin"
        compiled.write_bytes(b"compiled-hwdb-no-command-property")

        with mock.patch.object(
                production, "_require_verified_vendor_file",
                return_value=("rpm", "systemd-udev")):
            first = production.require_supported_udev_rules(self.root)
            hwdb.write_text("usb:v1234p5678*\n KEYBOARD_KEY_70005=rightmeta\n")
            second = production.require_supported_udev_rules(self.root)
            compiled.write_bytes(b"compiled-hwdb-changed-no-command-property")
            third = production.require_supported_udev_rules(self.root)

        self.assertNotEqual(first, second)
        self.assertNotEqual(second, third)

    def test_custom_rule_directives_follow_udev_filename_precedence(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        runtime = self.rules("run/udev/rules.d")
        local = self.rules("etc/udev/rules.d")
        (vendor / "70-same.rules").write_text('ACTION=="add", RUN+="/usr/lib/udev/vendor"\n')
        (runtime / "70-same.rules").write_text('ACTION=="add", TAG+="runtime"\n')
        (local / "70-same.rules").write_text('ACTION=="add", TAG+="local"\n')

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [])
        self.assertEqual(wants, [])
        expected = [{"path": "/etc/udev/rules.d/70-same.rules", "symlink": None,
                     "sha256": digest((local / "70-same.rules").read_bytes())}]
        self.assertEqual(digest(json_bytes(expected)),
                         production._udev_rule_inventory(self.root)[0])

    def test_etc_rule_is_effective_over_runtime_and_vendor_rules(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        runtime = self.rules("run/udev/rules.d")
        local = self.rules("etc/udev/rules.d")
        (vendor / "70-same.rules").write_text('ACTION=="add", TAG+="vendor"\n')
        (runtime / "70-same.rules").write_text('ACTION=="add", TAG+="runtime"\n')
        (local / "70-same.rules").write_text('ACTION=="add", RUN+="/usr/local/bin/unsafe"\n')

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [
            ("/etc/udev/rules.d/70-same.rules", 1, "RUN",
             'RUN+="/usr/local/bin/unsafe"', True),
        ])
        self.assertEqual(wants, [])

    def test_runtime_admin_rule_is_effective_over_vendor_rules(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        runtime = self.rules("run/udev/rules.d")
        (vendor / "70-same.rules").write_text('ACTION=="add", TAG+="vendor"\n')
        (runtime / "70-same.rules").write_text(
            'ACTION=="add", IMPORT{program}="/run/repart-helper"\n')

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [
            ("/run/udev/rules.d/70-same.rules", 1, "IMPORT{program}",
             'IMPORT{program}="/run/repart-helper"', True),
        ])
        self.assertEqual(wants, [])

    def test_etc_dev_null_rule_disables_vendor_direct_action(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        local = self.rules("etc/udev/rules.d")
        null = self.root / "dev/null"
        null.parent.mkdir(parents=True)
        null.touch()
        (vendor / "70-same.rules").write_text('ACTION=="add", RUN+="/usr/lib/udev/vendor"\n')
        (local / "70-same.rules").symlink_to("/dev/null")

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [])
        self.assertEqual(wants, [])

    def test_rules_directory_cannot_escape_candidate_root(self):
        outside = Path(self.temporary.name).parent / f"{Path(self.temporary.name).name}-outside"
        outside.mkdir()
        try:
            system_udev = self.root / "etc/udev"
            system_udev.mkdir(parents=True)
            (system_udev / "rules.d").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "udev rules directory escapes"):
                production._udev_rule_inventory(self.root)
        finally:
            outside.rmdir()

    def test_legacy_wants_accepts_pinned_fixed_services_and_template_instances(self):
        rules = self.rules("usr/lib/udev/rules.d")
        (rules / "80-storage.rules").write_text(
            'ACTION=="add", TAG+="systemd", ENV{SYSTEMD_WANTS}="storage-ready.service"\n'
            'ACTION=="change", ENV{SYSTEMD_WANTS}="worker@$major:$minor.service worker@by-id.service"\n'
            'ACTION=="remove", ENV{SYSTEMD_WANTS}=="ignored.service"\n'
            'ACTION=="remove", ENV{SYSTEMD_WANTS}-="old-worker.service"\n'
        )

        _, findings, wants, _, _ = production._udev_rule_inventory(self.root)

        self.assertEqual(findings, [])
        self.assertEqual(wants, [
            ("/usr/lib/udev/rules.d/80-storage.rules", 1, "storage-ready.service", False),
            ("/usr/lib/udev/rules.d/80-storage.rules", 2,
             "worker@$major:$minor.service worker@by-id.service", False),
        ])
        production._require_supported_udev_rules(
            self.root, systemd_version=239,
            fenced_services={"storage-ready.service", "worker@.service"})

    def legacy_lvm_capture(self, properties, children):
        def capture(*arguments):
            if arguments[0] == "rpm":
                return "lvm2\n" if "-qf" in arguments else ""
            if arguments[1] == "show":
                unit = arguments[-1]
                names = [argument.partition("=")[2]
                         for argument in arguments if argument.startswith("--property=")]
                return "\n".join(f"{name}={properties.get(name, '')}" for name in names)
            if arguments[1] == "list-dependencies":
                return "\n".join([arguments[-1], *sorted(children)])
            raise AssertionError(arguments)
        return capture

    def stock_lvm_pvscan(self):
        rules = self.rules("usr/lib/udev/rules.d")
        rule = rules / "69-dm-lvm-metad.rules"
        rule.write_text(
            'ENV{SYSTEMD_WANTS}+="lvm2-pvscan@$major:$minor.service"\n')
        fragment = self.root / "usr/lib/systemd/system/lvm2-pvscan@.service"
        fragment.parent.mkdir(parents=True, exist_ok=True)
        fragment.write_text(
            "[Unit]\n"
            "Description=LVM event activation on device %i\n"
            "Documentation=man:pvscan(8)\n"
            "DefaultDependencies=no\n"
            "StartLimitIntervalSec=0\n"
            "BindsTo=dev-block-%i.device\n"
            "Before=shutdown.target\n"
            "Conflicts=shutdown.target\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "ExecStart=/usr/sbin/lvm pvscan --cache --activate ay %i\n"
            "ExecStop=/usr/sbin/lvm pvscan --cache %i\n")
        executable = self.root / "usr/sbin/lvm"
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text("fixture executable\n")
        executable.chmod(0o755)

        properties = {
            "LoadState": "loaded",
            "FragmentPath": "/usr/lib/systemd/system/lvm2-pvscan@.service",
            "DropInPaths": "",
            "NeedDaemonReload": "no",
            "Type": "oneshot",
            "RemainAfterExit": "yes",
            "ExecStart": ("{ path=/usr/sbin/lvm ; argv[]=/usr/sbin/lvm pvscan --cache --activate ay 0:0 ; "
                          "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
            "ExecStop": ("{ path=/usr/sbin/lvm ; argv[]=/usr/sbin/lvm pvscan --cache 0:0 ; "
                         "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
            "Requires": production.STOCK_LVM2_PVSCAN_SLICE,
            "BindsTo": production.STOCK_LVM2_PVSCAN_DEVICE,
            "Before": "shutdown.target",
            "After": f"systemd-journald.socket {production.STOCK_LVM2_PVSCAN_SLICE}",
            "Conflicts": "shutdown.target",
        }
        children = {
            production.STOCK_LVM2_PVSCAN_DEVICE, production.STOCK_LVM2_PVSCAN_SLICE,
            "system.slice", "-.slice",
        }
        return production.STOCK_LVM2_PVSCAN_PROBE, properties, children

    def test_legacy_wants_accepts_only_qualified_stock_lvm_pvscan(self):
        _, properties, children = self.stock_lvm_pvscan()
        real_lstat = Path.lstat

        def root_owned_lstat(path):
            metadata = real_lstat(path)
            try:
                path.relative_to(self.root)
            except ValueError:
                return metadata
            return SimpleNamespace(st_uid=0, st_mode=metadata.st_mode)

        with mock.patch.object(Path, "lstat", new=root_owned_lstat):
            with mock.patch.object(production, "capture",
                                   side_effect=self.legacy_lvm_capture(properties, children)):
                rules_digest = production._require_supported_udev_rules(
                    self.root, systemd_version=239, fenced_services=set(), plan=self.plan)

        self.assertRegex(rules_digest, r"^[a-f0-9]{64}$")

    def test_legacy_lvm_pvscan_requires_exact_vendor_rule_and_template(self):
        _, properties, children = self.stock_lvm_pvscan()
        local = self.rules() / "69-dm-lvm-metad.rules"
        local.write_text(
            'ENV{SYSTEMD_WANTS}+="lvm2-pvscan@$major:$minor.service"\n')

        with mock.patch.object(production, "capture",
                               side_effect=self.legacy_lvm_capture(properties, children)):
            with self.assertRaisesRegex(ValueError, r"69-dm-lvm-metad\.rules:1"):
                production._require_supported_udev_rules(
                    self.root, systemd_version=239, fenced_services=set(), plan=self.plan)

        rule = self.root / "usr/lib/udev/rules.d/69-dm-lvm-metad.rules"
        local.unlink()
        real_lstat = Path.lstat

        def root_owned_lstat(path):
            metadata = real_lstat(path)
            try:
                path.relative_to(self.root)
            except ValueError:
                return metadata
            return SimpleNamespace(st_uid=0, st_mode=metadata.st_mode)

        properties["ExecStart"] = (
            "{ path=/usr/bin/unsafe ; argv[]=/usr/bin/unsafe pvscan --cache --activate ay 0:0 ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")
        with mock.patch.object(Path, "lstat", new=root_owned_lstat):
            with mock.patch.object(production, "capture",
                                   side_effect=self.legacy_lvm_capture(
                                       properties, children)):
                with self.assertRaisesRegex(ValueError, r"69-dm-lvm-metad\.rules:1.*pvscan"):
                    production._require_supported_udev_rules(
                        self.root, systemd_version=239, fenced_services=set(), plan=self.plan)

    def test_legacy_wants_rejects_unbounded_dynamic_service_with_rule_location(self):
        rules = self.rules()
        (rules / "80-dynamic.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="writer-%k.service"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target .*80-dynamic\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"writer.service"})

    def test_legacy_wants_rejects_unbounded_template_property_expansion(self):
        rules = self.rules()
        (rules / "80-property.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="worker@$env{SYSTEMD_DEVICE}.service"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target .*80-property\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"worker@.service"})

    def test_legacy_wants_rejects_escaped_dynamic_instance_text(self):
        rules = self.rules()
        (rules / "80-escaped.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="worker@path\\x20other.service"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target .*80-escaped\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"worker@.service"})

    def test_legacy_wants_rejects_unbounded_name_expansion(self):
        rules = self.rules()
        (rules / "99-systemd.rules").write_text(
            'SUBSYSTEM=="backlight", ENV{SYSTEMD_WANTS}="systemd-backlight@backlight:$name.service"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target .*99-systemd\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239,
                fenced_services={"systemd-backlight@.service"})

    def test_legacy_wants_allows_only_exact_stock_backlight_template_rules(self):
        rules = self.rules("usr/lib/udev/rules.d")
        (rules / "99-systemd.rules").write_text(
            'SUBSYSTEM=="backlight", ENV{SYSTEMD_WANTS}="systemd-backlight@backlight:$name.service"\n'
            'SUBSYSTEM=="leds", ENV{SYSTEMD_WANTS}="systemd-backlight@leds:$name.service"\n')

        production._require_supported_udev_rules(
            self.root, systemd_version=239,
            fenced_services={"systemd-backlight@.service"})

    def test_legacy_wants_accepts_qualified_stock_v239_units_and_stable_gate_digest(self):
        properties, children = self.stock_legacy_udev_systemd()
        services = {production.STOCK_SYSTEMD_RFKILL_SERVICE}
        before = self.legacy_stock_check(properties, children, services)
        children[production.STOCK_SYSTEMD_RFKILL_SERVICE].discard(
            production.STOCK_SYSTEMD_RFKILL_SOCKET)
        reloaded_before = self.legacy_stock_check(properties, children, services)
        self.assertEqual(before, reloaded_before)

        admission = f"repart-admission-{self.plan['transaction']}.service"
        service_dropin = (self.root / "etc/systemd/system" /
                          f"{production.STOCK_SYSTEMD_RFKILL_SERVICE}.d" /
                          production.TYPE_DROPIN_FILENAME.format(transaction=self.plan["transaction"]))
        service_dropin.parent.mkdir(parents=True)
        service_dropin.write_bytes(production._dropin(self.plan))
        service = properties[production.STOCK_SYSTEMD_RFKILL_SERVICE]
        service["DropInPaths"] = "/etc/systemd/system/" + service_dropin.relative_to(
            self.root / "etc/systemd/system").as_posix()
        service["After"] += f" {admission}"
        service["Requisite"] = admission
        gate_path = self.root / "etc/systemd/system" / admission
        gate_path.write_bytes(production._admission_unit(self.plan))
        properties[admission] = {
            "FragmentPath": f"/etc/systemd/system/{admission}",
            "DropInPaths": "",
            "LoadState": "loaded",
        }
        gate_children = {"home.mount", "systemd-fsck@dev-disk-by\\x2duuid-test.service"}
        children[admission] = gate_children
        children[production.STOCK_SYSTEMD_RFKILL_SERVICE] = (
            production.STOCK_SYSTEMD_RFKILL_CHILDREN | {admission} | gate_children)

        after = self.legacy_stock_check(properties, children, services)

        self.assertEqual(before, after)
        service["TriggeredBy"] = ""
        service["After"] = " ".join(
            unit for unit in service["After"].split()
            if unit != production.STOCK_SYSTEMD_RFKILL_SOCKET)
        self.assertEqual(before, self.legacy_stock_check(properties, children, services))
        service["TriggeredBy"] = "unapproved.socket"
        with self.assertRaisesRegex(ValueError, "qualified stock dependency graph"):
            self.legacy_stock_check(properties, children, services)
        self.assertRegex(before, r"^[a-f0-9]{64}$")

    def test_legacy_stock_target_refuses_added_dependency_and_binds_error_to_rule(self):
        properties, children = self.stock_legacy_udev_systemd()
        target = "bluetooth.target"
        properties[target]["Wants"] = "unfenced-writer.service"
        children[target].add("unfenced-writer.service")

        with self.assertRaisesRegex(
                ValueError,
                r"legacy udev request at /usr/lib/udev/rules\.d/99-systemd\.rules:1: "
                r"stock target bluetooth\.target has dependencies"):
            self.legacy_stock_check(properties, children)

    def test_legacy_stock_rfkill_requires_the_service_in_the_admission_fence(self):
        properties, children = self.stock_legacy_udev_systemd()
        with self.assertRaisesRegex(ValueError, "systemd-rfkill.service is not protected"):
            self.legacy_stock_check(properties, children, set())

    def test_legacy_rfkill_replays_missing_admission_unit_only_with_exact_owned_hook(self):
        properties, children = self.stock_legacy_udev_systemd()
        services = {production.STOCK_SYSTEMD_RFKILL_SERVICE}
        original = self.legacy_stock_check(properties, children, services)

        admission = f"repart-admission-{self.plan['transaction']}.service"
        service = properties[production.STOCK_SYSTEMD_RFKILL_SERVICE]
        dropin = (self.root / "etc/systemd/system" / "systemd-rfkill.service.d"
                  / production.TYPE_DROPIN_FILENAME.format(transaction=self.plan["transaction"]))
        dropin.parent.mkdir(parents=True)
        dropin.write_bytes(production._dropin(self.plan))
        service["DropInPaths"] = (
            "/etc/systemd/system/" + dropin.relative_to(self.root / "etc/systemd/system").as_posix())
        service["After"] += f" {admission}"
        service["Requisite"] = admission
        children[production.STOCK_SYSTEMD_RFKILL_SERVICE].add(admission)

        replayed = self.legacy_stock_check(
            properties, children, services, allow_missing_admission_service=True)
        self.assertEqual(original, replayed)

        dropin.write_bytes(b"[Unit]\nWants=unfenced.service\n")
        with self.assertRaisesRegex(ValueError, "unexpected drop-in or changed transaction admission gate"):
            self.legacy_stock_check(
                properties, children, services, allow_missing_admission_service=True)

    def test_partial_cleanup_validates_owned_paths_before_udev_check(self):
        paths = production._prepare_paths(self.plan, self.root)
        production._stage_activation_hooks(paths, self.plan)
        paths["admission"].unlink()
        events = []
        rules_digest = production._udev_rule_inventory(self.root)[0]

        def command(*arguments):
            events.append(arguments)

        def check_udev(root, **kwargs):
            self.assertTrue(kwargs["allow_missing_admission_service"])
            events.append("udev")
            return rules_digest

        with mock.patch.object(production, "_require_supported_udev_rules", side_effect=check_udev):
            production._assert_installed(
                self.plan, self.root, allow_missing=True,
                allow_missing_admission_service=True, default_state="original", command=command)

        dropin = paths["dropins"]["demo.service"]
        dropin.write_bytes(b"[Unit]\nWants=unowned.service\n")
        events.clear()
        with mock.patch.object(production, "_require_supported_udev_rules") as check_udev:
            with self.assertRaisesRegex(ValueError, "owned unit file changed"):
                production._assert_installed(
                    self.plan, self.root, allow_missing=True,
                    allow_missing_admission_service=True, default_state="original", command=command)
        self.assertEqual(events, [])
        check_udev.assert_not_called()

    def test_legacy_stock_mount_requires_exact_pseudo_filesystem_semantics(self):
        properties, children = self.stock_legacy_udev_systemd()
        properties["sys-kernel-config.mount"]["What"] = "tmpfs"
        with self.assertRaisesRegex(ValueError, r"99-systemd\.rules:7.*pseudo-mount semantics"):
            self.legacy_stock_check(properties, children)

    def test_legacy_stock_pseudo_mount_refuses_onfailure_work_before_admission(self):
        properties, children = self.stock_legacy_udev_systemd()
        properties["sys-fs-fuse-connections.mount"]["OnFailure"] = "unfenced-recovery.service"
        with self.assertRaisesRegex(ValueError, r"99-systemd\.rules:6.*pseudo-mount semantics"):
            self.legacy_stock_check(properties, children)

    def test_legacy_stock_rfkill_refuses_changed_socket_and_service_dependency_graphs(self):
        for unit, property_name, value, child in (
                (production.STOCK_SYSTEMD_RFKILL_SOCKET, "Listen", "/run/custom.sock (Stream)", None),
                (production.STOCK_SYSTEMD_RFKILL_SOCKET, "ExecStartPre", "/usr/local/bin/preflight", None),
                (production.STOCK_SYSTEMD_RFKILL_SERVICE, "Type", "simple", "unfenced.socket")):
            with self.subTest(unit=unit, property_name=property_name):
                properties, children = self.stock_legacy_udev_systemd()
                properties[unit][property_name] = value
                if child:
                    children[unit].add(child)
                with self.assertRaisesRegex(ValueError, r"99-systemd\.rules:5"):
                    self.legacy_stock_check(properties, children)

    def test_legacy_stock_unit_refuses_unapproved_local_dropin(self):
        properties, children = self.stock_legacy_udev_systemd()
        dropin = self.root / "etc/systemd/system/bluetooth.target.d/60-local.conf"
        dropin.parent.mkdir(parents=True)
        dropin.write_text("[Unit]\nWants=unfenced-writer.service\n")
        properties["bluetooth.target"]["DropInPaths"] = str(dropin)

        with self.assertRaisesRegex(ValueError, r"99-systemd\.rules:1.*unqualified systemd drop-in"):
            self.legacy_stock_check(properties, children)

    def test_legacy_stock_request_still_rejects_same_name_admin_udev_override(self):
        self.stock_legacy_udev_systemd()
        (self.root / "etc/udev/rules.d/99-systemd.rules").parent.mkdir(parents=True)
        (self.root / "etc/udev/rules.d/99-systemd.rules").write_text(
            'ENV{SYSTEMD_WANTS}="bluetooth.target"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target 'bluetooth\.target' "
                r"at /etc/udev/rules\.d/99-systemd\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239,
                fenced_services={production.STOCK_SYSTEMD_RFKILL_SERVICE}, plan=self.plan)

    def test_legacy_wants_refuses_stock_backlight_template_without_fence(self):
        rules = self.rules("usr/lib/udev/rules.d")
        (rules / "99-systemd.rules").write_text(
            'SUBSYSTEM=="backlight", ENV{SYSTEMD_WANTS}="systemd-backlight@backlight:$name.service"\n')

        with self.assertRaisesRegex(ValueError, "installed service template"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services=set())

    def test_legacy_wants_rejects_unpinned_static_service(self):
        rules = self.rules()
        (rules / "80-missing.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="missing-worker.service"\n')

        with self.assertRaisesRegex(
                ValueError,
                r"legacy systemd cannot fence udev SYSTEMD_WANTS target 'missing-worker\.service' "
                r"at /etc/udev/rules\.d/80-missing\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"worker.service"})

    def test_legacy_wants_rejects_template_instance_without_pinned_template(self):
        rules = self.rules()
        (rules / "80-template.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="worker@%k.service"\n')

        with self.assertRaisesRegex(ValueError, "installed service template"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"worker.service"})

    def test_modern_type_gate_accepts_bounded_dynamic_service_and_scope_names(self):
        rules = self.rules()
        (rules / "80-dynamic.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="writer@%M:%m.service observe.scope"\n')

        production._require_supported_udev_rules(
            self.root, systemd_version=244, fenced_services=set())

    def test_modern_type_gate_rejects_unbounded_or_unparseable_custom_wants(self):
        rule = self.rules() / "80-dynamic.rules"
        for value in ('"writer-$env{NAME}.service"', '"writer-%k.service"', 'writer.service'):
            with self.subTest(value=value):
                rule.write_text(f'ACTION=="add", ENV{{SYSTEMD_WANTS}}={value}\n')
                with self.assertRaisesRegex(ValueError, r"80-dynamic\.rules:1"):
                    production._require_supported_udev_rules(self.root, systemd_version=244)

    def test_modern_type_gate_preserves_trusted_vendor_mount_and_target_wants(self):
        vendor = self.rules("usr/lib/udev/rules.d")
        (vendor / "99-systemd.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="sys-fs-fuse-connections.mount bluetooth.target"\n')

        production._require_supported_udev_rules(self.root, systemd_version=262)

    def test_install_refuses_custom_mount_wants_before_writing_fence_state(self):
        (self.rules() / "80-mount.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}="writer.service workload.mount"\n')
        default = self.root / "etc/systemd/system/default.target"
        original = default.readlink()

        with self.assertRaisesRegex(ValueError, r"workload\.mount.*80-mount\.rules:1"):
            production.install(self.plan, root=self.root, command=lambda *args: self.fail(args))

        self.assertFalse((self.root / "etc/repart" / self.plan["transaction"]).exists())
        self.assertEqual(default.readlink(), original)

    def test_legacy_wants_rejects_unparseable_assignment_with_rule_location(self):
        rules = self.rules()
        (rules / "80-unparsed.rules").write_text(
            'ACTION=="add", ENV{SYSTEMD_WANTS}=writer.service\n')

        with self.assertRaisesRegex(
                ValueError,
                r"cannot resolve udev SYSTEMD_WANTS at /etc/udev/rules\.d/80-unparsed\.rules:1"):
            production._require_supported_udev_rules(
                self.root, systemd_version=239, fenced_services={"writer.service"})

    def test_admission_manifest_binds_rules_and_refuses_later_changes(self):
        rules = self.rules()
        rule = rules / "80-safe.rules"
        rule.write_text('ACTION=="add", TAG+="safe"\n')
        rules_digest = production.require_supported_udev_rules(self.root)
        paths = production._prepare_paths(
            self.plan, self.root, udev_rules_sha256=rules_digest)
        production._stage_activation_hooks(paths, self.plan)
        manifest = json.loads(paths["manifest"].read_bytes())
        self.assertEqual(manifest["udev_rules_sha256"], rules_digest)

        rule.write_text('ACTION=="add", TAG+="changed"\n')
        with self.assertRaisesRegex(ValueError, "udev rules changed after the admission fence"):
            production._assert_installed(self.plan, self.root, allow_missing_link=True)

    def test_install_preflight_rejects_direct_actions_before_writing_fence_state(self):
        rules = self.rules()
        (rules / "80-writer.rules").write_text(
            'ACTION=="add", PROGRAM=="/usr/local/libexec/probe"\n')
        default = self.root / "etc/systemd/system/default.target"
        original = default.readlink()

        with self.assertRaisesRegex(ValueError, "80-writer.rules:1 executes PROGRAM directly"):
            production.install(self.plan, root=self.root, command=lambda *args: self.fail(args))

        self.assertFalse((self.root / "etc/repart" / self.plan["transaction"]).exists())
        self.assertEqual(default.readlink(), original)

    def test_install_requires_same_rules_as_early_boot_preflight(self):
        expected = production.require_supported_udev_rules(self.root)

        with self.assertRaisesRegex(ValueError, "changed after the installation preflight"):
            production.install(self.plan, root=self.root,
                               expected_udev_rules_sha256="0" * 64,
                               command=lambda *args: self.fail(args))

        self.assertFalse((self.root / "etc/repart" / self.plan["transaction"]).exists())
        self.assertNotEqual(expected, "0" * 64)

    def test_old_manifest_without_udev_digest_still_refuses_direct_actions(self):
        paths = production._prepare_paths(self.plan, self.root)
        production._stage_activation_hooks(paths, self.plan)
        (self.rules() / "80-unsafe.rules").write_text(
            'ACTION=="add", RUN+="/usr/local/bin/writer"\n')

        with self.assertRaisesRegex(ValueError, "80-unsafe.rules:1 executes RUN directly"):
            production._assert_installed(self.plan, self.root, allow_missing_link=True)


if __name__ == "__main__":
    unittest.main()
