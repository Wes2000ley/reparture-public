#!/usr/bin/env python3
"""Tests for the systemd production admission fence."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import production


TRANSACTION = "0123456789abcdef0123456789abcdef"
MANIFEST = "a" * 64


def plan_fixture():
    return {
        "version": 1,
        "transaction": TRANSACTION,
        "target": "/dev/disk/by-id/test",
        "before": {"disk": "original"},
        "after": {"disk": "restored"},
        "donor": {"type": "local"},
        "boot": {"mode": "uefi", "esp": 1},
        "production": {"units": ["demo.service", "worker.timer"]},
    }


class Journal:
    def __init__(self, phase="restored"):
        self.record = {"phase": phase, "manifest": MANIFEST}
        self.events = []

    def latest(self):
        return dict(self.record)

    def persist(self, phase, manifest):
        self.events.append(("persist", phase, manifest))
        self.record = {"phase": phase, "manifest": manifest}


class ProductionFenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-production-")
        self.root = Path(self.temporary.name)
        self.plan = plan_fixture()
        self.events = []
        unit_directory = self.root / "usr/lib/systemd/system"
        unit_directory.mkdir(parents=True)
        units = {
            "sysinit.target": "[Unit]\nDescription=Early system setup\n",
            "local-fs.target": "[Unit]\nDescription=Local filesystems\nAfter=sysinit.target\nBefore=basic.target\n",
            "systemd-remount-fs.service": "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n"
                                           "[Service]\nType=oneshot\nExecStart=/usr/bin/repart-test\n",
            "systemd-udevd.service": "[Unit]\nDescription=Device manager\n"
                                      "[Service]\nType=oneshot\nExecStart=/usr/bin/repart-test\n",
            "systemd-udev-trigger.service": "[Unit]\nDescription=Device enumeration\n"
                                             "[Service]\nType=oneshot\nExecStart=/usr/bin/repart-test\n",
            "timers.target": "[Unit]\nDescription=Timers\nAfter=sysinit.target\n",
            "basic.target": "[Unit]\nDescription=Basic system\nAfter=sysinit.target local-fs.target timers.target\n",
            "multi-user.target": "[Unit]\nDescription=Multi-user system\nAfter=basic.target\n",
            "emergency.target": "[Unit]\nDescription=Emergency shell\n",
            "demo.service": "[Unit]\nDescription=Workload\nAfter=basic.target\n"
                            "[Service]\nType=oneshot\nExecStart=/usr/bin/repart-test\n",
            "worker.timer": "[Unit]\nDescription=Workload timer\n"
                            "[Timer]\nOnActiveSec=1h\nUnit=demo.service\n",
        }
        for name, contents in units.items():
            (unit_directory / name).write_text(contents)
        default_target_dir = self.root / "etc/systemd/system"
        default_target_dir.mkdir(parents=True)
        (default_target_dir / "default.target").symlink_to(
            os.path.relpath(unit_directory / "multi-user.target", default_target_dir))
        executable = self.root / "usr/bin/repart-test"
        executable.parent.mkdir(parents=True)
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        python = self.root / Path(sys.executable).resolve(strict=True).relative_to("/")
        python.parent.mkdir(parents=True, exist_ok=True)
        python.write_text("#!/bin/sh\nexit 0\n")
        python.chmod(0o755)

    def tearDown(self):
        self.temporary.cleanup()

    def command(self, *arguments):
        self.events.append(("command", *map(str, arguments)))
        if arguments[0] == "systemd-analyze":
            result = subprocess.run(arguments, capture_output=True, text=True)
            if result.returncode:
                raise AssertionError(result.stderr)

    def install(self):
        return production.install(self.plan, root=self.root, command=self.command)

    def test_older_systemd_verifies_absolute_installed_unit_files(self):
        admission = self.root / "etc/systemd/system/repart-admission-test.service"
        fragment = self.root / "usr/lib/systemd/system/demo.service"
        with mock.patch.object(production, "capture", side_effect=["verify FILE...", f"FragmentPath={fragment}"]):
            arguments = production.verification_arguments(Path("/"), admission, ["demo.service"])
            self.assertEqual(arguments, ("verify", admission.with_suffix(".target"), admission, fragment))

    def test_rooted_systemd_verifies_generated_growfs_by_qualified_fragment_path(self):
        admission = self.root / "etc/systemd/system/repart-admission-test.service"
        unit = production.ROOT_GROWFS_SERVICE
        fragment = Path("/run/systemd/generator") / unit
        with mock.patch.object(production, "capture", side_effect=["--root=PATH", f"FragmentPath={fragment}"]), \
                mock.patch.object(production.Path, "is_file", return_value=True), \
                mock.patch.object(production.Path, "is_symlink", return_value=False):
            arguments = production.verification_arguments(Path("/"), admission, [unit, "demo.service"])

        self.assertEqual(arguments, (
            "--root=/", "verify", admission.with_suffix(".target").name,
            admission.name, str(fragment), "demo.service",
        ))

    def test_rooted_systemd_refuses_a_non_generator_growfs_fragment(self):
        admission = self.root / "etc/systemd/system/repart-admission-test.service"
        unit = production.ROOT_GROWFS_SERVICE
        fragment = Path("/usr/lib/systemd/system") / unit
        with mock.patch.object(production, "capture", side_effect=["--root=PATH", f"FragmentPath={fragment}"]), \
                mock.patch.object(production.Path, "is_file", return_value=True), \
                mock.patch.object(production.Path, "is_symlink", return_value=False):
            with self.assertRaisesRegex(ValueError, "qualified generated root growfs unit"):
                production.verification_arguments(Path("/"), admission, [unit])

    def test_legacy_systemd_verifies_generated_growfs_by_absolute_fragment_path(self):
        admission = self.root / "etc/systemd/system/repart-admission-test.service"
        unit = production.ROOT_GROWFS_SERVICE
        fragment = Path("/run/systemd/generator") / unit
        with mock.patch.object(production, "capture", side_effect=["verify FILE...", f"FragmentPath={fragment}"]), \
                mock.patch.object(production.Path, "is_file", return_value=True), \
                mock.patch.object(production.Path, "is_symlink", return_value=False):
            arguments = production.verification_arguments(Path("/"), admission, [unit])

        self.assertEqual(arguments, ("verify", admission.with_suffix(".target"), admission, fragment))

    def test_install_gates_units_stops_timers_before_services(self):
        state = self.install()
        self.assertEqual(state, self.root / "etc/repart" / TRANSACTION)
        timer_dropin = self.root / "etc/systemd/system/worker.timer.d" / f"90-repart-{TRANSACTION}.conf"
        service_dropin = self.root / "etc/systemd/system/demo.service.d" / f"90-repart-{TRANSACTION}.conf"
        self.assertIn(f"AssertPathExists=/etc/repart/{TRANSACTION}/admitted.json", timer_dropin.read_text())
        self.assertIn(f"After=repart-admission-{TRANSACTION}.service", service_dropin.read_text())
        self.assertIn(f"Requisite=repart-admission-{TRANSACTION}.service", service_dropin.read_text())
        admission_link = self.root / "etc/systemd/system/multi-user.target.requires" / f"repart-admission-{TRANSACTION}.service"
        admission = self.root / "etc/systemd/system" / admission_link.name
        self.assertFalse(admission_link.exists())
        self.assertFalse(admission_link.is_symlink())
        self.assertIn("RemainAfterExit=yes", admission.read_text())
        self.assertNotIn("TimeoutStartSec=", admission.read_text())
        self.assertIn("StandardError=tty\nTTYPath=/dev/console\n", admission.read_text())
        target = self.root / "etc/systemd/system" / f"repart-admission-{TRANSACTION}.target"
        target_text = target.read_text()
        for unit in ("local-fs.target", "systemd-remount-fs.service", "systemd-udevd.service",
                     "systemd-udev-trigger.service", f"repart-admission-{TRANSACTION}.service"):
            self.assertIn(unit, target_text)
        for workload_target in ("basic.target", "multi-user.target", "sockets.target", "timers.target", "paths.target"):
            self.assertNotIn(workload_target, target_text)
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"), target.name)
        fence = json.loads((self.root / "etc/repart" / TRANSACTION / "fence.json").read_text())
        self.assertEqual(fence["version"], 2)
        self.assertEqual(fence["default_target"]["original_unit"], "multi-user.target")
        self.assertEqual(
            [event[2] for event in self.events if event[:2] == ("command", "systemctl")],
            ["daemon-reload", "stop", "stop"],
        )
        stop_calls = [event for event in self.events if event[:2] == ("command", "systemctl") and event[2] == "stop"]
        self.assertEqual(stop_calls[0][3:], ("worker.timer",))
        self.assertEqual(stop_calls[1][3:], ("demo.service",))

    def test_plan_requires_explicit_unique_service_and_timer_units(self):
        self.plan.pop("production")
        with self.assertRaisesRegex(ValueError, "production.units"):
            production.install(self.plan, root=self.root, command=self.command)
        self.plan["production"] = {"units": ["demo.service", "demo.service"]}
        with self.assertRaisesRegex(ValueError, "duplicates"):
            production.install(self.plan, root=self.root, command=self.command)
        self.plan["production"] = {"units": ["-bad.service"]}
        with self.assertRaisesRegex(ValueError, "systemd"):
            production.install(self.plan, root=self.root, command=self.command)

    def test_empty_manual_unit_list_still_installs_the_default_deny_gate(self):
        self.plan["production"]["units"] = []
        self.install()
        self.assertTrue((self.root / "etc/systemd/system" / f"repart-admission-{TRANSACTION}.target").is_file())
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"),
                         f"repart-admission-{TRANSACTION}.target")
        systemctl = [event for event in self.events if event[:2] == ("command", "systemctl")]
        self.assertEqual([event[2] for event in systemctl], ["daemon-reload"])

    def test_inventory_fences_undeclared_services_and_templates(self):
        self.plan["security"] = {"active_security_services": ["auditd.service"]}
        inventory = "\n".join(f"{name} static" for name in (
            "systemd-udevd.service", "udev.service", "systemd-reboot.service", "auditd.service",
            "audit-rules.service", "systemd-fsckd.service", "lvm2-pvscan@.service", "probe.service",
            "worker@.service", r"disk@dev-disk-by\x2duuid.service",
        ))
        with mock.patch.object(production, "capture", side_effect=[
            inventory, "Names=systemd-udevd.service udev.service",
        ]) as capture:
            discovered = production._discover_service_fence(self.plan)
        self.assertEqual(discovered, [r"disk@dev-disk-by\x2duuid.service", "probe.service", "worker@.service"])
        self.assertIn("systemd-udevd.service", capture.call_args.args)
        self.assertNotIn("lvm2-pvscan@.service", capture.call_args.args)

    def test_undeclared_activation_hooks_are_owned_and_released_after_commit(self):
        self.plan["production"]["units"] = []
        paths = production._prepare_paths(self.plan, self.root, ["probe.service", "worker@.service"])
        production._finish_install(self.plan, paths, [], self.command, live_systemd=False)
        _, receipt = production._assert_installed(self.plan, self.root, allow_missing_link=True)
        self.assertEqual(receipt["discovered_services"], ["probe.service", "worker@.service"])
        for dropin in paths["dropins"].values():
            self.assertIn(f"Requisite=repart-admission-{TRANSACTION}.service", dropin.read_text())

        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None, verifier=lambda *_args, **_kwargs: None,
                         command=self.command)
        self.assertEqual(journal.latest()["phase"], "complete")
        self.assertIn(("command", "systemctl", "--no-block", "start", "multi-user.target"), self.events)
        production.cleanup(self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                           verifier=lambda *_args, **_kwargs: None, command=self.command)
        self.assertTrue(all(not path.exists() for path in paths["dropins"].values()))
        self.assertFalse(any(event[:3] == ("command", "systemctl", "stop") for event in self.events))

    def test_missing_default_target_refuses_before_staging_any_fence_files(self):
        (self.root / "etc/systemd/system/default.target").unlink()
        with self.assertRaisesRegex(ValueError, "default.target symlink"):
            self.install()
        self.assertFalse((self.root / "etc/repart" / TRANSACTION).exists())
        self.assertFalse(self.events)

    def test_vendor_default_without_local_override_is_fenced_and_restored_durably(self):
        default = self.root / "etc/systemd/system/default.target"
        default.unlink()
        vendor = self.root / "usr/lib/systemd/system/default.target"
        vendor.symlink_to("multi-user.target")

        self.install()
        state = self.root / "etc/repart" / TRANSACTION
        fence = json.loads((state / "fence.json").read_text())
        self.assertEqual(fence["default_target"], {
            "original_link": None,
            "original_unit": "multi-user.target",
            "gate_link": f"repart-admission-{TRANSACTION}.target",
        })
        self.assertEqual(os.readlink(default), fence["default_target"]["gate_link"])

        fence_path = state / "fence.json"
        recorded_fence = fence_path.read_bytes()
        invalid_fence = json.loads(recorded_fence)
        del invalid_fence["default_target"]["original_link"]
        fence_path.write_text(json.dumps(invalid_fence) + "\n")
        with self.assertRaisesRegex(ValueError, "default-target ownership record is invalid"):
            production._assert_installed(self.plan, self.root)
        fence_path.write_bytes(recorded_fence)

        vendor.unlink()
        (vendor.parent / "emergency.target").write_text("[Unit]\nDescription=Emergency\n")
        vendor.symlink_to("emergency.target")
        paths = production._unit_paths(self.plan, self.root)
        with self.assertRaisesRegex(ValueError, "vendor default target changed"):
            production._restore_default_target(paths, fence, self.root)
        self.assertEqual(os.readlink(default), fence["default_target"]["gate_link"])

        journal = Journal("candidate")
        with self.assertRaisesRegex(ValueError, "vendor default target changed"):
            production.admit(
                self.plan, object(), journal, root=self.root,
                finish_boot=lambda *_: self.fail("boot handoff must wait for vendor default verification"),
                verifier=lambda *_args, **_kwargs: self.fail("verification must wait for vendor default check"),
                command=self.command,
            )
        self.assertEqual(os.readlink(default), fence["default_target"]["gate_link"])
        self.assertFalse((state / "admitted.json").exists())
        self.assertEqual(journal.latest()["phase"], "candidate")

        vendor.unlink()
        vendor.symlink_to("multi-user.target")

        real_fsync = production._fsync_directory
        absence_fsynced = []

        def record_absent_default_fsync(path):
            real_fsync(path)
            if path == default.parent and not default.exists() and not default.is_symlink():
                absence_fsynced.append(path)

        with mock.patch.object(production, "_fsync_directory", side_effect=record_absent_default_fsync):
            production.admit(
                self.plan, object(), journal, root=self.root,
                finish_boot=lambda *_: None,
                verifier=lambda *_args, **_kwargs: None,
                command=self.command,
            )

        self.assertFalse(default.exists())
        self.assertFalse(default.is_symlink())
        self.assertIn(default.parent, absence_fsynced)
        self.assertEqual(journal.latest()["phase"], "complete")

        production.cleanup(
            self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
            verifier=lambda *_args, **_kwargs: None, command=self.command,
        )
        self.assertFalse(default.exists())
        self.assertFalse(default.is_symlink())

    def test_graph_refusal_rolls_back_unactivated_fence_and_preserves_plan(self):
        unrelated = self.root / "etc/systemd/system/demo.service.d/local.conf"
        unrelated.parent.mkdir(parents=True)
        unrelated.write_text("[Service]\nRestart=no\n")
        original = os.readlink(self.root / "etc/systemd/system/default.target")
        paths = production._prepare_paths(self.plan, self.root)
        admission = paths["admission"].name
        target = paths["target"].name
        graph = "\n".join((
            "default.target", target, "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service", admission,
            "audit-rules.service",
        ))
        with mock.patch.object(production, "verification_arguments", return_value=("verify",)), \
                mock.patch.object(production, "capture", return_value=graph):
            with self.assertRaisesRegex(
                    ValueError, "unapproved unit before admission: audit-rules.service"):
                production._finish_install(
                    self.plan, paths, production.production_units(self.plan),
                    lambda *arguments: None, live_systemd=True,
                )

        systemd = self.root / "etc/systemd/system"
        self.assertEqual(os.readlink(systemd / "default.target"), original)
        self.assertTrue(unrelated.is_file())
        self.assertEqual(json.loads(paths["plan"].read_text()), self.plan)
        self.assertTrue(paths["manifest"].is_file())
        self.assertTrue(paths["admission"].is_file())
        self.assertTrue(paths["target"].is_file())
        self.assertFalse(paths["target_link"].exists())
        self.assertFalse(paths["target_link"].is_symlink())
        for path in paths["dropins"].values():
            self.assertFalse(path.exists())

    def test_graph_refusal_keeps_an_already_active_fence(self):
        paths = production._prepare_paths(self.plan, self.root)
        production._stage_activation_hooks(paths, self.plan)
        production._activate_default_target(paths)
        gate = paths["fence"]["default_target"]["gate_link"]
        graph = "\n".join((
            "default.target", paths["target"].name, "local-fs.target",
            "systemd-remount-fs.service", "systemd-udevd.service",
            "systemd-udev-trigger.service", paths["admission"].name,
            "audit-rules.service",
        ))
        with mock.patch.object(production, "verification_arguments", return_value=("verify",)), \
                mock.patch.object(production, "capture", return_value=graph):
            with self.assertRaisesRegex(
                    ValueError, "unapproved unit before admission: audit-rules.service"):
                production._finish_install(
                    self.plan, paths, production.production_units(self.plan),
                    lambda *arguments: None, live_systemd=True,
                )

        self.assertEqual(os.readlink(paths["default_target"]), gate)
        self.assertTrue(paths["manifest"].is_file())
        self.assertTrue(paths["admission"].is_file())
        self.assertTrue(paths["target"].is_file())
        self.assertFalse(paths["target_link"].exists())
        self.assertFalse(paths["target_link"].is_symlink())

    def test_partial_hook_replay_uses_frozen_receipt_and_rolls_back(self):
        original = os.readlink(self.root / "etc/systemd/system/default.target")
        paths = production._prepare_paths(self.plan, self.root)
        partial = next(iter(paths["dropins"].values()))
        production._write_new_or_same(partial, production._dropin(self.plan), 0o644)

        replay = production._prepare_paths(self.plan, self.root)
        production._rollback_unactivated_install(
            replay, self.plan, self.command, live_systemd=False)

        self.assertTrue(paths["plan"].is_file())
        self.assertEqual(json.loads(paths["plan"].read_text()), self.plan)
        self.assertFalse(paths["manifest"].exists())
        self.assertFalse(partial.exists())
        self.assertFalse(paths["target_link"].is_symlink())
        self.assertEqual(os.readlink(paths["default_target"]), original)

    def _rolled_back_unactivated_fence(self, *, discovered_services=(), type_dropins=False,
                                       admission_exemptions=()):
        paths = production._prepare_paths(
            self.plan, self.root, discovered_services,
            type_dropins=type_dropins, admission_exemptions=admission_exemptions,
        )
        production._rollback_unactivated_install(
            paths, self.plan, self.command, live_systemd=False,
        )
        return paths

    def _cleanup_unactivated(self, *, verifier=None):
        return production.cleanup(
            self.plan, root=self.root, journal=Journal("scheduled"), disk=object(),
            confirm_healthy=True, verifier=verifier or mock.Mock(),
            command=self.command, unactivated=True,
        )

    def test_cleanup_accepts_manifestless_rollback_and_preserves_unowned_files(self):
        systemd = self.root / "etc/systemd/system"
        unrelated = systemd / "local.service.d/override.conf"
        unrelated.parent.mkdir(parents=True)
        unrelated.write_text("[Service]\nRestart=no\n")
        paths = self._rolled_back_unactivated_fence(
            discovered_services=("late-discovered.service",), type_dropins=True,
            admission_exemptions=("init.scope",),
        )
        note = paths["state"] / "operator-note"
        note.write_text("preserve this file\n")
        verifier = mock.Mock()

        state = self._cleanup_unactivated(verifier=verifier)

        self.assertEqual(state, paths["state"])
        self.assertTrue(paths["plan"].is_file())
        self.assertEqual(paths["plan"].read_bytes(), production.json_bytes(self.plan) + b"\n")
        self.assertFalse(paths["manifest"].exists())
        self.assertTrue(unrelated.is_file())
        self.assertEqual(unrelated.read_text(), "[Service]\nRestart=no\n")
        self.assertEqual(note.read_text(), "preserve this file\n")
        self.assertIn(("command", "systemctl", "daemon-reload"), self.events)
        verifier.assert_called_once_with(self.plan, mock.ANY, aborted=True)

    def test_manifestless_cleanup_refuses_orphaned_dynamic_dropins(self):
        paths = self._rolled_back_unactivated_fence(discovered_services=("late-discovered.service",))
        orphan = self.root / "etc/systemd/system/custom-generated.service.d" / f"90-repart-{TRANSACTION}.conf"
        orphan.parent.mkdir(parents=True)
        orphan.write_text("[Unit]\nRequisite=unexpected.service\n")

        with self.assertRaisesRegex(ValueError, "transaction-owned production hook remains"):
            self._cleanup_unactivated()

        self.assertTrue(orphan.is_file())
        self.assertTrue(paths["plan"].is_file())
        self.assertFalse(paths["manifest"].exists())

    def test_manifestless_cleanup_requires_exact_preserved_plan(self):
        paths = self._rolled_back_unactivated_fence()
        paths["plan"].write_text("{}\n")

        with self.assertRaisesRegex(ValueError, "preserved production plan is missing or changed"):
            self._cleanup_unactivated()

    def test_unactivated_cleanup_accepts_absent_state_when_no_hooks_exist(self):
        paths = production._unit_paths(self.plan, self.root)
        verifier = mock.Mock()
        self.assertFalse(paths["state"].exists())
        self.assertFalse(paths["state"].is_symlink())

        state = self._cleanup_unactivated(verifier=verifier)

        self.assertEqual(state, paths["state"])
        self.assertFalse(paths["state"].exists())
        self.assertIn(("command", "systemctl", "daemon-reload"), self.events)
        verifier.assert_called_once_with(self.plan, mock.ANY, aborted=True)

    def test_unactivated_cleanup_refuses_orphan_hook_when_state_is_absent(self):
        paths = production._unit_paths(self.plan, self.root)
        orphan = paths["admission"]
        orphan.write_text("[Service]\nExecStart=/bin/false\n")

        with self.assertRaisesRegex(ValueError, "transaction-owned production hook remains"):
            self._cleanup_unactivated()

        self.assertFalse(paths["state"].exists())
        self.assertTrue(orphan.is_file())

    def test_unactivated_cleanup_requires_plan_for_partial_state_and_rejects_symlink_state(self):
        paths = production._unit_paths(self.plan, self.root)
        paths["state"].mkdir(parents=True)

        with self.assertRaisesRegex(ValueError, "preserved production plan is missing or changed"):
            self._cleanup_unactivated()

        paths["state"].rmdir()
        outside = self.root / "outside-state"
        outside.mkdir()
        paths["state"].symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "production transaction state is not a directory"):
            self._cleanup_unactivated()

    def test_manifestless_cleanup_refuses_a_marker_or_gate_default(self):
        paths = self._rolled_back_unactivated_fence()
        paths["marker"].write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "admission marker exists without its ownership manifest"):
            self._cleanup_unactivated()
        paths["marker"].unlink()

        paths["default_target"].unlink()
        paths["default_target"].symlink_to(paths["target"].name)
        with self.assertRaisesRegex(ValueError, "still selects this transaction's admission target"):
            self._cleanup_unactivated()

    def test_cleanup_unactivated_fence_is_replayable_and_requires_original_default(self):
        paths = production._prepare_paths(self.plan, self.root)
        verifier = mock.Mock()
        disk = object()
        journal = Journal("scheduled")
        production._activate_default_target(paths)
        with self.assertRaisesRegex(ValueError, "default.target is not in the expected original state"):
            production.cleanup(
                self.plan, root=self.root, journal=journal, disk=disk, confirm_healthy=True,
                verifier=verifier, command=self.command, unactivated=True,
            )
        self.assertTrue(paths["target"].is_file())
        production._restore_default_target(paths, paths["fence"], self.root)
        for _ in range(2):
            production.cleanup(
                self.plan, root=self.root, journal=journal, disk=disk, confirm_healthy=True,
                verifier=verifier, command=self.command, unactivated=True,
            )
            self.assertTrue(paths["plan"].is_file())
            self.assertTrue(paths["manifest"].is_file())
            self.assertFalse(paths["target"].exists())
            self.assertFalse(paths["admission"].exists())
        self.assertEqual(journal.events, [])
        verifier.assert_called_with(self.plan, disk, aborted=True)

    def _pinned_partial_unactivated_fence(self):
        paths = production._prepare_paths(
            self.plan, self.root, ["generated-workload.service"],
            type_dropins=True, admission_exemptions=("init.scope",))
        production._stage_activation_hooks(paths, self.plan)
        partial = paths["dropins"]["generated-workload.service"]
        partial.unlink()
        production._pin_admission_graph(paths, paths["fence"], ["local-fs.target"])
        return paths

    def test_pinned_graph_with_original_default_and_partial_owned_hooks_can_be_cancelled(self):
        paths = self._pinned_partial_unactivated_fence()
        original = os.readlink(paths["default_target"])
        self.assertFalse(paths["marker"].exists())

        state = production.cleanup(
            self.plan, root=self.root, journal=Journal("scheduled"), disk=object(),
            confirm_healthy=True, verifier=lambda *_args, **_kwargs: None,
            command=self.command, unactivated=True,
        )

        self.assertEqual(state, paths["state"])
        self.assertTrue(paths["plan"].is_file())
        self.assertFalse(paths["marker"].exists())
        self.assertEqual(json.loads(paths["manifest"].read_text())["unit_graph"], ["local-fs.target"])
        self.assertEqual(os.readlink(paths["default_target"]), original)
        for path in (*paths["dropins"].values(), *paths["exemptions"].values()):
            self.assertFalse(path.exists())

    def test_pinned_graph_replay_accepts_only_device_alias_drift(self):
        paths = production._prepare_paths(self.plan, self.root)
        pinned = ["dev-vdb1.device", "home.mount", "local-fs.target"]
        production._pin_admission_graph(paths, paths["fence"], pinned)
        production._pin_admission_graph(paths, paths["fence"],
                                        ["home.mount", "local-fs.target"])
        self.assertEqual(paths["fence"]["unit_graph"], pinned)
        with self.assertRaisesRegex(ValueError, "pre-admission systemd unit graph changed"):
            production._pin_admission_graph(paths, paths["fence"], ["local-fs.target"])

    def test_pinned_graph_still_refuses_gate_default_and_admission_marker(self):
        paths = self._pinned_partial_unactivated_fence()
        paths["default_target"].unlink()
        paths["default_target"].symlink_to(paths["target"].name)
        with self.assertRaisesRegex(ValueError, "default.target is not in the expected original state"):
            production.unactivated_fence(self.plan, self.root)

        paths["default_target"].unlink()
        paths["default_target"].symlink_to("../../../usr/lib/systemd/system/multi-user.target")
        paths["marker"].write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "admission fence reached activation"):
            production.unactivated_fence(self.plan, self.root)

    def test_default_graph_refusal_rolls_back_a_fresh_activation(self):
        original = os.readlink(self.root / "etc/systemd/system/default.target")
        paths = production._prepare_paths(self.plan, self.root)
        base = "\n".join((
            "default.target", paths["target"].name, "local-fs.target",
            "systemd-remount-fs.service", "systemd-udevd.service",
            "systemd-udev-trigger.service", paths["admission"].name,
        ))
        with mock.patch.object(production, "verification_arguments", return_value=("verify",)), \
                mock.patch.object(production, "capture", side_effect=[base, base + "\nworker.service"]):
            with self.assertRaisesRegex(
                    ValueError, "unapproved unit before admission: worker.service"):
                production._finish_install(
                    self.plan, paths, production.production_units(self.plan),
                    lambda *arguments: None, live_systemd=True,
                )

        systemd = self.root / "etc/systemd/system"
        self.assertEqual(os.readlink(systemd / "default.target"), original)
        self.assertEqual(json.loads(paths["plan"].read_text()), self.plan)
        self.assertFalse(paths["manifest"].exists())
        self.assertFalse(paths["admission"].exists())
        self.assertFalse(paths["target"].exists())
        self.assertFalse(paths["target_link"].exists())
        self.assertFalse(paths["target_link"].is_symlink())
        for path in paths["dropins"].values():
            self.assertFalse(path.exists())

    def test_site_command_hook_refusal_precedes_default_target_activation(self):
        original = os.readlink(self.root / "etc/systemd/system/default.target")
        paths = production._prepare_paths(self.plan, self.root)
        paths["root"] = Path("/")
        with mock.patch.object(production, "verification_arguments", return_value=("verify",)), \
                mock.patch.object(production, "_admission_graph", return_value=[
                    "systemd-udevd.service", f"repart-admission-{TRANSACTION}.service",
                ]), \
                mock.patch.object(production, "_qualify_pre_admission_services",
                                  side_effect=ValueError("unqualified pre-admission Service.ExecStartPost")):
            with self.assertRaisesRegex(ValueError, "Service.ExecStartPost"):
                production._finish_install(
                    self.plan, paths, [], lambda *_args: None, live_systemd=True,
                )
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"), original)
        self.assertFalse(any(path.exists() for path in paths["dropins"].values()))

    def test_failed_workload_stop_keeps_gate_and_reports_completed_stops(self):
        paths = production._prepare_paths(self.plan, self.root)
        graph = "\n".join((
            "default.target", paths["target"].name, "local-fs.target",
            "systemd-remount-fs.service", "systemd-udevd.service",
            "systemd-udev-trigger.service", paths["admission"].name,
        ))
        commands = []

        def fail_service_stop(*arguments):
            commands.append(arguments)
            if arguments == ("systemctl", "stop", "demo.service"):
                raise subprocess.CalledProcessError(1, arguments)

        with mock.patch.object(production, "verification_arguments", return_value=("verify",)), \
                mock.patch.object(production, "capture", side_effect=[graph, graph]):
            with self.assertRaisesRegex(
                    ValueError, "failed to stop planned production unit demo.service; the validated admission "
                    "gate remains active; units already stopped: worker.timer; no storage reconstruction was started"):
                production._finish_install(
                    self.plan, paths, production.production_units(self.plan),
                    fail_service_stop, live_systemd=True,
                )

        self.assertEqual(os.readlink(paths["default_target"]), paths["target"].name)
        self.assertTrue(paths["manifest"].is_file())
        self.assertEqual([args[2] for args in commands if args[:2] == ("systemctl", "stop")],
                         ["worker.timer", "demo.service"])
        self.assertFalse(any(args[:2] == ("systemctl", "start") for args in commands))

    def test_admission_releases_hooks_before_default_restore_and_replays_after_cut(self):
        original = os.readlink(self.root / "etc/systemd/system/default.target")
        self.install()
        journal = Journal("candidate")
        marker = self.root / "etc/repart" / TRANSACTION / "admitted.json"
        paths = production._unit_paths(self.plan, self.root)
        link = paths["target_link"]
        link.parent.mkdir(parents=True)
        link.symlink_to(os.path.relpath(paths["admission"], link.parent))
        hooks = [link, *paths["dropins"].values()]
        default = paths["default_target"]
        real_unlink = Path.unlink
        attempted = []

        def interrupt_during_hook_removal(path, *arguments, **keywords):
            if path in hooks:
                attempted.append(path)
                if len(attempted) == 2:
                    raise OSError("power cut while releasing workload hooks")
            return real_unlink(path, *arguments, **keywords)

        self.events.clear()
        with mock.patch.object(Path, "unlink", interrupt_during_hook_removal):
            with self.assertRaisesRegex(OSError, "power cut while releasing workload hooks"):
                production.admit(
                    self.plan, object(), journal, root=self.root,
                    finish_boot=lambda *_: None,
                    verifier=lambda *_args, **_kwargs: None,
                    command=self.command,
                )
        self.assertTrue(marker.is_file())
        self.assertEqual(journal.latest()["phase"], "complete")
        recorded = json.loads(marker.read_text())
        expected = production.admission_record(self.plan, MANIFEST)
        expected["admitted_at"] = recorded["admitted_at"]
        self.assertEqual(recorded, expected)
        self.assertEqual(os.readlink(default), f"repart-admission-{TRANSACTION}.target")
        self.assertEqual(len(attempted), 2)
        self.assertFalse(attempted[0].exists())
        self.assertTrue(attempted[1].exists())
        self.assertTrue(link.is_symlink())
        self.assertFalse(self.events)

        real_restore_default = production._restore_default_target
        real_fsync_ancestors = production._fsync_ancestors
        release_order = []

        def fsync_after_hooks(root, affected):
            self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))
            release_order.append("fsync-hook-parents")
            real_fsync_ancestors(root, affected)

        def restore_after_hooks(paths, fence, root):
            self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))
            release_order.append("restore-default")
            real_restore_default(paths, fence, root)

        def command_after_default(*arguments):
            if arguments[:3] == ("systemctl", "--no-block", "start"):
                self.assertEqual(os.readlink(default), original)
                self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))
                release_order.append("start-production")
            elif arguments[:2] == ("systemctl", "daemon-reload"):
                release_order.append("daemon-reload")
            self.command(*arguments)

        with mock.patch.object(production, "_fsync_ancestors", side_effect=fsync_after_hooks), \
                mock.patch.object(production, "_restore_default_target", side_effect=restore_after_hooks):
            production.admit(
                self.plan, object(), journal, root=self.root,
                finish_boot=lambda *_: None,
                verifier=lambda *_args, **_kwargs: None,
                command=command_after_default,
            )
        self.assertEqual(release_order, ["fsync-hook-parents", "restore-default",
                                         "daemon-reload", "start-production"])
        self.assertTrue(marker.is_file())
        self.assertEqual(os.readlink(default), original)
        self.assertFalse(link.exists())
        self.assertFalse(link.is_symlink())
        self.assertTrue(all(not path.exists() for path in paths["dropins"].values()))
        self.assertTrue(paths["target"].is_file())
        self.assertTrue(paths["admission"].is_file())

    def test_admission_marker_cannot_release_hooks_before_durable_commit(self):
        self.install()
        journal = Journal("candidate")
        paths = production._unit_paths(self.plan, self.root)
        paths["marker"].write_text(json.dumps(production.admission_record(self.plan, MANIFEST)))
        verifier = mock.Mock()
        self.events.clear()

        with self.assertRaisesRegex(ValueError, "marker is invalid for the durable transaction phase"):
            production.admit(self.plan, object(), journal, root=self.root,
                             finish_boot=lambda *_: self.fail("boot handoff must wait"),
                             verifier=verifier, command=self.command)

        verifier.assert_not_called()
        self.assertEqual(journal.latest()["phase"], "candidate")
        self.assertEqual(os.readlink(paths["default_target"]), paths["target"].name)
        self.assertTrue(all(path.is_file() for path in paths["dropins"].values()))
        self.assertFalse(self.events)

    def test_unowned_admission_dropins_refuse_before_the_default_target_changes(self):
        directory = self.root / "etc/systemd/system" / f"repart-admission-{TRANSACTION}.service.d"
        directory.mkdir(parents=True)
        (directory / "unexpected.conf").write_text("[Service]\nExecStartPre=/tmp/writer\n")
        default = self.root / "etc/systemd/system/default.target"
        original = os.readlink(default)
        with self.assertRaisesRegex(ValueError, "existing drop-ins"):
            self.install()
        self.assertEqual(os.readlink(default), original)
        self.assertFalse((self.root / "etc/repart" / TRANSACTION).exists())
        self.assertFalse(self.events)

    def test_pre_admission_graph_rejects_workloads_and_activation_targets(self):
        safe = ["local-fs.target", "var.mount", "dev-dm-0.device", "system.slice",
                "systemd-remount-fs.service", "systemd-cryptsetup@luks-data.service",
                "systemd-udevd-control.socket", "systemd-fsckd.socket",
                "systemd-ask-password-console.path"]
        production._check_admission_graph(self.plan, TRANSACTION, safe)
        for unsafe in ("demo.service", "cron.service", "wsl-mnt-guard.service", "worker.timer",
                       "sshd.socket", "watch.path",
                       "sysinit.target", "basic.target", "multi-user.target", "remote-fs.target"):
            with self.subTest(unsafe=unsafe), self.assertRaisesRegex(ValueError, "unapproved unit"):
                production._check_admission_graph(self.plan, TRANSACTION, [unsafe])

    def test_admission_graph_allows_only_its_own_admission_service(self):
        admission = f"repart-admission-{TRANSACTION}.service"
        target = f"repart-admission-{TRANSACTION}.target"
        output = "\n".join((
            "default.target", target, "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service", admission,
        ))
        with mock.patch.object(production, "capture", return_value=output):
            graph = production._admission_graph(self.plan, "default.target")
        self.assertIn(admission, graph)
        self.assertIn("local-fs.target", graph)

        other = f"repart-admission-{'f' * 32}.service"
        with mock.patch.object(production, "capture", return_value=output + "\n" + other):
            with self.assertRaisesRegex(ValueError, "unapproved unit before admission"):
                production._admission_graph(self.plan, "default.target")

    def test_device_alias_drift_does_not_hide_changed_activation_units(self):
        admission = f"repart-admission-{TRANSACTION}.service"
        units = ["default.target", "local-fs.target", "systemd-remount-fs.service",
                 "systemd-udevd.service", "systemd-udev-trigger.service", admission,
                 "home.mount", "dev-disk-by\\x2duuid-test.device"]
        with mock.patch.object(production, "capture", return_value="\n".join(
                [*units, "dev-vdb1.device"])):
            pinned = production._admission_graph(self.plan, "default.target")
        with mock.patch.object(production, "capture", return_value="\n".join(units)):
            observed = production._admission_graph(self.plan, "default.target")
        self.assertTrue(production._same_pinned_admission_graph(pinned, observed))
        self.assertTrue(production._same_pinned_admission_graph(
            pinned, [*observed, "dev-vdc1.device"]))
        self.assertFalse(production._same_pinned_admission_graph(
            pinned, [unit for unit in observed if not unit.startswith("dev-disk-by")]))
        self.assertFalse(production._same_pinned_admission_graph(
            pinned, [unit for unit in observed if unit != "home.mount"]))
        self.assertFalse(production._same_pinned_admission_graph(
            pinned, [unit for unit in observed if unit != "systemd-udevd.service"]))
        self.assertFalse(production._same_pinned_admission_graph(
            pinned, [*observed, "unplanned.mount"]))
        with mock.patch.object(production, "capture", return_value="\n".join(
                [*units, "unapproved.service"])):
            with self.assertRaisesRegex(ValueError, "unapproved unit before admission"):
                production._admission_graph(self.plan, "default.target")

    def test_admission_graph_requests_full_unit_names(self):
        output = "\n".join((
            "default.target", "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service",
            f"repart-admission-{TRANSACTION}.service",
        ))
        with mock.patch.object(production, "capture", return_value=output) as capture:
            production._admission_graph(self.plan, "default.target")
        capture.assert_called_once_with(
            "systemctl", "list-dependencies", "--all", "--plain", "--no-pager", "--full",
            "default.target",
        )

    def test_admission_graph_allows_full_fsck_unit_but_rejects_truncated_name(self):
        fsck = r"systemd-fsck@dev-disk-by\x2duuid-e86d9d84\x2de491\x2d4ef9\x2d8a85\x2d955e4b108467.service"
        output = "\n".join((
            "default.target", "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service",
            f"repart-admission-{TRANSACTION}.service", fsck,
        ))
        with mock.patch.object(production, "capture", return_value=output):
            graph = production._admission_graph(self.plan, "default.target")
        self.assertIn(fsck, graph)

        truncated = fsck[:-10] + "…"
        with mock.patch.object(production, "capture", return_value=output.replace(fsck, truncated)):
            with self.assertRaisesRegex(ValueError, "unapproved unit before admission"):
                production._admission_graph(self.plan, "default.target")

    def test_admission_loads_recorded_snap_policy_before_workloads(self):
        loader = "snapd.apparmor.service"
        mounts = "snapd.mounts.target"
        self.plan["security"] = {"apparmor_enforcing": True, "active_security_services": [loader]}
        production._check_admission_graph(self.plan, TRANSACTION, [loader, mounts, "snapd.mounts-pre.target"])
        target = production._admission_target(self.plan).decode()
        service = production._admission_unit(self.plan).decode()
        self.assertIn(loader, next(line for line in target.splitlines() if line.startswith("Requires=")))
        self.assertIn(loader, next(line for line in service.splitlines() if line.startswith("After=")))
        with self.assertRaisesRegex(ValueError, "unapproved unit.*snapd.service"):
            production._check_admission_graph(self.plan, TRANSACTION, ["snapd.service"])
        self.plan["security"]["active_security_services"] = []
        with self.assertRaisesRegex(ValueError, "unapproved unit.*snapd.mounts.target"):
            production._check_admission_graph(self.plan, TRANSACTION, [mounts])

    def test_audit_rules_dependency_is_scoped_to_active_auditd(self):
        admission = f"repart-admission-{TRANSACTION}.service"
        target = f"repart-admission-{TRANSACTION}.target"
        self.plan["security"] = {"active_security_services": ["auditd.service"]}
        output = "\n".join((
            "default.target", target, "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service", "auditd.service",
            "audit-rules.service", admission,
        ))
        with mock.patch.object(production, "capture", return_value=output):
            graph = production._admission_graph(self.plan, "default.target")
        self.assertIn("audit-rules.service", graph)
        admission_unit = production._admission_unit(self.plan).decode()
        self.assertIn("After=local-fs.target systemd-remount-fs.service systemd-udevd.service "
                      "systemd-udev-trigger.service auditd.service audit-rules.service\n",
                      admission_unit)
        target_unit = production._admission_target(self.plan).decode()
        self.assertIn("auditd.service", target_unit)
        self.assertNotIn("audit-rules.service", target_unit)

        self.plan["security"] = {"active_security_services": []}
        output_without_auditd = "\n".join((
            "default.target", target, "local-fs.target", "systemd-remount-fs.service",
            "systemd-udevd.service", "systemd-udev-trigger.service",
            "audit-rules.service", admission,
        ))
        with mock.patch.object(production, "capture", return_value=output_without_auditd):
            with self.assertRaisesRegex(
                    ValueError, "unapproved unit before admission: audit-rules.service"):
                production._admission_graph(self.plan, "default.target")

    def test_boot_command_line_overrides_that_bypass_the_gate_are_rejected(self):
        for argument in ("systemd.unit=multi-user.target", "systemd.wants=cron.service",
                         "systemd.requires=worker.service", "systemd.run=/usr/local/bin/workload",
                         "rd.systemd.unit=initrd.target", "rd.break=pre-pivot"):
            with self.subTest(argument=argument), self.assertRaisesRegex(ValueError, "boot-time systemd overrides"):
                production._check_systemd_boot_arguments(["ro", argument])
        production._check_systemd_boot_arguments(["ro", "quiet", "selinux=1", "audit=1"])

    def test_admission_orders_after_active_policy_services(self):
        self.plan["security"] = {"active_security_services": ["auditd.service", "usbguard.service"]}
        data = production._admission_unit(self.plan).decode()
        self.assertIn("After=local-fs.target systemd-remount-fs.service systemd-udevd.service "
                      "systemd-udev-trigger.service auditd.service usbguard.service audit-rules.service\n", data)
        target = production._admission_target(self.plan).decode()
        self.assertIn("Requires=local-fs.target systemd-remount-fs.service systemd-udevd.service "
                      "systemd-udev-trigger.service auditd.service usbguard.service "
                      f"repart-admission-{TRANSACTION}.service\n", target)
        self.plan["security"]["apparmor_enforcing"] = True
        self.assertIn("apparmor.service", production._admission_target(self.plan).decode())

    def test_restore_is_committed_before_boot_fallback_and_admission_marker(self):
        default = self.root / "etc/systemd/system/default.target"
        original_default = os.readlink(default)
        self.install()
        journal = Journal("candidate")
        journal.events = self.events

        def verify(plan, disk, aborted):
            self.events.append(("verify", aborted))

        def finish(plan, disk, current_journal):
            self.events.append(("finish", current_journal.latest()["phase"]))

        admitted = production.admit(
            self.plan, object(), journal, root=self.root, finish_boot=finish,
            verifier=verify, command=self.command,
        )
        marker = self.root / "etc/repart" / TRANSACTION / "admitted.json"
        self.assertEqual(json.loads(marker.read_text()), admitted)
        self.assertEqual(journal.latest()["phase"], "complete")
        self.assertEqual(os.readlink(default), original_default)
        self.assertIn(("command", "systemctl", "--no-block", "start", "multi-user.target"), self.events)
        event_names = [event[0] for event in self.events]
        self.assertLess(event_names.index("verify"), event_names.index("persist"))
        self.assertLess(event_names.index("persist"), event_names.index("finish"))
        self.assertLess(event_names.index("finish"), event_names.index("command", event_names.index("finish")))
        self.assertIn("admitted.json", [path.name for path in marker.parent.iterdir()])
        self.assertFalse((self.root / "etc/systemd/system/demo.service.d" /
                          f"90-repart-{TRANSACTION}.conf").exists())
        link = self.root / "etc/systemd/system/multi-user.target.requires" / \
            f"repart-admission-{TRANSACTION}.service"
        self.assertFalse(link.exists())
        self.assertFalse(link.is_symlink())

        second = production.admit(
            self.plan, object(), journal, root=self.root, finish_boot=finish,
            verifier=verify, command=self.command,
        )
        self.assertEqual(second, admitted)

    def test_failed_storage_verification_cannot_commit_or_release(self):
        self.install()
        journal = Journal("candidate")

        def reject(plan, disk, aborted):
            raise ValueError("bad production geometry")

        with self.assertRaisesRegex(ValueError, "bad production geometry"):
            production.admit(self.plan, object(), journal, root=self.root,
                             finish_boot=lambda *_: self.fail("boot handoff must wait"),
                             verifier=reject, command=self.command)
        self.assertEqual(journal.latest()["phase"], "candidate")
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"),
                         f"repart-admission-{TRANSACTION}.target")
        self.assertFalse((self.root / "etc/repart" / TRANSACTION / "admitted.json").exists())

    def test_candidate_refuses_admission_after_default_target_fence_was_removed(self):
        self.install()
        default = self.root / "etc/systemd/system/default.target"
        original = json.loads((self.root / "etc/repart" / TRANSACTION / "fence.json").read_text())[
            "default_target"]["original_link"]
        default.unlink()
        default.symlink_to(original)
        journal = Journal("candidate")
        verifier = mock.Mock()
        with self.assertRaisesRegex(ValueError, "default-deny production boot target"):
            production.admit(self.plan, object(), journal, root=self.root,
                             finish_boot=lambda *_: self.fail("boot handoff must wait"),
                             verifier=verifier, command=self.command)
        verifier.assert_not_called()
        self.assertEqual(journal.latest()["phase"], "candidate")
        self.assertFalse((self.root / "etc/repart" / TRANSACTION / "admitted.json").exists())

    def test_failed_boot_handoff_keeps_service_fence_closed(self):
        self.install()
        journal = Journal("candidate")

        def fail(*args):
            raise OSError("bootloader restoration failed")

        with self.assertRaisesRegex(OSError, "bootloader restoration failed"):
            production.admit(self.plan, object(), journal, root=self.root,
                             finish_boot=fail, verifier=lambda *_args, **_kwargs: None,
                             command=self.command)
        self.assertEqual(journal.latest()["phase"], "complete")
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"),
                         f"repart-admission-{TRANSACTION}.target")
        self.assertFalse((self.root / "etc/repart" / TRANSACTION / "admitted.json").exists())
        self.assertTrue((self.root / "etc/systemd/system/demo.service.d" /
                         f"90-repart-{TRANSACTION}.conf").exists())

    def test_only_pre_admission_replays_require_the_pinned_systemd_graph(self):
        original_link = "../../usr/lib/systemd/system/multi-user.target"
        gate_link = f"repart-admission-{TRANSACTION}.target"
        for phase in ("scheduled", "backed-up", "candidate", "complete", "aborted"):
            with self.subTest(phase=phase):
                case = self.root / phase
                state = case / "etc/repart" / TRANSACTION
                state.mkdir(parents=True)
                default = case / "etc/systemd/system/default.target"
                default.parent.mkdir(parents=True)
                default.symlink_to(gate_link if phase in production.GATED_PHASES else original_link)
                systemd = case / "etc/systemd/system"
                admission = systemd / f"repart-admission-{TRANSACTION}.service"
                target_link = systemd / "multi-user.target.requires" / admission.name
                target_link.parent.mkdir(parents=True)
                paths = {
                    "state": state,
                    "default_target": default,
                    "default_target_temporary": systemd / f".default.target.{TRANSACTION}.tmp",
                    "marker": state / "admitted.json",
                    "plan": state / "plan.json",
                    "manifest": state / "fence.json",
                    "target": systemd / gate_link,
                    "admission": admission,
                    "target_link": target_link,
                    "dropins": {},
                }
                fence = {
                    "transaction": TRANSACTION,
                    "type_dropins": True,
                    "systemd_version": 244,
                    "default_target": {
                        "original_link": original_link,
                        "original_unit": "multi-user.target",
                        "gate_link": gate_link,
                    },
                    "unit_graph": ["dev-vdb1.device", "local-fs.target"],
                }
                journal = Journal(phase)
                if phase in {"complete", "aborted"}:
                    admission_record = production.admission_record(
                        self.plan, MANIFEST, aborted=phase == "aborted")
                    paths["marker"].write_text(json.dumps(admission_record) + "\n")
                with mock.patch.object(production.os, "geteuid", return_value=0), \
                        mock.patch.object(production, "_unit_paths", return_value=paths), \
                        mock.patch.object(production, "_assert_installed", return_value=(paths, fence)), \
                        mock.patch.object(production, "_remove_fence_files"), \
                        mock.patch.object(production, "_fsync_ancestors"), \
                        mock.patch.object(production, "_qualify_pre_admission_services") as qualify, \
                        mock.patch.object(production, "_admission_graph", return_value=["local-fs.target"]) as graph:
                    production.admit(
                        self.plan, object(), journal, root=Path("/"),
                        finish_boot=lambda *_: None, verifier=lambda *_args, **_kwargs: None,
                        command=lambda *_: None,
                    )
                if phase in production.GATED_PHASES:
                    graph.assert_called_once_with(
                        self.plan, "default.target", admission_exemptions=())
                    qualify.assert_called_once_with(
                        self.plan, ["local-fs.target"], admission_exemptions=(),
                        type_dropins=True, systemd_version=244)
                else:
                    graph.assert_not_called()
                    qualify.assert_not_called()

    def test_original_layout_fallback_requires_aborted_record_and_is_never_rewritten(self):
        self.install()
        journal = Journal("scheduled")
        journal.record["manifest"] = None
        calls = []
        production.admit(
            self.plan, object(), journal, root=self.root,
            finish_boot=lambda *_: calls.append("boot-restored"),
            verifier=lambda plan, disk, aborted: calls.append(("verified", aborted)),
            command=self.command,
        )
        marker = json.loads((self.root / "etc/repart" / TRANSACTION / "admitted.json").read_text())
        self.assertEqual(marker["layout"], "original")
        self.assertEqual(journal.latest()["phase"], "aborted")
        self.assertEqual(calls, [("verified", True), "boot-restored"])
        journal.record["phase"] = "rebuilding"
        with self.assertRaisesRegex(ValueError, "not ready"):
            production.admit(self.plan, object(), journal, root=self.root,
                             finish_boot=lambda *_: None,
                             verifier=lambda *_args, **_kwargs: None, command=self.command)

    def test_backed_up_admission_refuses_a_pending_capacity_scratch_receipt(self):
        self.install()
        journal = Journal("backed-up")
        journal.record["capacity_scratch"] = {"source_number": "2"}
        verifier = mock.Mock()
        finish_boot = mock.Mock()
        events_before_admission = list(self.events)

        with self.assertRaisesRegex(ValueError, "capacity.*scratch"):
            production.admit(
                self.plan, object(), journal, root=self.root,
                finish_boot=finish_boot, verifier=verifier, command=self.command,
            )

        verifier.assert_not_called()
        finish_boot.assert_not_called()
        self.assertEqual(journal.events, [])
        self.assertEqual(self.events, events_before_admission)
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/default.target"),
                         f"repart-admission-{TRANSACTION}.target")
        self.assertFalse((self.root / "etc/repart" / TRANSACTION / "admitted.json").exists())
        self.assertTrue((self.root / "etc/systemd/system/demo.service.d" /
                         f"90-repart-{TRANSACTION}.conf").exists())

    def test_backed_up_admission_without_capacity_scratch_receipt_keeps_fallback(self):
        self.install()
        journal = Journal("backed-up")
        calls = []

        admission = production.admit(
            self.plan, object(), journal, root=self.root,
            finish_boot=lambda *_: calls.append("boot"),
            verifier=lambda _plan, _disk, aborted: calls.append(("verified", aborted)),
            command=self.command,
        )

        self.assertEqual(admission["layout"], "original")
        self.assertEqual(journal.latest()["phase"], "aborted")
        self.assertEqual(calls, [("verified", True), "boot"])

    def test_backed_up_admission_preserves_unreceipted_legacy_scratch(self):
        self.plan["filesystems"] = {
            "2": {"type": "ext4", "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179",
                  "member": 0, "partition": 2, "mountpoint": "/home"},
        }
        self.install()
        home = self.root / "home"
        home.mkdir()
        scratch = home / f".repart-capacity-{TRANSACTION}"
        scratch.mkdir(mode=0o700)
        (scratch / "target.img").write_bytes(b"legacy interrupted image")
        journal = Journal("backed-up")
        verifier = mock.Mock()
        finish_boot = mock.Mock()

        with self.assertRaisesRegex(ValueError, "unreceipted capacity rehearsal path"):
            production.admit(
                self.plan, object(), journal, root=self.root,
                finish_boot=finish_boot, verifier=verifier, command=self.command,
            )

        self.assertTrue((scratch / "target.img").exists())
        self.assertEqual(journal.latest()["phase"], "backed-up")
        finish_boot.assert_not_called()

    def test_cleanup_only_removes_unchanged_transaction_owned_unit_files(self):
        self.install()
        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None,
                         verifier=lambda *_args, **_kwargs: None, command=self.command)
        unrelated = self.root / "etc/systemd/system/demo.service.d/local.conf"
        unrelated.write_text("[Service]\nRestart=no\n")
        production.cleanup(self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                           verifier=lambda *_args, **_kwargs: None, command=self.command)
        self.assertTrue(unrelated.exists())
        self.assertFalse((self.root / "etc/systemd/system/demo.service.d" /
                          f"90-repart-{TRANSACTION}.conf").exists())
        self.assertTrue((self.root / "etc/repart" / TRANSACTION / "admitted.json").exists())

    def test_cleanup_refuses_a_changed_fence(self):
        self.install()
        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None,
                         verifier=lambda *_args, **_kwargs: None, command=self.command)
        dropin = self.root / "etc/systemd/system/demo.service.d" / f"90-repart-{TRANSACTION}.conf"
        dropin.write_text("[Unit]\n")
        with self.assertRaisesRegex(ValueError, "owned unit file changed"):
            production.cleanup(self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                               verifier=lambda *_args, **_kwargs: None, command=self.command)
        self.assertTrue(dropin.exists())

    def test_shared_deletion_helper_rechecks_owned_bytes_immediately(self):
        self.install()
        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None,
                         verifier=lambda *_args, **_kwargs: None, command=self.command)
        paths, manifest = production._assert_installed(
            self.plan, self.root, allow_missing_hooks=True, allow_missing_link=True)
        dropin = paths["dropins"]["demo.service"]
        dropin.write_text("[Unit]\n")
        relative = "/" + dropin.relative_to(self.root).as_posix()
        with self.assertRaisesRegex(ValueError, "refusing to remove a changed production unit"):
            production._remove_fence_files(paths, manifest, self.root, only={relative})
        self.assertEqual(dropin.read_text(), "[Unit]\n")

    def test_cleanup_resumes_after_interrupted_unit_removal(self):
        self.install()
        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None,
                         verifier=lambda *_args, **_kwargs: None, command=self.command)
        real_unlink = Path.unlink
        removed = []
        systemd = self.root / "etc/systemd/system"

        def interrupt_after_one(path, *args, **kwargs):
            if path == systemd or systemd in path.parents:
                removed.append(path)
                if len(removed) == 2:
                    raise OSError("simulated interruption during cleanup")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", interrupt_after_one):
            with self.assertRaisesRegex(OSError, "simulated interruption"):
                production.cleanup(
                    self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                    verifier=lambda *_args, **_kwargs: None, command=self.command,
                )

        self.assertFalse(removed[0].exists())
        self.assertTrue(removed[1].exists())
        self.assertTrue((self.root / "etc/repart" / TRANSACTION / "plan.json").exists())

        production.cleanup(
            self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
            verifier=lambda *_args, **_kwargs: None, command=self.command,
        )
        self.assertTrue(all(not path.exists() and not path.is_symlink()
                            for path in removed[1:]))
        self.assertTrue((self.root / "etc/repart" / TRANSACTION / "plan.json").exists())

    def test_cleanup_replay_fsyncs_parents_after_unlink_was_interrupted(self):
        self.install()
        journal = Journal("candidate")
        production.admit(self.plan, object(), journal, root=self.root,
                         finish_boot=lambda *_: None,
                         verifier=lambda *_args, **_kwargs: None, command=self.command)
        paths, fence = production._assert_installed(
            self.plan, self.root, allow_missing_hooks=True, allow_missing_link=True)
        plan_relative = "/" + paths["plan"].relative_to(self.root).as_posix()
        first_removed = self.root / next(relative for relative in fence["files"] if relative != plan_relative).lstrip("/")
        with mock.patch.object(production, "_fsync_directory", side_effect=OSError("power cut before directory fsync")):
            with self.assertRaisesRegex(OSError, "power cut"):
                production.cleanup(self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                                   verifier=lambda *_args, **_kwargs: None, command=self.command)
        self.assertFalse(first_removed.exists())

        synced = []
        real_fsync_directory = production._fsync_directory
        self.events.clear()

        def record_fsync(path):
            synced.append(Path(path))
            self.events.append(("fsync", Path(path)))
            real_fsync_directory(path)

        with mock.patch.object(production, "_fsync_directory", side_effect=record_fsync):
            production.cleanup(self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                               verifier=lambda *_args, **_kwargs: None, command=self.command)
        expected_synced = first_removed.parent if first_removed.parent.exists() else first_removed.parent.parent
        self.assertIn(expected_synced, synced)
        daemon_reload = self.events.index(("command", "systemctl", "daemon-reload"))
        self.assertTrue(all(index < daemon_reload for index, event in enumerate(self.events)
                            if event[0] == "fsync"))

    def test_cleanup_removes_admission_last_and_replays_after_power_cut(self):
        self.install()
        journal = Journal("candidate")
        production.admit(
            self.plan, object(), journal, root=self.root, finish_boot=lambda *_: None,
            verifier=lambda *_args, **_kwargs: None, command=self.command)
        paths = production._unit_paths(self.plan, self.root)
        admission = paths["admission"]
        hooks = [paths["target_link"], *paths["dropins"].values(), *paths["exemptions"].values()]
        real_unlink = Path.unlink

        def check_admission_order(path, *args, **kwargs):
            if path == admission:
                self.assertTrue(all(not hook.exists() and not hook.is_symlink() for hook in hooks))
            return real_unlink(path, *args, **kwargs)

        real_fsync = production._fsync_directory

        def cut_after_admission_fsync(directory):
            real_fsync(directory)
            if Path(directory) == admission.parent and not admission.exists():
                raise OSError("power cut after admission unit unlink")

        with mock.patch.object(Path, "unlink", new=check_admission_order):
            with mock.patch.object(production, "_fsync_directory", side_effect=cut_after_admission_fsync):
                with self.assertRaisesRegex(OSError, "power cut after admission unit unlink"):
                    production.cleanup(
                        self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
                        verifier=lambda *_args, **_kwargs: None, command=self.command)

        state = self.root / "etc/repart" / TRANSACTION
        self.assertFalse(admission.exists())
        self.assertTrue((state / "fence.json").exists())
        self.assertTrue((state / "admitted.json").exists())
        self.assertTrue((state / "plan.json").exists())

        production.cleanup(
            self.plan, root=self.root, journal=journal, disk=object(), confirm_healthy=True,
            verifier=lambda *_args, **_kwargs: None, command=self.command)
        self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))
        self.assertTrue((state / "plan.json").exists())

    def test_rollback_keeps_the_admission_gate_if_a_dropin_delete_fails(self):
        def command(*arguments):
            if arguments[0] == "systemd-analyze":
                return
            self.command(*arguments)

        root = self.root.resolve()
        production.install(self.plan, root=root, command=command)
        paths = production._unit_paths(self.plan, root)
        paths["root"] = root
        paths["fence"] = json.loads(paths["manifest"].read_bytes())
        gate = paths["fence"]["default_target"]["gate_link"]
        self.assertEqual(os.readlink(paths["default_target"]), gate)
        dropin = next(iter(paths["dropins"].values()))
        real_unlink = Path.unlink

        def interrupt(path, *args, **kwargs):
            if path == dropin:
                raise OSError("power cut while removing a workload drop-in")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", interrupt):
            with self.assertRaisesRegex(OSError, "power cut while removing a workload drop-in"):
                production._rollback_unactivated_install(
                    paths, self.plan, self.command, live_systemd=False)
        self.assertEqual(os.readlink(paths["default_target"]), gate)
        self.assertTrue(paths["manifest"].is_file())

    def test_unactivated_rollback_replays_after_admission_unit_last_cut(self):
        self.install()
        paths = production._unit_paths(self.plan, self.root)
        paths["root"] = self.root
        paths["fence"] = json.loads(paths["manifest"].read_bytes())
        admission = paths["admission"]
        hooks = [paths["target_link"], *paths["dropins"].values(), *paths["exemptions"].values()]
        real_fsync = production._fsync_directory

        def cut_after_admission_fsync(directory):
            real_fsync(directory)
            if Path(directory) == admission.parent and not admission.exists():
                raise OSError("power cut after unactivated admission unlink")

        with mock.patch.object(production, "_fsync_directory", side_effect=cut_after_admission_fsync):
            with self.assertRaisesRegex(OSError, "power cut after unactivated admission unlink"):
                production._rollback_unactivated_install(
                    paths, self.plan, self.command, live_systemd=False)

        state = self.root / "etc/repart" / TRANSACTION
        self.assertFalse(admission.exists())
        self.assertFalse((state / "admitted.json").exists())
        self.assertTrue((state / "fence.json").exists())
        self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))

        production.cleanup(
            self.plan, root=self.root, journal=Journal("aborted"), disk=object(),
            confirm_healthy=True, verifier=lambda *_args, **_kwargs: None,
            command=self.command, unactivated=True)
        self.assertTrue(all(not path.exists() and not path.is_symlink() for path in hooks))
        self.assertFalse(admission.exists())
        self.assertTrue((state / "plan.json").exists())


if __name__ == "__main__":
    unittest.main()
