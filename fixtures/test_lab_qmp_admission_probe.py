import copy
import json
from pathlib import Path
import tempfile
import unittest

import lab_qmp_admission_probe as probe


TRANSACTION = "08c09cf28a2d496b9b017c077bfc2ac3"
PLAN_SHA256 = "6a" * 32
PRODUCTION_SHA256 = "a0" * 32
SERVICE = "repart-qmp-udev-sentinel-e5.service"
ADMISSION = f"repart-admission-{TRANSACTION}.service"
MARKER = f"/etc/repart/{TRANSACTION}/admitted.json"
DROPIN = f"/etc/systemd/system/{SERVICE}.d/90-repart-{TRANSACTION}.conf"
TYPE_DROPIN = f"/etc/systemd/system/service.d/90-repart-{TRANSACTION}.conf"
DROPIN_TEXT = (
    f"[Unit]\nAfter={ADMISSION}\nRequisite={ADMISSION}\n"
    f"AssertPathExists={MARKER}\n"
)


def precommit_snapshot(generated=False):
    dropin = TYPE_DROPIN if generated else DROPIN
    return {
        "transaction": TRANSACTION,
        "plan_sha256": PLAN_SHA256,
        "production_sha256": PRODUCTION_SHA256,
        "expected_matches": True,
        "device": "/dev/vdc",
        "device_alias_unit": "dev-vdc.device",
        "device_alias_state": {"ActiveState": "active", "SubState": "plugged"},
        "device_sysfs_path": "/devices/pci0000:00/0000:00:02.0/virtio4/block/vdc",
        "device_sysfs_unit": "sys-devices-pci0000:00-0000:00:02.0-virtio4-block-vdc.device",
        "device_sysfs_state": {
            "Wants": SERVICE, "ActiveState": "active", "SubState": "plugged",
            "UnitFileState": "static",
        },
        "service_gate": {
            "DefaultDependencies": "no", "After": f"systemd-journald.socket {ADMISSION} system.slice",
            "Requisite": ADMISSION, "DropInPaths": dropin, "NeedDaemonReload": "no",
            "UnitFileState": "generated" if generated else "static",
            "FragmentPath": (f"/run/systemd/generator/{SERVICE}" if generated
                              else f"/etc/systemd/system/{SERVICE}"),
        },
        "service_asserts": [f"AssertPathExists: {MARKER} untested"],
        "service_dropin_path": dropin,
        "service_dropin_contents": DROPIN_TEXT,
        "service_state": {},
        "marker_path": MARKER,
        "systemd_wants": SERVICE,
        "jobs": (
            "JOB UNIT TYPE STATE\n"
            f"202 {ADMISSION} start waiting\n"
            f"261 {SERVICE} start waiting\n"
        ),
        "marker_exists": False,
        "marker_record": None,
        "event_exists": False,
        "event_lines": [],
        "premature_exists": False,
    }


class AdmissionProbeTests(unittest.TestCase):
    def test_precommit_snapshot_accepts_canonical_device_and_manager_assertion(self):
        probe.validate_precommit_snapshot(
            precommit_snapshot(), service=SERVICE, transaction=TRANSACTION,
            plan_sha256=PLAN_SHA256, production_sha256=PRODUCTION_SHA256,
        )

    def test_generated_service_uses_only_the_type_wide_transaction_gate(self):
        snapshot = precommit_snapshot(generated=True)
        probe.validate_precommit_snapshot(
            snapshot, service=SERVICE, transaction=TRANSACTION,
            plan_sha256=PLAN_SHA256, production_sha256=PRODUCTION_SHA256,
            generated=True,
        )
        with self.assertRaises(RuntimeError):
            probe.validate_precommit_snapshot(
                snapshot, service=SERVICE, transaction=TRANSACTION,
                plan_sha256=PLAN_SHA256, production_sha256=PRODUCTION_SHA256,
            )
        invalid = (
            ("not generated", lambda value: value["service_gate"].update(UnitFileState="static")),
            ("wrong fragment", lambda value: value["service_gate"].update(
                FragmentPath=f"/usr/lib/systemd/system/{SERVICE}")),
            ("unit-specific gate", lambda value: value.update(service_dropin_path=DROPIN)),
        )
        for name, mutate in invalid:
            with self.subTest(name=name):
                changed = copy.deepcopy(snapshot)
                mutate(changed)
                with self.assertRaises(RuntimeError):
                    probe.validate_precommit_snapshot(
                        changed, service=SERVICE, transaction=TRANSACTION,
                        plan_sha256=PLAN_SHA256, production_sha256=PRODUCTION_SHA256,
                        generated=True,
                    )

    def test_precommit_snapshot_fails_closed_on_missing_proof(self):
        cases = (
            ("alias has no canonical want", lambda value: value["device_sysfs_state"].update(Wants="")),
            ("wrong assertion result", lambda value: value.update(service_asserts=[f"AssertPathExists: {MARKER} failed"])),
            ("negated assertion", lambda value: value.update(service_asserts=[f"AssertPathExists: !{MARKER} untested"])),
            ("drop-in is not loaded", lambda value: value["service_gate"].update(DropInPaths="")),
            ("no waiting admission job", lambda value: value.update(jobs=f"JOB UNIT TYPE STATE\n261 {SERVICE} start waiting\n")),
            ("premature write", lambda value: value.update(premature_exists=True)),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                snapshot = copy.deepcopy(precommit_snapshot())
                mutate(snapshot)
                with self.assertRaises(RuntimeError):
                    probe.validate_precommit_snapshot(
                        snapshot, service=SERVICE, transaction=TRANSACTION,
                        plan_sha256=PLAN_SHA256, production_sha256=PRODUCTION_SHA256,
                    )

    def test_prefixed_precommit_record_is_parsed_once(self):
        snapshot = precommit_snapshot()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "serial.log"
            record = json.dumps(snapshot, sort_keys=True)
            path.write_text(
                f"[   14.442783] python3[504]: {probe.PRECOMMIT_PREFIX}{record}\r\n",
                encoding="utf-8",
            )
            self.assertEqual(probe.wait_for_precommit_snapshot(path, 0.1), snapshot)

    def test_precommit_parser_rejects_duplicate_and_malformed_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "serial.log"
            record = json.dumps(precommit_snapshot())
            path.write_text(
                f"python3[1]: {probe.PRECOMMIT_PREFIX}{record}\n"
                f"python3[2]: {probe.PRECOMMIT_PREFIX}{record}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "multiple"):
                probe.wait_for_precommit_snapshot(path, 0.1)
            path.write_text(f"python3[1]: {probe.PRECOMMIT_PREFIX}not-json\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                probe.wait_for_precommit_snapshot(path, 0.1)

    def test_prefixed_postcommit_record_must_be_unique_and_exact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "serial.log"
            path.write_text(
                f"[   20.577120] python3[722]: {probe.POSTCOMMIT_TOKEN}\r\n",
                encoding="utf-8",
            )
            result = probe.wait_for_serial_line(path, probe.POSTCOMMIT_TOKEN, 0.1)
            self.assertTrue(result.endswith(probe.POSTCOMMIT_TOKEN))
            path.write_text(
                f"python3[1]: {probe.POSTCOMMIT_TOKEN}\n"
                f"python3[2]: {probe.POSTCOMMIT_TOKEN}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "multiple"):
                probe.wait_for_serial_line(path, probe.POSTCOMMIT_TOKEN, 0.1)
            path.write_text(f"python3[1]: {probe.POSTCOMMIT_TOKEN} extra\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "does not end"):
                probe.wait_for_serial_line(path, probe.POSTCOMMIT_TOKEN, 0.1)

    def test_postcommit_marker_and_optional_service_results(self):
        snapshot = {
            "transaction": TRANSACTION,
            "plan_sha256": PLAN_SHA256,
            "production_sha256": PRODUCTION_SHA256,
            "expected_matches": True,
            "marker_path": MARKER,
            "marker_exists": True,
            "marker_record": {
                "transaction": TRANSACTION, "plan_sha256": PLAN_SHA256, "layout": "restored",
            },
            "event_exists": True,
            "event_lines": ["admitted"],
            "premature_exists": False,
            "service_state": {"Result": "success", "ExecMainStatus": "0", "AssertResult": "yes"},
        }
        probe.validate_postcommit_snapshot(
            snapshot, transaction=TRANSACTION, plan_sha256=PLAN_SHA256,
            production_sha256=PRODUCTION_SHA256,
        )
        without_optional_properties = copy.deepcopy(snapshot)
        without_optional_properties["service_state"] = {}
        probe.validate_postcommit_snapshot(
            without_optional_properties, transaction=TRANSACTION, plan_sha256=PLAN_SHA256,
            production_sha256=PRODUCTION_SHA256,
        )
        snapshot["service_state"]["ExecMainStatus"] = "1"
        with self.assertRaisesRegex(RuntimeError, "exited unsuccessfully"):
            probe.validate_postcommit_snapshot(
                snapshot, transaction=TRANSACTION, plan_sha256=PLAN_SHA256,
                production_sha256=PRODUCTION_SHA256,
            )

    def test_optional_q35_bus_is_passed_as_a_qmp_device_argument(self):
        defaults = probe.hotplug_device_arguments()
        self.assertNotIn("bus", defaults)
        self.assertEqual(probe.hotplug_device_arguments("rp1")["bus"], "rp1")
        args = probe.parse_args([
            "--qmp-socket", "/tmp/qmp", "--serial-log", "/tmp/serial",
            "--ssh-port", "2222", "--ssh-key", "/tmp/key", "--plan", "/etc/repart/plan.json",
            "--production-sha256", PRODUCTION_SHA256, "--bus", "rp1", "--generated",
            "--harness-dir", "/tmp/harness",
        ])
        self.assertEqual(args.bus, "rp1")
        self.assertTrue(args.generated)

    def test_generated_guest_queries_are_valid_python(self):
        for service in (None, SERVICE):
            with self.subTest(service=service):
                code = probe.guest_probe_code("/etc/repart/plan.json", "/run/event", PRODUCTION_SHA256,
                                              service)
                compile(code, "guest-probe.py", "exec")


if __name__ == "__main__":
    unittest.main()
