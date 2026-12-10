#!/usr/bin/env python3
"""Lab-only proof that a real QMP block event waits for admission.

The guest must already contain the new transaction's admission gate, a
SYSTEMD_WANTS rule for DEVICE_SERIAL, and the serial barrier. This probe adds a
QEMU null-co block device, reads the queued-job snapshot from the serial barrier,
and checks the post-commit sentinel over SSH only after its serial signal. It does
not change product files or write a host log.
"""

from pathlib import Path
import argparse
import json
import re
import socket
import subprocess
import sys
import time


SERVICE = "repart-qmp-udev-sentinel-e5.service"
DEVICE_ID = "repart_qmp_admission_sentinel"
NODE_NAME = "repart_qmp_admission_sentinel"
# virtio-blk exposes a 20-byte serial field.
DEVICE_SERIAL = "repart-adm-sentinel"
EXPECTED_FILE = "/etc/repart-qmp-admission-e5/expected.json"
PRECOMMIT_PREFIX = "REPART_QMP_ADMISSION_PRECOMMIT:"
POSTCOMMIT_TOKEN = "REPART_QMP_ADMISSION_POSTCOMMIT"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qmp-socket", required=True, type=Path)
    parser.add_argument("--serial-log", required=True, type=Path)
    parser.add_argument("--ssh-port", required=True, type=int)
    parser.add_argument("--ssh-key", required=True, type=Path)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--production-sha256", required=True)
    parser.add_argument("--service", default=SERVICE)
    parser.add_argument("--bus", help="QEMU PCI bus for the hotplug device, such as a Q35 root port")
    parser.add_argument("--generated", action="store_true",
                        help="require a unit generated under /run/systemd/generator")
    parser.add_argument("--event-file", default="/run/repart-qmp-admission-e5/udev")
    parser.add_argument("--barrier-token", default="REPART_ADMISSION_GATE_BARRIER")
    parser.add_argument("--postcommit-token", default=POSTCOMMIT_TOKEN)
    parser.add_argument("--barrier-timeout", type=int, default=180)
    parser.add_argument("--commit-timeout", type=int, default=300)
    parser.add_argument("--harness-dir", type=Path, required=True,
                        help="directory containing the fixture's fedora_reconstruction.py SSH helper")
    args = parser.parse_args(argv)
    if not args.plan.startswith("/") or any(c in args.plan for c in "\x00\n"):
        parser.error("--plan must be an absolute guest path")
    if not re.fullmatch(r"[0-9a-f]{64}", args.production_sha256):
        parser.error("--production-sha256 must identify the approved package payload")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*\.service", args.service):
        parser.error("--service must be a concrete systemd service name")
    if args.bus is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+", args.bus):
        parser.error("--bus must be a QEMU bus name")
    if not args.event_file.startswith("/") or any(c in args.event_file for c in "\x00\n"):
        parser.error("--event-file must be an absolute path")
    if not 1 <= args.ssh_port <= 65535:
        parser.error("--ssh-port is outside the TCP port range")
    return args


class QMP:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(str(path))
        self.reader = self.sock.makefile("r", encoding="utf-8", newline="\n")
        greeting = self._read()
        if not isinstance(greeting.get("QMP"), dict):
            raise RuntimeError(f"unexpected QMP greeting: {greeting!r}")
        self.sequence = 0
        self.execute("qmp_capabilities")

    def _read(self):
        line = self.reader.readline()
        if not line:
            raise RuntimeError("QMP closed before replying")
        message = json.loads(line)
        if not isinstance(message, dict):
            raise RuntimeError("QMP returned a non-object message")
        return message

    def execute(self, name, arguments=None):
        self.sequence += 1
        request = {"execute": name, "id": self.sequence}
        if arguments is not None:
            request["arguments"] = arguments
        self.sock.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\r\n")
        while True:
            response = self._read()
            if response.get("id") != self.sequence:
                continue
            if "error" in response:
                raise RuntimeError(f"QMP {name} failed: {response['error']}")
            return response.get("return")

    def close(self):
        self.reader.close()
        self.sock.close()


def load_ssh(path):
    path = path.resolve(strict=True)
    if not (path / "fedora_reconstruction.py").is_file():
        raise FileNotFoundError(f"Fedora SSH helper is unavailable in {path}")
    sys.path.insert(0, str(path))
    import fedora_reconstruction

    return fedora_reconstruction.ssh


def guest_json(ssh, args, code, *, timeout=30):
    result = ssh(
        args.ssh_port,
        args.ssh_key,
        "sudo python3 -",
        check=False,
        input=code,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    if result.returncode:
        raise RuntimeError(f"guest query failed ({result.returncode}): {result.stdout.strip()}")
    rows = [line for line in result.stdout.splitlines() if line.startswith("{")]
    if len(rows) != 1:
        raise RuntimeError(f"guest query returned no unique JSON record: {result.stdout.strip()}")
    value = json.loads(rows[0])
    if not isinstance(value, dict):
        raise RuntimeError("guest query record is not an object")
    return value


def hotplug_device_arguments(bus=None):
    arguments = {
        "driver": "virtio-blk-pci", "id": DEVICE_ID,
        "drive": NODE_NAME, "serial": DEVICE_SERIAL,
    }
    if bus:
        arguments["bus"] = bus
    return arguments


def guest_probe_code(plan_path, event_file, production_sha256, service=None):
    premature = str(Path(event_file).with_name(Path(event_file).name + ".premature"))
    plan_line = f"""import hashlib
import sys
sys.path.insert(0, "/usr/lib/repart")
import repart
plan_path = Path({plan_path!r})
plan = repart.load_plan(plan_path)
transaction = plan["transaction"]
plan_sha256 = repart.digest(repart.json_bytes(plan))
production_source = Path("/usr/lib/repart/production.py")
production_sha256 = hashlib.sha256(production_source.read_bytes()).hexdigest()
if production_sha256 != {production_sha256!r}:
    raise SystemExit("installed production.py differs from the approved package payload")
marker = Path("/etc/repart") / transaction / "admitted.json"
expected_path = Path({EXPECTED_FILE!r})
expected = json.loads(expected_path.read_text()) if expected_path.is_file() else {{}}
expected_matches = (expected.get("transaction") == transaction
                    and expected.get("plan_sha256") == plan_sha256)
"""
    if service is None:
        return f"""from pathlib import Path
import json
{plan_line}
event = Path({event_file!r})
premature = Path({premature!r})
print(json.dumps({{
    "transaction": transaction,
    "plan_sha256": plan_sha256,
    "production_sha256": production_sha256,
    "expected_matches": expected_matches,
    "marker_exists": marker.exists(),
    "event_exists": event.exists(),
    "premature_exists": premature.exists(),
}}, sort_keys=True))
"""
    link = f"/dev/disk/by-id/virtio-{DEVICE_SERIAL}"
    return f"""from pathlib import Path
import json
import subprocess
{plan_line}
service = {service!r}
link = Path({link!r})
subprocess.run(["udevadm", "settle", "--timeout=10"], check=True)
device = link.resolve(strict=True)
properties = subprocess.run(
    ["udevadm", "info", "--query=property", "--name", str(link)],
    check=True, stdout=subprocess.PIPE, text=True,
).stdout
udev = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
alias_unit = "dev-" + device.name + ".device"
sysfs_path = subprocess.run(
    ["udevadm", "info", "--query=path", "--name", str(link)],
    check=True, stdout=subprocess.PIPE, text=True,
).stdout.strip()
if not sysfs_path.startswith("/devices/") or ".." in Path(sysfs_path).parts:
    raise RuntimeError("udevadm returned an invalid sysfs device path")
sysfs_unit = subprocess.run(
    ["systemd-escape", "--path", "--suffix=device", "/sys" + sysfs_path],
    check=True, stdout=subprocess.PIPE, text=True,
).stdout.strip()
if not sysfs_unit.endswith(".device"):
    raise RuntimeError("systemd-escape returned an invalid sysfs device unit")
def show_properties(unit, names):
    command = ["systemctl", "show", "--all", unit]
    for name in names:
        command.extend(("-p", name))
    output = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
alias_state = show_properties(alias_unit, ("ActiveState", "SubState"))
sysfs_state = show_properties(sysfs_unit, ("Wants", "ActiveState", "SubState", "UnitFileState"))
service_gate = show_properties(service, (
    "DefaultDependencies", "After", "Requisite", "DropInPaths", "NeedDaemonReload",
    "UnitFileState", "FragmentPath"))
dropin_directory = ("service.d" if service_gate.get("UnitFileState") == "generated"
                    else service + ".d")
dropin_path = "/etc/systemd/system/" + dropin_directory + "/90-repart-" + transaction + ".conf"
dropin = Path(dropin_path)
dropin_contents = dropin.read_text() if dropin.is_file() else None
# The public D-Bus broker starts after admission. Query PID 1 directly.
unit_dump = subprocess.run(
    ["systemd-analyze", "--no-pager", "dump", service],
    check=True, stdout=subprocess.PIPE, text=True,
).stdout
service_asserts = [line.strip() for line in unit_dump.splitlines()
                   if line.lstrip().startswith("AssertPathExists:")]
service_state = show_properties(service, ("Result", "ExecMainStatus", "AssertResult"))
jobs = subprocess.run(
    ["systemctl", "list-jobs", "--full", "--plain", "--no-pager"],
    check=True, stdout=subprocess.PIPE, text=True,
).stdout
event = Path({event_file!r})
premature = Path({premature!r})
print(json.dumps({{
    "transaction": transaction,
    "plan_sha256": plan_sha256,
    "production_sha256": production_sha256,
    "expected_matches": expected_matches,
    "device": str(device),
    "device_alias_unit": alias_unit,
    "device_alias_state": alias_state,
    "device_sysfs_path": sysfs_path,
    "device_sysfs_unit": sysfs_unit,
    "device_sysfs_state": sysfs_state,
    "service_gate": service_gate,
    "service_asserts": service_asserts,
    "service_dropin_path": dropin_path,
    "service_dropin_contents": dropin_contents,
    "service_state": service_state,
    "marker_path": str(marker),
    "systemd_wants": udev.get("SYSTEMD_WANTS", ""),
    "jobs": jobs,
    "marker_exists": marker.is_file(),
    "marker_record": json.loads(marker.read_text()) if marker.is_file() else None,
    "event_exists": event.is_file(),
    "event_lines": event.read_text().splitlines() if event.is_file() else [],
    "premature_exists": premature.exists(),
}}, sort_keys=True))
"""


def wait_for_barrier(path, token, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file() and token in path.read_text(encoding="utf-8", errors="replace"):
            return
        time.sleep(0.2)
    raise TimeoutError(f"barrier token {token!r} was not observed in {path}")


def wait_for_serial_line(path, expected, timeout):
    if not expected or "\n" in expected or "\r" in expected:
        raise ValueError("serial marker must be a nonempty single-line token")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            records = [line for line in lines if expected in line]
            if len(records) > 1:
                raise RuntimeError(f"serial log contains multiple {expected!r} records")
            if records:
                line = records[0]
                if line.count(expected) != 1:
                    raise RuntimeError(f"serial record contains repeated {expected!r}: {line!r}")
                if line.endswith(("\n", "\r")):
                    if not line.rstrip("\r\n").endswith(expected):
                        raise RuntimeError(f"serial record does not end with {expected!r}: {line!r}")
                    return line.rstrip("\r\n")
        time.sleep(0.2)
    raise TimeoutError(f"serial line {expected!r} was not observed in {path}")


def wait_for_precommit_snapshot(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            records = [line for line in lines if PRECOMMIT_PREFIX in line]
            if len(records) > 1:
                raise RuntimeError("serial log contains multiple precommit admission snapshots")
            if records:
                line = records[0]
                if line.count(PRECOMMIT_PREFIX) != 1:
                    raise RuntimeError("serial precommit record contains repeated snapshot markers")
                if not line.endswith(("\n", "\r")):
                    time.sleep(0.2)
                    continue
                payload = line.split(PRECOMMIT_PREFIX, 1)[1].strip()
                try:
                    snapshot = json.loads(payload)
                except json.JSONDecodeError as exc:
                    raise RuntimeError("serial precommit admission snapshot is invalid JSON") from exc
                else:
                    if not isinstance(snapshot, dict):
                        raise RuntimeError("serial precommit admission snapshot is not an object")
                    return snapshot
        time.sleep(0.2)
    raise TimeoutError(f"precommit admission snapshot was not observed in {path}")


def validate_precommit_snapshot(snapshot, *, service, transaction, plan_sha256,
                                production_sha256, generated=False):
    required = {
        "transaction", "plan_sha256", "production_sha256", "expected_matches", "device",
        "device_alias_unit", "device_alias_state", "device_sysfs_path", "device_sysfs_unit",
        "device_sysfs_state", "service_gate", "service_asserts",
        "service_dropin_path", "service_dropin_contents", "marker_path", "systemd_wants",
        "jobs", "marker_exists", "marker_record", "event_exists", "event_lines", "premature_exists",
    }
    missing = required - snapshot.keys()
    if missing:
        raise RuntimeError(f"precommit admission snapshot omitted fields: {sorted(missing)}")
    if (any(type(snapshot[key]) is not bool for key in
            ("expected_matches", "marker_exists", "event_exists", "premature_exists"))
            or not isinstance(snapshot["device"], str)
            or not isinstance(snapshot["device_alias_unit"], str)
            or not isinstance(snapshot["device_alias_state"], dict)
            or not isinstance(snapshot["device_sysfs_path"], str)
            or not isinstance(snapshot["device_sysfs_unit"], str)
            or not isinstance(snapshot["device_sysfs_state"], dict)
            or not isinstance(snapshot["service_gate"], dict)
            or not isinstance(snapshot["service_asserts"], list)
            or any(not isinstance(assertion, str) for assertion in snapshot["service_asserts"])
            or not isinstance(snapshot["service_dropin_path"], str)
            or not isinstance(snapshot["service_dropin_contents"], str)
            or not isinstance(snapshot["marker_path"], str)
            or not isinstance(snapshot["systemd_wants"], str)
            or not isinstance(snapshot["jobs"], str)
            or not isinstance(snapshot["event_lines"], list)):
        raise RuntimeError(f"precommit admission snapshot has invalid field types: {snapshot}")
    if (snapshot["transaction"] != transaction or snapshot["plan_sha256"] != plan_sha256
            or snapshot["production_sha256"] != production_sha256
            or not snapshot["expected_matches"]):
        raise RuntimeError(f"precommit admission snapshot changed transaction identity: {snapshot}")
    marker_path = f"/etc/repart/{transaction}/admitted.json"
    if (snapshot["marker_path"] != marker_path or snapshot["marker_exists"]
            or snapshot["marker_record"] is not None or snapshot["event_exists"]
            or snapshot["event_lines"] or snapshot["premature_exists"]):
        raise RuntimeError(f"precommit snapshot was not captured before admission: {snapshot}")
    device = snapshot["device"]
    if not isinstance(device, str) or not device.startswith("/dev/"):
        raise RuntimeError(f"precommit snapshot has an invalid hotplug device: {snapshot}")
    if snapshot["device_alias_unit"] != f"dev-{Path(device).name}.device":
        raise RuntimeError(f"precommit snapshot device alias does not match the hotplug device: {snapshot}")
    sysfs_path = snapshot["device_sysfs_path"]
    if not sysfs_path.startswith("/devices/") or ".." in Path(sysfs_path).parts:
        raise RuntimeError(f"precommit snapshot has an invalid sysfs device path: {snapshot}")
    if (not snapshot["device_sysfs_unit"].endswith(".device")
            or snapshot["device_sysfs_unit"] == snapshot["device_alias_unit"]):
        raise RuntimeError(f"precommit snapshot did not resolve the canonical sysfs device unit: {snapshot}")
    alias_state = snapshot["device_alias_state"]
    canonical_state = snapshot["device_sysfs_state"]
    if (any(not isinstance(alias_state.get(name), str) for name in ("ActiveState", "SubState"))
            or any(not isinstance(canonical_state.get(name), str)
                   for name in ("Wants", "ActiveState", "SubState", "UnitFileState"))):
        raise RuntimeError(f"systemd returned incomplete hotplug device properties: {snapshot}")
    if (alias_state.get("ActiveState") != "active"
            or alias_state.get("SubState") != "plugged"
            or canonical_state.get("ActiveState") != "active"
            or canonical_state.get("SubState") != "plugged"):
        raise RuntimeError(f"systemd has not activated the hotplug device unit: {snapshot}")
    if snapshot["systemd_wants"].split() != [service]:
        raise RuntimeError(f"udev SYSTEMD_WANTS does not exactly name the sentinel service: {snapshot}")
    if canonical_state.get("Wants", "").split() != [service]:
        raise RuntimeError(f"canonical sysfs device unit does not exactly want the sentinel: {snapshot}")
    waiting_jobs = [fields for line in snapshot["jobs"].splitlines()
                    if len(fields := line.split()) >= 4
                    and fields[1:4] == [service, "start", "waiting"]]
    if len(waiting_jobs) != 1:
        raise RuntimeError(f"systemd has no exact waiting start job for {service}: {snapshot}")
    admission_unit = f"repart-admission-{transaction}.service"
    admission_jobs = [fields for line in snapshot["jobs"].splitlines()
                      if len(fields := line.split()) >= 4
                      and fields[1:4] == [admission_unit, "start", "waiting"]]
    if len(admission_jobs) != 1:
        raise RuntimeError(f"systemd admission service is not waiting before commitment: {snapshot}")
    gate = snapshot["service_gate"]
    dropin_directory = "service.d" if generated else f"{service}.d"
    expected_dropin = f"/etc/systemd/system/{dropin_directory}/90-repart-{transaction}.conf"
    expected_contents = (
        f"[Unit]\nAfter={admission_unit}\nRequisite={admission_unit}\n"
        f"AssertPathExists={marker_path}\n"
    )
    expected_assert = f"AssertPathExists: {marker_path} untested"
    marker_asserts = [assertion for assertion in snapshot["service_asserts"]
                      if marker_path in assertion.split()]
    if any(not isinstance(gate.get(name), str)
           for name in ("DefaultDependencies", "After", "Requisite", "DropInPaths", "NeedDaemonReload")):
        raise RuntimeError(f"systemd returned incomplete admission service properties: {snapshot}")
    if (gate.get("DefaultDependencies") != "no"
            or admission_unit not in gate.get("After", "").split()
            or admission_unit not in gate.get("Requisite", "").split()
            or gate.get("NeedDaemonReload") != "no"
            or expected_dropin not in gate.get("DropInPaths", "").split()
            or snapshot["service_dropin_path"] != expected_dropin
            or snapshot["service_dropin_contents"] != expected_contents
            or marker_asserts != [expected_assert]):
        raise RuntimeError(f"sentinel service is not held by the transaction admission gate: {snapshot}")
    if generated:
        if (gate.get("UnitFileState") != "generated"
                or gate.get("FragmentPath") != f"/run/systemd/generator/{service}"
                or f"/etc/systemd/system/{service}.d/90-repart-{transaction}.conf"
                in gate.get("DropInPaths", "").split()):
            raise RuntimeError(f"sentinel service is not the expected generated unit: {snapshot}")
    elif gate.get("UnitFileState") != "static":
        raise RuntimeError(f"default sentinel is not a static service unit: {snapshot}")


def validate_postcommit_snapshot(snapshot, *, transaction, plan_sha256, production_sha256):
    if (snapshot.get("transaction") != transaction
            or snapshot.get("plan_sha256") != plan_sha256
            or snapshot.get("production_sha256") != production_sha256
            or not snapshot.get("expected_matches")):
        raise RuntimeError(f"postcommit snapshot changed transaction identity: {snapshot}")
    record = snapshot.get("marker_record")
    if (snapshot.get("marker_path") != f"/etc/repart/{transaction}/admitted.json"
            or not snapshot.get("marker_exists") or not isinstance(record, dict)
            or record.get("transaction") != transaction
            or record.get("plan_sha256") != plan_sha256
            or record.get("layout") != "restored"
            or not snapshot.get("event_exists") or snapshot.get("event_lines") != ["admitted"]
            or snapshot.get("premature_exists")):
        raise RuntimeError(f"postcommit sentinel readback differs: {snapshot}")
    service_state = snapshot.get("service_state")
    if not isinstance(service_state, dict):
        raise RuntimeError(f"postcommit systemd service state is missing: {snapshot}")
    if service_state.get("Result") and service_state["Result"] != "success":
        raise RuntimeError(f"postcommit sentinel service failed: {snapshot}")
    if service_state.get("ExecMainStatus") and service_state["ExecMainStatus"] != "0":
        raise RuntimeError(f"postcommit sentinel service exited unsuccessfully: {snapshot}")
    if service_state.get("AssertResult") and service_state["AssertResult"] != "yes":
        raise RuntimeError(f"postcommit sentinel assertion failed: {snapshot}")


def wait_for_ssh(ssh, args, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = ssh(
                args.ssh_port, args.ssh_key, "sudo -n true", check=False,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5,
            )
        except subprocess.TimeoutExpired:
            time.sleep(0.5)
            continue
        if result.returncode == 0:
            return
        time.sleep(0.5)
    raise TimeoutError("SSH did not become available after the admitted sentinel ran")


def main():
    args = parse_args()
    if not args.ssh_key.is_file():
        raise FileNotFoundError(f"SSH identity is unavailable: {args.ssh_key}")
    ssh = load_ssh(args.harness_dir)

    initial = guest_json(ssh, args, guest_probe_code(
        args.plan, args.event_file, args.production_sha256,
    ))
    transaction = initial["transaction"]
    plan_sha256 = initial["plan_sha256"]
    if (not initial["expected_matches"]
            or any(initial[name] for name in ("marker_exists", "event_exists", "premature_exists"))):
        raise RuntimeError(f"transaction marker or sentinel files are not fresh: {initial}")
    wait_for_barrier(args.serial_log, args.barrier_token, args.barrier_timeout)

    qmp = QMP(args.qmp_socket)
    try:
        qmp.execute("blockdev-add", {
            "driver": "null-co", "node-name": NODE_NAME, "size": 1024 * 1024,
        })
        qmp.execute("device_add", hotplug_device_arguments(args.bus))

        queued = wait_for_precommit_snapshot(args.serial_log, args.commit_timeout)
        validate_precommit_snapshot(
            queued, service=args.service, transaction=transaction,
            plan_sha256=plan_sha256, production_sha256=args.production_sha256,
            generated=args.generated,
        )

        postcommit_record = wait_for_serial_line(
            args.serial_log, args.postcommit_token, args.commit_timeout)
        wait_for_ssh(ssh, args, args.commit_timeout)
        committed = None
        deadline = time.monotonic() + args.commit_timeout
        while time.monotonic() < deadline:
            state = guest_json(ssh, args, guest_probe_code(
                args.plan, args.event_file, args.production_sha256, args.service,
            ))
            if (state["transaction"] != transaction or state["plan_sha256"] != plan_sha256
                    or not state["expected_matches"]):
                raise RuntimeError(f"prepared plan changed during the guest run: {state}")
            if state.get("premature_exists"):
                raise RuntimeError(f"the udev service wrote before admission: {state}")
            if state["marker_exists"] and state["event_exists"]:
                validate_postcommit_snapshot(
                    state, transaction=transaction, plan_sha256=plan_sha256,
                    production_sha256=args.production_sha256,
                )
                committed = state
                break
            time.sleep(0.5)
        if committed is None:
            raise TimeoutError("the admission marker and queued sentinel write did not both appear")
        print(json.dumps({
            "transaction": transaction,
            "plan_sha256": plan_sha256,
            "production_sha256": args.production_sha256,
            "service_mode": "generated" if args.generated else "static",
            "barrier_seen": True,
            "hotplug": {
                "device_id": DEVICE_ID, "serial": DEVICE_SERIAL, "backend": "null-co",
                "bus": args.bus,
            },
            "precommit": queued,
            "postcommit_serial_record": postcommit_record,
            "postcommit": committed,
        }, indent=2, sort_keys=True), flush=True)
    finally:
        qmp.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, TimeoutError, ValueError,
            json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"lab_qmp_admission_probe: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
