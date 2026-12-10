#!/usr/bin/env python3
"""Qualify active fapolicyd and USBGuard during a Fedora /home reconstruction."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/fedora"
CASE = LAB / "fapolicyd-usbguard-01"
ALLOWED_SERIAL = "REPART-APPROVED-USB"
BLOCKED_SERIAL = "REPART-UNRELATED-USB"
UNTRUSTED_EXECUTABLE = "/opt/repart-policy-untrusted"
MODULES = ("repart", "bootstrap", "partition_table", "donors", "s3_store",
           "filesystems", "production", "inventory", "lvm")
BASELINE = None
PHASES = []
BOOT_REGISTRATION_REBOOTED = False


def load_driver():
    sys.dont_write_bytecode = True
    path = LAB / "fedora_reconstruction.py"
    spec = importlib.util.spec_from_file_location("fedora_reconstruction_policy", path)
    driver = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = driver
    spec.loader.exec_module(driver)
    return driver


def sha256_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalized_usbguard_rules(lines):
    return [line.partition(": ")[2] if line.partition(": ")[0].isdigit() else line
            for line in lines]


def rebuild_seed_without_hostname():
    metadata = CASE / "meta-data"
    lines = [line for line in metadata.read_text().splitlines()
             if not line.startswith("local-hostname:")]
    metadata.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary = CASE / "seed.hostname-free.iso"
    subprocess.run([
        "xorriso", "-as", "mkisofs", "-quiet", "-o", temporary,
        "-V", "cidata", "-J", "-r", CASE / "user-data", metadata,
    ], check=True)
    temporary.replace(CASE / "seed.iso")


def remote(guest, name, script):
    result = guest.ssh("sudo bash -se", check=False, input=script.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=300)
    output = result.stdout.decode("utf-8", errors="replace")
    (CASE / f"{name}.log").write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"{name} failed with status {result.returncode}:\n{output}")
    return output


def configure_policy(guest):
    script = f"""set -Eeuo pipefail
dnf -y --setopt=install_weak_deps=False install fapolicyd usbguard usbutils
dnf clean all
rpm -q fapolicyd usbguard usbutils
python3 - <<'PY'
from pathlib import Path
import re
config = Path('/etc/usbguard/usbguard-daemon.conf')
if not config.is_file():
    raise SystemExit('USBGuard daemon configuration is missing')
text = config.read_text()
for key, value in (
    ('ImplicitPolicyTarget', 'block'),
    ('PresentDevicePolicy', 'apply-policy'),
    ('PresentControllerPolicy', 'keep'),
    ('InsertedDevicePolicy', 'apply-policy'),
):
    pattern = re.compile(r'(?m)^\\s*#?\\s*' + re.escape(key) + r'=.*$')
    matches = list(pattern.finditer(text))
    if len(matches) > 1:
        raise SystemExit(f'ambiguous duplicate USBGuard setting: {{key}}')
    line = f'{{key}}={{value}}'
    text = pattern.sub(line, text, count=1) if matches else text.rstrip() + '\\n' + line + '\\n'
config.write_text(text)
PY
install -d -m 0700 /etc/usbguard
: > /etc/usbguard/rules.conf
chmod 0600 /etc/usbguard/rules.conf
systemctl enable --now fapolicyd.service
systemctl enable --now usbguard.service
systemctl is-active fapolicyd.service usbguard.service
test "$(usbguard get-parameter ImplicitPolicyTarget)" = block
test "$(getenforce)" = Enforcing
approved_line=$(usbguard list-devices --blocked | grep -F '{ALLOWED_SERIAL}')
approved_id=${{approved_line%%:*}}
[[ $approved_id =~ ^[0-9]+$ ]] || {{ echo "cannot parse approved USB device ID: $approved_line"; exit 30; }}
usbguard allow-device --permanent "$approved_id"
usbguard list-rules | grep -F '{ALLOWED_SERIAL}'
opts=$(findmnt -n -o OPTIONS --target /opt)
case ",$opts," in *,noexec,*) echo '/opt is noexec; execution probe would be inconclusive'; exit 31;; esac
install -D -m 0755 /usr/bin/true {UNTRUSTED_EXECUTABLE}
set +e
runuser -u fedora -- {UNTRUSTED_EXECUTABLE} > /run/repart-untrusted-exec.log 2>&1
rc=$?
set -e
printf 'FAPOLICY_UNTRUSTED_EXIT=%s\\n' "$rc"
cat /run/repart-untrusted-exec.log
if [[ $rc == 0 ]]; then echo 'fapolicyd allowed an untrusted executable'; exit 32; fi
systemctl show -p ExecStart fapolicyd.service
! systemctl show -p ExecStart fapolicyd.service | grep -F -- '--permissive'
usbguard list-devices --allowed
usbguard list-devices --blocked
usbguard list-devices --allowed | grep -F '{ALLOWED_SERIAL}'
usbguard list-devices --blocked | grep -F '{BLOCKED_SERIAL}'
"""
    return remote(guest, "policy-setup", script)


def add_product_trust(guest):
    names = " ".join(MODULES)
    script = f"""set -Eeuo pipefail
fapolicyd-cli --file add /usr/lib/repart/
test -x /usr/local/sbin/repart-fedora-probe
# Fedora resolves /usr/local/sbin to /usr/local/bin; trust that exact one-file directory.
test "$(readlink -f /usr/local/sbin/repart-fedora-probe)" = /usr/local/bin/repart-fedora-probe
test "$(find /usr/local/bin -mindepth 1 -maxdepth 1 -type f | wc -l)" -eq 1
fapolicyd-cli --file add /usr/local/bin/
fapolicyd-cli --update
test -f /etc/fapolicyd/fapolicyd.trust
for name in {names}; do
  grep -F "/usr/lib/repart/$name.py" /etc/fapolicyd/fapolicyd.trust
done
grep -F /usr/local/bin/repart-fedora-probe /etc/fapolicyd/fapolicyd.trust
python3 /usr/lib/repart/repart.py inventory --json > /run/repart-policy-inventory.json
"""
    return remote(guest, "product-trust", script)


def policy_state(guest, phase, *, media_expected):
    script = f"""import hashlib
import json
import subprocess
from pathlib import Path

def run(*args):
    return subprocess.check_output(args, text=True).strip()

files = []
for root in (Path('/etc/fapolicyd'), Path('/etc/usbguard')):
    if root.exists():
        for path in sorted(p for p in root.rglob('*') if p.is_file()):
            files.append({{'path': str(path),
                          'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}})
if not files:
    raise SystemExit('policy configuration files are missing')
for unit in ('fapolicyd.service', 'usbguard.service'):
    if run('systemctl', 'is-active', unit) != 'active':
        raise SystemExit(unit + ' is not active')
exec_start = run('systemctl', 'show', '-p', 'ExecStart', 'fapolicyd.service')
if '--permissive' in exec_start:
    raise SystemExit('fapolicyd is running permissively')
if run('getenforce') != 'Enforcing':
    raise SystemExit('SELinux enforcement changed')
if run('usbguard', 'get-parameter', 'ImplicitPolicyTarget') != 'block':
    raise SystemExit('USBGuard implicit target is not block')
allowed = run('usbguard', 'list-devices', '--allowed')
blocked = run('usbguard', 'list-devices', '--blocked')
usbguard_rules = run('usbguard', 'list-rules')
stable_usbguard_rules = [
    line.partition(': ')[2] if line.partition(': ')[0].isdigit() else line
    for line in usbguard_rules.splitlines()
]
if '{BLOCKED_SERIAL}' not in blocked:
    raise SystemExit('the unrelated USB probe is not blocked')
if {str(media_expected)} and '{ALLOWED_SERIAL}' not in allowed:
    raise SystemExit('the approved recovery USB is not allowed')
if '{ALLOWED_SERIAL}' not in usbguard_rules or '{BLOCKED_SERIAL}' in usbguard_rules:
    raise SystemExit('USBGuard has an unexpected persistent device rule')
trust_path = Path('/etc/fapolicyd/fapolicyd.trust')
if not trust_path.is_file():
    raise SystemExit('fapolicyd file trust source is missing')
trust = trust_path.read_text()
for name in {MODULES!r}:
    if '/usr/lib/repart/' + name + '.py' not in trust:
        raise SystemExit('installed product module is not trusted: ' + name)
if '/usr/local/bin/repart-fedora-probe' not in trust:
    raise SystemExit('the fixture production workload is not trusted')
rules = run('fapolicyd-cli', '--list')
mount_options = run('findmnt', '-n', '-o', 'OPTIONS', '--target', '/opt').split(',')
if 'noexec' in mount_options:
    raise SystemExit('/opt became noexec; execution probe would be inconclusive')
Path({UNTRUSTED_EXECUTABLE!r}).write_bytes(Path('/usr/bin/true').read_bytes())
Path({UNTRUSTED_EXECUTABLE!r}).chmod(0o755)
denied = subprocess.run(['runuser', '-u', 'fedora', '--', {UNTRUSTED_EXECUTABLE!r}],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
if denied.returncode == 0:
    raise SystemExit('fapolicyd allowed the unrelated executable')
product = subprocess.run(['python3', '/usr/lib/repart/repart.py', 'inventory', '--json'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
if product.returncode:
    raise SystemExit('trusted product module execution failed: ' + product.stderr)
fanotify = subprocess.run(['ausearch', '-m', 'FANOTIFY', '-ts', 'recent', '-i'],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
avc = subprocess.run(['ausearch', '-m', 'AVC', '-ts', 'recent', '-i'],
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
if {UNTRUSTED_EXECUTABLE!r} in avc.stdout:
    raise SystemExit('SELinux, rather than fapolicyd, denied the execution probe')
print(json.dumps({{
    'phase': {phase!r},
    'services': {{unit: run('systemctl', 'is-active', unit)
                 for unit in ('fapolicyd.service', 'usbguard.service')}},
    'fapolicyd_exec_start': exec_start,
    'fapolicyd_rules_sha256': hashlib.sha256(rules.encode()).hexdigest(),
    'fapolicyd_product_trust': trust.splitlines(),
    'untrusted_execution_exit': denied.returncode,
    'untrusted_execution_message': denied.stdout.strip(),
    'fanotify_audit_mentions_probe': {UNTRUSTED_EXECUTABLE!r} in fanotify.stdout,
    'usbguard_implicit_policy_target': 'block',
    'usbguard_rules_sha256': hashlib.sha256(
        '\\n'.join(stable_usbguard_rules).encode()).hexdigest(),
    'usbguard_rules': stable_usbguard_rules,
    'usbguard_allowed_devices': allowed.splitlines(),
    'usbguard_blocked_devices': blocked.splitlines(),
    'policy_files': files,
}}, sort_keys=True))
"""
    result = guest.ssh("sudo python3 -", input=script, check=False,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                       timeout=180)
    if result.returncode:
        (CASE / f"policy-{phase}.log").write_text(result.stdout, encoding="utf-8")
        raise RuntimeError(f"policy verification failed in {phase}:\n{result.stdout}")
    state = json.loads(result.stdout)
    (CASE / f"policy-{phase}.json").write_text(
        json.dumps(state, indent=2) + "\n", encoding="utf-8")
    if phase != "before-plan":
        baseline = json.loads((CASE / "policy-before-plan.json").read_bytes())
        if state["policy_files"] != baseline["policy_files"]:
            raise RuntimeError(f"policy configuration changed during {phase}")
        if state["fapolicyd_rules_sha256"] != baseline["fapolicyd_rules_sha256"]:
            raise RuntimeError(f"fapolicyd rules changed during {phase}")
        if state["usbguard_implicit_policy_target"] != baseline["usbguard_implicit_policy_target"]:
            raise RuntimeError(f"USBGuard policy changed during {phase}")
        if state["usbguard_rules"] != normalized_usbguard_rules(baseline["usbguard_rules"]):
            raise RuntimeError(f"USBGuard rules changed during {phase}")
    PHASES.append({"phase": phase, "media_expected": media_expected,
                   "untrusted_execution_denied": state["untrusted_execution_exit"] != 0,
                   "configuration_unchanged": phase == "before-plan" or
                       state["policy_files"] == json.loads(
                           (CASE / "policy-before-plan.json").read_bytes())["policy_files"]})
    return state


def install_hooks(driver):
    original_qemu = driver.qemu_command

    def policy_qemu(directory, name, *, port, media, seed):
        command = original_qemu(directory, name, port=port, media=media, seed=seed)
        if media:
            key = "usb-storage,bus=xhci.0,drive=media"
            command[command.index(key)] = key + ",serial=" + ALLOWED_SERIAL
        else:
            command.extend(["-device", "qemu-xhci,id=xhci"])
        command.extend([
            "-drive", f"if=none,id=probe,format=raw,cache=none,file={directory / 'probe.raw'}",
            "-device", "usb-storage,bus=xhci.0,drive=probe,serial=" + BLOCKED_SERIAL,
        ])
        return command

    driver.qemu_command = policy_qemu
    original_record = driver.record_efi

    def record(guest, directory, label):
        global BASELINE, BOOT_REGISTRATION_REBOOTED
        if label == "before-plan":
            configure_policy(guest)
            add_product_trust(guest)
            BASELINE = policy_state(guest, "before-plan", media_expected=True)
            first = original_record(guest, directory, "efi-boot-registration-initial")
            first_line = efi_option_line(first, first["boot_current"])
            if native_fedora_option(first) is None:
                guest.ssh("sudo systemctl reboot", check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=10)
                guest.ready(timeout=360)
                policy_state(guest, "pre-plan-registered-shim", media_expected=True)
                BOOT_REGISTRATION_REBOOTED = True
            snapshot = original_record(guest, directory, label)
            current = snapshot["boot_current"]
            current_line = native_fedora_option(snapshot)
            if current_line is None:
                raise RuntimeError(
                    "Fedora did not boot through its registered shim option before planning")
            directory.joinpath("boot-registration.json").write_text(json.dumps({
                "first_boot_current": first["boot_current"],
                "first_boot_current_entry_sha256": first["entry_sha256"].get(first["boot_current"]),
                "first_boot_current_entry": first_line,
                "rebooted_before_plan": BOOT_REGISTRATION_REBOOTED,
                "plan_boot_current": current,
                "plan_boot_current_entry_sha256": snapshot["entry_sha256"][current],
                "plan_boot_current_entry": current_line,
            }, indent=2) + "\n", encoding="utf-8")
            return snapshot
        return original_record(guest, directory, label)

    driver.record_efi = record
    original_check = driver.production_check

    def production_check(guest, plan, *, require_admission):
        output = original_check(guest, plan, require_admission=require_admission)
        phase = "candidate" if require_admission else "detached"
        policy_state(guest, phase, media_expected=require_admission)
        return output

    driver.production_check = production_check


def efi_option_line(snapshot, number):
    prefix = f"Boot{number}"
    matches = [line for line in snapshot["efibootmgr"].splitlines()
               if line.startswith(prefix)]
    return matches[0] if len(matches) == 1 else None


def native_fedora_option(snapshot):
    line = efi_option_line(snapshot, snapshot["boot_current"])
    if line and " Fedora" in line and r"\EFI\fedora\shimx64.efi" in line:
        return line
    return None


def main():
    global CASE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", default=CASE.name, help="disposable lab output directory name")
    arguments = parser.parse_args()
    if arguments.case in {"", ".", ".."} or Path(arguments.case).name != arguments.case:
        parser.error("--case must be a direct subdirectory name")
    CASE = LAB / arguments.case
    driver = load_driver()
    source_hash = driver.verify_vendor_image()
    if CASE.exists():
        interrupted = (CASE / "stage.serial.log").exists() or (CASE / "stage-resume.serial.log").exists()
        transaction_started = any((CASE / name).exists() for name in (
            "plan.json", "reconstruction.serial.log", "policy-result.json"))
        required = ("machine-uuid", "identity", "identity.pub", "OVMF_VARS.fd",
                    "system.qcow2", "home.raw", "usb.raw", "seed.iso", "probe.raw",
                    "source-proof.json")
        if interrupted or transaction_started or any(not (CASE / name).is_file() for name in required):
            raise FileExistsError(f"refusing to resume a booted or incomplete policy case: {CASE}")
        proof = json.loads((CASE / "source-proof.json").read_bytes())
        if proof.get("source_sha256") != source_hash:
            raise RuntimeError("the disposable case does not reference the verified Fedora source")
        image = json.loads(subprocess.check_output(
            ["qemu-img", "info", "--output=json", CASE / "system.qcow2"], text=True))
        if Path(image["backing-filename"]).resolve() != driver.IMAGE.resolve():
            raise RuntimeError("the prebuilt COW overlay has an unexpected backing image")
    else:
        driver.create_case(CASE, resume=False)
        rebuild_seed_without_hostname()
        with (CASE / "probe.raw").open("xb") as stream:
            stream.truncate(8 * 1024 * 1024)
    inputs = {}
    for name in ("system.qcow2", "home.raw", "usb.raw", "probe.raw",
                 "OVMF_VARS.fd", "seed.iso", "meta-data", "user-data"):
        path = CASE / name
        inputs[name] = {
            "bytes": path.stat().st_size,
            "allocated_bytes": path.stat().st_blocks * 512,
            "sha256": sha256_file(path),
        }
    manifest = {
        "source_image": str(driver.IMAGE),
        "source_sha256": source_hash,
        "inputs": inputs,
        "qemu_ram_mib": 2048,
        "selected_filesystem": "/home ext4",
        "cloud_init_local_hostname": "not specified",
    }
    manifest_path = CASE / "inputs-before-boot.json"
    if manifest_path.exists() and json.loads(manifest_path.read_bytes()) != manifest:
        raise RuntimeError("pre-boot input media changed since its recorded manifest")
    if not manifest_path.exists():
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    script_copy = CASE / "qualification-script.py"
    previous_script = CASE / "qualification-script-attempt-01.py"
    if script_copy.exists() and not previous_script.exists():
        shutil.copyfile(script_copy, previous_script)
    shutil.copyfile(Path(__file__), script_copy)
    (CASE / "source-proof.json").write_text(json.dumps({
        "source_image": str(driver.IMAGE),
        "source_sha256": source_hash,
        "source_integrity": "Fedora-signed CHECKSUM verified with Fedora 45 key",
        "qemu_ram_mib": 2048,
        "selected_filesystem": "/home ext4",
        "cloud_init_local_hostname": "not specified",
        "approved_usb_serial": ALLOWED_SERIAL,
        "blocked_probe_usb_serial": BLOCKED_SERIAL,
    }, indent=2) + "\n", encoding="utf-8")
    install_hooks(driver)
    driver.stage(CASE, resume=True)
    plan = json.loads((CASE / "plan.json").read_bytes())
    if len(plan["filesystems"]) != 1:
        raise RuntimeError(f"expected one selected filesystem: {plan['filesystems']}")
    filesystem = next(iter(plan["filesystems"].values()))
    if filesystem["mountpoint"] != "/home" or filesystem["type"] != "ext4":
        raise RuntimeError(f"unexpected selected filesystem: {filesystem}")
    services = set(plan.get("security", {}).get("active_security_services", ()))
    required = {"fapolicyd.service", "usbguard.service"}
    if not required <= services:
        raise RuntimeError(f"the approved plan omitted active policy services: {sorted(services)}")
    (CASE / "policy-plan.json").write_text(json.dumps({
        "transaction": plan["transaction"],
        "active_security_services": sorted(services),
        "selected_filesystems": plan["filesystems"],
        "before_plan_policy": BASELINE,
    }, indent=2) + "\n", encoding="utf-8")
    modules = LAB.parent.parent / "vendor/root/lib/modules/7.3.6-300.fc45.x86_64"
    if not modules.is_dir():
        raise FileNotFoundError(f"stock Fedora maintenance module tree is missing: {modules}")
    driver.prepare_media(CASE, modules)
    driver.reconstruct(CASE)
    result = json.loads((CASE / "result.json").read_bytes())
    report = {
        "result": "pass",
        "transaction": result["transaction"],
        "distribution": result["distribution"],
        "production_kernel": result["native_kernel"],
        "source_sha256_before_and_after": [source_hash, driver.verify_vendor_image()],
        "qemu_ram_mib": 2048,
        "selected_filesystem": "/home ext4",
        "planned_active_security_services": sorted(services),
        "pre_plan_firmware_registration_reboot": BOOT_REGISTRATION_REBOOTED,
        "policy_phases": PHASES,
        "powercut_matrix": "not run in this focused policy qualification",
    }
    (CASE / "policy-result.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
