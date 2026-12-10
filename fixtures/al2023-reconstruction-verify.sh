#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

(( $# == 6 )) || {
    echo 'Usage: al2023-reconstruction-verify.sh PLAN EFI_SHA256_FILE P127_SHA256 MBR_SHA256 PROBE_LOG EXPECTED_SELINUX_ENFORCE' >&2
    exit 2
}
plan=$1
efi_hashes=$2
original_p127=$3
original_mbr=$4
probe_log=$5
expected_selinux_enforce=$6
disk=/dev/disk/by-id/virtio-repart-stock-target

for command in blkid cpio dd efibootmgr findmnt getenforce grep lsblk python3 rpm rpm2cpio reparture sha256sum sfdisk systemctl tar; do
    command -v "$command" >/dev/null || {
        printf 'verification failed: required command %s is missing\n' "$command" >&2
        exit 1
    }
done
[[ -x /usr/bin/reparture && -s /usr/share/reparture/VERSION ]] || {
    echo 'verification failed: the packaged Reparture CLI is missing' >&2
    exit 1
}

check_value() {
    local label=$1 expected=$2 actual=$3
    if [[ $actual != "$expected" ]]; then
        printf 'verification failed: %s is %s, expected %s\n' "$label" "$actual" "$expected" >&2
        exit 1
    fi
}

expected_kernel=$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["production_distribution"]["running_kernel"])' "$plan")
check_value 'kernel release' "$expected_kernel" "$(uname -r)"
[[ $expected_selinux_enforce == 0 || $expected_selinux_enforce == 1 ]] || {
    echo 'verification failed: EXPECTED_SELINUX_ENFORCE must be 0 or 1' >&2
    exit 2
}
check_value 'SELinux enforce flag' "$expected_selinux_enforce" "$(cat /sys/fs/selinux/enforce)"
if [[ $expected_selinux_enforce == 1 ]]; then
    check_value 'SELinux mode' Enforcing "$(getenforce)"
    grep -Fxq 'SELINUX=enforcing' /etc/selinux/config || {
        echo 'verification failed: SELinux enforcing mode is not persistent in /etc/selinux/config' >&2
        exit 1
    }
else
    check_value 'SELinux mode' Permissive "$(getenforce)"
fi
test -d /sys/firmware/efi/efivars || {
    echo 'verification failed: the production boot is not using UEFI' >&2
    exit 1
}
check_value 'root filesystem type' xfs "$(findmnt -n -o FSTYPE --target /)"
findmnt -rn -o FSTYPE --mountpoint /boot/efi | grep -Fxq vfat || {
    echo 'verification failed: no VFAT filesystem is mounted at /boot/efi' >&2
    exit 1
}
check_value 'partition 1 filesystem type' xfs "$(blkid -p -s TYPE -o value "$disk-part1")"
check_value 'partition 1 filesystem UUID' 3601235f-2aff-4b21-afae-0d837701b2af \
    "$(blkid -p -s UUID -o value "$disk-part1")"
check_value 'partition 1 PARTUUID' 7e9cab39-d0ad-456c-9c21-71b3a9e89702 \
    "$(blkid -s PARTUUID -o value "$disk-part1")"
check_value 'partition 127 PARTUUID' 68f2f85f-2e27-403d-baee-837892343c68 \
    "$(blkid -s PARTUUID -o value "$disk-part127")"
check_value 'partition 128 PARTUUID' 29e76c95-cd1e-4b06-803b-a856f053a8e5 \
    "$(blkid -s PARTUUID -o value "$disk-part128")"
check_value 'partition 128 FAT serial' 2AB7-BD76 "$(blkid -p -s UUID -o value "$disk-part128")"
check_value 'protected p127 checksum' "$original_p127" "$(sha256sum "$disk-part127" | cut -d ' ' -f1)"
check_value 'protected MBR checksum' "$original_mbr" \
    "$(dd if="$disk" bs=512 count=1 status=none | sha256sum | cut -d ' ' -f1)"
sha256sum --check "$efi_hashes"

package_receipt=/var/lib/repart/al2023-package-provenance.txt
native_rpm=/var/lib/repart/al2023-reparture.rpm
source_rpm=/var/lib/repart/al2023-source.rpm
source_rpm_receipt=/var/lib/repart/al2023-source-rpm.sha256
prepared_directory=$(</var/lib/repart/al2023-prepared-directory.txt)
for path in "$package_receipt" "$native_rpm" "$source_rpm" "$source_rpm_receipt" \
    "$prepared_directory/PREPARATION.json" "$prepared_directory/activation/activation.json" \
    "$prepared_directory/activation/image.json"; do
    [[ -s $path ]] || {
        printf 'verification failed: native package evidence is missing: %s\n' "$path" >&2
        exit 1
    }
done
(cd /var/lib/repart && sha256sum --check al2023-source-rpm.sha256)
source_root=$(rpm -qp --qf '%{NAME}-%{VERSION}' "$source_rpm")
filesystems_source_sha256=$(
    rpm2cpio "$source_rpm" | cpio --quiet -i --to-stdout "./$source_root.tar.gz" |
        tar -xzOf - "$source_root/filesystems.py" | sha256sum | cut -d ' ' -f1
)
installed_package=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' reparture)
package_file=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$native_rpm")
check_value 'installed package identity' "$package_file" "$installed_package"
[[ $installed_package == reparture-*.x86_64 && $installed_package == *amzn2023* ]] || {
    printf 'verification failed: package is not a native AL2023 x86_64 RPM: %s\n' "$installed_package" >&2
    exit 1
}
rpm -V reparture > /var/lib/repart/al2023-reparture-verify-after-restore.txt
[[ ! -s /var/lib/repart/al2023-reparture-verify-after-restore.txt ]] || {
    echo 'verification failed: installed package files changed during reconstruction' >&2
    exit 1
}
check_value 'installed package command owner' "$installed_package" \
    "$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' /usr/bin/reparture)"
check_value 'filesystems module package owner' "$installed_package" \
    "$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' /usr/lib/repart/filesystems.py)"
check_value 'native package version command' "$(</usr/share/reparture/VERSION)" "$(reparture version)"
python3 - "$plan" "$disk" "$prepared_directory" "$package_receipt" \
    "$native_rpm" "$source_rpm" "$filesystems_source_sha256" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

sys.path.insert(0, "/usr/lib/repart")
from repart import bind_efi_boot_options, efi_entry_digests, efi_order

plan_path, disk, prepared_directory, receipt_path, rpm_path, srpm_path, filesystems_source_sha256 = sys.argv[1:]
plan = json.loads(Path(plan_path).read_bytes())
prepared = Path(prepared_directory)
receipt = dict(line.split("=", 1) for line in Path(receipt_path).read_text().splitlines() if "=" in line)
preparation = json.loads((prepared / "PREPARATION.json").read_bytes())
activation_bytes = (prepared / "activation/activation.json").read_bytes()
activation = json.loads(activation_bytes)
image_bytes = (prepared / "activation/image.json").read_bytes()
image = json.loads(image_bytes)
sha = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
kernel_package = receipt.get("kernel_package", "")
kernel_package_signature = subprocess.check_output(
    ["rpm", "-q", "--qf", "%{SIGPGP:pgpsig}", kernel_package], text=True).strip()
kernel_package_name = subprocess.check_output(
    ["rpm", "-q", "--qf", "%{NAME}", kernel_package], text=True).strip()
if (receipt.get("source_rpm_sha256") != sha(srpm_path)
        or receipt.get("package_sha256") != sha(rpm_path)
        or receipt.get("package_identity") != receipt.get("installed_identity")
        or receipt.get("kernel_release") != plan["production_distribution"]["running_kernel"]
        or receipt.get("kernel_release") != subprocess.check_output(["uname", "-r"], text=True).strip()
        or receipt.get("kernel_package") != subprocess.check_output(
            ["rpm", "-qf", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}",
             f"/boot/vmlinuz-{receipt.get('kernel_release', '')}"], text=True).strip()
        or receipt.get("source_rpm_identity") != subprocess.check_output(
            ["rpm", "-qp", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", srpm_path], text=True).strip()):
    raise SystemExit("native RPM identity or source provenance differs from the retained artifacts")
plan_hash = sha(plan_path)
activation_hash = sha(prepared / "activation/activation.json")
plan_digest = hashlib.sha256(json.dumps(
    plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True
).encode()).hexdigest()
if (preparation.get("plan_sha256") != plan_hash
        or preparation.get("activation_sha256") != activation_hash
        or sha(prepared / "plan.json") != plan_hash
        or activation.get("plan", {}).get("sha256") != plan_digest
        or activation["files"]["plan.json"]["sha256"] != plan_hash):
    raise SystemExit("restored preparation evidence does not bind the approved plan and activation")
if (image["native_distribution"].get("id") != "amzn"
        or image["native_distribution"].get("version_id") != "2023"
        or image["native_distribution"].get("platform_id") != "platform:al2023"
        or image["native_distribution"].get("id") != plan["production_distribution"].get("id")
        or image["native_distribution"].get("version_id") != plan["production_distribution"].get("version_id")
        or image["kernel_release"] != plan["production_distribution"]["running_kernel"]
        or image["kernel_release"] != subprocess.check_output(["uname", "-r"], text=True).strip()
        or image["kernel_packages"].get("source") != "installed"
        or image["kernel_packages"].get("kernel_release") != image["kernel_release"]
        or f"{kernel_package_name} {kernel_package}" not in image["kernel_packages"].get("packages", [])
        or not kernel_package_signature or kernel_package_signature == "(none)"
        or receipt.get("kernel_package_signature") != kernel_package_signature):
    raise SystemExit("maintenance kernel does not match the installed, signed stock AL2023 kernel package")
os_release = {}
for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
    key, separator, value = line.partition("=")
    if separator and key in {"ID", "VERSION_ID", "PLATFORM_ID"}:
        os_release[key.lower()] = shlex.split(value)[0]
if (os_release.get("id") != image["native_distribution"]["id"]
        or os_release.get("version_id") != image["native_distribution"]["version_id"]
        or os_release.get("platform_id") != image["native_distribution"]["platform_id"]):
    raise SystemExit("restored production os-release does not match the approved native AL2023 identity")
kernel_artifact = image.get("artifacts", {}).get("vmlinuz", {})
activation_kernel = activation["files"].get("vmlinuz", {})
if (not kernel_artifact.get("sha256")
        or kernel_artifact != {key: activation_kernel.get(key) for key in ("bytes", "sha256")}):
    raise SystemExit("approved activation does not bind the exact native kernel artifact")
kernel_candidates = (
    f"/lib/modules/{image['kernel_release']}/vmlinuz",
    f"/usr/lib/modules/{image['kernel_release']}/vmlinuz",
    f"/boot/vmlinuz-{image['kernel_release']}",
)
if not any(Path(path).is_file() and Path(path).stat().st_size == kernel_artifact["bytes"]
           and sha(path) == kernel_artifact["sha256"] for path in kernel_candidates):
    raise SystemExit("restored stock AL2023 kernel files differ from the approved native artifact")
kernel_config = image.get("kernel_config", {})
config_candidates = (
    f"/lib/modules/{image['kernel_release']}/config",
    f"/usr/lib/modules/{image['kernel_release']}/config",
    f"/boot/config-{image['kernel_release']}",
)
if not kernel_config.get("sha256") or not any(
        Path(path).is_file() and Path(path).stat().st_size == kernel_config["bytes"]
        and sha(path) == kernel_config["sha256"] for path in config_candidates):
    raise SystemExit("restored stock AL2023 kernel configuration differs from the approved native artifact")
for source, path, package_field in (("reparture", "/usr/bin/reparture", "launcher_sha256"),
                                    ("VERSION", "/usr/share/reparture/VERSION", "version_sha256")):
    if image["sources"][source]["sha256"] != sha(path) or receipt.get(package_field) != sha(path):
        raise SystemExit(f"native maintenance base does not bind the installed package bytes: {source}")
filesystems_sha256 = sha("/usr/lib/repart/filesystems.py")
if (image["sources"].get("filesystems.py", {}).get("sha256") != filesystems_sha256
        or receipt.get("filesystems_sha256", filesystems_sha256) != filesystems_sha256
        or receipt.get("filesystems_package_sha256", filesystems_sha256) != filesystems_sha256
        or receipt.get("filesystems_source_sha256") != filesystems_source_sha256):
    raise SystemExit("installed filesystems.py does not match the pinned source RPM payload")
if (activation["files"]["image.json"]["sha256"] != sha(prepared / "activation/image.json")
        or activation["files"]["image.json"]["bytes"] != len(image_bytes)):
    raise SystemExit("approved recovery artifacts do not bind the native maintenance image")
table = json.loads(subprocess.check_output(
    ["sfdisk", "--json", disk], text=True
))["partitiontable"]
assert table["label"] == "gpt", table

parts = {}
for part in table["partitions"]:
    match = re.search(r"(\d+)$", part["node"])
    assert match, part
    parts[int(match.group(1))] = part

assert parts[1]["start"] == 24576 and parts[1]["size"] == 52207583, parts[1]
assert parts[127]["start"] == 22528 and parts[127]["size"] == 2048, parts[127]
assert parts[128]["start"] == 52232159 and parts[128]["size"] == 196608, parts[128]
assert parts[1]["start"] + parts[1]["size"] == parts[128]["start"], (parts[1], parts[128])
assert parts[127]["uuid"].lower() == "68f2f85f-2e27-403d-baee-837892343c68", parts[127]
assert parts[128]["uuid"].lower() == "29e76c95-cd1e-4b06-803b-a856f053a8e5", parts[128]
assert parts[128]["type"].lower() == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", parts[128]
assert plan["boot"]["mode"] == "uefi", plan["boot"]

boot = plan["boot"]
active_order, current = efi_order()
bindings = {approved.lower(): live.lower() for approved, live in
            bind_efi_boot_options(boot, efi_entry_digests()).items()}
original_order = boot["order"].lower().split(",")
assert set(bindings) == set(original_order), "an approved EFI load option is missing or ambiguous"
projected_order = [bindings[entry] for entry in original_order]
assert active_order.lower().split(",") == projected_order, (
    f"BootOrder {active_order!r} does not match the approved EFI load-option digest "
    f"projection {projected_order!r}")
assert current.lower() == bindings[boot["original"].lower()], (
    "BootCurrent does not identify the approved original production load option")
firmware = subprocess.check_output(["efibootmgr", "--verbose"], text=True)
transaction_entries = set(re.findall(
    rf"^Boot([0-9A-Fa-f]{{4}})\*?[ \t]+Repart {re.escape(plan['transaction'])}(?:[ \t]|$)",
    firmware,
    re.MULTILINE,
))
assert not set(active_order.lower().split(",")).intersection(
    entry.lower() for entry in transaction_entries), firmware
print("UEFI selected the approved original EFI load option; its digest-projected BootOrder matches and recovery remains outside it.")
PY

test "$(systemctl is-active sshd.service)" = active
test "$(systemctl is-active repart-fixture-admission-probe.service)" = active
test "$(systemctl show -p ExecMainStatus --value repart-fixture-admission-probe.service)" = 0
transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$plan")
marker="/etc/repart/$transaction/admitted.json"
test -s "$marker"
grep -Fq "transaction=$transaction admitted=yes" "$probe_log"
marker_sha=$(sha256sum "$marker" | cut -d ' ' -f1)
grep -Fq "marker_sha256=$marker_sha" "$probe_log"

state=$(reparture status "$plan")
printf '%s\n' "$state"
printf '%s\n' "$state" | grep -Fq '"phase": "complete"'
printf 'Production admission probe: '
cat "$probe_log"
printf 'SELinux enforce mode: '
if [[ -r /sys/fs/selinux/enforce ]]; then cat /sys/fs/selinux/enforce; else echo unavailable; fi
printf 'Probe executable label: '
ls -Z /usr/local/bin/al2023-admission-probe
sfdisk --dump "$disk"
findmnt --target /
findmnt --mountpoint /boot/efi
df -h / /boot/efi
efibootmgr -v
