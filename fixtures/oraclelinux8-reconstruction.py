#!/usr/bin/env python3
"""Reconstruct an Oracle Linux 8.10 installation booted with native RHCK."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tarfile
import time
import uuid


PROJECT = Path(__file__).resolve().parents[1]
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/oracle-linux-8.10"
IMAGE = LAB / "OL8U10_x86_64-kvm-b287.qcow2"
OVMF_CODE = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")
IMAGE_SHA256 = "cf9eb243b7390311f1e2896e3e6849241e521e6592c8be9907956e3a6cee1f0c"
MIB = 1024 * 1024
SECTOR = 512
SYSTEM_SERIAL = "repart-ol8-system"
HOME_SERIAL = "repart-ol8-home"
HOME_UUID = "b5d993f2-1c8c-4bf8-b648-5814a10b5bd6"
HOME_PARTUUID = "e0cf6db8-7588-44c2-8c0f-a02efb99e93d"
MEDIA_UUID = "9A41-7B20"
MEDIA_ID = "9A417B20"
DONOR_UUID = "4b6af350-c3a7-44a0-b350-93371c8d5f76"
HOME_SOURCE_START = 2048
HOME_SOURCE_SIZE = 1048576
HOME_TARGET_START = 8192
HOME_TARGET_SIZE = 1572864
USB_PARTITION_START = 788480
USB_PARTITION_SIZE = 2357214
USB_TOTAL_MIB = 1536
MODULES = ("repart", "bootstrap", "partition_table", "donors", "s3_store",
           "filesystems", "production", "inventory", "lvm")


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def capture(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def used_bytes(path):
    return sum(item.stat().st_blocks * SECTOR for item in path.rglob("*") if item.is_file())


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def ssh(port, key, command, *, check=True, timeout=30, **kwargs):
    arguments = [
        "ssh", "-p", str(port), "-i", str(key), "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "opc@127.0.0.1", command,
    ]
    return subprocess.run(arguments, check=check, timeout=timeout, **kwargs)


def make_seed(directory, key):
    public_key = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    (directory / "user-data").write_text(
        "#cloud-config\nssh_pwauth: false\nsystem_info:\n"
        "  default_user:\n    name: opc\n"
        f"ssh_authorized_keys:\n  - {public_key}\n",
        encoding="utf-8",
    )
    (directory / "meta-data").write_text(
        f"instance-id: repart-ol810-{uuid.uuid4().hex}\n"
        "local-hostname: repart-ol810-qualification\n",
        encoding="utf-8",
    )
    run("xorriso", "-as", "mkisofs", "-quiet", "-o", directory / "seed.iso",
        "-V", "cidata", "-J", "-r", directory / "user-data", directory / "meta-data")


def create_home_disk(path):
    with path.open("xb") as output:
        output.truncate(1536 * MIB)
    table = (
        "label: gpt\nunit: sectors\n"
        f"{path}1 : start={HOME_SOURCE_START}, size={HOME_SOURCE_SIZE}, "
        f"type=linux, uuid={HOME_PARTUUID}, name=\"home\"\n"
    )
    run("sfdisk", "--quiet", "--wipe", "never", "--wipe-partitions", "never",
        path, input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", path)
    try:
        run("udevadm", "settle")
        run("mkfs.ext4", "-q", "-F", "-m", "0", "-U", HOME_UUID,
            "-L", "repart-ol8-home", "-O", "^orphan_file", f"{device}p1")
    finally:
        run("losetup", "--detach", device)


def verify_media(directory):
    media = directory / "usb.raw"
    table = json.loads(run("sfdisk", "--json", media, stdout=subprocess.PIPE,
                           text=True).stdout)["partitiontable"]
    partitions = {entry["start"]: entry for entry in table["partitions"]}
    if (partitions.get(2048, {}).get("size") != 786432 or
            partitions.get(USB_PARTITION_START, {}).get("size") != USB_PARTITION_SIZE):
        raise RuntimeError("the recovery USB and donor partition geometry differs from this fixture")
    device = capture("losetup", "--read-only", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        if capture("blkid", "-s", "UUID", "-o", "value", f"{device}p1") != MEDIA_UUID:
            raise RuntimeError("the recovery FAT volume ID differs from this fixture")
        if capture("blkid", "-s", "UUID", "-o", "value", f"{device}p2") != DONOR_UUID:
            raise RuntimeError("the donor filesystem UUID differs from this fixture")
    finally:
        run("losetup", "--detach", device)


def create_media(directory):
    media = directory / "usb.raw"
    if media.exists():
        verify_media(directory)
        return
    with media.open("xb") as output:
        output.truncate(USB_TOTAL_MIB * MIB)
    table = (
        "label: gpt\nunit: sectors\n"
        f"{media}1 : start=2048, size=786432, "
        "type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b, name=\"repart recovery\"\n"
        f"{media}2 : start={USB_PARTITION_START}, size={USB_PARTITION_SIZE}, "
        f"type=linux, uuid={DONOR_UUID}, name=\"repart donor\"\n"
    )
    run("sfdisk", "--quiet", "--wipe", "never", "--wipe-partitions", "never",
        media, input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        run("mkfs.fat", "-F", "32", "-i", MEDIA_ID, f"{device}p1")
        run("mkfs.ext4", "-q", "-F", "-m", "0", "-U", DONOR_UUID,
            "-L", "repart-ol8-donor", "-O", "^orphan_file", f"{device}p2")
    finally:
        run("losetup", "--detach", device)
    verify_media(directory)


def reset_recovery_partition(directory):
    media = directory / "usb.raw"
    device = capture("losetup", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        run("mkfs.fat", "-F", "32", "-i", MEDIA_ID, f"{device}p1")
    finally:
        run("losetup", "--detach", device)
    verify_media(directory)


def qemu_command(directory, name, *, port, media, seed):
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
        "-smp", "2", "-m", "2048", "-display", "none", "-monitor", "none",
        "-smbios", f"type=1,uuid={directory.joinpath('machine-uuid').read_text().strip()},serial=repart-ol8",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,file={directory / 'OVMF_VARS.fd'}",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-chardev", f"file,id=serial,path={directory / (name + '.serial.log')}",
        "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={directory / 'system.qcow2'}",
        "-device", f"virtio-blk-pci,drive=system,serial={SYSTEM_SERIAL}",
        "-drive", f"if=none,id=home,format=raw,cache=none,file={directory / 'home.raw'}",
        "-device", f"virtio-blk-pci,drive=home,serial={HOME_SERIAL}",
    ]
    if seed:
        command.extend([
            "-drive", f"if=none,id=seed,format=raw,readonly=on,file={directory / 'seed.iso'}",
            "-device", "ide-cd,drive=seed",
        ])
    if media:
        command.extend([
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"if=none,id=media,format=raw,cache=none,file={directory / 'usb.raw'}",
            "-device", "usb-storage,bus=xhci.0,drive=media",
        ])
    return command


class Guest:
    def __init__(self, directory, name, *, media=False, seed=False):
        self.directory = directory
        self.port = available_port()
        self.command = qemu_command(directory, name, port=self.port, media=media, seed=seed)
        self.serial = directory / f"{name}.serial.log"
        self.errors = directory / f"{name}.qemu.log"

    def __enter__(self):
        self.errors.with_suffix(".argv").write_text(shlex.join(self.command) + "\n",
                                                   encoding="utf-8")
        with self.errors.open("wb") as output:
            self.process = subprocess.Popen(self.command, stdin=subprocess.DEVNULL,
                                            stdout=output, stderr=subprocess.STDOUT)
        return self

    def __exit__(self, *_exc):
        if self.process.poll() is None:
            try:
                self.ssh("sudo systemctl poweroff", check=False, timeout=10,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.process.wait(timeout=30)
                return
            except (OSError, subprocess.TimeoutExpired):
                pass
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def alive(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"QEMU exited {self.process.returncode}; inspect {self.serial} and {self.errors}")

    def ssh(self, command, *, check=True, **kwargs):
        return ssh(self.port, self.directory / "identity", command, check=check, **kwargs)

    def ready(self, timeout=360):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh("sudo -n true", check=False, timeout=4,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                self.ssh("sudo cloud-init status --wait", timeout=timeout,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
            time.sleep(1)
        raise TimeoutError(f"Oracle Linux SSH did not become ready; inspect {self.serial}")

    def wait_line(self, text, timeout=900):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            if self.serial.exists() and text in self.serial.read_text(errors="replace"):
                return
            time.sleep(0.25)
        raise TimeoutError(f"{text!r} was absent from {self.serial}")

    def reboot_to_rhck(self, timeout=300):
        self.ssh("sudo systemctl reboot", check=False, timeout=10,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh("uname -r", check=False, timeout=4,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            if result.returncode == 0 and result.stdout.strip().startswith("4.18.0-"):
                self.ready(timeout=max(20, int(deadline - time.monotonic())))
                return result.stdout.strip()
            time.sleep(1)
        raise TimeoutError(f"Oracle Linux did not boot RHCK 4.18; inspect {self.serial}")

    def stop(self):
        self.ssh("sudo systemctl poweroff", check=False,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.process.wait(timeout=90)
        if self.process.returncode:
            raise RuntimeError(f"QEMU did not shut down cleanly; inspect {self.serial} and {self.errors}")


def verify_vendor_image():
    if not IMAGE.is_file():
        raise FileNotFoundError(f"download the official Oracle image into {IMAGE}")
    if sha256(IMAGE) != IMAGE_SHA256:
        raise RuntimeError("Oracle Linux image differs from the checksum published by Oracle")
    listing = (LAB / "vendor/oracle-linux-templates.html").read_text(
        encoding="utf-8", errors="replace")
    if IMAGE_SHA256 not in listing or IMAGE.name not in listing:
        raise RuntimeError("the retained Oracle vendor page does not identify this image and checksum")
    if IMAGE.stat().st_mode & 0o222:
        raise RuntimeError("the verified Oracle backing image must remain read-only")
    return sha256(IMAGE)


def create_case(directory, resume):
    verify_vendor_image()
    if resume:
        required = ("machine-uuid", "identity", "identity.pub", "OVMF_VARS.fd",
                    "system.qcow2", "home.raw", "usb.raw", "seed.iso")
        if not directory.is_dir() or any(not (directory / name).is_file() for name in required):
            raise FileNotFoundError("resume requires the existing disposable OL8 guest artifacts")
        return
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "machine-uuid").write_text(str(uuid.uuid4()) + "\n", encoding="utf-8")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / "identity")
    (directory / "OVMF_VARS.fd").write_bytes(OVMF_VARS.read_bytes())
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", IMAGE,
        directory / "system.qcow2")
    create_home_disk(directory / "home.raw")
    create_media(directory)
    make_seed(directory, directory / "identity")


def record_efi(guest, directory, label):
    text = guest.ssh("sudo efibootmgr -v", stdout=subprocess.PIPE, text=True).stdout
    remote_probe = r"""sudo python3 - <<'PY'
import glob
import hashlib
import json
import os

root = "/sys/firmware/efi/efivars"
guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
variables = {}
for name in ("BootOrder", "BootCurrent"):
    matches = glob.glob(os.path.join(root, name + "-" + guid))
    if len(matches) != 1:
        raise SystemExit("expected exactly one " + name + " efivar, found " + str(len(matches)))
    data = open(matches[0], "rb").read()
    variables[name] = {
        "file": os.path.basename(matches[0]),
        "sha256": hashlib.sha256(data).hexdigest(),
        "raw_hex": data.hex(),
    }
entries = {}
for path in glob.glob(os.path.join(root, "Boot????-" + guid)):
    number = os.path.basename(path)[4:8].upper()
    data = open(path, "rb").read()
    entries[number] = hashlib.sha256(data).hexdigest()
print(json.dumps({"raw_variables": variables, "entry_sha256": entries}, sort_keys=True))
PY"""
    raw = guest.ssh(remote_probe, stdout=subprocess.PIPE, text=True).stdout
    raw_data = json.loads(raw)
    order_match = re.search(r"^BootOrder:\s*([0-9A-Fa-f,]+)$", text, re.MULTILINE)
    current_match = re.search(r"^BootCurrent:\s*([0-9A-Fa-f]{4})$", text, re.MULTILINE)
    if not order_match or not current_match:
        raise RuntimeError("efibootmgr did not report both BootOrder and BootCurrent")
    snapshot = {
        **raw_data,
        "boot_order": [number.upper() for number in order_match.group(1).split(",")],
        "boot_current": current_match.group(1).upper(),
        "efibootmgr": text,
    }
    (directory / f"efi-{label}.txt").write_text(
        text + "\n--- raw BootOrder, BootCurrent and option hashes ---\n" + raw,
        encoding="utf-8",
    )
    (directory / f"efi-{label}.json").write_text(json.dumps(snapshot, indent=2) + "\n",
                                                  encoding="utf-8")
    return snapshot


def verify_planned_efi(plan, snapshot):
    boot = plan["boot"]
    planned_order = [number.upper() for number in boot["order"].split(",")]
    if snapshot["boot_order"] != planned_order:
        raise RuntimeError(f"planned BootOrder {planned_order} differs from live {snapshot['boot_order']}")
    if snapshot["boot_current"] != boot["original"].upper():
        raise RuntimeError("live BootCurrent differs from the planned production entry")
    for number, digest in boot["entry_digests"].items():
        if snapshot["entry_sha256"].get(number.upper()) != digest:
            raise RuntimeError(f"live EFI option Boot{number} differs from its planned SHA-256")


def verify_production_efi(plan, snapshot, label):
    boot = plan["boot"]
    expected = boot["entry_digests"]
    original = boot["original"].upper()
    original_digest = expected.get(original)
    if not original_digest:
        raise RuntimeError("the plan does not contain the original production EFI option hash")
    matches = [number for number, digest in snapshot["entry_sha256"].items()
               if digest == original_digest]
    if len(matches) != 1:
        raise RuntimeError(f"{label}: planned production EFI identity is missing or ambiguous")
    if snapshot["boot_current"] != matches[0]:
        raise RuntimeError(f"{label}: BootCurrent does not resolve to the planned production entry")
    mapped = {}
    for old_number, digest in expected.items():
        candidates = [number for number, live_digest in snapshot["entry_sha256"].items()
                      if live_digest == digest]
        if old_number.upper() in candidates:
            mapped[old_number.upper()] = old_number.upper()
        elif len(candidates) == 1:
            mapped[old_number.upper()] = candidates[0]
    wanted = [mapped[number.upper()] for number in boot["order"].split(",")
              if number.upper() in mapped]
    live_mapped = [number for number in snapshot["boot_order"] if number in set(mapped.values())]
    if live_mapped != wanted:
        raise RuntimeError(f"{label}: planned EFI entry relative order changed: expected {wanted}, got {live_mapped}")
    return {
        "planned_boot_order": [number.upper() for number in boot["order"].split(",")],
        "live_boot_order": snapshot["boot_order"],
        "planned_boot_current": original,
        "live_boot_current": snapshot["boot_current"],
        "original_production_entry_sha256": original_digest,
        "live_original_production_entry_number": matches[0],
        "planned_entry_sha256": expected,
        "live_entry_sha256": snapshot["entry_sha256"],
        "matched_plan_to_live_entry_numbers": mapped,
        "raw_bootorder_sha256": snapshot["raw_variables"]["BootOrder"]["sha256"],
        "raw_bootcurrent_sha256": snapshot["raw_variables"]["BootCurrent"]["sha256"],
    }


def configure_native_guest(guest, directory):
    current_probe = guest.ssh(
        "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
        "printf 'KERNEL '; uname -r; printf 'SELINUX '; getenforce; "
        "printf 'PYTHON '; python3 --version; "
        "printf 'ROOT '; findmnt -n -o FSTYPE,OPTIONS --target /",
        stdout=subprocess.PIPE, text=True,
    ).stdout
    if "RELEASE ol 8.10" not in current_probe or "SELINUX Enforcing" not in current_probe:
        raise RuntimeError(f"guest is not OL8.10 with enforcing SELinux:\n{current_probe}")
    stock_probe = directory / "stock-boot-probe.txt"
    if stock_probe.exists():
        initial = stock_probe.read_text(encoding="utf-8")
        if "RELEASE ol 8.10" not in initial or "KERNEL 5.15.0-" not in initial:
            raise RuntimeError("preserved first-boot evidence does not identify the stock OL8.10 UEK image")
    else:
        initial = current_probe
        stock_probe.write_text(initial, encoding="utf-8")

    install = r"""set -Eeuo pipefail -x
test "$(getenforce)" = Enforcing
dnf -y module enable python39:3.9
dnf -y install python39 python39-pyyaml httpd kernel
dnf clean all
test "$(python3.9 -c 'import yaml; print("yaml-ok")')" = yaml-ok
test "$(getenforce)" = Enforcing
rhck=$(find /boot -maxdepth 1 -type f -name 'vmlinuz-4.18.0-*.x86_64' -printf '%f\n' | sort -V | tail -n 1)
test -n "$rhck"
grubby --set-default "/boot/$rhck"
printf 'RHCK_IMAGE=/boot/%s\n' "$rhck"
printf 'RHCK_PACKAGE=%s\n' "$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' kernel-core)"
printf 'SELINUX=%s\n' "$(getenforce)"
printf 'PYTHON39=%s\n' "$(python3.9 --version 2>&1)"
rpm -qa 'kernel*' | sort -V
"""
    result = guest.ssh("sudo bash -se", check=False, input=install.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=900)
    output = result.stdout.decode("utf-8", errors="replace")
    attempt = len(list(directory.glob("native-rhck-install-attempt-*.log"))) + 1
    (directory / f"native-rhck-install-attempt-{attempt:02}.log").write_text(
        output, encoding="utf-8")
    (directory / "native-rhck-install.log").write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Oracle RHCK/Python installation failed ({result.returncode}); "
                           f"see {directory / 'native-rhck-install.log'}:\n{output}")
    kernel_match = re.search(r"^RHCK_IMAGE=/boot/(vmlinuz-4\.18\.0-[^\n]+)$", output, re.MULTILINE)
    package_match = re.search(r"^RHCK_PACKAGE=(kernel-core-[^\n]+)$", output, re.MULTILINE)
    if not kernel_match or not package_match:
        raise RuntimeError("Oracle did not report the installed RHCK package and image")
    expected_kernel = kernel_match.group(1).removeprefix("vmlinuz-")
    running = guest.ssh("uname -r", stdout=subprocess.PIPE, text=True).stdout.strip()
    if not running.startswith("4.18.0-"):
        guest.reboot_to_rhck()
    running = guest.ssh("uname -r", stdout=subprocess.PIPE, text=True).stdout.strip()
    if running != expected_kernel:
        raise RuntimeError(f"booted kernel {running} differs from selected RHCK {expected_kernel}")
    detail = guest.ssh(
        "printf 'KERNEL=%s\\n' \"$(uname -r)\"; "
        "printf 'KERNEL_PACKAGE=%s\\n' "
        "\"$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' \"/boot/vmlinuz-$(uname -r)\")\"; "
        "printf 'SELINUX=%s\\n' \"$(getenforce)\"; "
        "printf 'PYTHON39=%s\\n' \"$(python3.9 --version 2>&1)\"",
        stdout=subprocess.PIPE, text=True,
    ).stdout
    if ("KERNEL=" + expected_kernel not in detail or "KERNEL_PACKAGE=kernel-core-" not in detail
            or "SELINUX=Enforcing" not in detail or "PYTHON39=Python 3.9." not in detail):
        raise RuntimeError(f"native RHCK boot or enforcing SELinux verification failed:\n{detail}")
    (directory / "native-rhck-boot.txt").write_text(detail, encoding="utf-8")
    return initial, expected_kernel, package_match.group(1), detail


def configure_home_workload(guest, directory):
    script = f"""set -Eeuo pipefail
if findmnt -n --mountpoint /home >/dev/null 2>&1; then
  test \"$(findmnt -n -o UUID --mountpoint /home)\" = {HOME_UUID}
else
  mkdir -p /mnt/repart-home
  mount -t ext4 -o nodev,nosuid,noexec UUID={HOME_UUID} /mnt/repart-home
  cp -a /home/. /mnt/repart-home/
  sync
  umount /mnt/repart-home
  grep -q 'UUID={HOME_UUID} /home ' /etc/fstab || \\
    printf 'UUID={HOME_UUID} /home ext4 defaults,nodev,nosuid,noexec 0 2\\n' >> /etc/fstab
  mount /home
fi
restorecon -RF /home
install -d -o root -g root -m 0755 /home/repart-workload
printf 'persistent Oracle Linux 8 home workload\\n' > /home/repart-workload/index.html
chown root:root /home/repart-workload/index.html
setsebool -P httpd_enable_homedirs on
chcon -t httpd_user_content_t /home/repart-workload /home/repart-workload/index.html
cat > /etc/httpd/conf.d/repart-home.conf <<'REPART_HTTPD'
ServerName 127.0.0.1
DocumentRoot \"/home/repart-workload\"
<Directory \"/home/repart-workload\">
    AllowOverride None
    Require all granted
</Directory>
REPART_HTTPD
cat > /usr/local/sbin/repart-ol8-probe <<'REPART_PROBE'
#!/usr/bin/python3.9
import json
import os
from pathlib import Path

workload = Path(\"/home/repart-workload\")
payload = (workload / \"index.html\").read_text().strip()
if payload != \"persistent Oracle Linux 8 home workload\":
    raise SystemExit(\"restored web payload differs\")
state = {{
    \"boot_id\": Path(\"/proc/sys/kernel/random/boot_id\").read_text().strip(),
    \"uid\": os.geteuid(),
    \"payload\": payload,
    \"write\": \"permitted\",
}}
(workload / \"service-state.json\").write_text(json.dumps(state, sort_keys=True) + \"\\n\")
print(json.dumps(state, sort_keys=True), flush=True)
REPART_PROBE
chmod 0755 /usr/local/sbin/repart-ol8-probe
restorecon -v /etc/httpd/conf.d/repart-home.conf /usr/local/sbin/repart-ol8-probe
cat > /etc/systemd/system/repart-ol8-worker.service <<'REPART_UNIT'
[Unit]
Description=Oracle Linux reconstructed home workload
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3.9 /usr/local/sbin/repart-ol8-probe

[Install]
WantedBy=multi-user.target
REPART_UNIT
systemctl daemon-reload
systemctl enable httpd.service repart-ol8-worker.service
httpd -t
systemctl restart httpd.service
systemctl restart repart-ol8-worker.service
test \"$(getenforce)\" = Enforcing
test \"$(cat /sys/fs/selinux/enforce)\" = 1
test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4
options=$(findmnt -n -o OPTIONS --mountpoint /home)
for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done
curl --fail --silent --show-error http://127.0.0.1/ | grep -Fx 'persistent Oracle Linux 8 home workload'
ls -Zd /home /home/repart-workload /home/repart-workload/index.html
"""
    result = guest.ssh("sudo bash -se", check=False, input=script.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=180)
    output = result.stdout.decode("utf-8", errors="replace")
    (directory / "home-workload-stage.log").write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Oracle home workload setup failed ({result.returncode}):\n{output}")


def transfer_sources(guest):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as bundle:
        for name in MODULES:
            source = PROJECT / f"{name}.py"
            if not source.is_file():
                raise FileNotFoundError(f"product module is unavailable: {source}")
            bundle.add(source, arcname=f"modules/{name}.py")
    guest.ssh("sudo install -d -m 0755 /opt/repart/modules && sudo tar -xf - -C /opt/repart",
              input=archive.getvalue())


def stage(directory, *, resume=False):
    verify_vendor_image()
    if resume:
        required = ("machine-uuid", "identity", "identity.pub", "OVMF_VARS.fd",
                    "system.qcow2", "home.raw", "usb.raw", "seed.iso")
        if not directory.is_dir() or any(not (directory / name).is_file() for name in required):
            raise FileNotFoundError("resume requires the existing disposable OL8 guest artifacts")
    else:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "machine-uuid").write_text(str(uuid.uuid4()) + "\n", encoding="utf-8")
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / "identity")
        (directory / "OVMF_VARS.fd").write_bytes(OVMF_VARS.read_bytes())
        run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", IMAGE,
            directory / "system.qcow2")
        create_home_disk(directory / "home.raw")
        create_media(directory)
        make_seed(directory, directory / "identity")

    with Guest(directory, "stage-resume" if resume else "stage", media=True, seed=True) as guest:
        guest.ready()
        initial, kernel, package, kernel_detail = configure_native_guest(guest, directory)
        configure_home_workload(guest, directory)
        transfer_sources(guest)
        guest.ssh(
            "sudo install -d -m 0755 /usr/lib/repart /root/repart-ol8 && "
            "sudo cp -a /opt/repart/modules/*.py /usr/lib/repart/ && "
            "sudo python3.9 -m py_compile /usr/lib/repart/*.py"
        )
        previous_plan = guest.ssh("sudo cat /root/repart-ol8/plan.json", check=False,
                                   stdout=subprocess.PIPE)
        if previous_plan.returncode == 0:
            attempt = len(list(directory.glob("plan-stage-attempt-*.json"))) + 1
            (directory / f"plan-stage-attempt-{attempt:02}.json").write_bytes(previous_plan.stdout)
            (directory / f"plan-stage-attempt-{attempt:02}.txt").write_text(
                "The fixture preserved this generated plan before retrying the incomplete stage.\n",
                encoding="utf-8",
            )
        guest.ssh("sudo rm -f /root/repart-ol8/recipe.json "
                  "/root/repart-ol8/plan.json /root/repart-ol8/inventory.json")
        system_target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
        home_target = f"/dev/disk/by-id/virtio-{HOME_SERIAL}"
        system_table = json.loads(guest.ssh(
            f"sudo sfdisk --json {system_target}", stdout=subprocess.PIPE,
            text=True).stdout)["partitiontable"]
        (directory / "system-gpt-before.json").write_text(
            json.dumps(system_table, indent=2) + "\n", encoding="utf-8")
        if system_table.get("label") != "gpt":
            raise RuntimeError(f"Oracle system disk is not GPT: {system_table.get('label')}")
        esps = []
        for entry in system_table["partitions"]:
            if entry.get("type", "").lower().replace("-", "").startswith("c12a7328"):
                node = Path(entry["node"]).name
                number = re.search(r"(\d+)$", node)
                if not number:
                    raise RuntimeError(f"cannot identify the ESP partition number from {node}")
                esps.append({**entry, "number": int(number[1])})
        if len(esps) != 1:
            raise RuntimeError(f"expected one Oracle system ESP, found {esps}")
        home_table = json.loads(guest.ssh(
            f"sudo sfdisk --json {home_target}", stdout=subprocess.PIPE,
            text=True).stdout)["partitiontable"]
        (directory / "home-gpt-before.json").write_text(
            json.dumps(home_table, indent=2) + "\n", encoding="utf-8")
        if len(home_table["partitions"]) != 1:
            raise RuntimeError(f"unexpected initial Oracle /home geometry: {home_table}")
        home_partition = home_table["partitions"][0]
        if (home_partition.get("start") != HOME_SOURCE_START or
                home_partition.get("size") != HOME_SOURCE_SIZE or
                home_partition.get("uuid", "").lower() != HOME_PARTUUID):
            raise RuntimeError(f"unexpected initial Oracle /home partition: {home_partition}")
        recipe = {
            "version": 1,
            "target": system_target,
            "partitions": [],
            "additional_disks": [{
                "target": home_target,
                "partitions": [{
                    "number": 1,
                    "start": HOME_TARGET_START,
                    "size": HOME_TARGET_SIZE,
                    "filesystem": "ext4",
                    "mountpoint": "/home",
                }],
            }],
            "boot": {"mode": "uefi", "esp": esps[0]["number"]},
            "recovery": {"source": "local", "uuid": MEDIA_UUID},
            "donor": {"type": "usb", "uuid": DONOR_UUID},
            "production": {"units": ["httpd.service", "repart-ol8-worker.service"]},
            "maintenance": {"on_failure": "hold", "console": True},
        }
        guest.ssh("sudo tee /root/repart-ol8/recipe.json >/dev/null",
                  input=json.dumps(recipe).encode())
        efi = record_efi(guest, directory, "before-plan")
        guest.ssh(
            "sudo bash -o pipefail -c 'python3.9 /usr/lib/repart/repart.py inventory --json "
            "> /root/repart-ol8/inventory.json'"
        )
        guest.ssh(
            "sudo python3.9 /usr/lib/repart/repart.py plan "
            "/root/repart-ol8/recipe.json /root/repart-ol8/plan.json"
        )
        plan_bytes = guest.ssh("sudo cat /root/repart-ol8/plan.json", stdout=subprocess.PIPE).stdout
        plan = json.loads(plan_bytes)
        if not plan.get("security", {}).get("selinux_enforcing"):
            raise RuntimeError("the plan did not bind Oracle's enforcing SELinux state")
        if plan["before"] != plan["after"]:
            raise RuntimeError("the fixture must leave Oracle's system/root geometry unchanged")
        if plan["security"].get("root_growth_guard"):
            raise RuntimeError("an unchanged Oracle root unexpectedly requires a growth guard")
        if len(plan["filesystems"]) != 1:
            raise RuntimeError(f"expected one selected /home filesystem, got {plan['filesystems']}")
        verify_planned_efi(plan, efi)
        growpart = guest.ssh(
            "sudo cloud-init query --format '{% set cfg = merged_cfg.growpart | default({}) %}"
            "{{ [cfg.get(\"mode\", \"auto\"), cfg.get(\"devices\", [\"/\"]), "
            "cfg.get(\"ignore_growroot_disabled\", false)] | tojson }}'",
            check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        growpart_policy = growpart.stdout.strip() if growpart.returncode == 0 else \
            f"query unavailable: {growpart.stdout.strip()}"
        guest.ssh(
            "sudo bash -o pipefail -c 'test -s /home/repart-workload/service-state.json && "
            "ls -Zd /home/repart-workload/index.html | grep -F httpd_user_content_t'"
        )
        guest.stop()

    (directory / "recipe.json").write_text(json.dumps(recipe, indent=2) + "\n", encoding="utf-8")
    (directory / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    plan_hash = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=True).encode()).hexdigest()
    (directory / "plan.sha256").write_text(plan_hash + "\n", encoding="utf-8")
    staged = {
        "distribution": "Oracle Linux 8.10 x86_64 KVM template",
        "source_image": str(IMAGE),
        "source_sha256": sha256(IMAGE),
        "source_integrity": "Oracle-published SHA-256 verified over HTTPS; no detached image signature was linked",
        "initial_vendor_kernel": re.search(r"^KERNEL (.+)$", initial, re.MULTILINE)[1],
        "production_kernel": kernel,
        "production_kernel_package": package,
        "native_rhck_verification": kernel_detail,
        "python": "Oracle Linux 3.9 AppStream with vendor PyYAML",
        "selinux": "enforcing",
        "system_gpt_before": system_table,
        "home_gpt_before": home_table,
        "system_root_geometry_changed": False,
        "cloud_init_growpart_policy": growpart_policy,
        "boot": {
            "planned_order": plan["boot"]["order"],
            "original_entry": plan["boot"]["original"],
            "original_entry_sha256": plan["boot"]["entry_digests"][plan["boot"]["original"]],
            "before_plan_boot_current": efi["boot_current"],
            "before_plan_bootorder_sha256": efi["raw_variables"]["BootOrder"]["sha256"],
            "before_plan_bootcurrent_sha256": efi["raw_variables"]["BootCurrent"]["sha256"],
        },
        "plan_sha256": plan_hash,
        "result": "staged on Oracle RHCK with enforcing SELinux and relocated ext4 /home",
    }
    (directory / "staged.json").write_text(json.dumps(staged, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(staged, indent=2), flush=True)


def ensure_media_directory(partition, path):
    result = subprocess.run(["mdir", "-i", partition, path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        run("mmd", "-i", partition, path)


def prepare_media(directory, modules):
    verify_vendor_image()
    plan = json.loads((directory / "plan.json").read_bytes())
    expected = (directory / "plan.sha256").read_text().strip()
    actual = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=True).encode()).hexdigest()
    staged = json.loads((directory / "staged.json").read_bytes())
    if expected != actual or sha256(IMAGE) != staged["source_sha256"]:
        raise RuntimeError("the staged plan or immutable Oracle image changed")
    base = directory / "maintenance-base"
    bundle = directory / "bundle"
    generation = directory / "activation-generation"
    run("bash", PROJECT / "make-image.sh", "build", modules, base)
    run("bash", PROJECT / "make-image.sh", "bundle", base, directory / "plan.json",
        bundle, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
    run(sys.executable, "-B", PROJECT / "bootstrap.py", "build-uefi",
        directory / "plan.json", "--images", bundle)
    checksums = "".join(f"{sha256(path)}  {path.name}\n"
                        for path in sorted(bundle.iterdir())
                        if path.is_file() and path.name != "SHA256SUMS")
    (bundle / "SHA256SUMS").write_text(checksums, encoding="ascii")
    published = run(sys.executable, "-B", PROJECT / "bootstrap.py", "publish-activation",
                    directory / "plan.json", "--images", bundle, "--output", generation,
                    stdout=subprocess.PIPE, text=True).stdout.strip()
    match = re.fullmatch(r"repart: published activation SHA-256 ([a-f0-9]{64}) at (.+)", published)
    if match is None or Path(match.group(2)) != generation:
        raise RuntimeError(f"activation publication returned an unexpected result: {published}")
    activation_digest = match.group(1)
    (directory / "activation.sha256").write_text(activation_digest + "\n", encoding="ascii")
    create_media(directory)
    reset_recovery_partition(directory)
    partition = f"{directory / 'usb.raw'}@@{MIB}"
    transaction = plan["transaction"]
    ensure_media_directory(partition, "::/repart")
    ensure_media_directory(partition, "::/repart/" + transaction)
    run("mcopy", "-i", partition, *sorted(generation.iterdir()), "::/repart/" + transaction + "/")
    total = used_bytes(directory)
    selected_used = sum(filesystem.get("observed_used_bytes", 0)
                        for filesystem in plan["filesystems"].values())
    estimate = {
        "case_allocated_before_reconstruction_bytes": total,
        "case_allocated_before_reconstruction_human": f"{total / MIB:.1f} MiB",
        "plan_sha256": expected,
        "activation_sha256": activation_digest,
        "donor_partition_capacity_bytes": USB_PARTITION_SIZE * SECTOR,
        "selected_source_used_bytes": selected_used,
        "estimated_upper_bound_after_backup_and_restore_bytes": total + 2 * selected_used + 128 * MIB,
        "lane_allocation_limit_bytes": 3 * 1024 * MIB,
    }
    if estimate["estimated_upper_bound_after_backup_and_restore_bytes"] > 3 * 1024 * MIB:
        raise RuntimeError("the conservative OL8 reconstruction allocation estimate exceeds 3 GiB")
    (directory / "storage-estimate.json").write_text(json.dumps(estimate, indent=2) + "\n",
                                                     encoding="utf-8")
    print(json.dumps(estimate, indent=2), flush=True)


def production_check(guest, plan, *, require_admission):
    transaction = plan["transaction"]
    order = ""
    if require_admission:
        order = (
            f"for unit in {' '.join(plan['production']['units'])}; do "
            f"systemctl show --property=After --value \"$unit\" | tr ' ' '\\n' "
            f"| grep -Fx repart-admission-{transaction}.service; done; "
        )
    command = (
        "set -eux; "
        "test \"$(getenforce)\" = Enforcing; "
        "test \"$(cat /sys/fs/selinux/enforce)\" = 1; "
        "systemctl is-active --quiet httpd.service; "
        "systemctl is-active --quiet repart-ol8-worker.service; "
        "test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4; "
        "options=$(findmnt -n -o OPTIONS --mountpoint /home); "
        "for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done; "
        "curl --fail --silent --show-error http://127.0.0.1/ | "
        "grep -Fx 'persistent Oracle Linux 8 home workload'; "
        "python3.9 - <<'PY'\n"
        "import json\nfrom pathlib import Path\n"
        "workload=Path('/home/repart-workload')\n"
        "state=json.loads((workload/'service-state.json').read_text())\n"
        "assert state['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()\n"
        "assert state['uid']==0 and state['write']=='permitted'\n"
        "assert state['payload']=='persistent Oracle Linux 8 home workload'\n"
        "assert (workload/'index.html').read_text().strip()==state['payload']\n"
        "print(json.dumps(state, sort_keys=True))\nPY\n"
        "ls -Zd /home /home/repart-workload /home/repart-workload/index.html; "
        "sudo env PYTHONPATH=/usr/lib/repart python3.9 - <<'PY'\n"
        "import json\nfrom repart import disk_path, load_plan, production_security, verify_running\n"
        "plan=load_plan('/root/repart-ol8/plan.json')\n"
        "verify_running(plan, disk_path(plan['target']))\n"
        "print(json.dumps(production_security(plan), sort_keys=True))\nPY\n"
        + order
        + "echo OL8_SELINUX_HOME_WORKLOAD_OK"
    )
    result = guest.ssh(command, check=False, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise RuntimeError(f"Oracle production verification failed ({result.returncode}):\n{result.stdout}")
    if require_admission:
        guest.ssh("sudo test -s \"$(sudo find /etc/repart -maxdepth 2 -name admitted.json -print -quit)\"")
    return result.stdout


def finish_candidate(guest, directory, plan):
    guest.ready(timeout=360)
    efi = record_efi(guest, directory, "production-candidate")
    efi_result = verify_production_efi(plan, efi, "production candidate")
    first = production_check(guest, plan, require_admission=True)
    (directory / "production-candidate-check.txt").write_text(first, encoding="utf-8")
    guest.ssh(
        "sudo bash -o pipefail -c 'python3.9 /usr/lib/repart/repart.py status "
        "/root/repart-ol8/plan.json > /root/repart-ol8/final-status.json'"
    )
    guest.ssh("sudo systemctl is-active --quiet httpd.service && "
              "sudo systemctl is-active --quiet repart-ol8-worker.service && "
              "sudo python3.9 /usr/lib/repart/bootstrap.py cleanup "
              "/root/repart-ol8/plan.json --confirm-healthy")
    guest.stop()
    return first, efi_result


def verify_detached(directory, plan):
    with Guest(directory, "detached", media=False, seed=True) as guest:
        guest.ready(timeout=360)
        efi = record_efi(guest, directory, "production-detached")
        efi_result = verify_production_efi(plan, efi, "detached production boot")
        final = production_check(guest, plan, require_admission=False)
        (directory / "production-detached-check.txt").write_text(final, encoding="utf-8")
        guest.ssh(f"sudo sfdisk --verify /dev/disk/by-id/virtio-{SYSTEM_SERIAL} && "
                  f"sudo sfdisk --verify /dev/disk/by-id/virtio-{HOME_SERIAL}")
        guest.stop()
    return final, efi_result


def record_success(directory, plan, first, final, first_efi, final_efi):
    staged = json.loads((directory / "staged.json").read_bytes())
    result = {
        "distribution": "Oracle Linux 8.10 x86_64",
        "source_image": IMAGE.name,
        "source_sha256": sha256(IMAGE),
        "source_integrity": "matches current Oracle-published HTTPS SHA-256; no detached image signature was linked",
        "native_kernel": staged["production_kernel"],
        "native_kernel_package": staged["production_kernel_package"],
        "python": "Oracle Linux Python 3.9 AppStream",
        "selinux": "enforcing before planning, at candidate admission, and on detached production boot",
        "plan_sha256": (directory / "plan.sha256").read_text().strip(),
        "transaction": plan["transaction"],
        "filesystems_reconstructed": len(plan["filesystems"]),
        "mount_policy": "/home ext4 nodev,nosuid,noexec",
        "workload": "httpd served reconstructed home content under enforcing SELinux; the systemd workload read and wrote its persistent state",
        "production_admission": "passed for httpd.service and repart-ol8-worker.service",
        "cleanup": "passed",
        "final_boot": "passed with recovery USB and donor detached; NoCloud seed retained",
        "planned_and_live_efi": {
            "planned_boot_order": plan["boot"]["order"],
            "planned_boot_current": plan["boot"]["original"],
            "planned_entry_sha256": plan["boot"]["entry_digests"],
            "candidate": first_efi,
            "detached": final_efi,
            "raw_efivar_evidence": [
                "efi-before-plan.txt",
                "efi-production-candidate.txt",
                "efi-production-detached.txt",
            ],
        },
        "production_candidate_checks": first,
        "detached_production_checks": final,
        "case_allocated_final_bytes": used_bytes(directory),
        "result": "pass",
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)


def reconstruct(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    transaction = plan["transaction"]
    with Guest(directory, "reconstruction", media=True, seed=True) as guest:
        guest.ready()
        guest.ssh("sudo mkdir -p /run/repart-media && "
                  f"sudo mount -o ro UUID={MEDIA_UUID} /run/repart-media")
        image_dir = f"/run/repart-media/repart/{transaction}"
        activation_digest = (directory / "activation.sha256").read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{64}", activation_digest):
            raise RuntimeError("the published activation digest is invalid")
        guest.ssh(
            "sudo systemd-run --quiet --no-block --collect --unit=repart-ol8-install "
            "--property=StandardOutput=journal+console --property=StandardError=journal+console "
            "--property=Type=exec /usr/bin/python3.9 /usr/lib/repart/bootstrap.py install "
            f"/root/repart-ol8/plan.json --images {image_dir} --approve {activation_digest} --reboot"
        )
        guest.wait_line(
            f"repart: restored ({len(plan['filesystems'])}/{len(plan['filesystems'])} filesystems durable)",
            timeout=900,
        )
        first, first_efi = finish_candidate(guest, directory, plan)
    final, final_efi = verify_detached(directory, plan)
    record_success(directory, plan, first, final, first_efi, final_efi)


def complete_candidate(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    with Guest(directory, "candidate-resume", media=True, seed=True) as guest:
        first, first_efi = finish_candidate(guest, directory, plan)
    final, final_efi = verify_detached(directory, plan)
    record_success(directory, plan, first, final, first_efi, final_efi)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    command = actions.add_parser("stage", help="boot vendor OL8, install RHCK, and compile its plan")
    command.add_argument("directory", type=Path)
    command.add_argument("--resume", action="store_true")
    command = actions.add_parser("prepare-media", help="build recovery media and enforce the 3-GiB case budget")
    command.add_argument("directory", type=Path)
    command.add_argument("--modules", type=Path,
                         default=LAB.parent.parent / "vendor/root/lib/modules/7.3.6-300.fc45.x86_64")
    command = actions.add_parser("reconstruct", help="run maintenance, admission, cleanup, and detached boot")
    command.add_argument("directory", type=Path)
    command = actions.add_parser("complete-candidate", help="finish admission and detached checks after a stopped host workflow")
    command.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(LAB.resolve()):
        parser.error(f"qualification case must be under {LAB}")
    if args.action == "stage":
        stage(directory, resume=args.resume)
    elif args.action == "prepare-media":
        prepare_media(directory, args.modules.resolve(strict=True))
    elif args.action == "complete-candidate":
        complete_candidate(directory)
    else:
        reconstruct(directory)


if __name__ == "__main__":
    main()
