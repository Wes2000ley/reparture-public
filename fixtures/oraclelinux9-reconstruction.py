#!/usr/bin/env python3
"""Reconstruct Oracle Linux 9.8 under its native UEFI or BIOS boot path."""

import argparse
import base64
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
import tempfile
import time
import uuid


PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/oracle-linux-9.8"
IMAGE = LAB / "OL9U8_x86_64-kvm-b293.qcow2"
OVMF_CODE = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")
SEABIOS = Path("/usr/share/seabios/bios-256k.bin")
IMAGE_SHA256 = "b12103391327abee8090686759c0d62dac9a7af2bf0f45fdf6b0d085a0fbb52b"
MIB = 1024 * 1024
SECTOR = 512
SYSTEM_SERIAL = "repart-ol9-system"
HOME_SERIAL = "repart-ol9-home"
HOME_UUID = "9f1f1a6e-1a26-45f5-b1a9-70bb20df5e9c"
HOME_PARTUUID = "e24c4bc6-f623-4e55-a29b-d2d1e19d2457"
MEDIA_UUID = "B1C9-6F03"
MEDIA_ID = "B1C96F03"
DONOR_UUID = "9a2654ad-bd24-4ca4-8a1d-7e78a1ef7423"
HOME_SOURCE_START = 2048
HOME_SOURCE_SIZE = 1048576
HOME_TARGET_START = 8192
HOME_TARGET_SIZE = 1572864
USB_PARTITION_START = 788480
USB_PARTITION_SIZE = 2357214
USB_TOTAL_MIB = 1536
BIOS_PROFILE_ID = "ol9-qemu-bios"
BIOS_TYPE_GUID = "21686148-6449-6e6f-744e-656564454649"
BIOS_CORE_POINTER = 0x5C
BIOS_PROFILE_EVIDENCE = (
    b"Disposable QEMU/KVM BIOS-sector profile for this emulated disk only. "
    b"It does not qualify physical storage or firmware.\n"
)
MODULES = ("repart", "bootstrap", "partition_table", "donors", "s3_store",
           "filesystems", "production", "inventory", "lvm", "prepare", "bios_platform",
           "recovery_artifacts", "native_image", "native_payload", "native_repositories")
IMAGE_BUILDER_FILES = ("make-image.sh", "packaging/reparture", "packaging/VERSION",
                       "maintenance-init", "dhcp")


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
        f"instance-id: repart-ol980-{uuid.uuid4().hex}\n"
        "local-hostname: repart-ol980-qualification\n",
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
            "-L", "repart-ol9-home", "-O", "^orphan_file", f"{device}p1")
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
            "-L", "repart-ol9-donor", "-O", "^orphan_file", f"{device}p2")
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


def qemu_command(directory, name, *, port, media, seed, firmware="uefi"):
    if firmware not in {"uefi", "bios"}:
        raise ValueError(f"unsupported Oracle fixture firmware: {firmware}")
    if firmware == "bios" and (not SEABIOS.is_file() or SEABIOS.stat().st_size == 0):
        raise FileNotFoundError(
            f"QEMU SeaBIOS firmware is unavailable at {SEABIOS}; install the seabios-bin package")
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
        "-smp", "2", "-m", "2048", "-display", "none", "-monitor", "none",
        "-smbios", f"type=1,uuid={directory.joinpath('machine-uuid').read_text().strip()},serial=repart-ol9",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-chardev", f"file,id=serial,path={directory / (name + '.serial.log')}",
        "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={directory / 'system.qcow2'}",
        "-device", f"virtio-blk-pci,drive=system,serial={SYSTEM_SERIAL}",
        "-drive", f"if=none,id=home,format=raw,cache=none,file={directory / 'home.raw'}",
        "-device", f"virtio-blk-pci,drive=home,serial={HOME_SERIAL}",
    ]
    if firmware == "uefi":
        firmware_args = [
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"if=pflash,format=raw,file={directory / 'OVMF_VARS.fd'}",
        ]
    else:
        firmware_args = ["-bios", str(SEABIOS)]
    command[command.index("-netdev"):command.index("-netdev")] = firmware_args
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
    def __init__(self, directory, name, *, media=False, seed=False, firmware="uefi"):
        self.directory = directory
        self.port = available_port()
        self.firmware = firmware
        self.command = qemu_command(directory, name, port=self.port, media=media, seed=seed,
                                    firmware=firmware)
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
            if result.returncode == 0 and result.stdout.strip().startswith("5.14.0-"):
                self.ready(timeout=max(20, int(deadline - time.monotonic())))
                return result.stdout.strip()
            time.sleep(1)
        raise TimeoutError(f"Oracle Linux did not boot RHCK 5.14; inspect {self.serial}")

    def reboot(self, timeout=360):
        previous = self.ssh("cat /proc/sys/kernel/random/boot_id", stdout=subprocess.PIPE,
                            text=True).stdout.strip()
        self.ssh("sudo systemctl reboot", check=False, timeout=10,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh("cat /proc/sys/kernel/random/boot_id", check=False, timeout=4,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            if result.returncode == 0 and result.stdout.strip() != previous:
                self.ready(timeout=max(20, int(deadline - time.monotonic())))
                return previous, result.stdout.strip()
            time.sleep(1)
        raise TimeoutError(f"Oracle Linux did not complete an ordinary reboot; inspect {self.serial}")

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
            raise FileNotFoundError("resume requires the existing disposable OL9 guest artifacts")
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


def configure_native_guest(guest, directory, *, preserve_stock_kernel=False):
    current_probe = guest.ssh(
        "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
        "printf 'KERNEL '; uname -r; printf 'SELINUX '; getenforce; "
        "printf 'PYTHON '; python3 --version; "
        "printf 'ROOT '; findmnt -n -o FSTYPE,OPTIONS --target /",
        stdout=subprocess.PIPE, text=True,
    ).stdout
    if "RELEASE ol 9.8" not in current_probe or "SELINUX Enforcing" not in current_probe:
        raise RuntimeError(f"guest is not OL9.8 with enforcing SELinux:\n{current_probe}")
    stock_probe = directory / "stock-boot-probe.txt"
    if stock_probe.exists():
        initial = stock_probe.read_text(encoding="utf-8")
        if "RELEASE ol 9.8" not in initial or "KERNEL 6.12.0-" not in initial:
            raise RuntimeError("preserved first-boot evidence does not identify the stock OL9.8 UEK image")
    else:
        initial = current_probe
        stock_probe.write_text(initial, encoding="utf-8")
    if preserve_stock_kernel:
        original_kernel = re.search(r"^KERNEL (.+)$", initial, re.MULTILINE)
        current_kernel = re.search(r"^KERNEL (.+)$", current_probe, re.MULTILINE)
        if (not original_kernel or not current_kernel
                or original_kernel[1] != current_kernel[1]):
            raise RuntimeError("the Oracle stock UEK changed after the direct BIOS boot preflight")

    if preserve_stock_kernel:
        install = r"""set -Eeuo pipefail -x
test "$(getenforce)" = Enforcing
dnf -y install python3-pyyaml httpd
dnf clean all
test "$(python3 -c 'import yaml; print("yaml-ok")')" = yaml-ok
test "$(getenforce)" = Enforcing
kernel=$(uname -r)
image=/boot/vmlinuz-$kernel
test -s "$image"
package=$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$image")
printf 'NATIVE_KERNEL_IMAGE=%s\n' "$image"
printf 'NATIVE_KERNEL_PACKAGE=%s\n' "$package"
printf 'SELINUX=%s\n' "$(getenforce)"
printf 'PYTHON=%s\n' "$(python3 --version 2>&1)"
rpm -qa 'kernel*' | sort -V
"""
        log_prefix = "native-uek-support-install"
    else:
        install = r"""set -Eeuo pipefail -x
test "$(getenforce)" = Enforcing

dnf -y install python3-pyyaml httpd kernel
dnf clean all
test "$(python3 -c 'import yaml; print("yaml-ok")')" = yaml-ok
test "$(getenforce)" = Enforcing
rhck=$(find /boot -maxdepth 1 -type f -name 'vmlinuz-5.14.0-*.x86_64' -printf '%f\n' | sort -V | tail -n 1)
test -n "$rhck"
grubby --set-default "/boot/$rhck"
printf 'RHCK_IMAGE=/boot/%s\n' "$rhck"
printf 'RHCK_PACKAGE=%s\n' "$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' kernel-core)"
printf 'SELINUX=%s\n' "$(getenforce)"
printf 'PYTHON=%s\n' "$(python3 --version 2>&1)"
rpm -qa 'kernel*' | sort -V
"""
        log_prefix = "native-rhck-install"
    result = guest.ssh("sudo bash -se", check=False, input=install.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=900)
    output = result.stdout.decode("utf-8", errors="replace")
    attempt = len(list(directory.glob(f"{log_prefix}-attempt-*.log"))) + 1
    (directory / f"{log_prefix}-attempt-{attempt:02}.log").write_text(
        output, encoding="utf-8")
    log_path = directory / f"{log_prefix}.log"
    log_path.write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Oracle kernel/userspace setup failed ({result.returncode}); "
                           f"see {log_path}:\n{output}")
    if preserve_stock_kernel:
        kernel_match = re.search(r"^NATIVE_KERNEL_IMAGE=/boot/(vmlinuz-[^\n]+)$", output, re.MULTILINE)
        package_match = re.search(r"^NATIVE_KERNEL_PACKAGE=([^\n]+)$", output, re.MULTILINE)
        if package_match and not package_match.group(1).startswith("kernel-uek-"):
            raise RuntimeError("the Oracle BIOS profile requires the installed stock UEK RPM")
    else:
        kernel_match = re.search(r"^RHCK_IMAGE=/boot/(vmlinuz-5\.14\.0-[^\n]+)$", output, re.MULTILINE)
        package_match = re.search(r"^RHCK_PACKAGE=(kernel-core-[^\n]+)$", output, re.MULTILINE)
    if not kernel_match or not package_match:
        raise RuntimeError("Oracle did not report the selected kernel package and image")
    expected_kernel = kernel_match.group(1).removeprefix("vmlinuz-")
    running = guest.ssh("uname -r", stdout=subprocess.PIPE, text=True).stdout.strip()
    if preserve_stock_kernel and running != expected_kernel:
        raise RuntimeError(f"stock Oracle kernel changed during BIOS setup: {running} != {expected_kernel}")
    if not preserve_stock_kernel and not running.startswith("5.14.0-"):
        guest.reboot_to_rhck()
    running = guest.ssh("uname -r", stdout=subprocess.PIPE, text=True).stdout.strip()
    if running != expected_kernel:
        raise RuntimeError(f"booted kernel {running} differs from selected native kernel {expected_kernel}")
    detail = guest.ssh(
        "printf 'KERNEL=%s\\n' \"$(uname -r)\"; "
        "printf 'KERNEL_PACKAGE=%s\\n' "
        "\"$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' \"/boot/vmlinuz-$(uname -r)\")\"; "
        "printf 'SELINUX=%s\\n' \"$(getenforce)\"; "
        "printf 'PYTHON=%s\\n' \"$(python3 --version 2>&1)\"",
        stdout=subprocess.PIPE, text=True,
    ).stdout
    if ("KERNEL=" + expected_kernel not in detail
            or "KERNEL_PACKAGE=" + package_match.group(1) not in detail
            or "SELINUX=Enforcing" not in detail or "PYTHON=Python 3." not in detail):
        raise RuntimeError(f"native kernel boot or enforcing SELinux verification failed:\n{detail}")
    boot_record = directory / ("native-uek-boot.txt" if preserve_stock_kernel
                               else "native-rhck-boot.txt")
    boot_record.write_text(detail, encoding="utf-8")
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
printf 'persistent Oracle Linux 9 home workload\\n' > /home/repart-workload/index.html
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
cat > /usr/local/sbin/repart-ol9-probe <<'REPART_PROBE'
#!/usr/bin/python3
import json
import os
from pathlib import Path

workload = Path(\"/home/repart-workload\")
payload = (workload / \"index.html\").read_text().strip()
if payload != \"persistent Oracle Linux 9 home workload\":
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
chmod 0755 /usr/local/sbin/repart-ol9-probe
restorecon -v /etc/httpd/conf.d/repart-home.conf /usr/local/sbin/repart-ol9-probe
cat > /etc/systemd/system/repart-ol9-worker.service <<'REPART_UNIT'
[Unit]
Description=Oracle Linux reconstructed home workload
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 /usr/local/sbin/repart-ol9-probe

[Install]
WantedBy=multi-user.target
REPART_UNIT
systemctl daemon-reload
systemctl enable httpd.service repart-ol9-worker.service
httpd -t
systemctl restart httpd.service
systemctl restart repart-ol9-worker.service
test \"$(getenforce)\" = Enforcing
test \"$(cat /sys/fs/selinux/enforce)\" = 1
test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4
options=$(findmnt -n -o OPTIONS --mountpoint /home)
for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done
curl --fail --silent --show-error http://127.0.0.1/ | grep -Fx 'persistent Oracle Linux 9 home workload'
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
        for relative in IMAGE_BUILDER_FILES:
            source = PROJECT / relative
            if not source.is_file():
                raise FileNotFoundError(f"native image builder input is unavailable: {source}")
            bundle.add(source, arcname=relative)
    guest.ssh("sudo install -d -m 0755 /opt/repart/modules /opt/repart/packaging "
              "/usr/lib/repart/packaging && "
              "sudo tar -xf - -C /opt/repart && "
              "sudo cp -a /opt/repart/packaging/. /usr/lib/repart/packaging/ && "
              "sudo install -m 0755 /opt/repart/make-image.sh /usr/lib/repart/make-image.sh && "
              "sudo install -m 0755 /opt/repart/maintenance-init /usr/lib/repart/maintenance-init && "
              "sudo install -m 0755 /opt/repart/dhcp /usr/lib/repart/dhcp",
              input=archive.getvalue())


def bios_boot_partition(table):
    partitions = [item for item in table.get("partitions", ())
                  if item.get("type", "").lower() == BIOS_TYPE_GUID]
    if len(partitions) != 1:
        raise RuntimeError(f"expected one Oracle BIOS Boot Partition, found {partitions}")
    partition = partitions[0]
    if table.get("sectorsize", 512) != 512 or partition.get("size", 0) * SECTOR != MIB:
        raise RuntimeError(f"the Oracle BIOS profile requires the existing 1 MiB, 512-byte-sector BIP: {partition}")
    return partition


def boot_settings(firmware, system_table):
    if firmware == "uefi":
        esps = [entry for entry in system_table["partitions"]
                if entry.get("type", "").lower().replace("-", "").startswith("c12a7328")]
        if len(esps) != 1:
            raise RuntimeError(f"expected one Oracle system ESP, found {esps}")
        number = re.search(r"(\d+)$", Path(esps[0]["node"]).name)
        if number is None:
            raise RuntimeError(f"cannot identify the ESP partition number from {esps[0]['node']}")
        return {"mode": "uefi", "esp": int(number[1])}, esps[0]
    if firmware == "bios":
        return {"mode": "bios", "write_qualification": BIOS_PROFILE_ID}, bios_boot_partition(system_table)
    raise ValueError(f"unsupported Oracle fixture firmware: {firmware}")


def bios_profile(fingerprint):
    evidence_sha256 = hashlib.sha256(BIOS_PROFILE_EVIDENCE).hexdigest()
    profile = {
        "version": 1,
        "id": BIOS_PROFILE_ID,
        "scope": "emulator",
        "fingerprint": fingerprint,
        "write_contract": {"atomic_power_loss_bytes": 512, "flush_durable": True},
        "evidence": {
            "sha256": evidence_sha256,
            "summary": "Disposable QEMU/KVM emulator profile; not a physical hardware qualification.",
        },
    }
    content = (json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    return profile, content


def authorize_bios_emulator(guest, directory, system_target):
    fingerprint = json.loads(guest.ssh(
        f"sudo python3 /usr/lib/repart/bios_platform.py observe {system_target}",
        stdout=subprocess.PIPE, text=True).stdout)
    if ("qemu" not in fingerprint.get("platform", {}).get("system_vendor", "").lower()
            and "qemu" not in fingerprint.get("platform", {}).get("product_name", "").lower()):
        raise RuntimeError("the BIOS fixture did not observe QEMU DMI identity")
    if fingerprint.get("platform", {}).get("hypervisor") != "kvm":
        raise RuntimeError("the BIOS fixture did not confirm the KVM hypervisor")

    profile_path = directory / "bios-qualification.json"
    signature_path = directory / "bios-qualification.sig"
    public_path = directory / "bios-qualification-ca.pem"
    profile, content = bios_profile(fingerprint)
    if profile_path.exists() or signature_path.exists() or public_path.exists():
        if not all(path.is_file() for path in (profile_path, signature_path, public_path)):
            raise RuntimeError("the previous BIOS qualification artifacts are incomplete; use a new disposable case")
        if profile_path.read_bytes() != content:
            raise RuntimeError("the existing signed BIOS profile no longer matches this QEMU platform")
        signature = signature_path.read_bytes()
        public_key = public_path.read_bytes()
    else:
        with tempfile.TemporaryDirectory(prefix="ol9-bios-qualification-", dir=directory) as temporary:
            root = Path(temporary)
            private = root / "qualification.key"
            public = root / "qualification-ca.pem"
            raw_signature = root / "qualification.raw"
            signed_profile = root / "qualification.json"
            signed_profile.write_bytes(content)
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                "-out", private, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run("openssl", "pkey", "-in", private, "-pubout", "-out", public,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run("openssl", "dgst", "-sha256", "-sign", private, "-out", raw_signature, signed_profile)
            profile_path.write_bytes(content)
            signature = base64.b64encode(raw_signature.read_bytes()) + b"\n"
            signature_path.write_bytes(signature)
            public_key = public.read_bytes()
            public_path.write_bytes(public_key)
    profile_path.chmod(0o644)
    signature_path.chmod(0o600)
    public_path.chmod(0o644)
    guest.ssh("sudo install -d -m 0700 /etc/repart/bios-qualifications")
    for path, remote, mode in (
            (public_path, "/etc/repart/bios-qualification-ca.pem", "0644"),
            (profile_path, f"/etc/repart/bios-qualifications/{BIOS_PROFILE_ID}.json", "0644"),
            (signature_path, f"/etc/repart/bios-qualifications/{BIOS_PROFILE_ID}.sig", "0600")):
        guest.ssh(f"sudo tee {shlex.quote(remote)} >/dev/null", input=path.read_bytes())
        guest.ssh(f"sudo chmod {mode} {shlex.quote(remote)}")
    return {
        "profile_id": BIOS_PROFILE_ID,
        "scope": "emulator",
        "fingerprint_sha256": hashlib.sha256(json.dumps(
            fingerprint, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest(),
        "profile_sha256": hashlib.sha256(content).hexdigest(),
        "signature_sha256": hashlib.sha256(signature.strip()).hexdigest(),
        "trust_anchor_sha256": hashlib.sha256(public_key).hexdigest(),
    }


def bios_boot_sector_hashes(guest, target, bip):
    command = f"sudo python3 - {shlex.quote(target)} {bip['start']} {bip['size']}"
    script = b"""import hashlib
import json
import os
import sys

target, start, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
fd = os.open(target, os.O_RDONLY)
try:
    mbr = os.pread(fd, 512, 0)
    bpb = os.pread(fd, size * 512, start * 512)
finally:
    os.close(fd)
if len(mbr) != 512 or len(bpb) != size * 512:
    raise SystemExit("short BIOS boot region read")
print(json.dumps({"mbr": hashlib.sha256(mbr).hexdigest(),
                  "bios_boot_partition": hashlib.sha256(bpb).hexdigest()}, sort_keys=True))
"""
    return json.loads(guest.ssh(command, input=script, stdout=subprocess.PIPE, text=False).stdout)


def bios_boot_observation(guest, plan):
    target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
    grub = plan["boot"]["existing_grub"]
    extents = json.dumps(grub["extents"], separators=(",", ":"))
    command = (f"sudo python3 - {shlex.quote(target)} {BIOS_CORE_POINTER} "
               f"{shlex.quote(extents)}")
    script = b"""import hashlib
import json
import os
import struct
import sys

target, pointer_offset, extents = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])
fd = os.open(target, os.O_RDONLY)
try:
    mbr = os.pread(fd, 512, 0)
    parts = [os.pread(fd, (end - start) * 512, start * 512)
             for start, end in extents]
finally:
    os.close(fd)
if len(mbr) != 512 or any(len(part) != (end - start) * 512
                          for part, (start, end) in zip(parts, extents)):
    raise SystemExit("short BIOS boot observation read")
core = b"".join(parts)
print(json.dumps({"mbr_sha256": hashlib.sha256(mbr).hexdigest(),
                  "core_pointer": struct.unpack_from("<Q", mbr, pointer_offset)[0],
                  "original_core_sha256": hashlib.sha256(core).hexdigest()}, sort_keys=True))
"""
    return json.loads(guest.ssh(command, input=script, stdout=subprocess.PIPE, text=False).stdout)


def verify_bios_boot_observation(observation, plan, *, expected_pointer, context):
    grub = plan["boot"]["existing_grub"]
    if observation["original_core_sha256"] != grub["sha256"]:
        raise RuntimeError(f"{context}: Oracle's original GRUB core extents changed")
    if observation["core_pointer"] != expected_pointer:
        raise RuntimeError(
            f"{context}: BIOS MBR points to core sector {observation['core_pointer']}, "
            f"expected {expected_pointer}")
    return observation


def qualify_bios_grub(guest, directory):
    target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
    table = json.loads(guest.ssh(
        f"sudo sfdisk --json {target}", stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
    bip = bios_boot_partition(table)
    before = bios_boot_sector_hashes(guest, target, bip)
    installed = guest.ssh(
        "sudo rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n' "
        "grub2-tools grub2-pc grub2-pc-modules",
        check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if installed.returncode:
        raise RuntimeError("the unmodified Oracle image lacks its stock BIOS GRUB packages: "
                           + installed.stdout.strip())
    packages = guest.ssh(
        "sudo bash -o pipefail -c 'grub2-install --version; "
        "for package in grub2-tools grub2-pc grub2-pc-modules; do "
        "rpm -q --qf \"%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n\" \"$package\"; done; "
        "printf \"BIOS_GRUB_CONFIG_UUID=%s\\n\" \"$(grub2-probe --target=fs_uuid /boot/grub2/grub.cfg)\"'",
        stdout=subprocess.PIPE, text=True,
    ).stdout
    after = bios_boot_sector_hashes(guest, target, bip)
    if before != after:
        raise RuntimeError("native GRUB package qualification changed the existing BIOS MBR or 1 MiB Boot Partition")
    (directory / "bios-grub-package-check.json").write_text(
        json.dumps({"partition": bip, "sector_size": table.get("sectorsize", 512),
                    "before": before, "after": after}, indent=2) + "\n",
        encoding="utf-8",
    )
    (directory / "bios-grub-packages.txt").write_text(packages, encoding="utf-8")
    expected_packages = ("grub2-tools-", "grub2-pc-", "grub2-pc-modules-")
    lines = packages.splitlines()
    if not any("GRUB" in line and "2.06" in line for line in lines):
        raise RuntimeError(f"Oracle stock BIOS GRUB is not version 2.06:\n{packages}")
    for prefix in expected_packages:
        if not any(line.startswith(prefix) for line in lines):
            raise RuntimeError(f"Oracle BIOS package evidence omitted {prefix}:\n{packages}")
    if not any(line.startswith("BIOS_GRUB_CONFIG_UUID=") and line.partition("=")[2]
               for line in lines):
        raise RuntimeError(f"Oracle BIOS GRUB configuration is not reachable:\n{packages}")
    return packages


def probe_vendor_bios(directory):
    marker = directory / "bios-vendor-seabios-preflight.json"
    if marker.is_file():
        record = json.loads(marker.read_bytes())
        if (record.get("direct_vendor_boot") is not True
                or record.get("firmware_vendor") != "SeaBIOS"
                or record.get("firmware_version") is None
                or record.get("firmware_argv", {}).get("bios") != str(SEABIOS)):
            raise RuntimeError("saved SeaBIOS preflight does not prove a direct vendor-image boot")
        return record

    guest_name = "vendor-seabios-preflight"
    attempt = 1
    while (any((directory / f"{guest_name}{suffix}").exists()
               for suffix in (".serial.log", ".qemu.log", ".qemu.argv"))
           or (directory / f"bios-vendor-seabios-failure-{attempt:02d}.json").exists()):
        attempt += 1
        guest_name = f"vendor-seabios-preflight-{attempt:02d}"
    failure_marker = directory / f"bios-vendor-seabios-failure-{attempt:02d}.json"
    direct_vendor_boot = False
    phase = "boot"
    try:
        with Guest(directory, guest_name, media=True, seed=True,
                   firmware="bios") as guest:
            guest.ready(timeout=180)
            probe = guest.ssh(
                "printf 'BIOS_FIRMWARE='; "
                "if test -e /sys/firmware/efi; then echo uefi; else echo legacy; fi; "
                "printf 'BIOS_VENDOR '; cat /sys/class/dmi/id/bios_vendor; "
                "printf 'BIOS_VERSION '; cat /sys/class/dmi/id/bios_version; "
                "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
                "printf 'KERNEL '; uname -r; printf 'SELINUX '; getenforce",
                stdout=subprocess.PIPE, text=True,
            ).stdout
            firmware_vendor_match = re.search(r"^BIOS_VENDOR (.+)$", probe, re.MULTILINE)
            firmware_version_match = re.search(r"^BIOS_VERSION (.+)$", probe, re.MULTILINE)
            firmware_vendor = firmware_vendor_match[1].strip() if firmware_vendor_match else ""
            firmware_version = firmware_version_match[1].strip() if firmware_version_match else ""
            firmware_argv = guest.command
            bios_argument = next(
                (firmware_argv[index + 1] for index, argument in enumerate(firmware_argv[:-1])
                 if argument == "-bios"), None)
            if bios_argument != str(SEABIOS):
                raise RuntimeError(f"QEMU was not launched with the expected SeaBIOS file: {firmware_argv}")
            if ("BIOS_FIRMWARE=legacy" not in probe or firmware_vendor != "SeaBIOS"
                    or not firmware_version or "RELEASE ol 9.8" not in probe
                    or "KERNEL 6.12.0-" not in probe or "SELINUX Enforcing" not in probe):
                raise RuntimeError(
                    "the official Oracle image did not boot directly under the expected SeaBIOS "
                    f"firmware; QEMU argv={firmware_argv!r}, guest probe:\n{probe}")
            direct_vendor_boot = True
            phase = "stock-bootloader-inventory"
            target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
            table = json.loads(guest.ssh(
                f"sudo sfdisk --json {target}", stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
            bip = bios_boot_partition(table)
            packages = qualify_bios_grub(guest, directory)
            hashes = bios_boot_sector_hashes(guest, target, bip)
            guest.stop()
    except Exception as error:
        record = {
            "direct_vendor_boot": direct_vendor_boot,
            "phase": phase,
            "error": f"{type(error).__name__}: {error}",
            "vendor_image_sha256": IMAGE_SHA256,
            "qemu_argv": f"{guest_name}.qemu.argv",
            "serial_log": f"{guest_name}.serial.log",
            "qemu_log": f"{guest_name}.qemu.log",
        }
        failure_marker.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        raise RuntimeError(
            "the Oracle vendor SeaBIOS preflight failed before any boot-sector activation; "
            f"see {failure_marker}, {directory / record['serial_log']}, and "
            f"{directory / record['qemu_log']} (QEMU argv: {directory / record['qemu_argv']})") from error
    record = {
        "distribution": "Oracle Linux 9.8 x86_64",
        "direct_vendor_boot": True,
        "boot_observation": probe,
        "firmware_vendor": firmware_vendor,
        "firmware_version": firmware_version,
        "firmware_argv": {"bios": bios_argument, "qemu": firmware_argv},
        "qemu_argv": f"{guest_name}.qemu.argv",
        "serial_log": f"{guest_name}.serial.log",
        "qemu_log": f"{guest_name}.qemu.log",
        "vendor_kernel": re.search(r"^KERNEL (.+)$", probe, re.MULTILINE)[1],
        "stock_grub_packages": packages,
        "bios_boot_partition": bip,
        "system_gpt": table,
        "sector_size": table.get("sectorsize", 512),
        "boot_sector_hashes": hashes,
    }
    (directory / "stock-boot-probe.txt").write_text(probe, encoding="utf-8")
    marker.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (directory / "bios-vendor-seabios-preflight.txt").write_text(
        probe + "\n" + packages + "\n" + json.dumps(hashes, sort_keys=True) + "\n",
        encoding="utf-8")
    return record


def native_base_path(plan):
    plan_sha256 = hashlib.sha256(json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return f"/root/repart-ol9/native-base-{plan_sha256}", plan_sha256


def validate_native_base_manifest(manifest, plan):
    from native_image import plan_modules

    distribution = manifest.get("native_distribution", {})
    approved = plan.get("production_distribution", {})
    if (distribution.get("id") != "ol" or distribution.get("version_id") != "9.8"
            or distribution.get("id") != approved.get("id")
            or distribution.get("version_id") != approved.get("version_id")):
        raise RuntimeError("native recovery base is not built from the approved Oracle Linux 9.8 userspace")
    if manifest.get("kernel_release") != approved.get("running_kernel"):
        raise RuntimeError("native recovery base does not use the approved stock Oracle kernel")
    package_receipt = manifest.get("kernel_packages", {})
    if (package_receipt.get("source") != "installed"
            or package_receipt.get("kernel_release") != approved.get("running_kernel")):
        raise RuntimeError("native recovery base lacks installed Oracle kernel package provenance")
    artifacts = manifest.get("artifacts", {})
    if set(artifacts) != {"vmlinuz", "base.img"} or manifest.get("version") != 1:
        raise RuntimeError("native recovery base manifest has an unexpected schema or artifact set")
    missing = set(plan_modules(plan)) - set(manifest.get("modules", ()))
    if missing:
        raise RuntimeError(f"native recovery base omitted plan-required kernel modules: {sorted(missing)}")
    return manifest


def validate_native_base_directory(base, plan):
    manifest = validate_native_base_manifest(
        json.loads((base / "image.json").read_bytes()), plan)
    sums = {}
    for line in (base / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or name in sums:
            raise RuntimeError("native base SHA256SUMS has an invalid or duplicate entry")
        sums[name] = digest
    if set(sums) != {"vmlinuz", "base.img", "image.json"}:
        raise RuntimeError("native base SHA256SUMS has an unexpected artifact set")
    for name, record in manifest["artifacts"].items():
        path = base / name
        if (not path.is_file() or path.stat().st_size != record.get("bytes")
                or sha256(path) != record.get("sha256") or sums.get(name) != record.get("sha256")):
            raise RuntimeError(f"native base artifact failed manifest verification: {name}")
    if sums["image.json"] != sha256(base / "image.json"):
        raise RuntimeError("native base manifest SHA-256 differs from SHA256SUMS")
    return manifest


def build_native_base(guest, plan, directory):
    remote_base, plan_sha256 = native_base_path(plan)
    script = f"""set -Eeuo pipefail
base={shlex.quote(remote_base)}
if [ ! -e "$base" ]; then
    python3 /usr/lib/repart/native_image.py /root/repart-ol9/plan.json "$base" --sysroot /
else
    test -d "$base" && test ! -L "$base"
    printf 'repart: reusing native base for plan %s\\n' {shlex.quote(plan_sha256)}
fi
test -s "$base/image.json" -a -s "$base/vmlinuz" -a -s "$base/base.img" -a -s "$base/SHA256SUMS"
"""
    result = guest.ssh("sudo bash -se", check=False, input=script.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=3600)
    output = result.stdout.decode("utf-8", errors="replace")
    (directory / "native-image-build.log").write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Oracle native recovery build failed ({result.returncode}); "
                           f"see {directory / 'native-image-build.log'}:\\n{output}")
    return remote_base, plan_sha256


def build_bios_bundle(guest, remote_base, plan_sha256, directory):
    remote_bundle = f"/root/repart-ol9/native-bundle-{plan_sha256}"
    script = f"""set -Eeuo pipefail
bundle={shlex.quote(remote_bundle)}
if [ ! -e "$bundle" ]; then
    /usr/lib/repart/make-image.sh bundle {shlex.quote(remote_base)} \\
        /root/repart-ol9/plan.json "$bundle"
else
    test -d "$bundle" && test ! -L "$bundle"
    printf 'repart: reusing stock-GRUB bundle for plan %s\\n' {shlex.quote(plan_sha256)}
fi
test -s "$bundle/bios-selector.bin" -a -s "$bundle/bios-selector.json"
"""
    result = guest.ssh("sudo bash -se", check=False, input=script.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, timeout=900)
    output = result.stdout.decode("utf-8", errors="replace")
    (directory / "bios-native-bundle.log").write_text(output, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Oracle's stock GRUB could not build the BIOS recovery selector "
                           f"({result.returncode}); see {directory / 'bios-native-bundle.log'}:\\n{output}")
    return remote_bundle


def verify_bundle(plan, bundle, firmware):
    expected = {
        "bios": {"plan.json", "image.json", "base-SHA256SUMS", "vmlinuz", "initramfs.img",
                 "SHA256SUMS", "bios-selector.bin", "bios-selector.json"},
        "uefi": {"plan.json", "image.json", "base-SHA256SUMS", "vmlinuz", "initramfs.img",
                 "SHA256SUMS", "maintenance.efi", "selector.efi", "selector-manifest.json"},
    }[firmware]
    actual = {path.name for path in bundle.iterdir() if path.is_file()}
    if actual != expected:
        raise RuntimeError(f"{firmware.upper()} recovery bundle has an unexpected file set: {sorted(actual)}")
    sums = {}
    for line in (bundle / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or name in sums:
            raise RuntimeError("recovery bundle SHA256SUMS has an invalid or duplicate entry")
        sums[name] = digest
    if set(sums) != actual - {"SHA256SUMS"}:
        raise RuntimeError("recovery bundle SHA256SUMS does not cover every artifact exactly once")
    for name, digest in sums.items():
        if sha256(bundle / name) != digest:
            raise RuntimeError(f"recovery bundle artifact failed SHA-256 verification: {name}")
    manifest = validate_native_base_manifest(
        json.loads((bundle / "image.json").read_bytes()), plan)
    base_sums = {}
    for line in (bundle / "base-SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or name in base_sums:
            raise RuntimeError("native base receipt has an invalid or duplicate entry")
        base_sums[name] = digest
    if set(base_sums) != {"vmlinuz", "base.img", "image.json"}:
        raise RuntimeError("native base receipt has an unexpected artifact set")
    for name, artifact in manifest["artifacts"].items():
        if base_sums.get(name) != artifact.get("sha256"):
            raise RuntimeError(f"native base receipt differs from its manifest: {name}")
    if base_sums["image.json"] != sha256(bundle / "image.json"):
        raise RuntimeError("bundled native manifest differs from its base receipt")
    if sha256(bundle / "vmlinuz") != manifest["artifacts"]["vmlinuz"]["sha256"]:
        raise RuntimeError("bundled kernel differs from the Oracle native base manifest")
    if firmware == "bios":
        selector = json.loads((bundle / "bios-selector.json").read_bytes())
        plan_sha256 = hashlib.sha256(json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
        if selector.get("plan") != plan_sha256:
            raise RuntimeError("BIOS selector manifest is not bound to the staged plan")
        if selector.get("core", {}).get("sha256") != sha256(bundle / "bios-selector.bin"):
            raise RuntimeError("stock BIOS selector differs from its build manifest")
        for name in ("vmlinuz", "initramfs.img"):
            if selector.get("inputs", {}).get(name) != sha256(bundle / name):
                raise RuntimeError(f"stock BIOS selector was built from different {name} bytes")
    else:
        selector = json.loads((bundle / "selector-manifest.json").read_bytes())
        plan_sha256 = hashlib.sha256(json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
        if (selector.get("plan_sha256") != plan_sha256
                or selector.get("selector_sha256") != sha256(bundle / "selector.efi")):
            raise RuntimeError("EFI selector differs from its native build manifest")
    return manifest


def refresh_bundle_checksums(bundle):
    checksums = "".join(f"{sha256(path)}  {path.name}\n"
                        for path in sorted(bundle.iterdir())
                        if path.is_file() and path.name != "SHA256SUMS")
    (bundle / "SHA256SUMS").write_text(checksums, encoding="ascii")


def receive_guest_files(guest, remote_directory, filenames, destination):
    names = tuple(filenames)
    command = (f"sudo tar -C {shlex.quote(remote_directory)} -cf - "
               + " ".join(shlex.quote(name) for name in names))
    payload = guest.ssh(command, stdout=subprocess.PIPE, text=False).stdout
    destination.mkdir(parents=True, exist_ok=True)
    expected = set(names)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        members = archive.getmembers()
        if len(members) != len(expected) or {member.name for member in members} != expected:
            raise RuntimeError("the Oracle guest returned an unexpected native recovery artifact set")
        for member in members:
            if not member.isfile() or member.size < 0:
                raise RuntimeError(f"native recovery artifact is not a regular file: {member.name}")
            source = archive.extractfile(member)
            if source is None:
                raise RuntimeError(f"native recovery artifact is unreadable: {member.name}")
            target = destination / Path(member.name).name
            data = source.read()
            if len(data) != member.size:
                raise RuntimeError(f"native recovery artifact was truncated: {member.name}")
            if target.exists():
                if target.read_bytes() != data:
                    raise RuntimeError(f"previous native recovery artifact differs: {target}")
            else:
                target.write_bytes(data)


def bios_capacity_report(plan, bip, package_output, bundle):
    from bootstrap import BIOS_LIMIT
    from repart import BIOS_GUARD_SECTORS, SLOT_SIZE, bios_guard_sector

    boot = plan["boot"]
    if plan.get("recovery", {}).get("source") != "local":
        raise RuntimeError("the Oracle BIOS capacity report only qualifies its local recovery-image source")
    plan_sha256 = hashlib.sha256(json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    core_bytes = None
    padded_core_bytes = None
    if bundle is not None:
        selector = json.loads((bundle / "bios-selector.json").read_bytes())
        if selector.get("plan") != plan_sha256:
            raise RuntimeError("stock Oracle GRUB selector manifest is not bound to this BIOS plan")
        core_bytes = selector.get("core", {}).get("bytes")
        if type(core_bytes) is not int or core_bytes <= 0:
            raise RuntimeError("stock Oracle GRUB selector manifest has no core size")
        padded_core_bytes = ((core_bytes + SECTOR - 1) // SECTOR) * SECTOR
    reserve_start = boot["reserve_start"]
    guard = bios_guard_sector(plan)
    available_bytes = (guard - reserve_start) * SECTOR
    if padded_core_bytes is not None and padded_core_bytes > available_bytes:
        raise RuntimeError(
            f"stock Oracle GRUB selector needs {padded_core_bytes} reserved bytes but only "
            f"{available_bytes} are available before BIOS activation")
    if boot["reserve_size"] * SECTOR > bip["size"] * SECTOR:
        raise RuntimeError("the approved BIOS recovery reserve exceeds the existing BIOS Boot Partition")
    existing = boot.get("existing_grub", {})
    original_core_bytes = sum(end - start for start, end in existing.get("extents", ())) * SECTOR
    bip_start, bip_end = bip["start"], bip["start"] + bip["size"]
    reserve_end = reserve_start + boot["reserve_size"]
    if not bip_start <= reserve_start < guard < reserve_end <= bip_end:
        raise RuntimeError("the BIOS selector reserve or guard falls outside the existing 1 MiB BIP")
    for start, end in existing.get("extents", ()):
        if not bip_start <= start < end <= bip_end:
            raise RuntimeError("Oracle's original GRUB extents fall outside the existing BIOS Boot Partition")
        if start < reserve_start + boot["reserve_size"] and end > reserve_start:
            raise RuntimeError("the planned BIOS selector reserve overlaps Oracle's original GRUB extents")
    if core_bytes is not None and core_bytes > BIOS_LIMIT:
        raise RuntimeError(f"stock Oracle BIOS selector exceeds the {BIOS_LIMIT}-byte GRUB core limit")
    number = re.search(r"(\d+)$", Path(bip["node"]).name)
    if number is None:
        raise RuntimeError(f"cannot identify the Oracle BIOS Boot Partition number: {bip}")
    report = {
        "plan_sha256": plan_sha256,
        "bios_boot_partition": {"number": int(number[1]), "node": bip["node"], "start_sector": bip["start"],
                                "sectors": bip["size"], "bytes": bip["size"] * SECTOR},
        "recovery_source": plan["recovery"]["source"],
        "stock_grub_packages": package_output.splitlines(),
        "original_grub": {"core_sector": existing.get("core"),
                          "extents": existing.get("extents"),
                          "allocated_bytes": original_core_bytes,
                          "sha256": existing.get("sha256"),
                          "plan_record": existing},
        "plan_eligible": True,
        "approved_reserve": {"start_sector": reserve_start, "sectors": boot["reserve_size"],
                             "bytes": boot["reserve_size"] * SECTOR,
                             "guard_sector": guard,
                             "journal_bytes": 2 * SLOT_SIZE,
                             "guard_bytes": BIOS_GUARD_SECTORS * SECTOR},
        "selector": {"compiled": bundle is not None, "bytes": core_bytes,
                     "sector_padded_bytes": padded_core_bytes,
                     "network_payload_bytes": 0,
                     "available_bytes": available_bytes,
                     "remaining_bytes": (available_bytes - padded_core_bytes
                                         if padded_core_bytes is not None else None)},
    }
    return report


def stage(directory, *, resume=False, firmware="uefi"):
    verify_vendor_image()
    if firmware not in {"uefi", "bios"}:
        raise ValueError(f"unsupported Oracle fixture firmware: {firmware}")
    mode_path = directory / "firmware-mode.txt"
    if resume:
        required = ("machine-uuid", "identity", "identity.pub", "OVMF_VARS.fd",
                    "system.qcow2", "home.raw", "usb.raw", "seed.iso")
        if not directory.is_dir() or any(not (directory / name).is_file() for name in required):
            raise FileNotFoundError("resume requires the existing disposable OL9 guest artifacts")
        if any((directory / name).exists() for name in ("activation.sha256", "storage-estimate.json")):
            raise RuntimeError("stage cannot be resumed after recovery media preparation; use the staged plan")
        if mode_path.is_file() and mode_path.read_text().strip() != firmware:
            raise RuntimeError("resume firmware differs from the mode used to stage this disposable guest")
        if firmware == "bios" and not mode_path.is_file():
            raise FileNotFoundError("BIOS resume requires the original firmware-mode.txt record")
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
        mode_path.write_text(firmware + "\n", encoding="ascii")

    bios_baseline = probe_vendor_bios(directory) if firmware == "bios" else None
    if firmware == "bios" and (
            not isinstance(bios_baseline, dict)
            or bios_baseline.get("direct_vendor_boot") is not True
            or not {"stock_grub_packages", "bios_boot_partition", "system_gpt", "boot_sector_hashes"}
            <= set(bios_baseline)):
        raise RuntimeError("the direct Oracle vendor SeaBIOS preflight is incomplete")
    with Guest(directory, "stage-resume" if resume else "stage", media=True, seed=True,
               firmware=firmware) as guest:
        guest.ready()
        if firmware == "bios":
            initial, kernel, package, kernel_detail = configure_native_guest(
                guest, directory, preserve_stock_kernel=True)
            packages = qualify_bios_grub(guest, directory)
            if packages != bios_baseline["stock_grub_packages"]:
                raise RuntimeError("Oracle's stock GRUB version or production config changed during setup")
            bios_authorization = None
        else:
            initial, kernel, package, kernel_detail = configure_native_guest(guest, directory)
            packages = None
            bios_authorization = None
        configure_home_workload(guest, directory)
        transfer_sources(guest)
        guest.ssh(
            "sudo install -d -m 0755 /usr/lib/repart /root/repart-ol9 && "
            "sudo cp -a /opt/repart/modules/*.py /usr/lib/repart/ && "
            "sudo python3 -m py_compile /usr/lib/repart/*.py"
        )
        if firmware == "bios":
            bios_authorization = authorize_bios_emulator(
                guest, directory, f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}")
        previous_plan = guest.ssh(
            "sudo bash -c 'if test -f /root/repart-ol9/plan.json; then "
            "cat /root/repart-ol9/plan.json; fi'",
            check=False, stdout=subprocess.PIPE,
        )
        if previous_plan.returncode == 0 and previous_plan.stdout:
            attempt = len(list(directory.glob("plan-stage-attempt-*.json"))) + 1
            (directory / f"plan-stage-attempt-{attempt:02}.json").write_bytes(previous_plan.stdout)
            (directory / f"plan-stage-attempt-{attempt:02}.txt").write_text(
                "The fixture preserved this generated plan before retrying the incomplete stage.\n",
                encoding="utf-8",
            )
        guest.ssh("sudo rm -f /root/repart-ol9/recipe.json "
                  "/root/repart-ol9/plan.json /root/repart-ol9/inventory.json")
        system_target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
        home_target = f"/dev/disk/by-id/virtio-{HOME_SERIAL}"
        system_table = json.loads(guest.ssh(
            f"sudo sfdisk --json {system_target}", stdout=subprocess.PIPE,
            text=True).stdout)["partitiontable"]
        (directory / "system-gpt-before.json").write_text(
            json.dumps(system_table, indent=2) + "\n", encoding="utf-8")
        if system_table.get("label") != "gpt":
            raise RuntimeError(f"Oracle system disk is not GPT: {system_table.get('label')}")
        if firmware == "bios":
            original_table = bios_baseline["system_gpt"]
            if any(system_table.get(key) != original_table.get(key)
                   for key in ("label", "id", "sectorsize", "partitions")):
                raise RuntimeError("Oracle's BIOS GPT geometry changed after the vendor boot preflight")
        boot_recipe, boot_partition = boot_settings(firmware, system_table)
        if bios_authorization:
            boot_hashes = bios_boot_sector_hashes(guest, system_target, boot_partition)
            expected_hashes = bios_baseline["boot_sector_hashes"]
            if boot_hashes != expected_hashes:
                raise RuntimeError("the Oracle vendor BIOS boot sectors changed during native kernel setup")
            original_bip = bios_baseline["bios_boot_partition"]
            if any(boot_partition.get(key) != original_bip.get(key)
                   for key in ("start", "size", "type", "uuid")):
                raise RuntimeError("the BIOS Boot Partition changed after the direct vendor boot")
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
            "boot": boot_recipe,
            "recovery": {"source": "local", "uuid": MEDIA_UUID},
            "donor": {"type": "usb", "uuid": DONOR_UUID},
            "production": {"units": ["httpd.service", "repart-ol9-worker.service"]},
            "maintenance": {"on_failure": "hold", "console": True},
        }
        guest.ssh("sudo tee /root/repart-ol9/recipe.json >/dev/null",
                  input=json.dumps(recipe).encode())
        efi = record_efi(guest, directory, "before-plan") if firmware == "uefi" else None
        guest.ssh(
            "sudo bash -o pipefail -c 'python3 /usr/lib/repart/repart.py inventory --json "
            "> /root/repart-ol9/inventory.json'"
        )
        guest.ssh(
            "sudo python3 /usr/lib/repart/repart.py plan "
            "/root/repart-ol9/recipe.json /root/repart-ol9/plan.json"
        )
        plan_bytes = guest.ssh("sudo cat /root/repart-ol9/plan.json", stdout=subprocess.PIPE).stdout
        plan = json.loads(plan_bytes)
        if not plan.get("security", {}).get("selinux_enforcing"):
            raise RuntimeError("the plan did not bind Oracle's enforcing SELinux state")
        if plan["before"] != plan["after"]:
            raise RuntimeError("the fixture must leave Oracle's system/root geometry unchanged")
        if plan["security"].get("root_growth_guard"):
            raise RuntimeError("an unchanged Oracle root unexpectedly requires a growth guard")
        if len(plan["filesystems"]) != 1:
            raise RuntimeError(f"expected one selected /home filesystem, got {plan['filesystems']}")
        bios_plan_capacity = None
        if firmware == "uefi":
            verify_planned_efi(plan, efi)
        else:
            if plan["boot"].get("write_qualification", {}).get("profile", {}).get("id") != BIOS_PROFILE_ID:
                raise RuntimeError("the compiled Oracle BIOS plan omitted its signed emulator qualification")
            before = plan["boot"].get("existing_grub", {})
            if before.get("sha256") is None:
                raise RuntimeError("the compiled Oracle BIOS plan did not capture the original GRUB core")
            bios_initial_observation = verify_bios_boot_observation(
                bios_boot_observation(guest, plan), plan,
                expected_pointer=before["core"], context="pre-reconstruction BIOS boot")
            bios_plan_capacity = bios_capacity_report(plan, boot_partition, packages, None)
            (directory / "bios-capacity-preflight.json").write_text(
                json.dumps(bios_plan_capacity, indent=2) + "\n", encoding="utf-8")
            print("Oracle BIOS partition/core preflight, before image build or activation:\n"
                  + json.dumps(bios_plan_capacity, indent=2), flush=True)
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
    if firmware == "uefi":
        boot_record = {
            "mode": "uefi",
            "planned_order": plan["boot"]["order"],
            "original_entry": plan["boot"]["original"],
            "original_entry_sha256": plan["boot"]["entry_digests"][plan["boot"]["original"]],
            "before_plan_boot_current": efi["boot_current"],
            "before_plan_bootorder_sha256": efi["raw_variables"]["BootOrder"]["sha256"],
            "before_plan_bootcurrent_sha256": efi["raw_variables"]["BootCurrent"]["sha256"],
        }
    else:
        boot_record = {
            "mode": "bios",
            "firmware": "SeaBIOS",
            "qualification": bios_authorization,
            "stock_grub_packages": packages.splitlines(),
            "bios_boot_partition": boot_partition,
            "vendor_seabios_preflight": bios_baseline,
            "capacity_preflight": bios_plan_capacity,
            "original_boot_sector_hashes": boot_hashes,
            "original_grub": plan["boot"]["existing_grub"],
            "pre_reconstruction_observation": bios_initial_observation,
        }
    staged = {
        "distribution": "Oracle Linux 9.8 x86_64 KVM template",
        "source_image": str(IMAGE),
        "source_sha256": sha256(IMAGE),
        "source_integrity": "Oracle-published SHA-256 verified over HTTPS; no detached image signature was linked",
        "initial_vendor_kernel": re.search(r"^KERNEL (.+)$", initial, re.MULTILINE)[1],
        "production_kernel": kernel,
        "production_kernel_package": package,
        "native_kernel_verification": kernel_detail,
        "python": "Oracle Linux system Python with vendor PyYAML",
        "selinux": "enforcing",
        "system_gpt_before": system_table,
        "home_gpt_before": home_table,
        "system_root_geometry_changed": False,
        "cloud_init_growpart_policy": growpart_policy,
        "boot": boot_record,
        "plan_sha256": plan_hash,
        "result": f"staged on Oracle kernel {kernel} with enforcing SELinux and {firmware.upper()} firmware",
    }
    (directory / "staged.json").write_text(json.dumps(staged, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(staged, indent=2), flush=True)


def ensure_media_directory(partition, path):
    result = subprocess.run(["mdir", "-i", partition, path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        run("mmd", "-i", partition, path)


def prepare_media(directory):
    verify_vendor_image()
    plan = json.loads((directory / "plan.json").read_bytes())
    expected = (directory / "plan.sha256").read_text().strip()
    actual = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=True).encode()).hexdigest()
    staged = json.loads((directory / "staged.json").read_bytes())
    if expected != actual or sha256(IMAGE) != staged["source_sha256"]:
        raise RuntimeError("the staged plan or immutable Oracle image changed")
    if plan["boot"]["mode"] not in {"bios", "uefi"}:
        raise RuntimeError(f"unsupported staged firmware mode: {plan['boot']['mode']}")
    firmware = plan["boot"]["mode"]
    if any((directory / name).exists() for name in ("activation.sha256", "storage-estimate.json")):
        raise RuntimeError("recovery media was already prepared for this plan")
    base = directory / "maintenance-base"
    bundle = directory / "bundle"
    generation = directory / "activation-generation"
    if generation.exists():
        raise RuntimeError(f"activation generation already exists; preserve and inspect {generation}")
    if firmware == "bios":
        with Guest(directory, "native-bios-image", media=True, seed=True, firmware="bios") as guest:
            guest.ready()
            remote_base, plan_sha256 = build_native_base(guest, plan, directory)
            remote_bundle = build_bios_bundle(guest, remote_base, plan_sha256, directory)
            receive_guest_files(
                guest, remote_bundle,
                ("plan.json", "image.json", "base-SHA256SUMS", "vmlinuz", "initramfs.img",
                 "SHA256SUMS", "bios-selector.bin", "bios-selector.json"), bundle,
            )
            guest.stop()
        if (directory / "plan.sha256").read_text().strip() != plan_sha256:
            raise RuntimeError("native BIOS bundle path was not bound to the reviewed plan digest")
        if json.loads((bundle / "plan.json").read_bytes()) != plan:
            raise RuntimeError("native BIOS bundle contains a different transaction plan")
        refresh_bundle_checksums(bundle)
        verify_bundle(plan, bundle, firmware)
        table = staged["system_gpt_before"]
        bip = bios_boot_partition(table)
        package_output = "\n".join(staged["boot"]["stock_grub_packages"])
        capacity = bios_capacity_report(plan, bip, package_output, bundle)
        (directory / "bios-capacity.json").write_text(
            json.dumps(capacity, indent=2) + "\n", encoding="utf-8")
        print("Oracle BIOS boot-area capacity, before activation:\n"
              + json.dumps(capacity, indent=2), flush=True)
    else:
        with Guest(directory, "native-uefi-image", media=True, seed=True, firmware="uefi") as guest:
            guest.ready()
            remote_base, plan_sha256 = build_native_base(guest, plan, directory)
            receive_guest_files(
                guest, remote_base, ("vmlinuz", "base.img", "image.json", "SHA256SUMS"), base,
            )
            guest.stop()
        if (directory / "plan.sha256").read_text().strip() != plan_sha256:
            raise RuntimeError("native UEFI base path was not bound to the reviewed plan digest")
        manifest = validate_native_base_directory(base, plan)
        if sha256(IMAGE) != staged["source_sha256"]:
            raise RuntimeError("the immutable Oracle backing image changed during native recovery construction")
        if manifest["kernel_release"] != staged["production_kernel"]:
            raise RuntimeError("the native recovery base kernel differs from the staged Oracle kernel")
        run("bash", PROJECT / "make-image.sh", "bundle", base, directory / "plan.json",
            bundle, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        run(sys.executable, "-B", PROJECT / "bootstrap.py", "build-uefi",
            directory / "plan.json", "--images", bundle)
        refresh_bundle_checksums(bundle)
        verify_bundle(plan, bundle, firmware)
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
        "lane_allocation_limit_bytes": 4 * 1024 * MIB,
    }
    (directory / "storage-estimate.json").write_text(json.dumps(estimate, indent=2) + "\n",
                                                     encoding="utf-8")
    if estimate["estimated_upper_bound_after_backup_and_restore_bytes"] > 4 * 1024 * MIB:
        raise RuntimeError("the conservative OL9 reconstruction allocation estimate exceeds 4 GiB")
    print(json.dumps(estimate, indent=2), flush=True)


def production_check(guest, plan, *, require_admission):
    transaction = plan["transaction"]
    stage = "committed candidate" if require_admission else "detached production"
    if require_admission:
        transaction_check = (
            "transaction_state=Journal(plan,disk_path(plan['target'])).latest()\n"
            "assert transaction_state['phase']=='complete', transaction_state\n"
            "assert transaction_state.get('plan')==digest(json_bytes(plan)), transaction_state\n"
            "manifest=transaction_state.get('manifest')\n"
        )
    else:
        transaction_check = (
            "receipt_path=Path('/var/lib/repart')/plan['transaction']/'boot-cleanup.json'\n"
            "assert receipt_path.is_file() and not receipt_path.is_symlink(), receipt_path\n"
            "transaction_state=json.loads(receipt_path.read_text())\n"
            "assert transaction_state.get('status')=='complete' and "
            "transaction_state.get('phase')=='complete', transaction_state\n"
            "assert transaction_state.get('plan')==digest(json_bytes(plan)), transaction_state\n"
            "manifest=transaction_state.get('manifest')\n"
        )
    admission_check = (
        "sudo env PYTHONPATH=/usr/lib/repart python3 - <<'PY'\n"
        "import json\nimport re\nimport subprocess\nfrom pathlib import Path\n"
        "from production import admission_record\n"
        "from repart import Journal, digest, disk_path, json_bytes, load_plan\n"
        "plan=load_plan('/root/repart-ol9/plan.json')\n"
        f"assert plan['transaction'] == {transaction!r}\n"
        + transaction_check
        + "assert isinstance(manifest,str) and re.fullmatch(r'[a-f0-9]{64}',manifest), transaction_state\n"
        "state=Path('/etc/repart')/plan['transaction']\n"
        "assert state.is_dir() and not state.is_symlink(), state\n"
        "marker=state/'admitted.json'\n"
        "assert marker.is_file() and not marker.is_symlink(), marker\n"
        "admitted=json.loads(marker.read_text())\n"
        "expected=admission_record(plan,manifest)\n"
        "assert isinstance(admitted,dict) and set(admitted)==set(expected), admitted\n"
        "for field in ('version','transaction','plan_sha256','storage_generation','layout'):\n"
        " assert admitted[field]==expected[field], (field,admitted,expected)\n"
        "assert type(admitted.get('admitted_at')) is int and admitted['admitted_at']>0, admitted\n"
        "admission_unit=f\"repart-admission-{plan['transaction']}.service\"\n"
        "for unit in plan['production']['units']:\n"
        " for prop in ('After','Requisite'):\n"
        "  result=subprocess.run(['systemctl','show',f'--property={prop}','--value',unit],"
        "check=True,capture_output=True,text=True)\n"
        "  assert admission_unit not in result.stdout.split(), (unit,prop,result.stdout)\n"
        "print(json.dumps({'transaction_state':transaction_state,'admitted':admitted,'checked_units':"
        "plan['production']['units']},sort_keys=True))\n"
        "PY\n"
    )
    command = (
        "set -eux; "
        f"test \"$(uname -r)\" = {plan['production_distribution']['running_kernel']}; "
        "test \"$(getenforce)\" = Enforcing; "
        "test \"$(cat /sys/fs/selinux/enforce)\" = 1; "
        "systemctl is-active --quiet httpd.service; "
        "systemctl is-active --quiet repart-ol9-worker.service; "
        "test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4; "
        "options=$(findmnt -n -o OPTIONS --mountpoint /home); "
        "for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done; "
        "curl --fail --silent --show-error http://127.0.0.1/ | "
        "grep -Fx 'persistent Oracle Linux 9 home workload'; "
        "python3 - <<'PY'\n"
        "import json\nfrom pathlib import Path\n"
        "workload=Path('/home/repart-workload')\n"
        "state=json.loads((workload/'service-state.json').read_text())\n"
        "assert state['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()\n"
        "assert state['uid']==0 and state['write']=='permitted'\n"
        "assert state['payload']=='persistent Oracle Linux 9 home workload'\n"
        "assert (workload/'index.html').read_text().strip()==state['payload']\n"
        "print(json.dumps(state, sort_keys=True))\nPY\n"
        "ls -Zd /home /home/repart-workload /home/repart-workload/index.html; "
        "sudo env PYTHONPATH=/usr/lib/repart python3 - <<'PY'\n"
        "import json\nfrom repart import disk_path, load_plan, production_security, verify_running\n"
        "plan=load_plan('/root/repart-ol9/plan.json')\n"
        "verify_running(plan, disk_path(plan['target']))\n"
        "print(json.dumps(production_security(plan), sort_keys=True))\nPY\n"
        + admission_check
        + "echo OL9_SELINUX_HOME_WORKLOAD_OK"
    )
    result = guest.ssh(command, check=False, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise RuntimeError(f"Oracle {stage} verification failed ({result.returncode}):\n{result.stdout}")
    return result.stdout


def verify_bios_trial_consumed(guest, directory, plan):
    selector = json.loads((directory / "bundle" / "bios-selector.json").read_bytes())
    environment = selector.get("trial_env")
    if not isinstance(environment, dict):
        raise RuntimeError("the stock BIOS selector manifest omitted its one-shot trial environment")
    path = environment.get("path")
    config = environment.get("config")
    if (not isinstance(path, str) or not path.startswith("/") or ".." in Path(path).parts
            or not isinstance(config, str) or not config.startswith("/")
            or ".." in Path(config).parts):
        raise RuntimeError("the stock BIOS selector manifest contains an invalid trial path")
    expected = f"repart_trial={plan['transaction']}-consumed"
    script = f"""set -Eeuo pipefail
config={shlex.quote(config)}
test "$(findmnt -n -o UUID --target "$config")" = {shlex.quote(environment['uuid'])}
mountpoint=$(findmnt -n -o TARGET --target "$config")
environment_file="${{mountpoint%/}}{path}"
state=$(grub2-editenv "$environment_file" list)
printf '%s\\n' "$state"
grep -Fx {shlex.quote(expected)} <<<"$state"
"""
    result = guest.ssh("sudo bash -se", input=script.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=False, check=False)
    output = result.stdout.decode("utf-8", errors="replace")
    if result.returncode or expected not in output.splitlines():
        raise RuntimeError(f"Oracle's BIOS one-shot trial marker is not durably consumed:\n{output}")
    return {"expected": expected, "environment": environment, "grub2_editenv": output}


def finish_candidate(guest, directory, plan):
    guest.ready(timeout=360)
    if plan["boot"]["mode"] == "uefi":
        efi = record_efi(guest, directory, "production-candidate")
        boot_result = verify_production_efi(plan, efi, "production candidate")
        bios_reboot = None
    else:
        boot_result = verify_bios_boot_observation(
            bios_boot_observation(guest, plan), plan,
            expected_pointer=plan["boot"]["existing_grub"]["core"], context="production candidate")
        trial = verify_bios_trial_consumed(guest, directory, plan)
    first = production_check(guest, plan, require_admission=True)
    (directory / "production-candidate-check.txt").write_text(first, encoding="utf-8")
    status = json.loads(guest.ssh(
        "sudo python3 /usr/lib/repart/repart.py status /root/repart-ol9/plan.json",
        stdout=subprocess.PIPE, text=True).stdout)
    if status.get("phase") != "complete":
        raise RuntimeError(f"production admission did not commit the reconstructed generation: {status}")
    if plan["boot"]["mode"] == "bios":
        before = verify_bios_boot_observation(
            bios_boot_observation(guest, plan), plan,
            expected_pointer=plan["boot"]["existing_grub"]["core"], context="before ordinary BIOS reboot")
        boot_ids = guest.reboot()
        second = production_check(guest, plan, require_admission=True)
        after = verify_bios_boot_observation(
            bios_boot_observation(guest, plan), plan,
            expected_pointer=plan["boot"]["existing_grub"]["core"], context="after ordinary BIOS reboot")
        trial_after = verify_bios_trial_consumed(guest, directory, plan)
        reboot_status = json.loads(guest.ssh(
            "sudo python3 /usr/lib/repart/repart.py status /root/repart-ol9/plan.json",
            stdout=subprocess.PIPE, text=True).stdout)
        if reboot_status.get("phase") != "complete":
            raise RuntimeError(f"the committed BIOS generation changed after reboot: {reboot_status}")
        (directory / "production-bios-ordinary-reboot-check.txt").write_text(second, encoding="utf-8")
        bios_reboot = {
            "before_boot_id": boot_ids[0], "after_boot_id": boot_ids[1],
            "phase_before": status["phase"], "phase_after": reboot_status["phase"],
            "before_boot": before, "after_boot": after,
            "trial_before_reboot": trial, "trial_after_reboot": trial_after,
            "production_check": second,
        }
    guest.ssh("sudo systemctl is-active --quiet httpd.service && "
              "sudo systemctl is-active --quiet repart-ol9-worker.service && "
              "sudo python3 /usr/lib/repart/bootstrap.py cleanup "
              "/root/repart-ol9/plan.json --confirm-healthy")
    guest.stop()
    if bios_reboot is not None:
        boot_result = {"mode": "bios", "candidate": boot_result,
                       "ordinary_reboot_before_cleanup": bios_reboot}
    return first, boot_result


def verify_detached(directory, plan):
    firmware = plan["boot"]["mode"]
    with Guest(directory, "detached", media=False, seed=True, firmware=firmware) as guest:
        guest.ready(timeout=360)
        if firmware == "uefi":
            efi = record_efi(guest, directory, "production-detached")
            boot_result = verify_production_efi(plan, efi, "detached production boot")
        else:
            observation = verify_bios_boot_observation(
                bios_boot_observation(guest, plan), plan,
                expected_pointer=plan["boot"]["existing_grub"]["core"],
                context="detached production boot")
            staged = json.loads((directory / "staged.json").read_bytes())
            target = f"/dev/disk/by-id/virtio-{SYSTEM_SERIAL}"
            bip = staged["boot"]["bios_boot_partition"]
            sectors = bios_boot_sector_hashes(guest, target, bip)
            if sectors != staged["boot"]["original_boot_sector_hashes"]:
                raise RuntimeError("detached Oracle boot sectors differ from their pre-transaction bytes")
            boot_result = {"mode": "bios", "observation": observation,
                           "boot_sector_hashes": sectors}
        final = production_check(guest, plan, require_admission=False)
        (directory / "production-detached-check.txt").write_text(final, encoding="utf-8")
        guest.ssh(f"sudo sfdisk --verify /dev/disk/by-id/virtio-{SYSTEM_SERIAL} && "
                  f"sudo sfdisk --verify /dev/disk/by-id/virtio-{HOME_SERIAL}")
        guest.stop()
    return final, boot_result


def record_success(directory, plan, first, final, first_boot, final_boot):
    staged = json.loads((directory / "staged.json").read_bytes())
    result = {
        "distribution": "Oracle Linux 9.8 x86_64",
        "source_image": IMAGE.name,
        "source_sha256": sha256(IMAGE),
        "source_integrity": "matches current Oracle-published HTTPS SHA-256; no detached image signature was linked",
        "native_kernel": staged["production_kernel"],
        "native_kernel_package": staged["production_kernel_package"],
        "python": "Oracle Linux system Python with vendor PyYAML",
        "selinux": "enforcing before planning, at candidate admission, and on detached production boot",
        "plan_sha256": (directory / "plan.sha256").read_text().strip(),
        "transaction": plan["transaction"],
        "filesystems_reconstructed": len(plan["filesystems"]),
        "mount_policy": "/home ext4 nodev,nosuid,noexec",
        "workload": "httpd served reconstructed home content under enforcing SELinux; the systemd workload read and wrote its persistent state",
        "production_admission": "passed for httpd.service and repart-ol9-worker.service",
        "cleanup": "passed",
        "final_boot": "passed with recovery USB and donor detached; NoCloud seed retained",
        "production_candidate_checks": first,
        "detached_production_checks": final,
        "case_allocated_final_bytes": used_bytes(directory),
        "result": "pass",
    }
    if plan["boot"]["mode"] == "uefi":
        result["planned_and_live_efi"] = {
            "planned_boot_order": plan["boot"]["order"],
            "planned_boot_current": plan["boot"]["original"],
            "planned_entry_sha256": plan["boot"]["entry_digests"],
            "candidate": first_boot,
            "detached": final_boot,
            "raw_efivar_evidence": [
                "efi-before-plan.txt",
                "efi-production-candidate.txt",
                "efi-production-detached.txt",
            ],
        }
    else:
        capacity = json.loads((directory / "bios-capacity.json").read_bytes())
        result["bios_boot_evidence"] = {
            "firmware": "SeaBIOS",
            "stock_grub_packages": staged["boot"]["stock_grub_packages"],
            "bios_boot_partition": staged["boot"]["bios_boot_partition"],
            "vendor_seabios_preflight": staged["boot"]["vendor_seabios_preflight"],
            "capacity_before_activation": capacity,
            "signed_emulator_qualification": staged["boot"]["qualification"],
            "original_grub": staged["boot"]["original_grub"],
            "candidate_and_ordinary_reboot_before_cleanup": first_boot,
            "detached_production_boot_after_cleanup": final_boot,
        }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)


def reconstruct(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    transaction = plan["transaction"]
    with Guest(directory, "reconstruction", media=True, seed=True,
               firmware=plan["boot"]["mode"]) as guest:
        guest.ready()
        guest.ssh("sudo mkdir -p /run/repart-media && "
                  f"sudo mount -o ro UUID={MEDIA_UUID} /run/repart-media")
        image_dir = f"/run/repart-media/repart/{transaction}"
        activation_digest = (directory / "activation.sha256").read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{64}", activation_digest):
            raise RuntimeError("the published activation digest is invalid")
        guest.ssh(
            "sudo systemd-run --quiet --no-block --collect --unit=repart-ol9-install "
            "--property=StandardOutput=journal+console --property=StandardError=journal+console "
            "--property=Type=exec /usr/bin/python3 /usr/lib/repart/bootstrap.py install "
            f"/root/repart-ol9/plan.json --images {image_dir} --approve {activation_digest} --reboot"
        )
        guest.wait_line(
            f"repart: restored ({len(plan['filesystems'])}/{len(plan['filesystems'])} filesystems durable)",
            timeout=900,
        )
        first, first_boot = finish_candidate(guest, directory, plan)
    final, final_boot = verify_detached(directory, plan)
    record_success(directory, plan, first, final, first_boot, final_boot)


def complete_candidate(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    with Guest(directory, "candidate-resume", media=True, seed=True,
               firmware=plan["boot"]["mode"]) as guest:
        first, first_boot = finish_candidate(guest, directory, plan)
    final, final_boot = verify_detached(directory, plan)
    record_success(directory, plan, first, final, first_boot, final_boot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    command = actions.add_parser("stage", help="boot vendor OL9 and compile its reconstruction plan")
    command.add_argument("directory", type=Path)
    command.add_argument("--resume", action="store_true")
    command.add_argument("--firmware", choices=("uefi", "bios"), default="uefi")
    command = actions.add_parser(
        "prepare-media", help="build recovery media from Oracle's selected native kernel")
    command.add_argument("directory", type=Path)
    command = actions.add_parser("reconstruct", help="run maintenance, admission, cleanup, and detached boot")
    command.add_argument("directory", type=Path)
    command = actions.add_parser("complete-candidate", help="finish admission and detached checks after a stopped host workflow")
    command.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(LAB.resolve()):
        parser.error(f"qualification case must be under {LAB}")
    if args.action == "stage":
        stage(directory, resume=args.resume, firmware=args.firmware)
    elif args.action == "prepare-media":
        prepare_media(directory)
    elif args.action == "complete-candidate":
        complete_candidate(directory)
    else:
        reconstruct(directory)


if __name__ == "__main__":
    main()
