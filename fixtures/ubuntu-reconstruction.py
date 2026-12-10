#!/usr/bin/env python3
"""Reconstruct a verified Ubuntu cloud installation with an enforcing AppArmor workload."""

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
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/jammy"
IMAGE = LAB / "jammy-server-cloudimg-amd64.img"
MIB = 1024 * 1024
SECTOR = 512
SYSTEM_SERIAL = "repart-system"
HOME_SERIAL = "repart-home"
HOME_UUID = "71cf9979-2b98-41d0-8d46-5b6ea21b8025"
HOME_PARTUUID = "4e6d1187-0a9a-47dd-b342-582c38fa226a"
MEDIA_ESP_UUID = "7E10-22AA"
DONOR_UUID = "2e604258-138c-4b43-9f2d-98f7d7ffe233"
MEDIA_ESP_ID = "7E1022AA"
HOME_START_SECTORS = 8192
HOME_SIZE_SECTORS = 2621440
DONOR_PARTITION_SECTORS = 3665920

MODULES = ("repart", "bootstrap", "partition_table", "donors", "s3_store", "filesystems",
           "production", "inventory", "lvm")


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
    return sum(item.stat().st_blocks * 512 for item in path.rglob("*") if item.is_file())


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def verify_vendor_image():
    signature = LAB / "SHA256SUMS.gpg"
    sums = LAB / "SHA256SUMS"
    keyring = LAB / "gnupg"
    if not all(path.exists() for path in (IMAGE, signature, sums, keyring)):
        raise FileNotFoundError("the signed Canonical Jammy image and verification inputs are required")
    run("gpg", "--homedir", keyring, "--verify", signature, sums)
    run("sha256sum", "-c", "--ignore-missing", "SHA256SUMS", cwd=LAB)
    if sha256(IMAGE) != "77d19e53656f87c95f1f6c6be59c789083b3f77fa08f9d88011ee04085c61f87":
        raise RuntimeError("Canonical image bytes differ from the independently recorded download hash")


def make_seed(directory, key):
    public_key = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    (directory / "user-data").write_text(
        "#cloud-config\nssh_pwauth: false\ndisable_root: true\n"
        f"ssh_authorized_keys:\n  - {public_key}\n",
        encoding="utf-8",
    )
    (directory / "meta-data").write_text(
        f"instance-id: repart-ubuntu-{uuid.uuid4().hex}\n"
        "local-hostname: repart-ubuntu-qualification\n",
        encoding="utf-8",
    )
    run("xorriso", "-as", "mkisofs", "-quiet", "-o", directory / "seed.iso", "-V", "cidata",
        "-J", "-r", directory / "user-data", directory / "meta-data")


def create_home_disk(path):
    with path.open("xb") as output:
        output.truncate(1536 * MIB)
    table = (
        "label: gpt\nunit: sectors\n"
        f"{path}1 : start=2048, size=2097152, type=linux, uuid={HOME_PARTUUID}, name=\"home\"\n"
    )
    run("sfdisk", "--quiet", "--wipe", "never", "--wipe-partitions", "never", path,
        input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", path)
    try:
        run("udevadm", "settle")
        run("mkfs.ext4", "-q", "-F", "-m", "0", "-U", HOME_UUID, "-L", "repart-home",
            "-O", "^orphan_file", f"{device}p1")
    finally:
        run("losetup", "--detach", device)


def qemu_command(directory, *, port, seed, media):
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2",
        "-m", "2048", "-display", "none", "-monitor", "none",
        "-smbios", f"type=1,uuid={directory.joinpath('machine-uuid').read_text().strip()},serial=repart-ubuntu",
        "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "-drive", f"if=pflash,format=raw,file={directory / 'OVMF_VARS.fd'}",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-chardev", f"file,id=serial,path={directory / 'guest.serial.log'}",
        "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={directory / 'system.qcow2'}",
        "-device", f"virtio-blk-pci,drive=system,serial={SYSTEM_SERIAL}",
        "-drive", f"if=none,id=home,format=raw,cache=none,file={directory / 'home.raw'}",
        "-device", f"virtio-blk-pci,drive=home,serial={HOME_SERIAL}",
    ]
    if seed:
        command += [
            "-drive", f"if=none,id=seed,format=raw,readonly=on,file={directory / 'seed.iso'}",
            "-device", "ide-cd,drive=seed",
        ]
    if media:
        command += [
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"if=none,id=media,format=raw,cache=none,file={directory / 'usb.raw'}",
            "-device", "usb-storage,bus=xhci.0,drive=media",
        ]
    return command


class Guest:
    def __init__(self, directory, name, *, media=False, seed=False):
        self.directory = directory
        self.port = available_port()
        self.command = qemu_command(directory, port=self.port, seed=seed, media=media)
        self.serial = directory / f"{name}.serial.log"
        self.errors = directory / f"{name}.qemu.log"
        self.command[self.command.index("-chardev") + 1] = f"file,id=serial,path={self.serial}"

    def __enter__(self):
        self.errors.with_suffix(".argv").write_text(shlex.join(self.command) + "\n", encoding="utf-8")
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
            raise RuntimeError(f"QEMU exited with {self.process.returncode}; inspect {self.serial} and {self.errors}")

    def ssh(self, command, *, check=True, **kwargs):
        args = [
            "ssh", "-p", str(self.port), "-i", str(self.directory / "identity"),
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "ubuntu@127.0.0.1", command,
        ]
        return subprocess.run(args, check=check, **kwargs)

    def ready(self, timeout=300):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh("sudo -n true", check=False,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                self.ssh("sudo cloud-init status --wait", timeout=timeout,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
            time.sleep(1)
        raise TimeoutError(f"Ubuntu did not provide privileged SSH; inspect {self.serial}")

    def wait_line(self, text, timeout=360):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            if self.serial.exists() and text in self.serial.read_text(errors="replace"):
                return
            time.sleep(0.25)
        raise TimeoutError(f"{text!r} was absent from {self.serial}")

    def stop(self):
        self.ssh("sudo systemctl poweroff", check=False,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.process.wait(timeout=90)
        if self.process.returncode != 0:
            raise RuntimeError(f"Ubuntu did not shut down cleanly; inspect {self.serial} and {self.errors}")


def transfer_sources(guest):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as bundle:
        for name in MODULES:
            bundle.add(PROJECT / f"{name}.py", arcname=f"modules/{name}.py")
    guest.ssh("sudo install -d -m 0755 /opt/repart/modules && sudo tar -xf - -C /opt/repart",
              input=archive.getvalue())


def apparmor_guest_setup(guest):
    apparmor_profile = r"""#include <tunables/global>

profile repart-ubuntu-worker {
  #include <abstractions/base>
  /usr/bin/python3 ix,
  /usr/bin/python3.10 ix,
  /usr/lib/python3.10/** mr,
  /usr/local/sbin/repart-app-probe r,
  /proc/sys/kernel/random/boot_id r,
  /home/ r,
  /home/repart-workload/ rw,
  /home/repart-workload/input.txt r,
  /home/repart-workload/service-state.json rw,
  /home/repart-workload/** rw,
  audit deny /etc/shadow r,
}
"""
    probe = r"""#!/usr/bin/python3
import errno
import json
import os
from pathlib import Path

try:
    with open("/etc/shadow", "rb") as protected:
        protected.read(1)
except OSError as error:
    if error.errno != errno.EACCES:
        raise
    shadow = "denied"
else:
    raise SystemExit("AppArmor unexpectedly permitted access to /etc/shadow")

destination = Path("/home/repart-workload/service-state.json")
input_text = Path("/home/repart-workload/input.txt").read_text().strip()
if input_text != "persistent Ubuntu home workload":
    raise SystemExit("AppArmor did not permit the expected workload input read")
state = {
    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    "uid": os.geteuid(),
    "input": input_text,
    "shadow": shadow,
    "write": "permitted",
}
destination.write_text(json.dumps(state, sort_keys=True) + "\n")
print(json.dumps(state, sort_keys=True), flush=True)
"""
    service = """[Unit]
Description=Confined Ubuntu storage reconstruction workload
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/aa-exec -p repart-ubuntu-worker -- /usr/bin/python3 -S /usr/local/sbin/repart-app-probe

[Install]
WantedBy=multi-user.target
"""
    script = f"""set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get clean
rm -rf /var/lib/apt/lists/*
apt-get -o Acquire::Languages=none update
apt-get install -y --no-install-recommends apparmor-utils efibootmgr python3-yaml
apt-get clean
rm -rf /var/lib/apt/lists/*
test \"$(cat /sys/module/apparmor/parameters/enabled)\" = Y
systemctl enable apparmor.service
if mountpoint -q /home; then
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
install -d -m 0755 -o root -g root /home/repart-workload
printf 'persistent Ubuntu home workload\\n' > /home/repart-workload/input.txt
chown root:root /home/repart-workload/input.txt
cat > /usr/local/sbin/repart-app-probe <<'REPART_APP_PROBE'
{probe}REPART_APP_PROBE
chmod 0755 /usr/local/sbin/repart-app-probe
cat > /etc/apparmor.d/repart-ubuntu-worker <<'REPART_APPARMOR_PROFILE'
{apparmor_profile}REPART_APPARMOR_PROFILE
apparmor_parser -r /etc/apparmor.d/repart-ubuntu-worker
grep -F 'repart-ubuntu-worker (enforce)' /sys/kernel/security/apparmor/profiles
cat > /etc/systemd/system/repart-app-profile.service <<'REPART_APPARMOR_SERVICE'
{service}REPART_APPARMOR_SERVICE
systemctl daemon-reload
systemctl enable repart-app-profile.service
stat -c 'workload-directory=%U:%G:%a' /home/repart-workload
if systemctl is-active --quiet repart-app-profile.service; then
  systemctl restart repart-app-profile.service || {{ systemctl --no-pager status repart-app-profile.service; journalctl -u repart-app-profile.service -n 80 --no-pager; journalctl -k -n 80 --no-pager; exit 1; }}
else
  systemctl start repart-app-profile.service || {{ systemctl --no-pager status repart-app-profile.service; journalctl -u repart-app-profile.service -n 80 --no-pager; journalctl -k -n 80 --no-pager; exit 1; }}
fi
systemctl is-active apparmor.service
systemctl is-active repart-app-profile.service
test \"$(python3 -c 'import json; print(json.load(open("/home/repart-workload/service-state.json"))["shadow"])')\" = denied
test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4
mount_options=$(findmnt -n -o OPTIONS --mountpoint /home)
for option in nodev nosuid noexec; do case ,$mount_options, in *,$option,*) ;; *) exit 1 ;; esac; done
aa-status --enabled
uname -r
cat /sys/kernel/security/lockdown 2>/dev/null || true
"""
    guest.ssh("sudo bash -se", input=script.encode())


def stage(directory, *, resume=False):
    verify_vendor_image()
    if resume:
        required = ("machine-uuid", "identity", "identity.pub", "OVMF_VARS.fd", "system.qcow2", "home.raw", "seed.iso")
        if not directory.is_dir() or any(not (directory / name).is_file() for name in required):
            raise FileNotFoundError("resuming stage requires the existing disposable Ubuntu guest artifacts")
    else:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "machine-uuid").write_text(str(uuid.uuid4()) + "\n", encoding="utf-8")
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / "identity")
        (directory / "OVMF_VARS.fd").write_bytes(Path("/usr/share/edk2/ovmf/OVMF_VARS.fd").read_bytes())
        run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", IMAGE,
            directory / "system.qcow2")
        create_home_disk(directory / "home.raw")
        make_seed(directory, directory / "identity")
    create_media(directory)

    with Guest(directory, "stage-resume" if resume else "stage", media=True, seed=True) as guest:
        guest.ready()
        apparmor_guest_setup(guest)
        transfer_sources(guest)
        guest.ssh("sudo install -d -m 0755 /usr/lib/repart /root/repart-ubuntu && "
                  "sudo rm -f /root/repart-ubuntu/recipe.json /root/repart-ubuntu/plan.json "
                  "/root/repart-ubuntu/inventory.json && "
                  "sudo cp -a /opt/repart/modules/*.py /usr/lib/repart/ && "
                  "sudo python3 -m py_compile /usr/lib/repart/*.py")

        table = json.loads(guest.ssh(
            "sudo sfdisk --json /dev/disk/by-id/virtio-repart-system",
            stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
        partitions = {
            int(re.search(r"(\d+)$", Path(entry["node"]).name)[1]): entry
            for entry in table["partitions"]
        }
        if set(partitions) != {1, 14, 15}:
            raise RuntimeError(f"unexpected Canonical Jammy GPT partition numbers: {sorted(partitions)}")
        root = partitions[1]
        home_table = json.loads(guest.ssh(
            "sudo sfdisk --json /dev/disk/by-id/virtio-repart-home",
            stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
        home = home_table["partitions"][0]
        recipe = {
            "version": 1,
            "target": "/dev/disk/by-id/virtio-repart-system",
            "partitions": [],
            "additional_disks": [{
                "target": "/dev/disk/by-id/virtio-repart-home",
                "partitions": [{
                    "number": 1,
                    "start": HOME_START_SECTORS,
                    "size": HOME_SIZE_SECTORS,
                    "filesystem": "ext4",
                    "mountpoint": "/home",
                }],
            }],
            "boot": {"mode": "uefi", "esp": 15},
            "recovery": {"source": "local", "uuid": MEDIA_ESP_UUID},
            "donor": {"type": "usb", "uuid": DONOR_UUID},
            "production": {"units": ["repart-app-profile.service"]},
            "maintenance": {"on_failure": "hold", "console": True},
        }
        if home["start"] != 2048 or home["size"] != 2097152:
            raise RuntimeError(f"unexpected source /home partition geometry: {home}")
        guest.ssh("sudo tee /root/repart-ubuntu/recipe.json >/dev/null",
                  input=json.dumps(recipe).encode())
        guest.ssh("sudo bash -o pipefail -c 'python3 /usr/lib/repart/repart.py inventory --json "
                  "> /root/repart-ubuntu/inventory.json'")
        guest.ssh("sudo python3 /usr/lib/repart/repart.py plan /root/repart-ubuntu/recipe.json "
                  "/root/repart-ubuntu/plan.json")
        plan_bytes = guest.ssh("sudo cat /root/repart-ubuntu/plan.json",
                               stdout=subprocess.PIPE).stdout
        plan = json.loads(plan_bytes)
        if plan.get("security", {}).get("apparmor_enabled") is not True:
            raise RuntimeError("the compiled plan did not bind the enabled AppArmor state")
        if plan.get("security", {}).get("apparmor_enforcing") is not True:
            raise RuntimeError("the compiled plan did not bind the enforcing custom AppArmor profile")
        if plan["before"] != plan["after"]:
            raise RuntimeError("this Ubuntu fixture must leave its production root geometry unchanged")
        if plan["security"].get("root_growth_guard"):
            raise RuntimeError("the unchanged Ubuntu production root unexpectedly requires a growth guard")
        growpart_policy = guest.ssh(
            "sudo cloud-init query --format '{% set cfg = merged_cfg.growpart | default({}) %}"
            "{{ [cfg.get(\"mode\", \"auto\"), cfg.get(\"devices\", [\"/\"]), "
            "cfg.get(\"ignore_growroot_disabled\", false)] | tojson }}'",
            stdout=subprocess.PIPE, text=True).stdout.strip()
        guest.ssh("sudo test -s /home/repart-workload/service-state.json && "
                  "sudo journalctl -k --no-pager | grep -E 'apparmor=\"DENIED\".*repart-ubuntu-worker.*name=\"/etc/shadow\"'")
        guest.stop()

    for name in ("plan.json", "plan.sha256", "staged.json"):
        source = directory / name
        preserved = directory / (name + ".efi-preflight-rejected")
        if source.is_file() and not preserved.exists():
            preserved.write_bytes(source.read_bytes())
    for name in ("storage-estimate.json", "result.json"):
        (directory / name).unlink(missing_ok=True)
    (directory / "recipe.json").write_text(json.dumps(recipe, indent=2) + "\n", encoding="utf-8")
    (directory / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    (directory / "plan.sha256").write_text(hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest() + "\n",
        encoding="utf-8")
    staged = {
        "distribution": "Ubuntu Server 22.04 LTS",
        "source_image": str(IMAGE),
        "source_sha256": sha256(IMAGE),
        "native_kernel": "5.15.0-203-generic",
        "python": "3.10",
        "root_partition_before": root,
        "home_partition_before": home,
        "root_partition_after": next(entry for entry in plan["after"]["partitions"]
                                      if entry["number"] == 1),
        "home_partition_after": next(entry for entry in plan["additional_disks"][0]["after"]["partitions"]
                                      if entry["number"] == 1),
        "security": plan["security"],
        "cloud_init_growpart_policy": growpart_policy,
        "root_geometry_changed": plan["before"] != plan["after"],
        "plan_sha256": (directory / "plan.sha256").read_text().strip(),
        "result": "staged with enforcing AppArmor workload and a separate restrictive /home filesystem",
    }
    (directory / "staged.json").write_text(json.dumps(staged, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(staged, indent=2), flush=True)


def verify_media(directory):
    media = directory / "usb.raw"
    table = json.loads(run("sfdisk", "--json", media, stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
    partitions = {entry["start"]: entry for entry in table["partitions"]}
    if (partitions.get(2048, {}).get("size") != 524288 or
            partitions.get(526336, {}).get("size") != DONOR_PARTITION_SECTORS):
        raise RuntimeError("the existing USB recovery and donor partition geometry differs from this fixture")
    device = capture("losetup", "--read-only", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        if capture("blkid", "-s", "UUID", "-o", "value", f"{device}p1") != MEDIA_ESP_UUID:
            raise RuntimeError("the USB recovery FAT volume ID differs from the fixture")
        if capture("blkid", "-s", "UUID", "-o", "value", f"{device}p2") != DONOR_UUID:
            raise RuntimeError("the USB donor filesystem UUID differs from the fixture")
    finally:
        run("losetup", "--detach", device)


def create_media(directory):
    media = directory / "usb.raw"
    if media.exists():
        verify_media(directory)
        return
    with media.open("xb") as output:
        output.truncate(2048 * MIB)
    table = (
        "label: gpt\nunit: sectors\n"
        f"{media}1 : start=2048, size=524288, type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b, name=\"repart recovery\"\n"
        f"{media}2 : start=526336, size={DONOR_PARTITION_SECTORS}, type=linux, name=\"repart donor\"\n"
    )
    run("sfdisk", "--quiet", "--wipe", "never", "--wipe-partitions", "never", media,
        input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        run("mkfs.fat", "-F", "32", "-i", MEDIA_ESP_ID, f"{device}p1")
        run("mkfs.ext4", "-q", "-F", "-m", "0", "-U", DONOR_UUID, "-L", "repart-donor",
            "-O", "^orphan_file", f"{device}p2")
    finally:
        run("losetup", "--detach", device)
    verify_media(directory)


def reset_recovery_partition(directory):
    media = directory / "usb.raw"
    device = capture("losetup", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        run("mkfs.fat", "-F", "32", "-i", MEDIA_ESP_ID, f"{device}p1")
    finally:
        run("losetup", "--detach", device)
    verify_media(directory)


def ensure_media_directory(partition, path):
    result = subprocess.run(["mdir", "-i", partition, path],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        run("mmd", "-i", partition, path)


def prepare_media(directory, modules):
    verify_vendor_image()
    if (directory / "storage-estimate.json").exists():
        raise FileExistsError("the recovery media has already been prepared for this reconstruction plan")
    plan = json.loads((directory / "plan.json").read_bytes())
    expected = (directory / "plan.sha256").read_text().strip()
    actual = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=True).encode()).hexdigest()
    if expected != actual or sha256(IMAGE) != json.loads((directory / "staged.json").read_bytes())["source_sha256"]:
        raise RuntimeError("the staged plan or immutable Canonical source image changed")
    base = directory / "maintenance-base"
    bundle = directory / "bundle"
    generation = directory / "activation-generation"
    run("bash", PROJECT / "make-image.sh", "build", modules, base)
    run("bash", PROJECT / "make-image.sh", "bundle", base, directory / "plan.json", bundle,
        "/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
    run(sys.executable, "-B", PROJECT / "bootstrap.py", "build-uefi", directory / "plan.json",
        "--images", bundle)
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
    stats = {
        "case_allocated_before_reconstruction_bytes": total,
        "case_allocated_before_reconstruction_human": f"{total / MIB:.1f} MiB",
        "plan_sha256": expected,
        "activation_sha256": activation_digest,
        "donor_partition_capacity_bytes": DONOR_PARTITION_SECTORS * SECTOR,
        "selected_source_used_bytes": selected_used,
        "estimated_upper_bound_after_backup_and_restore_bytes": total + 2 * selected_used + 128 * MIB,
    }
    if stats["estimated_upper_bound_after_backup_and_restore_bytes"] > 2 * 1024 * MIB:
        raise RuntimeError("the conservative reconstruction allocation estimate exceeds the 2 GiB lane limit")
    (directory / "storage-estimate.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2), flush=True)


def production_check(guest, *, require_admission, transaction, root_growth_guard):
    order = ""
    if require_admission:
        order = (f"sudo systemctl show --property=After --value repart-admission-{transaction}.service "
                 "| tr ' ' '\\n' | grep -Fx apparmor.service; ")
    result = guest.ssh(
        "set -eux; "
        "test \"$(cat /sys/module/apparmor/parameters/enabled)\" = Y; "
        "systemctl is-active --quiet apparmor.service; "
        "sudo grep -F 'repart-ubuntu-worker (enforce)' /sys/kernel/security/apparmor/profiles; "
        "systemctl is-active --quiet repart-app-profile.service; "
        "test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4; "
        "options=$(findmnt -n -o OPTIONS --mountpoint /home); "
        "for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done; "
        "python3 - <<'PY'\n"
        "import json\nfrom pathlib import Path\n"
        "import stat\n"
        "p=Path('/home/repart-workload/service-state.json')\n"
        "state=json.loads(p.read_text())\n"
        "assert state['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()\n"
        "assert state['uid']==0 and state['shadow']=='denied' and state['write']=='permitted'\n"
        "assert state['input']=='persistent Ubuntu home workload'\n"
        "shadow=Path('/etc/shadow').stat()\n"
        "assert shadow.st_uid==0 and shadow.st_mode & stat.S_IRUSR\n"
        "print(json.dumps(state, sort_keys=True))\nPY\n"
        "sudo env PYTHONPATH=/usr/lib/repart python3 - <<'PY'\n"
        "from repart import disk_path, load_plan, production_security, verify_running\n"
        "plan=load_plan('/root/repart-ubuntu/plan.json')\n"
        "verify_running(plan, disk_path(plan['target']))\n"
        "print(production_security(plan))\nPY\n"
        + order
        + ("test -s /etc/growroot-disabled; " if root_growth_guard else "")
        + "echo APPARMOR_HOME_POLICY_OK",
        check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"Ubuntu production verification failed with exit {result.returncode}:\n{result.stdout}")
    result = result.stdout
    if require_admission:
        guest.ssh("sudo test -s \"$(sudo find /etc/repart -maxdepth 2 -name admitted.json -print -quit)\"")
    return result


def reconstruct(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    transaction = plan["transaction"]
    with Guest(directory, "reconstruction", media=True, seed=True) as guest:
        guest.ready()
        guest.ssh("sudo mkdir -p /run/repart-media && "
                  f"sudo mount -o ro UUID={MEDIA_ESP_UUID} /run/repart-media")
        image_dir = f"/run/repart-media/repart/{transaction}"
        activation_digest = (directory / "activation.sha256").read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{64}", activation_digest):
            raise RuntimeError("the published activation digest is invalid")
        guest.ssh("sudo systemd-run --quiet --no-block --collect --unit=repart-ubuntu-install "
                  "--property=StandardOutput=journal+console --property=StandardError=journal+console "
                  "--property=Type=exec /usr/bin/python3 /usr/lib/repart/bootstrap.py install "
                  f"/root/repart-ubuntu/plan.json --images {image_dir} --approve {activation_digest} --reboot")
        guest.wait_line(f"repart: restored ({len(plan['filesystems'])}/{len(plan['filesystems'])} filesystems durable)",
                        timeout=600)
        first = finish_candidate(guest, plan, transaction)

    final = verify_detached(directory, plan, transaction)
    record_success(directory, plan, transaction, first, final)


def finish_candidate(guest, plan, transaction):
    guest.ready(timeout=300)
    growth_guard = bool(plan.get("security", {}).get("root_growth_guard"))
    first = production_check(guest, require_admission=True, transaction=transaction,
                             root_growth_guard=growth_guard)
    guest.ssh("sudo bash -o pipefail -c 'python3 /usr/lib/repart/repart.py status "
              "/root/repart-ubuntu/plan.json > /root/repart-ubuntu/final-status.json'")
    guest.ssh("sudo systemctl is-active --quiet repart-app-profile.service && "
              "sudo python3 /usr/lib/repart/bootstrap.py cleanup /root/repart-ubuntu/plan.json "
              "--confirm-healthy")
    guest.stop()
    return first


def verify_detached(directory, plan, transaction):
    growth_guard = bool(plan.get("security", {}).get("root_growth_guard"))
    with Guest(directory, "detached", seed=True) as detached:
        detached.ready(timeout=300)
        final = production_check(detached, require_admission=False, transaction=transaction,
                                 root_growth_guard=growth_guard)
        detached.ssh("sudo sfdisk --verify /dev/disk/by-id/virtio-repart-system && "
                     "sudo sfdisk --verify /dev/disk/by-id/virtio-repart-home")
        detached.stop()
    return final


def record_success(directory, plan, transaction, first, final):
    allocation = used_bytes(directory)
    result = {
        "distribution": "Ubuntu Server 22.04 LTS",
        "production_kernel": "5.15.0-203-generic",
        "python": "3.10",
        "source_sha256": sha256(IMAGE),
        "plan_sha256": (directory / "plan.sha256").read_text().strip(),
        "transaction": transaction,
        "filesystems_reconstructed": len(plan["filesystems"]),
        "mount_policy": "/home ext4 nodev,nosuid,noexec",
        "apparmor_workload": "repart-ubuntu-worker denied root read of /etc/shadow and wrote to /home",
        "production_admission": "passed with apparmor.service before storage admission",
        "cleanup": "passed",
        "final_boot": "passed with recovery USB and donor detached; NoCloud metadata seed retained",
        "first_production_checks": first,
        "detached_production_checks": final,
        "case_allocated_final_bytes": allocation,
        "case_allocated_final_human": f"{allocation / MIB:.1f} MiB",
        "result": "pass",
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)


def complete_candidate(directory):
    verify_vendor_image()
    if not (directory / "storage-estimate.json").is_file():
        raise FileNotFoundError("run prepare-media and review the bounded storage estimate first")
    plan = json.loads((directory / "plan.json").read_bytes())
    transaction = plan["transaction"]
    with Guest(directory, "candidate-resume", media=True, seed=True) as guest:
        first = finish_candidate(guest, plan, transaction)
    final = verify_detached(directory, plan, transaction)
    record_success(directory, plan, transaction, first, final)


def diagnose_apparmor(directory):
    with Guest(directory, "apparmor-diagnose", seed=True) as guest:
        guest.ready()
        command = r"""set +e
echo '--- mount and DAC ---'
findmnt -n -o SOURCE,FSTYPE,OPTIONS --mountpoint /home
stat -c '%n uid=%u gid=%g mode=%a' /home /home/repart-workload /home/repart-workload/input.txt
echo '--- profile ---'
cat /etc/apparmor.d/repart-ubuntu-worker
sudo cat /sys/kernel/security/apparmor/profiles | grep repart-ubuntu-worker
echo '--- confined read/write ---'
sudo aa-exec -p repart-ubuntu-worker -- /usr/bin/python3 -S - <<'PY'
import os
from pathlib import Path
print("uid", os.geteuid())
print("home_input", Path("/home/repart-workload/input.txt").read_text().strip())
try:
    Path("/etc/shadow").read_text()
    print("shadow=allowed")
except OSError as error:
    print("shadow=", error.errno, repr(error))
Path("/home/repart-workload/service-state.json").write_text("probe")
PY
echo "aa-exec_exit=$?"
echo '--- kernel audit ---'
sudo dmesg --ctime | grep -iE 'apparmor|audit.*denied' | tail -n 30
sudo journalctl -k --no-pager -g 'apparmor|denied' -n 30
echo '--- cloud-init and compiled plan ---'
sudo cloud-init query --format '{% set cfg = merged_cfg.growpart | default({}) %}{{ [cfg.get("mode", "auto"), cfg.get("devices", ["/"]), cfg.get("ignore_growroot_disabled", false)] | tojson }}'
sudo python3 -c 'import json; print(json.load(open("/root/repart-ubuntu/plan.json"))["security"])'
exit 0
"""
        result = guest.ssh(command, check=False, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        output = result.stdout
        (directory / "apparmor-diagnose.txt").write_text(output, encoding="utf-8")
        print(output, end="", flush=True)
        guest.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    command = actions.add_parser("stage", help="stage a clean signed Ubuntu guest and compile its plan")
    command.add_argument("directory", type=Path)
    command.add_argument("--resume", action="store_true", help="continue an existing disposable stock-image boot")
    command = actions.add_parser("prepare-media", help="build the recovery image and verify the storage budget")
    command.add_argument("directory", type=Path)
    command.add_argument("--modules", type=Path, default=Path("/lib/modules/7.3.6-300.fc45.x86_64"))
    command = actions.add_parser("reconstruct", help="run maintenance, production admission, cleanup and detached boot")
    command.add_argument("directory", type=Path)
    command = actions.add_parser("diagnose-apparmor", help="capture the guest's enforcing-profile and filesystem denial evidence")
    command.add_argument("directory", type=Path)
    command = actions.add_parser("complete-candidate", help="admit and clean a generation that already booted as a production candidate")
    command.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(LAB.resolve()):
        parser.error(f"qualification case must be under {LAB}")
    if args.action == "stage":
        stage(directory, resume=args.resume)
    elif args.action == "prepare-media":
        prepare_media(directory, args.modules.resolve(strict=True))
    elif args.action == "diagnose-apparmor":
        diagnose_apparmor(directory)
    elif args.action == "complete-candidate":
        complete_candidate(directory)
    else:
        reconstruct(directory)


if __name__ == "__main__":
    main()
