#!/usr/bin/env python3
"""Qualify donor-backed reconstruction against staged AL2023 guests in QEMU."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager


PROJECT = Path(__file__).resolve().parents[1]
OVMF = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "stig-regression"
MODULES = ("repart", "bootstrap", "partition_table", "production", "filesystems",
           "inventory", "donors", "s3_store", "lvm")
UNITS = ("postgresql.service", "docker.service", "containerd.service",
         "repart-fixture-writer.service", "repart-fixture-writer.timer")
MIB = 1024 * 1024


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def capture(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def port_number():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


def seed(directory):
    directory.mkdir(exist_ok=True)
    key = directory / "identity"
    iso = directory / "seed.iso"
    if not key.is_file():
        run("ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-f", key)
    if not iso.is_file():
        (directory / "user-data").write_text(
            "#cloud-config\nssh_pwauth: false\ndisable_root: true\n"
            f"ssh_authorized_keys:\n  - {key.with_suffix('.pub').read_text().strip()}\n")
        (directory / "meta-data").write_text("instance-id: repart-matrix-2023\nlocal-hostname: repart-stig-lab\n")
        run("xorriso", "-as", "mkisofs", "-quiet", "-o", iso, "-V", "cidata", "-J", "-r",
            directory / "user-data", directory / "meta-data")
    return key, iso


class Guest:
    def __init__(self, disks, logs, name, key, machine_uuid, *, point="normal", seed_image=None,
                 media=None, usb=False, donor=None, auth_media=None, forward=None,
                 donor_forward=None, imds_forward=None, restricted=True):
        self.disks = disks
        self.key = key
        self.port = port_number()
        self.serial = logs / f"{name}.serial.log"
        self.errors = logs / f"{name}.qemu.log"
        network = f"user,id=net,hostfwd=tcp:127.0.0.1:{self.port}-:22"
        if restricted:
            network += ",restrict=on"
        self.command = [
            "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "3",
            "-m", "4096", "-display", "none", "-monitor", "none",
            "-smbios", f"type=1,uuid={machine_uuid},serial=repart-test-{point}",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
            "-drive", f"if=pflash,format=raw,file={disks / 'OVMF_VARS.fd'}",
            "-netdev", network, "-device", "virtio-net-pci,netdev=net",
            "-chardev", f"stdio,id=serial,signal=off,logfile={self.serial}",
            "-serial", "chardev:serial",
        ]
        for name in ("system", "data"):
            overlay = disks / (name + ".qcow2")
            image, kind = (overlay, "qcow2") if overlay.is_file() else (disks / (name + ".raw"), "raw")
            self.command += [
                "-drive", f"if=none,id={name},format={kind},cache=none,file={image}",
                "-device", f"virtio-blk-pci,drive={name},serial=repart-{name}",
            ]
        guestfwds = []
        recovery_host = "169.254.169.254" if imds_forward else "10.0.3.254"
        if forward:
            guestfwds.append(f"guestfwd=tcp:{recovery_host}:{forward}-cmd:nc 127.0.0.1 {forward}")
        if donor_forward:
            guestfwds.append(f"guestfwd=tcp:{recovery_host}:{donor_forward}-cmd:nc 127.0.0.1 {donor_forward}")
        if imds_forward:
            guestfwds.append(f"guestfwd=tcp:169.254.169.254:80-cmd:nc 127.0.0.1 {imds_forward}")
        if guestfwds:
            network_range = "169.254.169.0/24" if imds_forward else "10.0.3.0/24"
            self.command += [
                "-netdev", f"user,id=recovery,net={network_range},restrict=on," + ",".join(guestfwds),
                "-device", "e1000,netdev=recovery,mac=52:54:00:31:84:03",
            ]
        if media:
            self.command += ["-drive", f"if=none,id=media,format=raw,cache=none,file={media}"]
            if usb:
                self.command += ["-device", "qemu-xhci,id=xhci", "-device", "usb-storage,bus=xhci.0,drive=media"]
            else:
                self.command += ["-device", "virtio-blk-pci,drive=media,serial=repart-media"]
        if donor:
            self.command += [
                "-drive", f"if=none,id=donor,format=raw,cache=none,file={donor}",
                "-device", "virtio-blk-pci,drive=donor,serial=repart-donor",
            ]
        if auth_media:
            self.command += [
                "-drive", f"if=none,id=auth,format=raw,cache=none,file={auth_media}",
                "-device", "virtio-blk-pci,drive=auth,serial=repart-auth",
            ]
        if seed_image:
            self.command += [
                "-drive", f"if=none,id=seed,format=raw,readonly=on,file={seed_image}",
                "-device", "ide-cd,drive=seed",
            ]

    def __enter__(self):
        self.started_at = time.monotonic()
        self.errors.with_suffix(".argv").write_text(shlex.join(self.command) + "\n")
        with self.errors.open("wb") as output:
            self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE,
                                            stdout=output, stderr=subprocess.STDOUT)
        return self

    def __exit__(self, *_exc):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process.stdin.close()

    def ssh(self, command, *, check=True, **kwargs):
        args = [
            "ssh", "-p", str(self.port), "-i", str(self.key), "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "ec2-user@127.0.0.1", command,
        ]
        return subprocess.run(args, check=check, **kwargs)

    def alive(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"QEMU exited {self.process.returncode}. Read {self.errors} and {self.serial}")

    def ready(self, timeout=180):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh("sudo -n true", check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                return
            time.sleep(1)
        raise TimeoutError(f"no privileged guest SSH in {self.serial}")

    def wait_line(self, needle, timeout=400):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.alive()
            if self.serial.exists():
                for line in self.serial.read_text(errors="replace").splitlines():
                    if needle in line:
                        return line
            time.sleep(0.2)
        raise TimeoutError(f"{needle!r} was absent from {self.serial}")

    def accept_production(self, transaction=None, timeout=200, *, expect_crond=False):
        deadline = time.monotonic() + timeout
        units = ("auditd", "postgresql", "docker", "repart-fixture-writer.timer")
        if expect_crond:
            units += ("crond",)
        check = " && ".join(f"systemctl is-active -q {unit}" for unit in units)
        if transaction:
            check = f"sudo test -s /etc/repart/{transaction}/admitted.json && " + check
        while time.monotonic() < deadline:
            self.alive()
            result = self.ssh(check, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                return
            time.sleep(1)
        self.ssh("sudo systemctl --no-pager status " + " ".join(units), check=False)
        raise TimeoutError(f"production gate or services did not start. Read {self.serial}")

    def send_console(self, command):
        self.process.stdin.write(command.encode() + b"\n")
        self.process.stdin.flush()

    def powercut(self, point):
        line = self.wait_line("REPART_POWERCUT " + point + " ")
        self.kill_power(point)
        print(line, flush=True)
        return line

    def kill_power(self, point):
        with self.serial.open("rb") as witness:
            os.fsync(witness.fileno())
        self.process.kill()
        if self.process.wait(timeout=15) != -signal.SIGKILL:
            raise RuntimeError(f"QEMU did not exit by SIGKILL at {point}")

    def stop(self):
        self.ssh("sudo systemctl poweroff", check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if self.process.wait(timeout=90):
            raise RuntimeError(f"guest shutdown failed. Read {self.errors} and {self.serial}")


def yaml_package():
    import yaml

    return Path(yaml.__file__).parent


def copy_work(guest, inputs, *, source=PROJECT, guest_setup=False):
    with tempfile.TemporaryDirectory(prefix="guest-copy-", dir=inputs) as directory:
        archive = Path(directory) / "guest.tar"
        with tarfile.open(archive, "w") as stream:
            for name in (*MODULES, "fixture_cut"):
                path = source / (name + ".py")
                if path.exists():
                    stream.add(path, arcname="modules/" + path.name)
            stream.add(PROJECT / "fixtures/hardened-guest.sh", arcname="hardened-guest.sh")
            if guest_setup:
                for path in yaml_package().glob("*.py"):
                    stream.add(path, arcname="modules/yaml/" + path.name)
                name = "al2023-container-workload.sh"
                stream.add(PROJECT / "fixtures" / name, arcname=name)
                image = Path(directory) / "container-rootfs.tar"
                run("bash", PROJECT / "fixtures/al2023-container-workload.sh", "rootfs", image)
                stream.add(image, arcname=image.name)
        with archive.open("rb") as data:
            guest.ssh("sudo install -d -m 0755 /opt/repart-matrix && sudo tar -xf - -C /opt/repart-matrix",
                      stdin=data)


def stage(directory):
    key, iso = seed(LAB / "inputs/ssh")
    marker = directory / "machine-uuid"
    if not marker.exists():
        marker.write_text(str(uuid.uuid4()) + "\n")
    machine_uuid = marker.read_text().strip()
    with Guest(directory, directory, "stage", key, machine_uuid, seed_image=iso, restricted=False) as guest:
        guest.ready()
        copy_work(guest, LAB / "inputs", guest_setup=True)
        with (directory / "stage.log").open("wb") as log:
            guest.ssh("sudo bash /opt/repart-matrix/hardened-guest.sh stage", stdout=log, stderr=subprocess.STDOUT)
        guest.stop()


def clone(template, directory):
    directory.mkdir()
    for name in ("system", "data"):
        backing = template / (name + ".qcow2")
        kind = "qcow2"
        if not backing.is_file():
            backing = template / (name + ".raw")
            kind = "raw"
        run("qemu-img", "create", "-q", "-f", "qcow2", "-F", kind,
            "-b", backing.resolve(strict=True), directory / (name + ".qcow2"))
    shutil.copyfile(template / "OVMF_VARS.fd", directory / "OVMF_VARS.fd")


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def input_digests(template):
    return {
        name: sha256_file(template / name)
        for name in ("system.raw", "data.raw", "layout.json", "OVMF_VARS.fd")
    }


def make_media(directory, source, donor_type="local"):
    media = directory / "usb.raw" if source == "usb-donor" else None
    donor = directory / "donor.raw" if not media and donor_type == "local" else None
    path = media or donor
    if path is None:
        return None, None
    with path.open("xb") as device:
        device.truncate((8192 + (512 if media else 0)) * MIB)
    table = "label: gpt\nunit: sectors\n"
    if media:
        table += "start=2048, size=1048576, type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\n"
    table += "type=linux\n"
    run("sfdisk", "--quiet", path, input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", path)
    try:
        run("udevadm", "settle")
        if media:
            run("mkfs.fat", "-F", "32", "-i", "7E1022AA", device + "p1")
        run("mkfs.ext4", "-q", "-F", "-U", "2e604258-138c-4b43-9f2d-98f7d7ffe233",
            device + ("p2" if media else "p1"))
    finally:
        run("losetup", "-d", device)
    return media, donor


def make_auth_media(directory, ca):
    media = directory / "s3-auth.raw"
    volume_id = "7E1122BB"
    with media.open("xb") as output:
        output.truncate(16 * MIB)
    table = ("label: gpt\nunit: sectors\n"
             "start=2048, size=28672, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, "
             "name=\"repart S3 trust\"\n")
    run("sfdisk", "--quiet", media, input=table, text=True)
    device = capture("losetup", "--find", "--show", "--partscan", media)
    try:
        run("udevadm", "settle")
        run("mkfs.fat", "-F", "16", "-i", volume_id, device + "p1")
    finally:
        run("losetup", "-d", device)
    run("mcopy", "-i", f"{media}@@{MIB}", ca, "::/root-ca.crt")
    return media, "7E11-22BB"


def recipe(template, source, endpoint, *, donor_type="local", donor_endpoint=None, auth_uuid=None,
           archive_compression=None):
    layout = json.loads((template / "layout.json").read_bytes())
    family = layout["family"]
    filesystems = layout.get("filesystems", {})
    if not isinstance(filesystems, dict):
        raise ValueError("layout filesystems must map mountpoints to filesystem names")

    def partitions(entries, *, changed_only=False):
        return [{"number": sequence, "start": start * 2048, "size": length * 2048,
                 "filesystem": filesystems.get(mountpoint, family), "mountpoint": mountpoint}
                for sequence, mountpoint, before_start, before_length, start, length in entries
                if not changed_only or (before_start, before_length) != (start, length)]

    recovery = ({"source": "local", "uuid": "7E10-22AA"} if source == "usb-donor" else
                {"source": "https", "url": endpoint})
    network = ({"mac": "52:54:00:31:84:03"}
               if source != "usb-donor" or donor_type == "s3" else {})
    if donor_type == "s3":
        donor = {"type": "s3", "bucket": "repart-backups", "region": "us-east-1",
                 "endpoint": donor_endpoint, "auth_source_uuid": auth_uuid,
                 "ca_bundle": "root-ca.crt"}
        network.update({"address": "169.254.169.15/24", "gateway": "169.254.169.2", "dns": []})
    else:
        donor = {"type": "usb" if source == "usb-donor" else "local",
                 "uuid": "2e604258-138c-4b43-9f2d-98f7d7ffe233"}
    production_units = list(UNITS)
    if layout.get("topology") == "full":
        production_units.append("crond.service")
    maintenance = {"on_failure": "hold", "console": True}
    if archive_compression:
        maintenance["archive_compression"] = archive_compression
    return {"version": 1, "target": "/dev/disk/by-id/virtio-repart-system",
            "partitions": [] if donor_type == "s3" else partitions(layout["system"]),
            "additional_disks": [{"target": "/dev/disk/by-id/virtio-repart-data",
                                  "partitions": partitions(layout["data"], changed_only=donor_type == "s3")}],
            "boot": {"mode": "uefi", "esp": 128}, "recovery": recovery,
            "donor": donor,
            "production": {"units": production_units},
            "network": network,
            "maintenance": maintenance}, family


def certificates(directory):
    ca = directory / "ca.crt"
    ca_key = directory / "ca.key"
    directory.mkdir(exist_ok=True)
    if ca.is_file() != ca_key.is_file():
        raise ValueError(f"incomplete private lab CA pair in {directory}")
    if not ca.is_file():
        run("openssl", "req", "-quiet", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "4",
            "-subj", "/CN=Repart Matrix Lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca_key, "-out", ca)
    for role, usage in (("server", "serverAuth"), ("signer", "codeSigning")):
        key = directory / (role + ".key")
        certificate = directory / (role + ".crt")
        if key.is_file() and certificate.is_file():
            continue
        spec = directory / (role + ".ext")
        spec.write_text("basicConstraints=critical,CA:FALSE\n"
                        "keyUsage=critical,digitalSignature,keyEncipherment\n"
                        f"extendedKeyUsage={usage}\nsubjectAltName=IP:10.0.3.254,IP:169.254.169.254,IP:127.0.0.1\n")
        csr = directory / (role + ".csr")
        if key.is_file():
            run("openssl", "req", "-quiet", "-new", "-key", key, "-subj", f"/CN=repart-{role}",
                "-out", csr)
        else:
            run("openssl", "req", "-quiet", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN=repart-{role}", "-keyout", key, "-out", csr)
        run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
            "-CAcreateserial", "-days", "3", "-sha256", "-extfile", spec, "-out", certificate)
    for role in ("server", "signer"):
        run("openssl", "verify", "-CAfile", ca, directory / (role + ".crt"))
    return ca


@contextmanager
def image_server(directory, source, bundle, endpoint, port):
    if source == "usb-donor":
        yield
        return
    keys = directory / "image-keys"
    ca = certificates(keys)
    ipxe = LAB.parent / "vendor/ipxe"
    run(sys.executable, "-B", PROJECT / "build-net.py", "--source", ipxe, "--plan", directory / "plan.json",
        "--bundle", bundle, "--ca", ca, "--sign-cert", keys / "signer.crt", "--sign-key", keys / "signer.key")
    script = "s3-image-server.py" if source == "s3" else "https-server.py"
    if source == "s3":
        command = [LAB.parent / "s3-wire-venv/bin/python", PROJECT / "fixtures" / script,
                   bundle, ca, keys / "server.crt", keys / "server.key", port,
                   "--download-cut", directory / "image-download.trigger"]
    else:
        command = [sys.executable, PROJECT / "fixtures" / script, bundle, keys / "server.crt",
                   keys / "server.key", "--port", port]
    with (directory / "image-server.log").open("wb") as log:
        server = subprocess.Popen([str(arg) for arg in command], stdout=log, stderr=subprocess.STDOUT)
    try:
        bucket = "/repart-images" if source == "s3" else ""
        for _ in range(90):
            if server.poll() is not None:
                raise RuntimeError(f"image server exited. Read {directory / 'image-server.log'}")
            result = subprocess.run(["curl", "-fsS", "--max-time", "2", "--cacert", str(ca), "--head",
                                     f"https://127.0.0.1:{port}{bucket}/maintenance.efi"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise TimeoutError("the image server did not serve the pinned recovery bundle")
        yield
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait()


@contextmanager
def s3_donor_server(directory, keys, port, imds_port):
    scratch_value = os.environ.get("REPART_MOTO_TMPDIR")
    if not scratch_value:
        raise RuntimeError("S3 donor qualification requires REPART_MOTO_TMPDIR for bounded Moto scratch")
    scratch = Path(scratch_value)
    if not scratch.is_absolute() or not scratch.is_dir() or not os.path.ismount(scratch):
        raise RuntimeError(f"Moto scratch must be an absolute mounted directory: {scratch}")
    mount = capture("findmnt", "-nro", "FSTYPE,OPTIONS", "--target", scratch).split()
    if len(mount) != 2 or mount[0] != "tmpfs":
        raise RuntimeError(f"Moto scratch must be a bounded tmpfs mount: {scratch}")
    missing = {"noexec", "nodev", "nosuid"} - set(mount[1].split(","))
    if missing:
        raise RuntimeError("Moto scratch mount lacks required options: " + ", ".join(sorted(missing)))

    ca = certificates(keys)
    command = [
        LAB.parent / "s3-wire-venv/bin/python", PROJECT / "fixtures/s3-donor-emulator.py",
        ca, keys / "server.crt", keys / "server.key", port, imds_port, "repart-backups",
    ]
    server_environment = os.environ.copy()
    server_environment["TMPDIR"] = str(scratch)
    log_path = directory / "s3-donor-server.log"
    with log_path.open("wb") as log:
        server = subprocess.Popen([str(argument) for argument in command],
                                  stdout=log, stderr=subprocess.STDOUT, env=server_environment)
    try:
        for _ in range(60):
            if server.poll() is not None:
                raise RuntimeError(f"S3 donor emulator exited. Read {log_path}")
            if "S3_DONOR_READY" in log_path.read_text(errors="replace"):
                break
            time.sleep(1)
        else:
            raise TimeoutError(f"S3 donor emulator did not start. Read {log_path}")
        yield
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait()


def configure_s3_release_route(guest, plan):
    network = plan["network"]
    mac = network["mac"].lower()
    address = network["address"]
    gateway = network["gateway"]
    command = (
        "for path in /sys/class/net/*; do "
        'if [ "$(cat "$path/address")" = '
        + shlex.quote(mac)
        + ' ]; then basename "$path"; fi; done'
    )
    interfaces = guest.ssh(command, text=True, stdout=subprocess.PIPE).stdout.split()
    if len(interfaces) != 1:
        raise RuntimeError(f"the production recovery MAC {mac} matched {len(interfaces)} interfaces")
    interface = interfaces[0]
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface) is None:
        raise RuntimeError(f"invalid production recovery interface name {interface!r}")
    quoted_interface = shlex.quote(interface)
    guest.ssh(
        f"sudo ip link set dev {quoted_interface} up && "
        f"sudo ip address replace {shlex.quote(address)} dev {quoted_interface} && "
        "sudo ip route replace 169.254.169.254/32 "
        f"via {shlex.quote(gateway)} dev {quoted_interface}"
    )
    route = guest.ssh("ip -4 route get 169.254.169.254",
                      text=True, stdout=subprocess.PIPE).stdout.strip()
    if f"via {gateway} dev {interface}" not in route:
        raise RuntimeError(f"production recovery route was not installed as approved: {route}")
    return interface


def execute_guest_python(guest, script):
    return guest.ssh("sudo env PYTHONPATH=/usr/lib/repart python3.11 -", input=script,
                     text=True, stdout=subprocess.PIPE).stdout


def install_fixture(guest, source):
    copy_work(guest, LAB / "inputs", source=source)
    guest.ssh("sudo bash -ec 'cp -a /opt/repart-matrix/modules/*.py /usr/lib/repart/; "
              "install -m 0755 /opt/repart-matrix/hardened-guest.sh /usr/local/sbin/repart-matrix; "
              "restorecon -RF /usr/lib/repart/ /usr/local/sbin/repart-matrix'")


def record_aged_storage(guest, path):
    checks = (
        "date -u +%FT%TZ; uname -r; "
        "df -B1 -T /var/tmp /var/lib/docker /var/lib/pgsql "
        "/var/lib/pgsql/wal /var/lib/pgsql/tablespaces; "
        "filefrag -v /var/tmp/repart-matrix-data/aged/block-000 "
        "/var/tmp/repart-matrix-data/aged/block-002 "
        "/var/tmp/repart-matrix-data/aged-capacity.bin"
    )
    with path.open("wb") as output:
        guest.ssh("sudo sh -ec " + shlex.quote(checks),
                  stdout=output, stderr=subprocess.STDOUT)


SELINUX_PERSISTENCE_MOUNTS = frozenset({
    "/var/lib/pgsql/wal",
    "/var/lib/pgsql/tablespaces",
})


def uses_full_topology(mountpoints):
    return SELINUX_PERSISTENCE_MOUNTS <= set(mountpoints)


def read_deny_ptrace(guest):
    result = guest.ssh("sudo getsebool deny_ptrace", check=False, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        detail = result.stdout.strip()
        raise RuntimeError("the full-topology SELinux proof requires the deny_ptrace boolean"
                           + (f": {detail}" if detail else ""))
    value = result.stdout.strip()
    if value not in ("deny_ptrace --> off", "deny_ptrace --> on"):
        raise RuntimeError(f"unexpected getsebool output for deny_ptrace: {value!r}")
    return value.rsplit(" ", 1)[1]


def stage_deny_ptrace_persistence(guest):
    initial = read_deny_ptrace(guest)
    if initial != "off":
        raise RuntimeError(f"full-topology SELinux proof requires deny_ptrace initially off; observed {initial}")
    result = guest.ssh("sudo setsebool -P deny_ptrace on", check=False, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        detail = result.stdout.strip()
        raise RuntimeError("could not persist SELinux boolean deny_ptrace=on"
                           + (f": {detail}" if detail else ""))
    current = read_deny_ptrace(guest)
    if current != "on":
        raise RuntimeError(f"setsebool did not enable deny_ptrace: observed {current}")
    return "SELINUX_BOOLEAN phase=baseline name=deny_ptrace initial=off staged=on current=on\n"


def selinux_persistence_witness(guest, phase):
    current = read_deny_ptrace(guest)
    if current != "on":
        raise RuntimeError(f"SELinux boolean deny_ptrace was not preserved through {phase}: observed {current}")
    return f"SELINUX_BOOLEAN phase={phase} name=deny_ptrace initial=off staged=on current=on\n"


def acknowledge_post_admission_row(guest):
    query = ("INSERT INTO repart_ledger VALUES (513, "
             "encode(sha256(convert_to('repart:513','UTF8')),'hex')) RETURNING id")
    command = ("sudo runuser -u postgres -- psql -X -Atq -v ON_ERROR_STOP=1 -d postgres -c "
               + shlex.quote(query))
    result = guest.ssh(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    acknowledged = result.stdout.strip()
    if acknowledged != "513":
        raise RuntimeError(f"PostgreSQL did not acknowledge durable row 513: {acknowledged!r}")
    return f"POST_ADMISSION_WRITE_ACKED row={acknowledged}\n"


def stage_case(guest, source, recipe_data, family, kernel, directory):
    guest.ready()
    release = guest.ssh("uname -r", text=True, stdout=subprocess.PIPE).stdout
    cmdline = guest.ssh("cat /proc/cmdline", text=True, stdout=subprocess.PIPE).stdout.split()
    if not release.startswith(kernel + ".") or "audit_backlog_limit=8192" not in cmdline:
        guest.ssh("sudo grubby --update-kernel=ALL --args=audit_backlog_limit=8192")
        guest.ssh("sudo /usr/local/sbin/repart-matrix kernel " + shlex.quote(kernel))
        return None
    guest.accept_production(expect_crond="crond.service" in recipe_data["production"]["units"])
    install_fixture(guest, source)
    mountpoints = {item["mountpoint"] for item in recipe_data["partitions"]}
    mountpoints.update(item["mountpoint"] for disk in recipe_data.get("additional_disks", [])
                       for item in disk["partitions"])
    selinux_record = stage_deny_ptrace_persistence(guest) if uses_full_topology(mountpoints) else None
    with (directory / "baseline.log").open("wb") as log:
        guest.ssh(f"sudo /usr/local/sbin/repart-matrix baseline {family}", stdout=log, stderr=subprocess.STDOUT)
        if selinux_record:
            log.write(selinux_record.encode())
    if "/var/lib/pgsql/tablespaces" in mountpoints:
        record_aged_storage(guest, directory / "aged-layout-before.log")
    guest.ssh("sudo install -d -m 0700 /root/repart-matrix && sudo tee /root/repart-matrix/recipe.yaml >/dev/null",
              input=json.dumps(recipe_data).encode())
    guest.ssh("sudo python3.11 /usr/lib/repart/repart.py inventory --json | sudo tee /var/lib/repart/inventory.json >/dev/null")
    guest.ssh("sudo python3.11 /usr/lib/repart/repart.py plan /root/repart-matrix/recipe.yaml /root/repart-matrix/plan.json")
    return guest.ssh("sudo cat /root/repart-matrix/plan.json", stdout=subprocess.PIPE).stdout


def activate(guest, generation, plan, activation_digest, source):
    guest.ready()
    started_at = time.monotonic()
    if source == "usb-donor":
        guest.ssh("sudo bash -ec 'mkdir -p /run/repart-media; mount -o ro UUID=7E10-22AA /run/repart-media'")
        image_path = "/run/repart-media/repart/" + plan["transaction"]
    else:
        tar = run("tar", "-C", generation, "-cf", "-", ".", stdout=subprocess.PIPE).stdout
        guest.ssh("sudo mkdir -p /run/repart-images && sudo tar -xf - -C /run/repart-images", input=tar)
        image_path = "/run/repart-images"
    guest.ssh("sudo systemd-run --quiet --no-block --collect --unit=repart-matrix-install "
              "--property=StandardOutput=journal+console --property=StandardError=journal+console "
              "--property=Type=exec /usr/bin/python3.11 /usr/lib/repart/bootstrap.py install "
              f"/root/repart-matrix/plan.json --images {image_path} --approve {activation_digest} --reboot")
    return started_at


def verify(guest, plan, family, rows, log, *, final=False):
    transaction = plan["transaction"]
    expect_crond = "crond.service" in plan.get("production", {}).get("units", [])
    guest.accept_production(transaction, expect_crond=expect_crond)
    ready_at = time.monotonic()
    if any(filesystem.get("mountpoint") == "/var/lib/pgsql/tablespaces"
           for filesystem in plan.get("filesystems", {}).values()):
        record_aged_storage(guest, log.with_name(log.stem + "-aging.log"))
    result = execute_guest_python(guest, """
from repart import disk_path, load_plan, verify_running
plan = load_plan("/root/repart-matrix/plan.json")
verify_running(plan, disk_path(plan["target"]))
print("Both live GPTs, kernel partition geometry and all approved mounts match")
""")
    with log.open("wb") as output:
        output.write(result.encode())
        mountpoints = {filesystem.get("mountpoint")
                       for filesystem in plan.get("filesystems", {}).values()}
        if uses_full_topology(mountpoints):
            phase = "detached" if final else "candidate"
            output.write(selinux_persistence_witness(guest, phase).encode())
        if plan.get("security", {}).get("root_growth_guard"):
            guest.ssh("sudo grep -F 'growpart disabled: /etc/growroot-disabled exists' /var/log/cloud-init.log",
                      stdout=output, stderr=subprocess.STDOUT)
        if plan.get("security", {}).get("fips_enabled"):
            guest.ssh("sudo fips-mode-setup --check && cat /proc/sys/crypto/fips_enabled && "
                      "openssl list -providers && openssl dgst -sha256 /etc/crypto-policies/config",
                      stdout=output, stderr=subprocess.STDOUT)
        guest.ssh(f"sudo /usr/local/sbin/repart-matrix verify {family} {rows} {transaction}",
                  stdout=output, stderr=subprocess.STDOUT)
        guest.ssh("sudo python3.11 /usr/lib/repart/repart.py status /root/repart-matrix/plan.json; "
                  "sudo efibootmgr; sudo sfdisk --verify /dev/disk/by-id/virtio-repart-system; "
                  "sudo sfdisk --verify /dev/disk/by-id/virtio-repart-data",
                  stdout=output, stderr=subprocess.STDOUT)
        if final:
            guest.ssh("sudo /usr/local/sbin/repart-matrix pg-checksums", stdout=output, stderr=subprocess.STDOUT)
    return ready_at


def record_powercut(guest, point, log, *, server_witness=None):
    if server_witness is None:
        witness = {"console": guest.powercut(point)}
    else:
        guest.kill_power(point)
        witness = {"image_server": server_witness}
        print(f"REPART_POWERCUT {point} {server_witness}", flush=True)
    with log.open("a") as outcome:
        outcome.write(json.dumps({"point": point, "signal": "SIGKILL", **witness,
                                  "seconds_since_vm_launch": round(time.monotonic() - guest.started_at, 2)}) + "\n")
        outcome.flush()
        os.fsync(outcome.fileno())


def complete_powercuts(start, cut, plan, family, directory, fingerprint, *, missing_donor=None, start_at=3):
    stages = ("backup-sealed", "donor-verify", "before-destructive-intent", "journal-first-copy",
              "after-destructive-intent", "gpt-primary-array", "filesystem-created",
              "restore-stream", "first-checkpoint", "candidate-record")
    for index, point in enumerate(stages, start=3):
        if index < start_at:
            continue
        if point == "candidate-record" and missing_donor:
            # The network image stays reachable when the data donor is detached.
            with missing_donor() as missing:
                missing.wait_line("Authorized console is available")
                result = missing.ssh("true", check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if result.returncode == 0:
                    raise RuntimeError("production came up without the required donor after destruction")
                missing.process.kill()
                missing.process.wait()
            (directory / "donor-absent.txt").write_text("Recovery held while the network image stayed reachable.\n")
        with start(f"{index:02d}-{point}", point) as guest:
            cut(guest, point)
    next_stage = 3 + len(stages)
    with start(f"{next_stage:02d}-commit-record", "commit-record") as guest:
        guest.wait_line("Authorized console is available")
        guest.wait_line("sh-5.")
        guest.send_console("python3 /usr/lib/repart/bootstrap.py candidate /etc/repart/plan.json "
                           f"--retry-approved {fingerprint} && sync && busybox reboot -f")
        cut(guest, "commit-record")
    with start(f"{next_stage + 1:02d}-write-acked", "write-acked") as guest:
        verify(guest, plan, family, 512, directory / "first-production.log")
        guest.ssh("sudo systemd-run --quiet --no-block --collect --unit=repart-matrix-write "
                  "/usr/local/sbin/repart-matrix write-acked")
        cut(guest, "write-acked")
    with start(f"{next_stage + 2:02d}-cleanup-partial", "cleanup-partial") as guest:
        verify(guest, plan, family, 513, directory / "write-survived.log")
        guest.ssh("sudo systemd-run --quiet --no-block --collect --unit=repart-matrix-cleanup "
                  "python3.11 /usr/lib/repart/bootstrap.py cleanup /root/repart-matrix/plan.json --confirm-healthy")
        cut(guest, "cleanup-partial")
    with start("resume-cleanup") as guest:
        expect_crond = "crond.service" in plan.get("production", {}).get("units", [])
        guest.accept_production(plan["transaction"], expect_crond=expect_crond)
        guest.ssh("sudo python3.11 /usr/lib/repart/bootstrap.py cleanup /root/repart-matrix/plan.json --confirm-healthy")
        guest.stop()


def exercise(args, directory):
    started = time.monotonic()
    template = args.template.resolve(strict=True)
    if not template.is_relative_to(LAB / "templates"):
        raise ValueError("the source template must be a staged disposable lab disk")
    if args.in_place:
        layout = json.loads((template / "layout.json").read_bytes())
        if layout.get("topology") != "full":
            raise ValueError("in-place execution requires a disposable full-topology template")
        if directory.is_relative_to(LAB / "templates"):
            raise ValueError("the persistent in-place run directory must be outside the template store")
        if not (template / "system.raw").is_file() or not (template / "data.raw").is_file():
            raise ValueError("in-place execution requires the template's raw system and data disks")
        if (template / "system.qcow2").exists() or (template / "data.qcow2").exists():
            raise ValueError("in-place execution refuses QCOW disks")
        if directory == template or directory.is_relative_to(template):
            raise ValueError("the persistent run directory must be outside the in-place template")
        disks = template
        source_digests = input_digests(template)
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "input-sha256.json").write_text(json.dumps(source_digests, indent=2) + "\n")
    else:
        clone(template, directory)
        disks = directory
        source_digests = {}
    key, _ = seed(LAB / "inputs/ssh")
    machine_uuid = str(uuid.uuid4())
    media, donor = make_media(directory, args.source, args.donor)
    port = None if media else port_number()
    recovery_host = "169.254.169.254" if args.donor == "s3" else "10.0.3.254"
    endpoint = None if media else f"https://{recovery_host}:{port}" + ("/repart-images" if args.source == "s3" else "")
    keys = directory / "image-keys"
    ca = certificates(keys) if args.donor == "s3" or args.source != "usb-donor" else None
    auth_media = auth_uuid = donor_port = imds_port = None
    donor_endpoint = None
    if args.donor == "s3":
        auth_media, auth_uuid = make_auth_media(directory, ca)
        donor_port = port_number()
        imds_port = port_number()
        donor_endpoint = f"https://{recovery_host}:{donor_port}"
    recipe_data, family = recipe(template, args.source, endpoint, donor_type=args.donor,
                                 donor_endpoint=donor_endpoint, auth_uuid=auth_uuid,
                                 archive_compression=args.archive_compression)
    if args.donor == "s3":
        recipe_data["retention"] = "release-after-health-check"
    if args.production_fips:
        recipe_data["maintenance"]["crypto_policy"] = "standard"
    project = PROJECT
    if args.powercuts:
        project = directory / "instrumented"
        run(sys.executable, PROJECT / "fixtures/powercut-instrument.py", PROJECT, project)
    base, staging, bundle = (directory / "base", directory / "bundle-staging",
                             directory / "activation-generation")
    run("bash", project / "make-image.sh", "build", args.maintenance, base)
    (directory / "recipe.json").write_text(json.dumps(recipe_data, indent=2) + "\n")

    def start(name, point="normal", *, attached=True):
        return Guest(disks, directory, name, key, machine_uuid, point=point,
                     media=media if attached else None, usb=media is not None,
                     donor=donor if attached else None,
                     auth_media=auth_media if attached else None,
                     forward=port if attached else None,
                     donor_forward=donor_port if attached else None,
                     imds_forward=imds_port if attached else None)

    with start("plan") as guest:
        approval = stage_case(guest, project, recipe_data, family, args.kernel, directory)
        guest.stop()
    if approval is None:
        with start("plan-kernel") as guest:
            approval = stage_case(guest, project, recipe_data, family, args.kernel, directory)
            if approval is None:
                raise RuntimeError(f"production failed to boot the requested {args.kernel} kernel")
            guest.stop()
    plan = json.loads(approval)
    if args.donor == "s3":
        filesystems = plan.get("filesystems", {})
        if len(filesystems) != 1:
            raise RuntimeError("the compact S3 case must reconstruct exactly one data filesystem")
        filesystem = next(iter(filesystems.values()))
        if (filesystem.get("mountpoint") != "/var/log/audit" or filesystem.get("type") != "xfs"
                or filesystem.get("archive_compression") != "zstd"
                or plan.get("retention") != "release-after-health-check"):
            raise RuntimeError("the compact S3 case must move the compressed XFS audit filesystem and exercise cleanup")
        if filesystem.get("observed_used_bytes", 0) < 96 * MIB:
            raise RuntimeError("the audit filesystem is too small to qualify a multipart S3 archive")
    if args.production_fips and not plan.get("security", {}).get("fips_enabled"):
        raise RuntimeError("the source fixture did not boot with production FIPS enabled")
    plan_file = directory / "plan.json"
    plan_file.write_bytes(approval)
    fingerprint = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=True).encode()).hexdigest()
    (directory / "plan.sha256").write_text(fingerprint + "\n")
    stub = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
    run("bash", project / "make-image.sh", "bundle", base, plan_file, staging, stub,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    transaction = plan["transaction"]
    points = []
    return_to_service_seconds = None

    def cut(guest, point, *, server_witness=None):
        record_powercut(guest, point, directory / "cuts.jsonl", server_witness=server_witness)
        points.append(point)

    with ExitStack() as services:
        if args.donor == "s3":
            services.enter_context(s3_donor_server(directory, keys, donor_port, imds_port))
        run(sys.executable, "-B", project / "bootstrap.py", "build-uefi", plan_file,
            "--images", staging)
        checksums = "".join(
            f"{sha256_file(path)}  {path.name}\n"
            for path in sorted(staging.iterdir())
            if path.is_file() and path.name != "SHA256SUMS"
        )
        (staging / "SHA256SUMS").write_text(checksums, encoding="ascii")
        published = run(sys.executable, "-B", project / "bootstrap.py", "publish-activation",
                        plan_file, "--images", staging, "--output", bundle,
                        stdout=subprocess.PIPE, text=True).stdout.strip()
        match = re.fullmatch(r"repart: published activation SHA-256 ([a-f0-9]{64}) at (.+)", published)
        if match is None or Path(match.group(2)) != bundle:
            raise RuntimeError(f"activation publication returned an unexpected result: {published}")
        activation_digest = match.group(1)
        (directory / "activation.sha256").write_text(activation_digest + "\n", encoding="ascii")
        if args.source != "usb-donor":
            services.enter_context(image_server(directory, args.source, bundle, endpoint, port))
        if media:
            image = f"{media}@@{MIB}"
            run("mmd", "-i", image, "::/repart", "::/repart/" + transaction)
            run("mcopy", "-i", image, *bundle.iterdir(), "::/repart/" + transaction + "/")
        if args.powercuts:
            with start("01-before-arm", "before-arm") as guest:
                activate(guest, bundle, plan, activation_digest, args.source)
                cut(guest, "before-arm")
            download_cut = args.source == "s3"
            next_point = "image-retrieval" if download_cut else "backup-stream"
            with start(f"02-{next_point}", next_point) as guest:
                guest.ready()
                result = execute_guest_python(guest, """
from repart import load_plan, require_geometry
require_geometry(load_plan("/root/repart-matrix/plan.json"), "before")
print("Original kernel mounted the original geometry after the pre-activation power cut")
""")
                (directory / "pre-activation-replay.txt").write_text(result)
                with ExitStack() as retrieval:
                    if download_cut:
                        trigger = directory / "image-download.trigger"
                        trigger.touch(exist_ok=False)
                        retrieval.callback(trigger.unlink, missing_ok=True)
                    activate(guest, bundle, plan, activation_digest, args.source)
                    if download_cut:
                        proof = trigger.with_suffix(".reached")
                        deadline = time.monotonic() + 120
                        while not proof.is_file() and time.monotonic() < deadline:
                            guest.alive()
                            time.sleep(0.1)
                        if not proof.is_file():
                            raise TimeoutError("the image server did not reach its retrieval cut")
                        cut(guest, next_point, server_witness=proof.read_text().strip())
                    else:
                        cut(guest, next_point)
            if download_cut:
                with start("02b-backup-stream", "backup-stream") as guest:
                    cut(guest, "backup-stream")

            def missing_donor():
                return Guest(disks, directory, "donor-absent", key, machine_uuid, forward=port)

            complete_powercuts(start, cut, plan, family, directory, fingerprint,
                               missing_donor=missing_donor if donor else None)
            rows = 513
        else:
            with start("reconstruct") as guest:
                activation_started = activate(guest, bundle, plan, activation_digest, args.source)
                count = len(plan["filesystems"])
                guest.wait_line(f"repart: restored ({count}/{count} filesystems durable)", timeout=480)
                service_ready = verify(guest, plan, family, 512, directory / "first-production.log")
                return_to_service_seconds = round(service_ready - activation_started, 2)
                post_admission_write = acknowledge_post_admission_row(guest)
                (directory / "post-admission-write.log").write_text(post_admission_write)
                guest.ssh("sudo python3.11 /usr/lib/repart/bootstrap.py cleanup /root/repart-matrix/plan.json --confirm-healthy")
                if args.donor == "s3":
                    interface = configure_s3_release_route(guest, plan)
                    (directory / "s3-release-route.txt").write_text(
                        f"interface={interface} route=169.254.169.254/32 "
                        f"via {plan['network']['gateway']}"
                    )
                    release = guest.ssh(
                        "sudo python3.11 /usr/lib/repart/bootstrap.py release-donor "
                        "/root/repart-matrix/plan.json --confirm-healthy",
                        check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    )
                    (directory / "s3-donor-release.log").write_text(release.stdout)
                    if release.returncode:
                        raise RuntimeError(
                            f"production donor release failed; inspect {directory / 's3-donor-release.log'}"
                        )
                    receipt_text = guest.ssh(
                        f"sudo cat /var/lib/repart/{transaction}/boot-cleanup.json",
                        text=True, stdout=subprocess.PIPE,
                    ).stdout
                    receipt = json.loads(receipt_text)
                    if receipt.get("donor_released") is not True:
                        raise RuntimeError("production release command did not update its durable receipt")
                    (directory / "s3-donor-release-receipt.json").write_text(
                        json.dumps(receipt, indent=2)
                    )
                guest.stop()
            if args.donor == "s3":
                cleanup_log = directory / "s3-cleanup-verify.log"
                with cleanup_log.open("wb") as output:
                    run(sys.executable, "-B", project / "fixtures/test-s3-donor-emulator.py",
                        "--endpoint", f"https://127.0.0.1:{donor_port}", "--ca", ca,
                        "--metadata-endpoint", f"http://127.0.0.1:{imds_port}",
                        "--expect-empty-transaction", transaction, "--expect-control-key",
                        stdout=output, stderr=subprocess.STDOUT)
            rows = 513
    s3_wire = None
    if args.donor == "s3":
        log_path = directory / "s3-donor-server.log"
        lines = log_path.read_text(errors="replace").splitlines()
        archive = f"/repart-backups/repart/{transaction}/1.xfsdump.zst"
        created = any(f'POST {archive}?uploads HTTP/1.1" 200' in line for line in lines)
        parts = [line for line in lines if f'PUT {archive}?uploadId=' in line
                 and "&partNumber=" in line and 'HTTP/1.1" 200' in line]
        completed = any(f'POST {archive}?uploadId=' in line and 'HTTP/1.1" 200' in line
                        for line in lines)
        version_ids = []
        for line in lines:
            marker = f'GET {archive}?versionId='
            if marker in line and 'HTTP/1.1" 200' in line:
                version_id = line.split(marker, 1)[1].split(" ", 1)[0]
                if version_id and version_id != "null":
                    version_ids.append(version_id)
        telemetry = re.search(
            r"IMDSv2_TOKEN_REQUESTS (\d+) TOKEN_FAILURES (\d+) ROLE_METADATA_REQUESTS (\d+) CREDENTIAL_REFRESHES (\d+)",
            "\n".join(lines),
        )
        cleanup_log = directory / "s3-cleanup-verify.log"
        cleanup = cleanup_log.read_text(errors="replace") if cleanup_log.is_file() else ""
        if not created or not parts or not completed or not version_ids:
            raise RuntimeError(f"the S3 donor did not complete and read back the audit multipart archive; inspect {log_path}")
        if telemetry is None or int(telemetry.group(2)) != 1 or int(telemetry.group(4)) < 2:
            raise RuntimeError(f"the S3 guest did not retry the IMDS failure and renew role credentials; inspect {log_path}")
        if f"S3 cleanup verified: no versions, delete markers, or multipart uploads under repart/{transaction}/" not in cleanup:
            raise RuntimeError(f"the S3 donor transaction was not authoritatively cleaned; inspect {cleanup_log}")
        control_key = "fixture-control/release-scope.txt"
        control_lines = [line for line in lines if line.startswith("S3_DONOR_CONTROL_VERSION_ID ")]
        if len(control_lines) != 1:
            raise RuntimeError(f"the Moto server did not create exactly one versioned control key; inspect {log_path}")
        control_version_id = control_lines[0].split()[-1]
        if f"S3 control version preserved outside transaction: {control_key} VersionId={control_version_id}" not in cleanup:
            raise RuntimeError(f"the unrelated S3 control version did not survive donor release; inspect {cleanup_log}")
        s3_wire = {
            "archive_key": archive.removeprefix("/"),
            "multipart_parts": len(parts),
            "multipart_completed": True,
            "version_ids_read": sorted(set(version_ids)),
            "imds_token_requests": int(telemetry.group(1)),
            "imds_token_failures": int(telemetry.group(2)),
            "role_metadata_requests": int(telemetry.group(3)),
            "credential_refreshes": int(telemetry.group(4)),
            "donor_release_receipt_verified": True,
            "transaction_cleanup_verified": True,
            "unrelated_control_key": control_key,
            "unrelated_control_version_id": control_version_id,
            "unrelated_control_version_preserved": True,
        }
        (directory / "s3-wire-proof.json").write_text(json.dumps(s3_wire, indent=2) + "\n")
    with start("final-detached", attached=False) as guest:
        verify(guest, plan, family, rows, directory / "final-detached.log", final=True)
        kernel = guest.ssh("uname -r", text=True, stdout=subprocess.PIPE).stdout.strip()
        if not kernel.startswith(args.kernel + "."):
            raise RuntimeError(f"detached production booted {kernel} instead of {args.kernel}.x")
        guest.stop()
    final_digests = input_digests(template) if args.in_place else {}
    if args.in_place:
        (directory / "final-sha256.json").write_text(json.dumps(final_digests, indent=2) + "\n")
    result = {"layout": family, "image": args.source, "production_kernel": kernel,
              "maintenance_kernel": args.maintenance.name, "donor": plan["donor"]["type"], "cuts": points,
              "production_fips": bool(plan.get("security", {}).get("fips_enabled")),
              "elapsed_seconds": round(time.monotonic() - started, 1),
              "activation_to_ready_seconds": return_to_service_seconds,
              "postgresql_rows": rows, "transaction": transaction, "in_place": args.in_place,
              "input_sha256": source_digests, "final_sha256": final_digests,
              "s3_wire": s3_wire, "result": "pass"}
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


def fips_guard(template, directory):
    clone(template, directory)
    key, _ = seed(LAB / "inputs/ssh")
    machine_uuid = str(uuid.uuid4())
    media, _ = make_media(directory, "usb-donor")
    with Guest(directory, directory, "fips-enable", key, machine_uuid, media=media, usb=True) as guest:
        guest.ready()
        install_fixture(guest, PROJECT)
        with (directory / "fips-enable.log").open("wb") as log:
            guest.ssh("sudo fips-mode-setup --enable", stdout=log, stderr=subprocess.STDOUT)
        guest.stop()

    with Guest(directory, directory, "fips-enforced", key, machine_uuid, media=media, usb=True) as guest:
        guest.ready()
        state = guest.ssh("sudo fips-mode-setup --check && cat /proc/sys/crypto/fips_enabled && uname -r",
                          stdout=subprocess.PIPE, text=True).stdout
        if "1" not in state.splitlines():
            raise RuntimeError("the stock kernel did not activate FIPS mode")
        recipe_data, _ = recipe(template, "usb-donor", None)
        guest.ssh("sudo tee /root/fips-control-recipe.json >/dev/null", input=json.dumps(recipe_data).encode())
        geometry = ("sudo sfdisk --dump /dev/disk/by-id/virtio-repart-system && "
                    "sudo sfdisk --dump /dev/disk/by-id/virtio-repart-data")
        before = guest.ssh(geometry, stdout=subprocess.PIPE).stdout
        denied = guest.ssh("sudo python3.11 /usr/lib/repart/repart.py plan "
                           "/root/fips-control-recipe.json /root/fips-control-plan.json", check=False,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (directory / "fips-guard.log").write_text(state + denied.stdout)
        if not denied.returncode or "explicitly approve the maintenance crypto_policy" not in denied.stdout:
            raise RuntimeError("the planner did not reject this FIPS profile")
        if before != guest.ssh(geometry, stdout=subprocess.PIPE).stdout:
            raise RuntimeError("partition geometry changed after FIPS rejection")
        guest.ssh("sudo test ! -e /root/fips-control-plan.json")
        guest.stop()
    print(state + denied.stdout + "Both partition tables were unchanged.\n", end="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    command = sub.add_parser("stage")
    command.add_argument("directory", type=Path)
    command = sub.add_parser("fips-guard")
    command.add_argument("template", type=Path)
    command.add_argument("directory", type=Path)
    command = sub.add_parser("run")
    command.add_argument("template", type=Path)
    command.add_argument("directory", type=Path)
    command.add_argument("--source", choices=("usb-donor", "https", "s3"), required=True)
    command.add_argument("--donor", choices=("local", "s3"), default="local")
    command.add_argument("--kernel", choices=("6.1", "6.12", "6.18"), required=True)
    command.add_argument("--maintenance", type=Path, required=True)
    command.add_argument("--powercuts", action="store_true")
    command.add_argument("--production-fips", action="store_true",
                         help="expect a FIPS-enabled guest and explicitly approve standard maintenance")
    command.add_argument("--in-place", action="store_true",
                         help="consume a disposable full-topology raw template instead of creating QCOW overlays")
    command.add_argument("--archive-compression", choices=("zstd",),
                         help="compress logical XFS/ext4 backup streams with zstd")
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(LAB.resolve()):
        parser.error(f"the disposable run directory must be inside {LAB}")
    if args.action == "stage":
        stage(directory)
    elif args.action == "fips-guard":
        template = args.template.resolve(strict=True)
        if not template.is_relative_to(LAB / "templates"):
            parser.error("the source template must be a staged disposable lab disk")
        fips_guard(template, directory)
    else:
        exercise(args, directory)


if __name__ == "__main__":
    main()
