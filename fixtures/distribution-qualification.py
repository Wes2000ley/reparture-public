#!/usr/bin/env python3
"""Boot an unmodified public Ubuntu cloud image in an isolated QEMU guest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import uuid


LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions"
OVMF_CODE = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def ssh(port, key, command, *, check=True, text=True, **kwargs):
    arguments = [
        "ssh", "-p", str(port), "-i", str(key), "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "ubuntu@127.0.0.1", command,
    ]
    return subprocess.run(arguments, check=check, text=text, **kwargs)


def create_seed(case, key):
    user_data = case / "user-data"
    metadata = case / "meta-data"
    seed = case / "seed.iso"
    user_data.write_text(
        "#cloud-config\n"
        "ssh_pwauth: false\n"
        "disable_root: true\n"
        f"ssh_authorized_keys:\n  - {key.with_suffix('.pub').read_text().strip()}\n",
        encoding="utf-8",
    )
    metadata.write_text(
        f"instance-id: repart-jammy-{uuid.uuid4().hex}\n"
        "local-hostname: repart-jammy-qualification\n",
        encoding="utf-8",
    )
    run("xorriso", "-as", "mkisofs", "-quiet", "-o", seed, "-V", "cidata", "-J", "-r",
        user_data, metadata)
    return seed


def wait_for_guest(port, key, process, timeout=240):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited {process.returncode}")
        result = ssh(port, key, "sudo -n true", check=False,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            ssh(port, key, "sudo cloud-init status --wait", timeout=timeout)
            return
        time.sleep(1)
    raise TimeoutError("Ubuntu's cloud-init SSH account did not become ready")


def boot_check(image, case):
    image = image.resolve(strict=True)
    case = case.resolve()
    if not image.is_relative_to(LAB.resolve()):
        raise ValueError(f"the verified public source image must be inside {LAB}")
    if not case.is_relative_to(LAB.resolve()):
        raise ValueError(f"the disposable guest directory must be inside {LAB}")
    if case.exists():
        raise FileExistsError(f"refusing to reuse an existing qualification directory: {case}")
    if not OVMF_CODE.is_file() or not OVMF_VARS.is_file():
        raise FileNotFoundError("the Fedora WSL OVMF code and variable-store templates are required")
    signature = image.parent / "SHA256SUMS.gpg"
    sums = image.parent / "SHA256SUMS"
    keyring = LAB / "jammy/gnupg"
    if not signature.is_file() or not sums.is_file() or not keyring.is_dir():
        raise FileNotFoundError("the signed Canonical checksum manifest and verified signing key are required")
    run("gpg", "--homedir", keyring, "--verify", signature, sums)
    run("sha256sum", "-c", "--ignore-missing", "SHA256SUMS", cwd=image.parent)

    case.mkdir(parents=True)
    identity = case / "identity"
    variables = case / "OVMF_VARS.fd"
    disk = case / "system.qcow2"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity)
    seed_image = create_seed(case, identity)
    variables.write_bytes(OVMF_VARS.read_bytes())
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, disk)

    port = available_port()
    serial = case / "boot.serial.log"
    qemu_log = case / "boot.qemu.log"
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2",
        "-m", "2048", "-display", "none", "-monitor", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,file={variables}",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-chardev", f"file,id=serial,path={serial}", "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={disk}",
        "-device", "virtio-blk-pci,drive=system,serial=repart-system",
        "-drive", f"if=none,id=seed,format=raw,readonly=on,file={seed_image}",
        "-device", "ide-cd,drive=seed",
    ]
    with qemu_log.open("wb") as output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT)
    try:
        wait_for_guest(port, identity, process)
        result = ssh(port, identity,
                     "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
                     "printf 'KERNEL '; uname -r; printf 'ROOT '; findmnt -n -o FSTYPE,OPTIONS --target /; "
                     "printf 'APPARMOR '; cat /sys/module/apparmor/parameters/enabled; "
                     "printf 'LSM '; cat /sys/kernel/security/lsm; printf '\\nAPPARMOR_SERVICE '; "
                     "systemctl is-active apparmor.service",
                     stdout=subprocess.PIPE)
        observed = result.stdout
        if "RELEASE ubuntu 22.04" not in observed or "APPARMOR Y" not in observed:
            raise RuntimeError(f"the guest did not report the expected Ubuntu and AppArmor state:\n{observed}")
        ssh(port, identity, "sudo systemctl poweroff", check=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        process.wait(timeout=60)
    except BaseException:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        raise

    with image.open("rb") as source_stream:
        source = hashlib.file_digest(source_stream, "sha256").hexdigest()
    summary = {"distribution": "Ubuntu Server 22.04 LTS", "source_image": str(image),
               "source_sha256": source, "kernel_and_security_probe": observed,
               "qemu": command, "result": "stock image booted with AppArmor enabled"}
    (case / "boot-result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("case", type=Path)
    arguments = parser.parse_args()
    boot_check(arguments.image, arguments.case)


if __name__ == "__main__":
    main()
