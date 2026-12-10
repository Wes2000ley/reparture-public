#!/usr/bin/env python3
"""Boot the signed Amazon Linux 2 BIOS image from a disposable QEMU overlay."""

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
OVERVIEW = "Amazon Linux 2 20200602.0 KVM x86_64 BIOS/GPT image"
IMAGE_NAME = "amzn2-kvm-2.0.20200602.0-x86_64.xfs.gpt.qcow2"
SIGNER_FINGERPRINT = "99E617FE5DB527C0D8BD5F8E11CF1F95C87F5B1A"
QEMU = "qemu-system-x86_64"


def run(*arguments, **kwargs):
    return subprocess.run([str(arg) for arg in arguments], check=True, **kwargs)


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def run_ssh(port, key, command, *, check=True, timeout=20):
    return subprocess.run(
        ["ssh", "-p", str(port), "-i", str(key), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
         "repart-qual@127.0.0.1", command],
        check=check, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout,
    )


def verify_image(image):
    image = image.resolve(strict=True)
    root = LAB.resolve(strict=True)
    if not image.is_relative_to(root):
        raise ValueError(f"source image must be inside {root}")
    directory = image.parent
    checksum = directory / "SHA256SUMS"
    signature = directory / "SHA256SUMS.gpg"
    keyring = directory / "gnupg"
    if not checksum.is_file() or not signature.is_file() or not keyring.is_dir():
        raise FileNotFoundError("the Amazon signed checksum manifest, signature, and keyring are required")
    keys = subprocess.run(["gpg", "--homedir", keyring, "--with-colons", "--fingerprint"],
                          check=True, text=True, stdout=subprocess.PIPE).stdout.splitlines()
    fingerprints = [line.split(":")[9] for line in keys if line.startswith("fpr:")]
    if SIGNER_FINGERPRINT not in fingerprints:
        raise ValueError("the Amazon Linux signing key fingerprint differs from the approved public key")
    run("gpg", "--homedir", keyring, "--verify", signature, checksum)
    expected = next((line.split()[0] for line in checksum.read_text().splitlines()
                     if line.split()[-1].lstrip("*") == image.name), None)
    if expected is None:
        raise ValueError("the signed checksum manifest does not list the selected image")
    checksum = hashlib.sha256()
    with image.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            checksum.update(chunk)
    actual = checksum.hexdigest()
    if actual != expected:
        raise ValueError(f"source image SHA-256 differs from the signed manifest: {actual}")
    return image, actual


def create_seed(case, key):
    user_data = case / "user-data"
    metadata = case / "meta-data"
    seed = case / "seed.iso"
    public_key = key.with_suffix(".pub").read_text().strip()
    user_data.write_text(
        "#cloud-config\n"
        "users:\n"
        "  - default\n"
        "  - name: repart-qual\n"
        "    gecos: Disposable reconstruction qualification\n"
        "    groups: [wheel]\n"
        "    sudo: [\"ALL=(ALL) NOPASSWD:ALL\"]\n"
        "    shell: /bin/bash\n"
        "    lock_passwd: true\n"
        f"    ssh_authorized_keys:\n      - {public_key}\n"
        "ssh_pwauth: false\n"
        "disable_root: true\n"
        "package_update: false\n"
        "package_upgrade: false\n"
        "repo_upgrade: none\n"
        "runcmd:\n"
        "  - [sh, -c, 'printf ready > /var/tmp/repart-al2-boot-ready']\n",
        encoding="utf-8",
    )
    metadata.write_text(
        f"instance-id: repart-al2-{uuid.uuid4().hex}\n"
        "local-hostname: repart-al2-qualification\n",
        encoding="utf-8",
    )
    run("xorriso", "-as", "mkisofs", "-quiet", "-o", seed, "-V", "cidata", "-J", "-r",
        user_data, metadata)
    return seed


def wait_for_guest(port, key, process, timeout):
    deadline = time.monotonic() + timeout
    last_output = ""
    while time.monotonic() < deadline and process.poll() is None:
        remaining = deadline - time.monotonic()
        try:
            result = run_ssh(port, key, "sudo -n test -f /var/tmp/repart-al2-boot-ready",
                             check=False, timeout=min(75, max(1, remaining)))
        except subprocess.TimeoutExpired as exc:
            last_output = str(exc)
        else:
            if result.returncode == 0:
                return
            last_output = result.stdout
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    if process.poll() is not None:
        raise RuntimeError(f"QEMU exited {process.returncode}; last SSH probe: {last_output}")
    raise TimeoutError(f"Amazon Linux 2 did not complete cloud-init SSH setup: {last_output}")


def boot_check(image, case, *, hold_seconds, timeout, resume_case, selected_overlay,
               recovery_media, donor_disk, allow_reboots):
    image, source_digest = verify_image(image)
    case = case.resolve()
    root = LAB.resolve(strict=True)
    if not case.is_relative_to(root):
        raise ValueError(f"the disposable QEMU case must be inside {LAB}")
    if not resume_case and selected_overlay:
        raise ValueError("an explicit overlay can only be used with --resume-case")
    if case.exists() != resume_case:
        raise FileExistsError(f"resume mode does not match the existing qualification directory: {case}")
    overlay = (selected_overlay or case / "system.qcow2").resolve()
    if resume_case:
        for name in ("identity", "identity.pub", "seed.iso", "system.qcow2"):
            if not (case / name).is_file():
                raise FileNotFoundError(f"existing qualification case lacks {name}")
        if not overlay.is_relative_to(root) or not overlay.is_file():
            raise ValueError(f"the existing QEMU overlay must be inside {root}")
        image_chain = json.loads(subprocess.run(
            ["qemu-img", "info", "--backing-chain", "--output=json", overlay],
            check=True, text=True, stdout=subprocess.PIPE,
        ).stdout)
        if (not isinstance(image_chain, list) or not image_chain
                or Path(image_chain[-1]["filename"]).resolve() != image):
            raise ValueError("the existing overlay chain does not end at the verified source image")
        if any(not Path(item["filename"]).resolve().is_relative_to(root) for item in image_chain):
            raise ValueError("the disposable overlay chain references a file outside the lab")
        if subprocess.run(["fuser", "-s", overlay], check=False).returncode == 0:
            raise RuntimeError("another process still has the disposable overlay open")
    else:
        case.mkdir(parents=True)
    if recovery_media is not None:
        recovery_media = recovery_media.resolve(strict=True)
    if donor_disk is not None:
        donor_disk = donor_disk.resolve(strict=True)
    for device_image in (recovery_media, donor_disk):
        if device_image is not None:
            if not device_image.is_relative_to(root):
                raise ValueError(f"attached test media must be inside {root}")
            if device_image == overlay or device_image == image:
                raise ValueError("test media must be independent of the source and system disks")
    identity = case / "identity"
    if not resume_case:
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity)
        seed = create_seed(case, identity)
        run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, overlay)
    else:
        seed = case / "seed.iso"
    port = available_port()
    suffix = str(int(time.time()))
    serial = case / f"boot-{suffix}.serial.log"
    qemu_log = case / f"boot-{suffix}.qemu.log"
    command = [
        QEMU, "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2", "-m", "2048",
        "-display", "none", "-monitor", "none",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-object", "rng-random,id=rng0,filename=/dev/urandom",
        "-device", "virtio-rng-pci,rng=rng0",
        "-chardev", f"file,id=serial,path={serial}", "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={overlay}",
        "-device", "virtio-blk-pci,drive=system,serial=repart-al2-system",
        "-drive", f"if=none,id=seed,format=raw,readonly=on,file={seed}",
        "-device", "ide-cd,drive=seed",
    ]
    if not allow_reboots:
        command.append("-no-reboot")
    if recovery_media:
        command.extend([
            "-drive", f"if=none,id=recovery,format=raw,cache=none,file={recovery_media}",
            "-device", "qemu-xhci,id=repart-xhci",
            "-device", "usb-storage,bus=repart-xhci.0,drive=recovery",
        ])
    if donor_disk:
        command.extend([
            "-drive", f"if=none,id=donor,format=raw,cache=none,file={donor_disk}",
            "-device", "virtio-blk-pci,drive=donor,serial=repart-al2-donor",
        ])
    with qemu_log.open("wb") as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_for_guest(port, identity, process, timeout)
        observed = run_ssh(
            port, identity,
            "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
            "printf 'KERNEL '; uname -r; printf 'SYSTEMD '; systemctl --version | head -1; "
            "printf 'PYTHON '; python --version 2>&1; "
            "printf 'GRUB '; sudo -n /sbin/grub2-install --version; "
            "printf 'ROOT '; findmnt -n -o SOURCE,FSTYPE,OPTIONS --target /; "
            "printf 'BOOT '; findmnt -n -o SOURCE,FSTYPE --target /boot; "
            "printf 'SYSTEMD_ANALYZE_HELP '; systemd-analyze --help 2>&1 | head -8; "
            "printf 'SYSTEMD_VERIFY_ROOT '; "
            "printf '[Unit]\\nDescription=Temporary systemd verification\\n[Service]\\nType=oneshot\\nExecStart=/bin/true\\n' > /tmp/repart-verify.service; "
            "if systemd-analyze --root=/ verify /tmp/repart-verify.service >/tmp/systemd-verify-root.log 2>&1; "
            "then echo SYSTEMD_ROOT_VERIFY_SUPPORTED; else echo SYSTEMD_ROOT_VERIFY_UNSUPPORTED; "
            "cat /tmp/systemd-verify-root.log; fi; "
            "printf 'SYSTEMD_VERIFY_FILE '; "
            "if systemd-analyze verify /tmp/repart-verify.service >/tmp/systemd-verify-file.log 2>&1; "
            "then echo SYSTEMD_FILE_VERIFY_SUPPORTED; else echo SYSTEMD_FILE_VERIFY_UNSUPPORTED; "
            "cat /tmp/systemd-verify-file.log; fi; "
            "printf 'SFDISK_JSON '; sudo -n /sbin/sfdisk --json /dev/vda; "
            "printf 'LSBLK_JSON '; sudo -n /bin/lsblk --json --bytes "
            "--output NAME,KNAME,PKNAME,MAJ:MIN,FSTYPE,UUID,PARTUUID,PARTTYPE,SIZE,TYPE,MOUNTPOINT,RO,LOG-SEC,PHY-SEC /dev/vda 2>&1; "
            "printf 'FINDMNT_JSON '; findmnt --json --real --output SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,FSROOT / 2>&1; "
            "printf 'FINDMNT_PORTABLE '; findmnt --json --output SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,FSROOT / 2>&1; "
            "printf 'LSBLK_PORTABLE '; sudo -n /bin/lsblk --json --bytes "
            "--output NAME,KNAME,PKNAME,MAJ:MIN,FSTYPE,UUID,PARTUUID,PARTTYPE,SIZE,TYPE,MOUNTPOINT,RO,LOG-SEC,PHY-SEC /dev/vda 2>&1; "
            "printf 'CLOUD_INIT '; cloud-init --version; "
            "printf 'PYTHON3 '; python3 --version 2>&1; "
            "printf 'EXTRAS '; amazon-linux-extras list 2>&1 | head -15",
            timeout=90,
        ).stdout
        expected_kernel = "4.14.181-140.257.amzn2.x86_64"
        if "RELEASE amzn 2" not in observed or f"KERNEL {expected_kernel}" not in observed:
            raise RuntimeError(f"unexpected Amazon Linux boot profile:\n{observed}")
        summary = {
            "distribution": OVERVIEW,
            "source_sha256": source_digest,
            "production_probe": observed,
            "recovery_media": str(recovery_media.resolve()) if recovery_media else None,
            "donor_disk": str(donor_disk.resolve()) if donor_disk else None,
            "qemu_reboots_allowed": allow_reboots,
            "qemu": command,
            "result": "booted stock Amazon Linux 2 kernel 4.14.181",
        }
        (case / "boot-result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2), flush=True)
        if hold_seconds:
            time.sleep(hold_seconds)
        run_ssh(port, identity, "sudo systemctl poweroff", check=False, timeout=90)
        process.wait(timeout=60)
    except BaseException:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        raise
    print(f"QEMU overlay allocated {overlay.stat().st_size} bytes", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", default=LAB / "al2-20200602" / IMAGE_NAME)
    parser.add_argument("case", type=Path)
    parser.add_argument("--hold-seconds", type=int, default=0,
                        help="keep the disposable guest online for separate product validation")
    parser.add_argument("--resume-case", action="store_true",
                        help="boot the existing disposable overlay after a completed earlier boot")
    parser.add_argument("--overlay", type=Path,
                        help="use an existing linked QCOW2 overlay from this lab")
    parser.add_argument("--recovery-media", type=Path,
                        help="attach an independent raw FAT recovery-image device")
    parser.add_argument("--donor-disk", type=Path,
                        help="attach an independent raw donor disk")
    parser.add_argument("--allow-reboots", action="store_true",
                        help="allow production-to-maintenance and candidate reboot tests")
    parser.add_argument("--timeout", type=int, default=300)
    arguments = parser.parse_args()
    if arguments.hold_seconds < 0 or arguments.timeout <= 0:
        parser.error("timeouts must be positive")
    boot_check(arguments.image, arguments.case, hold_seconds=arguments.hold_seconds,
               timeout=arguments.timeout, resume_case=arguments.resume_case,
               selected_overlay=arguments.overlay, recovery_media=arguments.recovery_media,
               donor_disk=arguments.donor_disk, allow_reboots=arguments.allow_reboots)


if __name__ == "__main__":
    main()
