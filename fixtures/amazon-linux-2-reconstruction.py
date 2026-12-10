#!/usr/bin/env python3
"""Reconstruct a signed Amazon Linux 2 BIOS installation in disposable QEMU."""

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import time
import uuid

sys.dont_write_bytecode = True


FIXTURES = Path(__file__).resolve().parent
PROJECT = FIXTURES.parent
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/al2-20200602"
IMAGE = LAB / "amzn2-kvm-2.0.20200602.0-x86_64.xfs.gpt.qcow2"
QUALIFICATION_PATH = FIXTURES / "amazon-linux-2-qualification.py"
PROFILE = "qemu-bios-test"
RECOVERY_UUID = "4B1D-A2B3"
RECOVERY_ID = "4B1DA2B3"
DONOR_UUID = "fcce1db9-5a5e-4e9e-9d1b-2bc28b7d0f01"
SYSTEM_SERIAL = "repart-al2-system"
RECOVERY_SERIAL = "repart-al2-recovery"
DONOR_SERIAL = "repart-al2-donor"
OVERLAY_NAME = "system.qcow2"
RECOVERY_NAME = "recovery.raw"
DONOR_NAME = "donor.raw"
RECOVERY_MIB = 512
DONOR_GIB = 8
EXPECTED_KERNEL = "4.14.181-140.257.amzn2.x86_64"
STAGING_ALLOCATED_LIMIT = 20 * 1024 * 1024


def load_qualification_helpers():
    spec = importlib.util.spec_from_file_location("al2_qualification", QUALIFICATION_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the verified AL2 image helpers from {QUALIFICATION_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


QUALIFICATION = load_qualification_helpers()


def run(*arguments, **keywords):
    keywords.setdefault("stdout", subprocess.DEVNULL)
    return subprocess.run([str(argument) for argument in arguments], check=True, **keywords)


def ssh_arguments(port, identity, command):
    return [
        "ssh", "-n", "-p", str(port), "-i", str(identity), "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "repart-qual@127.0.0.1", command,
    ]


def ssh_command(case, port, identity, label, command, *, timeout=1800, check=True):
    log = case / f"{label}.log"
    with log.open("wb") as output:
        try:
            result = subprocess.run(
                ssh_arguments(port, identity, command), stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(f"AL2 guest command {label!r} timed out; see {log}") from error
    if check and result.returncode:
        raise RuntimeError(f"AL2 guest command {label!r} failed with status {result.returncode}; see {log}")
    return result.returncode, log


def ssh_script(case, port, identity, label, script, *, timeout=1800):
    if re.fullmatch(r"[a-z0-9-]+", label) is None:
        raise ValueError("AL2 guest script labels must contain lowercase letters, digits, and hyphens")
    script_path = case / f"{label}.script.sh"
    if script_path.exists():
        raise FileExistsError(f"refusing to overwrite the AL2 guest script artifact: {script_path}")
    data = script.encode("utf-8")
    script_path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    remote_path = f"/tmp/repart-al2-{label}-{uuid.uuid4().hex}.sh"
    copy_to_guest(port, identity, script_path, remote_path, timeout=min(timeout, 300))

    result = ssh_capture(
        port, identity, f"sha256sum -- {shlex.quote(remote_path)}",
        timeout=min(timeout, 120),
    )
    match = re.fullmatch(r"([a-f0-9]{64})  (.+)", result.stdout.strip())
    if match is None or match.group(1) != digest or match.group(2) != remote_path:
        raise RuntimeError(f"AL2 guest script upload verification failed: {remote_path}")
    (case / f"{label}.script.sha256").write_text(
        f"{digest}  {script_path.name}\n", encoding="ascii",
    )
    _, log = ssh_command(
        case, port, identity, label,
        f"sudo -n bash {shlex.quote(remote_path)} && rm -- {shlex.quote(remote_path)}",
        timeout=timeout,
    )
    return log


def ssh_capture(port, identity, command, *, timeout=30, check=True):
    return subprocess.run(
        ssh_arguments(port, identity, command), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=timeout, check=check,
    )


def capture_guest_profile(case, port, identity, *, log_name="guest-profile.log"):
    log = case / log_name
    command = (
        "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
        "printf 'KERNEL '; uname -r; printf 'SYSTEMD '; systemctl --version | head -1; "
        "printf 'ROOT '; findmnt -n -o SOURCE,FSTYPE --target /; "
        "printf 'BOOT '; findmnt -n -o SOURCE,FSTYPE --target /boot; "
        "printf 'EFI '; if test -d /sys/firmware/efi; then echo present; else echo absent; fi; "
        "printf 'CLOUD_INIT '; cloud-init --version"
    )
    try:
        result = ssh_capture(port, identity, command, timeout=90)
    except subprocess.TimeoutExpired as error:
        output = getattr(error, "stdout", None) or getattr(error, "output", None) or ""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        log.write_text(output, encoding="utf-8")
        raise TimeoutError(f"AL2 guest profile probe exceeded 90 seconds; see {log}") from error
    except subprocess.CalledProcessError as error:
        output = error.stdout or error.output or ""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        log.write_text(output, encoding="utf-8")
        raise RuntimeError(f"AL2 guest profile probe failed with status {error.returncode}; see {log}") from error
    log.write_text(result.stdout, encoding="utf-8")
    return result.stdout


def create_product_source(case):
    archive = case / "product-source.tar"
    excluded = {".git", "__pycache__", ".pytest_cache"}
    sources = sorted(
        path for path in PROJECT.rglob("*")
        if path.is_file() and not path.is_symlink()
        and not excluded.intersection(path.relative_to(PROJECT).parts)
    )
    if not sources:
        raise RuntimeError(f"the AL2 fixture found no source files under {PROJECT}")
    sums = []
    with tarfile.open(archive, "w", format=tarfile.PAX_FORMAT) as product:
        for source in sources:
            name = source.relative_to(PROJECT).as_posix()
            data = source.read_bytes()
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            product.add(source, arcname=name, recursive=False)
        manifest = "".join(sums).encode("ascii")
        info = tarfile.TarInfo("source.sha256")
        info.mode = 0o444
        info.size = len(manifest)
        product.addfile(info, io.BytesIO(manifest))
    (case / "product-source.sha256").write_bytes(manifest)
    return archive


def copy_to_guest(port, identity, source, destination, *, timeout=1800):
    try:
        run(
            "scp", "-P", str(port), "-i", identity, "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            source, f"repart-qual@127.0.0.1:{destination}", timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f"AL2 upload to {destination} timed out after {timeout} seconds") from error


def copy_from_guest(port, identity, source, destination, *, timeout=1800):
    try:
        run(
            "scp", "-P", str(port), "-i", identity, "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            f"repart-qual@127.0.0.1:{source}", destination, timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f"AL2 download from {source} timed out after {timeout} seconds") from error


def qemu_command(image, overlay, seed, recovery, donor, serial, port, machine_uuid):
    command = [
        QUALIFICATION.QEMU, "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2",
        "-m", "2048", "-uuid", machine_uuid, "-display", "none", "-monitor", "none",
        "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net",
        "-object", "rng-random,id=rng0,filename=/dev/urandom",
        "-device", "virtio-rng-pci,rng=rng0",
        "-chardev", f"file,id=serial,path={serial}", "-serial", "chardev:serial",
        "-drive", f"if=none,id=system,format=qcow2,cache=none,file={overlay}",
        "-device", f"virtio-blk-pci,drive=system,serial={SYSTEM_SERIAL}",
    ]
    if recovery is not None:
        command.extend([
            "-drive", f"if=none,id=recovery,format=raw,cache=none,file={recovery}",
            "-device", "qemu-xhci,id=repart-xhci",
            "-device", f"usb-storage,bus=repart-xhci.0,drive=recovery,serial={RECOVERY_SERIAL}",
        ])
    if donor is not None:
        command.extend([
            "-drive", f"if=none,id=donor,format=raw,cache=none,file={donor}",
            "-device", f"virtio-blk-pci,drive=donor,serial={DONOR_SERIAL}",
        ])
    if seed is not None:
        command.extend([
            "-drive", f"if=none,id=seed,format=raw,readonly=on,file={seed}",
            "-device", "ide-cd,drive=seed",
        ])
    return command


def wait_for_serial(path, marker, process, timeout, *, offset=0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited {process.returncode} before serial marker {marker!r}")
        data = path.read_bytes()[offset:]
        if marker.encode() in data:
            return path.stat().st_size
        time.sleep(0.2)
    tail = path.read_bytes()[-8192:].decode(errors="replace")
    raise TimeoutError(f"timed out waiting for serial marker {marker!r}; serial tail:\n{tail}")


def production_ready_command(transaction):
    if re.fullmatch(r"[a-f0-9]{32}", transaction) is None:
        raise ValueError("the production transaction ID is invalid")
    marker = f"/etc/repart/{transaction}/admitted.json"
    return (f"sudo -n test -s {shlex.quote(marker)} && "
            "sudo -n systemctl is-active --quiet sshd.service && echo READY")


def wait_for_returned_guest(port, identity, process, transaction, timeout):
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline and process.poll() is None:
        try:
            result = ssh_capture(
                port, identity, production_ready_command(transaction),
                timeout=min(8, max(1, deadline - time.monotonic())), check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            last = str(error)
        else:
            if result.returncode == 0 and result.stdout.strip().endswith("READY"):
                return
            last = result.stdout.strip()
        time.sleep(1)
    if process.poll() is not None:
        raise RuntimeError(f"QEMU exited {process.returncode} before AL2 returned to production: {last}")
    raise TimeoutError(f"AL2 did not return to SSH production after maintenance: {last}")


def observed_reboots(serial, kernel_release):
    boots = serial.read_bytes().count(b"Linux version " + kernel_release.encode())
    return max(0, boots - 1)


def verify_final_geometry(case, port, identity, plan, checkpoint):
    table_output = ssh_capture(
        port, identity, "sudo sfdisk --json /dev/vda", timeout=30,
    ).stdout
    (case / f"{checkpoint}-partition-table.json").write_text(table_output, encoding="utf-8")
    table = json.loads(table_output).get("partitiontable")
    expected = plan["after"]
    if (not isinstance(table, dict)
            or table.get("label") != expected["label"]
            or str(table.get("id", "")).lower() != expected["id"].lower()):
        raise RuntimeError(f"AL2 {checkpoint} GPT identity differs from the approved final layout")

    blocks = int(ssh_capture(
        port, identity, "sudo blockdev --getsz /dev/vda", timeout=30,
    ).stdout.strip())
    sector_size = int(ssh_capture(
        port, identity, "sudo blockdev --getss /dev/vda", timeout=30,
    ).stdout.strip())
    if blocks != expected["blocks"] or sector_size != expected["sector"]:
        raise RuntimeError(f"AL2 {checkpoint} disk geometry differs from the approved final layout")

    actual_partitions = {}
    for partition in table.get("partitions", []):
        match = re.fullmatch(r"/dev/vda([0-9]+)", str(partition.get("node", "")))
        if match is None:
            raise RuntimeError(f"AL2 {checkpoint} GPT contains an unexpected partition node")
        number = int(match.group(1))
        if number in actual_partitions:
            raise RuntimeError(f"AL2 {checkpoint} GPT contains duplicate partition {number}")
        actual_partitions[number] = partition

    expected_partitions = {partition["number"]: partition for partition in expected["partitions"]}
    if set(actual_partitions) != set(expected_partitions):
        raise RuntimeError(f"AL2 {checkpoint} partition numbers differ from the approved final layout")
    for number, approved in expected_partitions.items():
        observed = actual_partitions[number]
        if (int(observed.get("start", -1)) != approved["start"]
                or int(observed.get("size", -1)) != approved["size"]
                or str(observed.get("type", "")).lower() != approved["type"].lower()
                or str(observed.get("uuid", "")).lower() != approved["uuid"].lower()):
            raise RuntimeError(
                f"AL2 {checkpoint} partition {number} differs from the approved final layout"
            )


def parse_activation_digest(output, generation):
    digests = [line for line in output.splitlines() if line.startswith("approval SHA-256: ")]
    activations = [line for line in output.splitlines() if line.startswith("activation: ")]
    if len(digests) != 1 or len(activations) != 1:
        raise ValueError("the AL2 apply preparation did not print one approval and activation path")
    digest_match = re.fullmatch(r"approval SHA-256: ([a-f0-9]{64})", digests[0])
    activation_path = activations[0][len("activation: "):]
    if digest_match is None or Path(activation_path) != Path(generation):
        raise ValueError("the AL2 apply output does not identify the prepared activation generation")
    return digest_match.group(1)


def parse_transaction_status(output):
    lines = output.splitlines()
    if lines and lines[0] == "reparture: read transaction status":
        lines = lines[1:]
    if not lines or not lines[0].lstrip().startswith(("{", "[")):
        raise ValueError("Reparture status output has an unexpected diagnostic prefix")
    status = json.loads("\n".join(lines))
    if not isinstance(status, dict):
        raise ValueError("Reparture status output is not a JSON object")
    return status


def recipe_path(layout):
    names = {
        "normal": "amazon-linux-2-reconstruction.yaml",
        "shifted": "amazon-linux-2-shifted-reconstruction.yaml",
    }
    try:
        return FIXTURES / names[layout]
    except KeyError as error:
        raise ValueError(f"unknown AL2 layout {layout!r}") from error


def load_recipe(layout):
    import yaml

    recipe = yaml.safe_load(recipe_path(layout).read_text(encoding="utf-8"))
    if (recipe.get("boot", {}).get("write_qualification") != PROFILE
            or recipe.get("recovery", {}).get("uuid") != RECOVERY_UUID
            or recipe.get("donor", {}).get("uuid") != DONOR_UUID):
        raise ValueError("the selected AL2 layout does not match the signed BIOS, recovery, and donor profile")
    return recipe


def validate_native_image_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("native maintenance image manifest is not a JSON object")
    distribution = manifest.get("native_distribution")
    if (not isinstance(distribution, dict) or distribution.get("id") != "amzn"
            or distribution.get("version_id") != "2"):
        raise ValueError("native maintenance image was not built from Amazon Linux 2 packages")
    if manifest.get("kernel_release") != EXPECTED_KERNEL:
        raise ValueError("native maintenance image does not use the stock AL2 kernel release")
    kernel_packages = manifest.get("kernel_packages")
    if (not isinstance(kernel_packages, dict) or kernel_packages.get("source") != "installed"
            or kernel_packages.get("kernel_release") != EXPECTED_KERNEL
            or not isinstance(kernel_packages.get("packages"), list)
            or not kernel_packages["packages"]
            or not all(isinstance(package, str) and package for package in kernel_packages["packages"])):
        raise ValueError("native maintenance kernel lacks its installed AL2 RPM provenance")
    return {
        "distribution": distribution,
        "kernel_packages": kernel_packages,
        "userspace": manifest.get("userspace", {}),
    }


def prepare_script():
    script = r'''set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1
PYTHON=/usr/bin/python3.7
REPART=/usr/lib/repart
WORK=/root/repart-al2
SOURCE=$WORK/source
RECIPE=$WORK/recipe.yaml
EXPECTED_KERNEL=__EXPECTED_KERNEL__
DONOR=/dev/disk/by-id/virtio-repart-al2-donor
DONOR_UUID=__DONOR_UUID__
TARGET=/dev/disk/by-id/virtio-repart-al2-system
test "$(uname -r)" = "$EXPECTED_KERNEL"
test -b "$TARGET"
test -b "$DONOR"
test -s "$WORK/recipe.yaml"
test -s "$WORK/product-source.tar"
install -d -o root -g root -m 0700 "$WORK" "$SOURCE"
tar -xf "$WORK/product-source.tar" -C "$SOURCE"
cd "$SOURCE"
sha256sum -c source.sha256
if ! rpm -q rpm-build python3 cronie >/dev/null 2>&1; then
    yum install -y rpm-build python3 cronie
fi
test -x /usr/bin/rpmbuild
mkdir -m 0700 "$WORK/package-output"
bash "$SOURCE/packaging/build-package.sh" rpm "$WORK/package-output"
native_dist=$(rpm --eval '%{?dist}')
test "$native_dist" = ".amzn2"
shopt -s nullglob
packages=()
for candidate in "$WORK/package-output"/reparture-*.rpm; do
    if test "$(rpm -qp --qf '%{ARCH}' "$candidate")" = "x86_64" &&
       test "$(rpm -qp --qf '%{SOURCEPACKAGE}' "$candidate")" != "1"; then
        packages+=("$candidate")
    fi
done
test "${#packages[@]}" -eq 1
package=${packages[0]}
package_file=${package##*/}
package_name=$(rpm -qp --qf '%{NAME}' "$package")
package_arch=$(rpm -qp --qf '%{ARCH}' "$package")
package_expected_filename=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$package")
test "$package_name" = "reparture"
test "$package_arch" = "x86_64"
test "$package_file" = "$package_expected_filename"
package_nevra=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$package")
package_sha256=$(sha256sum "$package" | awk '{print $1}')
rpm -qp --requires "$package" | sort > "$WORK/package-requires.txt"
yum localinstall -y "$package"
installed_nevra=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' reparture)
installed_arch=$(rpm -q --qf '%{ARCH}' reparture)
test "$installed_nevra" = "$package_nevra"
test "$installed_arch" = "$package_arch"
test "$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' /usr/bin/reparture)" = "$package_nevra"
test "$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' /usr/lib/repart/native_image.py)" = "$package_nevra"
test -x "$PYTHON"
test -x /usr/bin/readelf
"$PYTHON" -c 'import yaml; assert yaml.__version__'
restorecon -RF "$REPART" /usr/bin/reparture /usr/share/reparture
test "$(/usr/bin/reparture version)" = "$(cat "$SOURCE/packaging/VERSION")"
{
    printf 'native_dist=%s\npackage_nevra=%s\npackage_arch=%s\npackage_sha256=%s\n' \
        "$native_dist" "$package_nevra" "$package_arch" "$package_sha256"
    printf 'package_file=%s\ninstalled_nevra=%s\n' "$package_file" "$installed_nevra"
    printf 'cli_owner=%s\n' "$(rpm -qf /usr/bin/reparture)"
    printf 'builder=%s\n' "$(rpm -q rpm-build)"
    printf 'build_requirements:\n'
    cat "$WORK/package-requires.txt"
    printf 'installed_product_runtime:\n'
    rpm -q python3 python3-PyYAML binutils e2fsprogs xfsprogs xfsdump systemd
} > "$WORK/package-receipt.txt"
command -v mkfs.ext4 >/dev/null
mkfs.ext4 -F -U "$DONOR_UUID" "$DONOR"
test "$(blkid -s UUID -o value "$DONOR")" = "$DONOR_UUID"
udevadm settle
install -d -o root -g root -m 0700 "$WORK"
install -Dm0600 "$WORK/recipe.yaml" /etc/repart/recipe.yaml

cat > /usr/local/sbin/repart-al2-workload <<'PY'
#!/usr/bin/python3
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

root = Path("/var/tmp/repart-al2-workload")
manifest = Path("/root/repart-al2/workload-manifest.json")

def payload(index):
    return (f"AL2 durable record {index:05d}\n" + hashlib.sha256(str(index).encode()).hexdigest() + "\n").encode()

if sys.argv[1] == "seed":
    files = {}
    for index in range(1024):
        path = root / f"{index // 64:03d}" / f"{index:05d}.dat"
        path.parent.mkdir(parents=True, exist_ok=True)
        data = payload(index)
        path.write_bytes(data)
        os.chmod(path, 0o640)
        files[str(path.relative_to(root))] = hashlib.sha256(data).hexdigest()
    original = root / "000" / "00000.dat"
    os.link(original, root / "hardlink.dat")
    (root / "symlink.dat").symlink_to("000/00000.dat")
    sparse = root / "sparse.dat"
    with sparse.open("wb") as stream:
        stream.truncate(64 * 1024 * 1024)
        stream.seek(0)
        stream.write(b"AL2-SPARSE-START\n")
        stream.seek(64 * 1024 * 1024 - 4096)
        stream.write(b"AL2-SPARSE-END\n")
        stream.flush()
        os.fsync(stream.fileno())
    manifest.write_text(json.dumps({"files": files, "sparse_bytes": sparse.stat().st_size},
                                   sort_keys=True) + "\n")
    print(f"seeded {len(files)} checksummed files and a sparse XFS file")
elif sys.argv[1] == "tick":
    writer = sys.argv[2] if len(sys.argv) > 2 else "timer"
    if writer not in {"timer", "cron"}:
        raise SystemExit("writer must be timer or cron")
    path = root / "activity.log"
    with path.open("ab") as stream:
        stream.write(f"{time.time_ns()} durable {writer} write\n".encode())
        stream.flush()
        os.fsync(stream.fileno())
elif sys.argv[1] == "verify":
    approved = json.loads(manifest.read_text())
    for relative, expected in approved["files"].items():
        data = (root / relative).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise SystemExit(f"content mismatch: {relative}")
    if (root / "hardlink.dat").stat().st_ino != (root / "000/00000.dat").stat().st_ino:
        raise SystemExit("hard-link identity changed")
    if os.readlink(root / "symlink.dat") != "000/00000.dat":
        raise SystemExit("symbolic link changed")
    sparse = root / "sparse.dat"
    if sparse.stat().st_size != approved["sparse_bytes"] or sparse.stat().st_blocks * 512 >= sparse.stat().st_size:
        raise SystemExit("sparse-file extent layout was not preserved")
    activity = (root / "activity.log").read_text().splitlines()
    if not activity:
        raise SystemExit("the scheduled production workload did not resume")
    transaction = sys.argv[2] if len(sys.argv) > 2 else None
    if transaction is not None:
        if not re.fullmatch(r"[a-f0-9]{32}", transaction):
            raise SystemExit("the expected workload transaction ID is invalid")
        admission = json.loads(Path("/etc/repart", transaction, "admitted.json").read_text())
        if admission.get("transaction") != transaction or admission.get("layout") != "restored":
            raise SystemExit("production has not admitted the expected restored generation")
    else:
        admissions = [json.loads(path.read_text()) for path in Path("/etc/repart").glob("*/admitted.json")]
        restored = [record for record in admissions if record.get("layout") == "restored"]
        if len(restored) != 1:
            raise SystemExit("select the restored transaction ID for workload verification")
        admission = restored[0]
    admitted_at = admission["admitted_at"]
    post_admission = [line for line in activity
                      if int(line.split()[0]) // 1_000_000_000 > admitted_at]
    if not any(line.endswith("durable timer write") for line in post_admission):
        raise SystemExit("the systemd timer did not write after production admission")
    if not any(line.endswith("durable cron write") for line in post_admission):
        raise SystemExit("the cron workload did not write after production admission")
    print(json.dumps({"checksummed_files": len(approved["files"]),
                      "activity_writes": len(activity), "post_admission_timer_and_cron": True,
                      "sparse_bytes": sparse.stat().st_size},
                     sort_keys=True))
else:
    raise SystemExit("usage: repart-al2-workload seed|tick|verify")
PY
chmod 0755 /usr/local/sbin/repart-al2-workload
restorecon -v /usr/local/sbin/repart-al2-workload
cat > /etc/cron.d/repart-al2-writer <<'CRON'
* * * * * root /usr/local/sbin/repart-al2-workload tick cron
CRON
chmod 0644 /etc/cron.d/repart-al2-writer
restorecon -v /etc/cron.d/repart-al2-writer
cat > /etc/systemd/system/repart-al2-writer.service <<'UNIT'
[Unit]
Description=AL2 durable reconstruction fixture writer
After=local-fs.target
RequiresMountsFor=/var/tmp/repart-al2-workload

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/repart-al2-workload tick timer
UNIT
cat > /etc/systemd/system/repart-al2-writer.timer <<'UNIT'
[Unit]
Description=Repeat the AL2 durable reconstruction fixture write

[Timer]
OnBootSec=10s
OnUnitActiveSec=15s
Persistent=true
Unit=repart-al2-writer.service

[Install]
WantedBy=timers.target
UNIT
restorecon -v /etc/systemd/system/repart-al2-writer.service /etc/systemd/system/repart-al2-writer.timer
systemctl daemon-reload
systemctl enable --now crond.service
/usr/local/sbin/repart-al2-workload seed
systemctl start repart-al2-writer.service
systemctl enable --now repart-al2-writer.timer
sleep 25
systemctl is-active crond.service
systemctl is-active repart-al2-writer.timer
test -s /var/tmp/repart-al2-workload/activity.log

mkdir -m 0700 -p /etc/repart/bios-qualifications
test ! -e /etc/repart/bios-qualifications/__PROFILE__.json
test ! -e /etc/repart/bios-qualification-ca.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /run/repart-al2-bios-qualification.key
openssl pkey -in /run/repart-al2-bios-qualification.key -pubout \
    -out /etc/repart/bios-qualification-ca.pem
chmod 0644 /etc/repart/bios-qualification-ca.pem
/usr/bin/reparture bios-platform observe "$TARGET" > /run/repart-al2-bios-fingerprint.json
python3.7 - /run/repart-al2-bios-fingerprint.json \
    /etc/repart/bios-qualifications/__PROFILE__.json <<'PY'
import hashlib
import json
from pathlib import Path
import sys

fingerprint_path, profile_path = map(Path, sys.argv[1:])
summary = ("Disposable QEMU/KVM virtio disk profile. The write and flush qualification is emulator-only; "
           "it does not qualify physical storage hardware.")
profile = {
    "version": 1,
    "id": "__PROFILE__",
    "scope": "emulator",
    "fingerprint": json.loads(fingerprint_path.read_bytes()),
    "write_contract": {"atomic_power_loss_bytes": 512, "flush_durable": True},
    "evidence": {"sha256": hashlib.sha256(summary.encode()).hexdigest(), "summary": summary},
}
profile_path.write_bytes((json.dumps(profile, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False) + "\n").encode())
PY
openssl dgst -sha256 -sign /run/repart-al2-bios-qualification.key \
    -out /run/repart-al2-bios-qualification.raw \
    /etc/repart/bios-qualifications/__PROFILE__.json
base64 -w0 /run/repart-al2-bios-qualification.raw \
    > /etc/repart/bios-qualifications/__PROFILE__.sig
chmod 0600 /etc/repart/bios-qualifications/__PROFILE__.sig
rm -f /run/repart-al2-bios-qualification.key /run/repart-al2-bios-qualification.raw \
    /run/repart-al2-bios-fingerprint.json

/usr/bin/reparture apply "$RECIPE" --prepared-dir "$WORK/prepared"
"$PYTHON" - "$WORK/prepared/plan.json" "$WORK/prepared/PREPARATION.json" \
    "$WORK/prepared/activation/image.json" "$WORK/prepared/activation/activation.json" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

plan_path, receipt_path, image_path, activation_path = map(Path, sys.argv[1:])
plan = json.loads(plan_path.read_text())
receipt = json.loads(receipt_path.read_text())
image_bytes = image_path.read_bytes()
image = json.loads(image_bytes)
activation_bytes = activation_path.read_bytes()
activation = json.loads(activation_bytes)
assert receipt["state"] == "ready"
assert receipt["transaction"] == plan["transaction"]
assert receipt["plan_sha256"] == hashlib.sha256(plan_path.read_bytes()).hexdigest()
assert receipt["activation_sha256"] == hashlib.sha256(activation_bytes).hexdigest()
assert activation["plan"]["file"] == "plan.json"
assert activation["files"]["image.json"] == {
    "bytes": len(image_bytes), "sha256": hashlib.sha256(image_bytes).hexdigest(),
}
assert plan["production_distribution"]["id"] == "amzn"
assert plan["production_distribution"]["version_id"] == "2"
assert plan["production_distribution"]["running_kernel"].startswith("4.14.181-")
qualification = plan["boot"]["write_qualification"]["profile"]
assert qualification["id"] == "__PROFILE__"
assert qualification["scope"] == "emulator"
assert qualification["fingerprint"]["platform"]["hypervisor"] == "kvm"
assert plan["security"]["root_growth_guard"]["type"] == "xfs"
assert {"crond.service", "repart-al2-writer.service", "repart-al2-writer.timer"} <= \
       set(plan["production"]["units"])
assert image["native_distribution"]["id"] == "amzn"
assert image["native_distribution"]["version_id"] == "2"
assert image["kernel_packages"]["source"] == "installed"
PY

activation_digest=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["activation_sha256"])' "$WORK/prepared/PREPARATION.json")
transaction=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$WORK/prepared/plan.json")
native_kernel=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel_release"])' "$WORK/prepared/activation/image.json")
printf 'REPART_ACTIVATION_SHA256=%s\n' "$activation_digest"
printf 'REPART_TRANSACTION=%s\n' "$transaction"
printf 'REPART_NATIVE_KERNEL=%s\n' "$native_kernel"
printf 'REPARTURE_VERSION=%s\n' "$(/usr/bin/reparture version)"
printf 'REPARTURE_RPM_DIST=%s\n' "$native_dist"
printf 'REPARTURE_RPM_NEVRA=%s\n' "$package_nevra"
printf 'REPARTURE_RPM_ARCH=%s\n' "$package_arch"
printf 'REPARTURE_RPM_SHA256=%s\n' "$package_sha256"
printf 'REPARTURE_RPM_FILE=%s\n' "$package_file"
'''
    return (script.replace("__DONOR_UUID__", DONOR_UUID)
            .replace("__PROFILE__", PROFILE)
            .replace("__EXPECTED_KERNEL__", EXPECTED_KERNEL))


def create_case(path, layout):
    root = LAB.resolve(strict=True)
    case = path.resolve(strict=False)
    if not case.is_relative_to(root):
        raise ValueError(f"the AL2 reconstruction case must be inside {root}")
    if case.exists() or case.is_symlink():
        raise FileExistsError(f"refusing to reuse an existing AL2 case directory: {case}")
    image, source_digest = QUALIFICATION.verify_image(IMAGE)
    recipe = recipe_path(layout)
    if not recipe.is_file():
        raise FileNotFoundError(recipe)
    case.mkdir(mode=0o700, parents=True)
    overlay = case / OVERLAY_NAME
    recovery = case / RECOVERY_NAME
    donor = case / DONOR_NAME
    seed = case / "seed.iso"
    identity = case / "identity"
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, overlay)
    run("truncate", "-s", f"{RECOVERY_MIB}M", recovery)
    run("mkfs.fat", "-F", "32", "-i", RECOVERY_ID, "-n", "REPART", recovery)
    run("truncate", "-s", f"{DONOR_GIB}G", donor)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity)
    seed = QUALIFICATION.create_seed(case, identity)
    source_archive = create_product_source(case)
    (case / "recipe.yaml").write_bytes(recipe.read_bytes())
    (case / "source-image.sha256").write_text(source_digest + "\n", encoding="ascii")
    case.chmod(0o700)
    return {
        "case": case, "image": image, "source_digest": source_digest, "overlay": overlay,
        "recovery": recovery, "donor": donor, "seed": seed, "identity": identity,
        "source_archive": source_archive, "recipe": case / "recipe.yaml",
    }


def write_stage_record(artifacts, layout, state):
    case = artifacts["case"]
    files = {}
    for path in sorted(case.iterdir()):
        if path.name == "stage.json" or not path.is_file() or path.is_symlink():
            continue
        info = path.stat()
        files[path.name] = {
            "bytes": info.st_size,
            "allocated_bytes": info.st_blocks * 512,
        }
    allocated = sum(item["allocated_bytes"] for item in files.values())
    if state == "staged" and allocated > STAGING_ALLOCATED_LIMIT:
        raise RuntimeError(
            f"AL2 staged case allocated {allocated} bytes, above the {STAGING_ALLOCATED_LIMIT}-byte media cap"
        )
    record = {
        "version": 1,
        "state": state,
        "layout": layout,
        "source_image": str(artifacts["image"]),
        "source_image_sha256": artifacts["source_digest"],
        "recipe_sha256": hashlib.sha256(artifacts["recipe"].read_bytes()).hexdigest(),
        "product_source_sha256": hashlib.sha256(artifacts["source_archive"].read_bytes()).hexdigest(),
        "files": files,
        "apparent_bytes": sum(item["bytes"] for item in files.values()),
        "allocated_bytes": allocated,
    }
    (case / "stage.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
    return record


def load_staged_case(path, layout):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("refusing to resume a symlinked AL2 case")
    root = LAB.resolve(strict=True)
    case = path.resolve(strict=True)
    if not case.is_relative_to(root) or not case.is_dir():
        raise ValueError(f"the staged AL2 case must be a directory inside {root}")
    record_path = case / "stage.json"
    if not record_path.is_file():
        raise FileNotFoundError(f"the AL2 case has no stage receipt: {record_path}")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("version") != 1 or record.get("state") != "staged" or record.get("layout") != layout:
        raise ValueError("the AL2 stage receipt is not ready for this layout")
    image, source_digest = QUALIFICATION.verify_image(IMAGE)
    if record.get("source_image") != str(image) or record.get("source_image_sha256") != source_digest:
        raise ValueError("the signed AL2 source image differs from the staged case receipt")
    recipe = recipe_path(layout)
    if not recipe.is_file() or hashlib.sha256(recipe.read_bytes()).hexdigest() != record.get("recipe_sha256"):
        raise ValueError("the approved AL2 recipe changed after media staging")
    product_source = case / "product-source.tar"
    if (not product_source.is_file()
            or hashlib.sha256(product_source.read_bytes()).hexdigest() != record.get("product_source_sha256")):
        raise ValueError("the staged product source differs from its receipt")
    if (case / "recipe.yaml").read_bytes() != recipe.read_bytes():
        raise ValueError("the staged AL2 recipe differs from the selected fixture")
    source_digest_path = case / "source-image.sha256"
    if source_digest_path.read_text(encoding="ascii").strip() != source_digest:
        raise ValueError("the staged source-image digest differs from the signed image")

    expected_names = set(record.get("files", {}))
    actual_names = {item.name for item in case.iterdir()
                    if item.name != "stage.json" and item.is_file() and not item.is_symlink()}
    if actual_names != expected_names or not actual_names:
        raise ValueError("the staged AL2 case files differ from the stage receipt")
    for name, expected in record["files"].items():
        if Path(name).name != name:
            raise ValueError("the AL2 stage receipt contains an unsafe file name")
        info = (case / name).stat()
        if (info.st_size != expected.get("bytes")
                or info.st_blocks * 512 != expected.get("allocated_bytes")):
            raise ValueError(f"staged AL2 media changed after preparation: {name}")
    if int(record.get("allocated_bytes", -1)) > STAGING_ALLOCATED_LIMIT:
        raise ValueError("the staged AL2 media exceeds the approved staging cap")
    if any((case / name).exists() for name in ("qemu-command.json", "qemu.log", "result.json")) \
            or list(case.glob("boot-*.serial.log")):
        raise ValueError("the AL2 case already launched QEMU; use a fresh case to preserve its evidence")

    overlay = case / OVERLAY_NAME
    recovery = case / RECOVERY_NAME
    donor = case / DONOR_NAME
    seed = case / "seed.iso"
    identity = case / "identity"
    for required in (overlay, recovery, donor, seed, identity, identity.with_suffix(".pub")):
        if not required.is_file():
            raise FileNotFoundError(f"staged AL2 media is missing {required.name}")
    if recovery.stat().st_size != RECOVERY_MIB * 1024 * 1024:
        raise ValueError("staged AL2 recovery media has the wrong size")
    if donor.stat().st_size != DONOR_GIB * 1024 * 1024 * 1024:
        raise ValueError("staged AL2 donor media has the wrong size")
    volume_id = run("blkid", "-p", "-s", "UUID", "-o", "value", recovery,
                    stdout=subprocess.PIPE, text=True).stdout.strip()
    if volume_id.upper() != RECOVERY_UUID:
        raise ValueError("staged AL2 recovery media has the wrong FAT volume ID")
    chain = json.loads(run(
        "qemu-img", "info", "--backing-chain", "--output=json", overlay,
        stdout=subprocess.PIPE, text=True,
    ).stdout)
    if (not isinstance(chain, list) or not chain
            or Path(chain[-1]["filename"]).resolve() != image
            or any(not Path(item["filename"]).resolve().is_relative_to(root) for item in chain)):
        raise ValueError("the staged AL2 QCOW2 overlay is not backed by the verified source")
    if subprocess.run(["fuser", "-s", overlay], check=False).returncode == 0:
        raise RuntimeError("another process still has the staged AL2 overlay open")
    return {
        "case": case, "image": image, "source_digest": source_digest, "overlay": overlay,
        "recovery": recovery, "donor": donor, "seed": seed, "identity": identity,
        "source_archive": product_source, "recipe": case / "recipe.yaml",
    }


def run_case(case_path, layout, timeout, *, stage_only=False, run_staged=False):
    if stage_only and run_staged:
        raise ValueError("--stage-only and --run-staged-case cannot be combined")
    artifacts = (load_staged_case(case_path, layout) if run_staged
                 else create_case(case_path, layout))
    stage_record = write_stage_record(artifacts, layout, "staged")
    if stage_only:
        print(json.dumps(stage_record, indent=2, sort_keys=True), flush=True)
        return stage_record
    write_stage_record(artifacts, layout, "running")
    case, image, overlay = artifacts["case"], artifacts["image"], artifacts["overlay"]
    recovery, donor, seed = artifacts["recovery"], artifacts["donor"], artifacts["seed"]
    identity, source_archive = artifacts["identity"], artifacts["source_archive"]
    port = QUALIFICATION.available_port()
    serial = case / "serial.log"
    qemu_log = case / "qemu.log"
    machine_uuid = str(uuid.uuid4())
    command = qemu_command(image, overlay, seed, recovery, donor, serial, port, machine_uuid)
    (case / "qemu-command.json").write_text(json.dumps(command, indent=2) + "\n", encoding="utf-8")
    with qemu_log.open("wb") as output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT)
    detached_process = None
    try:
        QUALIFICATION.wait_for_guest(port, identity, process, timeout)
        observed = capture_guest_profile(case, port, identity)
        if ("RELEASE amzn 2" not in observed or EXPECTED_KERNEL not in observed
                or "systemd 219" not in observed or "BOOT /dev/vda1 xfs" not in observed
                or "EFI absent" not in observed):
            raise RuntimeError(f"the AL2 source did not boot its qualified stock profile:\n{observed}")

        copy_to_guest(port, identity, source_archive, "/tmp/repart-al2-product.tar")
        copy_to_guest(port, identity, artifacts["recipe"], "/tmp/repart-al2-recipe.yaml")
        ssh_script(case, port, identity, "prepare", r'''set -Eeuo pipefail
install -d -m 0700 /root/repart-al2
install -m 0600 /tmp/repart-al2-product.tar /root/repart-al2/product-source.tar
install -m 0600 /tmp/repart-al2-recipe.yaml /root/repart-al2/recipe.yaml
''', timeout=60)
        prepare_log = ssh_script(case, port, identity, "native-build", prepare_script(), timeout=timeout)
        prepare_output = prepare_log.read_text(errors="replace")
        activation_digest = parse_activation_digest(
            prepare_output, "/root/repart-al2/prepared/activation",
        )
        activation_match = re.search(r"^REPART_ACTIVATION_SHA256=([a-f0-9]{64})$",
                                     prepare_output, re.MULTILINE)
        transaction_match = re.search(r"^REPART_TRANSACTION=([a-f0-9]{32})$",
                                      prepare_output, re.MULTILINE)
        kernel_match = re.search(r"^REPART_NATIVE_KERNEL=(\S+)$", prepare_output, re.MULTILINE)
        cli_version_match = re.search(r"^REPARTURE_VERSION=(\S+)$", prepare_output, re.MULTILINE)
        rpm_dist_match = re.search(r"^REPARTURE_RPM_DIST=(\S+)$", prepare_output, re.MULTILINE)
        rpm_nevra_match = re.search(r"^REPARTURE_RPM_NEVRA=(\S+)$", prepare_output, re.MULTILINE)
        rpm_arch_match = re.search(r"^REPARTURE_RPM_ARCH=(\S+)$", prepare_output, re.MULTILINE)
        rpm_hash_match = re.search(r"^REPARTURE_RPM_SHA256=([a-f0-9]{64})$", prepare_output, re.MULTILINE)
        rpm_file_match = re.search(r"^REPARTURE_RPM_FILE=(\S+)$", prepare_output, re.MULTILINE)
        if not all((activation_match, transaction_match, kernel_match, cli_version_match,
                    rpm_dist_match, rpm_nevra_match, rpm_arch_match, rpm_hash_match, rpm_file_match)):
            raise RuntimeError(f"AL2 preparation omitted its plan or native activation receipt; see {prepare_log}")
        expected_cli_version = (PROJECT / "packaging" / "VERSION").read_text(encoding="ascii").strip()
        if cli_version_match[1] != expected_cli_version:
            raise RuntimeError(f"the staged Reparture CLI version is {cli_version_match[1]}, "
                               f"expected {expected_cli_version}")
        rpm_filename, rpm_nevra = rpm_file_match[1], rpm_nevra_match[1]
        if (rpm_dist_match[1] != ".amzn2"
                or rpm_arch_match[1] != "x86_64"
                or Path(rpm_filename).name != rpm_filename):
            raise RuntimeError("AL2 did not build the expected x86_64 Reparture RPM")
        rpm_path = case / rpm_filename
        copy_from_guest(port, identity,
                        f"/root/repart-al2/package-output/{rpm_filename}", rpm_path)
        actual_rpm_hash = hashlib.sha256(rpm_path.read_bytes()).hexdigest()
        if actual_rpm_hash != rpm_hash_match[1]:
            raise RuntimeError("the copied AL2 Reparture RPM differs from its build receipt")
        actual_nevra = run(
            "rpm", "-qp", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", rpm_path,
            stdout=subprocess.PIPE, text=True,
        ).stdout.strip()
        actual_arch = run("rpm", "-qp", "--qf", "%{ARCH}", rpm_path,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
        actual_filename = run(
            "rpm", "-qp", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm", rpm_path,
            stdout=subprocess.PIPE, text=True,
        ).stdout.strip()
        if (actual_nevra != rpm_nevra or actual_arch != rpm_arch_match[1]
                or actual_filename != rpm_filename):
            raise RuntimeError("the saved RPM identity differs from its package-manager metadata")
        package_receipt = ssh_capture(
            port, identity, "sudo cat /root/repart-al2/package-receipt.txt", timeout=30,
        ).stdout
        receipt_values = dict(line.split("=", 1) for line in package_receipt.splitlines() if "=" in line)
        if (receipt_values.get("native_dist") != rpm_dist_match[1]
                or receipt_values.get("package_nevra") != rpm_nevra
                or receipt_values.get("package_arch") != rpm_arch_match[1]
                or receipt_values.get("package_sha256") != actual_rpm_hash
                or receipt_values.get("installed_nevra") != rpm_nevra):
            raise RuntimeError("the installed AL2 RPM receipt does not match the saved package")
        (case / "package-receipt.txt").write_text(package_receipt, encoding="utf-8")
        if activation_digest != activation_match[1]:
            raise RuntimeError("the apply approval digest does not match the prepared receipt")
        transaction, maintenance_kernel = transaction_match[1], kernel_match[1]
        if maintenance_kernel != EXPECTED_KERNEL:
            raise RuntimeError(f"the maintenance base selected {maintenance_kernel}, expected {EXPECTED_KERNEL}")
        prepared_dir = "/root/repart-al2/prepared"
        plan_json = ssh_capture(
            port, identity, f"sudo cat {prepared_dir}/plan.json", timeout=30,
        ).stdout
        plan = json.loads(plan_json)
        (case / "plan.json").write_text(plan_json, encoding="utf-8")
        preparation_json = ssh_capture(
            port, identity, f"sudo cat {prepared_dir}/PREPARATION.json", timeout=30,
        ).stdout
        preparation_receipt = json.loads(preparation_json)
        activation_manifest_json = ssh_capture(
            port, identity, f"sudo cat {prepared_dir}/activation/activation.json", timeout=30,
        ).stdout
        activation_manifest = json.loads(activation_manifest_json)
        if (preparation_receipt.get("state") != "ready"
                or preparation_receipt.get("transaction") != transaction
                or preparation_receipt.get("recipe_sha256")
                != hashlib.sha256(artifacts["recipe"].read_bytes()).hexdigest()
                or preparation_receipt.get("plan_sha256")
                != hashlib.sha256(plan_json.encode("utf-8")).hexdigest()
                or preparation_receipt.get("activation_sha256") != activation_digest
                or hashlib.sha256(activation_manifest_json.encode("utf-8")).hexdigest()
                != activation_digest):
            raise RuntimeError("the prepared AL2 receipt, recipe, plan, and activation digest do not agree")
        (case / "prepared-receipt.json").write_text(preparation_json, encoding="utf-8")
        (case / "activation-manifest.json").write_text(activation_manifest_json, encoding="utf-8")
        (case / "activation.sha256").write_text(activation_digest + "\n", encoding="ascii")
        base_manifest = ssh_capture(
            port, identity, f"sudo cat {prepared_dir}/activation/image.json", timeout=30,
        ).stdout
        native_image = json.loads(base_manifest)
        native_receipt = validate_native_image_manifest(native_image)
        image_manifest_record = activation_manifest.get("files", {}).get("image.json")
        image_manifest_bytes = base_manifest.encode("utf-8")
        if image_manifest_record != {
                "bytes": len(image_manifest_bytes),
                "sha256": hashlib.sha256(image_manifest_bytes).hexdigest(),
        }:
            raise RuntimeError("the activation manifest does not bind the native image provenance file")
        (case / "native-image.json").write_text(base_manifest, encoding="utf-8")
        (case / "reparture-version.txt").write_text(cli_version_match[1] + "\n", encoding="ascii")
        if plan["production_distribution"].get("id") != "amzn" or \
                plan["production_distribution"].get("running_kernel") != EXPECTED_KERNEL:
            raise RuntimeError("the compiled transaction is not bound to the live Amazon Linux 2 kernel")
        if plan.get("security", {}).get("root_growth_guard") is None:
            raise RuntimeError("the shifted AL2 root plan lacks the cloud-init geometry guard")

        activation_start = serial.stat().st_size
        install_result = ssh_capture(
            port, identity,
            "sudo systemd-run --quiet --no-block --unit=repart-al2-install "
            "--property=StandardOutput=journal+console --property=StandardError=journal+console "
            f"/usr/bin/reparture apply /root/repart-al2/recipe.yaml --prepared-dir {prepared_dir} "
            f"--approve {activation_digest} --reboot",
            timeout=45, check=False,
        )
        (case / "install-activation.log").write_text(install_result.stdout, encoding="utf-8")
        if install_result.returncode:
            raise RuntimeError("systemd did not accept the AL2 reconstruction activation; "
                               f"see {case / 'install-activation.log'}")
        wait_for_serial(
            serial, "reparture: published local recovery assets at ", process, min(timeout, 300),
            offset=activation_start,
        )
        wait_for_serial(serial, "repart: maintenance kernel", process, timeout, offset=activation_start)
        wait_for_serial(serial, "repart: restored (1/1 filesystems durable)", process, timeout,
                        offset=activation_start)
        wait_for_returned_guest(port, identity, process, transaction, timeout)
        ssh_command(case, port, identity, "post-admission-workload-wait", "sleep 70", timeout=90)

        workload_verification_command = (
            f"sudo /usr/bin/python3.7 /usr/local/sbin/repart-al2-workload verify {transaction} && "
            "sudo systemctl is-active crond.service && "
            "sudo systemctl is-active repart-al2-writer.timer && "
            "test \"$(findmnt -n -o SOURCE,FSTYPE --target /)\" = '/dev/vda1 xfs' && "
            "test -s /etc/growroot-disabled && "
            "test \"$(uname -r)\" = " + shlex.quote(EXPECTED_KERNEL)
        )
        verify = ssh_capture(
            port, identity,
            production_ready_command(transaction) + " && " +
            "sudo systemctl is-active repart-admission-" + transaction + ".service && " +
            workload_verification_command,
            timeout=90,
        ).stdout
        (case / "production-verification.log").write_text(verify, encoding="utf-8")
        restored_profile = capture_guest_profile(
            case, port, identity, log_name="restored-guest-profile.log",
        )
        if ("RELEASE amzn 2" not in restored_profile
                or EXPECTED_KERNEL not in restored_profile
                or "ROOT /dev/vda1 xfs" not in restored_profile
                or "EFI absent" not in restored_profile):
            raise RuntimeError(f"the reconstructed AL2 production profile is unexpected:\n{restored_profile}")
        status_output = ssh_capture(
            port, identity,
            f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
            timeout=45,
        ).stdout
        status = parse_transaction_status(status_output)
        (case / "transaction-status.json").write_text(
            json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
        if status.get("phase") != "complete" or status.get("transaction") != transaction:
            raise RuntimeError(f"AL2 did not commit the restored production generation:\n{verify}")
        planned_reboots = observed_reboots(serial, EXPECTED_KERNEL)
        if planned_reboots != 2:
            raise RuntimeError(f"expected two planned QEMU reboots, observed {planned_reboots}")
        for remote, local in (
            ("/etc/repart/bios-qualifications/qemu-bios-test.json", "bios-qualification.json"),
            ("/etc/repart/bios-qualifications/qemu-bios-test.sig", "bios-qualification.sig"),
            ("/etc/repart/bios-qualification-ca.pem", "bios-qualification-ca.pem"),
        ):
            data = ssh_capture(port, identity, f"sudo cat {remote}", timeout=30).stdout
            (case / local).write_text(data, encoding="utf-8")
        admitted_path = f"/etc/repart/{transaction}/admitted.json"
        admitted_receipt_before = ssh_capture(
            port, identity, f"sudo cat {admitted_path}", timeout=30,
        ).stdout
        if not admitted_receipt_before.strip():
            raise RuntimeError("the admitted production generation has an empty terminal receipt")
        (case / "admitted-receipt.json").write_text(admitted_receipt_before, encoding="utf-8")
        boot_id_before = ssh_capture(
            port, identity, "cat /proc/sys/kernel/random/boot_id", timeout=30,
        ).stdout.strip()
        uuid.UUID(boot_id_before)
        ordinary_reboot_offset = serial.stat().st_size
        ssh_command(
            case, port, identity, "ordinary-reboot-request",
            "sudo systemd-run --quiet --no-block --unit=repart-al2-validation-reboot "
            "/usr/bin/systemctl reboot",
            timeout=45, check=False,
        )
        wait_for_serial(
            serial, "Linux version " + EXPECTED_KERNEL, process, timeout,
            offset=ordinary_reboot_offset,
        )
        QUALIFICATION.wait_for_guest(port, identity, process, timeout)
        ssh_command(case, port, identity, "ordinary-reboot-workload-wait", "sleep 20", timeout=45)
        ordinary_profile = capture_guest_profile(
            case, port, identity, log_name="ordinary-reboot-guest-profile.log",
        )
        if ("RELEASE amzn 2" not in ordinary_profile
                or EXPECTED_KERNEL not in ordinary_profile
                or "ROOT /dev/vda1 xfs" not in ordinary_profile
                or "EFI absent" not in ordinary_profile):
            raise RuntimeError(f"ordinary reboot did not return to the approved AL2 target:\n{ordinary_profile}")
        boot_id_after = ssh_capture(
            port, identity, "cat /proc/sys/kernel/random/boot_id", timeout=30,
        ).stdout.strip()
        uuid.UUID(boot_id_after)
        if boot_id_after == boot_id_before:
            raise RuntimeError("ordinary reboot did not start a new production boot")
        admitted_receipt_after = ssh_capture(
            port, identity, f"sudo cat {admitted_path}", timeout=30,
        ).stdout
        if admitted_receipt_after != admitted_receipt_before:
            raise RuntimeError("the terminal production admission receipt changed after ordinary reboot")
        (case / "ordinary-reboot-admitted-receipt.json").write_text(
            admitted_receipt_after, encoding="utf-8",
        )
        ordinary_reboot_verification = ssh_capture(
            port, identity,
            production_ready_command(transaction) + " && " +
            workload_verification_command,
            timeout=90,
        ).stdout
        (case / "ordinary-reboot-verification.log").write_text(
            ordinary_reboot_verification, encoding="utf-8",
        )
        verify_final_geometry(case, port, identity, plan, "ordinary-reboot")
        ordinary_status_output = ssh_capture(
            port, identity,
            f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
            timeout=45,
        ).stdout
        ordinary_status = parse_transaction_status(ordinary_status_output)
        if (ordinary_status.get("phase") != "complete"
                or ordinary_status.get("transaction") != transaction):
            raise RuntimeError("ordinary reboot changed the terminal transaction state")
        (case / "ordinary-reboot-transaction-status.json").write_text(
            json.dumps(ordinary_status, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
        first_vm_reboots = observed_reboots(serial, EXPECTED_KERNEL)
        if first_vm_reboots != planned_reboots + 1:
            raise RuntimeError(
                f"expected one validation reboot after two planned reboots, observed {first_vm_reboots}"
            )
        ssh_command(case, port, identity, "cleanup",
                    f"sudo /usr/bin/reparture cleanup {prepared_dir}/plan.json --confirm-healthy",
                    timeout=120)
        cleanup_receipt_json = ssh_capture(
            port, identity, f"sudo cat {prepared_dir}/PREPARATION.json", timeout=30,
        ).stdout
        cleanup_receipt = json.loads(cleanup_receipt_json)
        if (cleanup_receipt.get("state") != "cleaned"
                or cleanup_receipt.get("activation_sha256") != activation_digest):
            raise RuntimeError("the high-level cleanup receipt does not bind the approved AL2 generation")
        (case / "cleanup-receipt.json").write_text(cleanup_receipt_json, encoding="utf-8")
        ssh_command(
            case, port, identity, "remove-qualification",
            "sudo rm /etc/repart/bios-qualifications/qemu-bios-test.json "
            "/etc/repart/bios-qualifications/qemu-bios-test.sig "
            "/etc/repart/bios-qualification-ca.pem && "
            "sudo rmdir /etc/repart/bios-qualifications",
            timeout=45,
        )
        ssh_command(case, port, identity, "shutdown", "sudo systemctl poweroff", timeout=45, check=False)
        process.wait(timeout=90)
        first_vm_reboots = observed_reboots(serial, EXPECTED_KERNEL)
        if process.returncode != 0 or first_vm_reboots != planned_reboots + 1:
            raise RuntimeError(f"expected two planned reboots and one validation reboot, observed {first_vm_reboots}; "
                               f"QEMU exited {process.returncode}")

        detached_port = QUALIFICATION.available_port()
        detached_serial = case / "detached.serial.log"
        detached_qemu_log = case / "detached.qemu.log"
        detached_command = qemu_command(
            image, overlay, None, None, None, detached_serial, detached_port, str(uuid.uuid4()),
        )
        (case / "detached-qemu-command.json").write_text(
            json.dumps(detached_command, indent=2) + "\n", encoding="utf-8",
        )
        with detached_qemu_log.open("wb") as output:
            detached_process = subprocess.Popen(
                detached_command, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT,
            )
        QUALIFICATION.wait_for_guest(detached_port, identity, detached_process, timeout)
        detached_profile = capture_guest_profile(
            case, detached_port, identity, log_name="detached-guest-profile.log",
        )
        if ("RELEASE amzn 2" not in detached_profile
                or EXPECTED_KERNEL not in detached_profile
                or "ROOT /dev/vda1 xfs" not in detached_profile
                or "EFI absent" not in detached_profile):
            raise RuntimeError(f"detached AL2 production boot did not match the approved profile:\n{detached_profile}")
        ssh_command(case, detached_port, identity, "detached-workload-wait", "sleep 20", timeout=45)
        detached_verification = ssh_capture(
            detached_port, identity,
            workload_verification_command + " && " +
            "test ! -e /etc/repart/bios-qualifications/qemu-bios-test.json && " +
            "test ! -e /etc/repart/bios-qualifications/qemu-bios-test.sig && " +
            "test ! -e /etc/repart/bios-qualification-ca.pem && " +
            "test \"$(/usr/bin/reparture version)\" = " +
            shlex.quote(cli_version_match[1]),
            timeout=90,
        ).stdout
        (case / "detached-production-verification.log").write_text(
            detached_verification, encoding="utf-8",
        )
        verify_final_geometry(case, detached_port, identity, plan, "detached")
        detached_status_output = ssh_capture(
            detached_port, identity,
            f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
            timeout=45,
        ).stdout
        detached_status = parse_transaction_status(detached_status_output)
        if (detached_status.get("phase") != "complete"
                or detached_status.get("transaction") != transaction):
            raise RuntimeError("detached AL2 production boot did not retain the committed transaction")
        detached_cleanup_json = ssh_capture(
            detached_port, identity, f"sudo cat {prepared_dir}/PREPARATION.json", timeout=30,
        ).stdout
        detached_cleanup = json.loads(detached_cleanup_json)
        if (detached_cleanup.get("state") != "cleaned"
                or detached_cleanup.get("activation_sha256") != activation_digest):
            raise RuntimeError("detached AL2 boot did not retain the high-level cleanup receipt")
        (case / "detached-cleanup-receipt.json").write_text(
            detached_cleanup_json, encoding="utf-8",
        )
        ssh_command(
            case, detached_port, identity, "detached-shutdown",
            "sudo systemctl poweroff", timeout=45, check=False,
        )
        detached_process.wait(timeout=90)
        detached_kernel_boots = detached_serial.read_bytes().count(
            b"Linux version " + EXPECTED_KERNEL.encode(),
        )
        if detached_process.returncode != 0 or detached_kernel_boots != 1:
            raise RuntimeError("AL2 failed its detached production boot or orderly shutdown")
        summary = {
            "distribution": "Amazon Linux 2",
            "source_image_sha256": artifacts["source_digest"],
            "production_kernel": EXPECTED_KERNEL,
            "maintenance_kernel": maintenance_kernel,
            "reparture_version": cli_version_match[1],
            "reparture_rpm": {
                "dist_tag": rpm_dist_match[1], "nevra": rpm_nevra,
                "sha256": actual_rpm_hash, "file": rpm_filename,
            },
            "native_distribution": native_receipt["distribution"],
            "native_kernel_package_receipt": native_receipt["kernel_packages"],
            "native_userspace_receipt": native_receipt["userspace"],
            "transaction": transaction,
            "activation_sha256": activation_digest,
            "prepared_plan_sha256": preparation_receipt["plan_sha256"],
            "native_image_manifest_sha256": hashlib.sha256(base_manifest.encode("utf-8")).hexdigest(),
            "layout": layout,
            "recovery_source": "USB FAT32",
            "donor": "independent local ext4 virtio disk",
            "bios_qualification_scope": "signed QEMU/KVM emulator profile only",
            "production_units": plan["production"]["units"],
            "planned_reboots": planned_reboots,
            "ordinary_boot_id_before": boot_id_before,
            "ordinary_boot_id_after": boot_id_after,
            "admitted_receipt_sha256": hashlib.sha256(admitted_receipt_before.encode("utf-8")).hexdigest(),
            "pre_cleanup_ordinary_reboots": first_vm_reboots - planned_reboots,
            "detached_production_boots": detached_kernel_boots,
            "production_verification": verify,
            "ordinary_reboot_verification": ordinary_reboot_verification,
            "detached_production_verification": detached_verification,
            "transaction_status": status,
            "ordinary_reboot_transaction_status": ordinary_status,
            "detached_transaction_status": detached_status,
            "preparation_cleanup_state": cleanup_receipt["state"],
            "qemu_command": command,
            "detached_qemu_command": detached_command,
            "result": "Amazon Linux 2 root reconstructed and production admission verified",
        }
        (case / "result.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8")
        write_stage_record(artifacts, layout, "complete")
        print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
    except BaseException:
        for running_process in (detached_process, process):
            if running_process is not None and running_process.poll() is None:
                running_process.terminate()
                try:
                    running_process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    running_process.kill()
                    running_process.wait()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path, help=f"new case directory below {LAB}")
    parser.add_argument("--layout", choices=("normal", "shifted"), default="shifted")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--stage-only", action="store_true",
                        help="prepare and receipt media without launching QEMU")
    parser.add_argument("--run-staged-case", action="store_true",
                        help="run a previously staged case after receipt verification")
    arguments = parser.parse_args()
    if arguments.timeout <= 0:
        parser.error("timeout must be positive")
    if arguments.stage_only and arguments.run_staged_case:
        parser.error("--stage-only and --run-staged-case cannot be combined")
    try:
        load_recipe(arguments.layout)
    except (ImportError, OSError, ValueError) as error:
        parser.error(str(error))
    run_case(arguments.case, arguments.layout, arguments.timeout,
             stage_only=arguments.stage_only, run_staged=arguments.run_staged_case)


if __name__ == "__main__":
    main()
