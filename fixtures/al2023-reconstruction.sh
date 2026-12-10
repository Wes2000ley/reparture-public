#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

usage() {
    cat >&2 <<'TEXT'
Usage:
  al2023-reconstruction.sh prepare RUN_DIRECTORY
  al2023-reconstruction.sh inventory RUN_DIRECTORY
  al2023-reconstruction.sh uki-probe RUN_DIRECTORY --ukify PATH --ukify-sha256 SHA256
  al2023-reconstruction.sh reconstruct RUN_DIRECTORY --srpm PATH --srpm-sha256 SHA256
  al2023-reconstruction.sh reconstruct-enforcing RUN_DIRECTORY --srpm PATH --srpm-sha256 SHA256
  al2023-reconstruction.sh reconstruct-containers RUN_DIRECTORY --srpm PATH --srpm-sha256 SHA256
  al2023-reconstruction.sh continue-prepared-enforcing RUN_DIRECTORY
  al2023-reconstruction.sh resume-production RUN_DIRECTORY
  al2023-reconstruction.sh resume-production-enforcing RUN_DIRECTORY
  al2023-reconstruction.sh cleanup-production RUN_DIRECTORY
  al2023-reconstruction.sh packages RUN_DIRECTORY

The fixture boots a disposable copy-on-write overlay of the signed AL2023
image, with an independent FAT ESP and ext4 donor on a separate disk.
Set REPART_LAB_DIR to the directory containing the source image and run outputs.
TEXT
    exit 2
}

(( $# >= 2 )) || usage
action=$1
run_directory=$2
shift 2
reparture_srpm=
reparture_srpm_sha256=
ukify_source=
ukify_sha256=
while (( $# )); do
    case $1 in
        --srpm)
            (( $# >= 2 )) || usage
            reparture_srpm=$2
            shift 2
            ;;
        --srpm-sha256)
            (( $# >= 2 )) || usage
            reparture_srpm_sha256=$2
            shift 2
            ;;
        --ukify)
            (( $# >= 2 )) || usage
            ukify_source=$2
            shift 2
            ;;
        --ukify-sha256)
            (( $# >= 2 )) || usage
            ukify_sha256=$2
            shift 2
            ;;
        *) usage ;;
    esac
done
case $action in
    reconstruct|reconstruct-enforcing|reconstruct-containers)
        [[ -n $reparture_srpm && $reparture_srpm_sha256 =~ ^[a-f0-9]{64}$ &&
            -z $ukify_source && -z $ukify_sha256 ]] || usage
        ;;
    uki-probe)
        [[ -n $ukify_source && $ukify_sha256 =~ ^[a-f0-9]{64}$ &&
            -z $reparture_srpm && -z $reparture_srpm_sha256 ]] || usage
        ;;
    *)
        [[ -z $reparture_srpm && -z $reparture_srpm_sha256 && -z $ukify_source && -z $ukify_sha256 ]] || usage
        ;;
esac
selinux_enforcing=0
container_workload=0
lab=$(realpath -m -- "${REPART_LAB_DIR:-/var/lib/reparture-lab}")
source_dir=$lab/distributions/al2023-stock-source
source_image=$source_dir/al2023-kvm-2023.12.20261127.0-kernel-6.1-x86_64.xfs.gpt.qcow2
source_checksum=d99dd3477cdaf7aa6c0aa79ae27ff4487432985a45651d5dbbd0e32834feae31
source_key=$source_dir/id_ed25519
seed_image=$source_dir/seed.iso
ovmf_code=/usr/share/edk2/ovmf/OVMF_CODE.fd
base_ovmf_vars=/usr/share/edk2/ovmf/OVMF_VARS.fd
qemu_pid=
qemu_pidfile=
current_ssh_key=
current_ssh_port=

cleanup() {
    if [[ -n $qemu_pidfile && -s $qemu_pidfile ]]; then
        local saved_pid command_line
        saved_pid=$(<"$qemu_pidfile")
        if [[ $saved_pid =~ ^[0-9]+$ ]] && kill -0 "$saved_pid" 2>/dev/null; then
            command_line=$(tr "\0" " " <"/proc/$saved_pid/cmdline")
            if [[ $command_line == *"$run_directory/target-overlay.qcow2"* ]]; then
                if [[ -n $qemu_pid && $saved_pid == "$qemu_pid" ]]; then
                    stop_guest
                    return
                fi
                kill -TERM "$saved_pid" 2>/dev/null || true
                wait "$saved_pid" 2>/dev/null || true
            fi
        fi
        rm -f "$qemu_pidfile"
    fi
}
trap cleanup EXIT INT TERM

fail() {
    printf 'al2023-reconstruction: %s\n' "$*" >&2
    exit 1
}

verify_source_rpm() {
    [[ -f $reparture_srpm && ! -L $reparture_srpm ]] ||
        fail '--srpm must name an existing regular source RPM'
    local identity observed
    observed=$(sha256sum "$reparture_srpm" | cut -d ' ' -f1)
    [[ $observed == "$reparture_srpm_sha256" ]] ||
        fail "the source RPM digest differs from --srpm-sha256 (observed $observed)"
    [[ $(rpm -qp --qf '%{NAME}:%{SOURCEPACKAGE}' "$reparture_srpm") == 'reparture:1' ]] ||
        fail '--srpm must be a Reparture source RPM'
    install -m 0600 -- "$reparture_srpm" "$run_directory/reparture.src.rpm"
    observed=$(sha256sum "$run_directory/reparture.src.rpm" | cut -d ' ' -f1)
    if [[ $observed != "$reparture_srpm_sha256" ]]; then
        rm -f -- "$run_directory/reparture.src.rpm"
        fail "the staged source RPM digest changed during the copy (observed $observed)"
    fi
    identity=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' \
        "$run_directory/reparture.src.rpm")
    printf '%s  reparture.src.rpm\n' "$observed" > "$run_directory/source-rpm.sha256"
    printf '%s\n' "$reparture_srpm" > "$run_directory/source-rpm-path.txt"
    printf '%s\n' "$identity" > "$run_directory/source-rpm-identity.txt"
}

source_rpm_member_sha256() {
    local source_file=$1 archive root checksum
    case $source_file in
        native_image.py|filesystems.py) ;;
        *) fail "unsupported Reparture source RPM file: $source_file" ;;
    esac
    archive=$(rpm -qp --qf '%{NAME}-%{VERSION}.tar.gz' "$run_directory/reparture.src.rpm") ||
        fail 'cannot read the source archive identity from the pinned Reparture source RPM'
    [[ $archive =~ ^reparture-[a-zA-Z0-9._+-]+\.tar\.gz$ ]] ||
        fail "the pinned Reparture source RPM has an unexpected source archive name: $archive"
    root=${archive%.tar.gz}
    checksum=$(
        rpm2cpio "$run_directory/reparture.src.rpm" |
            cpio -i --quiet --to-stdout "./$archive" |
            tar -xzOf - "$root/$source_file" |
            sha256sum | cut -d ' ' -f1
    ) || fail "cannot read $source_file from the pinned Reparture source RPM"
    [[ $checksum =~ ^[a-f0-9]{64}$ ]] ||
        fail "the pinned Reparture source RPM did not yield a valid $source_file SHA-256"
    printf '%s\n' "$checksum"
}

[[ $lab != / ]] || fail 'REPART_LAB_DIR cannot be the filesystem root'
[[ $run_directory == /* ]] || fail 'RUN_DIRECTORY must be an absolute lab path'
run_directory=$(realpath -m -- "$run_directory")
case $run_directory in
    "$lab"/al2023-reconstruction-*) ;;
    *) fail "RUN_DIRECTORY must match $lab/al2023-reconstruction-*" ;;
esac

prepare() {
    [[ ! -e $run_directory ]] || fail 'RUN_DIRECTORY already exists, choose a fresh disposable run'
    [[ $(sha256sum "$source_image" | cut -d ' ' -f1) == "$source_checksum" ]] ||
        fail 'the verified official AL2023 source-image checksum changed'
    [[ -s $source_key && -s $seed_image && -s $ovmf_code && -s $base_ovmf_vars ]] ||
        fail 'AL2023 SSH, seed ISO, or OVMF input is missing'
    mkdir -m 0700 "$run_directory"
    run_directory=$(realpath -e "$run_directory")
    install -m 0600 "$base_ovmf_vars" "$run_directory/OVMF_VARS.fd"
    qemu-img create -q -f qcow2 -F qcow2 -b "$source_image" "$run_directory/target-overlay.qcow2"
    truncate -s 8G "$run_directory/recovery-and-donor.raw"
    sfdisk "$run_directory/recovery-and-donor.raw" <<'PT'
label: gpt
unit: sectors

start=2048, size=3145728, type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b, name="Recovery ESP"
    size=12582912, type=linux, name="Backup donor"
PT
    [[ $(sfdisk --json "$run_directory/recovery-and-donor.raw" |
        python3 -c 'import json,sys; print(len(json.load(sys.stdin)["partitiontable"]["partitions"]))') == 2 ]] ||
        fail 'the donor media partition table could not be completed'
    loop=$(losetup --show --find --partscan "$run_directory/recovery-and-donor.raw")
    trap 'losetup -d "$loop"' EXIT
    udevadm settle
    mkfs.fat -F 32 -i 7E1022AA "${loop}p1"
    mkfs.ext4 -q -F -U 2e604258-138c-4b43-9f2d-98f7d7ffe233 "${loop}p2"
    losetup -d "$loop"
    trap - EXIT
    local source_raw=$source_dir/al2023-source.raw
    [[ -s $source_raw ]] || fail 'the verified source raw image is missing'
    mcopy -i "$source_raw@@1048576" ::/EFI/BOOT/BOOTX64.EFI "$run_directory/vendor-BOOTX64.EFI"
    mcopy -i "$source_raw@@1048576" ::/EFI/amzn/grub.cfg "$run_directory/vendor-amzn-grub.cfg"
    sbverify --list "$run_directory/vendor-BOOTX64.EFI" > "$run_directory/vendor-efi-signature.txt"
    grep -Fq 'Amazon Linux Secure Boot Signing CA' "$run_directory/vendor-efi-signature.txt" ||
        fail 'the stock EFI executable does not carry the expected Amazon Linux signing certificate'
    sha256sum "$run_directory/vendor-BOOTX64.EFI" "$run_directory/vendor-amzn-grub.cfg" \
        > "$run_directory/vendor-efi-source.sha256"
    sha256sum "$source_image" > "$run_directory/source-image.sha256"
    qemu-img info --output=json "$run_directory/target-overlay.qcow2" |
        python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["backing-filename"].endswith("al2023-kvm-2023.12.20261127.0-kernel-6.1-x86_64.xfs.gpt.qcow2"); print(json.dumps(x,indent=2))' \
        > "$run_directory/target-overlay.json"
    printf 'Prepared the verified AL2023 overlay, a 1.5 GiB recovery ESP, and a separate 6 GiB donor.\n'
    printf 'Next: %s reconstruct %s --srpm PATH --srpm-sha256 APPROVED_SHA256\n' "$0" "$run_directory"
}

start_guest() {
    local run_id=$1
    local port=$2
    local media_readonly=${3:-no}
    local serial="$run_directory/${run_id}.serial.log"
    local qemu_stdout="$run_directory/${run_id}.qemu.stdout"
    local qemu_stderr="$run_directory/${run_id}.qemu.stderr"
    qemu_pidfile="$run_directory/${run_id}.qemu.pid"
    [[ ! -e $serial && ! -e $qemu_pidfile ]] || fail "$run_id run files already exist"
    local conflict
    conflict=$(ss -H -lnt "( sport = :$port )") || fail 'ss is required for SSH port selection'
    [[ -z $conflict ]] || fail "SSH port $port is busy"
    local media_drive="if=none,id=media,format=raw,file=$run_directory/recovery-and-donor.raw"
    if [[ $media_readonly == yes ]]; then
        media_drive+=",readonly=on"
    fi
    local -a qemu_command=(
        qemu-system-x86_64
        -machine "q35,accel=kvm" -cpu host -smp 2 -m 4096
        -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code"
        -drive "if=pflash,format=raw,file=$run_directory/OVMF_VARS.fd"
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22"
        -device "virtio-net-pci,netdev=net0"
        -drive "if=none,id=stock,format=qcow2,file=$run_directory/target-overlay.qcow2"
        -device "virtio-blk-pci,drive=stock,serial=repart-stock-target"
        -drive "$media_drive"
        -device "virtio-blk-pci,drive=media,serial=repart-media"
        -drive "if=none,id=seed,format=raw,readonly=on,file=$seed_image"
        -device "ide-cd,drive=seed"
        -display none -serial "file:$serial" -monitor none
    )
    "${qemu_command[@]}" >"$qemu_stdout" 2>"$qemu_stderr" < /dev/null &
    qemu_pid=$!
    qemu_pidfile="$run_directory/${run_id}.qemu.pid"
    printf '%s\n' "$qemu_pid" > "$qemu_pidfile"
    current_ssh_key=$source_key
    current_ssh_port=$port
    local ready=0
    for _ in $(seq 1 180); do
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            fail "AL2023 guest exited; inspect $qemu_stderr and $serial"
        fi
        if ssh -p "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes -o ConnectTimeout=2 \
            -o LogLevel=ERROR \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            ec2-user@127.0.0.1 true 2>/dev/null; then
            ready=1
            break
        fi
        sleep 2
    done
    [[ $ready == 1 ]] || fail "AL2023 SSH did not become ready; inspect $serial"
}

guest_ssh() {
    [[ -n $current_ssh_port && -n $current_ssh_key ]] || fail 'start a disposable AL2023 guest first'
    ssh -T -p "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes -o ConnectTimeout=10 \
        -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ec2-user@127.0.0.1 "$@"
}

guest_script() {
    guest_ssh sudo bash -se
}

copy_guest() {
    local source=$1 destination=$2
    scp -P "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes \
        -o ConnectTimeout=10 -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "$source" "ec2-user@127.0.0.1:$destination"
}

fetch_guest() {
    local source=$1 destination=$2
    scp -P "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes \
        -o ConnectTimeout=10 -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "ec2-user@127.0.0.1:$source" "$destination"
}

fetch_guest_root() {
    local source=$1 destination=$2 expected=${3:-} actual temporary
    temporary=$destination.part
    [[ ! -e $destination && ! -L $destination ]] || fail "refusing to overwrite host artifact $destination"
    [[ ! -e $temporary && ! -L $temporary ]] || fail "temporary host artifact already exists: $temporary"
    if [[ -z $expected ]]; then
        expected=$(guest_ssh sudo sha256sum -- "$source")
        expected=${expected%% *}
    fi
    [[ $expected =~ ^[a-f0-9]{64}$ ]] || fail "guest checksum is invalid for $source"
    install -m 0600 /dev/null "$temporary"
    if ! guest_ssh sudo cat -- "$source" > "$temporary"; then
        rm -f -- "$temporary"
        fail "could not stream root-owned guest artifact $source"
    fi
    actual=$(sha256sum "$temporary" | cut -d ' ' -f1)
    if [[ $actual != "$expected" ]]; then
        rm -f -- "$temporary"
        fail "streamed guest artifact $source has SHA-256 $actual, expected $expected"
    fi
    mv -- "$temporary" "$destination"
    printf 'ROOT_ARTIFACT=%s SHA256=%s BYTES=%s\n' \
        "$source" "$actual" "$(stat -c %s "$destination")"
}

stop_guest() {
    [[ -n $qemu_pid ]] || return 0
    guest_ssh sudo poweroff >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do
        kill -0 "$qemu_pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$qemu_pid" 2>/dev/null; then
        local command_line
        command_line=$(tr "\0" " " <"/proc/$qemu_pid/cmdline")
        [[ $command_line == *"$run_directory/target-overlay.qcow2"* ]] ||
            fail 'refusing to stop a process whose command line is not this disposable AL2023 VM'
        kill -TERM "$qemu_pid" 2>/dev/null || true
    fi
    wait "$qemu_pid" 2>/dev/null || true
    rm -f "$qemu_pidfile"
    qemu_pid=
    qemu_pidfile=
    current_ssh_key=
    current_ssh_port=
}

inventory() {
    [[ -d $run_directory && -s $run_directory/target-overlay.qcow2 ]] ||
        fail 'prepare a new disposable run first'
    [[ ! -e $run_directory/inventory.serial.log ]] ||
        fail 'the read-only inventory has already run; choose a new disposable overlay'
    printf 'Starting verified stock AL2023 in an isolated UEFI QEMU VM.\n'
    start_guest inventory 23982
    guest_script <<'GUEST' | tee "$run_directory/inventory.txt"
set -eu
echo PRODUCT_OS_RELEASE
cat /etc/os-release
echo PRODUCT_KERNEL
uname -r
echo PRODUCT_FIRMWARE
test -d /sys/firmware/efi/efivars
echo UEFI
echo PRODUCT_TARGET_DISK
readlink -f /dev/disk/by-id/virtio-repart-stock-target
echo PRODUCT_MEDIA_DISK
readlink -f /dev/disk/by-id/virtio-repart-media
echo PRODUCT_TABLE
sfdisk --dump /dev/disk/by-id/virtio-repart-stock-target
echo PRODUCT_MOUNTS
findmnt --json --output SOURCE,FSTYPE,OPTIONS,TARGET /
findmnt --json --output SOURCE,FSTYPE,OPTIONS,TARGET /boot/efi
echo PRODUCT_EFI_MOUNT_ROWS
findmnt -n -o MAJ:MIN,FSTYPE --mountpoint /boot/efi
echo PRODUCT_FSTAB
cat /etc/fstab
echo PRODUCT_STORAGE
lsblk --json --bytes --output PATH,TYPE,SIZE,LOG-SEC,PHY-SEC,PTTYPE,PARTUUID,PARTTYPE,FSTYPE,UUID,MOUNTPOINT
echo PRODUCT_PACKAGES
rpm -qa | grep -E '^(python3|grub2|efibootmgr|xfsprogs|xfsdump|dosfstools)' || true
echo PRODUCT_SYSTEMD
rpm -q systemd || true
echo PRODUCT_UKIFY_COMMAND
command -v ukify || true
echo PRODUCT_UKI_STUBS
find /usr/lib/systemd/boot -type f -name '*.efi.stub' -print 2>/dev/null || true
echo PRODUCT_PYTHON_PEFILE
python3 --version
python3 -c 'import pefile; print(pefile.__file__)' 2>&1 || true
echo PRODUCT_UKIFY_REPO_PROVIDERS
dnf --quiet repoquery --whatprovides '*/ukify' || true
echo PRODUCT_STUB_REPO_PROVIDERS
dnf --quiet repoquery --whatprovides '*/linuxx64.efi.stub' || true
echo PRODUCT_AVAILABLE_PACKAGES
dnf --quiet list available rpm-build python3-pyyaml python3-pefile efibootmgr gcc gnu-efi-devel \
    systemd-boot-unsigned systemd-ukify xfsdump || true
echo PRODUCT_TOOLS
for command in grub2-mkimage efibootmgr xfsdump xfsrestore python3; do command -v "$command" || true; done
echo PRODUCT_SERVICES
systemctl list-unit-files sshd.service crond.service amazon-ssm-agent.service || true
echo PRODUCT_SELINUX
if [[ -r /sys/fs/selinux/enforce ]]; then cat /sys/fs/selinux/enforce; else echo unavailable; fi
echo PRODUCT_ROOT_CAPACITY
df -B1 --output=source,fstype,size,used,avail /
python3 --version
GUEST
    grep -Fq 'UEFI' "$run_directory/inventory.txt"
    grep -Fq 'amazon' "$run_directory/inventory.txt"
    python3 - "$run_directory/inventory.txt" <<'PY'
import re
import sys
from pathlib import Path

inventory = Path(sys.argv[1]).read_text()
for number, start, size in ((128, 2048, 20480), (127, 22528, 2048), (1, 24576, 52404191)):
    expression = rf"part{number}\s*:\s*start=\s*{start},\s*size=\s*"
    expression += str(size)
    if not re.search(expression, inventory, re.IGNORECASE):
        raise SystemExit(f"stock GPT partition {number} does not match its verified geometry")
if '"fstype": "xfs"' not in inventory:
    raise SystemExit("stock AL2023 root is not XFS")
if '"/boot/efi"' not in inventory:
    raise SystemExit("stock AL2023 ESP is not mounted at /boot/efi")
PY
    grep -Fq 'XFS' "$run_directory/inventory.txt"
    stop_guest
    printf 'AL2023 inventory captured from its mounted stock root. See %s/inventory.txt\n' "$run_directory"
}

wait_for_guest_text() {
    local marker=$1 seconds=$2 serial="$run_directory/reconstruction.serial.log"
    local elapsed
    for ((elapsed=0; elapsed<seconds; elapsed+=2)); do
        if grep -Fq "$marker" "$serial"; then
            return 0
        fi
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            tail -100 "$serial" >&2
            fail 'the isolated AL2023 VM exited during reconstruction'
        fi
        sleep 2
    done
    tail -100 "$serial" >&2
    fail "the VM did not report $marker after $seconds seconds"
}

wait_for_guest_admission() {
    local transaction=$1 probe_unit=$2 seconds=$3 run_id=$4
    local elapsed marker serial="$run_directory/$run_id.serial.log"
    marker="/etc/repart/$transaction/admitted.json"
    for ((elapsed=0; elapsed<seconds; elapsed+=2)); do
        if ssh -p "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes -o ConnectTimeout=2 \
            -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            ec2-user@127.0.0.1 sudo test -s "$marker" >/dev/null 2>&1 &&
            ssh -p "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes -o ConnectTimeout=2 \
                -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                ec2-user@127.0.0.1 sudo systemctl is-active --quiet "$probe_unit" >/dev/null 2>&1; then
            return 0
        fi
        if [[ $selinux_enforcing == 1 && -s $run_directory/enforcing-serial-start.offset ]]; then
            local offset
            offset=$(<"$run_directory/enforcing-serial-start.offset")
            if tail -c +$((offset + 1)) "$serial" | grep -Eiq 'avc:.*denied'; then
                tail -c +$((offset + 1)) "$serial" | grep -Ein 'avc:.*denied' \
                    > "$run_directory/selinux-avc-from-console.log"
                fail 'SELinux denied an operation during the enforcing reconstruction; the console AVC is preserved'
            fi
        fi
        if grep -Fq 'repart: maintenance stopped. Retrying' "$serial"; then
            tail -100 "$serial" >&2
            fail 'maintenance stopped before production SSH became available; inspect reconstruction.serial.log'
        fi
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            tail -100 "$serial" >&2
            fail 'AL2023 stopped before the production admission marker and probe were active'
        fi
        sleep 2
    done
    tail -100 "$serial" >&2
    fail 'the production admission marker and probe did not become active'
}

finalize_production() {
    local transaction=$1 p127_sha=$2 mbr_sha=$3 probe_unit=$4 result_file=$5
    local expected_selinux_enforce=${6:-0}
    local serial_run_id=${7:?serial run ID is required}
    local repo project expected_efi_sha actual_efi_sha
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    project=$repo
    guest_ssh mkdir -p /tmp/repart-stage
    copy_guest "$run_directory/efi-checksums.txt" /tmp/repart-stage/efi-checksums.txt
    copy_guest "$project/fixtures/al2023-reconstruction-verify.sh" \
        /tmp/repart-stage/al2023-reconstruction-verify.sh
    guest_script <<'GUEST' | tee "$run_directory/verification-staging.log"
set -euo pipefail
install -m 0755 /tmp/repart-stage/al2023-reconstruction-verify.sh /usr/local/sbin/al2023-reconstruction-verify
restorecon -v /usr/local/sbin/al2023-reconstruction-verify
GUEST
    guest_ssh sudo /usr/local/sbin/al2023-reconstruction-verify \
        "/etc/repart/$transaction/plan.json" /tmp/repart-stage/efi-checksums.txt \
        "$p127_sha" "$mbr_sha" /var/lib/repart/al2023-admission-probe.log "$expected_selinux_enforce" \
        2>&1 | tee "$run_directory/production-acceptance.txt"
    fetch_guest_root /boot/efi/EFI/BOOT/BOOTX64.EFI "$run_directory/final-vendor-BOOTX64.EFI"
    fetch_guest_root /boot/efi/EFI/amzn/grub.cfg "$run_directory/final-vendor-amzn-grub.cfg"
    sbverify --list "$run_directory/final-vendor-BOOTX64.EFI" > "$run_directory/final-vendor-efi-signature.txt"
    grep -Fq 'Amazon Linux Secure Boot Signing CA' "$run_directory/final-vendor-efi-signature.txt" ||
        fail 'the restored stock EFI executable no longer carries the Amazon Linux signing certificate'
    expected_efi_sha=$(awk '$2 ~ /vendor-BOOTX64\.EFI$/ {print $1}' "$run_directory/vendor-efi-source.sha256")
    actual_efi_sha=$(sha256sum "$run_directory/final-vendor-BOOTX64.EFI" | cut -d ' ' -f1)
    [[ $actual_efi_sha == "$expected_efi_sha" ]] || fail 'the signed stock EFI executable changed during reconstruction'
    expected_efi_sha=$(awk '$2 ~ /vendor-amzn-grub\.cfg$/ {print $1}' "$run_directory/vendor-efi-source.sha256")
    actual_efi_sha=$(sha256sum "$run_directory/final-vendor-amzn-grub.cfg" | cut -d ' ' -f1)
    [[ $actual_efi_sha == "$expected_efi_sha" ]] || fail 'the stock Amazon GRUB config changed during reconstruction'

    local before_boot_id after_boot_id elapsed reboot_command_status
    before_boot_id=$(guest_ssh sudo cat /proc/sys/kernel/random/boot_id)
    printf 'before_reboot_boot_id=%s\n' "$before_boot_id" \
        | tee "$run_directory/production-reboot.txt"
    if guest_ssh sudo systemctl reboot 2>&1 | tee "$run_directory/production-reboot-request.log"; then
        reboot_command_status=0
    else
        reboot_command_status=$?
    fi
    printf 'reboot_request_ssh_status=%s\n' "$reboot_command_status" \
        | tee -a "$run_directory/production-reboot.txt"
    after_boot_id=
    for ((elapsed=0; elapsed<300; elapsed+=2)); do
        after_boot_id=$(ssh -p "$current_ssh_port" -i "$current_ssh_key" -o BatchMode=yes \
            -o ConnectTimeout=2 -o LogLevel=ERROR -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null ec2-user@127.0.0.1 \
            sudo cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
        if [[ -n $after_boot_id && $after_boot_id != "$before_boot_id" ]]; then
            break
        fi
        kill -0 "$qemu_pid" 2>/dev/null || fail 'the disposable AL2023 VM exited during the ordinary production reboot'
        sleep 2
    done
    [[ -n $after_boot_id && $after_boot_id != "$before_boot_id" ]] ||
        fail 'the reconstructed production generation did not complete an ordinary reboot before cleanup'
    printf 'after_reboot_boot_id=%s\n' "$after_boot_id" | tee -a "$run_directory/production-reboot.txt"
    wait_for_guest_admission "$transaction" "$probe_unit" 600 "$serial_run_id"
    guest_ssh sudo /usr/local/sbin/al2023-reconstruction-verify \
        "/etc/repart/$transaction/plan.json" /tmp/repart-stage/efi-checksums.txt \
        "$p127_sha" "$mbr_sha" /var/lib/repart/al2023-admission-probe.log "$expected_selinux_enforce" \
        2>&1 | tee "$run_directory/production-reboot-acceptance.txt"
    guest_ssh sudo python3 - "$transaction" "$before_boot_id" "$after_boot_id" <<'GUEST' | tee "$run_directory/production-reboot-probe-check.txt"
import re
import sys
from pathlib import Path

transaction, before_boot_id, after_boot_id = sys.argv[1:]
lines = Path("/var/lib/repart/al2023-admission-probe.log").read_text().splitlines()
records = []
for line in lines:
    match = re.fullmatch(
        r"transaction=([a-f0-9]{32}) admitted=yes marker_sha256=([a-f0-9]{64}) "
        r"selinux_enforcing=(?:0|1|unavailable) exec_context=\S+ boot_id=([a-f0-9-]{36})",
        line,
    )
    if match:
        records.append(match.groups())
if (len(records) < 2 or records[-1][0] != transaction or records[-2][0] != transaction
        or records[-2][2] != before_boot_id or records[-1][2] != after_boot_id):
    raise SystemExit("ordinary production reboot did not run the admission probe in two distinct boots")
print(f"admission_probe_boots={len(records)} before={records[-2][2]} after={records[-1][2]}")
GUEST
    guest_ssh sudo systemctl is-active sshd.service > "$run_directory/sshd-after-production-reboot.txt"
    guest_ssh sudo systemctl is-active "$probe_unit" > "$run_directory/admission-probe-after-production-reboot.txt"
    if [[ $container_workload == 1 ]]; then
        guest_ssh sudo /usr/local/sbin/al2023-container-workload verify "$transaction" \
            | tee "$run_directory/container-verification-after-reboot.log"
        fetch_guest_root /var/lib/repart/inventory.json "$run_directory/full-stock-inventory-after-reboot.json"
    fi
    if [[ $expected_selinux_enforce == 1 ]]; then
        verify_enforcing_guest "$serial_run_id"
    fi
    printf 'AL2023 reconstruction, ordinary production reboot, admission gate, and signed vendor boot passed; cleanup remains pending.\n' \
        | tee "$result_file"
    stop_guest
}

verify_enforcing_guest() {
    local evidence_id=${1:-candidate}
    local audit_event_id
    [[ $evidence_id =~ ^[a-zA-Z0-9-]+$ ]] || fail 'invalid enforcing evidence ID'
    guest_script <<'GUEST' | tee "$run_directory/enforcing-production-check-$evidence_id.log"
set -euo pipefail
test "$(getenforce)" = Enforcing
test "$(cat /sys/fs/selinux/enforce)" = 1
grep -Fxq 'SELINUX=enforcing' /etc/selinux/config
systemctl is-active --quiet auditd.service
audit_event_id=$(cat /var/lib/repart/al2023-audit-proof.event-id)
grep -hF "$audit_event_id" /var/log/audit/audit.log* > /var/lib/repart/al2023-audit-proof-after.raw
test -s /var/lib/repart/al2023-audit-proof-after.raw
grep -hEi 'type=AVC|avc:.*denied' /var/log/audit/audit.log* > /var/lib/repart/al2023-selinux-avc-all.raw || true
journalctl -b -k --no-pager -o cat | grep -iE 'avc:.*denied' > /var/lib/repart/al2023-selinux-avc-journal.log || true
printf 'SELINUX_MODE=%s\n' "$(getenforce)"
printf 'SELINUX_ENFORCE=%s\n' "$(cat /sys/fs/selinux/enforce)"
printf 'AUDIT_EVENT_ID=%s\n' "$audit_event_id"
printf 'AUDIT_EVENT_RECORDS=%s\n' "$(wc -l < /var/lib/repart/al2023-audit-proof-after.raw)"
printf 'SELINUX_AVC_RECORDS=%s\n' "$(wc -l < /var/lib/repart/al2023-selinux-avc-all.raw)"
GUEST
    fetch_guest_root /var/lib/repart/al2023-audit-proof-after.raw \
        "$run_directory/enforcing-audit-proof-after-$evidence_id.raw"
    fetch_guest_root /var/lib/repart/al2023-selinux-avc-all.raw \
        "$run_directory/enforcing-selinux-avc-all-$evidence_id.raw"
    fetch_guest_root /var/lib/repart/al2023-selinux-avc-journal.log \
        "$run_directory/enforcing-selinux-avc-journal-$evidence_id.log"
    audit_event_id=$(<"$run_directory/enforcing-audit-proof-event-id.txt")
    grep -Fq "$audit_event_id" "$run_directory/enforcing-audit-proof-after-$evidence_id.raw" ||
        fail 'the original auditd record was not preserved in the restored root log'
    python3 - "$audit_event_id" "$run_directory/enforcing-selinux-avc-all-$evidence_id.raw" \
        "$run_directory/enforcing-selinux-avc-after-proof-$evidence_id.txt" <<'PY'
import re
import sys
from pathlib import Path

seconds, serial = sys.argv[1].split(":", 1)
watermark = (float(seconds), int(serial))
records = []
for line in Path(sys.argv[2]).read_text(errors="replace").splitlines():
    match = re.search(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)", line)
    if match and (float(match.group(1)), int(match.group(2))) > watermark:
        records.append(line)
Path(sys.argv[3]).write_text("\n".join(records) + ("\n" if records else ""))
PY
    [[ ! -s $run_directory/enforcing-selinux-avc-after-proof-$evidence_id.txt && \
        ! -s $run_directory/enforcing-selinux-avc-journal-$evidence_id.log ]] ||
        fail 'SELinux recorded an AVC during the enforcing reconstruction; exact records are preserved'
}

reconstruct() {
    [[ -d $run_directory && -s $run_directory/target-overlay.qcow2 ]] ||
        fail 'prepare a disposable run first'
    for required in OVMF_VARS.fd recovery-and-donor.raw source-image.sha256 target-overlay.json \
        vendor-BOOTX64.EFI vendor-amzn-grub.cfg vendor-efi-signature.txt vendor-efi-source.sha256; do
        [[ -s $run_directory/$required ]] || fail "prepared run is missing required artifact: $required"
    done
    (
        cd -- "$run_directory"
        sha256sum --check --strict source-image.sha256 vendor-efi-source.sha256
    ) || fail 'a prepared source-image or vendor EFI checksum did not verify'
    local repo project recipe plan transaction activation_digest prepared_directory
    local run_id package_identity package_sha256 package_origin source_rpm_identity
    local build_efi_sha256 build_efi_source_sha256 build_efi_package_sha256 staged_build_efi_sha256
    local native_image_sha256 native_image_source_sha256 native_image_package_sha256 staged_native_image_sha256
    local filesystems_sha256 filesystems_source_sha256 filesystems_package_sha256
    local approved_native_image_source_sha256 approved_filesystems_source_sha256 source_runtime_manifest
    local source_runtime_manifest_sha256 staged_source_runtime_manifest_sha256
    local probe_script probe_unit p127_sha mbr_sha bootx64_sha amzn_cfg_sha grub_cfg_sha
    local prepared_resume plan_sha
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    project=$repo
    recipe=$project/fixtures/al2023-reconstruction-recipe.yaml
    prepared_resume=0
    if [[ -s $run_directory/native-generation.json ]]; then
        for required in approved-plan.json PREPARATION.json activation.json package-provenance.txt \
            source-rpm.sha256 source-rpm-identity.txt activation.sha256 prepared-directory.txt; do
            [[ -s $run_directory/$required ]] || fail "existing prepared generation is missing $required"
        done
        for absent in native-apply-reboot.log; do
            [[ ! -e $run_directory/$absent ]] || fail "existing prepared generation already attempted $absent"
        done
        prepared_resume=1
    fi
    if (( prepared_resume )); then
        plan=$run_directory/approved-plan.json
        transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$plan")
        activation_digest=$(<"$run_directory/activation.sha256")
        prepared_directory=$(<"$run_directory/prepared-directory.txt")
        p127_sha=$(<"$run_directory/p127-source.sha256")
        mbr_sha=$(<"$run_directory/mbr-source.sha256")
        plan_sha=$(sha256sum "$plan" | cut -d ' ' -f1)
        python3 - "$run_directory/native-generation.json" "$run_directory/PREPARATION.json" \
            "$run_directory/activation.json" "$transaction" "$activation_digest" "$plan_sha" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

generation_path, preparation_path, activation_path = map(Path, sys.argv[1:4])
transaction, approval, plan_sha = sys.argv[4:]
generation = json.loads(generation_path.read_bytes())
preparation = json.loads(preparation_path.read_bytes())
activation_bytes = activation_path.read_bytes()
if (generation.get("transaction") != transaction
        or generation.get("plan_sha256") != plan_sha
        or generation.get("activation_sha256") != approval
        or preparation.get("state") != "ready"
        or preparation.get("transaction") != transaction
        or preparation.get("plan_sha256") != plan_sha
        or preparation.get("activation_sha256") != approval
        or hashlib.sha256(activation_bytes).hexdigest() != approval):
    raise SystemExit("existing prepared generation no longer matches its plan and activation receipt")
print(f"reusing exact ready prepared transaction {transaction} ({approval})")
PY
        probe_unit=repart-fixture-admission-probe.service
        start_guest reconstruction 23984
        guest_ssh sudo test -d "$prepared_directory"
        guest_ssh sudo test -s "$prepared_directory/plan.json"
        guest_ssh sudo test -s "$prepared_directory/PREPARATION.json"
        guest_ssh sudo test -s "$prepared_directory/activation/activation.json"
        guest_ssh sudo test ! -e "/etc/repart/$transaction"
        guest_ssh sudo test ! -e "/var/lib/repart/$transaction"
        guest_ssh sudo sha256sum -- "$prepared_directory/plan.json" \
            > "$run_directory/prepared-plan-guest.sha256"
        [[ $(awk '{print $1}' "$run_directory/prepared-plan-guest.sha256") == "$plan_sha" ]] ||
            fail 'the guest prepared plan differs from the sealed host plan'
        guest_ssh sudo rpm -V reparture > "$run_directory/reparture-rpm-verify-before-apply.txt"
        [[ ! -s $run_directory/reparture-rpm-verify-before-apply.txt ]] ||
            fail 'the installed native RPM changed after the prepared generation was sealed'
    else
    [[ ! -e $run_directory/reconstruction.serial.log ]] || fail 'this disposable run already attempted reconstruction'
    run_id=${run_directory##*/}
    [[ $run_id =~ ^al2023-reconstruction-[a-zA-Z0-9-]+$ ]] ||
        fail 'run directory name must be a simple al2023-reconstruction identifier'
    [[ ! -e $run_directory/reparture.src.rpm ]] ||
        fail 'this run directory already contains a pinned source RPM; use a fresh prepared run'
    verify_source_rpm
    source_rpm_identity=$(<"$run_directory/source-rpm-identity.txt")
    prepared_directory=/var/lib/repart/al2023-prepared/$run_id-$reparture_srpm_sha256
    plan=$run_directory/approved-plan.json
    package_identity=
    package_sha256=
    printf '%s\n' "$prepared_directory" > "$run_directory/prepared-directory.txt"
    start_guest reconstruction 23984
    guest_ssh sudo test ! -e "$prepared_directory"
    guest_ssh sudo test ! -e "$prepared_directory/plan.json"
    guest_ssh sudo test ! -e "$prepared_directory/PREPARATION.json"
    guest_ssh sudo test ! -e "$prepared_directory/activation"
    printf 'prepared_directory=%s\nplan_absent=yes\nactivation_absent=yes\n' \
        "$prepared_directory" > "$run_directory/reconstruction-state-preflight.txt"
    (
        cd -- "$run_directory"
        sha256sum --check --strict source-rpm.sha256
    ) || fail 'the retained source RPM no longer matches its approved SHA-256'
    approved_native_image_source_sha256=$(source_rpm_member_sha256 native_image.py)
    approved_filesystems_source_sha256=$(source_rpm_member_sha256 filesystems.py)
    source_runtime_manifest=$run_directory/source-runtime.sha256
    if [[ -e $source_runtime_manifest || -L $source_runtime_manifest ]]; then
        [[ -f $source_runtime_manifest && ! -L $source_runtime_manifest ]] ||
            fail 'the source runtime digest record is not a regular file'
        cmp -s "$source_runtime_manifest" <(printf '%s  native_image.py\n%s  filesystems.py\n' \
            "$approved_native_image_source_sha256" "$approved_filesystems_source_sha256") ||
            fail 'the source runtime digest record differs from the approved source RPM'
    else
        printf '%s  native_image.py\n%s  filesystems.py\n' \
            "$approved_native_image_source_sha256" "$approved_filesystems_source_sha256" \
            > "$source_runtime_manifest"
    fi
    (
        cd -- "$project"
        sha256sum --check --strict "$source_runtime_manifest"
    ) || fail 'the selected Reparture source files differ from the pinned source RPM'
    guest_ssh mkdir -p /tmp/repart-stage
    copy_guest "$run_directory/reparture.src.rpm" /tmp/repart-stage/reparture.src.rpm
    copy_guest "$run_directory/source-rpm.sha256" /tmp/repart-stage/source-rpm.sha256
    copy_guest "$source_runtime_manifest" /tmp/repart-stage/source-runtime.sha256
    copy_guest "$run_directory/prepared-directory.txt" /tmp/repart-stage/prepared-directory.txt
    source_runtime_manifest_sha256=$(sha256sum "$source_runtime_manifest" | cut -d ' ' -f1)
    staged_source_runtime_manifest_sha256=$(guest_ssh sha256sum /tmp/repart-stage/source-runtime.sha256 |
        awk '{print $1}')
    [[ $staged_source_runtime_manifest_sha256 == "$source_runtime_manifest_sha256" ]] ||
        fail 'the source runtime digest record changed while staging it in the guest'
    build_efi_source_sha256=$(sha256sum "$project/build-efi.sh" | cut -d ' ' -f1)
    copy_guest "$project/build-efi.sh" /tmp/repart-stage/build-efi.expected.sh
    staged_build_efi_sha256=$(guest_ssh sha256sum /tmp/repart-stage/build-efi.expected.sh | cut -d ' ' -f1)
    [[ $staged_build_efi_sha256 == "$build_efi_source_sha256" ]] ||
        fail 'staged build-efi.sh differs from the tested host source bytes'
    native_image_source_sha256=$approved_native_image_source_sha256
    copy_guest "$project/native_image.py" /tmp/repart-stage/native_image.expected.py
    staged_native_image_sha256=$(guest_ssh sha256sum /tmp/repart-stage/native_image.expected.py | cut -d ' ' -f1)
    [[ $staged_native_image_sha256 == "$native_image_source_sha256" ]] ||
        fail 'staged native_image.py differs from the tested host source bytes'
    printf '%s  build-efi.sh\n' "$build_efi_source_sha256" \
        > "$run_directory/build-efi-source.sha256"
    printf '%s  native_image.py\n' "$native_image_source_sha256" \
        > "$run_directory/native-image-source.sha256"
    guest_script <<'GUEST' | tee "$run_directory/inventory.txt"
set -eu
echo PRODUCT_OS_RELEASE
cat /etc/os-release
echo PRODUCT_KERNEL
uname -r
echo PRODUCT_FIRMWARE
test -d /sys/firmware/efi/efivars
echo UEFI
echo PRODUCT_TARGET_DISK
readlink -f /dev/disk/by-id/virtio-repart-stock-target
echo PRODUCT_MEDIA_DISK
readlink -f /dev/disk/by-id/virtio-repart-media
echo PRODUCT_TABLE
sfdisk --dump /dev/disk/by-id/virtio-repart-stock-target
echo PRODUCT_MOUNTS
findmnt --json --output SOURCE,FSTYPE,OPTIONS,TARGET /
findmnt --json --output SOURCE,FSTYPE,OPTIONS,TARGET /boot/efi
echo PRODUCT_EFI_MOUNT_ROWS
findmnt -n -o MAJ:MIN,FSTYPE --mountpoint /boot/efi
echo PRODUCT_FSTAB
cat /etc/fstab
echo PRODUCT_SELINUX
if [[ -r /sys/fs/selinux/enforce ]]; then cat /sys/fs/selinux/enforce; else echo unavailable; fi
echo PRODUCT_ROOT_CAPACITY
df -B1 --output=source,fstype,size,used,avail /
echo PRODUCT_VENDOR_FILES
printf 'BOOTX64=%s\n' "$(sha256sum /boot/efi/EFI/BOOT/BOOTX64.EFI | cut -d ' ' -f1)"
printf 'AMZN_GRUB_CFG=%s\n' "$(sha256sum /boot/efi/EFI/amzn/grub.cfg | cut -d ' ' -f1)"
printf 'GRUB_CFG=%s\n' "$(sha256sum /boot/grub2/grub.cfg | cut -d ' ' -f1)"
disk=/dev/disk/by-id/virtio-repart-stock-target
printf 'P127=%s\n' "$(sha256sum "$disk-part127" | cut -d ' ' -f1)"
printf 'MBR=%s\n' "$(dd if="$disk" bs=512 count=1 status=none | sha256sum | cut -d ' ' -f1)"
GUEST
    python3 - "$run_directory/inventory.txt" "$run_directory/vendor-efi-source.sha256" <<'PY'
import re
import sys
from pathlib import Path

inventory = Path(sys.argv[1]).read_text()
for number, start, size in ((128, 2048, 20480), (127, 22528, 2048), (1, 24576, 52404191)):
    pattern = rf"part{number}\s*:\s*start=\s*{start},\s*size=\s*{size}(?:,|\s|$)"
    if not re.search(pattern, inventory, re.IGNORECASE):
        raise SystemExit(f"stock GPT partition {number} does not match its verified geometry")
if '"fstype": "xfs"' not in inventory:
    raise SystemExit("stock AL2023 root is not XFS")
if '"/boot/efi"' not in inventory:
    raise SystemExit("stock AL2023 ESP is not mounted at /boot/efi")

def value(name):
    match = re.search(rf"^{name}=([a-f0-9]{{64}})$", inventory, re.MULTILINE)
    if not match:
        raise SystemExit(f"inventory did not capture a valid {name} checksum")
    return match.group(1)

source_hashes = {}
for line in Path(sys.argv[2]).read_text().splitlines():
    digest, path = line.split(maxsplit=1)
    source_hashes[Path(path).name] = digest
if value("BOOTX64") != source_hashes["vendor-BOOTX64.EFI"]:
    raise SystemExit("mounted stock EFI executable differs from the signed source image")
if value("AMZN_GRUB_CFG") != source_hashes["vendor-amzn-grub.cfg"]:
    raise SystemExit("mounted stock Amazon GRUB config differs from the source image")
PY
    bootx64_sha=$(sed -n 's/^BOOTX64=//p' "$run_directory/inventory.txt")
    amzn_cfg_sha=$(sed -n 's/^AMZN_GRUB_CFG=//p' "$run_directory/inventory.txt")
    grub_cfg_sha=$(sed -n 's/^GRUB_CFG=//p' "$run_directory/inventory.txt")
    p127_sha=$(sed -n 's/^P127=//p' "$run_directory/inventory.txt")
    mbr_sha=$(sed -n 's/^MBR=//p' "$run_directory/inventory.txt")
    for value in "$bootx64_sha" "$amzn_cfg_sha" "$grub_cfg_sha" "$p127_sha" "$mbr_sha"; do
        [[ $value =~ ^[a-f0-9]{64}$ ]] || fail 'stock vendor or BIOS baseline checksum is invalid'
    done
    printf '%s  /boot/efi/EFI/BOOT/BOOTX64.EFI\n%s  /boot/efi/EFI/amzn/grub.cfg\n%s  /boot/grub2/grub.cfg\n' \
        "$bootx64_sha" "$amzn_cfg_sha" "$grub_cfg_sha" > "$run_directory/efi-checksums.txt"
    printf '%s\n' "$p127_sha" > "$run_directory/p127-source.sha256"
    printf '%s\n' "$mbr_sha" > "$run_directory/mbr-source.sha256"
    guest_script <<'GUEST' | tee "$run_directory/guest-preparation.log"
set -euo pipefail
cd /tmp/repart-stage
require_equal() {
    local label=$1 expected=$2 actual=$3
    if [[ $actual != "$expected" ]]; then
        printf 'PACKAGE_CHECK_FAILED=%s expected=%q actual=%q\n' \
            "$label" "$expected" "$actual" >&2
        exit 1
    fi
    printf 'PACKAGE_CHECK=%s PASS\n' "$label"
}
install -d -m 0700 /var/lib/repart
install -d -m 0700 /var/lib/repart/al2023-prepared
install -m 0600 prepared-directory.txt /var/lib/repart/al2023-prepared-directory.txt
if ! sha256sum --check source-rpm.sha256; then
    echo 'PACKAGE_CHECK_FAILED=staged_source_rpm_checksum' >&2
    exit 1
fi
mapfile -t source_runtime_lines < source-runtime.sha256
if (( ${#source_runtime_lines[@]} != 2 )); then
    echo 'PACKAGE_CHECK_FAILED=source_runtime_manifest_line_count' >&2
    exit 1
fi
read -r native_image_expected_sha256 native_image_source_name native_image_extra \
    <<< "${source_runtime_lines[0]}"
read -r filesystems_expected_sha256 filesystems_source_name filesystems_extra \
    <<< "${source_runtime_lines[1]}"
if [[ ! $native_image_expected_sha256 =~ ^[a-f0-9]{64}$ ||
      $native_image_source_name != native_image.py || -n $native_image_extra ||
      ! $filesystems_expected_sha256 =~ ^[a-f0-9]{64}$ ||
      $filesystems_source_name != filesystems.py || -n $filesystems_extra ]]; then
    echo 'PACKAGE_CHECK_FAILED=source_runtime_manifest_entries' >&2
    exit 1
fi
if ! source_rpm_type=$(rpm -qp --qf '%{NAME}:%{SOURCEPACKAGE}' reparture.src.rpm 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=staged_source_rpm_metadata' >&2
    exit 1
fi
require_equal staged_source_rpm_type reparture:1 "$source_rpm_type"
if ! source_rpm_identity=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' \
    reparture.src.rpm 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=staged_source_rpm_identity' >&2
    exit 1
fi
echo "PACKAGE_CHECK=staged_source_rpm_identity PASS $source_rpm_identity"
install -m 0600 reparture.src.rpm /var/lib/repart/al2023-source.rpm
printf '%s  al2023-source.rpm\n' "$(awk '{print $1}' source-rpm.sha256)" \
    > /var/lib/repart/al2023-source-rpm.sha256
chmod 0600 /var/lib/repart/al2023-source-rpm.sha256
expected_srpm_sha=$(awk '{print $1}' source-rpm.sha256)
actual_srpm_sha=$(sha256sum /var/lib/repart/al2023-source.rpm | awk '{print $1}')
if [[ $actual_srpm_sha != "$expected_srpm_sha" ]]; then
    printf 'PACKAGE_CHECK_FAILED=approved_source_rpm_sha256 expected=%q actual=%q\n' \
        "$expected_srpm_sha" "$actual_srpm_sha" >&2
    exit 1
fi
echo "PACKAGE_CHECK=approved_source_rpm_sha256 PASS $actual_srpm_sha"
build_top=
efi_check_dir=
cleanup_native_build() {
    [[ -z $efi_check_dir ]] || rm -rf -- "$efi_check_dir"
    [[ -z $build_top ]] || rm -rf -- "$build_top"
}
trap cleanup_native_build EXIT
native_dist=$(rpm --eval '%{?dist}')
[[ $native_dist == .amzn2023* ]] || {
    printf 'PACKAGE_CHECK_FAILED=native_rpm_dist expected=.amzn2023 actual=%q\n' \
        "$native_dist" >&2
    exit 1
}
if ! dnf -q -y --setopt=install_weak_deps=False install rpm-build efibootmgr gcc gnu-efi-devel \
    systemd-boot-unsigned python3-pefile cpio; then
    echo 'PACKAGE_CHECK_FAILED=native_build_dependencies_install' >&2
    exit 1
fi
build_top=$(mktemp -d /var/tmp/reparture-native-al2023-build.XXXXXX)
install -d -m 0700 "$build_top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
rpmbuild --rebuild --define "_topdir $build_top" /var/lib/repart/al2023-source.rpm \
    > /var/lib/repart/al2023-rpmbuild.log 2>&1 || {
        tail -100 /var/lib/repart/al2023-rpmbuild.log >&2
        echo 'PACKAGE_CHECK_FAILED=native_rpm_rebuild' >&2
        exit 1
    }
shopt -s nullglob
packages=("$build_top"/RPMS/x86_64/reparture-*.x86_64.rpm)
if (( ${#packages[@]} != 1 )); then
    printf 'PACKAGE_CHECK_FAILED=native_rpm_rebuild_output_count expected=1 actual=%s\n' \
        "${#packages[@]}" >&2
    exit 1
fi
package=${packages[0]}
package_origin=new_native_rebuild
if ! package_arch=$(rpm -qp --qf '%{ARCH}' "$package" 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=native_rpm_candidate_is_readable' >&2
    exit 1
fi
if ! package_dist=$(rpm -qp --qf '%{RELEASE}' "$package" 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=native_rpm_release_is_readable' >&2
    exit 1
fi
require_equal native_rpm_arch x86_64 "$package_arch"
[[ $package_dist == *amzn2023* ]] || {
    printf 'PACKAGE_CHECK_FAILED=native_rpm_release expected=*amzn2023 actual=%q\n' \
        "$package_dist" >&2
    exit 1
}
if ! package_identity=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$package" 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=native_rpm_identity_is_readable' >&2
    exit 1
fi
package_sha256=$(sha256sum "$package" | awk '{print $1}')
if [[ $package_origin == new_native_rebuild ]]; then
    if rpm -q reparture >/dev/null 2>&1; then
        if ! dnf -q -y --setopt=install_weak_deps=False --setopt=localpkg_gpgcheck=False reinstall "$package"; then
            echo 'PACKAGE_CHECK_FAILED=exact_native_rpm_reinstall' >&2
            exit 1
        fi
    elif ! dnf -q -y --setopt=install_weak_deps=False --setopt=localpkg_gpgcheck=False install "$package"; then
        echo 'PACKAGE_CHECK_FAILED=exact_native_rpm_install' >&2
        exit 1
    fi
    echo 'PACKAGE_CHECK=exact_native_rpm_install_or_reinstall PASS'
fi
if ! installed_identity=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' reparture 2>/dev/null); then
    echo 'PACKAGE_CHECK_FAILED=installed_native_rpm_is_readable' >&2
    exit 1
fi
require_equal installed_native_rpm_identity "$package_identity" "$installed_identity"
for owned_path in /usr/bin/reparture /usr/lib/repart/native_image.py /usr/lib/repart/build-efi.sh; do
    owner=$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$owned_path") || {
        printf 'PACKAGE_CHECK_FAILED=installed_file_owner path=%s\n' "$owned_path" >&2
        exit 1
    }
    require_equal "installed_file_owner:$owned_path" "$package_identity" "$owner"
done
if ! rpm -qpl "$package" | grep -Fxq /usr/lib/repart/build-efi.sh; then
    echo 'PACKAGE_CHECK_FAILED=rebuilt_rpm_contains_build_efi' >&2
    exit 1
fi
if ! command -v cpio >/dev/null 2>&1; then
    if ! dnf -q -y --setopt=install_weak_deps=False install cpio; then
        echo 'PACKAGE_CHECK_FAILED=cpio_available_for_rpm_payload_readback' >&2
        exit 1
    fi
fi
efi_check_dir=$(mktemp -d /var/tmp/reparture-native-al2023-efi-check.XXXXXX)
if ! rpm2cpio "$package" | cpio --quiet -i --to-stdout ./usr/lib/repart/build-efi.sh \
    > "$efi_check_dir/build-efi.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=extract_build_efi_from_rebuilt_rpm' >&2
    exit 1
fi
if [[ ! -s $efi_check_dir/build-efi.rpm ]]; then
    echo 'PACKAGE_CHECK_FAILED=nonempty_build_efi_rpm_payload' >&2
    exit 1
fi
if [[ $(head -n 1 /tmp/repart-stage/build-efi.expected.sh) != '#!/usr/bin/env bash' ]]; then
    echo 'PACKAGE_CHECK_FAILED=approved_build_efi_source_shebang' >&2
    exit 1
fi
if [[ $(head -n 1 "$efi_check_dir/build-efi.rpm") != '#!/usr/bin/bash' ]]; then
    echo 'PACKAGE_CHECK_FAILED=expected_rpm_shebang_canonicalization' >&2
    exit 1
fi
if ! sed '1s|^#!/usr/bin/env bash$|#!/usr/bin/bash|' \
    /tmp/repart-stage/build-efi.expected.sh > "$efi_check_dir/build-efi.expected"; then
    echo 'PACKAGE_CHECK_FAILED=normalize_expected_rpm_shebang' >&2
    exit 1
fi
if ! cmp -s "$efi_check_dir/build-efi.expected" "$efi_check_dir/build-efi.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=rebuilt_rpm_payload_matches_source_with_only_shebang_rewrite' >&2
    diff -u "$efi_check_dir/build-efi.expected" "$efi_check_dir/build-efi.rpm" >&2 || true
    exit 1
fi
echo 'PACKAGE_CHECK=rebuilt_rpm_payload_matches_source_with_only_shebang_rewrite PASS'
build_efi_source_sha256=$(sha256sum /tmp/repart-stage/build-efi.expected.sh | awk '{print $1}')
build_efi_package_sha256=$(sha256sum "$efi_check_dir/build-efi.rpm" | awk '{print $1}')
build_efi_sha256=$(sha256sum /usr/lib/repart/build-efi.sh | awk '{print $1}')
require_equal installed_build_efi_matches_rebuilt_rpm "$build_efi_package_sha256" "$build_efi_sha256"
if ! rpm2cpio "$package" | cpio --quiet -i --to-stdout ./usr/lib/repart/native_image.py \
    > "$efi_check_dir/native_image.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=extract_native_image_from_rebuilt_rpm' >&2
    exit 1
fi
if [[ ! -s $efi_check_dir/native_image.rpm ]]; then
    echo 'PACKAGE_CHECK_FAILED=nonempty_native_image_rpm_payload' >&2
    exit 1
fi
if [[ $(head -n 1 /tmp/repart-stage/native_image.expected.py) != '#!/usr/bin/env python3' ]]; then
    echo 'PACKAGE_CHECK_FAILED=approved_native_image_source_shebang' >&2
    exit 1
fi
case $(head -n 1 "$efi_check_dir/native_image.rpm") in
    '#!/usr/bin/env python3')
        cp -- /tmp/repart-stage/native_image.expected.py "$efi_check_dir/native_image.expected"
        ;;
    '#!/usr/bin/python3')
        sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' \
            /tmp/repart-stage/native_image.expected.py > "$efi_check_dir/native_image.expected"
        ;;
    *)
        echo 'PACKAGE_CHECK_FAILED=unexpected_native_image_rpm_shebang' >&2
        exit 1
        ;;
esac
if ! cmp -s "$efi_check_dir/native_image.expected" "$efi_check_dir/native_image.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=rebuilt_native_image_payload_matches_source_with_only_shebang_rewrite' >&2
    diff -u "$efi_check_dir/native_image.expected" "$efi_check_dir/native_image.rpm" >&2 || true
    exit 1
fi
echo 'PACKAGE_CHECK=rebuilt_native_image_payload_matches_source_with_only_shebang_rewrite PASS'
native_image_source_sha256=$(sha256sum /tmp/repart-stage/native_image.expected.py | awk '{print $1}')
native_image_package_sha256=$(sha256sum "$efi_check_dir/native_image.rpm" | awk '{print $1}')
native_image_sha256=$(sha256sum /usr/lib/repart/native_image.py | awk '{print $1}')
require_equal approved_native_image_source_sha256 \
    "$native_image_expected_sha256" "$native_image_source_sha256"
require_equal installed_native_image_matches_rebuilt_rpm "$native_image_package_sha256" "$native_image_sha256"
if ! rpm2cpio /var/lib/repart/al2023-source.rpm | cpio --quiet -i --to-stdout ./reparture-0.1.0.tar.gz \
    > "$efi_check_dir/reparture-source.tar.gz"; then
    echo 'PACKAGE_CHECK_FAILED=extract_pinned_reparture_source_archive' >&2
    exit 1
fi
if ! tar -xOzf "$efi_check_dir/reparture-source.tar.gz" reparture-0.1.0/filesystems.py \
    > "$efi_check_dir/filesystems.source.py"; then
    echo 'PACKAGE_CHECK_FAILED=extract_pinned_filesystems_source' >&2
    exit 1
fi
filesystems_source_sha256=$(sha256sum "$efi_check_dir/filesystems.source.py" | awk '{print $1}')
require_equal approved_filesystems_source_sha256 \
    "$filesystems_expected_sha256" "$filesystems_source_sha256"
if ! rpm2cpio "$package" | cpio --quiet -i --to-stdout ./usr/lib/repart/filesystems.py \
    > "$efi_check_dir/filesystems.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=extract_filesystems_from_rebuilt_rpm' >&2
    exit 1
fi
if [[ ! -s $efi_check_dir/filesystems.rpm ]]; then
    echo 'PACKAGE_CHECK_FAILED=nonempty_filesystems_rpm_payload' >&2
    exit 1
fi
case $(head -n 1 "$efi_check_dir/filesystems.source.py") in
    '#!/usr/bin/env python3')
        case $(head -n 1 "$efi_check_dir/filesystems.rpm") in
            '#!/usr/bin/env python3')
                cp -- "$efi_check_dir/filesystems.source.py" "$efi_check_dir/filesystems.expected.py"
                ;;
            '#!/usr/bin/python3')
                sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' \
                    "$efi_check_dir/filesystems.source.py" > "$efi_check_dir/filesystems.expected.py"
                ;;
            *)
                echo 'PACKAGE_CHECK_FAILED=unexpected_filesystems_rpm_shebang' >&2
                exit 1
                ;;
        esac
        ;;
    *)
        cp -- "$efi_check_dir/filesystems.source.py" "$efi_check_dir/filesystems.expected.py"
        ;;
esac
if ! cmp -s "$efi_check_dir/filesystems.expected.py" "$efi_check_dir/filesystems.rpm"; then
    echo 'PACKAGE_CHECK_FAILED=rebuilt_filesystems_payload_matches_pinned_source' >&2
    diff -u "$efi_check_dir/filesystems.expected.py" "$efi_check_dir/filesystems.rpm" >&2 || true
    exit 1
fi
echo 'PACKAGE_CHECK=rebuilt_filesystems_payload_matches_pinned_source PASS'
filesystems_package_sha256=$(sha256sum "$efi_check_dir/filesystems.rpm" | awk '{print $1}')
filesystems_sha256=$(sha256sum /usr/lib/repart/filesystems.py | awk '{print $1}')
require_equal installed_filesystems_matches_rebuilt_rpm "$filesystems_package_sha256" "$filesystems_sha256"
if ! rpm -V reparture > /var/lib/repart/al2023-reparture-verify.txt; then
    echo 'PACKAGE_CHECK_FAILED=installed_package_verification_command' >&2
    exit 1
fi
if [[ -s /var/lib/repart/al2023-reparture-verify.txt ]]; then
    echo 'PACKAGE_CHECK_FAILED=installed_package_verification_clean' >&2
    cat /var/lib/repart/al2023-reparture-verify.txt >&2
    exit 1
fi
[[ -x /usr/bin/reparture ]] || {
    echo 'PACKAGE_CHECK_FAILED=installed_reparture_cli_executable' >&2
    exit 1
}
reparture version | tee /var/lib/repart/al2023-reparture-version.txt
reparture inventory --json > /var/lib/repart/al2023-native-inventory.json
kernel_release=$(uname -r)
kernel_package=$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "/boot/vmlinuz-$kernel_release")
kernel_package_signature=$(rpm -q --qf '%{SIGPGP:pgpsig}' "$kernel_package")
[[ -n $kernel_package_signature && $kernel_package_signature != '(none)' ]] || {
    echo 'PACKAGE_CHECK_FAILED=installed_kernel_rpm_signature' >&2
    exit 1
}
launcher_sha256=$(sha256sum /usr/bin/reparture | awk '{print $1}')
version_sha256=$(sha256sum /usr/share/reparture/VERSION | awk '{print $1}')
cat > /var/lib/repart/al2023-package-provenance.txt <<RECEIPT
source_rpm_sha256=$(awk '{print $1}' /tmp/repart-stage/source-rpm.sha256)
source_rpm_identity=$source_rpm_identity
package_origin=$package_origin
native_dist=$native_dist
package_identity=$package_identity
package_sha256=$package_sha256
installed_identity=$installed_identity
kernel_release=$kernel_release
kernel_package=$kernel_package
kernel_package_signature=$kernel_package_signature
launcher_sha256=$launcher_sha256
version_sha256=$version_sha256
build_efi_sha256=$build_efi_sha256
build_efi_source_sha256=$build_efi_source_sha256
build_efi_package_sha256=$build_efi_package_sha256
native_image_sha256=$native_image_sha256
native_image_source_sha256=$native_image_source_sha256
native_image_package_sha256=$native_image_package_sha256
filesystems_sha256=$filesystems_sha256
filesystems_source_sha256=$filesystems_source_sha256
filesystems_package_sha256=$filesystems_package_sha256
RECEIPT
install -m 0600 "$package" /var/lib/repart/al2023-reparture.rpm
printf 'RPM_DIST=%s\nRPM_IDENTITY=%s\nRPM_SHA256=%s\n' \
    "$native_dist" "$package_identity" "$package_sha256"
printf 'PACKAGE_ORIGIN=%s\n' "$package_origin"
printf 'BUILD_EFI_SHA256=%s\n' "$build_efi_sha256"
printf 'BUILD_EFI_SOURCE_SHA256=%s\nBUILD_EFI_PACKAGE_SHA256=%s\n' \
    "$build_efi_source_sha256" "$build_efi_package_sha256"
printf 'NATIVE_IMAGE_SHA256=%s\nNATIVE_IMAGE_SOURCE_SHA256=%s\nNATIVE_IMAGE_PACKAGE_SHA256=%s\n' \
    "$native_image_sha256" "$native_image_source_sha256" "$native_image_package_sha256"
printf 'FILESYSTEMS_SHA256=%s\nFILESYSTEMS_SOURCE_SHA256=%s\nFILESYSTEMS_PACKAGE_SHA256=%s\n' \
    "$filesystems_sha256" "$filesystems_source_sha256" "$filesystems_package_sha256"
printf 'KERNEL_RELEASE=%s\nKERNEL_PACKAGE=%s\nKERNEL_PACKAGE_SIGNATURE=%s\n' \
    "$kernel_release" "$kernel_package" "$kernel_package_signature"
cat /var/lib/repart/al2023-package-provenance.txt
cat /var/lib/repart/al2023-native-inventory.json
systemd-analyze --version | sed -n '1p'
if [[ -r /sys/fs/selinux/enforce ]]; then printf 'SELINUX_ENFORCE='; cat /sys/fs/selinux/enforce; else echo SELINUX_ENFORCE=unavailable; fi
echo PRODUCT_EFI_ENTRIES
efibootmgr -v
systemctl is-active sshd.service
df -h / /boot/efi
GUEST
    package_identity=$(sed -n 's/^RPM_IDENTITY=//p' "$run_directory/guest-preparation.log")
    package_sha256=$(sed -n 's/^RPM_SHA256=//p' "$run_directory/guest-preparation.log")
    package_origin=$(sed -n 's/^PACKAGE_ORIGIN=//p' "$run_directory/guest-preparation.log")
    [[ $package_identity == reparture-*.x86_64 && $package_identity == *amzn2023* ]] ||
        fail "native AL2023 RPM identity is unexpected: $package_identity"
    [[ $package_origin == new_native_rebuild ]] ||
        fail "native AL2023 RPM origin is unexpected: $package_origin"
    [[ $package_sha256 =~ ^[a-f0-9]{64}$ ]] || fail 'native AL2023 RPM checksum is invalid'
    fetch_guest_root /var/lib/repart/al2023-reparture.rpm "$run_directory/al2023-reparture.rpm" "$package_sha256"
    [[ $(sha256sum "$run_directory/al2023-reparture.rpm" | cut -d ' ' -f1) == "$package_sha256" ]] ||
        fail 'the retained native AL2023 RPM differs from its guest checksum'
    [[ $(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' \
        "$run_directory/al2023-reparture.rpm") == "$package_identity" ]] ||
        fail 'the retained AL2023 RPM identity differs from its native guest receipt'
    fetch_guest_root /var/lib/repart/al2023-package-provenance.txt "$run_directory/package-provenance.txt"
    build_efi_sha256=$(sed -n 's/^build_efi_sha256=//p' "$run_directory/package-provenance.txt")
    build_efi_source_sha256=$(sed -n 's/^build_efi_source_sha256=//p' "$run_directory/package-provenance.txt")
    build_efi_package_sha256=$(sed -n 's/^build_efi_package_sha256=//p' "$run_directory/package-provenance.txt")
    native_image_sha256=$(sed -n 's/^native_image_sha256=//p' "$run_directory/package-provenance.txt")
    native_image_source_sha256=$(sed -n 's/^native_image_source_sha256=//p' "$run_directory/package-provenance.txt")
    native_image_package_sha256=$(sed -n 's/^native_image_package_sha256=//p' "$run_directory/package-provenance.txt")
    [[ $build_efi_sha256 =~ ^[a-f0-9]{64}$ &&
        $build_efi_package_sha256 == "$build_efi_sha256" &&
        $build_efi_source_sha256 == "$(sha256sum "$project/build-efi.sh" | cut -d ' ' -f1)" ]] ||
        fail 'installed native RPM build-efi.sh differs from the exact rebuilt RPM payload or source'
    [[ $native_image_sha256 =~ ^[a-f0-9]{64}$ &&
        $native_image_package_sha256 == "$native_image_sha256" &&
        $native_image_source_sha256 == "$approved_native_image_source_sha256" &&
        $native_image_source_sha256 == "$(sha256sum "$project/native_image.py" | cut -d ' ' -f1)" ]] ||
        fail 'installed native_image.py differs from the exact approved FAT NLS source or rebuilt RPM payload'
    filesystems_sha256=$(sed -n 's/^filesystems_sha256=//p' "$run_directory/package-provenance.txt")
    filesystems_source_sha256=$(sed -n 's/^filesystems_source_sha256=//p' "$run_directory/package-provenance.txt")
    filesystems_package_sha256=$(sed -n 's/^filesystems_package_sha256=//p' "$run_directory/package-provenance.txt")
    [[ $filesystems_sha256 =~ ^[a-f0-9]{64}$ &&
        $filesystems_source_sha256 == "$approved_filesystems_source_sha256" &&
        $filesystems_package_sha256 == "$filesystems_sha256" ]] ||
        fail 'installed filesystems.py differs from the pinned source RPM payload'
    fetch_guest_root /var/lib/repart/al2023-rpmbuild.log "$run_directory/native-rpmbuild.log"
    fetch_guest_root /var/lib/repart/al2023-native-inventory.json "$run_directory/native-inventory.json"
    fetch_guest_root /var/lib/repart/al2023-reparture-version.txt "$run_directory/reparture-version.txt"
    if [[ $container_workload == 1 ]]; then
        guest_script <<'GUEST' | tee "$run_directory/enforcing-mode-before-plan.log"
set -euo pipefail
setenforce 1
sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
restorecon -v /etc/selinux/config
test "$(getenforce)" = Enforcing
test "$(cat /sys/fs/selinux/enforce)" = 1
printf 'SELINUX_MODE=%s\nSELINUX_ENFORCE=%s\n' "$(getenforce)" "$(cat /sys/fs/selinux/enforce)"
GUEST
        local workload_fixture=$project/fixtures/al2023-container-workload.sh
        local workload_recipe=$run_directory/container-recipe.yaml
        bash "$workload_fixture" rootfs "$run_directory/container-rootfs.tar"
        sha256sum "$run_directory/container-rootfs.tar" > "$run_directory/container-rootfs.sha256"
        copy_guest "$run_directory/container-rootfs.tar" /tmp/repart-stage/container-rootfs.tar
        copy_guest "$workload_fixture" /tmp/repart-stage/al2023-container-workload.sh
        guest_ssh sudo install -m 0755 /tmp/repart-stage/al2023-container-workload.sh \
            /usr/local/sbin/al2023-container-workload
        guest_ssh sudo restorecon -v /usr/local/sbin/al2023-container-workload
        guest_ssh sudo /usr/local/sbin/al2023-container-workload stage /tmp/repart-stage/container-rootfs.tar \
            | tee "$run_directory/container-stage.log"
        python3 - "$recipe" "$workload_recipe" <<'PY'
from pathlib import Path
import sys
import yaml

source, target = map(Path, sys.argv[1:])
recipe = yaml.safe_load(source.read_bytes())
recipe["production"]["units"].extend([
    "docker.service", "containerd.service", "repart-fixture-writer.service", "repart-fixture-writer.timer",
])
target.write_text(yaml.safe_dump(recipe))
PY
        recipe=$workload_recipe
    elif [[ $selinux_enforcing == 1 ]]; then
        guest_ssh sudo dnf -q -y install audit 2>&1 | tee "$run_directory/audit-package-install.log"
        guest_script <<'GUEST' | tee "$run_directory/enforcing-mode-before-plan.log"
set -euo pipefail
systemctl enable --now auditd.service
setenforce 1
sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
restorecon -v /etc/selinux/config
grep -Fxq 'SELINUX=enforcing' /etc/selinux/config
test "$(getenforce)" = Enforcing
test "$(cat /sys/fs/selinux/enforce)" = 1
printf 'SELINUX_MODE=%s\n' "$(getenforce)"
printf 'SELINUX_ENFORCE=%s\n' "$(cat /sys/fs/selinux/enforce)"
printf 'BOOT_ID=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
GUEST
        old_boot_id=$(sed -n 's/^BOOT_ID=//p' "$run_directory/enforcing-mode-before-plan.log")
        guest_ssh sudo systemctl reboot >/dev/null 2>&1 || true
        local new_boot_id elapsed
        new_boot_id=
        for ((elapsed=0; elapsed<120; elapsed+=2)); do
            new_boot_id=$(guest_ssh sudo cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
            [[ -n $new_boot_id && $new_boot_id != "$old_boot_id" ]] && break
            kill -0 "$qemu_pid" 2>/dev/null || fail 'AL2023 exited while rebooting into SELinux enforcing mode'
            sleep 2
        done
        [[ -n $new_boot_id && $new_boot_id != "$old_boot_id" ]] ||
            fail 'AL2023 did not reboot into the persistent SELinux enforcing configuration'
        guest_script <<'GUEST' | tee "$run_directory/enforcing-reboot-verification.log"
set -euo pipefail
test "$(getenforce)" = Enforcing
test "$(cat /sys/fs/selinux/enforce)" = 1
grep -Fxq 'SELINUX=enforcing' /etc/selinux/config
systemctl is-active --quiet auditd.service
auditctl -s
if ! grep -Fq 'type=DAEMON_START' /var/log/audit/audit.log; then
    echo 'no genuine auditd DAEMON_START record exists before the plan is compiled' >&2
    exit 1
fi
audit_record=$(grep -F 'type=DAEMON_START' /var/log/audit/audit.log | tail -n 1)
audit_event_id=$(printf '%s\n' "$audit_record" | sed -n 's/.*msg=audit(\([^)]*\)).*/\1/p')
[[ $audit_event_id =~ ^[0-9]+\.[0-9]+:[0-9]+$ ]]
printf '%s\n' "$audit_event_id" > /var/lib/repart/al2023-audit-proof.event-id
printf '%s\n' "$audit_record" > /var/lib/repart/al2023-audit-proof.record
printf 'SELINUX_MODE=%s\nSELINUX_ENFORCE=%s\nBOOT_ID=%s\n' \
    "$(getenforce)" "$(cat /sys/fs/selinux/enforce)" "$(cat /proc/sys/kernel/random/boot_id)"
printf 'AUDIT_EVENT_ID=%s\nAUDIT_EVENT=%s\n' "$audit_event_id" "$audit_record"
GUEST
        wc -c < "$run_directory/reconstruction.serial.log" > "$run_directory/enforcing-serial-start.offset"
        fetch_guest_root /var/lib/repart/al2023-audit-proof.event-id \
            "$run_directory/enforcing-audit-proof-event-id.txt"
        fetch_guest_root /var/lib/repart/al2023-audit-proof.record \
            "$run_directory/enforcing-audit-proof-before.raw"
    fi
    guest_script <<'GUEST' | tee "$run_directory/xfs-stripe-dry-run.log"
set -euo pipefail
test "$(findmnt -n -o FSTYPE --target /run)" = tmpfs
scratch=$(mktemp /run/reparture-xfs-stripe-dry-run.XXXXXX)
trap 'rm -f -- "$scratch"' EXIT
truncate -s 1G "$scratch"
printf 'stock_xfsprogs=%s\n' "$(rpm -qf "$(command -v mkfs.xfs)")"
mkfs.xfs -N -f -b size=4096 -s size=4096 \
    -l version=2,lazy-count=1,sunit=32 \
    -d sunit=1024,swidth=1024 "$scratch"
GUEST
    guest_ssh mkdir -p /tmp/repart-stage
    copy_guest "$recipe" /tmp/repart-stage/recipe.yaml
    copy_guest "$run_directory/prepared-directory.txt" /tmp/repart-stage/prepared-directory.txt
    guest_script <<'GUEST'
set -euo pipefail
install -m 0600 /tmp/repart-stage/recipe.yaml /var/lib/repart/recipe.yaml
install -m 0600 /tmp/repart-stage/prepared-directory.txt /var/lib/repart/al2023-prepared-directory.txt
reparture inventory --json > /var/lib/repart/al2023-preparation-inventory.json
prepared_directory=$(</var/lib/repart/al2023-prepared-directory.txt)
test ! -e "$prepared_directory"
GUEST
    probe_script=$run_directory/al2023-admission-probe
    probe_unit=repart-fixture-admission-probe.service
    cat > "$probe_script" <<'PROBE'
#!/usr/bin/bash
set -euo pipefail
prepared_directory=$(</var/lib/repart/al2023-prepared-directory.txt)
transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' \
    "$prepared_directory/plan.json")
[[ $transaction =~ ^[a-f0-9]{32}$ ]] || {
    echo 'fixture gate denied: no valid prepared transaction exists' >&2
    exit 1
}
marker=/etc/repart/$transaction/admitted.json
[[ -s $marker ]] || {
    echo "fixture gate denied: transaction $transaction has no admission marker" >&2
    exit 1
}
selinux_enforcing=unavailable
[[ ! -r /sys/fs/selinux/enforce ]] || selinux_enforcing=$(</sys/fs/selinux/enforce)
exec_context=unavailable
[[ ! -r /proc/self/attr/current ]] || exec_context=$(</proc/self/attr/current)
exec_context=$(printf '%s' "$exec_context" | tr ' ' '_')
boot_id=$(</proc/sys/kernel/random/boot_id)
marker_sha256=$(sha256sum "$marker" | cut -d ' ' -f1)
printf 'transaction=%s admitted=yes marker_sha256=%s selinux_enforcing=%s exec_context=%s boot_id=%s\n' \
    "$transaction" "$marker_sha256" "$selinux_enforcing" "$exec_context" "$boot_id" \
    >> /var/lib/repart/al2023-admission-probe.log
PROBE
    chmod 0755 "$probe_script"
    local probe_definition=$run_directory/al2023-admission-probe.service
    cat > "$probe_definition" <<UNIT
[Unit]
Description=Disposable AL2023 storage admission probe

[Service]
Type=oneshot
ExecStart=/usr/local/bin/al2023-admission-probe
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
    copy_guest "$probe_script" /tmp/repart-stage/al2023-admission-probe
    copy_guest "$probe_definition" /tmp/repart-stage/al2023-admission-probe.service
    guest_script <<'GUEST' | tee "$run_directory/admission-probe-setup.log"
set -euo pipefail
probe_unit=repart-fixture-admission-probe.service
if systemctl is-active --quiet "$probe_unit"; then
    systemctl stop "$probe_unit"
fi
if systemctl is-failed --quiet "$probe_unit"; then
    systemctl reset-failed "$probe_unit"
fi
install -d -m 0755 /etc/repart
install -m 0755 /tmp/repart-stage/al2023-admission-probe /usr/local/bin/al2023-admission-probe
install -m 0644 /tmp/repart-stage/al2023-admission-probe.service /etc/systemd/system/repart-fixture-admission-probe.service
restorecon -v /usr/local/bin/al2023-admission-probe /etc/systemd/system/repart-fixture-admission-probe.service
systemctl enable repart-fixture-admission-probe.service
systemctl daemon-reload
systemctl is-enabled repart-fixture-admission-probe.service
if systemctl is-active --quiet repart-fixture-admission-probe.service; then
    echo 'fixture admission probe unexpectedly started before install' >&2
    exit 1
fi
GUEST
    guest_ssh sudo /usr/bin/reparture prepare /var/lib/repart/recipe.yaml "$prepared_directory" \
        2>&1 | tee "$run_directory/native-prepare.log"
    activation_digest=$(sed -n 's/^approval SHA-256: \([a-f0-9]\{64\}\)$/\1/p' \
        "$run_directory/native-prepare.log")
    [[ $activation_digest =~ ^[a-f0-9]{64}$ ]] ||
        fail 'installed Reparture did not report the prepared activation SHA-256'
    printf '%s\n' "$activation_digest" > "$run_directory/activation.sha256"
    fetch_guest_root "$prepared_directory/plan.json" "$plan"
    transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$plan")
    fetch_guest_root "$prepared_directory/PREPARATION.json" "$run_directory/PREPARATION.json"
    fetch_guest_root "$prepared_directory/activation/activation.json" "$run_directory/activation.json"
    fetch_guest_root "$prepared_directory/activation/image.json" "$run_directory/native-image.json"
    fetch_guest_root /var/lib/repart/al2023-reparture-verify.txt "$run_directory/reparture-rpm-verify.txt"
    python3 - "$plan" "$run_directory/PREPARATION.json" "$run_directory/activation.json" \
        "$run_directory/native-image.json" "$run_directory/package-provenance.txt" \
        "$run_directory/source-rpm.sha256" "$run_directory/source-rpm-identity.txt" \
        "$activation_digest" "$run_directory/native-generation.json" \
        "$approved_native_image_source_sha256" "$approved_filesystems_source_sha256" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

plan_path, preparation_path, activation_path, image_path, package_path, source_hash_path, source_identity_path = map(Path, sys.argv[1:8])
approval = sys.argv[8]
output_path = Path(sys.argv[9])
native_image_source_sha256, filesystems_source_sha256 = sys.argv[10:12]
plan = json.loads(plan_path.read_bytes())
preparation = json.loads(preparation_path.read_bytes())
activation_bytes = activation_path.read_bytes()
activation = json.loads(activation_bytes)
image = json.loads(image_path.read_bytes())
package = dict(line.strip().split("=", 1) for line in package_path.read_text().splitlines() if "=" in line)
source_rpm_hash = source_hash_path.read_text().split()[0]
source_rpm_identity = source_identity_path.read_text().strip()
activation_hash = hashlib.sha256(activation_bytes).hexdigest()
files = activation["files"]
distribution = image["native_distribution"]
kernel_packages = image["kernel_packages"]
if (activation_hash != approval or preparation["activation_sha256"] != approval
        or preparation["plan_sha256"] != hashlib.sha256(plan_path.read_bytes()).hexdigest()):
    raise SystemExit("prepared CLI receipt does not bind the printed approval SHA and exact plan")
if (distribution["id"] != "amzn" or distribution["version_id"] != "2023"
        or image["kernel_release"] != plan["production_distribution"]["running_kernel"]
        or package.get("source_rpm_sha256") != source_rpm_hash
        or package.get("source_rpm_identity") != source_rpm_identity
        or package.get("package_identity", "").split(".")[-1] != "x86_64"
        or "amzn2023" not in package.get("package_identity", "")):
    raise SystemExit("native activation, installed AL2023 package, or stock kernel identity differs")
if (kernel_packages.get("source") != "installed"
        and (not isinstance(kernel_packages.get("source"), dict)
             or kernel_packages["source"].get("distribution", {}).get("id") != "amzn")):
    raise SystemExit("maintenance kernel was not qualified from installed or native Amazon Linux packages")
required_fat_modules = {"vfat", "nls_ascii", "nls_cp437"}
if not required_fat_modules.issubset(image.get("modules", ())):
    raise SystemExit("native AL2023 maintenance image omitted modules required by the stock FAT defaults")
if files["image.json"]["sha256"] != hashlib.sha256(image_path.read_bytes()).hexdigest():
    raise SystemExit("activation does not bind the native kernel provenance manifest")
filesystems_sha256 = package.get("filesystems_sha256")
if (package.get("native_image_source_sha256") != native_image_source_sha256
        or package.get("native_image_package_sha256") != package.get("native_image_sha256")
        or package.get("filesystems_source_sha256") != filesystems_source_sha256
        or package.get("filesystems_package_sha256") != filesystems_sha256
        or image["sources"].get("filesystems.py", {}).get("sha256") != filesystems_sha256):
    raise SystemExit("native package source and runtime modules differ from the approved SRPM")
for source_name, package_field in (("reparture", "launcher_sha256"), ("VERSION", "version_sha256")):
    if image["sources"][source_name]["sha256"] != package[package_field]:
        raise SystemExit(f"native recovery base does not bind the installed package {source_name} bytes")
for name in ("plan.json", "image.json", "maintenance.efi", "selector.efi"):
    if name not in files:
        raise SystemExit(f"activation is missing expected native UEFI asset {name}")
result = {
    "version": 1,
    "transaction": plan["transaction"],
    "plan_sha256": hashlib.sha256(plan_path.read_bytes()).hexdigest(),
    "source_rpm_sha256": source_rpm_hash,
    "source_rpm_identity": source_rpm_identity,
    "package_identity": package["package_identity"],
    "package_sha256": package["package_sha256"],
    "native_image_sha256": package["native_image_sha256"],
    "native_image_source_sha256": package["native_image_source_sha256"],
    "native_image_package_sha256": package["native_image_package_sha256"],
    "filesystems_sha256": package["filesystems_sha256"],
    "filesystems_source_sha256": package["filesystems_source_sha256"],
    "filesystems_package_sha256": package["filesystems_package_sha256"],
    "activation_sha256": activation_hash,
    "activation_files": files,
    "native_distribution": distribution,
    "kernel_release": image["kernel_release"],
    "kernel_packages": kernel_packages,
    "maintenance_image_sha256": files["maintenance.efi"]["sha256"],
    "selector_sha256": files["selector.efi"]["sha256"],
}
Path(output_path).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
print(json.dumps(result, sort_keys=True))
PY
    fi
    guest_script <<'GUEST' | tee "$run_directory/pre-admission-denial.log"
set -euo pipefail
prepared_directory=$(</var/lib/repart/al2023-prepared-directory.txt)
transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' \
    "$prepared_directory/plan.json")
marker=/etc/repart/$transaction/admitted.json
if [[ -e $marker ]]; then
    echo "new transaction $transaction already has an admission marker" >&2
    exit 1
fi
pretest_unit=repart-fixture-pre-admission-$transaction.service
if systemd-run --quiet --wait --collect --unit="$pretest_unit" \
        --property=Type=exec \
    /usr/local/bin/al2023-admission-probe; then
    echo "fixture admission probe unexpectedly ran for unadmitted transaction $transaction" >&2
    exit 1
else
    pre_status=$?
fi
test "$pre_status" -ne 0
denial=/var/lib/repart/pre-admission-denial-$transaction.log
journalctl --no-pager --output=cat --unit="$pretest_unit" > "$denial"
grep -Fq "fixture gate denied: transaction $transaction has no admission marker" "$denial"
if [[ -f /var/lib/repart/al2023-admission-probe.log ]] && \
        grep -Fq "transaction=$transaction admitted=yes" /var/lib/repart/al2023-admission-probe.log; then
    echo "fixture admission probe wrote an admission record before transaction $transaction was admitted" >&2
    exit 1
fi
cat "$denial"
printf 'PRE_ADMISSION_TRANSACTION=%s\nPRE_ADMISSION_SYSTEMD_EXIT=%s\n' "$transaction" "$pre_status"
GUEST
    grep -Fq "transaction $transaction has no admission marker" "$run_directory/pre-admission-denial.log" ||
        fail 'systemd pre-admission probe did not deny the planned transaction'
    guest_ssh sudo mkdir -p /run/repart-media
    guest_script <<'GUEST' | tee "$run_directory/local-media-mount.log"
set -euo pipefail
if findmnt -n --mountpoint /run/repart-media; then
    echo 'the recovery USB must be unmounted before the first approved apply' >&2
    exit 1
fi
echo 'recovery USB is unmounted before approved apply'
GUEST
    du -sxB1 "$lab" \
        | awk '{print "allocated_bytes_before_approved_apply=" $1}' \
        | tee "$run_directory/lab-allocation-before-approved-apply.txt"
    if guest_ssh sudo /usr/bin/reparture apply /var/lib/repart/recipe.yaml \
        --prepared-dir "$prepared_directory" --approve "$activation_digest" --reboot \
        2>&1 | tee "$run_directory/native-apply-reboot.log"; then
        :
    else
        apply_status=$?
        grep -Fq 'reparture: requesting the planned reboot into maintenance' \
            "$run_directory/native-apply-reboot.log" ||
            fail "installed Reparture failed before confirming the approved maintenance reboot (exit $apply_status)"
    fi
    wait_for_guest_text 'repart: maintenance kernel' 900
    wait_for_guest_admission "$transaction" "$probe_unit" 1800 reconstruction
    if [[ $container_workload == 1 ]]; then
        guest_ssh sudo /usr/local/sbin/al2023-container-workload verify "$transaction" \
            | tee "$run_directory/container-verification.log"
        fetch_guest_root /var/lib/repart/inventory.json "$run_directory/full-stock-inventory.json"
    fi
    if [[ $selinux_enforcing == 1 ]]; then
        verify_enforcing_guest reconstruction-candidate
    fi
    finalize_production "$transaction" "$p127_sha" "$mbr_sha" "$probe_unit" \
        "$run_directory/workflow-result.txt" "$selinux_enforcing" reconstruction
}

resume_production() {
    [[ -s $run_directory/target-overlay.qcow2 && -s $run_directory/approved-plan.json && \
        -s $run_directory/efi-checksums.txt ]] || fail 'run a reconstruction attempt first'
    [[ ! -e $run_directory/resume-production.serial.log ]] || fail 'production resume already ran for this overlay'
    local plan transaction p127_sha mbr_sha probe_unit
    plan=$run_directory/approved-plan.json
    transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$plan")
    p127_sha=$(cat "$run_directory/p127-source.sha256")
    mbr_sha=$(cat "$run_directory/mbr-source.sha256")
    probe_unit=repart-fixture-admission-probe.service
    start_guest resume-production 23986
    wait_for_guest_admission "$transaction" "$probe_unit" 1800 resume-production
    if [[ $selinux_enforcing == 1 ]]; then
        verify_enforcing_guest resume-candidate
    fi
    finalize_production "$transaction" "$p127_sha" "$mbr_sha" "$probe_unit" \
        "$run_directory/resumed-production-result.txt" "$selinux_enforcing" resume-production
}

cleanup_production() {
    [[ -s $run_directory/target-overlay.qcow2 && -s $run_directory/approved-plan.json && \
        -s $run_directory/production-acceptance.txt && -s $run_directory/production-reboot.txt && \
        -s $run_directory/production-reboot-acceptance.txt ]] ||
        fail 'verified reconstruction and an ordinary production reboot are required before cleanup'
    [[ ! -e $run_directory/cleanup-production-retry.serial.log ]] || fail 'production cleanup retry already ran for this overlay'
    local plan transaction probe_unit package_identity
    plan=$run_directory/approved-plan.json
    transaction=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction"])' "$plan")
    probe_unit=repart-fixture-admission-probe.service
    start_guest cleanup-production-retry 23988
    wait_for_guest_admission "$transaction" "$probe_unit" 600 cleanup-production-retry
    guest_ssh sudo test -s "/etc/repart/$transaction/admitted.json" ||
        fail 'the existing generation is not admitted; refusing boot cleanup'
    guest_ssh sudo systemctl is-active --quiet "$probe_unit" ||
        fail 'the actual production admission probe is not active'
    package_identity=$(guest_ssh sudo rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' reparture)
    [[ $package_identity == reparture-*.x86_64 && $package_identity == *amzn2023* ]] ||
        fail "the installed AL2023 Reparture package identity is unexpected: $package_identity"
    guest_ssh sudo rpm -V reparture > "$run_directory/reparture-rpm-verify-before-cleanup.txt"
    [[ ! -s $run_directory/reparture-rpm-verify-before-cleanup.txt ]] ||
        fail 'installed Reparture package files differ before cleanup'
    guest_ssh sudo efibootmgr --verbose > "$run_directory/cleanup-efi-before.txt"
    grep -Eq '^Boot[0-9A-Fa-f]{4}\*?[[:space:]]+EFI Internal Shell([[:space:]]|$)' \
        "$run_directory/cleanup-efi-before.txt" || fail 'the expected firmware-owned EFI Internal Shell entry is absent before cleanup'
    guest_ssh sudo /usr/bin/reparture cleanup \
        "/etc/repart/$transaction/plan.json" --confirm-healthy \
        2>&1 | tee "$run_directory/cleanup-retry-output.txt"
    guest_ssh sudo efibootmgr --verbose > "$run_directory/cleanup-efi-after.txt"
    grep -Eq '^Boot[0-9A-Fa-f]{4}\*?[[:space:]]+EFI Internal Shell([[:space:]]|$)' \
        "$run_directory/cleanup-efi-after.txt" || fail 'cleanup removed the firmware-owned EFI Internal Shell entry'
    grep -E '^Boot[0-9A-Fa-f]{4}\*?[[:space:]]+EFI Internal Shell([[:space:]]|$)' \
        "$run_directory/cleanup-efi-before.txt" > "$run_directory/cleanup-efi-shell-before.txt"
    grep -E '^Boot[0-9A-Fa-f]{4}\*?[[:space:]]+EFI Internal Shell([[:space:]]|$)' \
        "$run_directory/cleanup-efi-after.txt" > "$run_directory/cleanup-efi-shell-after.txt"
    cmp -s "$run_directory/cleanup-efi-shell-before.txt" "$run_directory/cleanup-efi-shell-after.txt" ||
        fail 'the set of firmware-owned EFI Internal Shell entries changed during cleanup'
    if grep -Fq "Repart $transaction" "$run_directory/cleanup-efi-after.txt"; then
        fail 'the transaction EFI boot option remains after cleanup'
    fi
    guest_ssh sudo python3 - "$transaction" <<'GUEST' | tee "$run_directory/cleanup-state.txt"
import json
import sys
from pathlib import Path

transaction = sys.argv[1]
receipt = json.loads(Path("/var/lib/repart", transaction, "boot-cleanup.json").read_text())
if receipt.get("status") != "complete":
    raise SystemExit(f"cleanup receipt is not complete: {receipt.get('status')!r}")
if receipt.get("phase") != "complete":
    raise SystemExit(f"cleanup receipt phase is not complete: {receipt.get('phase')!r}")
print(json.dumps(receipt, indent=2, sort_keys=True))
GUEST
    guest_ssh sudo systemctl is-active sshd.service > "$run_directory/sshd-after-cleanup-retry.txt"
    guest_ssh sudo systemctl is-active "$probe_unit" > "$run_directory/admission-probe-after-cleanup-retry.txt"
    guest_ssh sudo rpm -V reparture > "$run_directory/reparture-rpm-verify-after-cleanup.txt"
    [[ ! -s $run_directory/reparture-rpm-verify-after-cleanup.txt ]] ||
        fail 'installed Reparture package files differ after cleanup'
    guest_ssh sudo rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' reparture \
        > "$run_directory/reparture-package-after-cleanup.txt"
    [[ $(<"$run_directory/reparture-package-after-cleanup.txt") == "$package_identity" ]] ||
        fail 'the installed Reparture package identity changed during cleanup'
    printf 'Installed Reparture CLI cleanup completed; the firmware-owned EFI Internal Shell entry survived.\n' \
        | tee "$run_directory/cleanup-production-result.txt"
    stop_guest
}


uki_probe() {
    [[ -d $run_directory && -s $run_directory/target-overlay.qcow2 ]] ||
        fail 'prepare a disposable run first'
    [[ ! -e $run_directory/uki-probe.serial.log ]] || fail 'the UKI probe already ran on this disposable overlay'
    [[ -f $ukify_source && ! -L $ukify_source ]] || fail '--ukify must name an existing regular file'
    local observed repo guest_script_path verifier
    observed=$(sha256sum "$ukify_source" | cut -d ' ' -f1)
    [[ $observed == "$ukify_sha256" ]] || fail "the ukify digest differs from --ukify-sha256 (observed $observed)"
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    guest_script_path=$repo/fixtures/al2023-uki-probe.sh
    verifier=$repo/fixtures/al2023-verify-uki.py
    [[ -f $guest_script_path && -f $verifier ]] || fail 'the AL2023 UKI probe helper is missing'
    install -m 0600 -- "$ukify_source" "$run_directory/ukify-v255.22"
    install -m 0600 -- "$guest_script_path" "$run_directory/al2023-uki-probe.sh"
    install -m 0600 -- "$verifier" "$run_directory/al2023-verify-uki.py"
    printf '%s  ukify-v255.22\n' "$observed" > "$run_directory/ukify-v255.22.sha256"
    printf 'source=%s\nsha256=%s\ncommit=%s\n' "$ukify_source" "$observed" \
        '356c54394add8c6a1d52773852c23656590dc33b' > "$run_directory/ukify-v255.22.provenance.txt"
    start_guest uki-probe 23985 yes
    guest_ssh install -d -m 0700 /tmp/repart-stage
    copy_guest "$run_directory/ukify-v255.22" /tmp/repart-stage/ukify
    copy_guest "$run_directory/ukify-v255.22.sha256" /tmp/repart-stage/ukify.sha256
    copy_guest "$run_directory/al2023-uki-probe.sh" /tmp/repart-stage/al2023-uki-probe.sh
    copy_guest "$run_directory/al2023-verify-uki.py" /tmp/repart-stage/al2023-verify-uki.py
    guest_script < "$run_directory/al2023-uki-probe.sh" | tee "$run_directory/uki-probe.txt"
    fetch_guest /tmp/repart-stage/package-verify.txt "$run_directory/native-package-verify.txt"
    fetch_guest /tmp/repart-stage/cmdline.txt "$run_directory/native-uki-cmdline.txt"
    fetch_guest /tmp/repart-stage/native-probe.efi "$run_directory/native-uki-probe.efi"
    sha256sum "$run_directory/native-uki-probe.efi" "$run_directory/native-uki-cmdline.txt" \
        > "$run_directory/native-uki-artifacts.sha256"
    stop_guest
}

packages() {
    [[ -d $run_directory && -s $run_directory/target-overlay.qcow2 ]] ||
        fail 'prepare a disposable run first'
    [[ ! -e $run_directory/packages.serial.log ]] || fail 'package discovery already ran'
    local repo project
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    project=$repo
    start_guest packages 23983 yes
    guest_ssh install -d -m 0700 /tmp/repart-stage/gnu-efi-test
    copy_guest "$project/build-efi.sh" /tmp/repart-stage/gnu-efi-test/build-efi.sh
    copy_guest "$project/selector-efi.c" /tmp/repart-stage/gnu-efi-test/selector-efi.c
    copy_guest "$project/test-gnu-efi-linking.sh" /tmp/repart-stage/gnu-efi-test/test-gnu-efi-linking.sh
    guest_script <<'GUEST' | tee "$run_directory/packages.txt"
set -eu
chmod 0755 /tmp/repart-stage/gnu-efi-test/build-efi.sh /tmp/repart-stage/gnu-efi-test/test-gnu-efi-linking.sh
echo DNF_VERSION
dnf --version
echo SYSTEMD_PACKAGE
rpm -q systemd
echo REPARTURE_PACKAGE
rpm -q reparture || true
echo REPARTURE_BUILDER_PATH
if [[ -f /usr/lib/repart/build-efi.sh ]]; then
    rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' /usr/lib/repart/build-efi.sh
    sha256sum /usr/lib/repart/build-efi.sh
else
    echo /usr/lib/repart/build-efi.sh-unavailable
fi
echo EXPECTED_BUILDER_INPUT
if [[ -f /tmp/repart-stage/build-efi.expected.sh ]]; then
    sha256sum /tmp/repart-stage/build-efi.expected.sh
else
    echo expected-build-efi-unavailable
fi
echo REPARTURE_RPM_VERIFY
rpm -V reparture || true
echo UKIFY_COMMAND
command -v ukify || true
echo EFI_STUB
if [[ -e /usr/lib/systemd/boot/efi/linuxx64.efi.stub ]]; then
    stat -c '%n %s bytes' /usr/lib/systemd/boot/efi/linuxx64.efi.stub
    rpm -qf /usr/lib/systemd/boot/efi/linuxx64.efi.stub || true
else
    echo unavailable
fi
echo UKIFY_REPOSITORY_PROVIDER
dnf -q repoquery --whatprovides '*/ukify' || true
echo EFI_STUB_REPOSITORY_PROVIDER
dnf -q repoquery --whatprovides '*/linuxx64.efi.stub' || true
echo GNU_EFI_PACKAGES
rpm -q gnu-efi gnu-efi-devel
echo GNU_EFI_DEVEL_FILE_LIST
rpm -ql gnu-efi-devel
echo GNU_EFI_RUNTIME_FILE_LIST
rpm -ql gnu-efi
echo GNU_EFI_COMPAT_PACKAGE
rpm -q gnu-efi-compat
echo GNU_EFI_COMPAT_FILE_LIST
rpm -ql gnu-efi-compat
echo GCC_LIBRARY_PATHS
printf 'GCC_MULTIARCH=%s\n' "$(gcc -print-multiarch 2>/dev/null || true)"
printf 'GCC_LIBGCC=%s\n' "$(gcc -print-libgcc-file-name)"
printf 'LIBRARY_PATH=%s\n' "${LIBRARY_PATH-<unset>}"
gcc -print-multiarch
gcc -print-search-dirs
ld -v
echo GNU_EFI_OBJECT_AND_ARCHIVE_TYPES
efi_paths=$(rpm -ql gnu-efi gnu-efi-devel gnu-efi-compat | grep -E '/(crt0-efi-x86_64\.o|crt0\.o|elf_x86_64_efi\.lds|efi\.lds|libefi\.a|libgnuefi\.a)$' | sort -u)
while IFS= read -r path; do
    [[ -e $path || -L $path ]] || continue
    resolved=$(readlink -f -- "$path")
    echo "EFI_FILE=$path"
    echo "EFI_REALPATH=$resolved"
    rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$path"
    rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$resolved"
    stat -c '%n %F %a' "$path"
    readlink -- "$path" || true
    case $resolved in
        *.o) readelf -h "$resolved" | grep -E 'Class:|Machine:' ;;
        *.a)
            ar t "$resolved"
            objdump -f "$resolved"
            ;;
        *.lds) sed -n '1,8p' "$resolved" ;;
    esac
done <<< "$efi_paths"
for query in python3.11 python3.11-pyyaml python3.11-PyYAML python3-pyyaml efibootmgr gcc gnu-efi-devel systemd-ukify ukify systemd-boot grub2-tools xfsdump; do
    echo "DNF_QUERY=$query"
    dnf --quiet list available "$query" || true
done
bash /tmp/repart-stage/gnu-efi-test/test-gnu-efi-linking.sh \
    /tmp/repart-stage/gnu-efi-test/selector.efi
GUEST
    fetch_guest /tmp/repart-stage/gnu-efi-test/selector.efi "$run_directory/gnu-efi-selector-probe.efi"
    sha256sum "$run_directory/gnu-efi-selector-probe.efi" \
        > "$run_directory/gnu-efi-selector-probe.sha256"
    stop_guest
}

case $action in
    prepare) prepare ;;
    inventory) inventory ;;
    uki-probe) uki_probe ;;
    reconstruct) reconstruct ;;
    reconstruct-enforcing) selinux_enforcing=1; reconstruct ;;
    reconstruct-containers) selinux_enforcing=1; container_workload=1; reconstruct ;;
    resume-production) resume_production ;;
    resume-production-enforcing) selinux_enforcing=1; resume_production ;;
    cleanup-production) cleanup_production ;;
    packages) packages ;;
    *) usage ;;
esac
