#!/usr/bin/env bash
set -euo pipefail

if (( $# < 2 || $# > 3 )); then
    echo 'Usage: test-isolated-nfs.sh BASE_DIRECTORY RUN_DIRECTORY [NFS_VERSION]' >&2
    exit 2
fi
base=$(realpath -e -- "$1")
work=$(realpath -m -- "$2")
version=${3:-4.2}
[[ $version =~ ^4\.[012]$ ]] || { echo 'NFS_VERSION must be 4.0, 4.1 or 4.2' >&2; exit 2; }
parent=$(dirname -- "$work")
mkdir -p -- "$parent"
mkdir -- "$work"
work=$(realpath -e -- "$work")
here=$(cd -- "$(dirname -- "$0")" && pwd)
export_directory=$work/nfs-export
mkdir -- "$export_directory"

kernel=$base/vmlinuz
base_image=$base/base.img
initrd=$work/nfs-smoke.img
[[ -s $kernel && -s $base_image ]] || { echo 'build the Fedora maintenance image first' >&2; exit 1; }

# The base image is zstd-compressed cpio. Expand it before appending the second
# archive so the kernel sees one ordinary initramfs with both file lists.
zstd --quiet --decompress --stdout "$base_image" > "$initrd"
mkdir -- "$work/overlay"
install -m 0755 "$here/nfs-smoke-init" "$work/overlay/init-nfs-smoke"
(
    cd -- "$work/overlay"
    printf '%s\n' init-nfs-smoke | cpio --quiet -o -H newc
) >> "$initrd"

timeout 90 bash "$here/isolated-nfs.sh" "$export_directory" -- \
    qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
    -display none -monitor none -no-reboot -serial "file:$work/guest.log" \
    -kernel "$kernel" -initrd "$initrd" \
    -append "console=tty0 console=ttyS0,115200 rdinit=/init-nfs-smoke repart.nfsvers=$version panic=2" \
    -netdev 'user,id=net0,ipv6=off,guestfwd=tcp:10.0.2.254:2049-cmd:nc 127.0.0.1 2049' \
    -device virtio-net-pci,netdev=net0

grep -F "isolated-nfs-test: GUEST NFSv$version WRITE VERIFIED" "$work/guest.log"
[[ $(< "$export_directory/qemu-smoke") == "NFSv$version client passed through QEMU user networking" ]]
printf 'isolated-nfs-test: donor readback passed\n'
