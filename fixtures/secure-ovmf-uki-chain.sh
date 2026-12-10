#!/usr/bin/env bash
set -euo pipefail

lab=$(realpath -m -- "${REPART_LAB_DIR:-/var/lib/reparture-lab}")
[[ $lab != / ]] || { echo 'REPART_LAB_DIR cannot be the filesystem root' >&2; exit 2; }
kernel=$lab/vendor/root/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz
base=$lab/base/base.img
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
efi_code=/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd

if (( $# != 1 )) || [[ $1 != "$lab"/* ]]; then
    echo "Usage: $0 $lab/<prepared-secure-ovmf-run>" >&2
    exit 2
fi

prepared=$(realpath -e -- "$1")
[[ $prepared == "$lab"/* ]] || {
    echo 'secure-ovmf-uki-chain: run directory escapes the disposable lab' >&2
    exit 1
}
for required in "$prepared/DB.key" "$prepared/DB.crt" "$prepared/OVMF_VARS.secure.fd" "$kernel" "$base" "$stub"; do
    [[ -r $required ]] || {
        echo "secure-ovmf-uki-chain: missing required file $required" >&2
        exit 1
    }
done
for tool in dnf rpm rpmkeys rpm2cpio cpio tar ukify grub2-mkimage sbsign sbverify sfdisk \
    losetup udevadm mount umount mkfs.fat mkfs.ext4 qemu-system-x86_64; do
    command -v "$tool" >/dev/null || {
        echo "secure-ovmf-uki-chain: missing test dependency $tool" >&2
        exit 1
    }
done

work=$prepared/uki-chain
mkdir -m 0700 -- "$work"
mkdir -- "$work/overlay" "$work/esp" "$work/root" "$work/grub-memdisk"
shim_vendor=$lab/vendor/shim
shim_rpm=$(find "$shim_vendor" -maxdepth 1 -type f -name 'shim-x64-*.rpm' -print -quit)
if [[ -z $shim_rpm ]]; then
    mkdir -p "$shim_vendor"
    dnf download --destdir="$shim_vendor" shim-x64
    shim_rpm=$(find "$shim_vendor" -maxdepth 1 -type f -name 'shim-x64-*.rpm' -print -quit)
fi
[[ -n $shim_rpm ]] || {
    echo 'secure-ovmf-uki-chain: Fedora shim package was not downloaded' >&2
    exit 1
}
rpmkeys --checksig "$shim_rpm"
shim_evr=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$shim_rpm")
shim_root=$shim_vendor/root-$shim_evr
if [[ ! -d $shim_root ]]; then
    mkdir -p "$shim_root"
    (cd "$shim_root" && rpm2cpio "$shim_rpm" | cpio --quiet -idm)
fi
shim=$(find "$shim_root/usr/lib/efi/shim" -type f -name shimx64.efi -print -quit)
mokmanager=$(find "$shim_root/usr/lib/efi/shim" -type f -name mmx64.efi -print -quit)
[[ -n $shim && -n $mokmanager ]] || {
    echo 'secure-ovmf-uki-chain: Fedora shim package lacks its x64 boot files' >&2
    exit 1
}
rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$shim_rpm" > "$work/shim-source.txt"
declare -a loops=() mounts=()
cleanup() {
    local index
    for ((index=${#mounts[@]}-1; index>=0; index--)); do
        mountpoint -q "${mounts[index]}" && umount "${mounts[index]}"
    done
    for device in "${loops[@]}"; do
        losetup -d "$device"
    done
}
trap cleanup EXIT

release=${kernel%/vmlinuz}
release=${release##*/}
cat > "$work/overlay/init" <<'INIT'
#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
printf 'SECURE-BOOT-UKI-BOOTED %s\n' "$(uname -r)" > /dev/console
sync
exec /usr/sbin/busybox poweroff -f
INIT
chmod 0755 "$work/overlay/init"
cp --reflink=never -- "$prepared/OVMF_VARS.secure.fd" "$work/OVMF_VARS.shim.fd"
chmod 0600 "$work/OVMF_VARS.shim.fd"
grub_evr=$(rpm -q --qf '%{VERSION}-%{RELEASE}' grub2-tools)
grub_version=$(rpm -q --qf '%{VERSION}' grub2-tools)
cat > "$work/grub.sbat" <<SBAT
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
grub,5,Free Software Foundation,grub,$grub_version,https://www.gnu.org/software/grub/
grub.rh,2,Red Hat,grub2,$grub_evr,mailto:secalert@redhat.com
SBAT
cat "$base" > "$work/initramfs.img"
padding=$(( -$(stat -c %s "$base") & 3 ))
if (( padding )); then
    dd if=/dev/zero bs=1 count="$padding" status=none >> "$work/initramfs.img"
fi
(cd "$work/overlay" && printf 'init\n' | cpio --quiet -o -H newc) >> "$work/initramfs.img"
ukify build --stub "$stub" --linux "$kernel" --initrd "$work/initramfs.img" \
    --uname "$release" --cmdline 'console=tty0 console=ttyS0,115200n8' \
    --output "$work/maintenance.unsigned.efi"
ukify build --stub "$stub" --linux "$kernel" --initrd "$work/initramfs.img" \
    --uname "$release" --cmdline 'console=tty0 console=ttyS0,115200n8' \
    --secureboot-private-key "$prepared/DB.key" \
    --secureboot-certificate "$prepared/DB.crt" \
    --output "$work/maintenance.efi"
sbverify --cert "$prepared/DB.crt" "$work/maintenance.efi"

disk_sectors=393216
esp_start=2048
esp_size=32768
root_start=$((esp_start + esp_size + 2048))
root_size=327680
create_disk() {
    local image=$1 loop
    truncate -s "$((disk_sectors * 512))" "$image"
    {
        printf 'label: gpt\nunit: sectors\n\n'
        printf 'start=%d, size=%d, type=U\n' "$esp_start" "$esp_size"
        printf 'start=%d, size=%d, type=L\n' "$root_start" "$root_size"
    } | sfdisk "$image" >/dev/null
    loop=$(losetup --show -fP "$image")
    loops+=("$loop")
    udevadm settle
    mkfs.fat -F 16 -n REPARTESP -i 52A0B10C "${loop}p1" >/dev/null
    mkfs.ext4 -q -F -U 9c4b8b15-43e1-4e08-99b8-6aadb3b003e4 "${loop}p2"
    mount "${loop}p1" "$work/esp"
    mounts+=("$work/esp")
    mkdir -p "$work/esp/EFI/BOOT"
    mount "${loop}p2" "$work/root"
    mounts+=("$work/root")
    mkdir -p "$work/root/EFI/repart"
}

write_grub() {
    local uuid=$1 output=$2 early_config=$3
    cat > "$work/grub-memdisk/grub.cfg" <<CFG
serial --unit=0 --speed=115200
terminal_output serial_efi0
search --no-floppy --fs-uuid --set=uki $uuid
if chainloader (\$uki)/EFI/repart/maintenance.efi; then
    boot
fi
echo SECURE-BOOT-UKI-REJECTED
reboot
CFG
    printf 'normal (memdisk)/grub.cfg\n' > "$early_config"
    tar --format=ustar -cf "$work/grub-memdisk.tar" -C "$work/grub-memdisk" grub.cfg
    local raw=$work/grub.unsigned.efi
    grub2-mkimage -O x86_64-efi -d /usr/lib/grub/x86_64-efi \
        -m "$work/grub-memdisk.tar" -p / -c "$early_config" --sbat="$work/grub.sbat" -o "$raw" \
        chain echo ext2 memdisk normal part_gpt reboot search search_fs_uuid serial tar terminal
    sbsign --key "$prepared/DB.key" --cert "$prepared/DB.crt" \
        --output "$output" "$raw" >/dev/null
    sbverify --cert "$prepared/DB.crt" "$output"
}

boot_guest() {
    local name=$1 expected=$2 result=0
    cp --reflink=never -- "$work/OVMF_VARS.shim.fd" "$work/$name.vars.fd"
    set +e
    timeout --signal=TERM 90s qemu-system-x86_64 \
        -machine q35,smm=on,accel=kvm \
        -global driver=cfi.pflash01,property=secure,value=on \
        -m 1024 -smp 2 -display none -monitor none \
        -no-reboot -action reboot=shutdown,shutdown=poweroff \
        -drive if=pflash,format=raw,unit=0,readonly=on,file="$efi_code" \
        -drive if=pflash,format=raw,unit=1,file="$work/$name.vars.fd" \
        -drive if=none,id=disk,format=raw,file="$work/$name.raw" \
        -device virtio-blk-pci,drive=disk,bootindex=1 \
        -serial "file:$work/$name.serial.log" \
        -debugcon "file:$work/$name.debug.log" \
        -global isa-debugcon.iobase=0x402
    result=$?
    set -e
    [[ $result == 0 ]] || {
        echo "secure-ovmf-uki-chain: QEMU did not complete $name (exit $result)" >&2
        return 1
    }
    grep -F "$expected" "$work/$name.serial.log" >/dev/null || {
        echo "secure-ovmf-uki-chain: expected marker missing from $name serial log" >&2
        return 1
    }
}

create_disk "$work/signed.raw"
ext4_uuid=$(blkid -s UUID -o value "${loops[0]}p2")
write_grub "$ext4_uuid" "$work/esp/EFI/BOOT/BOOTX64.EFI" "$work/grub-early.cfg"
cp -- "$work/esp/EFI/BOOT/BOOTX64.EFI" "$work/BOOTX64.grub.efi"
mv -- "$work/esp/EFI/BOOT/BOOTX64.EFI" "$work/esp/EFI/BOOT/grubx64.efi"
cp -- "$mokmanager" "$work/esp/EFI/BOOT/mmx64.efi"
sbsign --key "$prepared/DB.key" --cert "$prepared/DB.crt" \
    --output "$work/esp/EFI/BOOT/BOOTX64.EFI" "$shim"
sbverify --cert "$prepared/DB.crt" "$work/esp/EFI/BOOT/BOOTX64.EFI"
cp -- "$work/esp/EFI/BOOT/BOOTX64.EFI" "$work/BOOTX64.shim.efi"
cp -- "$work/maintenance.efi" "$work/root/EFI/repart/maintenance.efi"
sync
cleanup
loops=()
mounts=()
cp --reflink=never -- "$work/signed.raw" "$work/signed-test.raw"
boot_guest signed-test "SECURE-BOOT-UKI-BOOTED $release"

cp --reflink=never -- "$work/signed.raw" "$work/unsigned-test.raw"
loop=$(losetup --show -fP "$work/unsigned-test.raw")
loops+=("$loop")
udevadm settle
mount "${loop}p2" "$work/root"
mounts+=("$work/root")
cp -- "$work/maintenance.unsigned.efi" "$work/root/EFI/repart/maintenance.efi"
sync
cleanup
loops=()
mounts=()
boot_guest unsigned-test SECURE-BOOT-UKI-REJECTED
if grep -F 'SECURE-BOOT-UKI-BOOTED' "$work/unsigned-test.serial.log" >/dev/null; then
    echo 'secure-ovmf-uki-chain: firmware allowed the unsigned UKI' >&2
    exit 1
fi

sha256sum "$kernel" "$base" "$stub" "$work/maintenance.efi" \
    "$work/maintenance.unsigned.efi" "$work/grub.sbat" "$work/shim-source.txt" \
    "$shim_rpm" "$shim" "$mokmanager" "$work/BOOTX64.grub.efi" \
    "$work/BOOTX64.shim.efi" "$work/OVMF_VARS.shim.fd" \
    "$work/signed-test.raw" "$work/unsigned-test.raw" > "$work/SHA256SUMS"
printf 'secure-ovmf-uki-chain: signed GRUB loaded the signed UKI from ext4; the unsigned UKI was refused\n'
