#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if (( $# != 3 )); then
    echo 'Usage: run-qemu.sh uefi|uefi-esp|uefi-handoff|bios-gpt|bios-mbr BASE_DIRECTORY RUN_DIRECTORY' >&2
    exit 2
fi
mode=$1
esp_fat=${REPART_ESP_FAT:-16}
if [[ $esp_fat != 16 && ( $esp_fat != 32 || $mode != uefi* ) ]]; then
    echo 'REPART_ESP_FAT must be 16 or 32, with 32 available only for UEFI fixtures' >&2
    exit 2
fi
base=$(realpath -e "$2")
work=$3
here=$(cd -- "$(dirname -- "$0")/.." && pwd)
lab=${REPART_LAB_DIR:-/var/lib/reparture-lab}
mkdir -- "$work"
work=$(realpath -e "$work")
cd "$work"
integrated=${REPART_BOOT:-separate}
secure=${REPART_SECURE:-0}
network=${REPART_IMAGE:-local}
donor_type=${REPART_DONOR:-local}
recovery_media=${REPART_RECOVERY_MEDIA:-virtio}
smb_credentials_file=${REPART_SMB_CREDENTIALS_FILE:-}
smb_share_root=${REPART_SMB_SHARE_ROOT:-}
[[ $recovery_media == virtio || $recovery_media == usb ]] || {
    echo 'REPART_RECOVERY_MEDIA must be virtio or usb' >&2
    exit 2
}
if [[ $recovery_media == usb ]]; then
    [[ $mode == uefi* ]] || { echo 'USB recovery media is supported by UEFI fixtures only' >&2; exit 2; }
fi
if [[ $donor_type == smb ]]; then
    [[ $network == local && $recovery_media == usb && -n $smb_credentials_file && -n $smb_share_root ]] || {
        echo 'SMB fixtures require local recovery, USB recovery media, credentials, and a share root' >&2
        exit 2
    }
    [[ -f $smb_credentials_file && ! -L $smb_credentials_file && $(stat -c '%u:%a' "$smb_credentials_file") == 0:600 ]] || {
        echo 'SMB credentials must be a root-owned regular file with mode 0600' >&2
        exit 2
    }
    [[ -d $smb_share_root && ! -L $smb_share_root ]] || {
        echo 'SMB share root must be a real directory' >&2
        exit 2
    }
fi
if [[ $network == esp ]]; then
    [[ $mode == uefi-handoff && ${REPART_HANDOFF_REUSE:-0} == 1 ]]
    esp_fat=32
fi
fill=${REPART_FILL:-0}
maintenance_fips=${REPART_MAINTENANCE_FIPS:-0}
if [[ ${REPART_FAULT:-} == candidate-hang ]]; then
    [[ $mode == uefi && $network == local && $donor_type == local && $maintenance_fips == 0 ]]
fi
if [[ ${REPART_FAULT:-} == enumeration ]]; then
    [[ $mode == bios-gpt && $network == local && $donor_type == local ]]
fi
runtime=(repart bootstrap partition_table donors s3_store filesystems production inventory lvm bios_platform)
if [[ ${REPART_FAULT:-} == donor-release ]]; then
    [[ $mode == uefi && $network == local && $donor_type == local && ${REPART_RETENTION:-} == release ]]
    [[ -f $here/fixture_cut.py ]] || { echo 'Run powercut-instrument.py on a lab source copy first' >&2; exit 2; }
    runtime+=(fixture_cut)
fi
if [[ $maintenance_fips == 1 ]]; then
    [[ $network == local && $donor_type != nfs ]] || exit 2
fi
bios_reservations=${REPART_BIOS_RESERVED:-0}
if [[ $bios_reservations != 0 ]]; then
    [[ $mode == bios-gpt && ( $bios_reservations == 1 || $bios_reservations == compact ||
                              $bios_reservations == split ) ]] || exit 2
fi
https_pid=
lab_vg=
lab_pv=
if [[ $secure == 1 ]]; then
    [[ $mode == uefi* ]] || exit 2
    bash "$here/fixtures/secure-ovmf.sh" prepare "$work/secure"
    shim_root=${REPART_SHIM_ROOT:-"$lab/vendor/shim/root"}
    shim=$(find "$shim_root/usr/lib/efi/shim" -type f -name shimx64.efi -print -quit)
    mokmanager=$(find "$shim_root/usr/lib/efi/shim" -type f -name mmx64.efi -print -quit)
    [[ -r $shim && -r $mokmanager ]]
fi
declare -a loops=() mounts=()
cleanup() {
    for ((i=${#mounts[@]}-1;i>=0;i--)); do
        mountpoint -q "${mounts[i]}" && umount "${mounts[i]}"
    done
    if [[ -n $lab_vg ]]; then
        vgchange -an --devices "$lab_pv" "$lab_vg"
        lab_vg=
    fi
    for device in "${loops[@]}"; do
        losetup -d "$device"
    done
}
finish() {
    if [[ ${donor_type:-} == ssh ]] && declare -F sftp_donor_stop >/dev/null; then
        sftp_donor_stop
    fi
    cleanup
    if [[ -n $https_pid ]]; then
        kill "$https_pid" 2>/dev/null || true
        wait "$https_pid" 2>/dev/null || true
    fi
}
trap finish EXIT
exec > >(tee "$work/workflow.log") 2>&1
cp -- "$base/image.json" maintenance-build.json
(cd "$here" && find . -type f \( -name '*.py' -o -name '*.c' -o -name '*.sh' -o -name '*-init' \
    -o -name dhcp -o -name production-root \) -print0 | sort -z | xargs -0 sha256sum) > source.sha256

disk=$work/target.raw
media=$work/media.raw
donor=$work/donor.raw
data=$work/data.raw
if [[ ${REPART_FAULT:-} == enumeration ]]; then
    truncate -s 16M decoy.raw
    printf 'label: dos\nstart=2048, type=83\n' | sfdisk decoy.raw
    printf 'unrelated disk payload\n' | dd of=decoy.raw bs=512 seek=2048 conv=notrunc status=none
    sha256sum decoy.raw > decoy.sha256
fi
truncate -s 1536M "$disk"
truncate -s 600M "$media"
if [[ $donor_type != smb ]]; then
    truncate -s 1800M "$donor"
fi
disk_blocks=$((1536 * 2048))
machine_uuid=$(cat /proc/sys/kernel/random/uuid)
esp=6B11-1138
boot=d40349d2-0fa1-4a64-985a-f6b31f9778e8
root=7904e38d-a246-480b-b9a1-1b58bb0c0a30
donor_uuid=2e604258-138c-4b43-9f2d-98f7d7ffe233
bios_type=21686148-6449-6e6f-744e-656564454649
esp_type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b

case $mode in
    uefi|uefi-esp|uefi-handoff)
        label=gpt
        first_type=$esp_type
        first_count=20480
        if [[ $esp_fat == 32 ]]; then
            first_count=$((64 * 2048))
        fi
        if [[ $network == esp ]]; then
            first_count=$((128 * 2048))
        fi
        ;;
    bios-gpt)
        label=gpt
        first_type=$bios_type
        first_count=2048
        ;;
    bios-mbr)
        label=dos
        first_type=83
        first_count=2048
        ;;
    *) exit 2 ;;
esac
boot_start=$((2048 + first_count))
old_boot_mib=160
new_boot_mib=256
if [[ $integrated == separate-xfs ]]; then
    old_boot_mib=360
    new_boot_mib=512
fi
if [[ $fill == near-full ]]; then
    [[ $integrated == integrated && $mode != uefi-esp ]]
    old_boot_mib=360
    new_boot_mib=128
fi
old_root_start=$((boot_start + old_boot_mib * 2048))
new_boot_start=$boot_start
if [[ $mode == uefi-esp || $mode == uefi-handoff ]]; then
    new_boot_start=$((2048 + 96 * 2048))
fi
if [[ $network == esp ]]; then
    new_boot_start=$((2048 + 192 * 2048))
fi
new_root_start=$((new_boot_start + new_boot_mib * 2048))
last=$((disk_blocks - 34))
if [[ $label == dos ]]; then
    last=$((disk_blocks - 1))
fi
root_count=$((last + 1 - old_root_start))
new_root_count=$((last + 1 - new_root_start))
if [[ $mode == uefi-handoff && ${REPART_HANDOFF_REUSE:-0} == 0 ]]; then
    root_count=$((last + 1 - 128 * 2048 - old_root_start))
    new_root_count=$((last + 1 - 256 * 2048 - new_root_start))
fi
{
    printf 'label: %s\nunit: sectors\n\n' "$label"
    printf 'start=2048, size=%d, type=%s\n' "$first_count" "$first_type"
    printf 'start=%d, size=%d\n' "$boot_start" "$((old_boot_mib * 2048))"
    printf 'start=%d, size=%d\n' "$old_root_start" "$root_count"
} | sfdisk "$disk"
if [[ $mode == uefi* ]]; then
    printf 'label: gpt\nstart=2048, type=%s\n' "$esp_type" | sfdisk "$media"
else
    printf 'label: dos\nstart=2048, type=c\n' | sfdisk "$media"
fi
if [[ $donor_type != smb ]]; then
    printf 'label: dos\nstart=2048, type=83\n' | sfdisk "$donor"
fi
disk_dev=$(losetup --show -fP "$disk")
loops+=("$disk_dev")
media_dev=$(losetup --show -fP "$media")
loops+=("$media_dev")
if [[ $donor_type != smb ]]; then
    donor_dev=$(losetup --show -fP "$donor")
    loops+=("$donor_dev")
fi
udevadm settle
mkdir source mediamnt
if [[ $mode == uefi* ]]; then
    mkfs.fat -F "$esp_fat" -i "${esp/-/}" "${disk_dev}p1"
fi
mkfs.fat -F 32 -i 7E1022AA "${media_dev}p1"
if [[ $donor_type == smb ]]; then
    mcopy -i "$media@@1048576" "$smb_credentials_file" ::smb.credentials
else
    mkfs.ext4 -q -F -U "$donor_uuid" "${donor_dev}p1"
fi
if [[ $donor_type == ssh ]]; then
    source "$here/fixtures/sftp-donor.sh"
    sftp_donor_prepare "$work/sftp"
    sftp_donor_copy_auth_to_media "$media"
fi
if [[ ${REPART_FAULT:-} == donor-release ]]; then
    mkdir donor-control
    mount "${donor_dev}p1" donor-control
    mounts+=("$work/donor-control")
    printf 'unrelated donor data\n' > donor-control/keep.txt
    umount donor-control
fi
if [[ $integrated == separate-xfs ]]; then
    mkfs.xfs -q -f -m "uuid=$boot,rmapbt=0" -i 'nrext64=0,exchange=0' "${disk_dev}p2"
else
    mkfs.ext4 -q -F -U "$boot" "${disk_dev}p2"
fi
root_format=(-m "uuid=$root")
if [[ $integrated == integrated ]]; then
    root_format+=(-m rmapbt=0 -i 'nrext64=0,exchange=0')
fi
mkfs.xfs -q -f "${root_format[@]}" "${disk_dev}p3"
mount -t xfs -o nouuid "${disk_dev}p3" source
mounts+=("$work/source")
zstd -q -dc "$base/base.img" | (cd source && cpio --quiet -idmu)
mkdir -p source/{boot,dev,proc,sys,run,media,etc/repart,srv}
if [[ $integrated != integrated ]]; then
    mount "${disk_dev}p2" source/boot
    mounts+=("$work/source/boot")
else
    touch source/etc/repart/integrated-boot
fi
cp -- "$base/vmlinuz" source/boot/vmlinuz
install -m755 "$here/fixtures/production-root" source/lab-init
mkdir -p source/usr/lib/repart
for command in "${runtime[@]}"; do
    install -m755 "$here/$command.py" "source/usr/lib/repart/$command.py"
done
if [[ $mode == bios* ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/qemu-bios-qualification.pem"
    openssl pkey -in "$work/qemu-bios-qualification.pem" -pubout -out "$work/qemu-bios-qualification.pub"
    install -d -m 0755 source/etc/repart
    install -m 0600 "$work/qemu-bios-qualification.pem" source/etc/repart/fixture-bios-qualification.key
    install -m 0644 "$work/qemu-bios-qualification.pub" source/etc/repart/bios-qualification-ca.pem
    /usr/lib/dracut/dracut-install -D "$work/source" -l -a "$(command -v openssl)"
fi
/usr/lib/dracut/dracut-install -D "$work/source" -l -a "$(command -v grub2-mkimage)" \
    "$(command -v grub2-probe)" "$(command -v grub2-script-check)"
if [[ $secure == 1 ]]; then
    /usr/lib/dracut/dracut-install -D "$work/source" -l -a "$(command -v sbsign)" \
        "$(command -v sbverify)" "$(command -v openssl)"
    touch source/etc/repart/secure-boot
fi
if [[ $mode == uefi* ]]; then
    mkdir -p source/boot/efi
    mount "${disk_dev}p1" source/boot/efi
    mounts+=("$work/source/boot/efi")
    modules=/usr/lib/grub/x86_64-efi
else
    modules=/usr/lib/grub/i386-pc
fi
mkdir -p "source$modules"
cp -a -- "$modules/." "source$modules/"
mkdir -p overlay
install -m755 "$here/fixtures/production-init" overlay/init
cat "$base/base.img" > source/boot/production.img
dd if=/dev/zero bs=1 count="$(( -$(stat -c %s "$base/base.img") & 3 ))" status=none >> source/boot/production.img
(cd overlay && printf 'init\n' | cpio --quiet -o -H newc) >> source/boot/production.img
mkdir -p source/boot/grub2
boot_uuid=$boot
prefix=
grub_fs=ext2
if [[ $integrated == separate-xfs ]]; then
    grub_fs=xfs
fi
if [[ $integrated == integrated ]]; then
    boot_uuid=$root
    prefix=/boot
    grub_fs=xfs
fi
integrity_args=
if [[ ${REPART_IMA_MEASURE:-0} == 1 || ${REPART_IMA_APPRAISE:-0} == 1 ]]; then
    integrity_args=' ima_policy=tcb ima_hash=sha256'
    touch source/etc/repart/ima-measurement
fi
if [[ ${REPART_IMA_APPRAISE:-0} == 1 ]]; then
    [[ $mode == uefi && $secure == 1 && ${REPART_EXTRA:-} == data && -z ${REPART_WORKLOAD:-} ]]
    evmctl=${REPART_EVMCTL:-evmctl}
    command -v "$evmctl" >/dev/null
    mkdir -m 0700 ima
    openssl req -quiet -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Repart lab IMA CA' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout ima/ca.key -out ima/ca.crt
    openssl req -quiet -new -newkey rsa:2048 -noenc -subj '/CN=Repart lab IMA signing' \
        -keyout ima/signing.key -out ima/signing.csr
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ima/signing.ext
    openssl x509 -req -in ima/signing.csr -CA ima/ca.crt -CAkey ima/ca.key -CAcreateserial -days 1 \
        -extfile ima/signing.ext -outform DER -out ima/signing.der
    ima_owner=$(cat /proc/sys/kernel/random/uuid)
    # Shim exports MokListTrustedRT by default when the inverse boot-only variable is absent.
    virt-fw-vars --input secure/OVMF_VARS.secure.fd --output ima/vars-enrolled.fd \
        --add-mok "$ima_owner" ima/ca.crt
    mv -- ima/vars-enrolled.fd secure/OVMF_VARS.secure.fd
    /usr/lib/dracut/dracut-install -D "$work/source" -l -a "$(command -v keyctl)"
    install -m644 ima/signing.der source/etc/repart/ima-signing.der
    integrity_args+=' ima_appraise=enforce'
    touch source/etc/repart/ima-appraisal
    sign_integrity() {
        "$evmctl" sign --portable --imasig --hashalgo sha256 --key ima/signing.key \
            --keyid-from-cert ima/signing.der "$1"
    }
fi
cat > source/boot/grub2/grub.cfg <<CONF
search --no-floppy --fs-uuid --set=root $boot_uuid
linux $prefix/vmlinuz console=tty0 console=ttyS0,115200 panic=2$integrity_args
initrd $prefix/production.img
boot
CONF
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
if [[ $secure == 1 ]]; then
    mkdir -p source/boot/EFI/repart
    ukify build --stub "$stub" --linux source/boot/vmlinuz --initrd source/boot/production.img \
        --cmdline "console=tty0 console=ttyS0,115200n8 panic=2$integrity_args" \
        --secureboot-private-key "$work/secure/DB.key" --secureboot-certificate "$work/secure/DB.crt" \
        --output "$work/production.efi"
    sbverify --cert "$work/secure/DB.crt" "$work/production.efi"
    rm -- source/boot/vmlinuz source/boot/production.img
    sync
    uki_size=$(stat -c %s "$work/production.efi")
    boot_available=$(df -B1 --output=avail source/boot | tail -1)
    if (( boot_available < uki_size + 1048576 )); then
        printf 'secure fixture: /boot needs at least %s bytes free to install the signed UKI; has %s\n' \
            "$((uki_size + 1048576))" "$boot_available" >&2
        exit 1
    fi
    install -m644 "$work/production.efi" source/boot/EFI/repart/production.efi
    cmp --silent -- "$work/production.efi" source/boot/EFI/repart/production.efi
    sbverify --cert "$work/secure/DB.crt" source/boot/EFI/repart/production.efi
    sha256sum "$work/production.efi" source/boot/EFI/repart/production.efi
    cat > source/boot/grub2/grub.cfg <<CONF
serial --unit=0 --speed=115200
terminal_output serial_efi0
search --no-floppy --fs-uuid --set=uki $boot_uuid
if chainloader (\$uki)$prefix/EFI/repart/production.efi; then
    boot
fi
echo 'fixture: production UKI rejected'
reboot
CONF
fi
cat > source/etc/repart/recipe.yaml <<RECIPE
version: 1
target: /dev/disk/by-id/virtio-repart-target
partitions:
RECIPE
if [[ $mode == uefi-esp ]]; then
    printf '  - number: 1\n    size: %d\n' "$((96 * 2048))" >> source/etc/repart/recipe.yaml
elif [[ $mode == uefi-handoff ]]; then
    esp_count=18432
    if [[ ${REPART_HANDOFF_REUSE:-0} == 1 || $esp_fat == 32 ]]; then
        esp_count=$((new_boot_start - 4096))
    fi
    printf '  - number: 1\n    start: 4096\n    size: %d\n' "$esp_count" >> source/etc/repart/recipe.yaml
fi
cat >> source/etc/repart/recipe.yaml <<RECIPE
  - number: 2
    start: $new_boot_start
    size: $((new_boot_mib * 2048))
  - number: 3
    start: $new_root_start
    size: $new_root_count
RECIPE
if [[ $donor_type == smb ]]; then
    if [[ ${REPART_RETENTION:-} == release ]]; then
        touch source/etc/repart/fixture-smb-release
    fi
    cat >> source/etc/repart/recipe.yaml <<'RECIPE'
donor:
  type: smb
  server: 10.0.2.254
  share: recovery
  credentials: smb.credentials
  auth_source_uuid: 7E10-22AA
RECIPE
elif [[ $donor_type == nfs ]]; then
    printf 'donor:\n  type: nfs\n  server: 10.0.2.254\n  export: /\n' >> source/etc/repart/recipe.yaml
elif [[ $donor_type == ssh ]]; then
    cat >> source/etc/repart/recipe.yaml <<'RECIPE'
donor:
  type: ssh
  server: 10.0.2.254
  user: root
  path: /donor
  port: "2222"
  key_file: sftp/client_key
  known_hosts: sftp/known_hosts
  auth_source_uuid: 7E10-22AA
  durable_server: true
RECIPE
else
    [[ $donor_type == local || $donor_type == usb ]]
    printf 'donor:\n  type: %s\n  uuid: %s\n' "$donor_type" "$donor_uuid" >> source/etc/repart/recipe.yaml
fi
if [[ ${REPART_RETENTION:-} == release ]]; then
    [[ $donor_type == local || $donor_type == smb ]]
    printf 'retention: release-after-health-check\n' >> source/etc/repart/recipe.yaml
    touch source/etc/repart/release-donor
fi
if [[ $maintenance_fips == 1 ]]; then
    base_manifest=$(sha256sum "$base/image.json" | cut -d ' ' -f1)
    printf 'maintenance:\n  crypto_policy: fips\n  approved_fips_base: %s\n' "$base_manifest" >> source/etc/repart/recipe.yaml
elif [[ ${REPART_FAULT:-} == donor-flush || ${REPART_FAULT:-} == archive-corruption ||
        ${REPART_FAULT:-} == mkfs-write ]]; then
    printf 'maintenance:\n  on_failure: hold\n' >> source/etc/repart/recipe.yaml
elif [[ ${REPART_FAULT:-} == candidate-hang ]]; then
    printf 'maintenance:\n  console: true\n' >> source/etc/repart/recipe.yaml
fi
if [[ $network == https ]]; then
    printf 'recovery:\n  source: https\n  url: https://10.0.2.2:8443\n  driver: 8086100e\n' >> source/etc/repart/recipe.yaml
elif [[ $network == esp ]]; then
    printf 'recovery:\n  source: local\n  uuid: %s\n' "$esp" >> source/etc/repart/recipe.yaml
    touch source/etc/repart/image-on-original-esp
else
    printf 'recovery:\n  source: local\n  uuid: 7E10-22AA\n' >> source/etc/repart/recipe.yaml
fi
if [[ $mode == uefi-handoff ]]; then
    printf 'boot: {}\n' >> source/etc/repart/recipe.yaml
else
    printf 'boot:\n' >> source/etc/repart/recipe.yaml
fi
if [[ $mode == uefi* ]]; then
    mkdir -p source/boot/efi/EFI/BOOT
    diskloader=source/boot/efi/EFI/BOOT/BOOTX64.EFI
    if [[ $secure == 1 ]]; then
        grub_version=$(rpm -q --qf '%{VERSION}' grub2-tools)
        grub_evr=$(rpm -q --qf '%{VERSION}-%{RELEASE}' grub2-tools)
        cat > grub.sbat <<SBAT
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
grub,5,Free Software Foundation,grub,$grub_version,https://www.gnu.org/software/grub/
grub.rh,2,Red Hat,grub2,$grub_evr,mailto:secalert@redhat.com
SBAT
        printf 'normal (memdisk)/grub.cfg\n' > production-early.cfg
        tar --format=ustar -cf production-grub.tar -C source/boot/grub2 grub.cfg
        grub2-mkimage -O x86_64-efi -d "$modules" -p / -m production-grub.tar -c production-early.cfg \
            -s grub.sbat -o production-grub.efi chain echo "$grub_fs" memdisk normal part_gpt reboot \
            search search_fs_uuid serial tar terminal
        sbsign --key "$work/secure/DB.key" --cert "$work/secure/DB.crt" \
            --output source/boot/efi/EFI/BOOT/grubx64.efi production-grub.efi
        sbsign --key "$work/secure/DB.key" --cert "$work/secure/DB.crt" --output "$diskloader" "$shim"
        cp -- "$mokmanager" source/boot/efi/EFI/BOOT/mmx64.efi
    else
        grub2-mkimage -O x86_64-efi -d "$modules" -p "$prefix/grub2" -c source/boot/grub2/grub.cfg \
            -o "$diskloader" normal part_gpt "$grub_fs" linux search search_fs_uuid
    fi
    if [[ $network != esp ]]; then
        # Fill the ESP down to the 2 MiB recovery package budget.
        available=$(df -B1 --output=avail source/boot/efi | tail -1)
        dd if=/dev/zero of=source/boot/efi/pad.bin bs=1024 count="$((available / 1024 - 2048))" status=none
        esp_available=$(df -B1 --output=avail source/boot/efi | tail -1)
        [[ $esp_available -eq $((2 * 1024 * 1024)) ]]
        printf 'ESP available bytes before recovery installation: %s\n' "$esp_available" > esp-space.txt
    fi
    if [[ $mode != uefi-handoff ]]; then
        printf '  mode: uefi\n  esp: 1\n' >> source/etc/repart/recipe.yaml
    fi
    if [[ $mode == uefi-esp ]]; then
        printf '  selector:\n    disk: /dev/disk/by-id/virtio-repart-media\n    partition: 1\n' >> source/etc/repart/recipe.yaml
    fi
else
    mkdir initial-grub
    cp -- "$modules/boot.img" initial-grub/
    grub2-mkimage -O i386-pc -d "$modules" -p /grub2 -c source/boot/grub2/grub.cfg \
        -o initial-grub/core.img biosdisk normal part_"$([[ $label == gpt ]] && echo gpt || echo msdos)" \
        "$grub_fs" linux search search_fs_uuid serial terminal
    printf '(hd0) %s\n' "$disk_dev" > initial-grub/device.map
    bios_setup_options=(-s)
    if [[ $label == dos ]]; then
        # Keep the legacy MBR profile stable. GPT tests use GRUB's default
        # Reed-Solomon allocation so the planner sees the complete blocklist.
        bios_setup_options+=(--no-rs-codes)
        printf '  mode: bios\n  mbr_embedding_owned: true\n  write_qualification: qemu-bios-test\n' >> source/etc/repart/recipe.yaml
    else
        printf '  mode: bios\n  write_qualification: qemu-bios-test\n' >> source/etc/repart/recipe.yaml
    fi
    grub2-bios-setup "${bios_setup_options[@]}" -m "$work/initial-grub/device.map" -d "$work/initial-grub" "$disk_dev"
    if [[ $bios_reservations != 0 ]]; then
        python3 -B - "$here" "$disk_dev" "$bios_reservations" > bios-reserved-regions.txt <<'PY'
import hashlib
import os
import sys

sys.path.insert(0, sys.argv[1])
from repart import existing_grub_core, geometry

fd = os.open(sys.argv[2], os.O_RDWR | os.O_DSYNC)
try:
    _, _, spans, _ = existing_grub_core(fd, geometry(sys.argv[2]))
    if sys.argv[3] == "split":
        grub_end = max(end for _, end in spans)
        assert grub_end + 800 < 4096
        ranges = ((grub_end + 400, grub_end + 500), (grub_end + 800, 4096))
    else:
        suffix = 3684 if sys.argv[3] == "compact" else 3712
        ranges = ((2848, 3103), (suffix, 4096))
    for start, end in ranges:
        assert all(end <= low or start >= high for low, high in spans)
        data = os.pread(fd, (end - start) * 512, start * 512)
        assert len(data) == (end - start) * 512 and not any(data)
        reserved = hashlib.shake_256(f"fixture boot reservation at {start}".encode()).digest(len(data))
        assert os.pwrite(fd, reserved, start * 512) == len(reserved)
        print(start, end, hashlib.sha256(reserved).hexdigest())
finally:
    os.close(fd)
PY
    fi
fi

if [[ ${REPART_WORKLOAD:-} == postgres ]]; then
    mkdir -p "$work/source/var"
    bash "$here/fixtures/postgres-workload.sh" stage "$work/source"
fi
with_data=()
if [[ ${REPART_EXTRA:-} == data ]]; then
    data_uuid=9ae7b0f0-7fb8-4230-9ffe-2c8ace51ca80
    truncate -s 512M "$data"
    printf 'label: gpt\nstart=2048, size=%d\n' "$((192 * 2048))" | sfdisk "$data"
    data_dev=$(losetup --show -fP "$data")
    loops+=("$data_dev")
    udevadm settle
    mkfs.ext4 -q -F -U "$data_uuid" "${data_dev}p1"
    data_mount=/data
    if [[ ${REPART_WORKLOAD:-} == postgres ]]; then
        data_mount=/var/lib/pgsql
    fi
    mkdir -p "source$data_mount"
    mount "${data_dev}p1" "source$data_mount"
    mounts+=("$work/source$data_mount")
    dd if="$base/vmlinuz" of="source$data_mount/proof.bin" bs=1M status=none
    if [[ ${REPART_IMA_APPRAISE:-0} == 1 ]]; then
        printf 'unapproved test payload\n' > source/data/ima-unsigned
        printf 'measure func=FILE_CHECK mask=MAY_READ fsuuid=%s\nappraise func=FILE_CHECK mask=MAY_READ fsuuid=%s appraise_type=imasig\n' \
            "$data_uuid" "$data_uuid" > source/etc/repart/ima-policy
        install -m644 source/data/proof.bin source/data/evm-mode-changed
        sign_integrity source/etc/repart/ima-policy
        sign_integrity source/data/proof.bin
        sign_integrity source/data/evm-mode-changed
        chmod 0600 source/data/evm-mode-changed
    fi
    printf '%s\n' "$data_uuid" > source/etc/repart/data-uuid
    printf '%s\n' "$data_mount" > source/etc/repart/data-mount
    cat >> source/etc/repart/recipe.yaml <<RECIPE
additional_disks:
  - target: /dev/disk/by-id/virtio-repart-data
    partitions:
      - number: 1
        start: 32768
        size: 524288
RECIPE
    with_data=(-drive "if=none,id=data,format=raw,cache=writeback,file=$data"
               -device 'virtio-blk-pci,drive=data,serial=repart-data')
fi
if [[ ${REPART_EXTRA:-} == lvm ]]; then
    truncate -s 512M "$data"
    printf 'label: gpt\nstart=2048, type=E6D6D379-F507-44C2-A23C-238F2A3DF928\n' | sfdisk "$data"
    data_dev=$(losetup --show -fP "$data")
    loops+=("$data_dev")
    udevadm settle
    lab_pv="${data_dev}p1"
    lab_vg="repart_${RANDOM}_${RANDOM}"
    pvcreate --yes --devices "$lab_pv" "$lab_pv"
    vgcreate --devices "$lab_pv" "$lab_vg" "$lab_pv"
    for volume in first second; do
        lvcreate --yes --devices "$lab_pv" -L 128M -n "$volume" "$lab_vg"
        mkfs.ext4 -q -F "/dev/$lab_vg/$volume"
        mkdir -p "source/$volume"
        mount "/dev/$lab_vg/$volume" "source/$volume"
        mounts+=("$work/source/$volume")
        dd if="$base/vmlinuz" of="source/$volume/proof.bin" bs=1M count=4 status=none
    done
    first=$(lvs --devices "$lab_pv" --noheadings -o lv_uuid "$lab_vg/first" | xargs)
    second=$(lvs --devices "$lab_pv" --noheadings -o lv_uuid "$lab_vg/second" | xargs)
    printf '%s\n' "$lab_vg" > source/etc/repart/lvm-vg
    cat >> source/etc/repart/recipe.yaml <<RECIPE
additional_disks:
  - target: /dev/disk/by-id/virtio-repart-data
    partitions: []
lvm:
  pvs: [/dev/disk/by-id/virtio-repart-data-part1]
  sizes:
    $first: 67108864
    $second: 402653184
RECIPE
    with_data=(-drive "if=none,id=data,format=raw,cache=writeback,file=$data"
               -device 'virtio-blk-pci,drive=data,serial=repart-data')
fi

REPART_FILL=$fill python3 - <<'PY'
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess

root = Path("source")
path = root / "srv/proof.bin"
path.write_bytes(random.Random(192).randbytes(8 * 1024 * 1024))
os.setxattr(path, "user.repart", b"archive-integrity")
os.link(path, root / "srv/proof-link.bin")
(root / "srv/proof-symlink.bin").symlink_to("proof.bin")
with (root / "srv/sparse.bin").open("wb") as file:
    file.seek(48 * 1024 * 1024)
    file.write(b"last block")
path = root / "boot/original"
path.write_text("boot-volume payload\n")
for i in range(72):
    (root / f"srv/churn{i}").write_bytes(bytes([i]) * (3 * 1024 * 1024))
for i in range(0, 72, 2):
    (root / f"srv/churn{i}").unlink()
fill = os.environ["REPART_FILL"]
if fill in {"1", "near-full"}:
    mib = 1024 ** 2
    work = root / "srv"
    random_bytes = random.Random(249)
    n = 0
    headroom = 28 if fill == "near-full" else 290
    while (space := os.statvfs(work)).f_bavail * space.f_frsize >= headroom * mib:
        (work / f"fill{n:04d}.bin").write_bytes(random_bytes.randbytes(8 * mib))
        n += 1
    with (work / "fill-fragmented.bin").open("wb") as stream:
        # Clone physically separated ranges into one file, then remove their old names.
        for destination_index, source_index in enumerate(range(0, n, 11)):
            source_path = work / f"fill{source_index:04d}.bin"
            with source_path.open("rb") as source:
                clone = struct.pack("=qQQQ", source.fileno(), 0, 8 * mib, destination_index * 8 * mib)
                fcntl.ioctl(stream.fileno(), 0x4020940D, clone)  # FICLONERANGE
            source_path.unlink()
    if fill == "near-full":
        for offset in (12 * mib, 36 * mib):
            subprocess.run(["fallocate", "--punch-hole", "--offset", str(offset), "--length", str(mib),
                            work / "fill-fragmented.bin"], check=True)
    print(f"fixture: populated {n} allocation ranges with 8 MiB each and assembled a fragmented file")
files = {}
production = "boot/EFI/repart/production.efi" if (root / "boot/EFI/repart/production.efi").exists() else "boot/production.img"
proofs = ["srv/proof.bin", "srv/sparse.bin", "boot/original", production]
for name in ("pad.bin", "EFI/BOOT/BOOTX64.EFI", "EFI/BOOT/grubx64.efi", "EFI/BOOT/mmx64.efi"):
    path = "boot/efi/" + name
    if (root / path).is_file():
        proofs.append(path)
if fill in {"1", "near-full"}:
    proofs.append("srv/fill-fragmented.bin")
for name in proofs:
    with (root / name).open("rb") as stream:
        files["/" + name] = hashlib.file_digest(stream, "sha256").hexdigest()
for extra in ("data", "first", "second", "var/lib/pgsql"):
    path = root / extra / "proof.bin"
    if path.is_file():
        with path.open("rb") as stream:
            files[f"/{extra}/proof.bin"] = hashlib.file_digest(stream, "sha256").hexdigest()
(root / "etc/repart/files.json").write_text(json.dumps(files))
PY
if [[ $fill == 1 || $fill == near-full ]]; then
    df -B1 source
    if [[ $fill == near-full ]]; then
        df -B1 --output=pcent source | awk 'NR == 2 { exit !(int($1) >= 95) }'
    fi
    filefrag -sv source/srv/fill-fragmented.bin | tee source-extents.log
    awk '/^[[:space:]]*[0-9]+:/ { extents++ } END { exit !(extents > 1) }' source-extents.log
fi
sync
cleanup
loops=()
mounts=()
if [[ $donor_type == ssh ]]; then
    sftp_donor_start "$donor"
fi

firmware=()
if [[ $mode == uefi* ]]; then
    if [[ $secure == 1 ]]; then
        firmware=(-global 'driver=cfi.pflash01,property=secure,value=on'
                  -drive 'if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd'
                  -drive "if=pflash,format=raw,unit=1,file=$work/secure/OVMF_VARS.secure.fd")
    else
        cp /usr/share/edk2/ovmf/OVMF_VARS.fd vars.fd
        firmware=(-drive 'if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd'
                  -drive "if=pflash,format=raw,file=$work/vars.fd")
    fi
fi
boot_command() {
    local name=$1
    shift
    local -a nic=(-net none)
    local -a console=(-serial "file:$work/$name.log")
    if [[ $name == candidate-retry ]]; then
        console=(-chardev "socket,id=repartconsole,path=candidate-retry.sock,server=on,wait=off,logfile=$work/$name.log"
                 -serial chardev:repartconsole)
    fi
    local target_image=$disk
    if [[ $name == gpt-write-failure || $name == handoff-reclaim-failure || $name == handoff-stage-failure ]]; then
        target_image="blkdebug:$work/gpt-write.blkdebug:$disk"
    elif [[ $name == mkfs-write-failure ]]; then
        target_image="blkdebug:$work/mkfs-write.blkdebug:$disk"
    fi
    local root_device=virtio-blk-pci,drive=root,serial=repart-target
    local control_device=virtio-blk-pci,drive=media,serial=repart-media
    if [[ $mode == bios* ]]; then
        root_device+=,bootindex=1
        control_device+=,bootindex=2
    fi
    local -a control
    if [[ $recovery_media == usb ]]; then
        control=(-device 'qemu-xhci,id=repart-media-usb'
                 -drive "if=none,id=media,format=raw,cache=writeback,file=$media"
                 -device 'usb-storage,bus=repart-media-usb.0,drive=media,serial=repart-media')
    else
        control=(-drive "if=none,id=media,format=raw,cache=writeback,file=$media"
                 -device "$control_device")
    fi
    if [[ $name == final && ( $donor_type == smb || $donor_type == ssh ) ]]; then
        nic=(-net none)
    elif [[ $network == https || $donor_type == nfs || $donor_type == smb || $donor_type == ssh ]]; then
        local netdev=user,id=repartnet
        if [[ $donor_type == nfs ]]; then
            netdev+=',guestfwd=tcp:10.0.2.254:2049-cmd:nc 127.0.0.1 2049'
        elif [[ $donor_type == smb ]]; then
            netdev+=',guestfwd=tcp:10.0.2.254:445-cmd:nc 127.0.0.1 445'
        elif [[ $donor_type == ssh ]]; then
            netdev+=",guestfwd=tcp:$sftp_guest_host:$sftp_guest_port-cmd:nc 127.0.0.1 $sftp_host_port"
        fi
        nic=(-netdev "$netdev" -device 'e1000,netdev=repartnet,romfile=')
    fi
    if [[ $name == final || $name == image-missing || ( ${REPART_FAULT:-} == image && $name == production ) ||
          ( $network == esp && $name != prepare && $name != activate ) ||
          ( $network == https && $mode != uefi-esp && $name != prepare && $name != activate ) ]]; then
        control=()
    fi
    local -a target=(-drive "if=none,id=root,format=raw,cache=writeback,werror=report,file=$target_image"
                     -device "$root_device")
    local -a storage=("${target[@]}" "${control[@]}" "${with_data[@]}" "$@")
    if [[ $name == maintenance && ${REPART_FAULT:-} == enumeration ]]; then
        storage=(-drive "if=none,id=decoy,format=raw,cache=writeback,file=$work/decoy.raw"
                 -device 'virtio-blk-pci,drive=decoy,serial=repart-decoy'
                 "$@" "${control[@]}" "${with_data[@]}" "${target[@]}")
    fi
    exec qemu-system-x86_64 -machine q35,accel=kvm,smm=on -cpu host -m 2048 -smp 4 -uuid "$machine_uuid" \
        -display none -monitor none -no-reboot "${console[@]}" \
        "${firmware[@]}" "${nic[@]}" "${storage[@]}"
}
with_donor=(-drive "if=none,id=donor,format=raw,cache=writeback,file=$donor"
            -device 'virtio-blk-pci,drive=donor,serial=repart-donor')
if [[ $donor_type == nfs || $donor_type == smb || $donor_type == ssh ]]; then
    with_donor=()
elif [[ $donor_type == usb ]]; then
    with_donor=(-device 'qemu-xhci,id=repart-donor-usb'
                -drive "if=none,id=donor,format=raw,cache=writeback,file=$donor"
                -device 'usb-storage,bus=repart-donor-usb.0,drive=donor,serial=repart-donor')
fi
boot_guest() {
    local name=$1 expected=$2
    local timeout=${REPART_GUEST_TIMEOUT:-240}
    [[ $timeout =~ ^[1-9][0-9]*$ ]] || {
        echo 'REPART_GUEST_TIMEOUT must be a positive integer' >&2
        return 2
    }
    local start=$SECONDS
    local -a attached_donor=("${with_donor[@]}")
    if [[ $name == final ]]; then
        attached_donor=()
    fi
    if [[ $name == final && $donor_type == smb ]]; then
        [[ ${#attached_donor[@]} == 0 ]]
        echo 'fixture: final boot detached USB recovery media and SMB donor'
    fi
    # Make the timeout signal land on this invocation's qemu process.
    (boot_command "$name" "${attached_donor[@]}") &
    local child=$!
    while kill -0 "$child" 2>/dev/null; do
        if (( SECONDS - start > timeout )); then
            kill "$child"
            wait "$child" || true
            tail -60 "$work/$name.log"
            return 1
        fi
        sleep .2
    done
    wait "$child"
    tail -48 "$work/$name.log"
    grep -F "$expected" "$work/$name.log"
    echo "fixture: $name completed in $((SECONDS - start)) seconds"
}
interrupt_guest() {
    local name=$1 expected=$2
    shift 2
    local start=$SECONDS
    local pidfile="$work/$name.pid"
    boot_command "$name" -pidfile "$pidfile" "$@" &
    local runner=$!
    while kill -0 "$runner" 2>/dev/null; do
        if [[ -f $pidfile && -f "$work/$name.log" ]] && grep -Fq "$expected" "$work/$name.log"; then
            kill -KILL "$(cat "$pidfile")"
            wait "$runner" 2>/dev/null || true
            echo "fixture: interrupted at $expected"
            return 0
        fi
        (( SECONDS - start <= 240 )) || break
        sleep .025
    done
    if [[ -s $pidfile ]]; then
        kill "$(cat "$pidfile")" 2>/dev/null || true
    fi
    wait "$runner" 2>/dev/null || true
    if [[ $name == image-missing ]] && grep -Fq "$expected" "$work/$name.log"; then
        echo 'fixture: original BootOrder was restored before reset'
        return 0
    fi
    tail -60 "$work/$name.log"
    return 1
}
boot_guest prepare 'fixture: PLAN GENERATED'
mcopy -i "$media@@1048576" ::plan.json plan.json
if [[ ${REPART_HANDOFF_REUSE:-0} == 1 ]]; then
    [[ $mode == uefi-handoff ]]
    PYTHONPATH="$here" python3 - plan.json <<'PY' | tee borrowed-esp-plan.txt
import json
import sys

from repart import _free_extents, _handoff_during_table, _handoff_install_table

with open(sys.argv[1], encoding="utf-8") as file:
    plan = json.load(file)
helper = plan["boot"]["handoff"]
for phase in ("before", "after"):
    if any(end - start >= helper["size"] for start, end in _free_extents(plan[phase])):
        raise SystemExit(f"unexpected unallocated helper-sized extent in {phase} layout")
if helper["borrowed_partition"] != 3 or not helper["deferred_partitions"]:
    raise SystemExit("the selected helper did not use backed-up root space")
print(json.dumps({"helper": helper, "install": _handoff_install_table(plan),
                   "during": _handoff_during_table(plan)}, indent=2))
PY
fi
if [[ $mode == bios-gpt ]]; then
    python3 - <<'PY'
import json
plan = json.loads(open("plan.json", encoding="utf-8").read())
boot = plan["boot"]
grub = boot["existing_grub"]
print("fixture: BIOS GPT automatic recovery placement")
print(f"fixture: existing GRUB core sector {grub['core']}, allocated extents {grub['extents']}")
print(f"fixture: existing GRUB SHA-256 {grub['sha256']}")
print(f"fixture: recovery workspace starts at sector {boot['reserve_start']} and spans {boot['reserve_size']} sectors")
if "loader_start" in boot:
    print(f"fixture: separate iPXE candidate starts at sector {boot['loader_start']} "
          f"and spans {boot['loader_size']} sectors")
PY
fi
tx=$(python3 -c 'import json; print(json.load(open("plan.json"))["transaction"])')
sign_args=()
if [[ $secure == 1 ]]; then
    sign_args=("$work/secure/DB.key" "$work/secure/DB.crt")
    mcopy -i "$media@@1048576" "$work/secure/DB.crt" ::/
fi
bash "$here/make-image.sh" bundle "$base" plan.json bundle "$stub" "${sign_args[@]}"
mkdir -p current-app/usr/lib/repart
for command in "${runtime[@]}"; do
    install -m755 "$here/$command.py" "current-app/usr/lib/repart/$command.py"
done
(cd current-app && find usr/lib/repart -type f -print0 | sort -z | cpio --quiet --null -o -H newc) >> bundle/initramfs.img
if [[ $mode == uefi* ]]; then
    boot_arguments=$(python3 - "$here" plan.json <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from repart import load_plan, maintenance_kernel_arguments

print(maintenance_kernel_arguments(load_plan(sys.argv[2])))
PY
)
    ukify_args=(build --stub "$stub" --linux bundle/vmlinuz --initrd bundle/initramfs.img
                "--cmdline=$boot_arguments" --output bundle/maintenance.efi)
    if [[ $secure == 1 ]]; then
        ukify_args+=(--secureboot-private-key "$work/secure/DB.key"
                     --secureboot-certificate "$work/secure/DB.crt")
    fi
    rm -f -- bundle/maintenance.efi
    ukify "${ukify_args[@]}"
    (cd bundle && sha256sum vmlinuz initramfs.img > SHA256SUMS &&
        sha256sum maintenance.efi >> SHA256SUMS)
fi
if [[ $mode == bios* && $network == local ]]; then
    python3 -B "$here/bootstrap.py" build-bios plan.json --images bundle
fi
if [[ $network == https ]]; then
    ipxe=${REPART_IPXE_SOURCE:-"$lab/vendor/ipxe"}
    mkdir -m700 https-keys
    openssl req -quiet -new -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=RepartLabCA \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout https-keys/ca.key -out https-keys/ca.crt
    for role in signer server; do
        extension=codeSigning
        profile=RepartLabImage
        if [[ $role == server ]]; then
            extension=serverAuth
            profile=10.0.2.2
        fi
        openssl req -quiet -new -newkey rsa:2048 -nodes -subj "/CN=$profile" \
            -keyout "https-keys/$role.key" -out "https-keys/$role.csr"
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=%s\nsubjectAltName=IP:10.0.2.2,DNS:localhost\n' \
            "$extension" > "https-keys/$role.ext"
        openssl x509 -req -in "https-keys/$role.csr" -CA https-keys/ca.crt -CAkey https-keys/ca.key \
            -CAcreateserial -days 2 -sha256 -extfile "https-keys/$role.ext" -out "https-keys/$role.crt"
    done
    ipxe_sign=()
    if [[ $secure == 1 ]]; then
        ipxe_sign=(--efi-key "$work/secure/DB.key" --efi-cert "$work/secure/DB.crt")
    fi
    python3 "$here/build-net.py" --source "$ipxe" --plan plan.json --bundle bundle \
        --ca "$work/https-keys/ca.crt" --sign-cert "$work/https-keys/signer.crt" --sign-key "$work/https-keys/signer.key" \
        --driver 8086100e --url https://10.0.2.2:8443 "${ipxe_sign[@]}"
    python3 "$here/fixtures/https-server.py" bundle https-keys/server.crt https-keys/server.key > https.log 2>&1 &
    https_pid=$!
    for _ in {1..30}; do
        if curl --silent --fail --cacert https-keys/ca.crt https://localhost:8443/ >/dev/null; then
            break
        fi
        sleep .2
    done
    curl --silent --fail --cacert https-keys/ca.crt https://localhost:8443/ >/dev/null
fi
if [[ $mode == uefi* ]]; then
    selector_sign=()
    if [[ $secure == 1 ]]; then
        selector_sign=(--sign-key "$work/secure/DB.key" --sign-cert "$work/secure/DB.crt")
    fi
    python3 -B "$here/bootstrap.py" build-uefi plan.json --images bundle "${selector_sign[@]}"
fi
(
    cd bundle
    find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\0' |
        sort -z | xargs -0 sha256sum > SHA256SUMS
)
published=$(python3 -B "$here/bootstrap.py" publish-activation plan.json \
    --images bundle --output activation-generation)
if [[ $published =~ ^repart:\ published\ activation\ SHA-256\ ([a-f0-9]{64})\ at\ .+$ ]]; then
    activation_digest=${BASH_REMATCH[1]}
else
    echo "fixture: activation publication returned an unexpected result: $published" >&2
    exit 1
fi
[[ $published == "repart: published activation SHA-256 $activation_digest at activation-generation" ]] || {
    echo 'fixture: activation publication returned an unexpected output directory' >&2
    exit 1
}
printf '%s\n' "$activation_digest" > activation.sha256
mcopy -i "$media@@1048576" activation.sha256 ::activation.sha256
if [[ $network == esp ]]; then
    mmd -i "$disk@@1048576" ::repart
    mmd -i "$disk@@1048576" "::repart/$tx"
    mcopy -i "$disk@@1048576" activation-generation/* "::repart/$tx/"
else
    mmd -i "$media@@1048576" ::repart
    mmd -i "$media@@1048576" "::repart/$tx"
    mcopy -i "$media@@1048576" activation-generation/* "::repart/$tx/"
fi
boot_guest activate 'fixture: ACTIVATED AND REBOOTING'
if [[ ${REPART_FAULT:-} == image ]]; then
    [[ $mode == uefi && $network == local ]]
    interrupt_guest image-missing 'repart: restarting firmware with the original BootOrder' "${with_donor[@]}"
    boot_guest production 'fixture: VERIFIED PRODUCTION'
    grep -F 'repart: aborted (' production.log
    grep -F 'repart: released transaction boot storage' production.log
    sfdisk --verify "$disk"
    echo 'fixture: original production verified after absent maintenance image'
    exit 0
fi
if [[ ${REPART_FAULT:-} == donor-flush ]]; then
    [[ $mode == uefi && $donor_type == local && $network == local ]]
    cat > donor-flush.blkdebug <<'RULE'
[inject-error]
event = "flush_to_disk"
iotype = "flush"
errno = "5"
immediately = "on"
RULE
    sfdisk --dump "$disk" > donor-flush-original.sfdisk
    interrupt_guest donor-flush-failure 'repart: maintenance stopped' \
        -drive "if=none,id=donor,format=raw,cache=writeback,werror=report,file=blkdebug:$work/donor-flush.blkdebug:$donor" \
        -device 'virtio-blk-pci,drive=donor,serial=repart-donor'
    # ext4 reports the failed preflush as part of its synchronous superblock write.
    grep -F 'EXT4-fs (vdc1): I/O error while writing superblock' donor-flush-failure.log
    grep -F 'resuming phase scheduled sequence 0' donor-flush-failure.log
    if grep -Fq 'repart: rebuilding (' donor-flush-failure.log; then
        echo 'fixture: destructive intent was recorded despite the donor flush failure' >&2
        exit 1
    fi
    sfdisk --dump "$disk" > donor-flush-after.sfdisk
    diff -u donor-flush-original.sfdisk donor-flush-after.sfdisk
fi
if [[ ${REPART_FAULT:-} == checkpoint ]]; then
    [[ $donor_type == local ]]
    interrupt_guest interrupted 'rebuilding (1/' "${with_donor[@]}"
    if [[ $mode == uefi && $network == local ]]; then
        interrupt_guest image-missing 'repart: recovery hold. Check the selected image source' "${with_donor[@]}"
        if grep -F -e 'restarting firmware with the original BootOrder' -e 'fixture: VERIFIED PRODUCTION' \
                image-missing.log; then
            echo 'fixture: unsafe production fallback with no image after destructive intent' >&2
            exit 1
        fi
    fi
    interrupt_guest donor-missing 'maintenance stopped'
    if grep -Fq 'fixture: VERIFIED PRODUCTION' donor-missing.log; then
        echo 'fixture: unsafe production boot during recovery hold' >&2
        exit 1
    fi
fi
if [[ ${REPART_FAULT:-} == archive-corruption ]]; then
    [[ $mode == uefi && $donor_type == local && $network == local ]]
    interrupt_guest interrupted 'rebuilding (1/' "${with_donor[@]}"
    read -r number start size sector < <(python3 -B - plan.json <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    plan = json.load(stream)
number = plan["restore_order"][1]
filesystem = plan["filesystems"][number]
assert filesystem["member"] == 0 and "lv" not in filesystem
table = plan["after"]
entry = next(item for item in table["partitions"] if item["number"] == filesystem["partition"])
print(number, entry["start"], entry["size"], table["sector"])
PY
    )
    mkdir donor-fault
    for operation in corrupt restore; do
        donor_loop=$(losetup --show -fP "$donor")
        loops+=("$donor_loop")
        udevadm settle
        mount "${donor_loop}p1" donor-fault
        mounts+=("$work/donor-fault")
        python3 -B - "$operation" "donor-fault/repart/$tx" "$number" <<'PY' | tee -a archive-corruption.txt
import hashlib
import json
import os
from pathlib import Path
import sys

operation, directory, number = sys.argv[1:]
directory = Path(directory)
entry = json.loads((directory / "manifest.json").read_bytes())["filesystems"][number]
archive = directory / entry["archive"]
with archive.open("r+b") as stream:
    before = hashlib.file_digest(stream, "sha256").hexdigest()
    assert stream.tell() == entry["archive_bytes"]
    assert (before == entry["sha256"]) == (operation == "corrupt")
    stream.seek(entry["archive_bytes"] // 2)
    byte = stream.read(1)
    stream.seek(-1, os.SEEK_CUR)
    stream.write(bytes((byte[0] ^ 1,)))
    stream.flush()
    os.fsync(stream.fileno())
    stream.seek(0)
    after = hashlib.file_digest(stream, "sha256").hexdigest()
    assert (after == entry["sha256"]) == (operation == "restore")
print(f"{operation} {archive.name}: {before} -> {after}")
PY
        umount donor-fault
        losetup -d "$donor_loop"
        loops=()
        mounts=()
        if [[ $operation == corrupt ]]; then
            dd if="$disk" bs="$sector" skip="$start" count="$size" status=none |
                sha256sum > archive-target-before.sha256
            interrupt_guest archive-corrupt "donor archive $number failed integrity verification" "${with_donor[@]}"
            grep -F 'resuming phase rebuilding' archive-corrupt.log
            dd if="$disk" bs="$sector" skip="$start" count="$size" status=none |
                sha256sum > archive-target-after.sha256
            cmp archive-target-before.sha256 archive-target-after.sha256
        fi
    done
fi
if [[ ${REPART_FAULT:-} == mkfs-write ]]; then
    [[ $mode == uefi && $donor_type == local && $network == local && $integrated == separate ]]
    cat > mkfs-write.blkdebug <<RULE
[inject-error]
event = "write_aio"
iotype = "write"
sector = "$new_root_start"
errno = "5"
immediately = "on"
RULE
    interrupt_guest mkfs-write-failure 'repart: maintenance stopped' "${with_donor[@]}"
    grep -F 'repart: rebuilding (0/' mkfs-write-failure.log
    grep -F "repart: Command '['mkfs.xfs'" mkfs-write-failure.log
    if grep -Fq 'repart: verified restore for filesystem' mkfs-write-failure.log; then
        echo 'fixture: a failed format must never produce a restore checkpoint' >&2
        exit 1
    fi
fi
if [[ ${REPART_FAULT:-} == enumeration ]]; then
    interrupt_guest interrupted 'rebuilding (1/' "${with_donor[@]}"
fi
if [[ ${REPART_FAULT:-} == gpt-write || ${REPART_FAULT:-} == handoff-reclaim ||
      ( ${REPART_FAULT:-} == handoff && ${REPART_HANDOFF_REUSE:-0} == 1 ) ]]; then
    cat > gpt-write.blkdebug <<'RULE'
[inject-error]
event = "write_aio"
iotype = "write"
sector = "2"
errno = "5"
immediately = "on"
RULE
fi
if [[ ${REPART_FAULT:-} == gpt-write ]]; then
    [[ $mode == bios-gpt && $donor_type == local ]]
    interrupt_guest gpt-write-failure 'repart: maintenance stopped' "${with_donor[@]}"
    grep -F 'primary GPT entry array write, flush, or readback failed' gpt-write-failure.log
    PYTHONPATH="$here" python3 - "$disk" plan.json <<'PY' | tee gpt-write-proof.txt
import json
import struct
import sys

from partition_table import _parse_gpt_copy

with open(sys.argv[2]) as source:
    plan = json.load(source)
before, after = plan["before"], plan["after"]
with open(sys.argv[1], "rb") as disk:
    for name, table, lba in (("primary", before, 1), ("backup", after, after["blocks"] - 1)):
        copy = _parse_gpt_copy(disk.fileno(), table["sector"], table["blocks"], lba)
        for entry in table["partitions"]:
            offset = (entry["number"] - 1) * copy["entry_size"] + 32
            first, last = struct.unpack_from("<QQ", copy["array"], offset)
            if (first, last - first + 1) != (entry["start"], entry["size"]):
                raise SystemExit(f"{name} GPT partition {entry['number']} has the wrong generation")
        print(f"fixture: {name} GPT remains valid with the {'original' if name == 'primary' else 'approved'} layout")
PY
fi
if [[ ${REPART_FAULT:-} == handoff ]]; then
    [[ $mode == uefi-handoff ]]
    if [[ ${REPART_HANDOFF_REUSE:-0} == 1 ]]; then
        interrupt_guest handoff-stage-failure 'repart: maintenance stopped' "${with_donor[@]}"
        grep -F 'primary GPT entry array write, flush, or readback failed' handoff-stage-failure.log
        PYTHONPATH="$here" python3 - "$disk" plan.json <<'PY' | tee handoff-stage-proof.txt
import json
import sys

from partition_table import _parse_gpt_copy

with open(sys.argv[2], encoding="utf-8") as file:
    plan = json.load(file)
table = plan["before"]
sector, blocks = table["sector"], table["blocks"]
number = plan["boot"]["handoff"]["number"]
esp = plan["boot"]["esp"]
with open(sys.argv[1], "rb") as disk:
    primary = _parse_gpt_copy(disk.fileno(), sector, blocks, 1)
    backup = _parse_gpt_copy(disk.fileno(), sector, blocks, blocks - 1)
offset = (number - 1) * primary["entry_size"]
if any(primary["array"][offset:offset + 16]) or not any(backup["array"][offset:offset + 16]):
    raise SystemExit("the primary and backup GPTs do not match the intended staging cut")
offset = (esp - 1) * primary["entry_size"]
if primary["array"][offset:offset + primary["entry_size"]] != \
        backup["array"][offset:offset + backup["entry_size"]]:
    raise SystemExit("staging changed the original ESP entry")
print("Both GPT copies are valid and retain the original ESP. Only the staged backup GPT contains the helper.")
PY
    fi
    interrupt_guest interrupted 'repart: original ESP changed while the temporary recovery ESP remains active' \
        "${with_donor[@]}"
    helper_entry=$(grep -oE 'same-disk recovery ESP is Boot[0-9A-Fa-f]{4}' interrupted.log | tail -1 | sed 's/.*Boot//')
    [[ $helper_entry =~ ^[0-9A-Fa-f]{4}$ ]]
    if [[ $network == esp ]]; then
        helper_offset=$(python3 -c 'import json; p=json.load(open("plan.json")); print(p["boot"]["handoff"]["start"] * p["before"]["sector"])')
        asset="::repart/$tx/maintenance.efi"
        expected=$(sha256sum activation-generation/maintenance.efi | cut -d ' ' -f1)
        actual=$(mtype -i "$disk@@$helper_offset" "$asset" | sha256sum | cut -d ' ' -f1)
        [[ $actual == "$expected" ]]
        if mtype -i "$disk@@2097152" "$asset" >/dev/null 2>original-image-unavailable.log; then
            echo 'fixture: the cut should leave only the helper able to load the recovery image' >&2
            exit 1
        fi
        printf '%s\n' "$actual" > verified-helper-image.sha256
    fi
fi
if [[ ${REPART_FAULT:-} == handoff-reclaim ]]; then
    [[ $mode == uefi-handoff && $donor_type == local && ${REPART_HANDOFF_REUSE:-0} == 0 ]]
    interrupt_guest handoff-layout 'repart: disk 1 layout durable' "${with_donor[@]}"
    original_entry=$(grep -oE 'EFI selector installed \([0-9]+ bytes, Boot[0-9A-Fa-f]{4}\)' activate.log |
        tail -1 | sed -E 's/.*Boot([^)]*)\)/\1/')
    [[ $original_entry =~ ^[0-9A-Fa-f]{4}$ ]]
    interrupt_guest handoff-reclaim-failure 'repart: maintenance stopped' "${with_donor[@]}"
    grep -F 'primary GPT entry array write, flush, or readback failed' handoff-reclaim-failure.log
    PYTHONPATH="$here" python3 - "$disk" plan.json <<'PY' | tee handoff-reclaim-proof.txt
import json
import sys

from partition_table import _parse_gpt_copy

with open(sys.argv[2], encoding="utf-8") as file:
    plan = json.load(file)
sector, blocks = plan["after"]["sector"], plan["after"]["blocks"]
number = plan["boot"]["handoff"]["number"]
with open(sys.argv[1], "rb") as disk:
    for which, lba, expected in (("primary", 1, True), ("backup", blocks - 1, False)):
        copy = _parse_gpt_copy(disk.fileno(), sector, blocks, lba)
        offset = (number - 1) * copy["entry_size"]
        if any(copy["array"][offset:offset + 16]) != expected:
            raise SystemExit(f"{which} GPT does not reflect the injected reclaim failure")
        print(f"{which} GPT is valid, temporary ESP present={expected}")
PY
fi
boot_guest maintenance 'repart: restored ('
if [[ ${REPART_FAULT:-} == mkfs-write ]]; then
    grep -F 'resuming phase rebuilding' maintenance.log
fi
if [[ $maintenance_fips == 1 ]]; then
    grep -F 'repart: verified the maintenance FIPS kernel and OpenSSL FIPS provider' maintenance.log
fi
if [[ ${REPART_FAULT:-} == checkpoint || ${REPART_FAULT:-} == archive-corruption ]]; then
    grep -F 'repart: retaining restored filesystem' maintenance.log
fi
if [[ ${REPART_FAULT:-} == enumeration ]]; then
    resolved_target='repart: target /dev/disk/by-id/virtio-repart-target resolves to '
    original=$(grep -F "$resolved_target" interrupted.log | tr -d '\r' | tail -1)
    recovered=$(grep -F "$resolved_target" maintenance.log | tr -d '\r' | tail -1)
    [[ -n $original && -n $recovered && $original != "$recovered" ]]
    printf '%s\n%s\n' "$original" "$recovered" > disk-enumeration.txt
    grep -F 'repart: retaining restored filesystem' maintenance.log
    sha256sum --check decoy.sha256
fi
if [[ ${REPART_FAULT:-} == handoff ]]; then
    grep -F "repart: maintenance entered through EFI Boot$helper_entry" maintenance.log
    printf 'Power was cut after the original ESP GPT entry changed.\n' > handoff-cut-proof.txt
    printf 'Temporary recovery option: Boot%s\n' "$helper_entry" >> handoff-cut-proof.txt
    printf 'Maintenance resumed through the temporary recovery ESP.\n' >> handoff-cut-proof.txt
fi
if [[ ${REPART_FAULT:-} == handoff-reclaim ]]; then
    grep -F "repart: maintenance entered through EFI Boot$original_entry" maintenance.log
    grep -F 'repart: original ESP now provides the recovery path; temporary GPT entry reclaimed' maintenance.log
fi
if [[ ${REPART_FAULT:-} == candidate-hang ]]; then
    truncate -s 1M candidate-stall.raw
    interrupt_guest candidate-stall 'fixture: CANDIDATE STALLED BEFORE ADMISSION' "${with_donor[@]}" \
        -drive "if=none,id=stall,format=raw,readonly=on,file=$work/candidate-stall.raw" \
        -device 'virtio-blk-pci,drive=stall,serial=repart-fixture-stall'
    boot_command candidate-retry "${with_donor[@]}" &
    retry_pid=$!
    if ! timeout 180 python3 - "$here" <<'PY'
import socket
import sys
import time

sys.path.insert(0, sys.argv[1])
from repart import digest, json_bytes, load_plan

approval = digest(json_bytes(load_plan("plan.json")))
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as serial:
    deadline = time.monotonic() + 10
    while True:
        try:
            serial.connect("candidate-retry.sock")
            break
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)
    serial.settimeout(90)
    window = b""
    while b"Authorized console is available" not in window:
        block = serial.recv(4096)
        if not block:
            raise RuntimeError("recovery shut down before the authorized console opened")
        window = (window + block)[-8192:]
    plan = "/etc/repart/plan.json"
    candidate = f"python3 /usr/lib/repart/bootstrap.py candidate {plan} --retry-approved"
    commands = (
        f"python3 /usr/lib/repart/repart.py status {plan} --human\n"
        f"if {candidate} {'0' * 64}; then busybox poweroff -f; fi\n"
        "mount -o remount,ro /sys/firmware/efi/efivars || busybox poweroff -f\n"
        f"if {candidate} {approval}; then busybox poweroff -f; fi\n"
        "if efibootmgr | grep -q '^BootNext:'; then busybox poweroff -f; fi\n"
        "mount -o remount,rw /sys/firmware/efi/efivars || busybox poweroff -f\n"
        f"{candidate} {approval} && sync && busybox reboot -f\n"
    )
    serial.sendall(commands.encode("ascii"))
    while serial.recv(4096):
        pass
PY
    then
        kill "$retry_pid" 2>/dev/null || true
        wait "$retry_pid" || true
        tail -60 candidate-retry.log
        exit 1
    fi
    wait "$retry_pid"
    grep -F 'production candidate already requested; preserve this restored generation' candidate-retry.log
    grep -F 'Phase candidate' candidate-retry.log
    grep -F 'Original production fallback closed' candidate-retry.log
    grep -F 'candidate retry approval does not match the plan' candidate-retry.log
    grep -F 'Could not set BootNext: Read-only file system' candidate-retry.log
    grep -F 'repart: candidate (' candidate-retry.log
    if grep -Eq 'verified restore for filesystem|fixture: VERIFIED PRODUCTION' candidate-retry.log; then
        echo 'fixture: a failed production attempt must hold the restored generation for an approved retry' >&2
        exit 1
    fi
fi
if [[ ${REPART_FAULT:-} == donor-release ]]; then
    interrupt_guest donor-removal-interrupted 'REPART_POWERCUT donor-removed' "${with_donor[@]}" \
        -smbios 'type=1,serial=repart-test-donor-removed'
    grep -F 'repart: released transaction boot storage' donor-removal-interrupted.log
    if grep -Fq "repart: released this transaction's donor generation" donor-removal-interrupted.log; then
        echo 'fixture: the cut must precede the donor release receipt' >&2
        exit 1
    fi
fi
boot_guest production 'fixture: VERIFIED PRODUCTION'
if [[ ${REPART_FAULT:-} != donor-release ]]; then
    grep -F 'repart: released transaction boot storage' production.log
    grep -F 'repart: complete (' production.log
fi
if [[ ${REPART_RETENTION:-} == release ]]; then
    grep -F "repart: released this transaction's donor generation" production.log
    if [[ $donor_type == smb ]]; then
        [[ ! -e "$smb_share_root/repart/$tx" ]]
        grep -Fx 'preserved SMB share sentinel' "$smb_share_root/keep.txt"
        echo 'fixture: SMB transaction namespace removed and unrelated share data preserved'
    else
        verify_donor=$(losetup --show -fP "$donor")
        loops+=("$verify_donor")
        udevadm settle
        mkdir donor-readback
        mount -o ro "${verify_donor}p1" donor-readback
        mounts+=("$work/donor-readback")
        [[ ! -e "donor-readback/repart/$tx" ]]
        if [[ ${REPART_FAULT:-} == donor-release ]]; then
            grep -Fx 'unrelated donor data' donor-readback/keep.txt
        fi
        echo 'fixture: donor transaction namespace removed'
    fi
fi
boot_guest final 'fixture: VERIFIED PRODUCTION'
grep -F '"status": "complete"' final.log
if [[ ${REPART_IMA_MEASURE:-0} == 1 || ${REPART_IMA_APPRAISE:-0} == 1 ]]; then
    grep -F -e 'fixture: measured IMA policy ' -e 'fixture: integrity appraisal ' prepare.log |
        tr -d '\r' > ima-policy-before.txt
    grep -F -e 'fixture: measured IMA policy ' -e 'fixture: integrity appraisal ' final.log |
        tr -d '\r' > ima-policy-after.txt
    cmp ima-policy-before.txt ima-policy-after.txt
fi
if [[ ${REPART_IMA_APPRAISE:-0} == 1 ]]; then
    for phase in prepare production final; do
        grep -F 'cause=IMA-signature-required' "$phase.log" | grep -F 'name="/data/ima-unsigned"'
        grep -F 'cause=invalid-fail-immutable' "$phase.log" | grep -F 'name="/data/evm-mode-changed"'
    done
fi
if [[ $donor_type == ssh ]]; then
    sftp_donor_check_reconnected
    retention=$(python3 -c 'import json; print(json.load(open("plan.json"))["retention"])')
    case $retention in
        retain) sftp_donor_check_retained "$tx" plan.json "$here" ;;
        release-after-health-check) sftp_donor_check_clean "$tx" ;;
        *) echo "fixture: unsupported SFTP retention policy $retention" >&2; exit 1 ;;
    esac
fi
if [[ $network == esp ]]; then
    expected=$(sha256sum activation-generation/maintenance.efi | cut -d ' ' -f1)
    actual=$(mtype -i "$disk@@2097152" "::repart/$tx/maintenance.efi" | sha256sum | cut -d ' ' -f1)
    [[ $actual == "$expected" ]]
    printf '%s\n' "$actual" > verified-restored-image.sha256
fi
if [[ $bios_reservations != 0 ]]; then
    python3 -B - "$disk" bios-reserved-regions.txt plan.json <<'PY'
import hashlib
import json
import sys

with open(sys.argv[3], encoding="utf-8") as source:
    boot = json.load(source)["boot"]
with open(sys.argv[1], "rb") as disk, open(sys.argv[2], encoding="utf-8") as expected:
    reservations = []
    for line in expected:
        start, end, checksum = line.split()
        start, end = int(start), int(end)
        disk.seek(start * 512)
        assert hashlib.sha256(disk.read((end - start) * 512)).hexdigest() == checksum
        reservations.append([start, end])
    assert boot["existing_grub"]["unrecognized_extents"] == reservations
    print(f"fixture: preserved reserved BIOS sectors {reservations}")
PY
    if [[ $bios_reservations == split ]]; then
        grep -F 'repart: BIOS selector uses separate iPXE extent' workflow.log
        python3 -B - "$disk" plan.json <<'PY'
import json
import sys

with open(sys.argv[2], encoding="utf-8") as stream:
    boot = json.load(stream)["boot"]
start, size = boot["loader_start"], boot["loader_size"]
with open(sys.argv[1], "rb") as disk:
    disk.seek(start * 512)
    payload = disk.read(size * 512)
if len(payload) != size * 512 or any(payload):
    raise SystemExit("the approved disjoint BIOS loader extent was not fully cleared")
print(f"fixture: disjoint iPXE extent {start}..{start + size - 1} restored to zero")
PY
    fi
fi
sfdisk --verify "$disk"
echo "fixture: $mode passed"
