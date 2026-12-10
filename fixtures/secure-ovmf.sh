#!/usr/bin/env bash
set -euo pipefail

lab=$(realpath -m -- "${REPART_LAB_DIR:-/var/lib/reparture-lab}")
[[ $lab != / ]] || { echo 'REPART_LAB_DIR cannot be the filesystem root' >&2; exit 2; }
code=/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd
vars_template=/usr/share/edk2/ovmf/OVMF_VARS.fd

usage() {
    echo "Usage: $0 prepare RUN_DIRECTORY | $0 test RUN_DIRECTORY" >&2
    exit 2
}

checked_directory() {
    local requested=$1 parent
    [[ $requested == "$lab"/* ]] || {
        echo "secure-ovmf: run directory must be inside $lab" >&2
        return 1
    }
    parent=$(realpath -e -- "$(dirname -- "$requested")")
    [[ $parent == "$lab" || $parent == "$lab"/* ]] || {
        echo 'secure-ovmf: resolved run directory escapes the lab root' >&2
        return 1
    }
    printf '%s/%s\n' "$parent" "$(basename -- "$requested")"
}

prepare() {
    local requested=$1 directory dbx
    command -v virt-fw-vars >/dev/null || {
        echo 'secure-ovmf: install python3-virt-firmware' >&2
        return 1
    }
    command -v openssl >/dev/null || {
        echo 'secure-ovmf: install openssl' >&2
        return 1
    }
    [[ -r $code && -r $vars_template ]] || {
        echo 'secure-ovmf: install Fedora edk2-ovmf' >&2
        return 1
    }
    dbx=$(find /usr/share/edk2/ovmf -maxdepth 1 -type f -name 'DBXUpdate-*.x64.bin' | sort -V | tail -n1)
    [[ -r $dbx ]] || {
        echo 'secure-ovmf: install the OVMF Secure Boot revocation database with edk2-ovmf' >&2
        return 1
    }
    [[ ! -e $requested ]] || {
        echo "secure-ovmf: refusing to overwrite existing run directory $requested" >&2
        return 1
    }
    directory=$(checked_directory "$requested")
    mkdir -m 0700 -- "$directory"
    chmod 0700 -- "$directory"

    for name in PK KEK DB; do
        openssl req -new -x509 -newkey rsa:2048 -sha256 -nodes -days 30 \
            -subj "/CN=Repart disposable $name key/" \
            -keyout "$directory/$name.key" -out "$directory/$name.crt" \
            >/dev/null 2>&1
        chmod 0600 -- "$directory/$name.key"
        chmod 0644 -- "$directory/$name.crt"
    done
    cp --reflink=never -- "$vars_template" "$directory/OVMF_VARS.fd"
    virt-fw-vars --input "$directory/OVMF_VARS.fd" \
        --set-dbx "$dbx" \
        --set-pk 6ba7b810-9dad-11d1-80b4-00c04fd430c8 "$directory/PK.crt" \
        --add-kek 6ba7b811-9dad-11d1-80b4-00c04fd430c8 "$directory/KEK.crt" \
        --add-db 6ba7b812-9dad-11d1-80b4-00c04fd430c8 "$directory/DB.crt" \
        --no-microsoft --secure-boot --output "$directory/OVMF_VARS.secure.fd"
    chmod 0600 -- "$directory/OVMF_VARS.secure.fd"
    virt-fw-vars --input "$directory/OVMF_VARS.secure.fd" --print --verbose \
        > "$directory/OVMF_VARS.txt"
    sha256sum "$dbx" > "$directory/DBX.sha256"
    for name in PK KEK db; do
        grep -F "name=$name " "$directory/OVMF_VARS.txt" >/dev/null || {
            echo "secure-ovmf: the test varstore has no $name variable" >&2
            return 1
        }
    done
    if grep -E 'subject CN=(Microsoft|Red Hat)' "$directory/OVMF_VARS.txt" >/dev/null; then
        echo 'secure-ovmf: a vendor certificate entered the disposable key store' >&2
        return 1
    fi
    [[ $(grep -c 'subject CN=Repart disposable' "$directory/OVMF_VARS.txt") == 3 ]] || {
        echo 'secure-ovmf: expected only the three disposable enrolled keys' >&2
        return 1
    }
    chmod -R go-rwx -- "$directory"
    cat <<EOF
secure-ovmf: disposable keys enrolled
OVMF_CODE=$code
OVMF_VARS=$directory/OVMF_VARS.secure.fd
DBX=$dbx
PK_CERT=$directory/PK.crt
KEK_CERT=$directory/KEK.crt
DB_CERT=$directory/DB.crt
DB_KEY=$directory/DB.key
EOF
}

build_probe() {
    local directory=$1 config=$2 output=$3
    grub2-mkimage -O x86_64-efi -d /usr/lib/grub/x86_64-efi -p / \
        -c "$config" -o "$output" echo serial terminal reboot
    sbsign --key "$directory/DB.key" --cert "$directory/DB.crt" \
        --output "$directory/BOOTX64.trusted.efi" "$output" >/dev/null
    sbverify --cert "$directory/DB.crt" "$directory/BOOTX64.trusted.efi" >/dev/null
}

make_esp() {
    local image=$1 boot=$2 filesystem=${1%.raw}.esp.img
    truncate -s 64M "$image"
    printf 'label: gpt\nunit: sectors\n\nstart=2048, size=122880, type=U\n' |
        sfdisk "$image" >/dev/null
    truncate -s 60M "$filesystem"
    mkfs.fat -F 32 -n REPARTTEST -i 52A0B10C "$filesystem" >/dev/null
    mmd -i "$filesystem" ::/EFI
    mmd -i "$filesystem" ::/EFI/BOOT
    mcopy -i "$filesystem" "$boot" ::/EFI/BOOT/BOOTX64.EFI
    dd if="$filesystem" of="$image" bs=512 seek=2048 conv=notrunc status=none
    rm -- "$filesystem"
}

boot_probe() {
    local directory=$1 label=$2 expected=$3 result timeout_seconds=10
    local -a command=(
        qemu-system-x86_64
        -machine 'q35,smm=on,accel=kvm'
        -global 'driver=cfi.pflash01,property=secure,value=on'
        -m 1024 -smp 2 -display none -monitor none
        -no-reboot -action 'reboot=shutdown,shutdown=poweroff'
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code"
        -drive "if=pflash,format=raw,unit=1,file=$directory/OVMF_VARS.secure.fd"
        -drive "if=none,id=disk,format=raw,file=$directory/$label-esp.raw"
        -device 'virtio-blk-pci,drive=disk,bootindex=1'
        -serial "file:$directory/$label.serial.log"
        -debugcon "file:$directory/$label.debug.log"
        -global isa-debugcon.iobase=0x402
    )
    if [[ $expected == accepted ]]; then
        timeout_seconds=30
    fi
    set +e
    timeout --signal=TERM "${timeout_seconds}s" "${command[@]}"
    result=$?
    set -e
    if [[ $expected == accepted ]]; then
        [[ $result == 0 ]] || {
            echo "secure-ovmf: QEMU did not exit after the trusted EFI image rebooted (exit $result)" >&2
            return 1
        }
        grep -F "SECURE-BOOT-TRUSTED-$label" "$directory/$label.serial.log" >/dev/null || {
            echo 'secure-ovmf: firmware did not run the signed EFI image' >&2
            return 1
        }
        return
    fi
    if grep -F "SECURE-BOOT-UNTRUSTED-$label" "$directory/$label.serial.log" >/dev/null; then
        echo 'secure-ovmf: firmware ran the unsigned EFI image' >&2
        return 1
    fi
    [[ $result == 124 ]] || {
        echo "secure-ovmf: unsigned EFI control exited unexpectedly (exit $result)" >&2
        return 1
    }
    grep -Eiq 'security violation|access denied|failed to load.*security' \
        "$directory/$label.serial.log" "$directory/$label.debug.log" || {
        echo 'secure-ovmf: unsigned control did not record a firmware trust rejection' >&2
        return 1
    }
}

test_secure_boot() {
    local requested=$1 directory
    directory=$(checked_directory "$requested")
    [[ -d $directory && -r $directory/OVMF_VARS.secure.fd && -r $directory/DB.key ]] || {
        echo 'secure-ovmf: run prepare first' >&2
        return 1
    }
    for tool in grub2-mkimage sbsign sbverify sfdisk mkfs.fat mmd mcopy qemu-system-x86_64; do
        command -v "$tool" >/dev/null || {
            echo "secure-ovmf: missing test dependency $tool" >&2
            return 1
        }
    done
    local good_config=$directory/trusted.cfg bad_config=$directory/untrusted.cfg
    printf 'serial --unit=0 --speed=115200\nterminal_output serial_efi0\necho SECURE-BOOT-TRUSTED-good\nreboot\n' > "$good_config"
    printf 'serial --unit=0 --speed=115200\nterminal_output serial_efi0\necho SECURE-BOOT-UNTRUSTED-bad\nreboot\n' > "$bad_config"
    build_probe "$directory" "$good_config" "$directory/BOOTX64.good.unsigned.efi"
    grub2-mkimage -O x86_64-efi -d /usr/lib/grub/x86_64-efi -p / \
        -c "$bad_config" -o "$directory/BOOTX64.bad.unsigned.efi" echo serial terminal reboot
    make_esp "$directory/good-esp.raw" "$directory/BOOTX64.trusted.efi"
    make_esp "$directory/bad-esp.raw" "$directory/BOOTX64.bad.unsigned.efi"
    boot_probe "$directory" good accepted
    cp --reflink=never -- "$directory/OVMF_VARS.secure.fd" "$directory/OVMF_VARS.bad-boot.fd"
    mv -- "$directory/OVMF_VARS.secure.fd" "$directory/OVMF_VARS.saved.fd"
    trap 'mv -f -- "$directory/OVMF_VARS.saved.fd" "$directory/OVMF_VARS.secure.fd" 2>/dev/null || true' RETURN
    cp --reflink=never -- "$directory/OVMF_VARS.bad-boot.fd" "$directory/OVMF_VARS.secure.fd"
    boot_probe "$directory" bad rejected
    mv -- "$directory/OVMF_VARS.saved.fd" "$directory/OVMF_VARS.secure.fd"
    trap - RETURN
    printf 'secure-ovmf: trusted EFI image booted and unsigned control was rejected\n'
}

(( $# == 2 )) || usage
case $1 in
    prepare) prepare "$2" ;;
    test) test_secure_boot "$2" ;;
    *) usage ;;
esac
