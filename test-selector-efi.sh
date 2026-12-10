#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
lab=$(realpath -m -- "${REPART_LAB_DIR:-/var/lib/reparture-lab}")
[[ $lab != / ]] || { echo 'REPART_LAB_DIR cannot be the filesystem root' >&2; exit 2; }
[[ $# == 1 ]] || {
    echo "Usage: $0 RUN_DIRECTORY below $lab" >&2
    exit 2
}
run=$1
case $run in
    "$lab"/*) ;;
    *) echo "selector test: run directory must be below $lab" >&2; exit 2 ;;
esac
parent=$(realpath -e -- "$(dirname -- "$run")")
[[ $parent == "$lab" || $parent == "$lab"/* ]] || {
    echo 'selector test: resolved run directory escapes lab root' >&2
    exit 2
}
run=$parent/$(basename -- "$run")
[[ ! -e $run ]] || {
    echo "selector test: refusing to overwrite existing run directory $run" >&2
    exit 1
}

for command in gcc ld objcopy qemu-system-x86_64 timeout sfdisk mkfs.fat mmd mcopy virt-fw-vars; do
    command -v "$command" >/dev/null || {
        echo "selector test: required tool is missing: $command" >&2
        exit 1
    }
done
code=/usr/share/edk2/ovmf/OVMF_CODE.fd
vars_template=/usr/share/edk2/ovmf/OVMF_VARS.fd
[[ -r $code && -r $vars_template ]] || {
    echo 'selector test: Fedora edk2-ovmf is required' >&2
    exit 1
}
mkdir -m 0700 -- "$run"
tx=0123456789abcdef0123456789abcdef
global_guid=8be4df61-93ca-11d2-aa0d-00e098032b8c
test_guid=8f53c6ca-9193-45a1-90ca-4b351344f071
saved_boot_order=0003,0000
original_boot_entry=0003
cp -- "$vars_template" "$run/boot-options.seed.fd"
virt-fw-vars --input "$run/boot-options.seed.fd" --append-boot-filepath '\EFI\BOOT\BOOTX64.EFI' \
    --output "$run/boot-options.seeded.fd"
virt-fw-vars --input "$run/boot-options.seeded.fd" --output-json "$run/boot-options.seeded.json"
python3 - "$run" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
seed = json.loads((directory / "boot-options.seeded.json").read_bytes())
boot0 = next(variable for variable in seed["variables"] if variable["name"] == "Boot0000")
boot0_data = bytes.fromhex(boot0["data"])
boot0_digest = hashlib.sha256(boot0["attr"].to_bytes(4, "little") + boot0_data).hexdigest()
(directory / "boot-options.digests").write_text(f"0003:{'0' * 64},0000:{boot0_digest}\n")
PY
boot_digests=$(<"$run/boot-options.digests")

gcc -std=gnu11 -O2 -Wall -Wextra -Werror -fpic -fshort-wchar -mno-red-zone \
    -maccumulate-outgoing-args -fno-stack-protector -fno-builtin \
    -I/usr/include/efi -I/usr/include/efi/x86_64 \
    -c "$here/test-selector-efi-child.c" -o "$run/child.o"
ld -nostdlib -znocombreloc -T /usr/lib/elf_x86_64_efi.lds -shared -Bsymbolic \
    /usr/lib/crt0-efi-x86_64.o "$run/child.o" -L/usr/lib -lefi -lgnuefi -o "$run/child.so"
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym -j .rel \
    -j .rela -j .reloc -O pei-x86-64 --subsystem=10 "$run/child.so" "$run/child.efi"
sha=$(sha256sum "$run/child.efi" | cut -d ' ' -f1)
[[ $(file -b "$run/child.efi") == *'PE32+ executable for EFI (application)'* ]] || {
    echo 'selector test: child is not a PE EFI application' >&2
    exit 1
}

make_selector() {
    local mode=$1 order=$2 output=$3
    shift 3
    "$here/build-efi.sh" --transaction "$tx" --source "$mode" --sha256 "$sha" \
        --boot-order "$order" --original-entry "$original_boot_entry" --boot-digests "$boot_digests" \
        --test-events --output "$output" "$@"
}

make_records() {
    local state=$1 mismatch=$2 directory=$3
    python3 - "$directory" "$tx" "$state" "$mismatch" <<'PY'
import base64
import hashlib
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
transaction, state, mismatch = sys.argv[2:]
for name in ("slot0.env", "slot1.env"):
    (directory / name).unlink(missing_ok=True)
record = {
    "finished": [],
    "layout": [],
    "manifest": None,
    "plan": "f" * 64,
    "phase": "scheduled",
    "sequence": 0,
    "version": 1,
}

def make_slot(boot_state, value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    prefix = (
        b"# GRUB Environment Block\n"
        + f"repart_boot={transaction}-{boot_state}\n".encode()
        + b"repart_record="
        + base64.b64encode(payload)
        + b"\n"
    )
    checksum = hashlib.sha256(prefix).hexdigest().encode()
    return (prefix + b"repart_checksum=" + checksum + b"\n").ljust(4096, b"#")

slot = make_slot(state, record)
slot1 = slot
if mismatch in {"true", "torn1"}:
    changed = bytearray(slot1)
    changed[-1] = ord("!")
    slot1 = bytes(changed)
elif mismatch == "torn0":
    changed = bytearray(slot)
    changed[-1] = ord("!")
    slot = bytes(changed)
elif mismatch == "missing0":
    slot = None
elif mismatch == "missing1":
    slot1 = None
elif mismatch == "conflict":
    newer = dict(record, phase="complete", sequence=1, manifest="a" * 64)
    slot1 = make_slot("production", newer)
elif mismatch == "checkpoint":
    newer = dict(record, phase="rebuilding", sequence=1, manifest="a" * 64, layout=[0])
    slot1 = make_slot(state, newer)
elif mismatch in {"checksum", "padding"}:
    changed = bytearray(slot)
    if mismatch == "checksum":
        checksum_start = slot.index(b"repart_checksum=") + len(b"repart_checksum=")
        changed[checksum_start] = ord("0") if changed[checksum_start] != ord("0") else ord("1")
    else:
        changed[-1] = ord("!")
    slot = bytes(changed)
    slot1 = slot
if slot is not None:
    (directory / "slot0.env").write_bytes(slot)
if slot1 is not None:
    (directory / "slot1.env").write_bytes(slot1)
PY
}

make_fs_image() {
    local name=$1 selector=$2 state=$3 child_mode=$4 mismatch=$5
    local disk="$run/$name.raw" esp="$run/$name.esp"
    truncate -s 32M "$disk"
    printf 'label: gpt\nunit: sectors\n\nstart=2048, size=28672, type=U, uuid=52a0b10c-1111-4111-8111-123456789abc\n' |
        sfdisk "$disk" >/dev/null
    truncate -s 14M "$esp"
    mkfs.fat -F 16 -n REPARTTEST -i 52A0B10C "$esp" >/dev/null
    mmd -i "$esp" ::/EFI
    mmd -i "$esp" ::/EFI/BOOT
    mmd -i "$esp" ::/EFI/repart
    mmd -i "$esp" ::/repart
    mmd -i "$esp" "::/repart/$tx"
    mcopy -i "$esp" "$selector" ::/EFI/repart/repart.efi
    if [[ -e $run/boot-options.base.fd ]]; then
        mcopy -i "$esp" "$run/test-selector-efi-loader.efi" ::/EFI/BOOT/BOOTX64.EFI
    else
        mcopy -i "$esp" "$selector" ::/EFI/BOOT/BOOTX64.EFI
    fi
    if [[ $child_mode == local ]]; then
        mcopy -i "$esp" "$run/child.efi" "::/repart/$tx/maintenance.efi"
    elif [[ $child_mode == ipxe ]]; then
        mcopy -i "$esp" "$run/child.efi" ::/EFI/repart/ipxe.efi
    elif [[ $child_mode == tampered ]]; then
        cp -- "$run/child.efi" "$run/tampered-child.efi"
        printf 'x' >> "$run/tampered-child.efi"
        mcopy -i "$esp" "$run/tampered-child.efi" "::/repart/$tx/maintenance.efi"
    elif [[ $child_mode == external ]]; then
        local external="$run/$name.external.raw" external_esp="$run/$name.external.esp"
        truncate -s 32M "$external"
        printf 'label: gpt\nunit: sectors\n\nstart=2048, size=28672, type=U\n' |
            sfdisk "$external" >/dev/null
        truncate -s 14M "$external_esp"
        mkfs.fat -F 16 -n REPARTEXT -i 52A0B10D "$external_esp" >/dev/null
        mmd -i "$external_esp" ::/repart
        mmd -i "$external_esp" "::/repart/$tx"
        mcopy -i "$external_esp" "$run/child.efi" "::/repart/$tx/maintenance.efi"
        dd if="$external_esp" of="$external" bs=512 seek=2048 conv=notrunc status=none
    fi
    make_records "$state" "$mismatch" "$run" || exit 1
    [[ ! -e $run/slot0.env ]] || mcopy -i "$esp" "$run/slot0.env" ::/EFI/repart/slot0.env
    [[ ! -e $run/slot1.env ]] || mcopy -i "$esp" "$run/slot1.env" ::/EFI/repart/slot1.env
    dd if="$esp" of="$disk" bs=512 seek=2048 conv=notrunc status=none
    if [[ -e $run/boot-options.base.fd ]]; then
        local rewrite=0
        case $name in
            recycled-production) rewrite=1 ;;
            recycled-ambiguous) rewrite=2 ;;
            recycled-missing) rewrite=3 ;;
        esac
        python3 - "$run/boot-options.rewrite.json" "$test_guid" "$rewrite" <<'PY'
import json
import sys
from pathlib import Path

Path(sys.argv[1]).write_text(json.dumps({"version": 2, "variables": [{
    "name": "RepartTestRewrite", "guid": sys.argv[2], "attr": 7,
    "data": f"{int(sys.argv[3]):02x}",
}]}))
PY
        virt-fw-vars --input "$run/boot-options.base.fd" \
            --set-json "$run/boot-options.rewrite.json" --output "$run/$name.vars.fd"
    else
        cp -- "$run/boot-options.seeded.fd" "$run/$name.vars.fd"
    fi
    printf '%s\n' "$disk"
}

run_qemu() {
    local name=$1 disk=$2 expected_child=$3 expected_file=$4 expected_hold=$5 expected_reset=$6
    local expected_order=$7 external=${8:-} result
    local -a qemu_args=(
        '-machine' 'q35,accel=kvm'
        '-cpu' 'host' '-m' '1024' '-smp' '2'
        '-display' 'none' '-monitor' 'none' '-no-reboot'
        '-action' 'reboot=shutdown,shutdown=poweroff'
        '-drive' "if=pflash,format=raw,unit=0,readonly=on,file=$code"
        '-drive' "if=pflash,format=raw,unit=1,file=$run/$name.vars.fd"
        '-drive' "if=none,id=disk,format=raw,file=$disk"
        '-device' 'virtio-blk-pci,drive=disk'
        '-serial' "file:$run/$name.serial.log"
    )
    if [[ -n $external ]]; then
        qemu_args+=(
            '-drive' "if=none,id=external,format=raw,file=$external"
            '-device' 'virtio-blk-pci,drive=external'
        )
    fi
    set +e
    timeout --signal=TERM 6s qemu-system-x86_64 "${qemu_args[@]}" \
        >"$run/$name.stdout.log" 2>"$run/$name.stderr.log"
    result=$?
    set -e
    [[ $result == 124 || $result == 0 ]] || {
        echo "selector test: QEMU case $name exited unexpectedly with status $result" >&2
        cat "$run/$name.stderr.log" >&2
        exit 1
    }
    virt-fw-vars --input "$run/$name.vars.fd" --print --verbose > "$run/$name.vars.txt"
    virt-fw-vars --input "$run/$name.vars.fd" --output-json "$run/$name.vars.json"
    for marker in RepartSelectorStarted RepartSha256TestPassed RepartSha256TestFailed RepartStateSafe RepartStateRecovery RepartStateCandidate RepartStateProduction RepartJournalInvalid RepartJournalMirrorRecovered RepartJournalConflict RepartJournalCheckpointMismatch RepartRecoveryReturned RepartRecoveryFileFound RepartRecoveryHashVerified RepartTestChild RepartChildDeviceContext RepartRecoveryHold RepartTimerUnavailable RepartWaitError RepartFirmwareReset RepartBootOrderRestored RepartTestOriginalNumberSeen RepartTestOriginalNumberHashMatched RepartTestOriginalHashMatched; do
        present=false
        grep -F "name=$marker " "$run/$name.vars.txt" >/dev/null && present=true
        expected=false
        case $marker in
            RepartSelectorStarted) expected=true ;;
            RepartSha256TestPassed) expected=true ;;
            RepartSha256TestFailed) expected=false ;;
            RepartStateSafe) expected=$([[ $name == safe-no-image ]] && echo true || echo false) ;;
            RepartStateRecovery) expected=$([[ $name == recovery || $name == invalid-digest || $name == ipxe ||
                $name == timer-error || $name == wait-error || $name == external-recovery ||
                $name == damaged-journal || $name == torn-slot0 || $name == missing-slot0 ||
                $name == missing-slot1 || $name == conflicting-journal || $name == checkpoint-mismatch ||
                $name == recovery-no-image ]] && echo true || echo false) ;;
            RepartStateProduction) expected=$([[ $name == production || $name == production-reset-error ||
                $name == production-single-slot || $name == recycled-production ||
                $name == recycled-ambiguous || $name == recycled-missing ]] && echo true || echo false) ;;
            RepartJournalInvalid) expected=$([[ $name == bad-checksum || $name == bad-padding ||
                $name == damaged-journal-no-image ]] && echo true || echo false) ;;
            RepartJournalMirrorRecovered) expected=$([[ $name == damaged-journal || $name == torn-slot0 ||
                $name == missing-slot0 || $name == missing-slot1 ||
                $name == recovery-no-image || $name == production-single-slot ]] && echo true || echo false) ;;
            RepartJournalConflict) expected=$([[ $name == conflicting-journal ]] && echo true || echo false) ;;
            RepartJournalCheckpointMismatch) expected=$([[ $name == checkpoint-mismatch ]] && echo true || echo false) ;;
            RepartRecoveryReturned) expected=$([[ $name == bad-checksum || $name == bad-padding ||
                $name == damaged-journal-no-image ||
                $name == production || $name == production-single-slot ||
                $name == production-reset-error || $name == recycled-production ||
                $name == recycled-ambiguous || $name == recycled-missing ]] && echo false || echo true) ;;
            RepartRecoveryFileFound) expected=$expected_file ;;
            RepartRecoveryHashVerified) expected=$expected_child ;;
            RepartTestChild) expected=$expected_child ;;
            RepartChildDeviceContext) expected=$expected_child ;;
            RepartRecoveryHold) expected=$expected_hold ;;
            RepartTimerUnavailable) expected=$([[ $name == timer-error ]] && echo true || echo false) ;;
            RepartWaitError) expected=$([[ $name == wait-error ]] && echo true || echo false) ;;
            RepartFirmwareReset) expected=$expected_reset ;;
            RepartBootOrderRestored) expected=$expected_order ;;
            RepartTestOriginalNumberSeen) expected=$([[ $name == safe-no-image || $name == production ||
                $name == production-reset-error || $name == production-single-slot ||
                $name == recycled-production ]] && echo true || echo false) ;;
            RepartTestOriginalNumberHashMatched) expected=$([[ $name == safe-no-image || $name == production ||
                $name == production-reset-error || $name == production-single-slot ]] && echo true || echo false) ;;
            RepartTestOriginalHashMatched) expected=$([[ $name == safe-no-image || $name == production ||
                $name == production-reset-error || $name == production-single-slot ||
                $name == recycled-production ||
                $name == recycled-ambiguous ]] && echo true || echo false) ;;
        esac
        [[ $present == "$expected" ]] || {
            echo "selector test: $name marker $marker was $present, expected $expected" >&2
            grep -aE 'BdsDxe|repart|Exception Type|Load Error|security violation' \
                "$run/$name.serial.log" "$run/$name.stderr.log" 2>/dev/null |
                cut -c1-200 | tail -25 >&2 || true
            exit 1
        }
    done
}

assert_boot_order() {
    local name=$1 expected=$2 boot_next_expected=${3:-}
    python3 - "$run/$name.vars.json" "$expected" "$boot_next_expected" \
        "$run/$name.serial.log" <<'PY'
import json
import sys

variables = json.loads(open(sys.argv[1], encoding="utf-8").read())["variables"]
name = sys.argv[1].rsplit("/", 1)[-1].removesuffix(".vars.json")
serial = open(sys.argv[4], encoding="utf-8", errors="replace").read()
boot_order = next(item for item in variables if item["name"] == "BootOrder")
data = bytes.fromhex(boot_order["data"])
actual = [int.from_bytes(data[offset:offset + 2], "little") for offset in range(0, len(data), 2)]
expected = sys.argv[2]
if expected == "recovery":
    if "BdsDxe: starting Boot0000" not in serial or 0 not in actual:
        raise SystemExit(f"recovery option was lost: Boot0000 did not start; BootOrder={actual}")
    if any(item["name"] == "BootNext" for item in variables):
        raise SystemExit("a missing or ambiguous original EFI option armed BootNext")
    before = next(item for item in variables if item["name"] == "RepartTestBootOrderBefore")
    if bytes.fromhex(before["data"]) != data:
        raise SystemExit("a missing or ambiguous original EFI option changed BootOrder")
else:
    wanted = [int(value, 16) for value in expected.split(",")]
    if actual != wanted:
        raise SystemExit(f"restored BootOrder was {actual}, expected {wanted}")
    boot_next = next((item for item in variables if item["name"] == "BootNext"), None)
    expected_next = int(sys.argv[3], 16)
    if boot_next is None or int.from_bytes(bytes.fromhex(boot_next["data"]), "little") != expected_next:
        raise SystemExit(f"BootNext does not target the verified production entry: {boot_next}")
print(f"selector test: {name} BootOrder=" + ",".join(f"{value:04x}" for value in actual))
PY
}

selector="$run/selector-local.efi"
make_selector local "$saved_boot_order" "$selector"
disk=$(make_fs_image recovery "$selector" recovery local false)
run_qemu recovery "$disk" true true true false false
echo 'selector test: local pinned payload loaded through OVMF'

python3 - "$run/recovery.vars.json" "$run/boot-options.metadata.json" \
    "$run/boot-options.base-order.json" "$global_guid" <<'PY'
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

source, metadata_path, base_order_path, global_guid = sys.argv[1:]
variables = json.loads(Path(source).read_text())['variables']
by_number = {}
for variable in variables:
    match = re.fullmatch(r'Boot([0-9A-Fa-f]{4})', variable['name'])
    if match:
        by_number[int(match.group(1), 16)] = variable
if 3 not in by_number:
    raise SystemExit('OVMF did not create Boot0003 for the production fixture')
order_variable = next(item for item in variables if item['name'] == 'BootOrder')
order_data = bytes.fromhex(order_variable['data'])
firmware_order = [int.from_bytes(order_data[i:i + 2], 'little')
                  for i in range(0, len(order_data), 2)]
if 3 not in firmware_order or 0 not in firmware_order or len(set(firmware_order)) != len(firmware_order):
    raise SystemExit(f'OVMF returned an unusable BootOrder: {firmware_order}')
production_source = by_number[3]
production_data = bytearray.fromhex(production_source['data'])
description_start = 6
description_end = description_start
while production_data[description_end:description_end + 2] != bytes((0, 0)):
    description_end += 2
description = 'Original system '.encode('utf-16le') + bytes((0, 0))
if len(description) != description_end + 2 - description_start:
    raise SystemExit('OVMF Boot0003 description has unexpected geometry')
production_data = production_data[:description_start] + description + production_data[description_end + 2:]
production = {
    'name': 'Boot000A', 'guid': production_source['guid'], 'attr': production_source['attr'],
    'data': production_data.hex(),
}
by_number[10] = production
saved_order = [10, 0] + [number for number in firmware_order if number not in {10, 0}]
digests = []
for number in saved_order:
    variable = by_number.get(number)
    if variable is None:
        raise SystemExit(f'BootOrder references missing Boot{number:04X}')
    content = bytes.fromhex(variable['data'])
    identity = hashlib.sha256(variable['attr'].to_bytes(4, 'little') + content).hexdigest()
    digests.append(f'{number:04x}:{identity}')
recycled = []
for number in saved_order:
    if number == 10:
        mapped = 11
    elif number == 3:
        continue
    else:
        mapped = number
    if mapped not in recycled:
        recycled.append(mapped)
metadata = {
    'original': '000a',
    'order': ','.join(f'{number:04x}' for number in saved_order),
    'digests': ','.join(digests),
    'recycled_order': ','.join(f'{number:04x}' for number in recycled),
}
Path(metadata_path).write_text(json.dumps(metadata, sort_keys=True) + '\n')
Path(base_order_path).write_text(json.dumps({'version': 2, 'variables': [
    {'name': 'BootOrder', 'guid': global_guid, 'attr': order_variable['attr'],
     'data': struct.pack('<H', 0).hex()},
    production,
]}))
print(f"selector test: derived a unique production Boot000A from OVMF; saved order {metadata['order']}")
PY
original_boot_entry=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["original"])' "$run/boot-options.metadata.json")
saved_boot_order=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["order"])' "$run/boot-options.metadata.json")
boot_digests=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["digests"])' "$run/boot-options.metadata.json")
recycled_order=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["recycled_order"])' "$run/boot-options.metadata.json")

delete_args=(--delete BootCurrent --delete BootNext
    --delete RepartChildDeviceContext --delete RepartRecoveryFileFound
    --delete RepartRecoveryHashVerified --delete RepartRecoveryHold
    --delete RepartRecoveryReturned --delete RepartSelectorStarted
    --delete RepartSha256TestPassed --delete RepartSha256TestFailed
    --delete RepartStateSafe --delete RepartStateRecovery
    --delete RepartStateCandidate --delete RepartStateProduction
    --delete RepartJournalInvalid --delete RepartJournalMirrorRecovered
    --delete RepartJournalConflict --delete RepartJournalCheckpointMismatch
    --delete RepartTestChild
    --delete RepartTimerUnavailable --delete RepartWaitError
    --delete RepartFirmwareReset --delete RepartBootOrderRestored
    --delete RepartTestOriginalNumberSeen --delete RepartTestOriginalNumberHashMatched
    --delete RepartTestOriginalHashMatched)
virt-fw-vars --input "$run/recovery.vars.fd" "${delete_args[@]}" \
    --set-json "$run/boot-options.base-order.json" --output "$run/boot-options.base.fd"

gcc -std=gnu11 -O2 -Wall -Wextra -Werror -fpic -fshort-wchar -mno-red-zone \
    -maccumulate-outgoing-args -fno-stack-protector -fno-builtin \
    -I/usr/include/efi -I/usr/include/efi/x86_64 \
    -c "$here/test-selector-efi-loader.c" -o "$run/loader.o"
ld -nostdlib -znocombreloc -T /usr/lib/elf_x86_64_efi.lds -shared -Bsymbolic \
    /usr/lib/crt0-efi-x86_64.o "$run/loader.o" -L/usr/lib -lefi -lgnuefi -o "$run/loader.so"
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym -j .rel \
    -j .rela -j .reloc -O pei-x86-64 --subsystem=10 "$run/loader.so" \
    "$run/test-selector-efi-loader.efi"

make_selector local "$saved_boot_order" "$selector"

disk=$(make_fs_image invalid-digest "$selector" recovery tampered false)
run_qemu invalid-digest "$disk" false true true false false
echo 'selector test: payload digest mismatch entered recovery hold'

disk=$(make_fs_image damaged-journal "$selector" recovery local torn1)
run_qemu damaged-journal "$disk" true true true false false
assert_boot_order damaged-journal recovery
echo 'selector test: one torn journal mirror used the remaining recovery record'

for case_name in torn-slot0 missing-slot0 missing-slot1; do
    mismatch=$case_name
    case $case_name in
        torn-slot0) mismatch=torn0 ;;
        missing-slot0) mismatch=missing0 ;;
        missing-slot1) mismatch=missing1 ;;
    esac
    disk=$(make_fs_image "$case_name" "$selector" recovery local "$mismatch")
    run_qemu "$case_name" "$disk" true true true false false
    assert_boot_order "$case_name" recovery
    echo "selector test: $case_name retained the valid recovery journal copy"
done

disk=$(make_fs_image conflicting-journal "$selector" recovery local conflict)
run_qemu conflicting-journal "$disk" true true true false false
assert_boot_order conflicting-journal recovery
echo 'selector test: valid journal boot-state conflict selected recovery'

disk=$(make_fs_image checkpoint-mismatch "$selector" recovery local checkpoint)
run_qemu checkpoint-mismatch "$disk" true true true false false
assert_boot_order checkpoint-mismatch recovery
echo 'selector test: adjacent checkpoints with one boot state kept recovery selected'

disk=$(make_fs_image recovery-no-image "$selector" recovery absent torn0)
run_qemu recovery-no-image "$disk" false false true false false
assert_boot_order recovery-no-image recovery
echo 'selector test: missing recovery image remained held without restoring production BootOrder'

disk=$(make_fs_image damaged-journal-no-image "$selector" recovery absent checksum)
run_qemu damaged-journal-no-image "$disk" false false true false false
assert_boot_order damaged-journal-no-image recovery
echo 'selector test: invalid journal plus missing image stayed in the firmware recovery hold'

disk=$(make_fs_image bad-checksum "$selector" recovery local checksum)
run_qemu bad-checksum "$disk" true true true false false
echo 'selector test: identical journal copies with a bad SHA-256 entered pinned maintenance'

disk=$(make_fs_image bad-padding "$selector" recovery local padding)
run_qemu bad-padding "$disk" true true true false false
echo 'selector test: non-# journal padding entered pinned maintenance'

disk=$(make_fs_image external-recovery "$selector" recovery external false)
run_qemu external-recovery "$disk" true true true false false "$run/external-recovery.external.raw"
echo 'selector test: local source found a pinned child on a separately connected EFI filesystem'

selector="$run/selector-no-timer.efi"
make_selector local "$saved_boot_order" "$selector" --test-no-timer
disk=$(make_fs_image timer-error "$selector" recovery tampered false)
run_qemu timer-error "$disk" false true true false false
echo 'selector test: timer creation failure retained the destructive recovery hold'

selector="$run/selector-wait-error.efi"
make_selector local "$saved_boot_order" "$selector" --test-wait-error
disk=$(make_fs_image wait-error "$selector" recovery tampered false)
run_qemu wait-error "$disk" false true true false false
echo 'selector test: event wait failure retained the destructive recovery hold'

disk=$(make_fs_image safe-no-image "$selector" safe absent false)
run_qemu safe-no-image "$disk" false false false true true
echo 'selector test: dual safe records restored BootOrder and requested a cold firmware reset'

selector="$run/selector-ipxe.efi"
make_selector ipxe "$saved_boot_order" "$selector"
disk=$(make_fs_image ipxe "$selector" recovery ipxe false)
run_qemu ipxe "$disk" true true true false false
echo 'selector test: own-ESP iPXE image was hash-checked and loaded'

selector="$run/selector-production.efi"
make_selector local "$saved_boot_order" "$selector"
disk=$(make_fs_image production "$selector" production absent false)
run_qemu production "$disk" false false false true true
assert_boot_order production "$saved_boot_order" "$original_boot_entry"
echo 'selector test: committed state restored the saved firmware BootOrder'

disk=$(make_fs_image production-single-slot "$selector" production absent torn1)
run_qemu production-single-slot "$disk" false false false true true
assert_boot_order production-single-slot "$saved_boot_order" "$original_boot_entry"
echo 'selector test: one valid committed production mirror restored BootOrder'

selector="$run/selector-recycled.efi"
make_selector local "$saved_boot_order" "$selector"
disk=$(make_fs_image recycled-production "$selector" production absent false)
run_qemu recycled-production "$disk" false false false true true
assert_boot_order recycled-production "$recycled_order" 000b
echo 'selector test: original production EFI option followed its LoadOption digest to a new number'

for case_name in recycled-ambiguous recycled-missing; do
    disk=$(make_fs_image "$case_name" "$selector" production absent false)
    run_qemu "$case_name" "$disk" false false true false false
    assert_boot_order "$case_name" recovery
    echo "selector test: $case_name retained the running recovery option without changing BootOrder"
done

selector="$run/selector-production-reset-error.efi"
make_selector local "$saved_boot_order" "$selector" --test-reset-error
disk=$(make_fs_image production-reset-error "$selector" production absent false)
run_qemu production-reset-error "$disk" false false true true true
assert_boot_order production-reset-error "$saved_boot_order" "$original_boot_entry"
echo 'selector test: failed cold reset after production commit retained the firmware recovery hold'

printf 'selector test: all OVMF cases passed; artifacts are in %s\n' "$run"
