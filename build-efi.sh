#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
usage() {
    cat >&2 <<'TEXT'
Usage:
  build-efi.sh --transaction HEX --source local|ipxe --sha256 HEX --boot-order HEX,HEX \
    --original-entry HEX --boot-digests HEX:SHA256[,HEX:SHA256...] --output FILE \
    [--test-events] [--test-no-timer|--test-wait-error|--test-reset-error]

Builds an unsigned x86-64 PE EFI application. Sign the resulting file with the
platform's approved key before installing it on a Secure Boot system.
TEXT
    exit 2
}

transaction=
source=
image_sha256=
boot_order=
original_entry=
boot_digests=
output=
test_events=0
test_no_timer=0
test_wait_error=0
test_reset_error=0
while (( $# )); do
    case $1 in
        --transaction) (( $# >= 2 )) || usage; transaction=$2; shift 2 ;;
        --source) (( $# >= 2 )) || usage; source=$2; shift 2 ;;
        --sha256) (( $# >= 2 )) || usage; image_sha256=$2; shift 2 ;;
        --boot-order) (( $# >= 2 )) || usage; boot_order=$2; shift 2 ;;
        --original-entry) (( $# >= 2 )) || usage; original_entry=$2; shift 2 ;;
        --boot-digests) (( $# >= 2 )) || usage; boot_digests=$2; shift 2 ;;
        --output) (( $# >= 2 )) || usage; output=$2; shift 2 ;;
        --test-events) test_events=1; shift ;;
        --test-no-timer) test_events=1; test_no_timer=1; shift ;;
        --test-wait-error) test_events=1; test_wait_error=1; shift ;;
        --test-reset-error) test_events=1; test_reset_error=1; shift ;;
        *) usage ;;
    esac
done

[[ $transaction =~ ^[a-f0-9]{32}$ ]] || {
    echo 'build-efi: transaction must be 32 lowercase hexadecimal digits' >&2
    exit 2
}
[[ $image_sha256 =~ ^[a-f0-9]{64}$ ]] || {
    echo 'build-efi: --sha256 must be a 64-character lowercase hexadecimal digest' >&2
    exit 2
}
[[ $boot_order =~ ^[A-Fa-f0-9]{4}(,[A-Fa-f0-9]{4})*$ ]] || {
    echo 'build-efi: --boot-order must be a comma-separated list of four-digit EFI entry numbers' >&2
    exit 2
}
(( ${#boot_order} <= 127 )) || {
    echo 'build-efi: original BootOrder is too long to preserve in the selector' >&2
    exit 2
}
[[ $original_entry =~ ^[A-Fa-f0-9]{4}$ ]] || {
    echo 'build-efi: --original-entry must be the required four-digit production EFI option' >&2
    exit 2
}
[[ $boot_digests =~ ^[A-Fa-f0-9]{4}:[a-f0-9]{64}(,[A-Fa-f0-9]{4}:[a-f0-9]{64})*$ ]] || {
    echo 'build-efi: --boot-digests must map saved EFI option numbers to SHA-256 identities' >&2
    exit 2
}
case ",$boot_order," in
    *,"$original_entry",*) ;;
    *) echo 'build-efi: --original-entry must appear in --boot-order' >&2; exit 2 ;;
esac
case ",$boot_digests," in
    *,"$original_entry":*) ;;
    *) echo 'build-efi: --boot-digests must include the required original EFI option' >&2; exit 2 ;;
esac
(( ${#boot_digests} <= 8192 )) || {
    echo 'build-efi: saved EFI option identities exceed the 8 KiB selector metadata budget' >&2
    exit 2
}
source_value=
case $source in
    local) source_value=0 ;;
    ipxe) source_value=1 ;;
    *) echo 'build-efi: source must be local or ipxe' >&2; exit 2 ;;
esac
[[ -n $output ]] || usage

for command in gcc ld objcopy ar objdump readelf find; do
    command -v "$command" >/dev/null || {
        echo "build-efi: install the GNU EFI development tools providing $command" >&2
        exit 1
    }
done

efi_include_dir=
for candidate in /usr/include/efi /usr/local/include/efi; do
    if [[ -r $candidate/efi.h && -r $candidate/x86_64/efibind.h ]]; then
        efi_include_dir=$candidate
        break
    fi
done
[[ -n $efi_include_dir ]] || {
    echo 'build-efi: GNU EFI headers are missing; install the distribution GNU EFI development package' >&2
    exit 1
}

gnu_efi_search_roots=()
for candidate in /usr/lib /usr/lib64 /usr/local/lib /usr/local/lib64; do
    [[ ! -d $candidate ]] || gnu_efi_search_roots+=("$candidate")
done
((${#gnu_efi_search_roots[@]} > 0)) || {
    echo 'build-efi: no GNU EFI library directories are available' >&2
    exit 1
}

efi_candidate_dirs=()
while IFS= read -r path; do
    efi_candidate_dirs+=("$(dirname -- "$path")")
done < <(find "${gnu_efi_search_roots[@]}" \( -type f -o -type l \) \
    \( -name crt0-efi-x86_64.o -o -name crt0.o \) -print 2>/dev/null | sort -u)

archive_is_x86_64() {
    local archive=$1 members output format_count member_count
    [[ -r $archive ]] || return 1
    members=$(ar t "$archive") || return 1
    [[ -n $members ]] || return 1
    output=$(objdump -f "$archive") || return 1
    member_count=$(printf '%s\n' "$members" | wc -l)
    format_count=$(printf '%s\n' "$output" | awk '/file format / { count++ } END { print count + 0 }')
    [[ $format_count == "$member_count" ]] || return 1
    printf '%s\n' "$output" | awk '
        /file format / {
            count++
            if ($NF != "elf64-x86-64") invalid = 1
        }
        END { exit invalid || count == 0 }
    '
}

efi_crt=
efi_linker_script=
efi_lib=
gnu_efi_lib=
gnu_efi_dir=
for directory in "${efi_candidate_dirs[@]}"; do
    if [[ -r $directory/crt0-efi-x86_64.o ]]; then
        candidate_crt=$directory/crt0-efi-x86_64.o
    elif [[ -r $directory/crt0.o ]]; then
        candidate_crt=$directory/crt0.o
    else
        continue
    fi
    if [[ -r $directory/elf_x86_64_efi.lds ]]; then
        candidate_linker_script=$directory/elf_x86_64_efi.lds
    elif [[ -r $directory/efi.lds ]]; then
        candidate_linker_script=$directory/efi.lds
    else
        continue
    fi
    candidate_efi_lib=$directory/libefi.a
    candidate_gnu_efi_lib=$directory/libgnuefi.a
    [[ -r $candidate_efi_lib && -r $candidate_gnu_efi_lib ]] || continue
    efi_header=$(readelf -h "$candidate_crt" 2>/dev/null) || continue
    grep -Eq 'Class:[[:space:]]+ELF64' <<< "$efi_header" || continue
    grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64' <<< "$efi_header" || continue
    archive_is_x86_64 "$candidate_efi_lib" || continue
    archive_is_x86_64 "$candidate_gnu_efi_lib" || continue
    efi_crt=$candidate_crt
    efi_linker_script=$candidate_linker_script
    efi_lib=$candidate_efi_lib
    gnu_efi_lib=$candidate_gnu_efi_lib
    gnu_efi_dir=$directory
    break
done
[[ -n $gnu_efi_dir ]] || {
    echo 'build-efi: no complete GNU EFI directory with x86-64 crt, linker script, and x86-64 archives was found' >&2
    exit 1
}
printf 'build-efi: GNU EFI x86-64 inputs from %s: crt=%s linker-script=%s libefi=%s libgnuefi=%s\n' \
    "$gnu_efi_dir" "$efi_crt" "$efi_linker_script" "$efi_lib" "$gnu_efi_lib"

output=$(realpath -m -- "$output")
output_dir=$(dirname -- "$output")
mkdir -p -- "$output_dir"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/repart-efi.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

compile_flags=(
    "-DREPART_TRANSACTION=\"$transaction\""
    "-DREPART_IMAGE_SHA256=\"$image_sha256\""
    "-DREPART_ORIGINAL_ORDER=\"$boot_order\""
    "-DREPART_ORIGINAL_ENTRY=\"$original_entry\""
    "-DREPART_ORIGINAL_DIGESTS=\"$boot_digests\""
    "-DREPART_IMAGE_SOURCE=$source_value"
)
if (( test_events )); then
    compile_flags+=(-DREPART_TEST_EVENTS=1)
fi
if (( test_no_timer )); then
    compile_flags+=(-DREPART_TEST_NO_TIMER=1)
fi
if (( test_wait_error )); then
    compile_flags+=(-DREPART_TEST_WAIT_ERROR=1)
fi
if (( test_reset_error )); then
    compile_flags+=(-DREPART_TEST_RESET_ERROR=1)
fi

gcc -std=gnu11 -O2 -Wall -Wextra -Werror -fpic -fshort-wchar -mno-red-zone \
    -maccumulate-outgoing-args -fno-stack-protector -ffreestanding \
    -I"$efi_include_dir" -I"$efi_include_dir/x86_64" \
    "${compile_flags[@]}" \
    -c "$here/selector-efi.c" -o "$scratch/selector.o"
ld -nostdlib -znocombreloc -T "$efi_linker_script" -shared -Bsymbolic \
    "$efi_crt" "$scratch/selector.o" "$efi_lib" "$gnu_efi_lib" \
    -o "$scratch/selector.so"
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym \
    -j .rel -j .rela -j .reloc -O pei-x86-64 --subsystem=10 \
    "$scratch/selector.so" "$output"

size=$(stat -c %s "$output")
(( size <= 2 * 1024 * 1024 )) || {
    rm -f -- "$output"
    echo "build-efi: selector is $size bytes, above the 2 MiB EFI budget" >&2
    exit 1
}
printf 'repart: EFI selector %s is %s bytes; source=%s transaction=%s image_sha256=%s\n' \
    "$output" "$size" "$source" "$transaction" "$image_sha256"
