#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
python=${REPARTURE_PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1
export LC_ALL=C
umask 022
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

usage() {
    cat >&2 <<'TEXT'
Usage:
  make-image.sh build PLAN OUTPUT [NATIVE_BUILD_OPTION ...]
  make-image.sh bundle BASE_DIRECTORY PLAN OUTPUT [--ukify PATH] [X64_EFI_STUB [KEY CERTIFICATE]]
TEXT
    exit 2
}

discover_ukify() {
    local requested=$1 candidate
    if [[ -n $requested ]]; then
        [[ -f $requested && -x $requested ]] || {
            printf 'repart: --ukify must name an executable file: %s\n' "$requested" >&2
            return 1
        }
        printf '%s\n' "$requested"
        return 0
    fi

    for candidate in /usr/sbin/ukify /usr/bin/ukify /sbin/ukify /bin/ukify /usr/lib/systemd/ukify; do
        if [[ -f $candidate && -x $candidate ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    printf '%s\n' \
        "repart: the UKI builder 'ukify' is unavailable in the trusted system PATH or at /usr/lib/systemd/ukify; install the distribution package that provides ukify or pass --ukify PATH" >&2
    return 1
}

discover_signing_tool() {
    local name=$1 candidate
    for candidate in "/usr/sbin/$name" "/usr/bin/$name" "/sbin/$name" "/bin/$name"; do
        if [[ -f $candidate && -x $candidate ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    printf 'repart: Secure Boot construction requires %s from the native sbsigntool package\n' \
        "$name" >&2
    return 1
}

build() {
    (( $# >= 2 )) || usage
    local launcher
    if [[ -x $here/packaging/reparture ]]; then
        launcher=$here/packaging/reparture
    elif [[ -x /usr/bin/reparture ]]; then
        launcher=/usr/bin/reparture
    else
        echo 'repart: install the native Reparture launcher or run it from its source tree' >&2
        return 1
    fi
    exec "$launcher" build-native "$@"
}

bundle() {
    (( $# >= 3 )) || usage
    local base=$1 plan=$2 output=$3 boot_arguments size stub='' signing_key='' signing_cert=''
    local ukify_request='' ukify_path='' ukify_requested=false secureboot=false
    local sbsign_path='' sbverify_path='' kernel_input='' signature_info=''
    local -a positional=() sign=()
    shift 3
    while (( $# )); do
        case $1 in
            --ukify)
                (( $# >= 2 )) || usage
                [[ $ukify_requested == false && -n $2 ]] || usage
                ukify_request=$2
                ukify_requested=true
                shift 2
                ;;
            --*) usage ;;
            *) positional+=("$1"); shift ;;
        esac
    done
    (( ${#positional[@]} == 0 || ${#positional[@]} == 1 || ${#positional[@]} == 3 )) || usage
    if (( ${#positional[@]} >= 1 )); then
        stub=${positional[0]}
    fi
    if (( ${#positional[@]} == 3 )); then
        signing_key=${positional[1]}
        signing_cert=${positional[2]}
        sign=(--secureboot-private-key "$signing_key" --secureboot-certificate "$signing_cert")
        secureboot=true
    fi
    if [[ -n $stub ]]; then
        ukify_path=$(discover_ukify "$ukify_request")
        if [[ $secureboot == true ]]; then
            sbsign_path=$(discover_signing_tool sbsign)
            sbverify_path=$(discover_signing_tool sbverify)
        fi
    elif [[ $ukify_requested == true ]]; then
        printf '%s\n' 'repart: --ukify requires an EFI stub argument' >&2
        return 2
    fi

    boot_arguments=$("$python" - "$plan" "$here" "$base" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[2])
from repart import digest, load_plan, maintenance_kernel_arguments

base = Path(sys.argv[3])
manifest_data = (base / "image.json").read_bytes()
manifest = json.loads(manifest_data)
plan = load_plan(sys.argv[1])
policy = plan.get("maintenance", {})
if policy.get("crypto_policy") == "fips":
    if policy.get("approved_fips_base") != digest(manifest_data):
        sys.exit("repart: base image does not match the approved FIPS maintenance manifest")
    if manifest.get("crypto_profile") == "standard":
        sys.exit("repart: this base was built for standard maintenance; supply the approved FIPS base")
for name in ("vmlinuz", "base.img"):
    expected = manifest["artifacts"][name]
    digest = hashlib.sha256()
    with (base / name).open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    actual = digest.hexdigest()
    if actual != expected["sha256"]:
        sys.exit(f"repart: base artifact {name} differs from the build manifest")
print(maintenance_kernel_arguments(plan))
PY
    )
    "$python" - "$here" "$output" <<'PY'
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from recovery_artifacts import ensure_unpublished

output = Path(sys.argv[2])
ensure_unpublished(output, allow_missing=True, require_empty=True)
output.mkdir(parents=True, exist_ok=True)
PY
    install -Dm644 "$plan" "$output/plan.json"
    install -Dm644 "$base/image.json" "$output/image.json"
    install -Dm644 "$base/SHA256SUMS" "$output/base-SHA256SUMS"
    install -Dm644 "$plan" "$scratch/etc/repart/plan.json"
    cp -- "$base/vmlinuz" "$output/vmlinuz"
    cat -- "$base/base.img" > "$output/initramfs.img"
    dd if=/dev/zero bs=1 count="$(( -$(stat -c %s "$base/base.img") & 3 ))" status=none >> "$output/initramfs.img"
    (cd "$scratch" && printf '%s\n' etc/repart/plan.json | cpio --quiet -o -H newc) >> "$output/initramfs.img"
    size=$(( $(stat -c %s "$output/vmlinuz") + $(stat -c %s "$output/initramfs.img") ))
    (( size <= 256 * 1024 * 1024 )) || { echo "repart: maintenance image is $size bytes, above 256 MiB" >&2; exit 1; }
    if [[ -n $stub ]]; then
        kernel_input=$output/vmlinuz
        local -a kernel_sign_options=()
        if [[ $secureboot == true ]]; then
            if signature_info=$("$sbverify_path" --list "$kernel_input" 2>&1); then
                if [[ $signature_info == *"No signature table present"* ]]; then
                    kernel_input=$scratch/vmlinuz.signed
                    "$sbsign_path" --key "$signing_key" --cert "$signing_cert" \
                        --output "$kernel_input" "$output/vmlinuz"
                    signature_info=$("$sbverify_path" --list "$kernel_input" 2>&1) || {
                        printf 'repart: could not verify the signed maintenance kernel: %s\n' \
                            "$signature_info" >&2
                        return 1
                    }
                    [[ $signature_info == signature\ * ]] || {
                        printf '%s\n' 'repart: sbsign output has no PE signature' >&2
                        return 1
                    }
                elif [[ $signature_info != signature\ * ]]; then
                    printf 'repart: could not identify the maintenance kernel PE signature: %s\n' \
                        "$signature_info" >&2
                    return 1
                fi
            else
                printf 'repart: could not inspect the maintenance kernel signature: %s\n' \
                    "$signature_info" >&2
                return 1
            fi
            kernel_sign_options=(--no-sign-kernel)
        fi
        PATH=/usr/sbin:/usr/bin:/sbin:/bin "$ukify_path" build --stub "$stub" \
            --linux "$kernel_input" --initrd "$output/initramfs.img" \
            --cmdline="$boot_arguments" \
            "${kernel_sign_options[@]}" \
            "${sign[@]}" --output "$output/maintenance.efi"
        (( $(stat -c %s "$output/maintenance.efi") <= 256 * 1024 * 1024 )) ||
            { echo 'repart: EFI maintenance image exceeds 256 MiB' >&2; exit 1; }
        "$python" - "$here" "$output/maintenance.efi" "$kernel_input" \
            "$output/initramfs.img" "$boot_arguments" <<'PY'
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from recovery_artifacts import verify_uki_payload

try:
    verify_uki_payload(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
except ValueError as exc:
    sys.exit(f"repart: UKI payload verification failed: {exc}")
PY
    fi
    printf 'repart: kernel and transaction initramfs occupy %s bytes\n' "$size"
    (cd "$output" && sha256sum vmlinuz initramfs.img > SHA256SUMS)
    if [[ -n $stub ]]; then
        (cd "$output" && sha256sum maintenance.efi >> SHA256SUMS)
    fi
    "$python" - "$here" "$plan" "$output" <<'PY'
from argparse import Namespace
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from bootstrap import approved_bios_first_stage, build_bios
from repart import load_plan

plan = load_plan(sys.argv[2])
if (plan["boot"]["mode"] == "bios" and plan["recovery"]["source"] == "local"
        and approved_bios_first_stage(plan) is not None):
    build_bios(plan, Namespace(images=Path(sys.argv[3]), modules=None))
PY
}

(( $# > 0 )) || usage
case $1 in
    build) shift; build "$@" ;;
    bundle) shift; bundle "$@" ;;
    *) usage ;;
esac
