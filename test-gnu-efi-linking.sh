#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
(( $# == 1 )) || {
    echo "Usage: $0 OUTPUT_EFI" >&2
    exit 2
}
output=$1
[[ ! -e $output ]] || {
    echo "GNU EFI test: refusing to overwrite $output" >&2
    exit 1
}

digest=$(printf '%064d' 0)
"$here/build-efi.sh" --transaction 0123456789abcdef0123456789abcdef \
    --source local --sha256 "$digest" --boot-order 0003 --original-entry 0003 \
    --boot-digests "0003:$digest" --output "$output"

[[ -s $output ]] || {
    echo 'GNU EFI test: selector image was not created' >&2
    exit 1
}
description=$(objdump -f "$output")
grep -Fq 'file format pei-x86-64' <<< "$description"
grep -Fq 'architecture: i386:x86-64' <<< "$description"
printf 'GNU EFI selector verified: bytes=%s sha256=%s\n' \
    "$(stat -c %s "$output")" "$(sha256sum "$output" | cut -d ' ' -f1)"
