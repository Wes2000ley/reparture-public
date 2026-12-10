#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo 'Usage: test-secure-ovmf.sh RUN_DIRECTORY' >&2
    exit 2
fi

here=$(cd -- "$(dirname -- "$0")" && pwd)
run_directory=$1
bash "$here/secure-ovmf.sh" prepare "$run_directory"
bash "$here/secure-ovmf.sh" test "$run_directory"
