#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")" && pwd)
filesystem=${1:-ext4}
scratch=$(realpath -e -- "${TMPDIR:-/var/tmp}")
lab=$(mktemp -d -- "${scratch%/}/repart-donor-mount.XXXXXX")
case "$lab" in
    "${scratch%/}"/repart-donor-mount.*) ;;
    *) echo "unexpected lab path: $lab" >&2; exit 1 ;;
esac

target_loop=
donor_loop=
cleanup() {
    if [[ -n $donor_loop ]]; then
        mounted=$(findmnt --noheadings --output TARGET --source "$donor_loop" || true)
        if [[ -n $mounted ]]; then
            umount -- "$mounted"
        fi
        losetup --detach "$donor_loop" 2>/dev/null || true
    fi
    if [[ -n $target_loop ]]; then
        losetup --detach "$target_loop" 2>/dev/null || true
    fi
    rm -rf -- "$lab"
}
trap cleanup EXIT

truncate -s 32M "$lab/target.raw"
truncate -s 256M "$lab/donor.raw"
target_loop=$(losetup --find --show "$lab/target.raw")
donor_loop=$(losetup --find --show "$lab/donor.raw")
case "$filesystem" in
    ext4)
        donor_uuid=$(python3 -c 'import uuid; print(uuid.uuid4())')
        mkfs.ext4 -q -F -U "$donor_uuid" "$donor_loop"
        ;;
    vfat)
        serial=0A1B2C3D
        mkfs.fat -F 32 -i "$serial" "$donor_loop" >/dev/null
        donor_uuid=0A1B-2C3D
        ;;
    *)
        echo "supported disposable donor test formats are ext4 and vfat" >&2
        exit 2
        ;;
esac

PYTHONPATH="$repo" PYTHONDONTWRITEBYTECODE=1 python3 - "$target_loop" "$donor_uuid" "$filesystem" <<'PY'
import hashlib
from pathlib import Path
import sys
import uuid

import donors

target = Path(sys.argv[1]).resolve()
donor_uuid = sys.argv[2]
resolve_leaf_disks = donors.leaf_disks

def identify_loop_image(device):
    resolved = Path(device).resolve()
    if resolved.name.startswith("loop"):
        return {"disposable-target" if resolved == target else "disposable-donor"}
    return resolve_leaf_disks(device)

donors.leaf_disks = identify_loop_image
plan = {
    "version": 1,
    "transaction": uuid.uuid4().hex,
    "filesystems": {"1": {"type": sys.argv[3], "uuid": donor_uuid}},
    "donor": {"type": "local", "uuid": donor_uuid},
}
archive = b"live-ext4-donor-mount\0" * 120_000
plan_data = donors._json_bytes(plan)
boot_data = b"original boot-region snapshot"
objects = {"1.tar": archive, "plan.json": plan_data, "boot.bin": boot_data}
manifest = {
    "version": 1,
    "plan": donors._digest(donors._json_bytes(plan)),
    "filesystems": {"1": {"archive": "1.tar",
                          "sha256": hashlib.sha256(archive).hexdigest()}},
    "metadata": {
        "plan.json": hashlib.sha256(plan_data).hexdigest(),
        "boot.bin": hashlib.sha256(boot_data).hexdigest(),
    },
}

with donors.Donor(plan, target).open() as store:
    for name, value in objects.items():
        with store.write(name) as stream:
            stream.write(value)
        with store.read(name) as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        expected = hashlib.sha256(value).hexdigest()
        assert actual == expected == store.verified_sha256(name), name
    with store.write("manifest.json") as stream:
        stream.write(donors._json_bytes(manifest))

with donors.Donor(plan, target).open(read_only=True) as store:
    sealed, checksum = store.read_sealed_manifest(plan)
    assert sealed == manifest
    assert checksum == hashlib.sha256(donors._json_bytes(manifest)).hexdigest()
    with store.read("1.tar") as source:
        assert hashlib.file_digest(source, "sha256").hexdigest() == manifest["filesystems"]["1"]["sha256"]
    try:
        with store.write("1.tar"):
            raise AssertionError("read-only donor allowed an archive write")
    except donors.DonorError as exc:
        assert "read-only" in str(exc)

print(f"disposable {sys.argv[3]} local donor mount, sealing, and read-only re-open: PASS")
PY
