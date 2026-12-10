#!/usr/bin/env bash
set -euo pipefail

project=$(cd -- "$(dirname -- "$0")/.." && pwd)
version=$(<"$project/packaging/VERSION")
debian_version=$(sed -n '1s/^reparture (\([^)]*\)).*/\1/p' "$project/debian/changelog")
[[ $debian_version == "$version-6" ]] || {
    printf 'FAIL: Debian package version %s does not match product version %s-6\n' \
        "$debian_version" "$version" >&2
    exit 1
}
grep -Fq "Reparture $version" "$project/packaging/reparture.8"
grep -Fq 'Version:        @VERSION@' "$project/packaging/rpm/reparture.spec"
grep -Fq 'Release:        6%{?dist}' "$project/packaging/rpm/reparture.spec"
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT

mkdir -- "$temporary/shim"
cat > "$temporary/shim/uname" <<'EOF'
#!/bin/sh
printf '%s\n' aarch64
EOF
chmod 0755 "$temporary/shim/uname"

PATH="$temporary/shim:$PATH" "$project/packaging/build-package.sh" source "$temporary/source"
[[ -s $temporary/source/reparture-$version.tar.gz ]]
[[ -s $temporary/source/SOURCE-MANIFEST.sha256 ]]
(
    cd -- "$temporary/source"
    sha256sum -c SHA256SUMS >/dev/null
    tar -tzf "reparture-$version.tar.gz" > "$temporary/archive-members"
    grep -Fq 'packaging/build-package.sh' "$temporary/archive-members"
)

for mode in all deb rpm source; do
    mkdir -- "$temporary/reused-$mode"
    printf '%s\n' 'stale package artifact' > "$temporary/reused-$mode/reparture-$version.stale.x86_64.rpm"
    if output=$(PATH="$temporary/shim:$PATH" "$project/packaging/build-package.sh" "$mode" "$temporary/reused-$mode" 2>&1); then
        printf 'FAIL: %s build accepted an output directory containing a stale package\n' "$mode" >&2
        exit 1
    else
        status=$?
    fi
    [[ $status -eq 1 && $output == *'output directory contains an existing build artifact'* ]] || {
        printf 'FAIL: %s stale artifact refusal returned %s with an unexpected diagnostic: %s\n' "$mode" "$status" "$output" >&2
        exit 1
    }
    [[ $(<"$temporary/reused-$mode/reparture-$version.stale.x86_64.rpm") == 'stale package artifact' ]]
    [[ ! -e "$temporary/reused-$mode/SOURCE-MANIFEST.sha256" && ! -e "$temporary/reused-$mode/SHA256SUMS" ]]
done

mkdir -- "$temporary/slow-shim" "$temporary/concurrent"
real_tar=$(command -v tar)
cat > "$temporary/slow-shim/tar" <<'EOF'
#!/bin/sh
: > "$REPARTURE_TEST_TAR_STARTED"
sleep 1
exec "$REPARTURE_TEST_REAL_TAR" "$@"
EOF
chmod 0755 "$temporary/slow-shim/tar"
PATH="$temporary/slow-shim:$PATH" \
    REPARTURE_TEST_TAR_STARTED="$temporary/tar-started" \
    REPARTURE_TEST_REAL_TAR="$real_tar" \
    "$project/packaging/build-package.sh" source "$temporary/concurrent" \
    > "$temporary/concurrent-first.log" 2>&1 &
first_build=$!
for _ in $(seq 1 100); do
    [[ -e $temporary/tar-started ]] && break
    sleep 0.05
done
if [[ ! -e $temporary/tar-started ]]; then
    wait "$first_build" || true
    printf '%s\n' 'FAIL: first package build did not reach the delayed tar command' >&2
    cat "$temporary/concurrent-first.log" >&2
    exit 1
fi
if output=$("$project/packaging/build-package.sh" source "$temporary/concurrent" 2>&1); then
    printf '%s\n' 'FAIL: concurrent package build acquired an in-use output directory' >&2
    wait "$first_build" || true
    exit 1
else
    status=$?
fi
[[ $status -eq 1 && $output == *'output directory is already in use by another package build'* ]] || {
    printf 'FAIL: competing build returned %s with an unexpected diagnostic: %s\n' "$status" "$output" >&2
    wait "$first_build" || true
    exit 1
}
wait "$first_build"
[[ -s $temporary/concurrent/reparture-$version.tar.gz ]]
[[ -s $temporary/concurrent/SHA256SUMS ]]

for mode in all deb rpm; do
    if output=$(PATH="$temporary/shim:$PATH" "$project/packaging/build-package.sh" "$mode" "$temporary/$mode" 2>&1); then
        printf 'FAIL: %s accepted an aarch64 build host\n' "$mode" >&2
        exit 1
    else
        status=$?
    fi
    [[ $status -eq 1 && $output == *'package builds require x86_64, not aarch64'* ]] || {
        printf 'FAIL: %s returned %s with an unexpected diagnostic: %s\n' "$mode" "$status" "$output" >&2
        exit 1
    }
done

printf '%s\n' 'PASS: stale output and concurrent builds are rejected; source builds on aarch64; binary package modes remain restricted to x86_64'
