#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
project=$(cd -- "$here/.." && pwd)
version=$(<"$here/VERSION")
debian_version=$(sed -n '1s/^reparture (\([^)]*\)).*/\1/p' "$project/debian/changelog")
[[ $debian_version == "$version-6" ]] || {
    printf 'reparture: Debian package version %s does not match upstream version %s-6\n' \
        "$debian_version" "$version" >&2
    exit 1
}
mode=${1:-all}
output=${2:?Usage: packaging/build-package.sh [all|deb|rpm|source] OUTPUT_DIRECTORY}
output=$(mkdir -p -- "$output" && cd -- "$output" && pwd)

command -v flock >/dev/null || {
    printf '%s\n' 'reparture: install util-linux (flock) to serialize package builds' >&2
    exit 1
}
exec {output_lock_fd}<"$output"
if ! flock -n "$output_lock_fd"; then
    printf 'reparture: output directory is already in use by another package build: %s\n' \
        "$output" >&2
    exit 1
fi

for artifact in \
    "$output"/*.deb "$output"/*.rpm "$output"/*.tar.gz \
    "$output"/*.tar.xz "$output"/*.dsc \
    "$output/SOURCE-MANIFEST.sha256" "$output/SHA256SUMS"; do
    if [[ -e $artifact || -L $artifact ]]; then
        printf 'reparture: output directory contains an existing build artifact (%s); use a fresh output directory\n' \
            "$artifact" >&2
        exit 1
    fi
done

work=$(mktemp -d "$output/.reparture-package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
umask 022

case "$mode" in
    all|deb|rpm|source) ;;
    *) printf 'reparture: unknown package format %s\n' "$mode" >&2; exit 2 ;;
esac

architecture=$(uname -m)
if [[ $mode != source && $architecture != x86_64 ]]; then
    printf 'reparture: package builds require x86_64, not %s\n' "$architecture" >&2
    exit 1
fi

if [[ $mode == all || $mode == deb ]]; then
    command -v dpkg-deb >/dev/null || {
        printf '%s\n' 'reparture: install dpkg-deb to build the Debian package' >&2
        exit 1
    }
    command -v dpkg-source >/dev/null || {
        printf '%s\n' 'reparture: install dpkg-dev to build the Debian source package' >&2
        exit 1
    }
fi
if [[ $mode == all || $mode == rpm ]]; then
    command -v rpmbuild >/dev/null || {
        printf '%s\n' 'reparture: install rpm-build to build the RPM package and source RPM' >&2
        exit 1
    }
fi

product="reparture-$version"
source_root="$work/$product"
mkdir -p -- "$source_root"
tar -C "$project" \
    --exclude='./.git' --exclude='*/.git' \
    --exclude='*/__pycache__' --exclude='./__pycache__' \
    --exclude='*/.pytest_cache' --exclude='./.pytest_cache' \
    --exclude='*.pyc' --exclude='*.pyo' \
    --exclude='*.log' --exclude='*.log.*' --exclude='*.serial' \
    --exclude='*.raw' --exclude='*.qcow2' --exclude='*.img' \
    --exclude='*.deb' --exclude='*.rpm' \
    --exclude='.reparture-package.*' \
    -cf - . | tar -C "$source_root" -xf -
(
    cd -- "$source_root"
    find . -type f -print0 |
        LC_ALL=C sort -z |
        xargs -0 sha256sum
) > "$output/SOURCE-MANIFEST.sha256"
(
    cd -- "$work"
    find "$product" -print0 |
        LC_ALL=C sort -z |
        tar --null --no-recursion --mtime=@0 --owner=0 --group=0 --numeric-owner \
            --mode=u+rw,go+r,go-w -cf "$output/$product.tar" -T -
)
gzip -n -9 "$output/$product.tar"

root="$work/package-root"
app="$root/usr/lib/repart"
mkdir -p -- "$app" "$root/usr/bin" "$root/usr/share/reparture" "$root/usr/share/doc/reparture"

sources=(
    bios_platform.py
    bootstrap.py
    build-efi.sh
    build-net.py
    dhcp
    donors.py
    filesystems.py
    inventory.py
    lvm.py
    maintenance-init
    make-image.sh
    native_image.py
    native_payload.py
    native_repositories.py
    prepare.py
    partition_table.py
    production.py
    recovery_artifacts.py
    repart.py
    s3_store.py
    selector-efi.c
)
for source in "${sources[@]}"; do
    if [[ ! -f "$source_root/$source" ]]; then
        printf 'reparture: required runtime source is missing: %s\n' "$source" >&2
        exit 1
    fi
    install -m 0644 -- "$source_root/$source" "$app/$source"
done
install -m 0755 -- "$source_root/dhcp" "$app/dhcp"
install -m 0755 -- "$source_root/maintenance-init" "$app/maintenance-init"
install -m 0755 -- "$source_root/make-image.sh" "$app/make-image.sh"
install -m 0755 -- "$source_root/build-efi.sh" "$app/build-efi.sh"
install -m 0755 -- "$source_root/build-net.py" "$app/build-net.py"
install -m 0755 -- "$source_root/packaging/reparture" "$root/usr/bin/reparture"
install -m 0755 -- "$source_root/packaging/package-upgrade-guard" "$app/package-upgrade-guard"
install -m 0644 -- "$source_root/packaging/VERSION" "$root/usr/share/reparture/VERSION"
install -m 0644 -- "$source_root/README.md" "$root/usr/share/doc/reparture/README.md"
install -m 0644 -- "$source_root/LICENSE" "$root/usr/share/doc/reparture/LICENSE"
install -m 0644 -- "$source_root/debian/copyright" "$root/usr/share/doc/reparture/copyright"
install -d -- "$root/usr/share/man/man8"
gzip -n -9 -c -- "$source_root/packaging/reparture.8" > "$root/usr/share/man/man8/reparture.8.gz"

build_deb() {
    local package_root="$work/debian"
    mkdir -p -- "$package_root/DEBIAN"
    cp -a -- "$root/usr" "$package_root/"
    awk -v version="$debian_version" '
        /^(Maintainer|Section|Priority):/ {
            common = common $0 "\n"
            next
        }
        /^Package: reparture$/ {
            print
            print "Version: " version
            printf "%s", common
            in_binary_package = 1
            next
        }
        in_binary_package {
            if (/^Depends:/) {
                sub(/\$\{misc:Depends\},[[:space:]]*/, "")
            }
            print
        }
    ' "$source_root/debian/control" > "$work/debian-control"
    if [[ ! -s "$work/debian-control" ]]; then
        printf '%s\n' 'reparture: Debian control metadata has no binary package stanza' >&2
        return 1
    fi
    install -m 0644 -- "$work/debian-control" "$package_root/DEBIAN/control"
    for script in preinst postinst prerm postrm; do
        if [[ -f "$source_root/debian/reparture.$script" ]]; then
            install -m 0755 -- "$source_root/debian/reparture.$script" "$package_root/DEBIAN/$script"
        fi
    done
    dpkg-deb --build --root-owner-group "$package_root" "$output/reparture_${debian_version}_amd64.deb"
}

build_deb_source() {
    [[ -f "$source_root/debian/source/format" ]] || {
        printf '%s\n' 'reparture: Debian source metadata is missing debian/source/format' >&2
        return 1
    }
    install -m 0644 -- "$output/$product.tar.gz" "$work/reparture_${version}.orig.tar.gz"
    (
        cd -- "$work"
        dpkg-source --build "$product"
    )
    find "$work" -maxdepth 1 -type f \
        \( -name 'reparture_*.dsc' -o -name 'reparture_*.debian.tar.*' -o -name 'reparture_*.orig.tar.*' \) \
        -exec install -m 0644 -- {} "$output/" \;
}

build_rpm() {
    local top="$work/rpmbuild"
    mkdir -p -- "$top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
    install -m 0644 -- "$output/$product.tar.gz" "$top/SOURCES/$product.tar.gz"
    sed "s/@VERSION@/$version/g" "$source_root/packaging/rpm/reparture.spec" > "$top/SPECS/reparture.spec"
    rpmbuild -ba --define "_topdir $top" "$top/SPECS/reparture.spec"
    local package
    package=$(find "$top/RPMS" -type f -name "reparture-*.x86_64.rpm" -print -quit)
    if [[ -z $package ]]; then
        printf '%s\n' 'reparture: rpmbuild did not produce the expected x86_64 package' >&2
        return 1
    fi
    install -m 0644 -- "$package" "$output/"
    local source_package
    source_package=$(find "$top/SRPMS" -type f -name "reparture-*.src.rpm" -print -quit)
    if [[ -z $source_package ]]; then
        printf '%s\n' 'reparture: rpmbuild did not produce the source RPM' >&2
        return 1
    fi
    install -m 0644 -- "$source_package" "$output/"
}

write_checksums() {
    (
        cd -- "$output"
        for artifact in *.deb *.rpm *.tar.gz *.tar.xz *.dsc SOURCE-MANIFEST.sha256; do
            [[ -f $artifact ]] || continue
            sha256sum -- "$artifact"
        done | LC_ALL=C sort > SHA256SUMS.tmp
        mv -- SHA256SUMS.tmp SHA256SUMS
    )
}

case "$mode" in
    all)
        build_deb
        build_deb_source
        build_rpm
        ;;
    deb)
        build_deb
        build_deb_source
        ;;
    rpm) build_rpm ;;
    source) ;;
esac

write_checksums
printf 'reparture: packages written to %s\n' "$output"
