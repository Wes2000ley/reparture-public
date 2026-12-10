Name:           reparture
Version:        @VERSION@
Release:        6%{?dist}
Summary:        Native Linux storage reconstruction and recovery
License:        GPL-2.0-only
ExclusiveArch:  x86_64
Source0:        %{name}-%{version}.tar.gz
%global debug_package %{nil}

%if "%{?dist}" == ".amzn2"
# AL2's RPM bytecompile hook defaults to Python 2.
BuildRequires:   python3
%global __python /usr/bin/python3
%endif

%if 0%{?rhel} == 8
# EL8's unversioned python3 is 3.6. Python 3.12 is supported in EL 8.10.
Requires:       python3.12
Requires:       python3.12-pyyaml
%else
Requires:       python3 >= 3.7
%if "%{?dist}" == ".amzn2"
# AL2's native RPM name capitalizes PyYAML.
Requires:       python3-PyYAML
%else
Requires:       python3-pyyaml
%endif
%endif

Requires:       cpio
Requires:       binutils
Requires:       coreutils
Requires:       dosfstools
Requires:       dracut
Requires:       e2fsprogs
Requires:       findutils
Requires:       gzip
Requires:       kmod
Requires:       openssl
Requires:       systemd
# AL2 ships udevadm in systemd; EL 8 uses systemd-udev.
Requires:       /usr/bin/udevadm
Requires:       util-linux
Requires:       xfsprogs
Requires:       xfsdump

%if "%{?dist}" != ".amzn2"
Recommends:     cifs-utils
Recommends:     cryptsetup
Recommends:     efibootmgr
Recommends:     gcc
Recommends:     /usr/include/efi/efi.h
Recommends:     grub2-tools
Recommends:     ipxe
Recommends:     lvm2
Recommends:     nfs-utils
Recommends:     sbsigntools
Recommends:     /usr/lib/systemd/boot/efi/linuxx64.efi.stub
%if 0%{?fedora} || 0%{?rhel} >= 9
Recommends:     systemd-ukify
%endif
Recommends:     zstd
%if 0%{?rhel} != 8
Suggests:       python3-boto3
%endif
Suggests:       rclone
%endif

%description
Reparture plans a donor-backed storage reconstruction, prepares a persistent
recovery boot path, verifies and restores selected filesystems, and gates
production workloads on admission checks.

%pretrans -p /bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ -x /usr/lib/repart/package-upgrade-guard ]; then
    /usr/lib/repart/package-upgrade-guard begin
else
    run_directory=/run/repart
    lock_file=$run_directory/package.lock
    marker=$run_directory/package-update
    claims=/var/lib/repart/claims
    if [ -L "$run_directory" ] || { [ -e "$run_directory" ] && [ ! -d "$run_directory" ]; }; then
        echo 'reparture: unsafe runtime directory; refusing package change' >&2
        exit 1
    fi
    if [ ! -d "$run_directory" ]; then
        mkdir -m 0755 "$run_directory" 2>/dev/null || {
            [ -d "$run_directory" ] && [ ! -L "$run_directory" ] || exit 1
        }
    fi
    [ "$(stat -c %u "$run_directory")" = 0 ] || exit 1
    mode=$(stat -c %a "$run_directory")
    [ $((0$mode & 022)) -eq 0 ] || exit 1
    if [ -L "$lock_file" ] || { [ -e "$lock_file" ] && [ ! -f "$lock_file" ]; }; then
        echo 'reparture: unsafe package lock; refusing package change' >&2
        exit 1
    fi
    if [ ! -e "$lock_file" ]; then
        (umask 077; : > "$lock_file")
    fi
    [ "$(stat -c %u "$lock_file")" = 0 ] || exit 1
    mode=$(stat -c %a "$lock_file")
    [ "$mode" = 600 ] || exit 1
    exec 9>>"$lock_file"
    /usr/bin/flock --exclusive --nonblock 9 || {
        echo 'reparture: another storage operation holds the package lock' >&2
        exit 1
    }
    for parent in /var /var/lib /var/lib/repart; do
        if [ -e "$parent" ] || [ -L "$parent" ]; then
            [ -d "$parent" ] && [ ! -L "$parent" ] || exit 1
            [ "$(stat -c %u "$parent")" = 0 ] || exit 1
            mode=$(stat -c %a "$parent")
            [ $((0$mode & 022)) -eq 0 ] || exit 1
        fi
    done
    if [ -L "$claims" ] || { [ -e "$claims" ] && [ ! -d "$claims" ]; }; then
        echo 'reparture: cannot safely inspect active transaction claims' >&2
        exit 1
    fi
    if [ -e "$claims" ]; then
        [ "$(stat -c %u "$claims")" = 0 ] || exit 1
        mode=$(stat -c %a "$claims")
        [ $((0$mode & 022)) -eq 0 ] || exit 1
        for claim in "$claims"/* "$claims"/.[!.]* "$claims"/..?*; do
            if [ -e "$claim" ] || [ -L "$claim" ]; then
                echo 'reparture: an active recovery transaction prevents package changes' >&2
                exit 1
            fi
        done
    fi
    if [ -e "$marker" ] || [ -L "$marker" ]; then
        echo 'reparture: a previous package transaction left an incomplete marker. Repair package-manager state first (for a half-configured Debian package, run dpkg --configure -a). If it rolled back, restore package-upgrade-guard, confirm no dpkg, apt, rpm, dnf, or yum transaction is active and no recovery claims exist, then run /usr/lib/repart/package-upgrade-guard end. Reboot alone does not clear the marker.' >&2
        exit 1
    fi
    temporary_marker=$marker.$$
    (umask 077; set -C; printf '%s\n' reparture-package-update > "$temporary_marker") || exit 1
    mv -- "$temporary_marker" "$marker" || {
        rm -f -- "$temporary_marker"
        exit 1
    }
fi

%preun -p /bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "$1" -eq 0 ]; then
    if [ -x /usr/lib/repart/package-upgrade-guard ]; then
        /usr/lib/repart/package-upgrade-guard begin
    else
        run_directory=/run/repart
        lock_file=$run_directory/package.lock
        marker=$run_directory/package-update
        claims=/var/lib/repart/claims
        if [ -L "$run_directory" ] || { [ -e "$run_directory" ] && [ ! -d "$run_directory" ]; }; then
            echo 'reparture: unsafe runtime directory; refusing package removal' >&2
            exit 1
        fi
        if [ ! -d "$run_directory" ]; then
            mkdir -m 0755 "$run_directory" 2>/dev/null || {
                [ -d "$run_directory" ] && [ ! -L "$run_directory" ] || exit 1
            }
        fi
        [ "$(stat -c %u "$run_directory")" = 0 ] || exit 1
        mode=$(stat -c %a "$run_directory")
        [ $((0$mode & 022)) -eq 0 ] || exit 1
        if [ -L "$lock_file" ] || { [ -e "$lock_file" ] && [ ! -f "$lock_file" ]; }; then
            echo 'reparture: unsafe package lock; refusing package removal' >&2
            exit 1
        fi
        if [ ! -e "$lock_file" ]; then
            (umask 077; : > "$lock_file")
        fi
        [ -f "$lock_file" ] && [ ! -L "$lock_file" ] || exit 1
        [ "$(stat -c %u "$lock_file")" = 0 ] || exit 1
        mode=$(stat -c %a "$lock_file")
        [ "$mode" = 600 ] || exit 1
        exec 9>>"$lock_file"
        /usr/bin/flock --exclusive --nonblock 9 || {
            echo 'reparture: another storage operation holds the package lock' >&2
            exit 1
        }
        for parent in /var /var/lib /var/lib/repart; do
            if [ -e "$parent" ] || [ -L "$parent" ]; then
                [ -d "$parent" ] && [ ! -L "$parent" ] || exit 1
                [ "$(stat -c %u "$parent")" = 0 ] || exit 1
                mode=$(stat -c %a "$parent")
                [ $((0$mode & 022)) -eq 0 ] || exit 1
            fi
        done
        if [ -L "$claims" ] || { [ -e "$claims" ] && [ ! -d "$claims" ]; }; then
            echo 'reparture: cannot safely inspect active transaction claims' >&2
            exit 1
        fi
        if [ -e "$claims" ]; then
            [ "$(stat -c %u "$claims")" = 0 ] || exit 1
            mode=$(stat -c %a "$claims")
            [ $((0$mode & 022)) -eq 0 ] || exit 1
            for claim in "$claims"/* "$claims"/.[!.]* "$claims"/..?*; do
                if [ -e "$claim" ] || [ -L "$claim" ]; then
                    echo 'reparture: an active recovery transaction prevents package removal' >&2
                    exit 1
                fi
            done
        fi
        if [ -e "$marker" ] || [ -L "$marker" ]; then
            echo 'reparture: a previous package transaction left an incomplete marker. Repair package-manager state first (for a half-configured Debian package, run dpkg --configure -a). If it rolled back, restore package-upgrade-guard, confirm no dpkg, apt, rpm, dnf, or yum transaction is active and no recovery claims exist, then run /usr/lib/repart/package-upgrade-guard end. Reboot alone does not clear the marker.' >&2
            exit 1
        fi
        temporary_marker=$marker.$$
        (umask 077; set -C; printf '%s\n' reparture-package-update > "$temporary_marker") || exit 1
        mv -- "$temporary_marker" "$marker" || {
            rm -f -- "$temporary_marker"
            exit 1
        }
    fi
fi

%posttrans -p /bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
/usr/lib/repart/package-upgrade-guard end

%postun -p /bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "$1" -eq 0 ]; then
    run_directory=/run/repart
    lock_file=$run_directory/package.lock
    marker=$run_directory/package-update
    claims=/var/lib/repart/claims
    if [ -L "$run_directory" ] || { [ -e "$run_directory" ] && [ ! -d "$run_directory" ]; }; then
        echo 'reparture: unsafe runtime directory; preserving package marker' >&2
        exit 1
    fi
    [ -d "$run_directory" ] || exit 0
    [ "$(stat -c %u "$run_directory")" = 0 ] || exit 1
    mode=$(stat -c %a "$run_directory")
    [ $((0$mode & 022)) -eq 0 ] || exit 1
    if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then
        exit 0
    fi
    [ -f "$lock_file" ] && [ ! -L "$lock_file" ] || exit 1
    [ "$(stat -c %u "$lock_file")" = 0 ] || exit 1
    mode=$(stat -c %a "$lock_file")
    [ "$mode" = 600 ] || exit 1
    exec 9>>"$lock_file"
    /usr/bin/flock --exclusive --nonblock 9 || exit 1
    [ -f "$marker" ] && [ ! -L "$marker" ] || exit 1
    [ "$(stat -c %u "$marker")" = 0 ] || exit 1
    [ "$(stat -c %a "$marker")" = 600 ] || exit 1
    [ "$(cat "$marker")" = reparture-package-update ] || exit 1
    for parent in /var /var/lib /var/lib/repart; do
        if [ -e "$parent" ] || [ -L "$parent" ]; then
            [ -d "$parent" ] && [ ! -L "$parent" ] || exit 1
            [ "$(stat -c %u "$parent")" = 0 ] || exit 1
            mode=$(stat -c %a "$parent")
            [ $((0$mode & 022)) -eq 0 ] || exit 1
        fi
    done
    if [ -L "$claims" ] || { [ -e "$claims" ] && [ ! -d "$claims" ]; }; then
        echo 'reparture: cannot safely inspect active transaction claims' >&2
        exit 1
    fi
    if [ -e "$claims" ]; then
        [ "$(stat -c %u "$claims")" = 0 ] || exit 1
        mode=$(stat -c %a "$claims")
        [ $((0$mode & 022)) -eq 0 ] || exit 1
        for claim in "$claims"/* "$claims"/.[!.]* "$claims"/..?*; do
            if [ -e "$claim" ] || [ -L "$claim" ]; then
                echo 'reparture: active transaction claims remain; preserving package marker' >&2
                exit 1
            fi
        done
    fi
    rm -- "$marker"
fi

%prep
%setup -q -n %{name}-%{version}

%build

%install
install -d %{buildroot}%{_bindir}
install -d %{buildroot}%{_prefix}/lib/repart
install -d %{buildroot}%{_datadir}/reparture
install -d %{buildroot}%{_docdir}/reparture
install -d %{buildroot}%{_datadir}/licenses/reparture
install -d %{buildroot}%{_mandir}/man8
install -m 0644 bios_platform.py bootstrap.py donors.py filesystems.py prepare.py \
    inventory.py lvm.py native_image.py native_payload.py native_repositories.py \
    partition_table.py production.py recovery_artifacts.py repart.py s3_store.py \
    selector-efi.c %{buildroot}%{_prefix}/lib/repart/
install -m 0755 build-efi.sh build-net.py dhcp maintenance-init make-image.sh \
    %{buildroot}%{_prefix}/lib/repart/
install -m 0755 packaging/reparture %{buildroot}%{_bindir}/reparture
install -m 0755 packaging/package-upgrade-guard %{buildroot}%{_prefix}/lib/repart/package-upgrade-guard
install -m 0644 packaging/VERSION %{buildroot}%{_datadir}/reparture/VERSION
install -m 0644 README.md %{buildroot}%{_docdir}/reparture/README.md
install -m 0644 LICENSE %{buildroot}%{_datadir}/licenses/reparture/LICENSE
install -m 0644 packaging/reparture.8 %{buildroot}%{_mandir}/man8/reparture.8
gzip -n -9 %{buildroot}%{_mandir}/man8/reparture.8

%files
%{_bindir}/reparture
%{_prefix}/lib/repart
%{_datadir}/reparture
%{_docdir}/reparture/README.md
%{_mandir}/man8/reparture.8.gz
%license %{_datadir}/licenses/reparture/LICENSE

%changelog
* Mon Nov 30 2026 Reparture Project <root@localhost> - @VERSION@-1
- Build native packages from the upstream source tree.
