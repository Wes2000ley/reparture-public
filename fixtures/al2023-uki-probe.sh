#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

test "$(. /etc/os-release; printf '%s' "$ID")" = amzn
test "$(. /etc/os-release; printf '%s' "$VERSION_ID")" = 2023
printf 'KERNEL=%s\n' "$(uname -r)"
printf 'SYSTEMD=%s\n' "$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' systemd)"

dnf -q -y --setopt=install_weak_deps=False install systemd-boot-unsigned python3-pefile
rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' systemd-boot-unsigned python3-pefile
rpm -V systemd-boot-unsigned python3-pefile > /var/lib/repart-uki-package-verify.txt
test ! -s /var/lib/repart-uki-package-verify.txt

stub=$(rpm -ql systemd-boot-unsigned | grep -E '/linuxx64\.efi\.stub$' | head -n 1)
test -n "$stub" && test -s "$stub"
printf 'STUB=%s\n' "$stub"
printf 'STUB_PACKAGE=%s\n' "$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$stub")"

expected_ukify_sha=$(awk 'NR == 1 {print $1}' /tmp/repart-stage/ukify.sha256)
test "$expected_ukify_sha" = "$(sha256sum /tmp/repart-stage/ukify | awk '{print $1}')"
install -o root -g root -m 0755 /tmp/repart-stage/ukify /usr/bin/ukify
if command -v restorecon >/dev/null 2>&1; then
    restorecon -F /usr/bin/ukify
else
    test "$(getenforce 2>/dev/null || printf Disabled)" = Disabled
fi
printf 'UKIFY_SHA256=%s\n' "$(sha256sum /usr/bin/ukify | awk '{print $1}')"
printf 'UKIFY_OWNER=%s\n' "$(stat -c '%U:%G:%a' /usr/bin/ukify)"
python3 -m py_compile /usr/bin/ukify

kernel="/boot/vmlinuz-$(uname -r)"
initrd="/boot/initramfs-$(uname -r).img"
test -s "$kernel" && test -s "$initrd"
cmdline_file=/var/lib/repart-uki-cmdline.txt
printf '%s' "$(cat /proc/cmdline)" > "$cmdline_file"
uki=/var/lib/repart-uki-native-probe.efi
/usr/bin/ukify build --stub "$stub" --linux "$kernel" --initrd "$initrd" \
    --cmdline "$(cat "$cmdline_file")" --output "$uki"
python3 /tmp/repart-stage/al2023-verify-uki.py "$kernel" "$initrd" "$cmdline_file" "$uki"
printf 'PACKAGE_VERIFY_BYTES=%s\n' "$(wc -c < /var/lib/repart-uki-package-verify.txt)"

cp /var/lib/repart-uki-package-verify.txt /tmp/repart-stage/package-verify.txt
cp /var/lib/repart-uki-cmdline.txt /tmp/repart-stage/cmdline.txt
cp /var/lib/repart-uki-native-probe.efi /tmp/repart-stage/native-probe.efi
