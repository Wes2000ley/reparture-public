#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

[[ $EUID == 0 && $(</sys/class/dmi/id/product_serial) == repart-test-* &&
    -b /dev/disk/by-id/virtio-repart-system && -b /dev/disk/by-id/virtio-repart-data ]] || {
    echo 'This fixture expects a disposable reconstruction guest with both test disks.' >&2
    exit 2
}

work=/opt/repart-matrix
state=/var/lib/repart-matrix
pgdata=/var/lib/pgsql/data
mounts=()
payload_mounts=()
declare -A mount_kinds
workload_mounts=(/ /boot /root /home /tmp /var /var/lib /var/log /var/log/audit /var/tmp \
    /var/lib/docker /var/lib/pgsql /var/lib/pgsql/tablespaces /srv)
full_topology_mounts=(/ /boot /root /home /tmp /var /var/lib /var/log /var/log/audit /var/tmp \
    /var/lib/docker /var/lib/pgsql /var/lib/pgsql/wal /var/lib/pgsql/tablespaces /srv)
has_cron=0
has_log_rotation=0

psql_as_postgres() {
    runuser -u postgres -- psql -X -Atq -v ON_ERROR_STOP=1 -d postgres "$@"
}

stage() {
    local full_profile=0 pgwal tablespace
    dnf -q -y install python3.11 efibootmgr grub2-tools-extra xfsprogs audit acl attr \
        policycoreutils-python-utils openssl postgresql16-server postgresql16-contrib docker logrotate \
        cronie crypto-policies-scripts kernel6.12 kernel6.18
    install -d -m 0755 "$state" "$state/audited" /usr/lib/repart /usr/local/sbin
    load_mounts
    if is_full_topology; then
        full_profile=1
        pgwal=/var/lib/pgsql/wal/pg_wal
        tablespace=/var/lib/pgsql/tablespaces/repart_tables
    else
        pgwal=/var/lib/pgsql/wal
        tablespace=/srv/repart-pg/tables
    fi
    printf '%s\n' "$full_profile" > "$state/full-profile"
    cp -a "$work/modules/." /usr/lib/repart/
    install -m 0755 "$work/hardened-guest.sh" /usr/local/sbin/repart-matrix
    install -m 0755 "$work/al2023-container-workload.sh" /usr/local/sbin/repart-container
    cat > /etc/dracut.conf.d/90-repart-matrix.conf <<'CONF'
hostonly="no"
add_drivers+=" ext4 xfs virtio_blk virtio_pci "
CONF
    for image in /boot/vmlinuz-[0-9]*; do
        grubby --update-kernel="$image" --args='audit=1 audit_backlog_limit=8192 selinux=1 security=selinux'
        grubby --update-kernel="$image" --remove-args='quiet rootfstype'
        dracut --force --kver "${image##*/vmlinuz-}"
    done
    grubby --set-default "$(printf '%s\n' /boot/vmlinuz-6.1.* | sort -V | tail -1)"
    if mountpoint -q /boot; then
        grub2-mkconfig -o /etc/grub2-efi.cfg
    fi

    cat > /etc/sysctl.d/90-repart-matrix.conf <<'CONF'
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
CONF
    # Remove the stock task-wide audit exclusion so the lab can attest an actual write.
    sed -i -E '/^[[:space:]]*-a[[:space:]]+(task,never|never,task)([[:space:]]*#.*)?[[:space:]]*$/d' /etc/audit/rules.d/audit.rules
    cat > /etc/audit/rules.d/60-repart-matrix.rules <<'RULES'
-b 8192
-a always,exit -F arch=b64 -S openat -F dir=/var/lib/repart-matrix/audited -F success=1 -k repart_matrix_write
RULES
    chmod 0600 /etc/audit/rules.d/60-repart-matrix.rules
    sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    update-crypto-policies --set DEFAULT

    install -d -m 0700 -o postgres -g postgres "$pgdata" "$pgwal" "$tablespace"
    restorecon -RF /usr/lib/repart /usr/local/sbin/repart-matrix /usr/local/sbin/repart-container \
        /var/lib/pgsql /var/log/audit "$state"
    runuser -u postgres -- initdb -D "$pgdata" -X "$pgwal" \
        --data-checksums --locale=C --auth-local=peer --auth-host=reject
    cat >> "$pgdata/postgresql.conf" <<'CONF'
listen_addresses = ''
fsync = on
synchronous_commit = on
full_page_writes = on
CONF
    systemctl enable --now auditd postgresql
    psql_as_postgres -v tablespace="$tablespace" <<'SQL'
CREATE EXTENSION amcheck;
CREATE EXTENSION pgcrypto;
CREATE TABLESPACE repart_tables LOCATION :'tablespace';
CREATE TABLE repart_ledger (id integer PRIMARY KEY, payload text NOT NULL) TABLESPACE repart_tables;
CREATE TABLE repart_history (id integer PRIMARY KEY, payload bytea NOT NULL);
INSERT INTO repart_ledger SELECT i, encode(sha256(convert_to('repart:'||i,'UTF8')),'hex')
FROM generate_series(1,512) AS i;
INSERT INTO repart_history SELECT i, gen_random_bytes(1024) || gen_random_bytes(1024)
FROM generate_series(1,50000) AS i;
CHECKPOINT;
SQL
    /usr/local/sbin/repart-container stage "$work/container-rootfs.tar"
    docker_volume=$(docker volume inspect --format '{{.Mountpoint}}' repart-fixture-state)
    [[ $docker_volume == /var/lib/docker/volumes/repart-fixture-state/_data ]]
    dd if=/dev/urandom of="$docker_volume/repart-aging-payload" bs=1M count=1024 status=none
    sha256sum "$docker_volume/repart-aging-payload" > "$state/docker-payload.sha256"

    cat > /etc/logrotate.d/repart-matrix <<'LOGROTATE'
/var/log/repart-fixture.log {
    rotate 6
    size 1M
    missingok
    notifempty
    compress
    delaycompress
    create 0600 root root
}
LOGROTATE
    for _ in {1..4}; do
        dd if=/dev/urandom of=/var/log/repart-fixture.log bs=1M count=1 \
            oflag=append conv=notrunc status=none
        logrotate --force --state "$state/logrotate.state" /etc/logrotate.d/repart-matrix
    done
    if mountpoint -q /boot; then
        cat > /etc/cron.d/repart-matrix <<'CRON'
* * * * * root /usr/bin/date +\%s >> /var/tmp/repart-cron.log; /usr/bin/touch /var/tmp/repart-cron-touched
CRON
        chmod 0644 /etc/cron.d/repart-matrix
        systemctl enable --now crond
    fi

    python3.11 - "$state" "$full_profile" "${workload_mounts[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import random
import sys

records = {}
full_profile = sys.argv[2] == "1"
mountpoints = sys.argv[3:]
payload_size = (4 if len(mountpoints) > 9 else 16) * 1024 * 1024
fill_mib = {
    "/root": 96,
    "/home": 256,
    "/tmp": 128,
    "/var": 384,
    "/var/lib": 768,
    "/var/log": 384,
    "/var/log/audit": 192,
    "/var/tmp": 320,
    "/var/lib/pgsql": 512,
    "/var/lib/pgsql/tablespaces": 384,
    "/srv": 384,
}
for number, mountpoint in enumerate(mountpoints):
    directory = Path(mountpoint) / "repart-matrix-data"
    directory.mkdir(mode=0o750)
    rng = random.Random(8748 + number)
    for index in range(4):
        path = directory / f"payload-{index}"
        with path.open("wb") as output:
            output.write(rng.randbytes(payload_size))
    for index in range(80):
        (directory / f"entry-{index}").write_bytes(rng.randbytes(4096))
    with (directory / "sparse").open("wb") as output:
        output.seek(24 * 1024 * 1024)
        output.write(rng.randbytes(4096))
    aged = directory / "aged"
    aged.mkdir()
    for cycle in range(4):
        indices = list(range(128))
        rng.shuffle(indices)
        for index in indices:
            path = aged / f"block-{index:03d}"
            with path.open("wb") as output:
                output.write(rng.randbytes(64 * 1024))
                if cycle % 2:
                    output.seek(16 * 1024)
                    output.write(rng.randbytes(4096))
        for index in range(cycle % 2, 128, 2):
            (aged / f"block-{index:03d}").unlink()
        for index in indices[:24]:
            with (aged / f"block-{index:03d}").open("ab") as output:
                output.write(rng.randbytes(16 * 1024))
    if full_profile:
        remaining = fill_mib.get(mountpoint, 0)
        with (directory / "aged-capacity.bin").open("wb") as output:
            while remaining:
                block = min(16, remaining)
                output.write(rng.randbytes(block * 1024 * 1024))
                remaining -= block
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            with path.open("rb") as stream:
                records[str(path)] = hashlib.file_digest(stream, "sha256").hexdigest()
Path(sys.argv[1], "payloads.json").write_text(json.dumps(records, sort_keys=True) + "\n")
PY
    for target in "${workload_mounts[@]}"; do
        prefix=$target/repart-matrix-data
        ln "$prefix/payload-0" "$prefix/hardlink"
        ln -s payload-0 "$prefix/symlink"
        setfattr -n user.repart.matrix -v witness "$prefix/payload-0"
        setfacl -m u:nobody:r-- "$prefix/payload-0"
        restorecon -RF "$prefix"
    done
    restorecon -RF /var/lib/repart-matrix /etc/audit /etc/selinux /etc/dracut.conf.d
    sync
}

load_mounts() {
    local source target kind options
    mounts=()
    mount_kinds=()
    while read -r source target kind options _; do
        [[ $source == UUID=* && $target == /* ]] || continue
        case $kind in
            xfs|ext4)
                mounts+=("$target")
                mount_kinds["$target"]=$kind
                ;;
        esac
    done < /etc/fstab
    payload_mounts=()
    for target in "${mounts[@]}"; do
        [[ $target == /var/lib/pgsql/wal ]] || payload_mounts+=("$target")
    done
    has_cron=0
    has_log_rotation=0
    [[ ! -f /etc/cron.d/repart-matrix ]] || has_cron=1
    [[ ! -f /etc/logrotate.d/repart-matrix ]] || has_log_rotation=1
    [[ ${#mounts[@]} -gt 0 && ${mount_kinds[/]} ]]
}

is_full_topology() {
    local target
    for target in "${full_topology_mounts[@]}"; do
        [[ " ${mounts[*]} " == *" $target "* ]] || return 1
    done
}

require_mounts() {
    local family=$1 target found options option expected
    for target in "${mounts[@]}"; do
        expected=${mount_kinds[$target]}
        found=$(findmnt -nr -o FSTYPE --mountpoint "$target")
        [[ $found == "$expected" ]] || { echo "Expected $expected on $target, observed $found" >&2; return 1; }
        if [[ $family != mixed ]]; then
            [[ $found == "$family" ]] || { echo "Expected $family on $target, observed $found" >&2; return 1; }
        fi
        options=$(findmnt -nr -o OPTIONS --mountpoint "$target")
        if [[ $target != / ]]; then
            for option in nodev nosuid; do
                [[ ,$options, == *",$option,"* ]]
            done
            if [[ $target != /var/lib && $target != /var/lib/docker && $target != /srv ]]; then
                [[ ,$options, == *,noexec,* ]]
            fi
        fi
        printf '%s %s %s\n' "$target" "$found" "$options"
    done
    if findmnt --mountpoint /boot/efi >/dev/null; then
        [[ $(findmnt -nr -o FSTYPE --mountpoint /boot/efi) == vfat ]]
        options=$(findmnt -nr -o OPTIONS --mountpoint /boot/efi)
        for option in nodev nosuid noexec; do
            [[ ,$options, == *",$option,"* ]]
        done
    fi
}

verify_grub_boot_filesystem() {
    local device expected observed
    if [[ " ${mounts[*]} " != *" /boot "* ]]; then
        return
    fi
    device=$(findmnt -nr -o SOURCE --mountpoint /boot)
    expected=$(blkid -s UUID -o value "$device")
    observed=$(grub2-probe --target=fs_uuid /boot)
    [[ -n $expected && $observed == "$expected" ]]
}

baseline() {
    load_mounts
    require_mounts "$1"
    if [[ " ${mounts[*]} " == *" /boot "* ]]; then
        grub2-mkconfig -o /etc/grub2-efi.cfg
    fi
    verify_grub_boot_filesystem
    [[ $(getenforce) == Enforcing ]]
    sysctl kernel.randomize_va_space kernel.dmesg_restrict kernel.kptr_restrict
    local unit target audit_record
    for unit in auditd postgresql docker repart-fixture-writer.timer; do
        systemctl is-active --quiet "$unit"
    done
    if (( has_cron )); then
        systemctl is-active --quiet crond
        for _ in {1..75}; do
            [[ -s /var/tmp/repart-cron.log ]] && break
            sleep 1
        done
        [[ -s /var/tmp/repart-cron.log && -e /var/tmp/repart-cron-touched ]]
    fi
    auditctl -s
    auditctl -l | grep -F repart_matrix_write
    # The daemon event is a native audit record unaffected by task-filter timing.
    audit_record=$(grep '^type=DAEMON_START ' /var/log/audit/audit.log | tail -1)
    [[ -n $audit_record ]]
    printf '%s\n' "$audit_record" > "$state/audit-record"
    printf 'recorded after enabling audit policy\n' > "$state/audited/proof"
    local policy_files=(/etc/fstab /etc/selinux/config /etc/audit/rules.d/60-repart-matrix.rules
        /etc/crypto-policies/config /etc/sysctl.d/90-repart-matrix.conf)
    if (( has_log_rotation )); then
        policy_files+=(/etc/logrotate.d/repart-matrix)
        find /var/log -maxdepth 1 -type f -name 'repart-fixture.log*' -print0 \
            | sort -z | xargs -0 sha256sum > "$state/logrotate.sha256"
    fi
    if (( has_cron )); then
        policy_files+=(/etc/cron.d/repart-matrix)
    fi
    sha256sum "${policy_files[@]}" > "$state/policy.sha256"
    sha256sum /boot/efi/EFI/BOOT/BOOTX64.EFI > "$state/vendor-efi.sha256"
    for target in "${payload_mounts[@]}"; do
        getfattr -n security.selinux --absolute-names "${target%/}/repart-matrix-data/payload-0"
    done > "$state/payload-labels"
    sync
    printf 'BASELINE '
    uname -r
}

verify() {
    local kind=$1 expected_rows=$2 transaction=$3 target prefix previous unit mounted_target
    local witnesses expected_wal expected_tablespace full_profile
    load_mounts
    require_mounts "$kind"
    verify_grub_boot_filesystem
    [[ $(getenforce) == Enforcing ]]
    sha256sum -c "$state/policy.sha256"
    if (( has_log_rotation )); then
        sha256sum -c "$state/logrotate.sha256"
        [[ $(find /var/log -maxdepth 1 -type f -name 'repart-fixture.log*' | wc -l) -ge 4 ]]
    fi
    sha256sum -c "$state/vendor-efi.sha256"
    auditctl -l | grep -F repart_matrix_write
    grep -Fx -f "$state/audit-record" /var/log/audit/audit.log
    [[ $(psql_as_postgres -c \
        "SELECT count(*) FROM repart_ledger WHERE payload = encode(sha256(convert_to('repart:'||id,'UTF8')),'hex')") == "$expected_rows" ]]
    [[ $(psql_as_postgres -c 'SELECT count(*) FROM repart_ledger') == "$expected_rows" ]]
    psql_as_postgres -c "SELECT bt_index_check('repart_ledger_pkey')"
    full_profile=0
    if [[ -f "$state/full-profile" ]]; then
        read -r full_profile < "$state/full-profile"
    fi
    [[ $full_profile == 0 || $full_profile == 1 ]]
    if is_full_topology; then
        [[ $full_profile == 1 ]] || { echo 'Full topology is missing its staged workload marker' >&2; return 1; }
        expected_wal=/var/lib/pgsql/wal/pg_wal
        expected_tablespace=/var/lib/pgsql/tablespaces/repart_tables
        psql_as_postgres -c "SELECT bt_index_check('repart_history_pkey')"
        [[ $(psql_as_postgres -c 'SELECT count(*) FROM repart_history') == 50000 ]]
        [[ $(psql_as_postgres -c 'SELECT count(*) FROM repart_history WHERE octet_length(payload) != 2048') == 0 ]]
    else
        [[ $full_profile == 0 ]] || { echo 'Staged full-profile workload is missing required mounts' >&2; return 1; }
        expected_wal=/srv/repart-pg/wal
        expected_tablespace=/srv/repart-pg/tables
    fi
    [[ $(readlink -f "$pgdata/pg_wal") == "$expected_wal" ]]
    [[ $(psql_as_postgres -c "SELECT pg_tablespace_location(oid) FROM pg_tablespace WHERE spcname='repart_tables'") == "$expected_tablespace" ]]
    [[ $(docker inspect --format '{{.State.Running}}' repart-fixture) == true ]]
    if [[ -f "$state/docker-payload.sha256" ]]; then
        sha256sum -c "$state/docker-payload.sha256"
        docker exec repart-fixture /bin/busybox test -s /state/repart-aging-payload
    fi
    [[ $(docker exec repart-fixture /bin/busybox cat /state/proof) == 'repart named volume proof' ]]
    [[ $(docker exec repart-fixture /bin/busybox cat /proof/proof) == 'repart bind proof' ]]
    previous=$(cat /var/lib/repart/container-workload/before-boot)
    grep -m1 -Fx "$previous" /var/lib/repart/container-workload/timer.log
    for _ in {1..30}; do
        if grep -Fxq "$(</proc/sys/kernel/random/boot_id)" /var/lib/repart/container-workload/timer.log; then break; fi
        sleep 1
    done
    grep -m1 -Fx "$(</proc/sys/kernel/random/boot_id)" /var/lib/repart/container-workload/timer.log
    for unit in auditd postgresql docker repart-fixture-writer.timer; do
        systemctl is-active --quiet "$unit"
    done
    if (( has_cron )); then
        systemctl is-active --quiet crond
        [[ -s /var/tmp/repart-cron.log && -e /var/tmp/repart-cron-touched ]]
    fi
    test -s "/etc/repart/$transaction/admitted.json"
    for target in "${payload_mounts[@]}"; do
        prefix=$target/repart-matrix-data
        [[ $prefix/payload-0 -ef $prefix/hardlink && $(readlink "$prefix/symlink") == payload-0 ]]
        [[ $(getfattr --only-values -n user.repart.matrix "$prefix/payload-0" 2>/dev/null) == witness ]]
        getfacl -cp "$prefix/payload-0" | grep -Fx 'user:nobody:r--'
    done
    for target in "${payload_mounts[@]}"; do
        getfattr -n security.selinux --absolute-names "${target%/}/repart-matrix-data/payload-0"
    done | diff -u "$state/payload-labels" -
    previous=$(mktemp -d /run/repart-parent.XXXXXX)
    witnesses=('/ var' '/var lib' '/var/log audit')
    if [[ " ${mounts[*]} " == *" /boot "* ]]; then
        witnesses=('/ var' '/var lib' '/var log' '/var/log audit' '/var tmp' \
            '/var/lib docker' '/var/lib pgsql' '/var/lib/pgsql wal' \
            '/var/lib/pgsql tablespaces')
    fi
    for pair in "${witnesses[@]}"; do
        read -r target child <<< "$pair"
        mounted_target=${target%/}/$child
        if [[ ! " ${mounts[*]} " == *" $mounted_target "* ]]; then
            continue
        fi
        mount --bind "$target" "$previous"
        if ! grep -Fx "hidden by $child" "$previous/$child/.repart-parent-proof"; then
            umount "$previous"
            return 1
        fi
        umount "$previous"
    done
    rmdir "$previous"
    python3.11 - "$state/payloads.json" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

files = json.loads(Path(sys.argv[1]).read_bytes())
for name, expected in files.items():
    with open(name, "rb") as data:
        assert expected == hashlib.file_digest(data, "sha256").hexdigest(), name
    if name.endswith("/sparse"):
        witness = Path(name).stat()
        assert witness.st_blocks * 512 < witness.st_size // 4, name
print(f"Verified {len(files)} pre-maintenance payload hashes across "
      f"{len({name.split('/repart-matrix-data/', 1)[0] for name in files})} XFS/ext4 mounts")
PY
    printf 'PAYLOADS_OK family=%s kernel=%s PostgreSQL_rows=%s SELinux=%s\n' \
        "$kind" "$(uname -r)" "$expected_rows" "$(getenforce)"
}

case ${1:-} in
    stage) stage ;;
    baseline) baseline "$2" ;;
    kernel) grubby --set-default "$(printf '%s\n' /boot/vmlinuz-"$2".* | sort -V | tail -1)" ;;
    verify) verify "$2" "$3" "$4" ;;
    write-acked)
        [[ $(psql_as_postgres -c "INSERT INTO repart_ledger VALUES (513, encode(sha256(convert_to('repart:513','UTF8')),'hex')) RETURNING id") == 513 ]]
        PYTHONPATH=/usr/lib/repart python3.11 -c 'from fixture_cut import pause; pause("write-acked", "PostgreSQL COMMIT acknowledged row=513")'
        ;;
    pg-checksums)
        systemctl stop postgresql
        runuser -u postgres -- pg_checksums --check -D "$pgdata"
        systemctl start postgresql
        ;;
    *) echo 'Expected stage, baseline, kernel, verify, write-acked or pg-checksums.' >&2; exit 2 ;;
esac
