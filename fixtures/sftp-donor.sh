# Fixture-only loopback SFTP donor. Source this file from run-qemu.sh.

sftp_donor_prepare() {
    local directory=$1 host_public_type host_public_key

    sftp_directory=$directory
    sftp_chroot=$directory/chroot
    sftp_mount=$sftp_chroot/donor
    sftp_host_key=$directory/host_key
    sftp_client_key=$directory/client_key
    sftp_known_hosts=$directory/known_hosts
    sftp_authorized_keys=$directory/authorized_keys
    sftp_config=$directory/sshd_config
    sftp_log=$directory/sshd.log
    sftp_loop=
    sftp_server_pid=
    sftp_guest_host=10.0.2.254
    sftp_guest_port=2222
    sftp_host_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')

    local runtime=${REPART_LAB_DIR:-/var/lib/reparture-lab}/donor-services/sftp/root
    local sshd=$runtime/usr/bin/sshd
    local helpers=$runtime/usr/libexec/openssh
    [[ -x $sshd && -d $helpers ]] || {
        echo "SFTP fixture requires the cached OpenSSH runtime at $sshd" >&2
        return 1
    }
    for command in ssh-keygen unshare nc losetup udevadm mount mountpoint findmnt umount; do
        command -v "$command" >/dev/null || {
            echo "SFTP fixture requires $command" >&2
            return 1
        }
    done

    mkdir -m 0700 -- "$directory"
    ssh-keygen -q -t ed25519 -N '' -f "$sftp_host_key"
    ssh-keygen -q -t ed25519 -N '' -f "$sftp_client_key"
    cat -- "$sftp_client_key.pub" > "$sftp_authorized_keys"
    chmod 0600 "$sftp_authorized_keys"
    read -r host_public_type host_public_key _ < "$sftp_host_key.pub"
    printf '[%s]:%s %s %s\n' "$sftp_guest_host" "$sftp_guest_port" \
        "$host_public_type" "$host_public_key" > "$sftp_known_hosts"
    chmod 0600 "$sftp_known_hosts"
    ssh-keygen -lf "$sftp_host_key.pub" > "$directory/host-key-fingerprint.txt"
    ssh-keygen -lf "$sftp_client_key.pub" > "$directory/client-key-fingerprint.txt"

    cat > "$sftp_directory/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
sshd:x:74:74:Privilege-separated SSH:/var/empty:/sbin/nologin
EOF
    cat > "$sftp_directory/group" <<'EOF'
root:x:0:
sshd:x:74:
EOF
    cat > "$sftp_directory/shadow" <<'EOF'
root:x:19000:0:99999:7:::
sshd:!:19000:0:99999:7:::
EOF
    chmod 0600 "$sftp_directory/passwd" "$sftp_directory/group" "$sftp_directory/shadow"

    cat > "$sftp_config" <<EOF
Port $sftp_host_port
ListenAddress 127.0.0.1
HostKey $sftp_host_key
PidFile $sftp_directory/sshd.pid
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile $sftp_authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers root
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTTY no
UseDNS no
StrictModes yes
LogLevel VERBOSE
Subsystem sftp internal-sftp
ChrootDirectory $sftp_chroot
ForceCommand internal-sftp -d /donor
EOF
}

sftp_donor_copy_auth_to_media() {
    local media_image=$1
    mmd -i "$media_image@@1048576" ::sftp
    mcopy -i "$media_image@@1048576" "$sftp_client_key" ::sftp/client_key
    mcopy -i "$media_image@@1048576" "$sftp_known_hosts" ::sftp/known_hosts
    mtype -i "$media_image@@1048576" ::sftp/client_key | cmp -s - "$sftp_client_key"
    mtype -i "$media_image@@1048576" ::sftp/known_hosts | cmp -s - "$sftp_known_hosts"
}

sftp_donor_start() {
    local donor_image=$1
    local runtime=${REPART_LAB_DIR:-/var/lib/reparture-lab}/donor-services/sftp/root
    local sshd=$runtime/usr/bin/sshd
    local helpers=$runtime/usr/libexec/openssh
    local mount_options namespace_script

    mkdir -p -- "$sftp_chroot" "$sftp_mount"
    chmod 0755 "$sftp_chroot" "$sftp_mount"
    sftp_loop=$(losetup --find --show --partscan "$donor_image")
    udevadm settle
    [[ -b ${sftp_loop}p1 ]] || {
        echo "SFTP fixture donor partition is missing from $sftp_loop" >&2
        return 1
    }
    mount -o sync "${sftp_loop}p1" "$sftp_mount"
    mount_options=$(findmnt -n -o OPTIONS --mountpoint "$sftp_mount")
    [[ ,$mount_options, == *,sync,* ]] || {
        echo 'SFTP fixture donor filesystem is not mounted with synchronous writes' >&2
        return 1
    }
    printf 'SFTP donor mount: %s (%s)\n' \
        "$(findmnt -n -o SOURCE --mountpoint "$sftp_mount")" "$mount_options" \
        > "$sftp_directory/donor-mount.txt"

    : > "$sftp_log"
    namespace_script=$(cat <<'SCRIPT'
mount --bind "$4" /etc/passwd
mount --bind "$5" /etc/group
mount --bind "$6" /etc/shadow
mount -t tmpfs tmpfs /usr/share
mkdir -m 0755 /usr/share/empty.sshd
mount -t tmpfs tmpfs /usr/libexec
mkdir /usr/libexec/openssh
mount --bind "$1" /usr/libexec/openssh
"$2" -t -f "$3"
exec "$2" -D -e -f "$3"
SCRIPT
    )
    unshare --mount --propagation private bash -e -c "$namespace_script" \
        _ "$helpers" "$sshd" "$sftp_config" "$sftp_directory/passwd" \
        "$sftp_directory/group" "$sftp_directory/shadow" > "$sftp_log" 2>&1 &
    sftp_server_pid=$!

    for _ in {1..100}; do
        if ! kill -0 "$sftp_server_pid" 2>/dev/null; then
            cat "$sftp_log" >&2
            echo 'SFTP fixture sshd exited before accepting connections' >&2
            return 1
        fi
        if nc -z 127.0.0.1 "$sftp_host_port"; then
            echo "SFTP fixture listening on 127.0.0.1:$sftp_host_port, pinned as [$sftp_guest_host]:$sftp_guest_port"
            return 0
        fi
        sleep 0.05
    done
    cat "$sftp_log" >&2
    echo 'SFTP fixture sshd did not open its loopback port' >&2
    return 1
}

sftp_donor_check_reconnected() {
    local count
    count=$(grep -c 'Accepted publickey for root' "$sftp_log" || true)
    printf '%s\n' "$count" > "$sftp_directory/authenticated-sessions.txt"
    (( count >= 2 )) || {
        echo "SFTP fixture expected at least two pinned SSH sessions; observed $count" >&2
        return 1
    }
}

sftp_donor_check_clean() {
    local transaction=$1
    [[ ! -e $sftp_mount/repart/$transaction ]] || {
        echo "SFTP fixture transaction remains on the remote donor after cleanup: $transaction" >&2
        return 1
    }
    printf 'Remote transaction removed: %s\n' "$transaction" > "$sftp_directory/cleanup.txt"
}

sftp_donor_check_retained() {
    local transaction=$1 plan_file=$2 fixture_root=$3 directory=$sftp_mount/repart/$1
    [[ -d $directory && -s $directory/manifest.json ]] || {
        echo "SFTP fixture retained transaction or sealed manifest is missing: $transaction" >&2
        return 1
    }
    PYTHONPATH="$fixture_root" python3 - "$directory" "$plan_file" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

from repart import digest, json_bytes

directory, plan_path = map(Path, sys.argv[1:])
plan = json.loads(plan_path.read_bytes())
plan_data = json_bytes(plan)
manifest = json.loads((directory / "manifest.json").read_bytes())
if manifest.get("version") != 1 or manifest.get("plan") != digest(plan_data):
    raise SystemExit("retained SFTP manifest does not match the approved plan")
if (directory / "plan.json").read_bytes() != plan_data:
    raise SystemExit("retained SFTP plan differs from the approved plan")
if set(manifest.get("filesystems", {})) != set(plan["filesystems"]):
    raise SystemExit("retained SFTP manifest omits an affected filesystem")
metadata = manifest.get("metadata", {})
if set(metadata) != {"plan.json", "boot.bin"}:
    raise SystemExit("retained SFTP manifest omits protected boot metadata")
for name, expected in metadata.items():
    if hashlib.sha256((directory / name).read_bytes()).hexdigest() != expected:
        raise SystemExit(f"retained SFTP metadata changed: {name}")
PY
    printf 'Retained sealed transaction: %s\n' "$transaction" > "$sftp_directory/retained.txt"
}

sftp_donor_stop() {
    if [[ -n ${sftp_server_pid:-} ]] && kill -0 "$sftp_server_pid" 2>/dev/null; then
        kill -TERM "$sftp_server_pid" 2>/dev/null || true
        wait "$sftp_server_pid" 2>/dev/null || true
    fi
    sftp_server_pid=
    if [[ -n ${sftp_mount:-} ]] && mountpoint -q "$sftp_mount"; then
        umount "$sftp_mount"
    fi
    if [[ -n ${sftp_loop:-} ]]; then
        losetup -d "$sftp_loop"
    fi
    sftp_loop=
}
