#!/usr/bin/env bash
set -euo pipefail

# Start a one-shot NFSv4 donor in new network and mount namespaces, then run the
# supplied QEMU process there. Its guestfwd rule connects to the private
# loopback listener. The host network namespace never receives an NFS listener.

usage() {
    cat >&2 <<'TEXT'
Usage:
  isolated-nfs.sh EXPORT_DIRECTORY -- COMMAND [ARG ...]

EXPORT_DIRECTORY must be an empty directory under REPART_LAB_DIR
(default /var/lib/reparture-lab). The command and every QEMU child it starts
run while the isolated NFS service is available. QEMU user networking must
forward tcp:10.0.2.254:2049 to nc 127.0.0.1 2049.
TEXT
    exit 2
}

if [[ ${1-} == --inside ]]; then
    shift
else
    [[ $# -ge 3 && $2 == -- ]] || usage
    script=$(realpath -e -- "$0")
    exec unshare --mount --net --propagation private -- bash "$script" --inside "$@"
fi

[[ $EUID == 0 ]] || { echo 'isolated-nfs.sh requires root' >&2; exit 1; }
[[ $# -ge 3 && $2 == -- ]] || usage
export_directory=$1
shift 2

export_base=$(realpath -m -- "${REPART_LAB_DIR:-/var/lib/reparture-lab}")
[[ $export_base != / ]] || { echo 'REPART_LAB_DIR cannot be the filesystem root' >&2; exit 1; }
[[ ! -L $export_directory ]] || { echo 'NFS export directory cannot be a symlink' >&2; exit 1; }
export_directory=$(realpath -m -- "$export_directory")
case "$export_directory" in
    "$export_base/"*) ;;
    *) echo "NFS export must remain beneath $export_base" >&2; exit 1 ;;
esac
[[ $export_directory =~ ^/[A-Za-z0-9_./-]+$ ]] || {
    echo 'NFS export path contains characters that cannot be represented safely in exports configuration' >&2
    exit 1
}
mkdir -p -- "$export_directory"
[[ -d $export_directory && ! -L $export_directory ]] || {
    echo 'NFS export must be a real directory' >&2
    exit 1
}
export_contents=$(find "$export_directory" -mindepth 1 -maxdepth 1 -print -quit)
[[ -z $export_contents ]] || {
    echo 'NFS export directory must be empty so old donor generations cannot be adopted' >&2
    exit 1
}
for command in ip mount exportfs rpc.nfsd rpc.mountd ss nc; do
    command -v "$command" >/dev/null || { echo "missing required NFS host tool: $command" >&2; exit 1; }
done
command -v nfsdcld >/dev/null || { echo 'missing required NFSv4 recovery daemon: nfsdcld' >&2; exit 1; }
[[ -d /var/lib/nfs && ! -L /var/lib/nfs && -f /etc/nfs.conf && ! -L /etc/nfs.conf && \
   -f /etc/exports && ! -L /etc/exports ]] || {
    echo 'host NFS state/config paths are incomplete or symlinked; refusing the isolated fixture' >&2
    exit 1
}
modprobe nfsd
mount --make-rprivate /
ip link set lo up
interfaces=$(ip --oneline link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }' | sort)
[[ $interfaces == lo ]] || {
    printf 'isolated NFS namespace unexpectedly has interfaces\n%s\n' "$interfaces" >&2
    exit 1
}

state=$(mktemp -d /run/repart-nfs-state.XXXXXX)
state_mounted=0
nfsd_mounted=0
nfsd_started=0
export_registered=0
config_mounted=0
pipefs_mounted=0
exports_mounted=0
exports_d_mounted=0
nfsdcld_pid=
mountd_pid=
command_pid=
# Invoked by the namespace's EXIT trap.
# shellcheck disable=SC2329
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if [[ -n $command_pid ]]; then
        kill "$command_pid" 2>/dev/null || true
        wait "$command_pid" 2>/dev/null || true
    fi
    if (( export_registered )); then
        exportfs -ua 2>/dev/null || true
    fi
    if (( nfsd_started )); then
        rpc.nfsd 0 2>/dev/null || true
    fi
    if [[ -n $mountd_pid ]]; then
        kill "$mountd_pid" 2>/dev/null || true
        wait "$mountd_pid" 2>/dev/null || true
    fi
    if [[ -n $nfsdcld_pid ]]; then
        kill "$nfsdcld_pid" 2>/dev/null || true
        wait "$nfsdcld_pid" 2>/dev/null || true
    fi
    if (( pipefs_mounted )); then
        umount /var/lib/nfs/rpc_pipefs 2>/dev/null || true
    fi
    if (( nfsd_mounted )); then
        umount /proc/fs/nfsd 2>/dev/null || true
    fi
    if (( config_mounted )); then
        umount /etc/nfs.conf.d 2>/dev/null || true
        umount /etc/nfs.conf 2>/dev/null || true
    fi
    if (( exports_d_mounted )); then
        umount /etc/exports.d 2>/dev/null || true
    fi
    if (( exports_mounted )); then
        umount /etc/exports 2>/dev/null || true
    fi
    if (( state_mounted )); then
        umount /var/lib/nfs 2>/dev/null || true
    fi
    case "$state" in
        /run/repart-nfs-state.*) rm -rf -- "$state" ;;
        *) echo "refusing to remove unexpected NFS state path: $state" >&2 ;;
    esac
    exit "$result"
}
trap cleanup EXIT INT TERM

mkdir -p "$state/nfsdcld"
touch "$state/etab"
mkdir "$state/exports.d"
printf '%s 127.0.0.1(rw,sync,fsid=0,no_subtree_check,no_root_squash,insecure)\n' \
    "$export_directory" > "$state/exports"
cat > "$state/nfs.conf" <<'EOF'
[nfsd]
host=127.0.0.1
port=2049
tcp=yes
udp=no
vers3=no
vers4=yes
vers4.0=yes
vers4.1=yes
vers4.2=yes

[mountd]
state-directory-path=/var/lib/nfs

[exportd]
state-directory-path=/var/lib/nfs

[nfsdcld]
storagedir=/var/lib/nfs/nfsdcld
EOF
mount --bind "$state" /var/lib/nfs
state_mounted=1
mount --bind "$state/nfs.conf" /etc/nfs.conf
config_mounted=1
if [[ -d /etc/nfs.conf.d ]]; then
    mkdir "$state/nfs.conf.d"
    mount --bind "$state/nfs.conf.d" /etc/nfs.conf.d
fi
mount --bind "$state/exports" /etc/exports
exports_mounted=1
if [[ -d /etc/exports.d ]]; then
    mount --bind "$state/exports.d" /etc/exports.d
    exports_d_mounted=1
fi
mkdir -p /var/lib/nfs/rpc_pipefs
mount -t rpc_pipefs rpc_pipefs /var/lib/nfs/rpc_pipefs
pipefs_mounted=1
nfsdcld --foreground --pipefsdir=/var/lib/nfs/rpc_pipefs \
    --storagedir=/var/lib/nfs/nfsdcld > "$state/nfsdcld.log" 2>&1 &
nfsdcld_pid=$!
sleep 0.1
kill -0 "$nfsdcld_pid" 2>/dev/null || {
    cat "$state/nfsdcld.log" >&2
    echo 'nfsdcld did not start' >&2
    exit 1
}
mount -t nfsd nfsd /proc/fs/nfsd
nfsd_mounted=1

# QEMU's guest-forward proxy connects back to this namespace's loopback-only
# NFS listener. NFSv4 uses a single TCP port.
printf '%s\n' '-3 +4 +4.1 +4.2' > /proc/fs/nfsd/versions
nfsd_started=1
rpc.nfsd --host 127.0.0.1 --port 2049 --tcp --no-udp 4
rpc.mountd --foreground --no-tcp --no-udp --no-nfs-version 2 --no-nfs-version 3 \
    --state-directory-path /var/lib/nfs \
    > "$state/mountd.log" 2>&1 &
mountd_pid=$!
sleep 0.1
kill -0 "$mountd_pid" 2>/dev/null || {
    cat "$state/mountd.log" >&2
    echo 'rpc.mountd did not start' >&2
    exit 1
}
export_registered=1
exportfs -ra

[[ -n $(ss --listening --tcp --numeric 'sport = :2049' | awk 'NR > 1 && $4 ~ /^127\.0\.0\.1:2049$/ { print $4 }') ]] || {
    echo 'NFSv4 server did not bind exclusively to 127.0.0.1:2049' >&2
    exit 1
}
if ss --listening --tcp --numeric 'sport = :2049' | awk 'NR > 1 && $4 !~ /^127\.0\.0\.1:2049$/ { exit 0 } END { exit 1 }'; then
    echo 'NFSv4 server opened an unexpected listener' >&2
    exit 1
fi
printf 'isolated-nfs: NFSv4 donor ready at private loopback 127.0.0.1:2049 (QEMU guestfwd 10.0.2.254:2049)\n'
command_pid=
"$@" &
command_pid=$!
set +e
wait "$command_pid"
command_status=$?
set -e
command_pid=
printf 'isolated-nfs: kernel server request counters\n'
cat /proc/net/rpc/nfsd
exit "$command_status"
