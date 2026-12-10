#!/usr/bin/env bash
set -euo pipefail

state=/var/lib/repart/container-workload
container=repart-fixture
volume=repart-fixture-state
writer=repart-fixture-writer

case ${1:-} in
    rootfs)
        output=${2:?path to write the fixture root filesystem tar}
        scratch=$(mktemp -d)
        trap 'rm -rf -- "$scratch"' EXIT
        install -Dm0755 "$(command -v busybox)" "$scratch/bin/busybox"
        ln -s busybox "$scratch/bin/sh"
        tar --owner=0 --group=0 --numeric-owner -cf "$output" -C "$scratch" bin
        ;;
    stage)
        rootfs=${2:?path to the fixture root filesystem tar}
        dnf -q -y install docker
        systemctl enable --now docker.service
        install -d -m 0755 "$state/bind"
        printf '%s\n' 'repart bind proof' > "$state/bind/proof"
        image=$(docker image import "$rootfs" repart-fixture:local)
        docker volume create "$volume"
        docker run -d --name "$container" --restart unless-stopped --network none \
            -v "$volume:/state" -v "$state/bind:/proof:ro,Z" "$image" /bin/sh -ec '
                if [ ! -e /state/proof ]; then
                    printf "%s\n" "repart named volume proof" > /state/proof
                    /bin/busybox sync
                fi
                exec /bin/busybox sleep 3600
            '
        cat /proc/sys/kernel/random/boot_id > "$state/before-boot"
        cat > "/etc/systemd/system/$writer.service" <<UNIT
[Unit]
Description=Record a scheduled fixture write
[Service]
Type=oneshot
ExecStart=/usr/bin/bash -ec 'cat /proc/sys/kernel/random/boot_id >> $state/timer.log'
UNIT
        cat > "/etc/systemd/system/$writer.timer" <<UNIT
[Unit]
Description=Schedule a fixture write
[Timer]
OnBootSec=2s
OnUnitActiveSec=3s
[Install]
WantedBy=timers.target
UNIT
        systemctl daemon-reload
        systemctl enable --now "$writer.timer"
        for _ in {1..30}; do
            if [[ -s $state/timer.log ]] && docker exec "$container" /bin/busybox test -s /state/proof; then
                break
            fi
            sleep 1
        done
        grep -Fx "$(cat "$state/before-boot")" "$state/timer.log"
        [[ $(docker exec "$container" /bin/busybox cat /state/proof) == 'repart named volume proof' ]]
        ;;
    verify)
        transaction=${2:?approved transaction ID}
        [[ $(systemctl is-active "$writer.timer") == active ]]
        [[ $(docker inspect --format '{{.State.Running}}' "$container") == true ]]
        [[ $(docker exec "$container" /bin/busybox cat /state/proof) == 'repart named volume proof' ]]
        [[ $(docker exec "$container" /bin/busybox cat /proof/proof) == 'repart bind proof' ]]
        current=$(cat /proc/sys/kernel/random/boot_id)
        previous=$(cat "$state/before-boot")
        [[ $previous != "$current" ]]
        for _ in {1..30}; do
            if grep -Fxq "$current" "$state/timer.log"; then break; fi
            sleep 1
        done
        grep -Fx "$previous" "$state/timer.log"
        grep -Fx "$current" "$state/timer.log"
        gate=$(systemctl show --property=ExecMainExitTimestampMonotonic --value \
            "repart-admission-$transaction.service")
        engine=$(systemctl show --property=ExecMainStartTimestampMonotonic --value docker.service)
        timer=$(systemctl show --property=ActiveEnterTimestampMonotonic --value "$writer.timer")
        (( gate > 0 && engine >= gate && timer >= gate ))
        printf 'systemd monotonic microseconds: admission=%s docker=%s timer=%s\n' "$gate" "$engine" "$timer"
        docker info --format 'Docker storage driver {{.Driver}} at {{.DockerRootDir}}'
        python3.11 - "$volume" <<'PY'
import json
from pathlib import Path
import sys

inventory = json.loads(Path("/var/lib/repart/inventory.json").read_bytes())
docker = inventory["workloads"]["docker_storage"]
assert docker["status"] == "supported", docker
info = docker["value"]
assert info["engine"]["value"]["driver"] in ("overlay2", "overlayfs"), info["engine"]
assert any(volume["name"] == sys.argv[1] for volume in info["named_volumes"]["value"])
assert any({mount["Type"] for mount in entry["mounts"]} >= {"bind", "volume"}
           for entry in info["container_mounts"]["value"])
print("Read-only inventory verified the Docker engine, named volume and bind mount.")
PY
        printf 'Docker and the scheduled writer verified their restored data and passed admission.\n'
        ;;
    *)
        echo 'Usage: al2023-container-workload.sh rootfs OUTPUT | stage ROOTFS_TAR | verify TRANSACTION' >&2
        exit 2
        ;;
esac
