#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo 'Usage: test-ipxe-https.sh IPXE_CHECKOUT KERNEL_VMLINUZ' >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
fixtures=$(cd -- "$(dirname -- "$0")" && pwd)
source_root=$(realpath -e "$1")
kernel=$(realpath -e "$2")
lab=${REPART_LAB_DIR:-/var/lib/reparture-lab}
https_port=${REPART_HTTPS_PORT:-8443}
if [[ ! $https_port =~ ^[0-9]{1,5}$ ]] || (( 10#$https_port < 1 || 10#$https_port > 65535 )); then
    echo 'REPART_HTTPS_PORT must be an integer from 1 to 65535' >&2
    exit 2
fi
mkdir -p "$lab"
work=$(mktemp -d "$lab/ipxe-https.XXXXXXXX")
server_pid=
cleanup() {
    status=$?
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if (( status == 0 )) && [[ ${REPART_KEEP_TEST:-0} != 1 ]]; then
        rm -rf -- "$work"
    elif (( status == 0 )); then
        echo "fixture: test artifacts retained at $work" >&2
    else
        echo "fixture: failed test artifacts retained at $work" >&2
    fi
}
trap cleanup EXIT
python3 "$fixtures/test_build_net_url.py"
mkdir -p "$work"/{keys,bundle,initrd,esp}
ip link set lo up
cd "$work"

cat > signer.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
subjectKeyIdentifier=hash
EOF
cat > server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:10.0.2.2
EOF
openssl req -quiet -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3 -subj /CN=RepartTestCA \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout keys/ca.key -out keys/ca.crt
openssl req -quiet -new -newkey rsa:2048 -nodes -sha256 -subj /CN=RepartLabImageSigner \
    -keyout keys/signer.key -out keys/signer.csr
openssl x509 -req -in keys/signer.csr -CA keys/ca.crt -CAkey keys/ca.key -CAcreateserial \
    -days 2 -sha256 -extfile signer.ext -out keys/signer.crt
openssl req -quiet -new -newkey rsa:2048 -nodes -sha256 -subj /CN=10.0.2.2 \
    -keyout keys/server.key -out keys/server.csr
openssl req -quiet -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3 -subj /CN=RepartTLSCA \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout keys/tls-ca.key -out keys/tls-ca.crt
openssl x509 -req -in keys/server.csr -CA keys/tls-ca.crt -CAkey keys/tls-ca.key -CAcreateserial \
    -days 2 -sha256 -extfile server.ext -out keys/server.crt
openssl verify -CAfile keys/ca.crt -purpose codesign keys/signer.crt
openssl verify -CAfile keys/tls-ca.crt -purpose sslserver keys/server.crt

cc -static -O2 -s -Wall -Wextra -Werror "$fixtures/https-init.c" -o init
cp init initrd/init
mkdir -p initrd/dev initrd/proc
mknod initrd/dev/console c 5 1
python3 -c 'import json; json.dump({"version":1,"transaction":"0123456789abcdef0123456789abcdef","target":"/dev/disk/by-id/repart-https-test","before":{},"after":{},"filesystems":{},"boot":{"mode":"bios"},"donor":{}}, open("plan.json","w"))'
plan_hash=$(python3 -c 'import hashlib,json; d=json.load(open("plan.json")); print(hashlib.sha256(json.dumps(d,sort_keys=True,separators=(",",":")).encode()).hexdigest())')
(cd initrd && find . -print0 | cpio --quiet --null -o -H newc) > bundle/initramfs.img
cp -- "$kernel" bundle/vmlinuz
export PYTHONPATH="$repo"
python3 "$repo/build-net.py" \
    --source "$source_root" --plan "$work/plan.json" --bundle "$work/bundle" \
    --ca keys/ca.crt --sign-cert keys/signer.crt \
    --sign-key keys/signer.key --tls-ca keys/tls-ca.crt \
    --driver 8086100e --url "https://10.0.2.2:$https_port"
stat -c 'fixture: BIOS 8086100e iPXE image is %s bytes' "$work/bundle/ipxe.lkrn"

python3 "$fixtures/https-server.py" \
    "$work/bundle" "$work/keys/server.crt" "$work/keys/server.key" \
    --port "$https_port" >"$work/http.log" 2>&1 &
server_pid=$!
https_ready=false
for _ in {1..30}; do
    if curl --silent --fail --cacert "$work/keys/tls-ca.crt" \
        "https://localhost:$https_port/" >/dev/null; then
        https_ready=true
        break
    fi
    sleep 0.1
done
kill -0 "$server_pid"
if [[ $https_ready != true ]]; then
    cat "$work/http.log" >&2
    echo 'fixture: local HTTPS server did not become ready' >&2
    exit 1
fi

qemu_timeout=${REPART_QEMU_TIMEOUT:-60}
timeout "$qemu_timeout" qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
    -display none -monitor none -no-reboot -serial "file:$work/bios-https.log" \
    -debugcon "file:$work/bios-https.debug.log" -global isa-debugcon.iobase=0xe9 \
    -kernel "$work/bundle/ipxe.lkrn" -netdev user,id=net0 -device e1000,netdev=net0
cat "$work/bios-https.log"
cat "$work/bios-https.debug.log"
grep -q 'IPXE_HTTPS_RESCUE_BOOT_PASSED' "$work/bios-https.log"
grep -Fq "repart.maintenance=$plan_hash" "$work/bios-https.log"
! grep -Eq 'GET /(vmlinuz|initramfs.img)\.sig ' "$work/http.log"
echo 'fixture: BIOS iPXE downloaded, verified, and booted the signed maintenance kernel'

python3 -c 'from pathlib import Path; p=Path("bundle/vmlinuz"); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)'
set +e
timeout 25 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
    -display none -monitor none -no-reboot -serial "file:$work/bios-tamper.log" \
    -debugcon "file:$work/bios-tamper.debug.log" -global isa-debugcon.iobase=0xe9 \
    -kernel "$work/bundle/ipxe.lkrn" -netdev user,id=net0 -device e1000,netdev=net0
tamper_status=$?
set -e
cat "$work/bios-tamper.log"
cat "$work/bios-tamper.debug.log"
grep -q 'authenticated image boot failed' "$work/bios-tamper.debug.log"
! grep -q 'IPXE_HTTPS_RESCUE_BOOT_PASSED' "$work/bios-tamper.log"
test "$(grep -c 'GET /initramfs.img ' "$work/http.log")" -eq 1
python3 -c 'from pathlib import Path; p=Path("bundle/vmlinuz"); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)'
echo "fixture: modified kernel rejected before execution (QEMU exit $tamper_status)"

python3 -c 'import json; p=json.load(open("plan.json")); p["boot"]["mode"]="uefi"; json.dump(p,open("plan.json","w"),sort_keys=True,separators=(",",":"))'
plan_hash=$(python3 -c 'import hashlib,json; d=json.load(open("plan.json")); print(hashlib.sha256(json.dumps(d,sort_keys=True,separators=(",",":")).encode()).hexdigest())')
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
test -f "$stub"
ukify build --stub "$stub" --linux "$kernel" --initrd "$work/bundle/initramfs.img" \
    --cmdline="console=tty0 console=ttyS0,115200" \
    --output "$work/bundle/maintenance.efi"
python3 "$repo/build-net.py" \
    --source "$source_root" --plan "$work/plan.json" --bundle "$work/bundle" \
    --ca keys/ca.crt --sign-cert keys/signer.crt \
    --sign-key keys/signer.key --tls-ca keys/tls-ca.crt \
    --driver 8086100e --url "https://10.0.2.2:$https_port"
stat -c 'fixture: UEFI 8086100e iPXE image is %s bytes' "$work/bundle/ipxe.efi"

truncate -s 16M "$work/esp.raw"
mformat -i "$work/esp.raw" ::
mmd -i "$work/esp.raw" ::EFI
mmd -i "$work/esp.raw" ::EFI/BOOT
mcopy -o -i "$work/esp.raw" "$work/bundle/ipxe.efi" ::EFI/BOOT/BOOTX64.EFI
cp -- /usr/share/edk2/ovmf/OVMF_VARS.fd "$work/vars.fd"
timeout "$qemu_timeout" qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
    -display none -monitor none -no-reboot -serial "file:$work/uefi-https.log" \
    -debugcon "file:$work/uefi-https.debug.log" -global isa-debugcon.iobase=0xe9 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd \
    -drive if=pflash,format=raw,file="$work/vars.fd" \
    -drive if=none,id=esp,format=raw,file="$work/esp.raw" -device virtio-blk-pci,drive=esp \
    -netdev user,id=net0 -device e1000,netdev=net0
cat "$work/uefi-https.log"
grep -q 'IPXE_HTTPS_RESCUE_BOOT_PASSED' "$work/uefi-https.log"
grep -Fq "repart.maintenance=$plan_hash" "$work/uefi-https.log"
test "$(grep -c 'GET /vmlinuz ' "$work/http.log")" -eq 2
test "$(grep -c 'GET /initramfs.img ' "$work/http.log")" -eq 1
test "$(grep -c 'GET /maintenance.efi ' "$work/http.log")" -eq 1
! grep -Eq 'GET /[^ ]+\.sig ' "$work/http.log"
echo 'fixture: UEFI iPXE downloaded, verified, and booted the signed maintenance UKI'
echo 'fixture: BIOS and UEFI HTTPS trust tests passed'
