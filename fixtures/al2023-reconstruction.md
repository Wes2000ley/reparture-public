# AL2023 stock-image reconstruction fixture

This fixture opens the verified Amazon Linux 2023.12 image read-only in an isolated QEMU guest on Fedora Linux. Each run gets its own QCOW2 overlay, UEFI variable store, 1.5 GiB FAT recovery ESP and 6 GiB ext4 donor.

The fixture uses the stock AL2023 GPT/XFS layout.

- p1 is the XFS root with integrated /boot.
- p127 is the 1 MiB BIOS boot partition and must remain byte-identical.
- p128 is the 10 MiB vendor ESP mounted at /boot/efi.

The recipe shrinks p1 by 96 MiB and moves/grows p128 to 96 MiB at the reclaimed tail. Partition identities and the vendor EFI, GRUB and root files are checked after production boot. A harmless required systemd service proves that the admission marker blocks it before reconstruction and that it runs after the marker exists.

## Run on Fedora Linux

Run from the repository root with `REPART_LAB_DIR` set. Place the pinned QCOW2, disposable guest SSH key, and NoCloud seed ISO under `$REPART_LAB_DIR/distributions/al2023-stock-source`. Prepare a new run directory for each attempt. Pass the source RPM being qualified and its approved SHA-256. The fixture builds the binary RPM inside the stock AL2023 guest, verifies the installed package and recovery-image source hashes, and records both artifacts in the run directory.

Set `source_rpm` and `source_rpm_sha256` to that path and digest. Keep this command running while QEMU handles the stock, recovery, production, and ordinary post-reconstruction production boots.

```bash
fixture=fixtures/al2023-reconstruction.sh
run="$REPART_LAB_DIR/al2023-reconstruction-new"
bash "$fixture" prepare "$run"
bash "$fixture" reconstruct "$run" --srpm "$source_rpm" --srpm-sha256 "$source_rpm_sha256"
```

Reconstruction verifies the first production boot, performs an ordinary production reboot, and powers off with recovery cleanup still pending. Review the captured second-boot acceptance output before running cleanup with the installed package CLI:

```bash
bash "$fixture" cleanup-production "$run"
```

To qualify SELinux enforcing and audit preservation, prepare a fresh overlay and use `reconstruct-enforcing`.

```bash
run="$REPART_LAB_DIR/al2023-reconstruction-enforcing-new"
bash "$fixture" prepare "$run"
bash "$fixture" reconstruct-enforcing "$run" --srpm "$source_rpm" --srpm-sha256 "$source_rpm_sha256"
bash "$fixture" cleanup-production "$run"
```

That action installs the guest's `audit` package, sets persistent `SELINUX=enforcing` in the disposable overlay, and reboots before compiling the plan. It records an auditd `DAEMON_START` event from the enforcing boot and checks for that event in the restored root log. A subsequent AVC is saved and stops the fixture. Use `resume-production-enforcing` to rerun validation and pending cleanup against a completed generation.

For the enforcing Docker and scheduled-writer test, prepare a fresh overlay and run `reconstruct-containers` with the same `--srpm` and `--srpm-sha256` arguments. The harness installs the vendor Docker package, imports a hash-recorded local BusyBox image and starts a container with a named volume and bind mount. It compares the timer and Docker start times with the systemd admission timestamp and verifies the data they restored. Run `cleanup-production` only after its ordinary reboot has passed.

```bash
run="$REPART_LAB_DIR/al2023-reconstruction-containers-new"
bash "$fixture" prepare "$run"
bash "$fixture" reconstruct-containers "$run" --srpm "$source_rpm" --srpm-sha256 "$source_rpm_sha256"
bash "$fixture" cleanup-production "$run"
```

`inventory RUN_DIRECTORY` captures stock-guest facts without installing packages or running a transaction. The reconstruction commands already capture inventory before installing guest packages.

## Run the complete split-mount topology

From the product source directory on Fedora Linux, create and stage a fresh disposable two-disk template. The stage boot installs the AL2023 workload packages and seeds the aged filesystems, PostgreSQL, Docker, audit rules and scheduled jobs. It requires the stock source image and package access in the guest. This example selects the mixed profile and stock 6.12 production kernel.

```bash
source_image="$REPART_LAB_DIR/distributions/al2023-stock-source/al2023-source.raw"
template="$REPART_LAB_DIR/stig-regression/templates/full-mixed-new"
run_dir="$REPART_LAB_DIR/stig-regression/full-mixed-new"
modules="$REPART_LAB_DIR/vendor/root/lib/modules/7.3.6-300.fc45.x86_64"

unshare --mount --propagation private python3 -B fixtures/hardened-layout.py \
    mixed "$source_image" "$template" --topology full
python3 -u fixtures/hardened-matrix.py stage "$template"
python3 -u fixtures/hardened-matrix.py run "$template" "$run_dir" \
    --source usb-donor --kernel 6.12 --maintenance "$modules" \
    --in-place --archive-compression zstd
```

The in-place run consumes the new disposable template. Use a new template for each in-place reconstruction. Select `xfs` or `ext4` in the layout command for a single-filesystem-family profile. Add `--powercuts` to exercise the interruption run. The normal full-topology run verifies the persistent SELinux Boolean, then acknowledges a new PostgreSQL transaction after admission and checks it in a separate donor-free boot.

## Evidence and limits

The package-driven run directory retains the exact source RPM and checksum, built AL2023 RPM and checksum, native build and package verification records, compiled plan and approval digest, native kernel provenance, maintenance image manifest, verified local FAT readback, guest inventory, console output, pre-admission systemd denial, both production acceptance reports, boot IDs, cleanup output, and the original/final vendor EFI files and signature listings. Failed runs are retained for diagnosis.

These vendor runs use the unsigned selector in ordinary OVMF. The fixture verifies that the stock Amazon-signed EFI executable and vendor GRUB configuration remain byte-identical, that production resumes through the original firmware entry, and that the original order is restored. The [validation record](../EVIDENCE.md) includes the separate Secure Boot qualification.

The source image boots in permissive mode (`/sys/fs/selinux/enforce` is `0`). The regular `reconstruct` action records that mode. The enforcing action changes the test overlay to enforcing and verifies `getenforce`, the enforcement flag, persistent configuration and the service execution context after the restored production boot.

## Completed stock-guest qualification

Earlier stock AL2023 fixture runs completed with SELinux permissive and with SELinux enforcing.

The enforcing run shrank p1 by 96 MiB and moved p128 to a new 96 MiB extent at the tail. The signing chain and hashes of the original Amazon EFI executable and GRUB files matched the stock image. p127 and the MBR hashes matched their pre-run checksums. Production used the original EFI entry and restored the original entry order. Cleanup preserved OVMF's new internal shell entries.

The systemd probe failed before the admission marker existed, then became active after admission and logged `admitted=yes` with SELinux enforcing. The final acceptance check saw a complete generation, XFS root with integrated `/boot`, a mounted 96 MiB VFAT p128, active sshd and probe services, and `getenforce=Enforcing`. The enforcing-boot auditd event survived reconstruction, and the post-event AVC and kernel journal checks were empty. Cleanup completed and released the production gate while retaining the donor and receipt.
