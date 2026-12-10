# Oracle Linux 8.10 reconstruction fixture

This fixture uses Oracle's official OL8.10 x86_64 KVM template as an immutable
qcow2 backing image. It uses a per-run sparse overlay and a separate ext4
/home disk. The test boots the template's stock UEK7 kernel, selects its
installed native RHCK 4.18 kernel, then plans a UEFI reconstruction while
SELinux is enforcing.

Stage the backing image at
`$REPART_LAB_DIR/distributions/oracle-linux-8.10/OL8U10_x86_64-kvm-b287.qcow2`.
The SHA-256 matches Oracle's current template listing. Oracle publishes a
checksum but does not link a detached image signature on that page. The linked
OL8 README is stale: its contents describe build b258 while the page lists b287.
Both responses are retained; the README is not used to identify or verify the
image.

## Run on Fedora Linux

Run from the repository as root with REPART_LAB_DIR set. Use a fresh case directory for a new run. The stage --resume option continues
the existing overlay after a host-side interruption and preserves prior plan
and kernel-install attempts.

    python3 fixtures/oraclelinux8-reconstruction.py stage "$REPART_LAB_DIR/distributions/oracle-linux-8.10/ol8-rhck-01"
    python3 fixtures/oraclelinux8-reconstruction.py prepare-media "$REPART_LAB_DIR/distributions/oracle-linux-8.10/ol8-rhck-01"
    python3 fixtures/oraclelinux8-reconstruction.py reconstruct "$REPART_LAB_DIR/distributions/oracle-linux-8.10/ol8-rhck-01"

Stage records stock and RHCK kernel identities, the native kernel RPM,
enforcing SELinux, live GPT geometry, cloud-init's growpart policy, the
compiled plan, and planned EFI variables. Prepare-media builds the UEFI
maintenance image and selector, then records the allocated-space estimate.
Reconstruct performs maintenance, restores /home, checks production admission
and cleanup, and boots again with the USB recovery and donor detached. The
NoCloud seed remains attached to preserve the planned firmware device set.

## Workload and selected layout

The fixture mounts /home from a separate ext4 disk with nodev,nosuid,noexec.
It serves a file from that filesystem with httpd while SELinux is enforcing.
The page is labeled httpd_user_content_t; httpd_enable_homedirs is enabled
without disabling SELinux. A systemd service reads the page and writes a
boot-ID witness to /home. Both units are listed for production admission.

The current plan leaves the Oracle system disk, LVM root, /boot, ESP, and BIOS
Boot partition unchanged. It relocates and expands only the separate /home
partition, from start/size 2048/1048576 to 8192/1572864 sectors. This test
therefore demonstrates OL8 distribution compatibility for one selected data
filesystem; it is not a nine-filesystem root reconstruction.

## Completed run and evidence

The stock-template UEFI fixture completed successfully. The result records:

- Stock UEK7 5.15.0-320.202.8.5.el8uek.x86_64.
- Native Oracle RHCK 4.18.0-553.190.1.el8_10.x86_64, package
  kernel-core-4.18.0-553.190.1.el8_10.x86_64.
- Python 3.9.25 and vendor PyYAML.
- SELinux enforcing before planning, with the httpd home-content label intact.
- Cloud-init growpart policy auto for /; root geometry is unchanged.
- Planned BootOrder, BootCurrent, every planned EFI entry digest, and raw
  BootOrder/BootCurrent efivar hashes in efi-before-plan.json and
  efi-before-plan.txt.
- Plan SHA-256
  d3f035e17a91a6081d8c854970d85653a4a84750408d4f7d8c5873e771b753a0.
- Candidate admission passed for httpd.service and repart-ol8-worker.service.
  The web request succeeded and the worker wrote a new boot-ID witness after
  restore, both with SELinux enforcing.
- Cleanup passed. A detached production boot passed with the recovery USB and
  donor absent and the NoCloud seed retained.
- Planned BootOrder was
  0009,0000,0001,0002,0003,0004,0005,0006,0007,0008. Candidate BootOrder and
  BootCurrent matched the plan exactly. Detached BootCurrent remained 0009;
  the original production EFI entry hash matched. Boot0005, the removable USB
  option, disappeared after detach; the relative order and hashes of surviving
  planned entries were preserved. Raw BootOrder and BootCurrent efivar hashes
  are recorded for all three checkpoints.
- The final case directory allocated 2,310,316,032 bytes. The initial
  conservative case estimate was 2,439,688,192 bytes, including the 128 MiB
  reserve. The immutable backing image adds 1,580,793,856 bytes, for
  3,891,109,888 bytes of actual source-plus-case allocation.

The evidence includes the stock and RHCK boot probes, per-attempt DNF logs,
saved intermediate plan from the first staging retry, both GPT snapshots,
workload setup and production checks, plan approval hash, maintenance bundle,
EFI snapshots and raw efivar hashes, serial/QEMU logs, and final result. Earlier
fixture failures are retained as attempt logs in the same case directory.
