# Oracle Linux 9.8 reconstruction fixture

This fixture uses Oracle's official OL9.8 x86_64 KVM template as an immutable
qcow2 backing image and keeps all guest writes in a per-run sparse overlay.
The UEFI profile installs and boots Oracle's native RHCK 5.14 kernel from the
trusted `ol9_baseos_latest` DNF repository. The BIOS profile keeps the template's
stock UEK8 kernel, avoiding an unnecessary second kernel installation. Both
profiles reconstruct a separate `/home` filesystem with SELinux enforcing.

The backing image is
`$REPART_LAB_DIR/distributions/oracle-linux-9.8/OL9U8_x86_64-kvm-b293.qcow2`.
Its SHA-256 is
`b12103391327abee8090686759c0d62dac9a7af2bf0f45fdf6b0d085a0fbb52b`, matching
Oracle's current template listing. The listing links an HTTPS checksum but no
detached image signature. The image itself is kept read-only; the fixture
records writes in the case overlay.

## Run on Fedora Linux

Run from the repository as root with REPART_LAB_DIR set. Use a fresh case directory for a new run. `stage --resume` continues the
existing overlay after a host-side interruption and preserves prior plan and
kernel-install attempts. Do not resume staging after `prepare-media` has
published the recovery generation.

    python3 fixtures/oraclelinux9-reconstruction.py stage "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-01"
    python3 fixtures/oraclelinux9-reconstruction.py prepare-media "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-01"
    python3 fixtures/oraclelinux9-reconstruction.py reconstruct "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-01"

For the native BIOS profile, use a separate disposable case. Staging first
boots the vendor image directly through SeaBIOS, records its stock GRUB 2.06
and 1 MiB BIOS Boot Partition, then prepares the workload and plan under the
same stock UEK8 kernel. If the vendor BIOS path does not boot,
staging stops before modifying the boot sectors. The vendor preflight requires
the guest to report SeaBIOS through DMI and verifies that EFI runtime services
are absent; its receipt includes the exact QEMU `-bios` path and argument list.
It does not use a SeaBIOS banner from the serial log because this fixture runs
with `-display none`, where firmware output normally goes to VGA.

    python3 fixtures/oraclelinux9-reconstruction.py stage "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-bios-01" --firmware bios
    python3 fixtures/oraclelinux9-reconstruction.py prepare-media "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-bios-01"
    python3 fixtures/oraclelinux9-reconstruction.py reconstruct "$REPART_LAB_DIR/distributions/oracle-linux-9.8/ol9-rhck-bios-01"

Stage records the stock and selected production-kernel identities, the native
kernel RPM, enforcing SELinux, GPT geometry, cloud-init's growpart policy, and
the compiled plan. `prepare-media` builds the maintenance base from Oracle's
installed selected kernel and userspace. In BIOS mode, it also builds the
selector with Oracle's stock GRUB tools in the guest. `stage` writes and prints
`bios-capacity-preflight.json` with the original GRUB core extents and space
available in the approved reserve. Before publishing activation,
`prepare-media` writes and prints `bios-capacity.json` with the selector size
and remaining free bytes. Reconstruction restores `/home`, checks production
admission, and boots again with the recovery USB and donor detached. The
NoCloud seed remains attached so the planned firmware device set stays stable.

The BIOS qualification adds one ordinary production reboot before cleanup.
It requires the durable transaction phase to be `complete`, verifies the
one-shot GRUB trial state remains consumed, rechecks the restored workload,
and confirms the original GRUB core extents are unchanged. This is an extra
fixture check; the product's normal successful transaction still uses its
planned maintenance and production boots.

## Workload and selected layout

The separate `/home` disk uses ext4 with `nodev,nosuid,noexec`. The fixture
serves a file from `/home` with `httpd` while SELinux is enforcing. The content
is labeled `httpd_user_content_t`. A systemd worker reads the same content and
writes persistent state to `/home`; both units are included in production
admission checks.

The plan keeps the Oracle system disk, LVM root, `/boot`, ESP, and BIOS Boot
partition unchanged. It relocates and expands the separate `/home` partition
from start/size `2048/1048576` to `8192/1572864` sectors. This is successful
OL9 reconstruction evidence for one selected data filesystem, not a
nine-filesystem reconstruction of the system disk.

## Completed run and evidence

The stock-template UEFI fixture completed successfully.
The final `result.json` reports `pass`. Transaction ID is
`7be9078871b644c993599f6eae01f9e6`; plan SHA-256 is
`81b6732df4894a618eb6d919a6fc113aaeb25a0f0709d9e5ecd47efc0e151024`. The run
records:

- Stock UEK8 `6.12.0-204.92.4.2.el9uek.x86_64` and native RHCK
  `5.14.0-741.27.1.el9_9.x86_64`, package
  `kernel-core-5.14.0-741.27.1.el9_9.x86_64` from Oracle's
  `ol9_baseos_latest` repository. The image is OL9.8, while this current RHCK
  RPM carries the `el9_9` release tag; the package stream is therefore newer
  than the template's userland point release.
- Oracle system Python with the vendor PyYAML package.
- SELinux enforcing before planning, at production candidate admission, and on
  the detached production boot. `auditd` remained active. This case does not
  qualify FIPS mode, Secure Boot, or AppArmor enforcement.
- Cloud-init growpart policy `auto` for `/`; root geometry was unchanged.
- Candidate admission passed for `httpd.service` and
  `repart-ol9-worker.service`. The HTTP request returned the reconstructed
  `/home` file with its SELinux label intact, and the worker wrote a new
  boot-ID witness after restore.
- Cleanup passed. The detached production boot passed with the recovery USB
  and donor removed while the NoCloud seed remained attached. The original
  production EFI option digest matched at candidate and detached checkpoints;
  BootCurrent remained `0009`. Detached BootOrder removed the USB-only
  `Boot0005` entry while preserving the relative order and hashes of surviving
  planned entries.
- `sfdisk --verify` reported no errors for the system and `/home` GPTs.
- The final case allocation was `3152654336` bytes. Before reconstruction the
  measured allocation was `3144400896` bytes; the conservative upper estimate
  including backup and restore reserve was `3278749696` bytes. The immutable
  source image adds `815333376` bytes, keeping the conservative combined
  source-plus-case estimate below 4 GiB.

The case retains stock and RHCK boot probes, the Oracle DNF transaction log,
the compiled plan and approval hash, both GPT snapshots, workload setup and
admission checks, recovery bundle, EFI snapshots and raw efivar evidence,
serial/QEMU logs, and `result.json`. The first `prepare-media` attempt stopped
at an OL8-derived 3 GiB fixture cap after the allocation estimate exceeded
that cap; no reconstruction had started. The OL9 fixture cap was raised to
4 GiB based on its measured 3.05 GiB conservative case estimate, and
`prepare-media` then completed. The retained case logs preserve both attempts.
