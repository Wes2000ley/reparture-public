<h1 align="center">Reparture</h1>

<p align="center"><strong>Offline storage reconstruction for Linux</strong></p>

<p align="center">
  <a href="#build-and-check">Build and check</a> ·
  <a href="#plan-an-operation">Operator guide</a> ·
  <a href="EVIDENCE.md">Validation results</a> ·
  <a href="LICENSE">GPL-2.0-only</a>
</p>

![Example disk layout showing /home move and grow while EFI and root stay in place](docs/disk-layout.svg)

Reparture changes the layout of an existing x86-64 Linux installation during a maintenance window. It backs up selected filesystems to separate donor storage, verifies the backup by reading it back, and restores the filesystems into the approved layout.

## How it works

1. **Plan on the running host.** Inventory the disks and filesystems, review the proposed geometry, and approve the prepared recovery generation by its digest.
2. **Reboot into maintenance.** A stock distribution kernel and userspace handle backup, readback, reconstruction, and verified restore while production is offline. A durable boot journal records checkpoints.
3. **Reboot into the restored system.** The existing production boot chain resumes. The recovery selector stays available until the restored installation passes admission checks.

Reparture supports logical restore for ext4, XFS, and FAT, plus byte-for-byte relocation for eligible data partitions. Donor storage can be local or attached over NFS, SMB, SFTP, or S3. The [data and boot contracts](#data-and-boot-contracts) explain the prerequisites for each option.

## Build and check

Run a quick source check from the checkout on Linux with Python 3 and PyYAML.

```bash
python3 -B -m unittest -q test_partition_table test_restore_integrity
```

Build the RPM, DEB, and source packages on an x86-64 Linux host with the required tools installed. [Native packaging requirements](packaging/README.md)

```bash
package_out=$(mktemp -d)
bash packaging/build-package.sh all "$package_out"
```

## Validation

| Guest profile | What passed |
| --- | --- |
| **Amazon Linux 2023** | Rebuilt and restored 15 ext4 filesystems. PostgreSQL and Docker volume checks, donor readback, and detached production boot passed. |
| **Oracle Linux 9.8** | Replayed a protected EFI System Partition move after a simulated interruption. Recovery recreated the missing EFI entry and verified it before publishing the final GPT. |

Both runs used QEMU/OVMF and Reparture `0.1.11-5`. The archived `0.1.11-6` packages matched the tested runtime payloads. The [validation record](EVIDENCE.md) includes package checksums, selected guest receipts, and fresh source and build checks.

<details>
<summary>Distribution coverage and prerequisites</summary>


| Distribution profile | Native lab evidence | Current release boundary |
| --- | --- | --- |
| Amazon Linux 2023 | Exact `.19` / `0.1.11-5` run rebuilt 15 aged ext4 filesystems on stock kernel `6.1.190-237.446.amzn2023.x86_64`. It restored all 15, admitted production, acknowledged PostgreSQL row 513, and verified 959 files/20,367 blocks with zero checksum failures. Docker named-volume, auditd/rule, cron, SELinux and mount checks passed, as did the ordinary reboot, donor readback, cleanup and detached boot. | This run used a local donor and injected no power cuts. `production_fips` was false; it does not qualify FIPS operation or AWS services. Disposable media was retired after holder and backing checks. |
| Red Hat Enterprise Linux 8.10, 9 and 10 | No native end-to-end RHEL guest run. | No RHEL release is qualified. Genuine images, subscriptions and repository access are required. |
| Oracle Linux 8.10 | Exact `.18` / `0.1.11-4` run completed ext4 `/home` reconstruction on UEK `5.15.0-320.202.8.5.el8uek`, systemd 239, with SELinux enforcing. It passed admission, the ordinary reboot, donor readback, cleanup and detached boot. | This is predecessor-generation evidence, not an exact `.19` package run. |
| Oracle Linux 9.8 | Exact `.19` / `0.1.11-5` run on UEK `6.12.0-204.92.4.2.el9uek` passed protected ESP reconstruction after the test deleted final EFI entry `Boot000C`. Firmware booted helper `Boot000B`, Reparture recreated and proved `Boot000C`, then published final GPT and reclaimed the helper. Admission, ordinary reboot, donor verification, cleanup and detached boot passed with SELinux enforcing. | This qualifies the tested QEMU/OVMF profile. It does not qualify physical firmware or storage power-loss behavior. Oracle Linux 10 remains unqualified. |
| AlmaLinux and Rocky Linux 8, 9 and 10 | Earlier-generation AlmaLinux 9.9 XFS-root and Rocky Linux 9.9 XFS `/boot` reconstruction evidence is retained. | No exact `.19` guest run. Versions 8 and 10 remain unqualified; do not infer support from predecessor results. |
| Ubuntu Server 22.04 and newer supported LTS releases | Earlier-generation Jammy ext4 `/home` reconstruction preserved the recorded AppArmor profile modes. | No exact `.19` guest run. Later LTS releases are unqualified. |
| Debian 12 and newer stable releases | Earlier-generation Debian 12 ext4 `/home` reconstruction evidence with AppArmor enforcing is retained. | No exact `.19` guest run. Newer stable releases are unqualified. |
| Supported Fedora releases | Exact `.18` / `0.1.11-4` Fedora 45 stock udev preflight passed; an injected RPM-owned unqualified direct `RUN` action was refused before fence installation or transaction files were created. | This was an admission probe, not a full reconstruction, and used the predecessor package. Other Fedora releases and physical firmware remain unqualified. |
| Amazon Linux 2 | Historical lab evidence is retained. | Unsupported legacy distribution. It is outside first-release qualification. |

The `.19` AL2023 result is not a FIPS run. A separate earlier FIPS qualification remains historical and does not qualify `.19`; standard maintenance is not represented as FIPS-compliant. On systemd v244 and newer, type-wide service and scope gates cover transient and generated units. Older systemd uses a pinned installed-service inventory and verified dependencies; it does not gate arbitrary new transient unit names. Both paths reject unqualified direct udev actions before activation and verify the effective rule, package, executable identity and dynamic inputs for qualified actions. This admission boundary is not a universal execution sandbox: kernel, root-managed initramfs, vendor rules/hwdb and other privileged inputs remain trusted, and the guarantee is not that the operating system performs no diagnostic writes.

EC2/EBS/GovCloud, AWS IAM/IMDSv2/KMS, physical firmware and storage durability, and formal maintenance FIPS qualification require separate testing. See [release qualification and operating prerequisites](RELEASE-BLOCKERS.md).

</details>

## Plan an operation

UEFI inventory and firmware boot-entry changes require `efibootmgr` on the production host. The RPM and DEB list it as a weak recommendation. If package installation is configured to omit weak recommendations, install the distribution's `efibootmgr` package before inventory, planning, or applying a UEFI operation. BIOS-only operations do not require it.

Install the native `reparture` package on the production host. Where package signatures are required, use a package signed by a key the host already trusts or that the deployment authorizes. The launcher selects the distribution's supported Python runtime. RHEL 8.10 uses the native Python 3.12 AppStream, and other supported distributions use their native Python 3 package. The image builder uses a compatible installed stock kernel or retrieves its matching kernel and modules from the distribution's configured native repositories.

Planning uses util-linux and the native filesystem utilities. Install dosfstools for the read-only FAT boot-sector inventory. Keep a persistent platform console transcript from activation through production admission so that logs also survive rebuilding the machine's own log filesystems. Use a serial console collector, a hypervisor console log, or the platform's equivalent. The maintenance console emits the transaction, plan digest, verified throughput and journal sequence. Times describe completed work. An ETA depends on donor availability and the files still to restore.

```bash
sudo reparture inventory
sudo reparture inventory --json
sudo reparture plan recipe.yaml
reparture show-plan recipe.plan.json
sudo reparture plan recipe.yaml plan.json
reparture show-plan plan.json
```

`reparture plan recipe.yaml` writes `recipe.plan.json` beside the recipe and refuses to overwrite an existing file. Pass an output path to select another location.

Inspect the geometry and SHA-256 printed by `plan`. `reparture bootstrap classify-plan` prints the same canonical plan identity before the image build; it classifies the plan but does not authorize installation. The plan binds each target to its stable Linux device identity and recorded partition table, and includes the firmware's hardware UUID when one is available. Admission and donor checks in maintenance can still refuse an approved geometry before reconstruction begins.

```yaml
version: 1
target: /dev/disk/by-id/virtio-repart-target
partitions:
  - number: 2
    size: 256 MiB
    filesystem: ext4
    mountpoint: /boot
  - number: 3
    start: auto
    size: 1268 MiB
boot:
  mode: uefi
  esp: 1
recovery:
  source: local
  uuid: 7E10-22AA
donor:
  type: local
  uuid: 2e604258-138c-4b43-9f2d-98f7d7ffe233
production:
  units:
    - postgresql.service
    - application.service
    - batch.timer
```

- Specify starts and sizes in logical sectors or integer binary units such as `256 MiB`. An omitted value retains the observed value. `start: auto` places the listed partition in the first available 1 MiB-aligned extent. Automatic placements follow YAML order after reserving fixed and unlisted partitions. The compiled plan shows its exact sector geometry for approval.
- The planner records the logical and physical sector sizes for each selected disk and reports its 512n, 512e, or 4Kn profile. Activation and replay verify the approved profile. Partition geometry uses the actual logical sector size. BIOS activation still requires the platform's qualified 512-byte atomic-write contract.
- Optional `filesystem` and `mountpoint` fields verify that discovery matches the intended source. Recovery preserves the existing mount tree and restores parent filesystems before nested ones. Each backup reads its underlying filesystem directly, including data normally hidden by child mounts.
- Before approving a plan, the planner verifies that every selected non-root mountpoint will be recreated at production boot by one matching automatic `/etc/fstab` entry or persistent native systemd `.mount` unit. It checks the source device identity and filesystem type; `auto` is accepted only with the exact source, while `noauto`, duplicate entries and unknown custom mount mechanisms are refused. Enabled units and persistent `static` units are accepted because production admission explicitly requires every planned mountpoint. A local FAT recovery image mounted only for staging is shown as staging-only and omitted from the production mount tree only when it has no persistent mount configuration and the recipe does not explicitly request its mountpoint. Add a matching fstab entry or enabled unit to keep that mountpoint in production.
- Set `preserve_inode_identity: true` on a directly mounted XFS or ext4 data partition when signatures or policy depend on inode identity. Specify a different start and keep the original byte size. The verified raw archive uses the full partition size on the donor and preserves the filesystem UUID, inode numbers and generations, and on-disk metadata.
- `additional_disks` accepts a list of mappings containing `target` and `partitions`. Use distinct stable whole-disk paths. The coordinator captures all selected filesystems before writing any selected disk.
- An `lvm` mapping takes `pvs`, a list of stable partition paths for every selected VG member, and `sizes`, a mapping of LV UUID to exact target bytes. The PV partitions must remain unchanged. The supported LVs are plain linear XFS and ext4. Inspect the exact extent requirements in the compiled plan. `reparture lvm inspect` and `reparture lvm plan` are diagnostic and planning commands. Standalone `reparture lvm apply` is refused. Use `reparture apply` with the complete approved recipe or `reparture resume PLAN` in maintenance so resizing runs under the verified transaction.
- UEFI mode is detected from the running firmware when `boot.mode` is omitted. If `boot.esp` is omitted, the planner uses the current EFI option or a single standard ESP mounted at `/boot/efi` or `/efi`. Set `boot.esp` explicitly if discovery is ambiguous or neither source identifies it. With the original ESP as selector, changing that ESP or a selected GPT partition containing the local FAT recovery image triggers a temporary ESP on the primary disk. The planner first looks for a verified empty common extent. It can borrow space from a selected primary XFS or ext4 partition after verifying that partition's sealed donor archive. The helper normally needs 32 MiB. Moving the recovery image increases the workspace based on the source capacity and the 256 MiB image budget. The original path stays active until the helper and its image are durable. Maintenance verifies the restored image on its own GPT member before reclaiming the helper. Layouts without safe workspace or a GPT slot need independently surviving boot and image storage.
- For BIOS, set `boot.write_qualification` to an installed qualification profile ID. The root-owned public key at `/etc/repart/bios-qualification-ca.pem` verifies that profile's detached signature. Platform profiles bind the observed disk, controller, firmware and 512-byte power-loss write contract. On QEMU/KVM, a BIOS emulator profile can also bind a direct virtio-pci block disk when sysfs omits its model or firmware: the signed identity includes its stable udev serial, virtio type, PCI address, device IDs and revision. If sysfs omits the hypervisor type, the native maintenance image stages the target distribution's `systemd-detect-virt` only for BIOS emulator profiles and requires its `--vm` result to be `kvm`. Generate the observed fingerprint with `reparture bios-platform observe /dev/disk/by-id/TARGET`, then have the platform owner qualify and sign its canonical profile under `/etc/repart/bios-qualifications/ID.json` and `ID.sig`. The planner and activation recheck the profile and hardware. A profile with `scope: emulator` qualifies only the matching disposable QEMU platform. Emulator profiles automatically locate protected workspace after preserving observed GRUB blocklists, Reed–Solomon ranges and other nonzero occupied sectors. For HTTPS recovery, they may select a second disjoint free extent for iPXE when the boot partition provides one. This scan cannot identify reservations invisible to the disk contents. A zero-filled range alone does not prove that a physical platform has no firmware, vendor or prior-installer reservation.
- Physical BIOS plans require explicit `boot.reserve_start` and `boot.reserve_size` sector values plus a signed device and write qualification. The approved range must contain the complete selector and journal. For HTTPS recovery, it must also fit the entire iPXE loader and GRUB core together. The installer does not automatically split a physical-platform loader into a second range. The platform owner must establish that the whole explicit range is safe before approving the operation. MBR embedding also requires `mbr_embedding_owned: true` after bootloader ownership is established. If the qualified range is too small, planning or image construction refuses before activation.
- Use `recovery.source: https` with `url` for the authenticated iPXE profile. Planning selects the PCI driver for a single eligible Ethernet adapter. Use `network.mac` to select among several adapters, or set `recovery.driver` for a qualified explicit iPXE target. `donor` chooses where the maintenance OS keeps the backup.
- Remote donors use DHCP by default. `network.mac` chooses the maintenance NIC by MAC address. Adding `network.address` in IPv4/CIDR form selects static addressing, with optional on-subnet `gateway` and IPv4 `dns` list. Independent iPXE acquisition in this profile requires DHCP.
- Set `maintenance.archive_compression: zstd` for streaming compression of logical XFS and ext4 archives. The plan and sealed manifest bind the encoding, and donor verification hashes the compressed bytes. XFS and ext4 destination estimates count allocated data blocks per inode, including shared blocks that separate reflink files may each need after restore. This remains an estimate; neither the metadata allowance nor formatter dry-run proves that an archive will fit. FAT and byte-exact archives keep their existing encoding.
- List the services and timers to stop cleanly before rebooting into maintenance. Include database, container and scheduled workloads whose data crosses filesystem boundaries. The installer inventories installed system services and gates their activation, including services outside the declared list. On systemd v244 and newer, type-wide service and scope drop-ins also gate transient and newly generated units. Older systemd releases use the pinned installed-unit inventory and do not cover arbitrary new transient unit names. The restricted default systemd target allows the validated filesystem, device and security infrastructure needed for admission. Active auditd, fapolicyd and USBGuard services continue under their original policy.
- Before installing a recovery path, Reparture checks the effective host udev rules in `/etc/udev/rules.d`, `/run/udev/rules.d`, `/usr/local/lib/udev/rules.d`, `/usr/lib/udev/rules.d`, and `/lib/udev/rules.d`. It refuses external `RUN`, `PROGRAM`, or `IMPORT{program}` commands in administrator-managed rules and reports the rule path, line and directive. Use a `SYSTEMD_WANTS` service to put that work behind admission. On systemd v244 and newer, administrator-managed requests must use service or scope names with static text or device-major/minor substitutions. Other unit types and unresolved requests fail preflight. On older releases, requests must resolve to a fenced service or installed template. Supported legacy expansions include kernel device major and minor numbers and the two stock systemd v239 backlight rules when their vendor template is fenced. The stock Oracle Linux 8 LVM pvscan request is permitted only after verifying its vendor rule and early-storage service. Built-in udev actions remain allowed. The transaction records a digest of the effective rules, including native package rules. Package-provided rules and early initramfs udev policy remain trusted inputs. Custom initramfs hooks, arbitrary privileged callers, and block or character device effects require separate qualification.
- For the stock systemd v239 rules, Reparture also checks the passive Bluetooth, smartcard, sound, and printer targets, the rfkill socket, and the FUSE and configfs kernel mounts. These exceptions require the vendor unit, its expected effective dependencies, and a fenced rfkill service. The plan's admission check binds the effective stock graph. Unexpected drop-ins, failure-triggered units, and additional dependencies cause preflight refusal.
- Inventory reports the graph driver, data root, named volumes and container mounts from the local Docker socket. Confirm which external volume and bind-mount locations the application needs. Include its runtime service and timers in production fencing.
- The security inventory reports active Linux security modules, lockdown, readable IMA policy, EVM state, TPM presence, audit status, and the AppArmor, fapolicyd and USBGuard services. Admission records and checks the selected filesystems' effective read-only, nosuid, nodev and noexec mount flags.

FAT, ext4, and XFS retain their source family and identifiers. LUKS1/2 data partitions can move to a different start at the same byte size. A single-device Btrfs root may remain in place while other supported filesystems are reconstructed. The planner rejects overlapping partitions, duplicate selected disk and filesystem IDs, and incompatible storage stacks. Before it commits destructive intent, maintenance formats an exact-size loop image, sparse when the selected scratch filesystem supports sparse files, and restores the sealed archive through the normal verification path. Only that complete rehearsal qualifies the destination fit; the planner's metadata and allocated-data figures remain estimates.

## Build and activate recovery

The normal administrative path is `reparture apply recipe.yaml`. Its first run builds a native maintenance image, stages the selected BIOS or UEFI boot adapter, publishes the immutable activation and prints its SHA-256 approval. Review the generated plan at `/var/lib/repart/prepared/<recipe-sha256>/plan.json` and the geometry before approving it. The preparation step does not arm the recovery boot path.

Before invoking `apply`, quiesce all package-manager transactions and unattended operating-system updates. Keep them stopped from the start of `apply` through candidate admission; resume updates only after `reparture status` reports the generation `complete`. Reparture does not stop every unlisted updater service. A privileged package update can change a vendor systemd unit after maintenance checks it, invalidating the admission evidence. A concurrent update is outside the supported operating procedure.

For UEFI, preparation uses the distribution's executable `ukify` from the trusted system PATH or `/usr/lib/systemd/ukify`, and its native EFI stub. Pass `--ukify PATH` or `--efi-stub PATH` to `prepare` or `apply` when either is installed elsewhere. The lower-level `make-image bundle` command accepts the `--ukify` option. Missing UKI tooling is reported before the native image build or activation publication.

Pass the printed digest to install the exact generation. Rebooting is opt-in.

```bash
sudo reparture apply recipe.yaml --approve ACTIVATION_SHA256 --reboot
```

Without `--reboot`, installation completes and the host stays in production until the operator reboots it. Use `--prepared-dir DIR` to prepare the same recipe as a new transaction in another directory. `reparture prepare recipe.yaml NEW_DIRECTORY` runs the build and publication stage without arming the boot path.

For HTTPS recovery, supply the iPXE source and payload trust/signing files when first running `apply`. Reparture prints the exact follow-up approval command, stable remote object URLs, local activation files, expected lengths and SHA-256 values. Before an approved install, it fetches each object over HTTPS with redirects disabled and verifies it against the activation. Missing or changed objects leave the transaction unarmed. Private keys and certificate or trust bundle bytes are never retained. The receipt stores hashes and paths to public certificate and trust files so the approval command can reuse them while they remain available.

The high-level `status`, `resume` and `cleanup` commands resolve the pinned maintenance plan or the sole installed plan under `/var/lib/repart/prepared`. Pass the plan path when using a custom preparation directory, a low-level install or multiple transactions. `cleanup` always requires `--confirm-healthy`.

When a manual `resume` schedules a protected EFI proof boot, it prints the pending reboot and returns exit status 75. Reboot into maintenance to continue with the recorded proof. The maintenance init process handles this reboot automatically during normal operation.

```bash
sudo reparture status
sudo reparture resume
sudo reparture cleanup --confirm-healthy
```

The lower-level build and install commands remain available for diagnostics and deployments that need an explicit staging workflow.

The native package supplies the required planning, filesystem, initramfs, kernel-module and udev tools. Exact restore-capacity rehearsal also needs `losetup`, `/dev/loop-control`, and kernel loop-device support. The native builder acquires the donor client selected by the plan from the distribution's configured repositories. Install `rclone` or a supported `boto3` package on production when you need to release an SFTP or S3 donor there. The UEFI builder uses GCC, GNU binutils, GNU-EFI and the distribution's standard `ukify` executable. Secure Boot also requires OpenSSL, the signing tools and a directly enrolled certificate in the target's allowed signature database. The BIOS builder requires GRUB tools qualified for the target boot path.

If production policy prevents executing extracted native packages during image construction, build the native base on an authorized compatible builder. Use `reparture build-native PLAN BASE` on a builder with matching target devices, or use its `--sysroot`, `--running-release`, and `--driver` options with a complete native sysroot and the target's observed hardware. The builder must use the same distribution version, stock kernel release, and Reparture runtime as the target. Obtain the base's `image.json` SHA-256 through the trusted build record and pass it independently of the files being transferred.

```bash
reparture apply recipe.yaml --native-base-dir /trusted/recovery-base \
  --native-base-image-sha256 APPROVED_IMAGE_JSON_SHA256
```

Preparation checks the base's distribution, kernel, crypto profile, runtime and required modules and tools. It copies the authenticated bytes into private staging before constructing the transaction-specific activation. The resulting activation still needs the normal explicit approval. Production policy stays in force throughout preparation.

Build into a new, empty staging directory on the recovery builder. Native image staging executes the copied native tools to check their compatibility. When the output filesystem is `noexec`, the builder selects private scratch on a writable executable filesystem and publishes atomically on the selected output filesystem. The installer verifies activation files in private `/run` scratch by default. Set `TMPDIR` to a writable directory with enough free space to use a different activation scratch location. Leave space on the production root for persistent disk claims and the admission unit data.

Before reconstruction, rehearsal uses free space on a physically separate writable donor when available, otherwise on a backed-up selected source filesystem or `/run` tmpfs. If the selected donor is a mounted NFS/CIFS filesystem, it can also hold the rehearsal image when its measured free space permits. S3 and SFTP plans can select a separate NFSv4.2/TCP export as `capacity_scratch`:

```yaml
capacity_scratch:
  server: scratch.example.net
  export: /exports/reparture-scratch
```

The NFS scratch export must be separate from an NFS backup donor and allow the maintenance identity to create private files, write, flush, reopen, and remove them. This option supplies rehearsal scratch only. It does not qualify the S3 or SFTP backup transport. The NFS path uses `sec=sys`, so scratch contents travel without encryption or cryptographic server authentication. The administrator must explicitly select a network appropriate for the production data. FIPS maintenance refuses this scratch transport. The tool measures the exact image's allocation after truncation and formatting, then requires the sealed archive to restore and verify successfully before destruction. Sparse backing needs free space for the measured restore lower bound. The NFS export therefore does not need to hold the full logical destination image when that image remains sparse. Dense backing must provide space for its actual image allocation. FAT requires the complete image file and has a 4 GiB per-file limit. Without this setting, S3/SFTP plans can still stop safely before destruction if neither the source nor `/run` has enough scratch space for the exact restore.

```bash
sudo reparture bootstrap classify-plan plan.json
sudo reparture build-native plan.json base
sudo reparture make-image bundle base plan.json staging /usr/lib/systemd/boot/efi/linuxx64.efi.stub
```

For Secure Boot, pass the authorized kernel-image signing key and certificate after the stub argument. Reparture preserves an already-signed stock kernel; it signs an unsigned kernel in private scratch, embeds those exact bytes, verifies the UKI kernel/initrd/command-line sections, and signs the completed UKI with the supplied certificate. Use `--ukify PATH` when the executable is outside the trusted system PATH and `/usr/lib/systemd/ukify`. BIOS loads the same kernel and transaction initramfs directly. Omit the stub argument for a BIOS-only bundle.

For a local BIOS source, `reparture make-image bundle` also builds `bios-selector.bin` and `bios-selector.json`. For HTTPS on BIOS, `reparture build-net` builds those after iPXE. Run these steps where the selected target disk and production GRUB config are available, and keep both selector files in staging before publishing. The selector records the UUID, filesystem type, and transaction-specific path of a 1 KiB GRUB environment file on the production GRUB filesystem. New BIOS candidate handoffs use a fully allocated file on ext4 or XFS, then reload it to confirm the `consumed` value before chainloading the exact approved original MBR sector and distribution GRUB core. The build and install steps verify that the recorded filesystem and path still match the live production GRUB config before any destructive operation. BIOS activation still requires the signed platform qualification for the first-stage MBR pointer write. The builder uses a single extent when the compact core, loader and state fit. If necessary it uses the separately approved iPXE extent and records that placement in the build manifest. Version 1 activation manifests remain readable for active transaction recovery and retain their legacy raw-sector marker; a GRUB build that rejects raw `save_env` writes stays in maintenance instead of falling through to production.

The base build writes `vmlinuz`, `base.img`, `image.json` and `SHA256SUMS`. The manifest lists the stock kernel and tool versions, module inputs, code digests and artifact hashes. Preserve the files together. The source distribution needs only this directory. To package a versioned source snapshot on Linux, run from the directory that contains `Reparture`.

```bash
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  --mode=u+rw,go+r,go-w --exclude=.git --exclude=__pycache__ -cf - Reparture |
  gzip -n > reparture-source.tar.gz
sha256sum reparture-source.tar.gz
```

For HTTPS, build iPXE from the plan's selected driver and URL before publishing the generation. Its embedded certificates authenticate the TLS endpoint and payload. The build records a deterministic snapshot and digest manifest for the exact copied iPXE source tree, including dirty and untracked files.

```bash
reparture build-net --source /path/to/ipxe --plan plan.json --bundle staging \
  --ca site-ca.crt --sign-cert payload-signer.crt --sign-key payload-signer.key
```

For UEFI, build the independent selector once the local UKI or network loader has its final bytes.

```bash
reparture bootstrap build-uefi plan.json --images staging
```

For Secure Boot, add `--sign-key DB.key --sign-cert DB.crt` to `reparture bootstrap build-uefi`. Add `--efi-key DB.key --efi-cert DB.crt` to `reparture build-net` when signing iPXE itself. These steps run on the build host. Keep private keys off all target and downloadable media.

After every required selector, UKI and iPXE artifact is built, publish the complete directory as a new immutable generation:

```bash
reparture bootstrap publish-activation plan.json \
  --images staging --output generations/TRANSACTION
```

The command verifies the complete file set, including names, sizes, SHA-256 values, the native base-image manifest and its kernel, package, userspace, module and source receipts. It writes an activation manifest and atomically publishes the generation directory. The printed **activation SHA-256** is the single install approval value. The plan SHA remains only the pre-build identity used by maintenance boot.

For local recovery, `reparture apply` verifies the full activation on the prepared filesystem, then stages only the boot files at `/repart/<transaction>` on the plan-approved FAT volume. It reuses a mounted source with its current mount options or mounts an unmounted FAT source for the install, and refuses an occupied path unless its files match the approved activation. The recovery UUID must identify an unchanged partition or the plan's UEFI image-handoff partition. Low-level `bootstrap install` still accepts a complete activation at the FAT path, or `--local-source-images` can name that FAT transaction directory while `--images` remains the complete approved activation. For HTTPS recovery, publish the generation's loader and maintenance image plus their CMS signatures to the approved endpoint, and keep that endpoint reachable after the production filesystems are removed.

```bash
sudo reparture bootstrap install plan.json \
  --images /mount/recovery/generations/TRANSACTION \
  --approve ACTIVATION_SHA256 --reboot
```

Installation rejects a plan digest as approval. It verifies the published activation digest, exact directory contents, plan identity and artifact manifests before claiming a disk or changing persistent boot state, then uses a private snapshot of the verified installation files. BIOS planning discovers and records the production GRUB filesystem so the native maintenance base includes the filesystem module needed for the final one-shot handoff. If discovery is ambiguous, pass `--production-partition N` and the filesystem-relative `--production-config /grub2/grub.cfg` to `reparture plan`; later bootstrap overrides must match that plan-bound identity. The BIOS installer verifies the existing first stage, production core and trial filesystem against the approved plan. On a Secure Boot host, add `--sign-cert DB.crt` at installation to verify the artifacts against the enrolled certificate. The EFI installer enforces a 2 MiB package and state budget, checks the actual space needed for any pending files, and reuses matching files after interrupted staging. The installer reads back boot assets before changing the persistent boot selection. It fences the configured production workload before requesting a clean reboot.

If the plan explicitly stops `sshd.service`, include `--reboot` in the same approved invocation or use the platform console to request the reboot. The SSH listener stops during installation, before a second remote command can connect.

## Follow and finish

```bash
sudo reparture status
sudo reparture status plan.json --human
sudo reparture bootstrap finish plan.json
sudo reparture cleanup --confirm-healthy
```

Discovered system services and declared workloads use the systemd admission unit instead of a manual `finish`. The unit checks the running target identities and mounts, commits the generation, and writes the durable admission marker. It then removes the transaction's service dependencies before restoring and starting the original systemd target. Verify application health and backup retention before running cleanup. Cleanup removes the transaction boot selector and the exact local recovery files recorded by the matching high-level preparation receipt. If the approved FAT media is detached or its owner marker or files differ, boot cleanup still completes and records local image cleanup as pending; reattach or repair the media, then rerun `reparture cleanup PLAN --confirm-healthy`. It leaves `/repart`, other transaction directories, and the donor generation untouched.

If installation stops during production boot graph validation, inspect `reparture status PLAN` and confirm original production is healthy. Cancel a still-unactivated `scheduled` installation with `reparture cleanup PLAN --confirm-healthy`. Cleanup requires both initial journal copies, the original partition tables and the original systemd default target. On BIOS it verifies the original boot sector and GRUB core. On UEFI it verifies the original BootOrder and BootCurrent, the original load options, and the absence of BootNext. It then removes the transaction's staged boot files or sectors and releases the disk claims. Prepare a new transaction after cancellation.

Production admission checks that SELinux is in its original mode and that the loaded Boolean values match the approved plan. Persist the intended Boolean settings before planning so the same policy loads on the next boot. Existing policy, labels and audit files are covered by the selected filesystem archives. Include any separate audit filesystem in the plan if its geometry will change. Admission compares the approved kernel audit settings and loaded rule list and waits for previously active auditd, fapolicyd and USBGuard units. The plan also binds IMA and EVM kernel boot options, the live IMA policy where the kernel exposes readable rules, and the live EVM flags where available. Persist runtime-only rules in the normal boot policy before compiling the plan. The tool stops before destruction if it finds IMA or EVM file attributes that require a qualified signing or relabeling workflow.

When production has FIPS enabled, specify `maintenance.crypto_policy` in the recipe. Use `standard` where the organization authorizes the independent standard maintenance environment and donor transfer. The plan still binds the production kernel's FIPS state and the production FIPS policy files. Production admission requires that state and configuration after restoration.

Use `crypto_policy: fips` and `approved_fips_base: <SHA-256 of image.json>` when the organization requires a separately qualified maintenance runtime. `reparture build-native plan.json base` uses the target distribution's configured native packages and requires the selected stock kernel to have `CONFIG_CRYPTO_FIPS=y`; it also includes that distribution's FIPS OpenSSL provider and configuration. Bundle generation verifies the approved base. Maintenance boots with `fips=1` and checks the kernel setting and an OpenSSL FIPS-provider SHA-256 operation before opening the donor. This profile uses an authenticated local image and a local or USB donor. Approval of the exact module versions and operating environment belongs to the organization's qualification process.

When a plan leaves space into which standard cloud-init `growpart` can expand a directly partitioned root, maintenance adds `/etc/growroot-disabled` to the restored root before booting production. The approval output lists this persistent change. The admission service then checks the approved layout after cloud-init's network stage. A custom active `growpart` device list or policy that ignores the guard requires resolution before planning.

The default retention policy is `retain`. A plan that declares `retention: release-after-health-check` also allows `reparture bootstrap release-donor plan.json --confirm-healthy` after verified production cleanup. Release removes the owned transaction namespace. Production needs access to the donor, independent credential media, and the selected storage client. For example, releasing an SMB donor requires kernel CIFS support and `mount.cifs` on the production host. S3 release requires `boto3` in the Python environment running the command.

| Durable phase | Expected action |
| --- | --- |
| `scheduled` | Enter maintenance and qualify the target. A failure can return to verified original production. |
| `backed-up` | The sealed donor generation is available. Destruction requires a fresh readback and durable rebuilding state. |
| `rebuilding` | Keep booting maintenance. Reconcile interrupted partition-table writes and rebuild only volumes whose restoration has no durable checkpoint. |
| `restored` | Every selected disk and filesystem passed readback. Prepare the one-time production attempt. |
| `candidate` | Production is staged for one boot. A subsequent recovery boot holds the rebuilt generation and can report a failed candidate. |
| `complete` | The new generation is authoritative and may accept writes. Complete eligible cleanup. |
| `aborted` | Original production passed the pre-destruction fallback check. Preserve any useful backup material for review. |

### Retry a consumed EFI proof boot

If maintenance reports `EFI proof BootNext=BootNNNN was consumed without BootCurrent proof`, Reparture deliberately holds on the helper recovery path. Do not edit the transaction journal or remove the helper.

From a trusted maintenance console, inspect `reparture status PLAN` and `efibootmgr -v`. Continue only when the same transaction is still in `rebuilding`, `BootCurrent` names the helper entry, `BootNext` is absent, and `BootOrder` contains only the helper as its fallback. Verify the named final entry's complete LoadOption against the transaction records: EFI attributes, partition number and GUID, start and size from the approved final GPT, and loader path `\EFI\repart\repart.efi`. Confirm the selector files match the approved activation hashes. If any value differs or cannot be verified, stop and preserve the helper and donor.

For one explicit retry, set only the one-shot target and read it back before rebooting:

```bash
sudo efibootmgr --bootnext NNNN
sudo efibootmgr -v
sudo systemctl reboot
```

Replace `NNNN` with the four-digit final EFI entry from the error message. Before reboot, confirm `BootNext` is that entry and `BootOrder` is unchanged with the helper fallback intact. On a successful proof boot, maintenance verifies `BootCurrent` and records the proof before reclaiming the helper. If firmware returns to the helper again, stop and investigate; do not repeatedly retry or clean up. This rare recovery can require one additional reboot, and QEMU does not qualify every physical firmware implementation. If a maintenance shell is needed, the plan must set `maintenance.console: true` and the operator must have trusted console access. If firmware renumbers the already-proved final Boot#### during helper reclamation, keep the helper and donor and use trusted-console status/efibootmgr diagnostics; do not blindly remove recovery entries or repeat retries. That physical-firmware recovery case remains unqualified.

After a donor outage in `rebuilding`, re-establish the selected donor and let maintenance retry. A missing image on a destructively armed machine requires restoring the approved local bundle or HTTPS endpoint, then resetting into recovery. An invalid or conflicting journal requires review of the protected state and donor records. The coordinator will hold an unknown generation. A failed production candidate leaves the restored filesystems available for repair. Once the candidate can boot, an operator in the independently booted maintenance environment can authorize another attempt with `reparture bootstrap candidate plan.json --retry-approved PLAN_SHA256`.

`maintenance.on_failure: hold` keeps maintenance running on a pre-destruction failure. The default `abort` returns to original production only after verifying original geometry and the journal. For hosts with trusted console access, `maintenance.console: true` permits an interactive recovery shell when a step fails. Native maintenance builds include the packaged `reparture` command and check that it launches with the staged userspace. To cancel before destruction from that shell, run `reparture early-fallback /etc/repart/plan.json`, select the resulting boot with `reparture bootstrap candidate /etc/repart/plan.json`, then run `reboot -f`. A hung production candidate needs a platform or operator reset before its next recovery boot.

## Data and boot contracts

- A local/USB, NFS or SMB donor stores archives in a transaction-owned directory. SSH uses SFTP and a pinned host key. The plan references credential material available independently of production.
- An S3 donor requires a version-enabled bucket and an EC2 instance role renewable through IMDSv2. Its manifest pins each archive part's exact object version, length and SHA-256 digest. Filesystem archives use deterministic objects no larger than 64 MiB on every donor, so FAT's single-file limit and S3's 10,000-part, 64 MiB per-object multipart limit do not bind new archive payloads. Legacy monolithic archives remain readable up to the S3 object limit. The binary segment index is capped at 32 MiB (about 64 TiB per filesystem at 64 MiB parts); the sealed manifest is capped at 64 MiB, and its per-part version records can impose a lower practical transaction limit. The backup is refused before destructive intent if either serialized limit is exceeded. Other streamed objects can use up to 10,000 parts of 64 MiB. The approved role needs access to the transaction prefix and provider operations used by the selected backup, verification and cleanup policy.
- The sealed generation binds an exact plan, boot metadata and the digest and size of every required archive. Its manifest has a 64 MiB serialized size limit; larger manifests are refused before publication. The EFI snapshot matches approved option bytes when firmware changes boot-entry numbers. Logical XFS uses a native dump and timestamp sidecar. Logical ext4 and FAT use PAX archives. LUKS and partitions approved for inode-identity preservation use raw archives. Each restore is verified before its durable checkpoint.
- XFS and ext4 preserve numeric ownership, permissions, ACLs, extended attributes, file capabilities, hard links, sparse content, symlinks, supported special files, and immutable and append-only flags on regular files and directories. XFS project IDs for regular files and directories, and `PROJINHERIT`, use versioned metadata and are checked on restore. FAT uses its native name, timestamp and mount-ownership semantics. Inode identity, birth times, open files and file handles, and physical extents can change during logical reconstruction.
- New logical archives seal a versioned tree digest. Verification skips holes reported by the filesystem and hashes nonzero blocks with their logical offsets. Allocated zeros and holes compare equally, and the file size still participates in verification. Previously sealed archives retain their original digest algorithm.
- Production admission checks the observed SELinux, AppArmor, FIPS, Secure Boot and kernel lockdown states. When AppArmor was active, the service waits for the distribution's AppArmor loader and an active `snapd.apparmor.service` recorded in the plan. It compares every originally loaded profile's identity and enforcement mode before admission. Filesystem archives carry the installed policy files. Snap workload services remain fenced, and application-specific confinement remains part of the production health checks.
- The selector holds two compact journal records outside the changing filesystems. Before partition or filesystem writes, the coordinator flushes and reads back both rebuilding records. BIOS also revokes its independently verified normal-boot guard before making the destructive transition. GPT normally publishes the backup first. If the backup is the only valid copy, replay repairs and verifies the primary before touching the backup. MBR changes preserve the old boot code and disk signature and use the declared atomic-sector contract.
- The BIOS selector is installed in a qualified separate extent. Its first-stage pointer switches only after writing and reading back the new core and journal. The original core remains available for validated handoff. UEFI places an independent executable by the selector ESP and preserves vendor files and entries.
- Each installation durably claims the selected disk identities on the production root before arming. Another transaction on that installation cannot claim overlapping disks until cleanup releases them. Shared multi-host storage requires independent fencing.
- Firmware, storage persistence, NIC reachability, trusted keys and donor durability are deployment prerequisites. WSL QEMU evidence describes the tested virtual profiles. Profiles with unsupported filesystems, unavailable credentials, a required FIPS policy without a qualified maintenance image, or no surviving bootstrap require a specific prerequisite or are refused before destructive writes.

| Filesystem | Restore contract |
| --- | --- |
| XFS | Native dump and timestamp replay preserve supported metadata, including subsecond modification times. The mounted stock AL2023 test restored project IDs on regular files and directories and verified `PROJINHERIT` through a nested directory. Any nonzero superblock quota flags are inventoried and refused before archiving. Quota limits and enforcement require separate support. Realtime devices, external logs and allocation hints are also refused. |
| ext4 | PAX preserves numeric IDs, supported modes, ACLs, xattrs, hard links, sparse content and timestamps. Encrypted directories, file verity and project quotas require a profile that preserves them. |
| FAT16/FAT32 | Restore preserves the volume ID, label, valid filenames and FAT modification times. Mount options provide ownership and permissions. |
| XFS/ext4 with `preserve_inode_identity` | Moves a directly mounted data partition without changing its byte size. Restores and verifies the complete device bytes, including inode generations and integrity attributes. |
| LUKS1/LUKS2 data partition | A raw archive preserves the complete header, keyslots, tokens and ciphertext byte for byte. The partition must keep its byte size. Planning requires one uniquely identified active LUKS mapping directly backed by the partition, with one supported XFS, ext4 or FAT filesystem mounted at a non-root path. |

Logical XFS and ext4 preserve version 2 IMA file signatures and portable EVM signatures on regular files. Before destructive intent, maintenance checks that it can write and read each observed signature type. The restored tree digest binds the original file contents, owner, group, mode and all protected attributes. Portable EVM signatures omit the inode, generation and filesystem UUID. The production kernel still uses the organization's keys and appraisal policy. Use byte-exact relocation for eligible data partitions carrying inode-dependent EVM metadata. Resizing such a filesystem requires an authorized signing or regeneration workflow. [Linux EVM signature calculation](https://github.com/torvalds/linux/blob/master/security/integrity/evm/evm_crypto.c)

Planning and production admission require the host's `cryptsetup` utility. The maintenance environment never unlocks LUKS or asks for a recovery secret. It copies the opaque partition bytes, flushes the restored block device and verifies the full on-device SHA-256 before recording the filesystem checkpoint. This profile does not resize encrypted partitions, rebuild encrypted root, swap, `/boot` or `/efi`, handle detached headers, or support LVM layered inside LUKS. The production system's existing crypttab, key files, key service and boot configuration remain responsible for reopening the volume. Production admission checks that the planned LUKS UUID has reopened through the same direct mapping and that its inner filesystem UUID, type, mountpoint and restricted mount flags match. TPM-bound tokens and PCR policies are copied as opaque header data; the tool does not re-enroll keys or qualify PCR changes caused by firmware, Secure Boot, recovery or kernel updates. The platform must be able to unlock the volume through its normal production boot path.

Reparture does not encrypt archive contents. Donor archives can contain production files, credentials, private keys, and audit records. Require site-approved at-rest protection for donor storage and confidentiality for data in transit, and verify those controls at the storage and transport layers before approving a transaction. Local and USB donor encryption depends on the underlying storage configuration. NFS `sec=sys` provides neither transport encryption nor cryptographic server authentication. Checksums verify integrity; they do not provide confidentiality.

| Donor recipe | Fields and deployment prerequisites |
| --- | --- |
| `type: local` or `usb` | `uuid` for an independently attached, unmounted ext4, XFS or FAT volume. FAT requires each archive object to fit its file size limit. USB verifies the device transport. |
| `type: nfs` | `server` and an absolute `export` over NFSv4.2/TCP with `sec=sys`. The export must allow the maintenance identity to create, read, sync and reopen its transaction directory. |
| `type: smb` | `server`, `share`, and `credentials` for SMB 3.1.1 with encryption. Use a protected credentials file on independent media. |
| `type: ssh` | `server`, `user`, `path`, `key_file` and `known_hosts` for SFTP. Set `durable_server: true` after qualifying synchronous server writes and renames, such as OpenSSH on a dedicated synchronous filesystem with durable storage. An optional string `port` selects a site port. |
| `type: s3` | `bucket`, `region`, and optional HTTPS `endpoint`. `auth_source_uuid` and relative `ca_bundle` select a root-owned PEM trust bundle from a separate read-only FAT, ext4, or XFS volume for a private CA. Role credentials still come only from IMDSv2. Match the AWS partition and scope the role and endpoint before authorizing writes. New filesystem archives use 64 MiB physical part objects; their total size is bounded by the segment-index and sealed-manifest limits described above. |

`auth_source_uuid` selects an independent FAT, ext4, or XFS filesystem for S3 trust bundles, SMB/SFTP credentials, or SSH host keys. The maintenance environment mounts this filesystem read-only with `nodev,nosuid,noexec`. Use relative paths inside the media. SMB and SFTP also accept absolute root-owned credential paths already available in maintenance when the protected filesystem option is not set.

| Transport | Initial maintenance image | Backup and recovery |
| --- | --- | --- |
| Local disk or USB | FAT with a pinned payload that the firmware can read. The UEFI planner can stage it on the temporary recovery ESP when its selected GPT partition will change. | Independent ext4, XFS or FAT store with verified manifests and archive readback. |
| HTTPS | Native iPXE with DHCP, a selected NIC driver, TLS endpoint verification and signed, pinned content. | Use a separate donor with write and readback semantics. |
| S3 | An HTTPS delivery endpoint must expose the fixed signed bundle independently of the target. | S3 API with a renewable IMDSv2 instance role, bucket versioning and pinned object versions. |
| NFS, SMB, SFTP | Pick local media or HTTPS for the initial image. | Maintenance-stage client over the selected network path. SMB uses encryption. SFTP verifies the pinned host key. |

The image contains the maintenance tools. The protected firmware journal owns the boot decision and disk checkpoints. The donor owns the sealed archive generation and plan. This keeps networking and donor credentials out of the preboot decision.

S3 uses bucket versioning status and version listing. Archive parts are independent versioned objects, and recovery reads exact object versions. Other streamed objects use multipart uploads when needed. Before sealing, a restarted upload regenerates the archive stream and reuses each prior part whose exact version, byte count and SHA-256 match. Approved release also needs multipart listing and abort plus version-specific deletes. Scope bucket and object permissions to the selected bucket and transaction prefix. If bucket encryption uses a KMS key, scope data-key generation and decryption to that key. [AWS S3 API permissions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)

## On-disk records

The version 1 plan JSON contains the transaction ID, disk identities, observed and requested geometry, filesystem and LV records, restore order, firmware reserve or selector, image source, donor, network and production policy. Its digest is SHA-256 over sorted compact ASCII JSON. The installer and the image use that digest to bind every step to the same plan.

The boot journal has two 4 KiB records outside the rebuilt filesystems. Each record carries the plan digest, a sequence number, the phase, the donor manifest digest once sealed, and disk and filesystem checkpoints. BIOS stores them in the approved raw range with a separate fallback guard. UEFI stores them on the surviving selector ESP. Matching records pass the same whole-record SHA-256 check in Linux and the native EFI selector. A disagreement or unreadable journal holds the transaction until its generation can be verified.

A donor generation contains the frozen `plan.json`, `boot.bin` with saved table and boot metadata, one logical archive per filesystem and an XFS timestamp sidecar where needed. New filesystem archives use a v2 segment index and deterministic 64 MiB parts; the version 1 manifest binds the overall archive digest and length, each part's size and digest, and the S3 VersionId where applicable. Maintenance seals the manifest only after complete readback and checks it again before writing any partition geometry. Production records the committed generation and admission marker before the configured workloads can start. Cleanup leaves a local receipt keyed by the transaction.

## Tests and disposable guests

The guest fixtures use Fedora Linux with QEMU/KVM, OVMF or SeaBIOS, and disposable images. Set `REPART_LAB_DIR` to an absolute, root-owned workspace outside the checkout. The default is `/var/lib/reparture-lab`. Stage the fixture's required base image and matching kernel, distribution artifacts, and disposable guest credentials in that workspace. `BASE` is the directory containing the fixture's `vmlinuz` and `base.img`. Use fresh paths inside the workspace for `NEW_RUN_DIR` and `NEW_EXPORT_DIR`.

These commands stage a guest and run activation, maintenance, and production as separate boots so the serial logs preserve each transition.

```bash
unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
unshare --mount --propagation private bash fixtures/run-qemu.sh bios-gpt BASE NEW_RUN_DIR
unshare --mount --propagation private bash fixtures/run-qemu.sh bios-mbr BASE NEW_RUN_DIR
REPART_FAULT=checkpoint REPART_EXTRA=data \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
REPART_FAULT=archive-corruption REPART_SECURE=1 \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
REPART_FAULT=mkfs-write REPART_SECURE=1 REPART_IMA_MEASURE=1 \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
REPART_FAULT=image \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
REPART_BOOT=separate-xfs REPART_WORKLOAD=postgres REPART_EXTRA=data \
  unshare --mount --propagation private bash fixtures/run-qemu.sh bios-mbr BASE NEW_RUN_DIR
REPART_BOOT=integrated REPART_FILL=near-full \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
REPART_BOOT=integrated REPART_IMAGE=https REPART_DONOR=nfs \
  bash fixtures/isolated-nfs.sh NEW_EXPORT_DIR -- \
  bash fixtures/run-qemu.sh bios-gpt BASE NEW_RUN_DIR
```

The interruption profile kills QEMU after a durable filesystem checkpoint. In the local UEFI test it boots once without the image and once without the donor, verifying that recovery holds in both cases. Reattaching both verifies that the completed filesystem is retained and production starts afterward. The separate pre-destruction missing-image profile verifies a safe return to the original firmware order. Ordinary positive runs also verify a boot after cleanup with both recovery media and donor detached. These tests model the virtual platform's observed persistence semantics. Physical controller resets and EC2 firmware require their own qualification.

The archive corruption profile changes one byte in the sealed archive for the next unfinished filesystem. It compares the entire destination partition before and after the failed recovery boot, restores the valid archive byte and checks that the prior checkpoint survives through the detached production boot.

The formatting fault injects a destination write error during XFS creation and confirms that no restore checkpoint appears. The IMA measurement option also checks that the same live policy is loaded in the signed production kernel before reconstruction and after the detached boot.

The signed appraisal fixture uses `evmctl`, `keyctl` and `virt-fw-vars` on the Fedora build host. It enrolls a disposable lab CA in the fixture's OVMF state, loads a signed IMA policy, and tests valid IMA and portable EVM signatures alongside missing and invalid signatures. The production kernels require site-approved signing and enrollment for an equivalent deployment. [Shim MOK variables](https://github.com/rhboot/shim/blob/main/MokVars.txt)

```bash
REPART_IMA_APPRAISE=1 REPART_EXTRA=data REPART_SECURE=1 \
  unshare --mount --propagation private bash fixtures/run-qemu.sh uefi BASE NEW_RUN_DIR
```

See [the validation record](EVIDENCE.md) for the exact tested profiles, package checksums, and remaining platform prerequisites.

The [stock AL2023 fixture](fixtures/al2023-reconstruction.md) describes the vendor-specific test and its readback artifacts. The [Debian fixture guide](fixtures/debian-12-reconstruction.md) lists the inputs for replaying the pinned packages. The Fedora QMP admission probe takes a prepared harness directory containing its `fedora_reconstruction.py` SSH helper.

The [archived Amazon Linux 2 fixture](fixtures/amazon-linux-2-reconstruction.md) and its historical results remain available for reference.

## License

Copyright © 2026 Wesley Atwell. Reparture's original source and documentation are available under [GPL-2.0-only](LICENSE). The EFI selector credits Brad Conte's public-domain SHA-256 implementation. Distribution-provided dependencies carry their own licenses. [Source copyright notices](debian/copyright)
