# Amazon Linux 2 reconstruction fixture

Amazon Linux 2 is an unsupported legacy distribution. This fixture and its results are retained as historical lab evidence.

This entrypoint reconstructs the signed Amazon Linux 2 BIOS/GPT KVM image in a
disposable QEMU overlay. It keeps the stock 4.14.181 production kernel and builds
the maintenance image from the running Amazon Linux 2 userspace and native
kernel. Recovery images live on an independent FAT32 USB disk; backup data goes
to a separate ext4 virtio disk. The runner builds the x86-64 Reparture RPM with
AL2's native rpmbuild macros, installs it with yum, and performs all product
operations through the installed `/usr/bin/reparture` command. The first
`reparture apply RECIPE --prepared-dir DIR` prepares the plan, maintenance
generation and durable preparation receipt. The fixture checks the exact plan
and activation digests and confirms that the activation manifest binds the
native `image.json` package provenance. It then uses the printed approval hash
with `reparture apply RECIPE --prepared-dir DIR --approve HASH --reboot`.
Because this profile uses a local recovery source, apply publishes and verifies
the recovery assets on the independent FAT32 USB disk automatically; the
fixture does not run a separate bootstrap, image-copy or publication workflow.

Host-side fixture tests and a guest run are separate evidence. Qualification
must be read from the exact staged case's `result.json` and retained guest logs;
passing host tests or building the RPM does not establish end-to-end success.
A successful case shows exactly two planned reconstruction reboots, then one
ordinary stock-kernel reboot before cleanup, followed by a production boot with
the seed, recovery USB and donor detached.

The workflow plans the XFS root filesystem and checks the systemd admission
fence, timer and cron durable writes, hard links, a symbolic link, a sparse
file, cloud-init's root-growth guard and the normal two-reboot path. Before
cleanup it reboots the reconstructed production generation once and rechecks
the workload, terminal admission receipt, transaction status and exact approved
GPT geometry. It then runs `reparture cleanup PLAN --confirm-healthy`, boots the
cleaned system without its seed, recovery USB or donor, and repeats the
production checks. This extra validation reboot is separate from the two
planned reconstruction reboots. The fixture signs a BIOS write profile for the
observed QEMU/KVM disk; that profile applies only to the emulator and does not
qualify physical hardware or AWS EBS.

## Run on Fedora Linux

Run from the repository with `REPART_LAB_DIR` set. Use a new case directory
for each attempt. All overlays, source archives,
plans, activation artifacts, signatures, the built RPM and logs are written
beneath the lab's AL2 distribution directory. Prepare sparse media without
starting QEMU:

```bash
python3 fixtures/amazon-linux-2-reconstruction.py \
  "$REPART_LAB_DIR/distributions/al2-20200602/al2-reparture-build-native-new" \
  --layout shifted --stage-only
```

After reviewing the staged receipt and checking available disk space, use the same path
with `--run-staged-case --timeout 1800`. The runner verifies the source image,
recipe, source archive, media sizes, FAT volume ID and QCOW backing chain before
launching. It refuses to launch an existing or modified case.

The default `shifted` recipe moves the root partition to a 10 MiB offset and
shrinks it to 20 GiB while preserving the BIOS Boot Partition. Use
`--layout normal` for the less aggressive root-size-only layout. The runner
refuses an existing case directory so a failed attempt's evidence stays
available for review. The returned-production check waits for both the
transaction's admission record and the re-enabled SSH service, rather than
relying on the cloud-init readiness marker from the original boot.

The source AMI must pass its detached Amazon signature and checksum checks.
The disposable guest uses its configured public Amazon Linux 2 repositories
to install `rpm-build` for the native package build and `cronie` for the
scheduled workload. The fixture selects the RPM whose metadata reports x86_64
architecture and verifies the native Amazon Linux 2 distribution tag before
installation. Yum resolves its declared AL2 runtime dependencies, including
Python 3, PyYAML and binutils. The fixture records the package NEVRA, checksum
and requirements, then confirms that the installed CLI and native image
builder are owned by that RPM. It does not read or inject AWS credentials.
QEMU provides no AWS metadata endpoint, and the fixture does not call AWS APIs.
Repository access, KVM availability and a cleared lab storage/QEMU slot are
prerequisites.

Run the host-only checks from the Reparture source directory:

```bash
python3 -B -m unittest discover \
  -s fixtures -p test_amazon_linux_2_reconstruction.py -v
```

The result records the signed source-image digest, production and maintenance
kernel releases, prepared plan and receipt, native image provenance, activation
digest, BIOS qualification evidence, production checks, cleanup receipt, both
QEMU commands and serial logs, and geometry checks before cleanup and after
detached boot. It uses local QEMU disks and does not establish EBS service
compatibility.
