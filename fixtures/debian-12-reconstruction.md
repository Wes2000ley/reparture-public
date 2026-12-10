# Debian 12 installed-package qualification

`debian-12-reconstruction.py` runs the pinned Reparture DEB on an official
Debian Bookworm cloud image. The initial case installs the first release from
the guest's configured Debian repositories. A separate continuation installs
the integrated release with local `dpkg` on the same safely cancelled guest,
then prepares and applies a reconstruction using the installed CLI. The guest
does not build Reparture from a source archive.

## Pinned inputs

The fixture reuses the existing lab image and checks its SHA-512 against the
retained Debian Cloud `SHA512SUMS` manifest before creating an overlay:

| Input | Path relative to REPART_LAB_DIR | SHA-256 or SHA-512 |
| --- | --- | --- |
| Debian 12 amd64 qcow2 | `distributions/debian-12/debian-12-generic-amd64.qcow2` | SHA-512 `d597a8b422a0fa7f7cf1a0477d23be7f7514f32e57ccb8d0c69156e1be4a7e1712fb64aee6298520d70aa573b801d0cfe3392ab5de39829728760c0cf99ef4ec` |
| Retained image checksum manifest | `distributions/debian-12/SHA512SUMS` | SHA-256 `a5cbddc5a3b0344747a01309aa39749f55f80925328651498f7472ea3b8c4f10` |
| Reparture DEB 0.1.0 amd64 | `distributions/debian-12/inputs/first-release/reparture_0.1.0_amd64.deb` | SHA-256 `944fd2fb6c949ca013128a438088450c4942078a7e0bdbc7ac9debec0d3a0003` |
| DEB source manifest | `distributions/debian-12/inputs/first-release/SOURCE-MANIFEST.sha256` | SHA-256 `5d3b5a754d433c0f6a40d120d2a5cf537104a4bbea76493b3e90aa2472893245` |
| Integrated Reparture DEB 0.1.0 amd64 | `distributions/debian-12/inputs/admission-release/reparture_0.1.0_amd64.deb` | SHA-256 `6ef81de29924cf83cfb7df4332c0569db1612374b9e8d694b905714c7f42e5d4` |
| Integrated DEB source manifest | `distributions/debian-12/inputs/admission-release/SOURCE-MANIFEST.sha256` | SHA-256 `c3fbc99706322790c4cfa919fd99f926b933520d7b8008a0d1f5387b0ee9b539` |
| systemd UKI builder source | `distributions/debian-12/inputs/ukify` | SHA-256 `55d5671b42065a5a8faa2e21bf77d9c67737ced0b80ccae23291dbb941dfbd30` |

The artifact checks in the fixture test suite run when their inputs are
present. The cleanup replay check also needs a cancelled case with its
original plan, recipe, activation digest, and cancellation receipts under
`distributions/debian-12/previously-cleaned-case`.

Bookworm's native UKI tooling is not assumed to be compatible. The pinned
systemd v255.22 `ukify` is installed as `/usr/local/bin/ukify`, checked by
digest and passed explicitly to `reparture prepare` and the approved
`reparture apply`. Debian's
`python3-pefile`, GCC, GNU-EFI, `efibootmgr`, and `zstd` are installed through
the guest's configured Debian repositories. The recovery image builder also
needs Debian's `systemd-boot-efi` package for the native
`/usr/lib/systemd/boot/efi/linuxx64.efi.stub`; the fixture hashes the guest's
EFI boot entries and mounted ESP files before and after installing that
package, and refuses to continue if either changes.

## Run

Run these commands from the repository on Fedora Linux as root. Set
REPART_LAB_DIR and stage the pinned inputs first. The case path must stay
under the Debian lab directory. `--stage-only` validates all pinned inputs and
creates only sparse disposable media; it enforces a 96 MiB allocated-space
limit and does not start QEMU.

```bash
python3 fixtures/debian-12-reconstruction.py \
  "$REPART_LAB_DIR/distributions/debian-12/installed-deb-release-new" \
  --stage-only
```

Confirm the workspace has enough space for the staged case before starting QEMU. The script verifies the stage receipt and artifact hashes
before launching QEMU.

```bash
python3 fixtures/debian-12-reconstruction.py \
  "$REPART_LAB_DIR/distributions/debian-12/installed-deb-release-new" \
  --run-staged-case --timeout 1800
```

The guest runs `reparture prepare RECIPE PREPARED_DIR --ukify PATH`, then
checks the receipt and approval digest before running `reparture apply` with
`--approve DIGEST --reboot`. If preparation stops at the known missing-receipt,
rejected-recipe-schema, or missing native EFI-stub errors,
`--resume-before-prepare` can continue the same case. That path requires the
prior failure receipt, exact installed DEB and UKI hashes, no plan or admission
receipt, a healthy stopped QCOW2, and the enforcing AppArmor workload. It
reuses the installed package and workload, installs `systemd-boot-efi` after
checking that vendor boot state is unchanged, then prepares into a new
directory. During approved apply, the harness watches for an explicit recovery
handoff refusal and reports it immediately instead of waiting for the full
maintenance-boot timeout.

```bash
python3 fixtures/debian-12-reconstruction.py \
  "$REPART_LAB_DIR/distributions/debian-12/installed-deb-release-new" \
  --resume-before-prepare --timeout 1800
```

For the integrated-release qualification, use a case with a complete
unactivated-cleanup receipt and matching replay capture. The loader verifies
that cleanup removed recovery entries and claims, restored original EFI
entries, GPTs, vendor ESP files, and the production workload, and that the
stopped overlay still uses its pinned base. It copies the integrated DEB and
source manifest into a distinct evidence directory without changing the first
release artifacts or `stage.json`.

```bash
python3 fixtures/debian-12-reconstruction.py \
  "$REPART_LAB_DIR/distributions/debian-12/previously-cleaned-case" \
  --resume-cleaned-case --timeout 1800
```

This path installs the pinned local package with `dpkg -i`; it does not query
repositories, rebuild the package, reseed the workload, or create a new
overlay. It prepares a fresh plan and approval, reconstructs the restricted
ext4 `/home`, checks AppArmor and timer writes after admission, performs the
normal two planned reboots, verifies an ordinary reboot before cleanup, then
boots detached from recovery media. New logs use the `admission-` prefix, and
the final receipt is `admission-result.json`; earlier cancellation evidence
remains intact. An interrupted integrated run is marked `interrupted` and is
deliberately rejected for automatic replay until its storage state is reviewed.

QEMU uses a copy-on-write overlay backed by the pinned Debian image. The
reconstruction expands the separate ext4 `/home` filesystem to the approved
geometry, using independent local recovery and donor media. A systemd timer
writes durable workload records before reconstruction and after production
admission. Verification checks file contents, sparse allocation, hard and
symbolic links, final GPT geometry, an enforcing AppArmor workload that must be
denied access to `/etc/shadow` while writing on `/home`, transaction commitment,
the two planned reboots, an ordinary reboot before cleanup, and a detached
production boot after eligible cleanup. All receipts and logs stay inside the
case directory.

## Current qualification boundary

The fixture pins one exact first-release DEB and one exact integrated-release
DEB on Debian 12 amd64.
It does not qualify other Debian releases or architectures, AWS services,
Secure Boot signing, real firmware, or real storage power-loss behavior. The
existing official qcow2 is pinned to the retained HTTPS checksum manifest; this
fixture does not claim detached-signature verification. The integrated
end-to-end result remains pending until the cleaned-case run completes and its
`admission-result.json` and receipts are inspected.
