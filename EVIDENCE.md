# Reparture validation

The end-to-end tests below ran on December 2, 2026 against Reparture `0.1.11-5`. Both used disposable x86-64 QEMU/KVM guests with OVMF and stock production kernels. The [guest receipts](evidence/guest-qualification.json) preserve selected fields and SHA-256 digests from the archived results.

## End-to-end tests

| Guest and profile | Observed result |
| --- | --- |
| **Amazon Linux 2023** · stock `6.1.190-237.446.amzn2023.x86_64` | Rebuilt and restored 15 aged ext4 filesystems using a local donor. PostgreSQL acknowledged row 513 and verified 959 files and 20,367 blocks with zero bad checksums. Docker volume hashes, audit rules, cron, SELinux enforcing state, mount policy, and production admission all passed. The guest passed an ordinary reboot, donor readback, cleanup, and a detached boot. This run used no injected power cuts and had production FIPS disabled. |
| **Oracle Linux 9.8** · stock UEK `6.12.0-204.92.4.2.el9uek.x86_64` | Rebuilt two filesystems and recovered a protected EFI System Partition after an emulated interruption. The test removed the final EFI entry before the final GPT was published. Firmware returned through the helper, and Reparture recreated and proved the final entry before publishing the GPT. SELinux enforcing, production admission, an ordinary reboot, donor verification, cleanup, and a detached boot all passed. |

Earlier builds also completed ext4 `/home` reconstruction on Oracle Linux 8.10, Ubuntu 22.04, and Debian 12, plus XFS reconstruction on AlmaLinux 9.9 and Rocky Linux 9.9. Fedora 45 passed a stock udev admission check and correctly refused an unqualified direct action on `0.1.11-4`. Earlier Secure Boot fixtures checked an OVMF shim/GRUB boot with disposable keys and verified rejection of an unsigned child. These are results for their original profiles and versions.

## Archived package identity

The parity receipt compared `0.1.11-5` and `0.1.11-6` by installed path, type, mode, and file bytes. All 25 RPM and 26 DEB runtime files matched after excluding documentation, changelogs, and the version file.

| Archived artifact | SHA-256 |
| --- | --- |
| `0.1.11-5` RPM, test-signed | `e181e3f5ec3b194f90d9e116e510146e401f2ebc75111725677246c8a2cb0532` |
| `0.1.11-6` RPM, test-signed | `3d56ef5b275bbc36eb52256e72576cd574091b2427d0cc727b08028bc8d11f01` |
| `0.1.11-5` DEB | `280174f3eca59d892046a317ca239b8a6e8f87ab474f958a831f0291b1d9a905` |
| `0.1.11-6` DEB | `1785c1bc3e7e60b7addddcdd1964dd5075b76a8cfb3781ab909afccc465d2a65` |

The archived RPMs used a test signing key. Build scripts, fixture source, and tests are included in this repository. The archived binaries and original guest images are external inputs.

## Source snapshot checks

The clean source ran 856 tests under Fedora WSL with five reported skips for opt-in systemd, NFS and loop-device tests or the optional Moto S3 test. The discovery run excluded 16 live mounted-media and donor-service tests. With the pinned Debian inputs available through the fixture paths, all 27 Debian fixture tests passed.

The loopback SFTP donor test passed separately in isolated mount and network namespaces. It streamed, verified, sealed, and cleaned up a donor generation on a disposable ext4 loop image.

- `python3 -B -m unittest -q test_partition_table test_restore_integrity test_capacity_scratch test_donors.DonorConfigurationTests` ran 44 tests with three skips.
- `bash packaging/test-build-package.sh` passed the stale-output, concurrent-build, and architecture checks.
- `bash packaging/build-package.sh all "$output"` built the RPM, DEB, and source artifacts. `sha256sum -c SHA256SUMS` passed. Both unpacked packages matched the archived `0.1.11-6` command and runtime files by path, mode, and byte content.
- `bash test-gnu-efi-linking.sh "$output/selector.efi"` built and verified a 73,585-byte x86-64 GNU-EFI selector.

## Scope

The verified guest profiles cover virtual firmware and storage. Native RHEL, additional distribution versions, physical firmware and storage power-loss behavior, real EC2/EBS/GovCloud, and formal maintenance FIPS qualification still require separate validation. See the [qualification boundaries](RELEASE-BLOCKERS.md) and [guest fixture instructions](README.md#tests-and-disposable-guests).
