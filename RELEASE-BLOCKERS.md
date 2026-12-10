# Release qualification and operating prerequisites

Reparture `0.1.11-5` passed end-to-end tests on the recorded Amazon Linux 2023 and Oracle Linux 9.8 QEMU/OVMF profiles. The archived `0.1.11-6` packages matched those runtime payloads. The [validation record](EVIDENCE.md) lists the profiles and package digests.

## Remaining validation

| Area | Evidence needed |
| --- | --- |
| Additional distributions and versions | Run the native package through a complete reconstruction and detached production boot for each profile claimed. Native RHEL runs require genuine images, subscriptions, and repository access. |
| Cloud storage and identity | Test real EC2/EBS and GovCloud, including IAM, IMDSv2, and KMS where the selected donor uses them. |
| Physical firmware and storage | Verify BIOS atomic-sector writes, EFI recovery, and persistence across power loss on representative hardware. |
| FIPS | Qualify the maintenance and production crypto workloads on the release generation and target profile. |
| Distribution packages | Set the public maintainer contact, build in each target's package infrastructure, and use the distribution's signing process. Match the installed runtime payload to the qualified release for any claim based on these tests. |

## Admission boundary

On systemd v244 and newer, the transaction installs type-wide service and scope gates for installed, transient, and generated units. On older systemd, including Oracle Linux 8's v239, it gates the pinned installed service inventory and qualifies its effective dependency graph. Before activation, the udev preflight binds effective rule provenance, exact package ownership, executable identity, and supported dynamic inputs. It refuses unqualified direct actions. The admission boundary trusts the kernel, root-managed initramfs, vendor rules, hwdb, and transaction configuration.

## Operating prerequisites

Quiesce package-manager transactions and unattended OS updates before applying a plan. Keep them paused until durable production admission. Protect sensitive donor archives with deployment-approved at-rest and transport controls. Reparture writes unencrypted archives. Enable and verify the donor's confidentiality controls where required, such as SMB encryption or S3 KMS.
