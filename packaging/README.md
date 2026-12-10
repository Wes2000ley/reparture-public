# Native packages

Reparture ships as one native package named reparture. It installs the shared
application under /usr/lib/repart and the administrative command at
/usr/bin/reparture. The /usr/lib/repart path is also used by the production
admission unit and maintenance helpers.

Build binary packages for x86-64 on the target distribution or a compatible
native build host. Pass an output directory on the Linux filesystem so package
artifacts stay outside the source tree. Use a fresh output directory for each
invocation; the builder refuses directories containing previous package or
source artifacts so the final checksums cannot mix different builds. Use
separate output directories for separate `rpm` and `deb` builds. A nonblocking
directory lock prevents simultaneous builds from writing to the same output.

    packaging/build-package.sh all /path/to/package-output

`all` writes the x86-64 RPM and DEB, an RPM source package, Debian source
package, and a versioned upstream source tarball. The RPM build requires
`rpm-build`. The Debian binary package requires `dpkg-deb`; its source package
also requires `dpkg-dev`. The build host needs `flock` from `util-linux` to
prevent simultaneous builds from sharing an output directory. Use `rpm` or
`deb` as the first argument to build one native format. Use `source` to create
only the versioned source tarball; that mode works on any host architecture.

The immutable release approval manifest is the provenance authority for a
published package. Obtain it and its approved digest or signature through a
trusted release channel. Confirm it binds the source-generation digest, the
SHA-256 of `SOURCE-MANIFEST.sha256`, the SHA-256 of `SHA256SUMS`, and the exact
SHA-256 of each binary package. Compare the intended generation and selected
package against those approved values before installation. The installed
`reparture version` command reports only the package version; it does not
identify the source generation.

After authenticating the release record and confirming its expected digest for
`SHA256SUMS`, verify the generated files:

    cd /path/to/package-output
    sha256sum -c SHA256SUMS

`SHA256SUMS` detects file mismatches but is not itself a trust source. Do not
use package-output checksums as provenance until their expected values have
been matched to the authenticated immutable release approval manifest.
Install a verified package by its exact path:

    sudo dnf install /path/to/package-output/PACKAGE.x86_64.rpm
    sudo apt install /path/to/package-output/PACKAGE_amd64.deb

The package installs the `reparture(8)` manual. The native package metadata
uses `Reparture Project <root@localhost>` as its existing local maintainer
placeholder. The source tree does not record a public maintainer address or
upstream URL. Replace this placeholder with an authorized contact before
publishing a distribution package.

The shared package lock and update marker are introduced in this package
generation. Before the first update or removal of an older build, confirm that
no Reparture command is running and allow all durable claims to clear. Older
executables do not observe the new lock or marker, so package metadata cannot
make a concurrent first activation race-free. Once installed, transaction
commands and package operations use the shared lock. If a package operation
fails before its completion hook runs, the marker remains until reboot clears
the runtime directory.

Reparture's original source and documentation are licensed under GPL-2.0-only.
The package installs the [license text](../LICENSE) and
[copyright notices](../debian/copyright), including the attribution for the
EFI selector's SHA-256 routine.

The EL 8 package requires Python 3.12 and PyYAML from the distribution's signed
AppStream repository. On RHEL 8.10 and Oracle Linux 8.10, these are
`python3.12` and `python3.12-pyyaml`. The launcher calls `/usr/bin/python3.12`
and leaves the system Python selection unchanged. Ensure the approved AppStream
repository is enabled. [Red Hat's RHEL 8 Python package documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings)

The RHEL 8 package manifest supplies `python3-boto3` for the system Python,
not Python 3.12, and the public 8.10 AppStream does not contain
`python3.12-boto3`. S3 use on EL 8 therefore needs an organization-approved
Boto3 package built for Python 3.12. The package does not recommend the
incompatible system-Python Boto3 package.

RHEL 8 uses systemd 239, and its standard repositories do not provide
`systemd-ukify` or `systemd-boot-unsigned`. RHEL 8 UEFI preparation therefore
needs organization-approved compatible `ukify` and EFI stub files supplied
with `--ukify PATH` and `--efi-stub PATH`. Oracle Linux 8 has the EFI stub at
`/usr/lib/systemd/boot/efi/linuxx64.efi.stub` in `systemd-udev`, but does not
provide `ukify` in its configured repositories. Pass an approved `--ukify`
for Oracle Linux 8.10. Both options are accepted by `prepare` and `apply`.
An existing approved activation for the exact plan can instead be staged with
the low-level `reparture bootstrap install` command documented below. For
example:

    sudo reparture prepare recipe.yaml /var/lib/repart/prepared/site-run \
      --ukify /trusted/tools/ukify \
      --efi-stub /trusted/tools/linuxx64.efi.stub
    sudo reparture apply recipe.yaml \
      --prepared-dir /var/lib/repart/prepared/site-run \
      --approve ACTIVATION_SHA256 --reboot

RHEL 9 tooling depends on the minor release. Red Hat lists `systemd-boot-unsigned`
in CRB beginning with RHEL 9.2 and in AppStream starting with RHEL 9.5. It lists
`systemd-ukify` in AppStream starting with RHEL 9.5. Enable the repository
providing the stub and supply an approved compatible `ukify` for RHEL 9.2–9.4.
Earlier RHEL 9 minors need both inputs from an approved source. Verify the
configured repositories for the exact minor release before planning UEFI
preparation. [Red Hat RHEL 9 package availability](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/pdf/considerations_in_adopting_rhel_9/considerations-in-adopting-rhel-9.pdf#page=252)

The package contains native userspace image construction and RPM/DEB repository
acquisition code. The builder uses an installed compatible kernel and matching
modules, or downloads the matching kernel package closure from the target
distribution's configured and authenticated native repositories. It never
selects a foreign distribution's maintenance kernel. Optional donor and
boot-building packages are recommended by each package format. `binutils`
provides `readelf`, which the native builder uses to validate the maintenance
shell's ELF interpreter and its staged libraries. The required `dracut` package
also supplies `dracut-install` on RPM distributions; `dracut-core` pulls in the
separate `dracut-install` package on Ubuntu.

UEFI inventory and firmware boot-entry changes require `efibootmgr` on the
production host. Both packages list it as a weak recommendation, so systems
configured to omit weak recommendations must install it explicitly before
using UEFI. BIOS-only operations do not require it.

UEFI preparation needs a compatible `ukify` executable and a native EFI stub.
Amazon Linux 2023 packages its stub in `systemd-boot-unsigned`. Its configured
repositories do not supply `ukify`. Pass a deployment-approved upstream
systemd build tool with `--ukify PATH` when running `reparture prepare`. The
target's stock kernel and native maintenance userspace still come from
Amazon Linux.

Debian Bookworm supplies the same stub through `systemd-boot-efi`, the EFI
binary package. The DEB recommends it. The RPM recommends the stub file
capability so compatible distributions can select their native providers.
[Debian Bookworm EFI binary package file list](https://packages.debian.org/bookworm/amd64/systemd-boot-efi/filelist)

Oracle Linux 9 ships the GNU-EFI archives in `gnu-efi` and the development
headers in `gnu-efi-devel` from `ol9_codeready_builder`. Enable the approved
repository for the SDK install when using the native UEFI builder. The RPM
recommends the header file capability so the package manager can select the
distribution's provider. [Oracle CodeReady Builder package listing](https://yum.oracle.com/repowatch/oraclelinux9.x86_64/ol9_codeready_builder)

AlmaLinux 9.9 provides GNU-EFI headers and compatibility archives through
CRB. Enable the approved CRB repository for native EFI selector builds so the
RPM recommendation for `gnu-efi-devel` can be satisfied. The distribution's
AppStream provides `systemd-ukify` and `systemd-boot-unsigned` on this release.
[AlmaLinux 9.9 CRB packages](https://repo.almalinux.org/almalinux/9.9/CRB/x86_64/os/Packages/)

Amazon Linux 2 is an unsupported legacy distribution outside first-release
qualification. Historical compatibility code and lab evidence remain in the
source tree, but AL2 packages are not a supported release target.

An installed builder with legacy dracut can use its own native package root.
Staging executables from a different offline root requires a builder whose
`dracut-install` supports `--sysroot`.

The recommended administrative entry point is `reparture prepare` or
`reparture apply`, which builds and validates the native recovery generation
before requesting the exact activation digest for installation. The reboot
remains explicit. `man 8 reparture` documents these workflows. Lower-level
commands remain available for individual maintenance and boot steps. Compile
and review a YAML recipe with `reparture plan` and `reparture show-plan`. Run
`reparture build-native PLAN OUTPUT` to build the recovery base using the
target distribution's kernel and userspace. Create a transaction bundle with
`reparture make-image bundle`, build source-specific network or EFI boot assets
with `reparture build-net` or `reparture build-efi`, and install the approved
bootstrap with `reparture bootstrap install`.
