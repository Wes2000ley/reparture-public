#!/usr/bin/env python3
"""Focused tests for native repository acquisition and package extraction."""

import gzip
import io
import os
from pathlib import Path
import platform
import shutil
import stat
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import native_image
import native_repositories as repositories


def _archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for entry in entries:
            member = tarfile.TarInfo(entry["name"])
            member.uid = member.gid = 0
            member.mode = entry.get("mode", 0o644)
            if entry["kind"] == "directory":
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            elif entry["kind"] == "symlink":
                member.type = tarfile.SYMTYPE
                member.linkname = entry["target"]
                archive.addfile(member)
            elif entry["kind"] == "hardlink":
                member.type = tarfile.LNKTYPE
                member.linkname = entry["target"]
                archive.addfile(member)
            else:
                data = entry["data"]
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    buffer.seek(0)
    return buffer


class DistributionTest(unittest.TestCase):
    def test_boot_scripts_are_executable_when_source_checkout_modes_are_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir()
            image = Path(temporary) / "image"
            (image / "usr/lib/repart").mkdir(parents=True)
            for name, _ in native_image.BOOT_SCRIPTS:
                (source / name).write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                (source / name).chmod(0o644)

            with patch.object(native_image, "SOURCE", source):
                native_image.stage_boot_scripts(image)

            for name, relative in native_image.BOOT_SCRIPTS:
                target = image / relative
                self.assertEqual(target.read_bytes(), (source / name).read_bytes())
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE((source / name).stat().st_mode), 0o644)

    def test_native_module_staging_uses_sysroot_firmware_paths_and_skips_builtins(self):
        release = "5.15.0-203-generic"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "native-root"
            modules = root / "lib/modules" / release
            modules.mkdir(parents=True)
            builtin_index = "kernel/fs/efivarfs/efivarfs.ko\nkernel/drivers/virtio/virtio-pci.ko\n"
            (modules / "modules.builtin").write_text(builtin_index, encoding="ascii")
            destination = Path(temporary) / "initramfs"
            kernel = native_image.Kernel(root, release, modules / "vmlinuz", modules, modules / "config")
            installer = Path("/usr/lib/dracut/dracut-install")
            with (patch.object(native_image, "dracut_installer_path", return_value=installer),
                  patch.object(native_image, "dracut_installer_help", return_value="--kerneldir --sysroot"),
                  patch("native_payload.dracut_installer_help", return_value="--kerneldir --sysroot"),
                  patch.object(native_image, "run", return_value=SimpleNamespace(
                      returncode=0, stdout="insmod /lib/modules/loop.ko\n", stderr="")) as run):
                native_image.stage_modules(kernel, destination, {"loop", "efivarfs", "virtio_pci"})

            stage = run.call_args_list[0]
            self.assertEqual(stage.args, (str(installer), "-D", str(destination), "-r", str(root),
                                          "--kerneldir", modules, "-m", "loop"))
            firmware = root / "lib/firmware"
            self.assertEqual(stage.kwargs["env"]["DRACUT_FIRMWARE_PATH"].split(":"), [
                str(firmware / "updates" / release), str(firmware / "updates"),
                str(firmware / release), str(firmware),
            ])
            self.assertEqual((destination / "etc/repart/early-modules").read_text(), "loop\n")
            self.assertEqual((destination / "lib/modules" / release / "modules.builtin").read_text(),
                             builtin_index)

    @unittest.skipUnless(shutil.which("dpkg-query"), "native dpkg-query is unavailable")
    def test_debian_kernel_ownership_uses_only_matching_usrmerge_aliases(self):
        release = "5.15.0-203-generic"
        version = "5.15.0-203.213"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            modules = root / "usr/lib/modules" / release
            modules.mkdir(parents=True)
            (modules / "modules.builtin").touch()
            (root / "lib").symlink_to("usr/lib", target_is_directory=True)
            image = root / "boot" / f"vmlinuz-{release}"
            image.parent.mkdir()
            image.touch()
            database = root / "var/lib/dpkg"
            (database / "info").mkdir(parents=True)
            packages = {
                f"linux-image-{release}": f"/boot/vmlinuz-{release}",
                f"linux-modules-{release}": f"/lib/modules/{release}/modules.builtin",
            }
            records = []
            for name, path in packages.items():
                (database / "info" / f"{name}.list").write_text(path + "\n")
                records.append(f"Package: {name}\nStatus: install ok installed\n"
                               f"Architecture: amd64\nVersion: {version}\n\n")
            (database / "status").write_text("".join(records))
            kernel = native_image.Kernel(root, release, image, modules, modules / "config")

            receipt = native_image.package_owner(kernel, {"id": "ubuntu"})
            self.assertEqual(receipt["packages"], [f"installed {name}={version}" for name in packages])

            (root / "lib").unlink()
            independent_modules = root / "lib/modules" / release
            independent_modules.mkdir(parents=True)
            (independent_modules / "modules.builtin").touch()
            with self.assertRaisesRegex(ValueError, "not owned by an installed native kernel DEB"):
                native_image.package_owner(kernel, {"id": "ubuntu"})

    def test_native_package_families_and_ambiguous_identity(self):
        self.assertEqual(repositories._distribution_values({"id": "amzn", "version_id": "2"}),
                         ("amzn", "rpm"))
        self.assertEqual(repositories._distribution_values({"ID": "ubuntu", "ID_LIKE": "debian"}),
                         ("ubuntu", "deb"))
        with self.assertRaisesRegex(repositories.RepositoryError, "ambiguous"):
            repositories._distribution_values({"id": "fedora", "id_like": "debian"})
        with self.assertRaisesRegex(repositories.RepositoryError, "unsupported"):
            repositories._distribution_values({"id": "arch"})

    def test_debian_cryptsetup_command_uses_the_binary_package(self):
        self.assertEqual(repositories.DEB_PROGRAM_PACKAGES["cryptsetup"], "cryptsetup-bin")

    def test_debian_emulator_virtualization_probe_uses_systemd_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            with (patch("native_repositories.shutil.which", return_value="/usr/bin/tool"),
                  patch("native_repositories._verify_apt_sources"),
                  patch("native_repositories._debian_candidate_version", return_value="1.0"),
                  patch("native_repositories._debian_package_info", return_value=None),
                  patch("native_repositories._run", return_value=SimpleNamespace(returncode=0)),
                  patch("native_repositories._apt_download", return_value=[]) as download):
                source, packages = repositories._debian_userspace_stage(
                    work, {"id": "ubuntu"}, ["systemd-detect-virt"], [],
                )

        self.assertEqual(download.call_args.args[2], [("systemd", "1.0")])
        self.assertTrue(download.call_args.kwargs["isolated_status"])
        self.assertEqual(packages, [])
        self.assertEqual(source["manager"], "apt-get")

    def test_destination_must_be_private_empty_and_caller_owned(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "stage"
            destination.mkdir(mode=0o700)
            self.assertEqual(repositories._validate_destination(destination), destination.resolve())
            (destination / "occupied").touch()
            with self.assertRaisesRegex(repositories.RepositoryError, "empty"):
                repositories._validate_destination(destination)

    def test_destination_check_avoids_newer_path_stat_keyword(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "stage"
            destination.mkdir(mode=0o700)
            original_stat = Path.stat

            def python37_compatible_stat(path, *args, **kwargs):
                self.assertNotIn("follow_symlinks", kwargs)
                return original_stat(path, *args, **kwargs)

            with patch.object(Path, "stat", new=python37_compatible_stat):
                self.assertEqual(repositories._validate_destination(destination), destination.resolve())


class CommandEnvironmentTest(unittest.TestCase):
    def test_apt_config_cannot_override_native_sources_or_trust(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "untrusted-apt.conf"
            config.write_text(
                'Dir::Etc::sourcelist "/tmp/untrusted.list";\n'
                'Acquire::AllowInsecureRepositories "true";\n',
                encoding="ascii",
            )
            with patch.dict(os.environ, {
                "APT_CONFIG": str(config),
                "HTTPS_PROXY": "http://proxy.example.invalid:8080",
                "CURL_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt",
            }, clear=True):
                environment = repositories._command_environment(Path(temporary))
            self.assertNotIn("APT_CONFIG", environment)
            self.assertEqual(environment["HTTPS_PROXY"], "http://proxy.example.invalid:8080")
            self.assertEqual(environment["CURL_CA_BUNDLE"], "/etc/ssl/certs/ca-certificates.crt")


class SafeExtractionTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-repo-extract-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "root"
        self.root.mkdir(mode=0o700)

    @unittest.skipUnless(os.geteuid() == 0, "package ownership extraction requires root")
    def test_stream_extracts_files_symlinks_and_hardlinks_inside_root(self):
        archive = _archive([
            {"name": "usr/bin", "kind": "directory", "mode": 0o755},
            {"name": "usr/bin/source", "kind": "file", "data": b"payload", "mode": 0o755},
            {"name": "usr/bin/linked", "kind": "hardlink", "target": "usr/bin/source"},
            {"name": "alias", "kind": "symlink", "target": "/usr/bin"},
            {"name": "alias/copied", "kind": "file", "data": b"contained"},
        ])
        repositories._extract_tar_stream(archive, "fixture.rpm", self.root)
        source = self.root / "usr/bin/source"
        hardlink = self.root / "usr/bin/linked"
        self.assertEqual(source.read_bytes(), b"payload")
        self.assertEqual(hardlink.stat().st_ino, source.stat().st_ino)
        self.assertEqual((self.root / "usr/bin/copied").read_bytes(), b"contained")
        self.assertTrue((self.root / "alias").is_symlink())

    @unittest.skipUnless(os.geteuid() == 0, "package ownership extraction requires root")
    def test_rpm2archive_reads_rpm_from_stdin_and_uses_safe_tar_extractor(self):
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)
        package = Path(self.temporary.name) / "sample.rpm"
        package.write_bytes(b"verified repository RPM bytes")
        archive = _archive([
            {"name": "usr/bin", "kind": "directory", "mode": 0o755},
            {"name": "usr/bin/repart", "kind": "file", "data": b"native payload"},
        ])
        archive_bytes = gzip.compress(archive.read(), mtime=0)
        self.assertTrue(archive_bytes.startswith(b"\x1f\x8b\x08"))

        def rpm2archive(command, **kwargs):
            self.assertEqual(command, ["/usr/bin/rpm2archive", "-"])
            self.assertEqual(kwargs["cwd"], work)
            self.assertEqual(kwargs["stdin"].read(), package.read_bytes())
            self.assertEqual(kwargs["timeout"], 1800)
            self.assertFalse(kwargs["check"])
            kwargs["stdout"].write(archive_bytes)
            return SimpleNamespace(returncode=0, stderr="")

        with patch.object(repositories.shutil, "which", return_value="/usr/bin/rpm2archive"), \
                patch.object(repositories.subprocess, "run", side_effect=rpm2archive):
            repositories._extract_rpm(work, package, self.root)

        self.assertEqual((self.root / "usr/bin/repart").read_bytes(), b"native payload")
        self.assertFalse((work / "rpm-archives").exists())

    def test_rpm2archive_nonzero_exit_is_reported(self):
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)
        package = Path(self.temporary.name) / "broken.rpm"
        package.write_bytes(b"invalid rpm")
        with (patch.object(repositories.shutil, "which", return_value="/usr/bin/rpm2archive"),
              patch.object(repositories.subprocess, "run",
                           return_value=SimpleNamespace(returncode=2, stderr="unsupported option"))):
            with self.assertRaisesRegex(
                    repositories.RepositoryError,
                    r"rpm2archive failed for broken\.rpm: unsupported option"):
                repositories._extract_rpm(work, package, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_rpm2archive_reports_temporary_archive_creation_failure(self):
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)
        package = Path(self.temporary.name) / "sample.rpm"
        package.write_bytes(b"verified repository RPM bytes")
        with (patch.object(repositories.shutil, "which", return_value="/usr/bin/rpm2archive"),
              patch.object(repositories.tempfile, "TemporaryFile",
                           side_effect=OSError("no space left on device"))):
            with self.assertRaisesRegex(
                    repositories.RepositoryError,
                    r"could not create temporary archive for sample\.rpm: no space left on device"):
                repositories._extract_rpm(work, package, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_archive_path_traversal_is_rejected(self):
        with self.assertRaisesRegex(repositories.RepositoryError, "escapes"):
            repositories._extract_tar_stream(
                _archive([{"name": "../escaped", "kind": "file", "data": b"no"}]),
                "hostile.deb", self.root,
            )
        self.assertFalse((Path(self.temporary.name) / "escaped").exists())

    def test_link_that_leaves_staged_root_is_rejected(self):
        with self.assertRaisesRegex(repositories.RepositoryError, "link escapes"):
            repositories._extract_tar_stream(
                _archive([{"name": "outside", "kind": "symlink", "target": "../../../../tmp"}]),
                "hostile.rpm", self.root,
            )

    def test_relative_usrmerge_target_directory_is_created(self):
        (self.root / "usr").mkdir()
        (self.root / "sbin").symlink_to("usr/sbin")
        created = repositories._complete_root_symlink_targets(self.root)
        self.assertEqual(created, ["/usr/sbin"])
        self.assertTrue((self.root / "usr/sbin").is_dir())

    def test_kernel_validation_does_not_follow_absolute_module_link_into_host(self):
        release = "test-release"
        (self.root / "boot").mkdir()
        (self.root / "boot/vmlinuz-test-release").write_bytes(b"kernel")
        (self.root / "boot/config-test-release").write_text("CONFIG_TEST=y\n", encoding="ascii")
        module_root = self.root / "usr/lib/modules" / release
        module_root.mkdir(parents=True)
        outside = Path(self.temporary.name) / "outside-host-tree"
        (outside / "x86").mkdir(parents=True)
        (outside / "x86/host-only.ko").write_bytes(b"must not be inspected")
        (module_root / "kernel").symlink_to(outside)
        with self.assertRaisesRegex(repositories.RepositoryError, "loadable modules"):
            repositories._validate_kernel_tree(self.root, release)


class PackageMetadataTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-repo-metadata-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "root"
        self.root.mkdir(mode=0o700)

    def test_rpm_signature_accepts_current_fingerprint_output(self):
        response = type("Result", (), {
            "returncode": 0,
            "stdout": "Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: "
                      "4f50a6114cd5c6976a7f1179655a4b02f577861e: OK\n",
            "stderr": "Header SHA256 digest: OK\nPayload SHA256 digest: OK\n",
        })()
        with patch.object(repositories, "_run", return_value=response):
            result = repositories._verify_rpm_signature(Path("/tmp"), Path("sample.rpm"))
        self.assertTrue(result["verified"])
        self.assertEqual(result["method"], "rpmkeys --checksig --verbose")
        self.assertEqual(result["signing_key_fingerprint"], "4f50a6114cd5c6976a7f1179655a4b02f577861e")

    def test_rpm_digest_without_openpgp_signature_is_rejected(self):
        response = type("Result", (), {"returncode": 0, "stdout": "", "stderr": "Payload SHA256 digest: OK"})()
        with patch.object(repositories, "_run", return_value=response):
            with self.assertRaisesRegex(repositories.RepositoryError, "signature verification failed"):
                repositories._verify_rpm_signature(Path("/tmp"), Path("unsigned.rpm"))

    def test_apt_policy_records_candidate_release(self):
        output = """xfsprogs:
  Installed: (none)
  Candidate: 6.13.0-1
  Version table:
  *** 6.13.0-1 500
        500 https://deb.example.invalid/debian stable/main amd64 Packages
            release o=Debian,a=stable,n=stable,l=Debian,c=main,b=amd64
"""
        response = type("Result", (), {"returncode": 0, "stdout": output, "stderr": ""})()
        with patch.object(repositories, "_run", return_value=response):
            self.assertEqual(repositories._debian_candidate_sources(Path("/tmp"), "xfsprogs", "6.13.0-1"),
                             ["o=Debian,a=stable,n=stable,l=Debian,c=main,b=amd64"])

    def test_debian_receipt_labels_repository_list_as_candidates(self):
        package = Path("cryptsetup-bin_2.7.5-2_amd64.deb")
        with patch.object(repositories, "_debian_archive_info", return_value={
            "package": "cryptsetup-bin", "version": "2:2.7.5-2", "architecture": "amd64",
        }), patch.object(repositories, "_sha256", return_value="0123456789abcdef"), \
                patch.object(repositories, "_debian_candidate_sources", return_value=["main", "updates"]):
            receipt = repositories._debian_receipt(Path("/tmp"), package)
        self.assertEqual(receipt["candidate_repositories"], ["main", "updates"])
        self.assertNotIn("repositories", receipt)

    def test_single_file_python_module_is_detected(self):
        packages = self.root / "usr/lib/python3.15/site-packages"
        packages.mkdir(parents=True)
        (packages / "six.py").write_text("VERSION = 'test'\n", encoding="utf-8")
        self.assertTrue(repositories._python_module_present(self.root, "six"))

    def test_missing_requirement_probe_reports_only_missing_native_inputs(self):
        missing = repositories.missing_userspace_requirements(
            self.root, ["python3", "mkfs.fat"], ["botocore"],
        )
        self.assertEqual(missing, ["ca-certificates", "mkfs.fat", "python3>=3.7", "python:botocore"])


class RpmManagerTest(unittest.TestCase):
    def test_dnf5_batches_command_paths_and_preserves_path_precedence(self):
        programs = ["fsck.fat", "mkfs.fat", "fatlabel"]
        paths = [f"/{directory}/{program}" for program in programs
                 for directory in repositories.PROGRAM_DIRECTORIES]

        def package(name, version, repository, files):
            return (f"{name}\t0\t{version}\t1.fc45\tx86_64\t{repository}\n"
                    "__REPARTURE_FILES_BEGIN__\n" + "\n".join(files)
                    + "\n__REPARTURE_FILES_END__\n")

        output = package("fsck-alternate", "1", "thirdparty", ["/usr/bin/fsck.fat"])
        output += package("dosfstools", "4.2", "fedora", [
            "/usr/sbin/fsck.fat", "/usr/sbin/mkfs.fat", "/usr/sbin/fatlabel",
        ])
        response = SimpleNamespace(returncode=0, stdout=output, stderr="")
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(repositories, "_native_program", return_value=None), \
                patch.object(repositories, "_dnf_options", return_value=[]), \
                patch.object(repositories, "_run", return_value=response) as run, \
                patch.object(repositories, "_rpm_repoquery") as per_path_query:
            manager = {"query": "/usr/bin/dnf5", "query_kind": "dnf5"}
            providers = repositories._rpm_command_path_candidates(
                Path(temporary), manager, programs,
            )
            self.assertEqual(run.call_count, 1)
            command = run.call_args.args[0]
            self.assertIn("--whatprovides=" + ",".join(paths), command)
            self.assertEqual(providers["/usr/sbin/mkfs.fat"][0]["repository"], "fedora")
            selected = {
                program: repositories._rpm_command_identity(
                    Path(temporary), manager, program, "x86_64", providers,
                )
                for program in ("fsck.fat", "mkfs.fat", "fatlabel")
            }
            per_path_query.assert_not_called()

        self.assertEqual(selected["fsck.fat"]["name"], "fsck-alternate")
        self.assertEqual(selected["mkfs.fat"]["name"], "dosfstools")
        self.assertEqual(selected["fatlabel"]["name"], "dosfstools")

    def test_amazon_linux_yumdownloader_requires_resolve_and_alldeps(self):
        tools = {
            "dnf5": None, "dnf": None, "yum": "/usr/bin/yum",
            "repoquery": "/usr/bin/repoquery", "yumdownloader": "/usr/bin/yumdownloader",
        }
        with tempfile.TemporaryDirectory() as temporary:
            response = SimpleNamespace(returncode=0, stdout="--resolve\n--alldeps\n", stderr="")
            with patch.object(repositories.shutil, "which", side_effect=lambda name: tools.get(name)), \
                    patch.object(repositories, "_run", return_value=response):
                manager = repositories._rpm_manager(Path(temporary))
        self.assertEqual(manager["download_kind"], "yumdownloader")
        self.assertEqual(Path(manager["download"]).name, "yumdownloader")
        self.assertEqual(Path(manager["query"]).name, "repoquery")

    def test_amazon_linux_refuses_incomplete_yumdownloader(self):
        tools = {
            "dnf5": None, "dnf": None, "yum": "/usr/bin/yum",
            "repoquery": "/usr/bin/repoquery", "yumdownloader": "/usr/bin/yumdownloader",
        }
        response = SimpleNamespace(returncode=0, stdout="--resolve\n", stderr="")
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(repositories.shutil, "which", side_effect=lambda name: tools.get(name)), \
                    patch.object(repositories, "_run", return_value=response):
                with self.assertRaisesRegex(repositories.RepositoryError, "--resolve and --alldeps"):
                    repositories._rpm_manager(Path(temporary))


class UekModulePackageMapTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="uek-module-map-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "root"
        self.root.mkdir(mode=0o700)
        self.release = "6.12.0-204.92.4.2.el9uek.x86_64"
        self.identity = {
            "name": "kernel-uek-core", "epoch": 0, "version": "6.12.0",
            "release": "204.92.4.2.el9uek", "architecture": "x86_64",
        }
        self.core_spec = "kernel-uek-core-6.12.0-204.92.4.2.el9uek.x86_64"
        self.module_core_spec = "kernel-uek-modules-core-6.12.0-204.92.4.2.el9uek.x86_64"
        self.modules_spec = "kernel-uek-modules-6.12.0-204.92.4.2.el9uek.x86_64"
        self.package = Path(self.temporary.name) / (self.core_spec + ".rpm")
        self.package.write_bytes(b"verified kernel core RPM")
        self.map_member = f"/lib/modules/{self.release}/modules.packages"
        self.map_path = self.root / self.map_member.lstrip("/")
        self.map_path.parent.mkdir(parents=True)

    def read_map(self, content):
        self.map_path.write_text(content, encoding="ascii")
        with patch.object(repositories, "_run", return_value=SimpleNamespace(
                returncode=0, stdout=self.map_member + "\n", stderr="")):
            return repositories._rpm_uek_module_package_map(
                Path(self.temporary.name), self.root, self.release,
                self.identity, self.package,
            )

    def test_map_selects_exact_component_for_required_module(self):
        module_map = self.read_map(
            "nls_iso8859-1 " + self.modules_spec + "\n"
            "tsm " + self.module_core_spec + "\n"
            "tsm " + self.modules_spec + "\n"
        )
        supplemental, selection = repositories._rpm_module_component_specs(
            module_map, self.root, self.identity, self.release,
            ["nls_iso8859-1"], {self.core_spec, self.module_core_spec},
        )
        self.assertEqual(supplemental, [self.modules_spec])
        self.assertEqual(selection["nls_iso8859-1"]["supplemental"], self.modules_spec)
        self.assertEqual(module_map["artifact_member"], self.map_member)
        self.assertEqual(module_map["sha256"], repositories._sha256(self.map_path))

    def test_map_accepts_hyphen_underscore_module_name_equivalence(self):
        module_map = self.read_map("nls_iso8859-1 " + self.modules_spec + "\n")
        supplemental, _ = repositories._rpm_module_component_specs(
            module_map, self.root, self.identity, self.release,
            ["nls_iso8859_1"], {self.core_spec, self.module_core_spec},
        )
        self.assertEqual(supplemental, [self.modules_spec])

    def test_conflicting_missing_module_provider_is_refused(self):
        module_map = self.read_map(
            "tsm " + self.module_core_spec + "\n"
            "tsm " + self.modules_spec + "\n"
        )
        with self.assertRaisesRegex(repositories.RepositoryError, "conflicting providers.*tsm"):
            repositories._rpm_module_component_specs(
                module_map, self.root, self.identity, self.release, ["tsm"],
                {self.core_spec},
            )

    def test_conflicting_map_uses_provider_already_in_verified_downloads(self):
        module_map = self.read_map(
            "tsm " + self.module_core_spec + "\n"
            "tsm " + self.modules_spec + "\n"
        )
        supplemental, selection = repositories._rpm_module_component_specs(
            module_map, self.root, self.identity, self.release, ["tsm"],
            {self.core_spec, self.module_core_spec},
        )
        self.assertEqual(supplemental, [])
        self.assertEqual(selection["tsm"]["already_available"], [self.module_core_spec])

    def test_unknown_required_module_is_refused(self):
        module_map = self.read_map("nls_iso8859-1 " + self.modules_spec + "\n")
        with self.assertRaisesRegex(repositories.RepositoryError, "does not identify required module fake_driver"):
            repositories._rpm_module_component_specs(
                module_map, self.root, self.identity, self.release, ["fake_driver"],
                {self.core_spec},
            )

    def test_builtin_required_module_needs_no_component_package(self):
        module_map = self.read_map("nls_iso8859-1 " + self.modules_spec + "\n")
        builtin = self.root / "lib/modules" / self.release / "modules.builtin"
        builtin.write_text("kernel/drivers/virtio/virtio_pci.ko\n", encoding="ascii")
        supplemental, selection = repositories._rpm_module_component_specs(
            module_map, self.root, self.identity, self.release, ["virtio_pci"],
            {self.core_spec},
        )
        self.assertEqual(supplemental, [])
        self.assertEqual(selection["virtio_pci"]["already_available"], ["builtin"])

    def test_unsafe_required_module_name_is_rejected(self):
        with self.assertRaisesRegex(repositories.RepositoryError, "invalid required kernel module"):
            repositories._required_rpm_modules(["../escape"])

    def test_unsafe_map_names_and_wrong_build_records_are_rejected(self):
        invalid_maps = (
            ("../escape " + self.modules_spec + "\n", "unsafe module name"),
            ("nls_iso8859-1 ../escape\n", "different kernel build"),
            ("nls_iso8859-1 kernel-uek-modules-6.12.0-204.92.4.3.el9uek.x86_64\n",
             "different kernel build"),
        )
        for content, reason in invalid_maps:
            with self.subTest(content=content):
                with self.assertRaisesRegex(repositories.RepositoryError, reason):
                    self.read_map(content)

    def test_wrong_component_architecture_is_rejected_by_map(self):
        content = "nls_iso8859-1 kernel-uek-modules-6.12.0-204.92.4.2.el9uek.aarch64\n"
        with self.assertRaisesRegex(repositories.RepositoryError, "different kernel build"):
            self.read_map(content)

    def test_already_downloaded_component_needs_no_supplemental_package(self):
        module_map = self.read_map("nls_iso8859-1 " + self.modules_spec + "\n")
        supplemental, selection = repositories._rpm_module_component_specs(
            module_map, self.root, self.identity, self.release,
            ["nls_iso8859-1"], {self.core_spec, self.modules_spec},
        )
        self.assertEqual(supplemental, [])
        self.assertEqual(selection["nls_iso8859-1"]["already_available"], [self.modules_spec])

    def test_supplemental_exact_package_query_uses_the_mapped_nevra(self):
        candidate = {
            "name": "kernel-uek-modules", "epoch": 0, "version": "6.12.0",
            "release": "204.92.4.2.el9uek", "architecture": "x86_64", "repository": "ol9_UEKR8",
        }
        with patch.object(repositories, "_rpm_repoquery", return_value=[candidate]) as query:
            identity = repositories._rpm_module_component_identity(
                Path(self.temporary.name), {"query": "/usr/bin/dnf", "query_kind": "dnf"}, self.modules_spec,
            )
        query.assert_called_once_with(
            Path(self.temporary.name), {"query": "/usr/bin/dnf", "query_kind": "dnf"}, [self.modules_spec],
        )
        self.assertEqual(repositories._rpm_package_spec(identity), self.modules_spec)

    def test_module_component_query_refuses_a_different_nevra(self):
        candidate = {
            "name": "kernel-uek-modules", "epoch": 0, "version": "6.12.0",
            "release": "204.92.4.3.el9uek", "architecture": "x86_64", "repository": "ol9_UEKR8",
        }
        with patch.object(repositories, "_rpm_repoquery", return_value=[candidate]):
            with self.assertRaisesRegex(repositories.RepositoryError, "exact module component"):
                repositories._rpm_module_component_identity(
                    Path(self.temporary.name), {"query": "/usr/bin/dnf", "query_kind": "dnf"}, self.modules_spec,
                )

    def test_exact_component_download_does_not_resolve_package_dependencies(self):
        work = Path(self.temporary.name) / "work"
        package_dir = work / "packages"
        package_dir.mkdir(parents=True, mode=0o700)
        package_path = package_dir / (self.modules_spec + ".rpm")
        identity = {
            "name": "kernel-uek-modules", "epoch": 0, "version": "6.12.0",
            "release": "204.92.4.2.el9uek", "architecture": "x86_64",
        }

        def download(command, **_kwargs):
            self.assertIn("download", command)
            self.assertNotIn("--resolve", command)
            self.assertNotIn("--alldeps", command)
            self.assertIn("--refresh", command)
            self.assertIn(self.modules_spec, command)
            package_path.write_bytes(b"signed matching component")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        manager = {"download": "/usr/bin/dnf", "download_kind": "dnf"}
        with patch.object(repositories, "_dnf_options", return_value=[]), \
                patch.object(repositories, "_run", side_effect=download), \
                patch.object(repositories, "_package_identity_from_rpm", return_value=identity):
            result = repositories._download_rpm_packages(
                work, package_dir, manager, [identity], resolve=False,
            )
        self.assertEqual(result, [package_path])

    def test_exact_component_download_rejects_unrequested_dependencies(self):
        work = Path(self.temporary.name) / "work"
        package_dir = work / "packages"
        package_dir.mkdir(parents=True, mode=0o700)
        component_path = package_dir / (self.modules_spec + ".rpm")
        firmware_path = package_dir / "linux-firmware.rpm"
        identity = {
            "name": "kernel-uek-modules", "epoch": 0, "version": "6.12.0",
            "release": "204.92.4.2.el9uek", "architecture": "x86_64",
        }
        firmware_identity = {
            "name": "linux-firmware", "epoch": 0, "version": "20250203",
            "release": "999.38", "architecture": "noarch",
        }

        def download(_command, **_kwargs):
            component_path.write_bytes(b"component RPM")
            firmware_path.write_bytes(b"unrequested firmware RPM")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def package_identity(_work, path):
            return identity if path == component_path else firmware_identity

        with patch.object(repositories, "_dnf_options", return_value=[]), \
                patch.object(repositories, "_run", side_effect=download), \
                patch.object(repositories, "_package_identity_from_rpm", side_effect=package_identity):
            with self.assertRaisesRegex(repositories.RepositoryError, "unrequested packages.*linux-firmware"):
                repositories._download_rpm_packages(
                    work, package_dir,
                    {"download": "/usr/bin/dnf", "download_kind": "dnf"},
                    [identity], resolve=False,
                )

    def test_supplemental_module_requires_all_resolved_dependencies(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/fs/nls/nls_iso8859-1.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("", encoding="ascii")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="nls_iso8859-1\n")
            if arguments[:3] == ["modinfo", "-F", "depends"]:
                return SimpleNamespace(stdout="missing_dependency\n")
            if arguments[:3] == ["modinfo", "-F", "firmware"]:
                return SimpleNamespace(stdout="")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            with self.assertRaisesRegex(repositories.RepositoryError,
                                        "dependencies outside its authenticated package set: missing_dependency"):
                repositories._verify_supplemental_module_closure(
                    work, self.root, release, ["nls_iso8859-1"],
                )

    def test_supplemental_module_rejects_a_different_resolved_driver(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/drivers/misc/other_driver.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("", encoding="ascii")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="other_driver\n")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            with self.assertRaisesRegex(
                    repositories.RepositoryError,
                    "nls_iso8859-1 did not resolve to its mapped module name"):
                repositories._verify_supplemental_module_closure(
                    work, self.root, release, ["nls_iso8859-1"],
                )

    def test_supplemental_module_accepts_verified_builtin_dependencies(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/fs/nls/nls_iso8859-1.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("kernel/lib/nls/nls_base.ko\n", encoding="ascii")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="nls_iso8859-1\n")
            if arguments[:3] == ["modinfo", "-F", "depends"]:
                return SimpleNamespace(stdout="nls_base\n")
            if arguments[:3] == ["modinfo", "-F", "firmware"]:
                return SimpleNamespace(stdout="")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            result = repositories._verify_supplemental_module_closure(
                work, self.root, release, ["nls_iso8859-1"],
            )
        self.assertEqual(result["nls_iso8859-1"]["modules"], ["nls_iso8859_1"])
        self.assertEqual(result["nls_iso8859-1"]["firmware"], [])

    def test_supplemental_module_refuses_missing_required_firmware(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/net/device.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("", encoding="ascii")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="device\n")
            if arguments[:3] == ["modinfo", "-F", "depends"]:
                return SimpleNamespace(stdout="")
            if arguments[:3] == ["modinfo", "-F", "firmware"]:
                return SimpleNamespace(stdout="vendor/device.bin\n")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            with self.assertRaisesRegex(repositories.RepositoryError,
                                        "requires firmware vendor/device.bin.*not present"):
                repositories._verify_supplemental_module_closure(
                    work, self.root, release, ["device"],
                )

    def test_supplemental_module_verifies_only_selected_firmware(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/net/device.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("", encoding="ascii")
        firmware = self.root / "lib/firmware/vendor/device.bin"
        firmware.parent.mkdir(parents=True)
        firmware.write_bytes(b"selected firmware")
        (self.root / "lib/firmware/unselected/unused.bin").parent.mkdir(parents=True)
        (self.root / "lib/firmware/unselected/unused.bin").write_bytes(b"unselected")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="device\n")
            if arguments[:3] == ["modinfo", "-F", "depends"]:
                return SimpleNamespace(stdout="")
            if arguments[:3] == ["modinfo", "-F", "firmware"]:
                return SimpleNamespace(stdout="vendor/device.bin\n")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            result = repositories._verify_supplemental_module_closure(
                work, self.root, release, ["device"],
            )
        self.assertEqual(result["device"]["modules"], ["device"])
        self.assertEqual(result["device"]["firmware"], ["lib/firmware/vendor/device.bin"])

    def test_supplemental_module_refuses_unsafe_firmware_path(self):
        release = self.release
        module_root = self.root / "lib/modules" / release
        module_path = module_root / "kernel/net/device.ko.xz"
        module_path.parent.mkdir(parents=True)
        module_path.write_bytes(b"module payload")
        (module_root / "modules.builtin").write_text("", encoding="ascii")
        work = Path(self.temporary.name) / "work"
        work.mkdir(mode=0o700)

        def command(arguments, **_kwargs):
            if arguments[0] == "modprobe":
                return SimpleNamespace(returncode=0, stdout=f"insmod {module_path}\n", stderr="")
            if arguments[:3] == ["modinfo", "-F", "name"]:
                return SimpleNamespace(stdout="device\n")
            if arguments[:3] == ["modinfo", "-F", "depends"]:
                return SimpleNamespace(stdout="")
            if arguments[:3] == ["modinfo", "-F", "firmware"]:
                return SimpleNamespace(stdout="../../host-secret.bin\n")
            self.fail(f"unexpected command: {arguments}")

        with patch.object(repositories, "_run", side_effect=command):
            with self.assertRaisesRegex(repositories.RepositoryError, "unsafe firmware path"):
                repositories._verify_supplemental_module_closure(
                    work, self.root, release, ["device"],
                )


class KernelStageRefusalTest(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0 and "microsoft" in platform.release().lower(),
                         "requires the Fedora WSL kernel without native RPM ownership")
    def test_unowned_wsl_kernel_is_refused_before_any_package_download(self):
        values = {}
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {"ID", "VERSION_ID"}:
                values[key.lower()] = value.strip().strip('"')
        with tempfile.TemporaryDirectory(prefix="native-kernel-refusal-") as temporary:
            destination = Path(temporary) / "stage"
            destination.mkdir(mode=0o700)
            with self.assertRaisesRegex(repositories.RepositoryError, "rpm does not own the running kernel"):
                repositories.stage_kernel(destination, values, platform.release())
            self.assertFalse(any(destination.iterdir()))


if __name__ == "__main__":
    unittest.main()
