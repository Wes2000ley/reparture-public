import contextlib
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import bootstrap
import native_image
import native_payload
import native_repositories
import recovery_artifacts


def record(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def ipxe_archive(contents=b"all", *, path="src/Makefile", kind=tarfile.REGTYPE, extra=()):
    result = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=result, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|") as archive:
            root = tarfile.TarInfo("src")
            root.type = tarfile.DIRTYPE
            root.mode = 0o755
            root.uid = root.gid = root.mtime = 0
            root.uname = root.gname = ""
            archive.addfile(root)
            members = [(path, contents, kind), *extra]
            for name, data, member_kind in members:
                member = tarfile.TarInfo(name)
                member.type = member_kind
                member.mode = 0o644
                member.uid = member.gid = member.mtime = 0
                member.uname = member.gname = ""
                if member_kind == tarfile.REGTYPE:
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                else:
                    member.linkname = "target"
                    archive.addfile(member)
    return result.getvalue()


def uki_image(kernel, initrd, cmdline, *, cmdline_nul=False,
              section_offsets=None, duplicate_sections=(), machine=0x8664,
              optional_magic=0x20B, subsystem=10):
    pe_offset = 0x80
    optional_size = 0xF0
    headers_size = 0x400
    sections = [
        (b".text", b"EFI stub"),
        (b".linux", kernel),
        (b".initrd", initrd),
        (b".cmdline", cmdline + (b"\x00" if cmdline_nul else b"")),
    ]
    sections.extend((name, b"duplicate") for name in duplicate_sections)

    raw_offset = headers_size
    headers = []
    for index, (name, payload) in enumerate(sections):
        raw_size = ((len(payload) + 511) // 512) * 512
        offset = raw_offset + (section_offsets or {}).get(name.decode("ascii"), 0)
        header = bytearray(40)
        header[:len(name)] = name
        struct.pack_into("<IIII", header, 8, len(payload), 0x1000 * (index + 1),
                         raw_size, offset)
        headers.append((header, raw_offset, raw_size, payload))
        raw_offset += raw_size

    image = bytearray(raw_offset + 512)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset:pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", image, pe_offset + 4, machine, len(sections),
                     0, 0, 0, optional_size, 0x0022)
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, optional_magic)
    struct.pack_into("<I", optional, 60, headers_size)
    struct.pack_into("<H", optional, 68, subsystem)
    optional_start = pe_offset + 24
    image[optional_start:optional_start + optional_size] = optional
    table_start = optional_start + optional_size
    for index, (header, expected_offset, raw_size, payload) in enumerate(headers):
        header_start = table_start + index * 40
        image[header_start:header_start + 40] = header
        image[expected_offset:expected_offset + len(payload)] = payload
    return bytes(image)


class UkiPayloadTests(unittest.TestCase):
    def setUp(self):
        self.kernel = b"stock x86-64 kernel"
        self.initrd = b"plan-bound initramfs"
        self.cmdline = "quiet console=ttyS0"
        self.cmdline_bytes = self.cmdline.encode("utf-8")

    def _image(self, **kwargs):
        return uki_image(self.kernel, self.initrd, self.cmdline_bytes, **kwargs)

    def test_unsigned_uki_payloads_match_exact_inputs(self):
        for cmdline_nul in (False, True):
            with self.subTest(cmdline_nul=cmdline_nul):
                image = self._image(cmdline_nul=cmdline_nul)
                self.assertIsNone(recovery_artifacts.verify_uki_payload(
                    image, self.kernel, self.initrd, self.cmdline))

    def test_uki_payload_inputs_can_be_files(self):
        with tempfile.TemporaryDirectory(prefix="repart-uki-") as directory:
            root = Path(directory)
            image_path = root / "maintenance.efi"
            kernel_path = root / "vmlinuz"
            initrd_path = root / "initramfs.img"
            image_path.write_bytes(self._image())
            kernel_path.write_bytes(self.kernel)
            initrd_path.write_bytes(self.initrd)
            self.assertIsNone(recovery_artifacts.verify_uki_payload(
                image_path, kernel_path, initrd_path, self.cmdline_bytes))

    def test_shifted_initrd_section_is_rejected(self):
        image = self._image(section_offsets={".initrd": 512})
        with self.assertRaisesRegex(ValueError, r"UKI \.initrd section differs from its input"):
            recovery_artifacts.verify_uki_payload(image, self.kernel, self.initrd, self.cmdline)

    def test_cmdline_and_unsigned_kernel_mismatches_are_rejected(self):
        image = self._image()
        with self.assertRaisesRegex(ValueError, r"UKI \.cmdline section differs from its input"):
            recovery_artifacts.verify_uki_payload(image, self.kernel, self.initrd,
                                                  "quiet console=ttyS1")
        with self.assertRaisesRegex(ValueError, r"UKI \.linux section differs from its input"):
            recovery_artifacts.verify_uki_payload(image, b"other x86-64 kernel", self.initrd, self.cmdline)

    def test_invalid_utf8_command_line_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "UKI command line is not valid UTF-8"):
            recovery_artifacts.verify_uki_payload(self._image(), self.kernel, self.initrd, b"\xff")

    def test_duplicate_required_sections_are_rejected(self):
        image = self._image(duplicate_sections=(b".initrd",))
        with self.assertRaisesRegex(ValueError, r"duplicate \.initrd sections"):
            recovery_artifacts.verify_uki_payload(image, self.kernel, self.initrd, self.cmdline)

    def test_invalid_pe_identity_and_section_bounds_are_rejected(self):
        cases = (
            (self._image(machine=0x14C), "not x86-64"),
            (self._image(optional_magic=0x10B), "not a PE32\\+ image"),
            (self._image(subsystem=3), "not an EFI application"),
            (self._image(section_offsets={".initrd": 0x100000}), "exceeds the image bounds"),
        )
        for image, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError, error):
                    recovery_artifacts.verify_uki_payload(image, self.kernel, self.initrd, self.cmdline)

    def test_invalid_pe_headers_and_missing_sections_are_rejected(self):
        bad_dos = bytearray(self._image())
        bad_dos[:2] = b"ZZ"
        bad_pe = bytearray(self._image())
        bad_pe[0x80:0x84] = b"NOPE"
        bad_offset = bytearray(self._image())
        struct.pack_into("<I", bad_offset, 0x3C, 0xFFFFFFFF)
        missing_cmdline = bytearray(self._image())
        struct.pack_into("<H", missing_cmdline, 0x86, 3)
        cases = (
            (bytes(bad_dos), "no DOS header"),
            (bytes(bad_pe), "no PE signature"),
            (bytes(bad_offset), "PE and COFF headers exceeds the image bounds"),
            (bytes(missing_cmdline), r"missing the \.cmdline section"),
        )
        for image, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError, error):
                    recovery_artifacts.verify_uki_payload(image, self.kernel, self.initrd, self.cmdline)


class RecoveryArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-artifacts-")
        self.root = Path(self.temporary.name)
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.plan = {
            "version": 1,
            "transaction": "0123456789abcdef0123456789abcdef",
            "production_distribution": {
                "id": "al2023", "version_id": "2023", "running_kernel": "6.1.0-test",
            },
            "boot": {"mode": "uefi"},
            "recovery": {"source": "local"},
            "maintenance": {"crypto_policy": "standard"},
            "donor": {"type": "local", "uuid": "1234-ABCD"},
            "network": {},
            "filesystems": {"root": {"type": "ext4"}},
        }
        self._write_generation()

    def tearDown(self):
        self.temporary.cleanup()

    def _write_generation(self, *, kernel=b"kernel original"):
        plan_bytes = json.dumps(self.plan, sort_keys=True).encode()
        base_kernel = kernel
        base_image = b"base maintenance image"
        self.base_kernel = base_kernel
        self.base_image = base_image
        initramfs = b"transaction initramfs"
        maintenance = b"signed maintenance UKI"
        selector = b"EFI selector"
        image_manifest = {
            "version": 1,
            "native_distribution": {"id": "al2023", "version_id": "2023"},
            "kernel_release": "6.1.0-test",
            "crypto_profile": "standard",
            "kernel_packages": {
                "source": "installed", "kernel_release": "6.1.0-test",
                "packages": ["kernel-core-6.1.0-test"],
            },
            "kernel_config": record(b"kernel config"),
            "sources": self._source_manifest(),
            "userspace": {
                "distribution": {"id": "al2023", "version_id": "2023"},
                "programs": self._program_manifest(),
                "python": "3.15.0",
                "python_modules": native_payload.required_python_modules(self.plan),
            },
            "modules": sorted(native_image.plan_modules(self.plan)),
            "compression": "gzip",
            "expanded_initramfs_bytes": 123456,
            "artifacts": {"vmlinuz": record(base_kernel), "base.img": record(base_image)},
        }
        image_bytes = json.dumps(image_manifest, sort_keys=True).encode()
        (self.staging / "plan.json").write_bytes(plan_bytes)
        (self.staging / "image.json").write_bytes(image_bytes)
        (self.staging / "vmlinuz").write_bytes(kernel)
        (self.staging / "initramfs.img").write_bytes(initramfs)
        (self.staging / "maintenance.efi").write_bytes(maintenance)
        (self.staging / "selector.efi").write_bytes(selector)
        plan_hash = recovery_artifacts.plan_digest(self.plan)
        selector_manifest = {
            "version": 1,
            "plan_sha256": plan_hash,
            "asset": "maintenance.efi",
            "asset_sha256": hashlib.sha256(maintenance).hexdigest(),
            "selector_sha256": hashlib.sha256(selector).hexdigest(),
            "bytes": len(selector),
        }
        (self.staging / "selector-manifest.json").write_text(json.dumps(selector_manifest))
        base_sums = "{}  vmlinuz\n{}  base.img\n{}  image.json\n".format(
            hashlib.sha256(base_kernel).hexdigest(),
            hashlib.sha256(base_image).hexdigest(),
            hashlib.sha256(image_bytes).hexdigest(),
        )
        (self.staging / "base-SHA256SUMS").write_text(base_sums)
        (self.staging / "SHA256SUMS").write_text("staging checksums are replaced at publication\n")

    def _source_manifest(self):
        source_root = Path(recovery_artifacts.__file__).resolve().parent
        paths = recovery_artifacts._runtime_source_paths()
        for name in ("native_image.py", "native_payload.py", "make-image.sh", "native_repositories.py"):
            paths[name] = source_root / name
        return {name: record(path.read_bytes()) for name, path in paths.items()}

    def _program_manifest(self):
        names = set(native_payload.required_program_names(self.plan)) | {"udevadm"}
        return {
            name: {"path": f"/usr/bin/{name}", "sha256": "a" * 64}
            for name in sorted(names)
        }

    def _publish(self, name="generation"):
        output = self.root / name
        approval = recovery_artifacts.publish_generation(self.staging, output, self.plan)
        return output, approval

    def _write_prebuilt_native_base(self, name="native-base"):
        base = self.root / name
        base.mkdir(mode=0o700)
        image_bytes = (self.staging / "image.json").read_bytes()
        (base / "image.json").write_bytes(image_bytes)
        (base / "vmlinuz").write_bytes(self.base_kernel)
        (base / "base.img").write_bytes(self.base_image)
        sums = "{}  vmlinuz\n{}  base.img\n{}  image.json\n".format(
            hashlib.sha256(self.base_kernel).hexdigest(),
            hashlib.sha256(self.base_image).hexdigest(),
            hashlib.sha256(image_bytes).hexdigest(),
        )
        (base / "SHA256SUMS").write_text(sums, encoding="ascii")
        return base, hashlib.sha256(image_bytes).hexdigest()

    def _write_bios_generation(self, *, trial_env=None, production_grub=None):
        self.plan["boot"] = {"mode": "bios"}
        if production_grub is not None:
            self.plan["boot"]["production_grub"] = production_grub
        self._write_generation()
        for name in ("maintenance.efi", "selector.efi", "selector-manifest.json"):
            with contextlib.suppress(FileNotFoundError):
                (self.staging / name).unlink()
        core = b"native BIOS selector"
        (self.staging / "bios-selector.bin").write_bytes(core)
        record = bootstrap.bios_artifact_record(
            self.plan, self.staging, core, trial_env=trial_env,
        )
        (self.staging / "bios-selector.json").write_text(json.dumps(record))
        return record

    def test_bios_trial_filesystem_identity_is_bound_into_activation(self):
        trial_env = bootstrap.bios_trial_environment(
            self.plan,
            ("12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "xfs"),
        )
        record = self._write_bios_generation(trial_env=trial_env)
        self.assertEqual(record["version"], 2)
        generation, approval = self._publish("bios-trial")
        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            saved = json.loads((private / "bios-selector.json").read_bytes())
            self.assertEqual(saved["trial_env"], trial_env)

    def test_bios_activation_requires_the_plan_bound_grub_filesystem_and_module(self):
        production_grub = {
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "config": "/boot/grub2/grub.cfg", "filesystem": "xfs",
        }
        self.plan["boot"] = {"mode": "bios", "production_grub": production_grub}
        trial_env = bootstrap.bios_trial_environment(
            self.plan, (production_grub["uuid"], production_grub["config"], production_grub["filesystem"]),
        )
        record = self._write_bios_generation(trial_env=trial_env, production_grub=production_grub)
        image = json.loads((self.staging / "image.json").read_bytes())
        self.assertIn("xfs", image["modules"])
        base, base_sha256 = self._write_prebuilt_native_base("bios-native-base")
        private = self.root / "private"
        private.mkdir(mode=0o700)
        recovery_artifacts.copy_verified_native_base(
            base, private / "base", self.plan, base_sha256,
            required_modules=native_image.plan_modules(self.plan),
            required_programs=native_payload.required_program_names(self.plan),
            required_python_modules=native_payload.required_python_modules(self.plan),
        )
        generation, approval = self._publish("bios-plan-bound-trial")
        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            saved = json.loads((private / "bios-selector.json").read_bytes())
            self.assertEqual(saved["trial_env"], trial_env)

    def test_bios_activation_rejects_trial_filesystem_different_from_the_plan(self):
        production_grub = {
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "config": "/boot/grub2/grub.cfg", "filesystem": "xfs",
        }
        self.plan["boot"] = {"mode": "bios", "production_grub": production_grub}
        trial_env = bootstrap.bios_trial_environment(
            self.plan, (production_grub["uuid"], production_grub["config"], production_grub["filesystem"]),
        )
        record = self._write_bios_generation(trial_env=trial_env, production_grub=production_grub)
        record["trial_env"]["filesystem"] = "ext4"
        (self.staging / "bios-selector.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "differs from the plan-approved GRUB storage"):
            self._publish("bios-mismatched-trial")

    def test_bios_v1_activation_remains_readable_for_active_legacy_transactions(self):
        record = self._write_bios_generation()
        self.assertEqual(record["version"], 1)
        generation, approval = self._publish("bios-legacy")
        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            self.assertEqual(json.loads((private / "bios-selector.json").read_bytes())["version"], 1)

    def test_publication_binds_complete_generation_and_returns_private_install_snapshot(self):
        generation, approval = self._publish()
        self.assertNotEqual(approval, recovery_artifacts.plan_digest(self.plan))
        activation = json.loads((generation / recovery_artifacts.MANIFEST_NAME).read_bytes())
        self.assertEqual(activation["plan"]["sha256"], recovery_artifacts.plan_digest(self.plan))
        self.assertEqual(activation["base_image"]["kernel_release"], "6.1.0-test")
        self.assertIn("vmlinuz", activation["files"])

        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            self.assertEqual((private / "selector.efi").read_bytes(), b"EFI selector")
            (generation / "selector.efi").chmod(0o644)
            (generation / "selector.efi").write_bytes(b"replacement during use")
            self.assertEqual((private / "selector.efi").read_bytes(), b"EFI selector")

    def test_publication_does_not_require_nofollow_chmod(self):
        chmod = os.chmod

        def native_chmod(path, mode, *, follow_symlinks=True):
            if not follow_symlinks:
                raise NotImplementedError("chmod: follow_symlinks unavailable on this platform")
            chmod(path, mode)

        with mock.patch.object(recovery_artifacts.os, "chmod", side_effect=native_chmod):
            generation, approval = self._publish()

        self.assertEqual(generation.stat().st_mode & 0o777, 0o555)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o444 for path in generation.iterdir()))
        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            self.assertEqual((private / "selector.efi").stat().st_mode & 0o777, 0o400)

    def test_full_activation_scratch_reports_location_and_cleans_private_copy(self):
        generation, approval = self._publish()
        scratch = self.root / "activation-scratch"
        scratch.mkdir()
        with mock.patch.object(recovery_artifacts, "_scan_file",
                               side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with self.assertRaisesRegex(ValueError, "insufficient space to stage") as error:
                with recovery_artifacts.verified_generation(generation, self.plan, approval, scratch=scratch):
                    self.fail("an incomplete snapshot must not reach the installer")
        self.assertIn(str(scratch), str(error.exception))
        self.assertEqual(list(scratch.iterdir()), [])

    def test_full_publication_output_reports_the_target_and_keeps_the_source(self):
        destination = self.root / "generation"
        initial = sorted(path.name for path in self.staging.iterdir())
        scan = recovery_artifacts._scan_file

        def fail_copy(fd, name, target=None, **kwargs):
            if target is not None:
                raise OSError(errno.ENOSPC, "No space left on device")
            return scan(fd, name, target, **kwargs)

        with mock.patch.object(recovery_artifacts, "_scan_file", side_effect=fail_copy):
            with self.assertRaisesRegex(ValueError, "insufficient space to publish activation") as error:
                self._publish()
        self.assertIn(str(destination), str(error.exception))
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".generation.*")), [])
        self.assertEqual(sorted(path.name for path in self.staging.iterdir()), initial)

    def test_joint_manifest_and_artifact_replacement_fails_original_approval(self):
        first, first_approval = self._publish("first")
        self._write_generation(kernel=b"kernel replacement")
        second, _ = self._publish("second")
        for name in (recovery_artifacts.MANIFEST_NAME, "SHA256SUMS", "vmlinuz"):
            (first / name).chmod(0o644)
            shutil.copyfile(second / name, first / name)
        with self.assertRaisesRegex(ValueError, "approval does not match"):
            with recovery_artifacts.verified_generation(first, self.plan, first_approval):
                self.fail("replacement activation unexpectedly verified")

    def _stage_native_repository_kernel(self, name):
        work = self.root / f"{name}-work"
        root = work / "root"
        package_directory = work / "packages"
        (root / "boot").mkdir(parents=True)
        module_path = root / "usr/lib/modules/6.1.0-test"
        module_path.mkdir(parents=True)
        package_directory.mkdir()
        package_bytes = b"staged native kernel package fixture"
        package_path = package_directory / "kernel-core-6.1.0-1.x86_64.rpm"
        package_path.write_bytes(package_bytes)

        signature_text = (
            "Header V4 RSA/SHA256 Signature, key ID 0123abcd: OK\n"
            "key fingerprint: 0123456789abcdef0123456789abcdef01234567\n"
        )
        result = subprocess.CompletedProcess(
            ["rpmkeys", "--checksig", "--verbose", str(package_path)], 0,
            stdout=signature_text, stderr="",
        )
        with mock.patch.object(native_repositories, "_run", return_value=result):
            signature = native_repositories._verify_rpm_signature(work, package_path)

        package_identity = {
            "name": "kernel-core", "epoch": 0, "version": "6.1.0", "release": "1",
            "architecture": "x86_64",
        }
        candidate_repositories = ["fixture-baseos", "fixture-updates"]
        package = {
            **package_identity,
            "nevra": native_repositories._rpm_package_spec(package_identity),
            "artifact": f"packages/{package_path.name}",
            "sha256": hashlib.sha256(package_bytes).hexdigest(),
            "signature": signature,
            "candidate_repositories": candidate_repositories,
        }
        source = {
            "distribution": "al2023",
            "manager": "dnf",
            "candidate_repositories": candidate_repositories,
            "authentication": "native repository GPG verification; RPM payload signatures rechecked",
        }
        destination = self.root / name
        destination.mkdir()
        package_receipt = native_repositories._finish_tree(
            work, destination, source, "6.1.0-test", "6.1.0-test", [package],
            ["boot/vmlinuz", "usr/lib/modules/6.1.0-test"],
        )
        embedded = json.loads(
            (destination / package_receipt["receipt"]).read_text(encoding="utf-8")
        )
        return package_receipt, embedded

    def _write_repository_kernel_image(self, package_receipt):
        image_path = self.staging / "image.json"
        image = json.loads(image_path.read_bytes())
        image["sources"]["native_repositories.py"] = record(
            Path(native_repositories.__file__).read_bytes()
        )
        image["kernel_packages"] = package_receipt
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        base_sums = (self.staging / "base-SHA256SUMS").read_text().splitlines()
        base_sums[-1] = "{}  image.json".format(hashlib.sha256(image_bytes).hexdigest())
        (self.staging / "base-SHA256SUMS").write_text("\n".join(base_sums) + "\n")

    def test_actual_staged_repository_kernel_receipt_is_bound_to_native_release(self):
        package_receipt, embedded = self._stage_native_repository_kernel("native-kernel-stage")
        package_receipt["kernel_release"] = "6.1.0-test"
        self.assertEqual(embedded["schema"], "native-repository-stage/v1")
        self.assertEqual(embedded["source"]["candidate_repositories"], [
            "fixture-baseos", "fixture-updates",
        ])
        self.assertEqual(embedded["packages"][0]["candidate_repositories"], [
            "fixture-baseos", "fixture-updates",
        ])
        self.assertNotIn("repositories", embedded["source"])
        self.assertNotIn("repositories", embedded["packages"][0])

        self._write_repository_kernel_image(package_receipt)
        generation, approval = self._publish()
        with recovery_artifacts.verified_generation(generation, self.plan, approval):
            pass

    def test_repository_kernel_receipt_rejects_legacy_repository_claims(self):
        for location in ("source", "package"):
            with self.subTest(location=location):
                package_receipt, _ = self._stage_native_repository_kernel(
                    f"legacy-{location}-stage"
                )
                package_receipt["kernel_release"] = "6.1.0-test"
                if location == "source":
                    package_receipt["source"]["repositories"] = (
                        package_receipt["source"]["candidate_repositories"]
                    )
                else:
                    package_receipt["packages"][0]["repositories"] = (
                        package_receipt["packages"][0]["candidate_repositories"]
                    )
                self._write_repository_kernel_image(package_receipt)
                with self.assertRaises(ValueError):
                    self._publish()

    def test_repository_kernel_receipt_requires_a_signature_method(self):
        package_receipt, _ = self._stage_native_repository_kernel("missing-signature-method-stage")
        package_receipt["kernel_release"] = "6.1.0-test"
        package_receipt["packages"][0]["signature"]["method"] = ""
        self._write_repository_kernel_image(package_receipt)
        with self.assertRaisesRegex(ValueError, "package digest or signature receipt is invalid"):
            self._publish()

    def _write_https_bundle(self, source_archive=None):
        self.plan["recovery"] = {
            "source": "https", "driver": "8086100e", "url": "https://recovery.example.test/images",
        }
        self._write_generation()
        loader = b"iPXE EFI bytes"
        selector = b"EFI selector using iPXE"
        signature = b"verified CMS signature bytes"
        source_archive = source_archive or ipxe_archive()
        (self.staging / "ipxe.efi").write_bytes(loader)
        (self.staging / "selector.efi").write_bytes(selector)
        (self.staging / "maintenance.efi.sig").write_bytes(signature)
        (self.staging / "ipxe-source.tar.gz").write_bytes(source_archive)

        entries = [{"path": "Makefile", "type": "file", "mode": 0o644,
                    "bytes": 3, "sha256": hashlib.sha256(b"all").hexdigest()}]
        tree_hash = hashlib.sha256(recovery_artifacts._json_bytes(entries)).hexdigest()
        source_manifest = {
            "version": 1,
            "commit": "1" * 40,
            "working_tree_status_base64": "",
            "working_tree_status_sha256": hashlib.sha256(b"").hexdigest(),
            "tracked_src_diff_bytes": 0,
            "tracked_src_diff_sha256": hashlib.sha256(b"").hexdigest(),
            "tree_sha256": tree_hash,
            "entries": entries,
            "snapshot": {"file": "ipxe-source.tar.gz", **record(source_archive)},
        }
        (self.staging / "ipxe-source.json").write_text(json.dumps(source_manifest))
        signature_record = record(signature)
        generated = {
            "config/local/general.h": record(b"general"),
            "config/local/console.h": record(b"console"),
            "repart.ipxe": record(b"embedded plan-bound script"),
            "certificate-store.pem": record(b"public certificate store"),
        }
        (self.staging / "ipxe-build.json").write_text(json.dumps({
            "version": 1,
            "plan_sha256": recovery_artifacts.plan_digest(self.plan),
            "boot_mode": "uefi",
            "build_target": "bin-x86_64-efi/8086100e.efi",
            "source_commit": source_manifest["commit"],
            "source_tree_sha256": tree_hash,
            "source_snapshot_sha256": record(source_archive)["sha256"],
            "source_status_sha256": source_manifest["working_tree_status_sha256"],
            "https_url": self.plan["recovery"]["url"],
            "embedded_script_sha256": generated["repart.ipxe"]["sha256"],
            "generated_inputs": generated,
            "builder_tools": {"make": "GNU Make test"},
            "embedded_signatures": {"maintenance.efi.sig": signature_record},
            "artifacts": {"ipxe.efi": record(loader), "maintenance.efi.sig": signature_record},
        }))
        selector_manifest = {
            "version": 1,
            "plan_sha256": recovery_artifacts.plan_digest(self.plan),
            "asset": "ipxe.efi",
            "asset_sha256": hashlib.sha256(loader).hexdigest(),
            "selector_sha256": hashlib.sha256(selector).hexdigest(),
            "bytes": len(selector),
        }
        (self.staging / "selector-manifest.json").write_text(json.dumps(selector_manifest))
        return loader

    def test_https_generation_binds_ipxe_source_snapshot_and_signature_assets(self):
        loader = self._write_https_bundle()
        generation, approval = self._publish()
        with recovery_artifacts.verified_generation(generation, self.plan, approval) as private:
            self.assertEqual((private / "ipxe.efi").read_bytes(), loader)
            self.assertTrue((private / "ipxe-build.json").is_file())

    def test_ipxe_source_archive_must_match_the_declared_tree_and_reject_unsafe_members(self):
        cases = (
            ("content mismatch", ipxe_archive(b"bad"), "differs from its digest manifest"),
            ("path traversal", ipxe_archive(path="src/../Makefile"), "unsafe member name"),
            ("duplicate member", ipxe_archive(extra=(("src/Makefile", b"all", tarfile.REGTYPE),)),
             "duplicate members"),
            ("link member", ipxe_archive(kind=tarfile.SYMTYPE), "invalid file entry"),
            ("hard link member", ipxe_archive(kind=tarfile.LNKTYPE), "invalid file entry"),
        )
        for label, source_archive, error in cases:
            with self.subTest(label=label):
                self._write_https_bundle(source_archive)
                with self.assertRaisesRegex(ValueError, error):
                    self._publish()

    def test_native_distribution_mismatch_is_rejected(self):
        image_path = self.staging / "image.json"
        image = json.loads(image_path.read_bytes())
        image["native_distribution"]["id"] = "rocky"
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        base_sums = (self.staging / "base-SHA256SUMS").read_text().splitlines()
        base_sums[-1] = "{}  image.json".format(hashlib.sha256(image_bytes).hexdigest())
        (self.staging / "base-SHA256SUMS").write_text("\n".join(base_sums) + "\n")
        with self.assertRaisesRegex(ValueError, "does not match the approved production distribution"):
            self._publish()

    def test_existing_generation_may_use_another_qualified_native_kernel_release(self):
        image_path = self.staging / "image.json"
        image = json.loads(image_path.read_bytes())
        image["kernel_release"] = "6.1.0-other"
        image["kernel_packages"]["kernel_release"] = "6.1.0-other"
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        base_sums = (self.staging / "base-SHA256SUMS").read_text().splitlines()
        base_sums[-1] = "{}  image.json".format(hashlib.sha256(image_bytes).hexdigest())
        (self.staging / "base-SHA256SUMS").write_text("\n".join(base_sums) + "\n")
        generation, approval = self._publish()
        with recovery_artifacts.verified_generation(generation, self.plan, approval):
            pass

    def test_existing_generation_keeps_its_pinned_crypto_profile(self):
        image_path = self.staging / "image.json"
        image = json.loads(image_path.read_bytes())
        image["crypto_profile"] = "fips"
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        base_sums = (self.staging / "base-SHA256SUMS").read_text().splitlines()
        base_sums[-1] = "{}  image.json".format(hashlib.sha256(image_bytes).hexdigest())
        (self.staging / "base-SHA256SUMS").write_text("\n".join(base_sums) + "\n")
        generation, approval = self._publish()
        with recovery_artifacts.verified_generation(generation, self.plan, approval):
            pass

    def test_existing_generation_does_not_require_current_runtime_source_digests(self):
        image_path = self.staging / "image.json"
        image = json.loads(image_path.read_bytes())
        image["sources"]["repart.py"] = record(b"previous approved maintenance runtime")
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        base_sums = (self.staging / "base-SHA256SUMS").read_text().splitlines()
        base_sums[-1] = "{}  image.json".format(hashlib.sha256(image_bytes).hexdigest())
        (self.staging / "base-SHA256SUMS").write_text("\n".join(base_sums) + "\n")
        generation, approval = self._publish()
        with recovery_artifacts.verified_generation(generation, self.plan, approval):
            pass

    def test_prebuilt_native_base_is_copied_only_after_independent_digest_and_receipts_pass(self):
        manifest = self.staging / "image.json"
        image = json.loads(manifest.read_bytes())
        image["modules"] = sorted(set(image["modules"]) | {"virtio-net"})
        manifest.write_text(json.dumps(image), encoding="utf-8")
        source, image_sha256 = self._write_prebuilt_native_base()
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        destination = parent / "base"
        required_modules = native_image.plan_modules(self.plan) | {"virtio_net"}
        required_programs = native_payload.required_program_names(self.plan)
        required_python_modules = native_payload.required_python_modules(self.plan)

        result = recovery_artifacts.copy_verified_native_base(
            source, destination, self.plan, image_sha256,
            required_modules=required_modules,
            required_programs=required_programs,
            required_python_modules=required_python_modules,
        )

        self.assertEqual(result, image_sha256)
        self.assertEqual(set(path.name for path in destination.iterdir()),
                         {"base.img", "image.json", "SHA256SUMS", "vmlinuz"})
        self.assertEqual((destination / "image.json").read_bytes(), (source / "image.json").read_bytes())
        self.assertEqual((destination / "base.img").read_bytes(), self.base_image)
        self.assertEqual((destination / "vmlinuz").read_bytes(), self.base_kernel)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
        for name in ("base.img", "image.json", "SHA256SUMS", "vmlinuz"):
            self.assertEqual((destination / name).stat().st_mode & 0o777, 0o400)

    def test_prebuilt_native_base_refuses_bad_digest_and_required_capability(self):
        source, image_sha256 = self._write_prebuilt_native_base()
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "independently supplied SHA-256"):
            recovery_artifacts.copy_verified_native_base(
                source, parent / "bad-digest", self.plan, "0" * 64,
                required_modules=native_image.plan_modules(self.plan),
                required_programs=native_payload.required_program_names(self.plan),
                required_python_modules=native_payload.required_python_modules(self.plan),
            )
        self.assertFalse((parent / "bad-digest").exists())

        with self.assertRaisesRegex(ValueError, "lacks target filesystem or hardware modules"):
            recovery_artifacts.copy_verified_native_base(
                source, parent / "missing-module", self.plan, image_sha256,
                required_modules={"virtio_blk"},
                required_programs=native_payload.required_program_names(self.plan),
                required_python_modules=native_payload.required_python_modules(self.plan),
            )
        self.assertFalse((parent / "missing-module").exists())

        with self.assertRaisesRegex(ValueError, "lacks plan-required commands"):
            recovery_artifacts.copy_verified_native_base(
                source, parent / "missing-program", self.plan, image_sha256,
                required_modules=native_image.plan_modules(self.plan),
                required_programs={"reparture-missing-command"},
                required_python_modules=native_payload.required_python_modules(self.plan),
            )
        self.assertFalse((parent / "missing-program").exists())

        with self.assertRaisesRegex(ValueError, "lacks plan-required Python modules"):
            recovery_artifacts.copy_verified_native_base(
                source, parent / "missing-python-module", self.plan, image_sha256,
                required_modules=native_image.plan_modules(self.plan),
                required_programs=native_payload.required_program_names(self.plan),
                required_python_modules={"reparture_missing_python_module"},
            )
        self.assertFalse((parent / "missing-python-module").exists())

    def test_prebuilt_native_base_requires_the_approved_kernel_and_crypto_profile(self):
        cases = (
            ("wrong-kernel", {"kernel_release": "6.1.0-other",
                               "package_kernel_release": "6.1.0-other"},
             "approved stock release"),
            ("wrong-crypto", {"crypto_profile": "fips"}, "crypto profile"),
        )
        for name, changes, error in cases:
            with self.subTest(name=name):
                source, _ = self._write_prebuilt_native_base(name)
                image = json.loads((source / "image.json").read_bytes())
                if "kernel_release" in changes:
                    image["kernel_release"] = changes["kernel_release"]
                    image["kernel_packages"]["kernel_release"] = changes["package_kernel_release"]
                if "crypto_profile" in changes:
                    image["crypto_profile"] = changes["crypto_profile"]
                image_bytes = json.dumps(image, sort_keys=True).encode()
                (source / "image.json").write_bytes(image_bytes)
                sums = "{}  vmlinuz\n{}  base.img\n{}  image.json\n".format(
                    hashlib.sha256(self.base_kernel).hexdigest(),
                    hashlib.sha256(self.base_image).hexdigest(),
                    hashlib.sha256(image_bytes).hexdigest(),
                )
                (source / "SHA256SUMS").write_text(sums, encoding="ascii")
                image_sha256 = hashlib.sha256(image_bytes).hexdigest()
                parent = self.root / f"private-{name}"
                parent.mkdir(mode=0o700)
                with self.assertRaisesRegex(ValueError, error):
                    recovery_artifacts.copy_verified_native_base(
                        source, parent / "base", self.plan, image_sha256,
                        required_modules=native_image.plan_modules(self.plan),
                        required_programs=native_payload.required_program_names(self.plan),
                        required_python_modules=native_payload.required_python_modules(self.plan),
                    )
                self.assertFalse((parent / "base").exists())

    def test_prebuilt_native_base_refuses_stale_maintenance_runtime_sources(self):
        source, _ = self._write_prebuilt_native_base()
        image_path = source / "image.json"
        image = json.loads(image_path.read_bytes())
        image["sources"]["repart.py"] = record(b"older recovery runtime")
        image_bytes = json.dumps(image, sort_keys=True).encode()
        image_path.write_bytes(image_bytes)
        sums = "{}  vmlinuz\n{}  base.img\n{}  image.json\n".format(
            hashlib.sha256(self.base_kernel).hexdigest(),
            hashlib.sha256(self.base_image).hexdigest(),
            hashlib.sha256(image_bytes).hexdigest(),
        )
        (source / "SHA256SUMS").write_text(sums, encoding="ascii")
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "runtime source differs from the installed package: repart.py"):
            recovery_artifacts.copy_verified_native_base(
                source, parent / "stale", self.plan, hashlib.sha256(image_bytes).hexdigest(),
                required_modules=native_image.plan_modules(self.plan),
                required_programs=native_payload.required_program_names(self.plan),
                required_python_modules=native_payload.required_python_modules(self.plan),
            )
        self.assertFalse((parent / "stale").exists())

    def test_additional_file_is_rejected(self):
        generation, approval = self._publish()
        (generation / "unlisted.txt").write_text("extra")
        with self.assertRaisesRegex(ValueError, "missing or unexpected files"):
            with recovery_artifacts.verified_generation(generation, self.plan, approval):
                self.fail("generation with an extra file unexpectedly verified")

    def test_symlink_and_lost_plan_are_rejected(self):
        generation, approval = self._publish()
        (generation / "vmlinuz").chmod(0o644)
        (generation / "vmlinuz").unlink()
        (generation / "vmlinuz").symlink_to(generation / "initramfs.img")
        with self.assertRaisesRegex(ValueError, "standalone regular file"):
            with recovery_artifacts.verified_generation(generation, self.plan, approval):
                self.fail("symlinked artifact unexpectedly verified")

        (generation / "vmlinuz").unlink()
        shutil.copyfile(self.staging / "vmlinuz", generation / "vmlinuz")
        (generation / "plan.json").chmod(0o644)
        (generation / "plan.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing or unexpected files"):
            with recovery_artifacts.verified_generation(generation, self.plan, approval):
                self.fail("generation without its plan unexpectedly verified")

    def test_symlink_injected_during_verification_is_rejected(self):
        generation, approval = self._publish()
        scan = recovery_artifacts._scan_file

        def replace_selector(directory_fd, name, destination=None, *, capture=False):
            result = scan(directory_fd, name, destination, capture=capture)
            if name == "plan.json":
                selector = generation / "selector.efi"
                selector.chmod(0o644)
                selector.unlink()
                selector.symlink_to(generation / "maintenance.efi")
            return result

        with mock.patch.object(recovery_artifacts, "_scan_file", side_effect=replace_selector):
            with self.assertRaises(ValueError):
                with recovery_artifacts.verified_generation(generation, self.plan, approval):
                    self.fail("generation mutated during verification unexpectedly passed")

    def test_bootstrap_cli_publishes_digest_and_rejects_plan_digest_as_install_approval(self):
        plan_path = self.staging / "plan.json"
        plan_path.write_text(json.dumps(self.plan))
        output = self.root / "published"

        stdout = io.StringIO()
        with mock.patch("sys.argv", ["bootstrap.py", "classify-plan", str(plan_path)]):
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(bootstrap.main(), 0)
        self.assertIn(recovery_artifacts.plan_digest(self.plan), stdout.getvalue())

        stdout = io.StringIO()
        with mock.patch("sys.argv", [
            "bootstrap.py", "publish-activation", str(plan_path), "--images", str(self.staging),
            "--output", str(output),
        ]):
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(bootstrap.main(), 0)
        self.assertIn("published activation SHA-256", stdout.getvalue())

        stderr = io.StringIO()
        with mock.patch("sys.argv", [
            "bootstrap.py", "install", str(plan_path), "--images", str(output),
            "--approve", recovery_artifacts.plan_digest(self.plan),
        ]), mock.patch.object(bootstrap, "disk_path") as disk_path:
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(bootstrap.main(), 1)
        disk_path.assert_not_called()
        self.assertIn("approval does not match the complete activation generation", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
