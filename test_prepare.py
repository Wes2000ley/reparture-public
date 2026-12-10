import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import urllib.error
from contextlib import redirect_stderr, redirect_stdout

import bootstrap
import native_image
import native_payload
import prepare
from donors import DonorError
from repart import digest, json_bytes


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="reparture-prepare-test-")
        self.root = Path(self.temporary.name)
        self.recipe = self.root / "layout.yaml"
        self.recipe.write_text("version: 1\n", encoding="ascii")
        self.calls = []
        self.base_image_sha256 = "a" * 64
        self.bundle_base_bytes = None
        self.plan = {
            "version": 1,
            "transaction": "0123456789abcdef0123456789abcdef",
            "boot": {"mode": "bios"},
            "recovery": {"source": "local", "uuid": "1234-ABCD"},
            "security": {"secure_boot": False},
        }

    def tearDown(self):
        self.temporary.cleanup()

    def run_command(self, _launcher, arguments, _label):
        arguments = [str(argument) for argument in arguments]
        self.calls.append(arguments)
        if arguments[0] == "plan":
            Path(arguments[2]).write_bytes(json.dumps(self.plan).encode("utf-8"))
        elif arguments[:2] == ["make-image", "bundle"]:
            Path(arguments[2]).mkdir(exist_ok=True)
            base_image = Path(arguments[2]) / "base.img"
            if base_image.is_file():
                self.bundle_base_bytes = base_image.read_bytes()
            Path(arguments[4]).mkdir()
        elif arguments[:2] == ["bootstrap", "publish-activation"]:
            plan = json.loads(Path(arguments[2]).read_bytes())
            output = Path(arguments[arguments.index("--output") + 1])
            output.mkdir()
            names = (("maintenance.efi", "selector.efi") if plan["boot"]["mode"] == "uefi"
                     else ("vmlinuz", "initramfs.img"))
            files = {}
            for name in names:
                content = f"approved {plan['boot']['mode']} {name}".encode("ascii")
                (output / name).write_bytes(content)
                files[name] = {"bytes": len(content), "sha256": digest(content)}
            manifest = {
                "plan": {"sha256": digest(json_bytes(plan))},
                "base_image": {"manifest_sha256": self.base_image_sha256},
                "files": files,
            }
            (output / "activation.json").write_bytes(json.dumps(manifest).encode("utf-8"))

    def apply_arguments(self, *extra):
        return prepare.argument_parser().parse_args([
            "apply", str(self.recipe), "--prepared-dir", str(self.root / "prepared"), *extra
        ])

    @contextlib.contextmanager
    def local_source_mount(self, plan):
        directory = self.root / "media" / "repart" / plan["transaction"]
        directory.mkdir(parents=True, exist_ok=True)
        yield directory

    def private_generation(self, plan=None):
        plan = self.plan if plan is None else plan
        private = self.root / f"verified-{plan['boot']['mode']}"
        private.mkdir()
        names = prepare.local_source_names(plan)
        if plan["boot"]["mode"] == "uefi":
            names += ("selector.efi",)
        records = {}
        for name in names:
            content = f"approved {plan['boot']['mode']} {name}".encode("ascii")
            (private / name).write_bytes(content)
            records[name] = {"bytes": len(content), "sha256": digest(content)}
        (private / "activation.json").write_bytes(json_bytes({"files": records}) + b"\n")
        return private

    def prepared_cleanup_fixture(self, name):
        output = self.root / name
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            prepare.prepare(self.recipe, output, self.apply_arguments())
        plan_path = output / "plan.json"
        receipt_path = output / prepare.PREPARATION_FILE
        receipt = json.loads(receipt_path.read_bytes())
        receipt["state"] = "installed"
        prepare.durable_file(receipt_path, json_bytes(receipt) + b"\n")
        return output, plan_path, receipt_path

    def add_local_owner_generation(self, plan_path, receipt_path):
        plan = prepare.load_plan(plan_path)
        receipt = json.loads(receipt_path.read_bytes())
        activation = plan_path.parent / "activation"
        assets = prepare._local_asset_records(plan, activation)
        owner = prepare._local_source_receipt(plan, receipt["activation_sha256"], assets)
        with self.local_source_mount(plan) as directory:
            for name in assets:
                shutil.copyfile(activation / name, directory / name)
            marker_bytes = json_bytes(owner) + b"\n"
            (directory / prepare.LOCAL_SOURCE_RECORD).write_bytes(marker_bytes)
        return plan, directory, marker_bytes

    def test_prepare_publishes_one_complete_generation_and_refuses_replacement(self):
        output = self.root / "new-generation"
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            result, receipt, plan = prepare.prepare(self.recipe, output, self.apply_arguments())
            self.assertEqual(result, output)
            self.assertEqual(plan["transaction"], self.plan["transaction"])
            self.assertFalse((output / prepare.INCOMPLETE_FILE).exists())
            self.assertFalse((output / ".build").exists())
            self.assertTrue((output / "plan.json").is_file())
            self.assertTrue((output / "activation" / "activation.json").is_file())
            self.assertEqual(receipt["activation_sha256"],
                             prepare.file_sha256(output / "activation" / "activation.json"))
            self.assertEqual(receipt["native_base_image_sha256"], self.base_image_sha256)
            with self.assertRaisesRegex(prepare.PreparationError, "refusing to overwrite"):
                prepare.prepare(self.recipe, output, self.apply_arguments())
        self.assertEqual([call[0] for call in self.calls], [
            "plan", "bootstrap", "build-native", "make-image", "bootstrap"
        ])

    def test_prebuilt_native_base_is_snapshotted_and_skips_local_build(self):
        output = self.root / "prebuilt-generation"
        source_base = self.root / "trusted-base"
        source_base.mkdir()
        self.base_image_sha256 = "b" * 64
        args = self.apply_arguments(
            "--native-base-dir", str(source_base),
            "--native-base-image-sha256", self.base_image_sha256,
        )
        copied = []

        def copy_base(source, destination, plan, image_sha256, **requirements):
            copied.append((source, destination, image_sha256, requirements))
            destination.mkdir(mode=0o700)
            (destination / "base.img").write_bytes(b"approved base")
            return image_sha256

        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command), \
             mock.patch.object(prepare, "native_base_requirements",
                               return_value=({"ext4", "virtio_blk"}, {"e2fsck"}, set())), \
             mock.patch.object(prepare, "copy_verified_native_base", side_effect=copy_base):
            result, receipt, _ = prepare.prepare(self.recipe, output, args)

        self.assertEqual(result, output)
        self.assertEqual(receipt["native_base_image_sha256"], self.base_image_sha256)
        self.assertEqual(len(copied), 1)
        self.assertEqual(copied[0][0], source_base.resolve())
        self.assertEqual(copied[0][2], self.base_image_sha256)
        bundle = next(call for call in self.calls if call[:2] == ["make-image", "bundle"])
        self.assertEqual(Path(bundle[2]), output / ".build" / "base")
        self.assertEqual(self.bundle_base_bytes, b"approved base")
        self.assertNotIn("build-native", [call[0] for call in self.calls])

    def test_rejected_prebuilt_native_base_never_falls_back_to_local_build(self):
        output = self.root / "rejected-prebuilt-generation"
        source_base = self.root / "untrusted-base"
        source_base.mkdir()
        args = self.apply_arguments(
            "--native-base-dir", str(source_base),
            "--native-base-image-sha256", "c" * 64,
        )

        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command), \
             mock.patch.object(prepare, "native_base_requirements",
                               return_value=({"ext4"}, {"e2fsck"}, set())), \
             mock.patch.object(prepare, "copy_verified_native_base",
                               side_effect=ValueError("independent image.json digest mismatch")):
            with self.assertRaisesRegex(prepare.PreparationError, "independent image.json digest mismatch"):
                prepare.prepare(self.recipe, output, args)

        self.assertEqual([call[0] for call in self.calls], ["plan", "bootstrap"])
        self.assertTrue((output / prepare.INCOMPLETE_FILE).is_file())
        self.assertIn("not approved for install",
                      (output / prepare.INCOMPLETE_FILE).read_text(encoding="utf-8"))

    def test_prebuilt_native_base_requires_directory_and_independent_lowercase_digest(self):
        base = self.root / "base"
        base.mkdir()
        with self.assertRaisesRegex(prepare.PreparationError, "provide both"):
            prepare.validate_build_options(self.apply_arguments("--native-base-dir", str(base)))
        with self.assertRaisesRegex(prepare.PreparationError, "lowercase hexadecimal"):
            prepare.validate_build_options(self.apply_arguments(
                "--native-base-dir", str(base), "--native-base-image-sha256", "A" * 64,
            ))

    def test_native_base_requirements_bind_stock_host_kernel_and_detected_capabilities(self):
        release = "6.12.4-200.fc42.x86_64"
        plan = {
            "production_distribution": {
                "id": "fedora", "version_id": "42", "running_kernel": release,
            },
            "maintenance": {"crypto_policy": "fips"},
            "boot": {"mode": "uefi"},
        }
        kernel = object()
        drivers = {("virtio_blk", None)}
        with mock.patch.object(native_image, "native_distribution",
                               return_value={"id": "fedora", "version_id": "42"}), \
             mock.patch.object(prepare.platform, "release", return_value=release), \
             mock.patch.object(native_image, "discover_kernel", return_value=kernel) as discover, \
             mock.patch.object(native_image, "host_requirements",
                               return_value=({"xfs"}, drivers)), \
             mock.patch.object(native_image, "plan_modules", return_value={"ext4"}), \
             mock.patch.object(native_image, "kernel_filesystem_modules",
                               return_value={"ext4", "xfs"}) as filesystem_modules, \
             mock.patch.object(native_payload, "required_program_names", return_value={"e2fsck"}), \
             mock.patch.object(native_payload, "required_python_modules", return_value={"yaml"}):
            requirements = prepare.native_base_requirements(plan)

        discover.assert_called_once_with(Path("/"), release, efi=True, fips=True)
        filesystem_modules.assert_called_once_with(kernel, {"ext4", "xfs"})
        self.assertEqual(requirements, ({"ext4", "xfs", "virtio_blk"}, {"e2fsck"}, {"yaml"}))

    def test_failed_build_keeps_an_explicit_incomplete_directory(self):
        output = self.root / "failed-generation"

        def fail_after_plan(launcher, arguments, label):
            if arguments[0] != "build-native":
                return self.run_command(launcher, arguments, label)
            raise prepare.PreparationError("native builder stopped")

        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=fail_after_plan):
            with self.assertRaisesRegex(prepare.PreparationError, "native builder stopped"):
                prepare.prepare(self.recipe, output, self.apply_arguments())
        marker = output / prepare.INCOMPLETE_FILE
        self.assertTrue(marker.is_file())
        self.assertIn("not approved for install", marker.read_text(encoding="utf-8"))
        self.assertIn("build the native maintenance base", marker.read_text(encoding="utf-8"))
        self.assertTrue((output / "plan.json").is_file())
        self.assertFalse((output / "activation").exists())

    def test_uefi_https_pipeline_orders_bundle_network_selector_and_publication(self):
        paths = {name: Path("/keys") / f"{name}.pem" for name in (
            "kernel_sign_key", "kernel_sign_cert", "selector_sign_key", "selector_sign_cert",
            "ipxe_source", "image_ca", "image_sign_cert", "image_sign_key", "image_intermediates",
            "tls_ca", "tls_intermediates", "ipxe_efi_key", "ipxe_efi_cert",
        )}
        paths["efi_stub"] = Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        paths["ukify"] = self.root / "ukify"
        paths["ukify"].write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        paths["ukify"].chmod(0o755)
        plan = {"boot": {"mode": "uefi"}, "recovery": {"source": "https"}}
        commands = prepare.build_arguments(
            Path("plan.json"), Path("base"), Path("staging"), Path("activation"), plan, paths
        )
        self.assertEqual([command[1][0] for command in commands], [
            "build-native", "make-image", "build-net", "bootstrap", "bootstrap"
        ])
        bundle = commands[1][1]
        self.assertEqual(bundle[1:5], ["bundle", Path("base"), Path("plan.json"), Path("staging")])
        self.assertEqual(bundle[5:], [paths["efi_stub"], "--ukify", paths["ukify"],
                                      paths["kernel_sign_key"], paths["kernel_sign_cert"]])
        network = commands[2][1]
        self.assertIn(("--efi-key", paths["ipxe_efi_key"]),
                      list(zip(network, network[1:])))
        selector = commands[3][1]
        self.assertEqual(selector[:3], ["bootstrap", "build-uefi", Path("plan.json")])
        self.assertEqual(selector[-4:], ["--sign-key", paths["selector_sign_key"],
                                         "--sign-cert", paths["selector_sign_cert"]])

    def test_ukify_discovery_uses_trusted_path_or_systemd_module_path(self):
        executable = self.root / "ukify"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        executable.chmod(0o755)
        with mock.patch.object(prepare.shutil, "which", return_value=str(executable)) as which:
            self.assertEqual(prepare.discover_ukify(None), executable.resolve())
        which.assert_called_once_with("ukify", path=prepare.SYSTEM_PATH)

        with mock.patch.object(prepare.shutil, "which", return_value=None), \
             mock.patch.object(prepare, "SYSTEMD_UKIFY", executable):
            self.assertEqual(prepare.discover_ukify(None), executable.resolve())

    def test_ukify_override_must_be_executable(self):
        executable = self.root / "custom-ukify"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        executable.chmod(0o755)
        self.assertEqual(prepare.discover_ukify(executable), executable.resolve())
        executable.chmod(0o644)
        with self.assertRaisesRegex(prepare.PreparationError, "--ukify must name an executable"):
            prepare.discover_ukify(executable)

    def test_ukify_override_is_available_for_prepare_and_apply(self):
        executable = self.root / "custom-ukify"
        prepare_args = prepare.argument_parser().parse_args([
            "prepare", str(self.recipe), str(self.root / "prepared"), "--ukify", str(executable),
        ])
        apply_args = self.apply_arguments("--ukify", str(executable))
        self.assertEqual(prepare_args.ukify, executable)
        self.assertEqual(apply_args.ukify, executable)

    def test_lower_level_bundle_rejects_missing_ukify_before_creating_output(self):
        output = self.root / "bundle"
        command = Path(__file__).resolve().with_name("make-image.sh")
        stub = self.root / "linuxx64.efi.stub"
        result = subprocess.run(
            [str(command), "bundle", "missing-base", "missing-plan", str(output),
             "--ukify", str(self.root / "missing-ukify"), str(stub)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--ukify must name an executable file", result.stderr)
        self.assertFalse(output.exists())

    def test_uefi_missing_ukify_fails_before_native_build_or_activation(self):
        self.plan["boot"] = {"mode": "uefi"}
        stub = self.root / "linuxx64.efi.stub"
        stub.write_bytes(b"EFI stub")
        output = self.root / "preflight-failure"
        arguments = prepare.argument_parser().parse_args([
            "prepare", str(self.recipe), str(output), "--efi-stub", str(stub),
        ])
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command), \
             mock.patch.object(prepare.shutil, "which", return_value=None), \
             mock.patch.object(prepare, "SYSTEMD_UKIFY", self.root / "missing-ukify"):
            with self.assertRaisesRegex(prepare.PreparationError, "install the distribution package.*--ukify PATH"):
                prepare.prepare(self.recipe, output, arguments)
        self.assertEqual([call[0] for call in self.calls], ["plan", "bootstrap"])
        self.assertTrue((output / prepare.INCOMPLETE_FILE).is_file())
        self.assertFalse((output / "activation").exists())

    def test_apply_requires_exact_digest_and_only_reboots_when_requested(self):
        output = self.root / "prepared"
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            prepare.apply(self.apply_arguments())

        receipt_path = output / prepare.PREPARATION_FILE
        receipt = json.loads(receipt_path.read_bytes())
        approval = receipt["activation_sha256"]
        install_calls = [call for call in self.calls if call[:2] == ["bootstrap", "install"]]
        self.assertEqual(install_calls, [])

        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount), \
             mock.patch.object(prepare, "verified_generation",
                               side_effect=lambda source, _plan, _approval: contextlib.nullcontext(source)):
            with self.assertRaisesRegex(prepare.PreparationError, "does not match"):
                prepare.apply(self.apply_arguments("--approve", "0" * 64))
            self.assertEqual(install_calls, [])
            prepare.apply(self.apply_arguments("--approve", approval))

        install_calls = [call for call in self.calls if call[:2] == ["bootstrap", "install"]]
        self.assertEqual(len(install_calls), 1)
        self.assertEqual(install_calls[0][install_calls[0].index("--approve") + 1], approval)
        source_directory = self.root / "media" / "repart" / self.plan["transaction"]
        self.assertEqual(install_calls[0][install_calls[0].index("--local-source-images") + 1],
                         str(source_directory))
        for name in ("vmlinuz", "initramfs.img"):
            self.assertEqual(prepare.file_sha256(source_directory / name),
                             json.loads((output / "activation" / "activation.json").read_bytes())
                             ["files"][name]["sha256"])
        self.assertNotIn("--reboot", install_calls[0])
        self.assertEqual(json.loads(receipt_path.read_bytes())["state"], "installed")

        with mock.patch.object(prepare, "transaction_phase", return_value="scheduled"), \
             mock.patch.object(prepare, "request_reboot") as request_reboot:
            prepare.apply(self.apply_arguments("--approve", approval, "--reboot"))
        request_reboot.assert_called_once()
        self.assertEqual(len([call for call in self.calls if call[:2] == ["bootstrap", "install"]]), 1)

        with mock.patch.object(prepare, "transaction_phase", return_value="complete"), \
             mock.patch.object(prepare, "request_reboot") as request_reboot:
            prepare.apply(self.apply_arguments("--approve", approval, "--reboot"))
        request_reboot.assert_not_called()

    def test_signing_keys_are_not_persisted_and_approval_reuses_only_the_certificate(self):
        output = self.root / "prepared"
        self.plan["boot"] = {"mode": "uefi"}
        key = self.root / "private.pem"
        certificate = self.root / "certificate.pem"
        stub = self.root / "linuxx64.efi.stub"
        key.write_bytes(b"private signing material")
        certificate.write_bytes(b"public signing certificate")
        stub.write_bytes(b"native EFI stub")
        ukify = self.root / "ukify"
        ukify.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        ukify.chmod(0o755)
        arguments = prepare.argument_parser().parse_args([
            "prepare", str(self.recipe), str(output),
            "--efi-stub", str(stub),
            "--ukify", str(ukify),
            "--kernel-sign-key", str(key), "--kernel-sign-cert", str(certificate),
            "--selector-sign-key", str(key), "--selector-sign-cert", str(certificate),
        ])
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            _, receipt, _ = prepare.prepare(self.recipe, output, arguments)

        self.assertEqual(receipt["selector_cert_sha256"], prepare.file_sha256(certificate))
        self.assertFalse((output / "selector-signing-cert.pem").exists())
        self.assertNotIn(key.read_bytes(), (output / prepare.PREPARATION_FILE).read_bytes())
        self.assertNotIn(str(key).encode("utf-8"), (output / prepare.PREPARATION_FILE).read_bytes())
        approval = receipt["activation_sha256"]
        apply_args = self.apply_arguments("--approve", approval, "--selector-sign-cert", str(certificate))
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount), \
             mock.patch.object(prepare, "verified_generation",
                               side_effect=lambda source, _plan, _approval: contextlib.nullcontext(source)):
            prepare.apply(apply_args)
        install = next(call for call in self.calls if call[:2] == ["bootstrap", "install"])
        self.assertEqual(install[install.index("--sign-cert") + 1], str(certificate))
        self.assertNotIn(str(key), " ".join(install))
        self.assertIn("--local-source-images", install)

    def test_apply_never_prepares_while_an_approval_was_supplied_without_saved_generation(self):
        args = self.apply_arguments("--approve", "a" * 64)
        with mock.patch.object(prepare, "run_command") as run_command:
            with self.assertRaisesRegex(prepare.PreparationError, "run apply without --approve"):
                prepare.apply(args)
        run_command.assert_not_called()

    def test_remote_asset_verification_hashes_bounded_stream_and_refuses_redirects(self):
        data = b"approved bytes"
        root_ca = self.root / "root.pem"
        root_ca.write_text("test CA", encoding="ascii")
        receipt = {
            "https_root_ca_sha256": prepare.file_sha256(root_ca),
            "remote_assets": [{"name": "vmlinuz", "bytes": len(data),
                               "sha256": hashlib.sha256(data).hexdigest()}],
        }
        plan = {"recovery": {"source": "https", "url": "https://recovery.example/path"}}

        class Response(io.BytesIO):
            status = 200

        class Opener:
            def __init__(self, response):
                self.response = response

            def open(self, _url, timeout):
                self.assert_timeout = timeout
                return self.response

        with mock.patch.object(prepare.ssl, "create_default_context"), \
             mock.patch.object(prepare.urllib.request, "build_opener",
                               return_value=Opener(Response(data))):
            prepare.verify_remote_assets(plan, receipt, self.root / "activation", root_ca, None)

        with mock.patch.object(prepare.ssl, "create_default_context"), \
             mock.patch.object(prepare.urllib.request, "build_opener",
                               return_value=Opener(Response(data + b"stale"))):
            with self.assertRaisesRegex(prepare.PreparationError, "transaction remains unarmed") as error:
                prepare.verify_remote_assets(plan, receipt, self.root / "activation", root_ca, None)
        self.assertIn(str(self.root / "activation" / "vmlinuz"), str(error.exception))

        redirect = urllib.error.HTTPError("https://recovery.example/path/vmlinuz", 302,
                                          "redirect", {}, None)

        class RedirectingOpener:
            def open(self, _url, timeout):
                raise redirect

        with mock.patch.object(prepare.ssl, "create_default_context"), \
             mock.patch.object(prepare.urllib.request, "build_opener", return_value=RedirectingOpener()):
            with self.assertRaisesRegex(prepare.PreparationError, "transaction remains unarmed"):
                prepare.verify_remote_assets(plan, receipt, self.root / "activation", root_ca, None)

    def test_local_source_mounts_an_unmounted_approved_fat_in_a_scoped_context(self):
        target_disk = Path("/dev/disk/by-id/target")
        device = Path("/dev/recovery1")
        members = [({"before": {}, "after": {}}, target_disk)]
        mounted_root = self.root / "temporary-mount"
        mounted_root.mkdir()
        events = []

        @contextlib.contextmanager
        def mount(source, filesystem, options):
            events.append(("mount", source, filesystem, options))
            try:
                yield mounted_root
            finally:
                events.append(("unmount", source))

        def capture(*arguments):
            if arguments[0] == "lsblk":
                return ""
            return {"MAJ:MIN": "8:17", "FSTYPE": "vfat", "OPTIONS": "rw,nosuid,nodev"}[arguments[3]]

        with mock.patch.object(prepare, "resolved_members", return_value=members), \
             mock.patch.object(prepare, "local_image_device", return_value=device) as identify, \
             mock.patch.object(prepare, "mounted", side_effect=mount), \
             mock.patch.object(prepare, "capture", side_effect=capture), \
             mock.patch.object(prepare, "_device_major_minor", return_value="8:17"):
            with prepare.local_source_directory(self.plan) as directory:
                self.assertEqual(directory, mounted_root / "repart" / self.plan["transaction"])
        identify.assert_called_once_with(self.plan["recovery"]["uuid"], members, handoff_disk=None)
        self.assertEqual(events, [
            ("mount", device, "vfat", "rw,nodev,nosuid,noexec"), ("unmount", device)
        ])

    def test_local_source_reuses_the_plan_bound_active_esp_mount(self):
        target_disk = Path("/dev/disk/by-id/target")
        device = Path("/dev/target4")
        members = [({"before": {}, "after": {}}, target_disk)]
        root = self.root / "boot-efi"
        root.mkdir()
        plan = {
            **self.plan,
            "boot": {"mode": "uefi", "handoff": {"image_partition": 4, "image_member": 0}},
        }

        def capture(*arguments):
            if arguments[0] == "lsblk":
                return str(root)
            return {"MAJ:MIN": "8:4", "FSTYPE": "vfat", "OPTIONS": "rw,relatime"}[arguments[3]]

        with mock.patch.object(prepare, "resolved_members", return_value=members), \
             mock.patch.object(prepare, "partition_nodes", return_value={4: device}), \
             mock.patch.object(prepare, "local_image_device", return_value=device) as identify, \
             mock.patch.object(prepare, "mounted") as mount, \
             mock.patch.object(prepare, "capture", side_effect=capture), \
             mock.patch.object(prepare, "_device_major_minor", return_value="8:4"):
            with prepare.local_source_directory(plan) as directory:
                self.assertEqual(directory, root / "repart" / plan["transaction"])
        identify.assert_called_once_with(plan["recovery"]["uuid"], members, handoff_disk=target_disk)
        mount.assert_not_called()

    def test_local_source_publish_is_idempotent_and_resumes_its_partial_asset(self):
        private = self.private_generation()
        root = self.root / "fat"
        directory = root / "repart" / self.plan["transaction"]
        directory.mkdir(parents=True)
        assets = prepare._local_asset_records(self.plan, private)
        marker = prepare._local_source_receipt(self.plan, "a" * 64, assets)
        (directory / prepare.LOCAL_SOURCE_RECORD).write_bytes(json_bytes(marker) + b"\n")
        (directory / f".vmlinuz{prepare.LOCAL_SOURCE_PARTIAL}").write_bytes(b"interrupted prefix")

        prepare.publish_local_source(self.plan, private, directory, "a" * 64)
        completed = {name: (directory / name).read_bytes() for name in assets}
        receipt_bytes = (directory / prepare.LOCAL_SOURCE_RECORD).read_bytes()
        prepare.publish_local_source(self.plan, private, directory, "a" * 64)
        self.assertEqual({name: (directory / name).read_bytes() for name in assets}, completed)
        self.assertEqual((directory / prepare.LOCAL_SOURCE_RECORD).read_bytes(), receipt_bytes)
        self.assertFalse((directory / f".vmlinuz{prepare.LOCAL_SOURCE_PARTIAL}").exists())

        (directory / "vmlinuz").write_bytes(b"foreign generation")
        with self.assertRaisesRegex(prepare.PreparationError, "will not be overwritten"):
            prepare.publish_local_source(self.plan, private, directory, "a" * 64)
        self.assertEqual((directory / "vmlinuz").read_bytes(), b"foreign generation")

    def test_owned_partial_files_are_reconciled_before_capacity_check(self):
        private = self.private_generation()
        assets = prepare._local_asset_records(self.plan, private)
        root = self.root / "fat"
        root.mkdir()
        directory = root / "repart" / self.plan["transaction"]
        directory.mkdir(parents=True)
        receipt = prepare._local_source_receipt(self.plan, "c" * 64, assets)
        (directory / prepare.LOCAL_SOURCE_RECORD).write_bytes(json_bytes(receipt) + b"\n")
        partial = directory / f".vmlinuz{prepare.LOCAL_SOURCE_PARTIAL}"
        partial.write_bytes((private / "vmlinuz").read_bytes())
        remaining = assets["initramfs.img"]["bytes"]
        with mock.patch.object(prepare.shutil, "disk_usage", return_value=mock.Mock(free=remaining)):
            prepare.publish_local_source(self.plan, private, directory, "c" * 64)
        self.assertEqual((directory / "vmlinuz").read_bytes(), (private / "vmlinuz").read_bytes())
        self.assertFalse(partial.exists())

        second = self.root / "fat-incomplete"
        second.mkdir()
        incomplete = second / "repart" / self.plan["transaction"]
        incomplete.mkdir(parents=True)
        (incomplete / prepare.LOCAL_SOURCE_RECORD).write_bytes(json_bytes(receipt) + b"\n")
        orphan = incomplete / f".vmlinuz{prepare.LOCAL_SOURCE_PARTIAL}"
        orphan.write_bytes(b"x" * 8192)
        required = sum(record["bytes"] for record in assets.values())
        with mock.patch.object(prepare.shutil, "disk_usage", return_value=mock.Mock(free=required)):
            prepare.publish_local_source(self.plan, private, incomplete, "c" * 64)
        self.assertFalse(orphan.exists())
        for name in assets:
            self.assertEqual(prepare.file_sha256(incomplete / name), assets[name]["sha256"])

    def test_local_apply_requests_reboot_after_unmount(self):
        output = self.root / "prepared"
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            prepare.apply(self.apply_arguments())
        approval = json.loads((output / prepare.PREPARATION_FILE).read_bytes())["activation_sha256"]
        events = []

        @contextlib.contextmanager
        def source_mount(plan):
            events.append("mount")
            with self.local_source_mount(plan) as path:
                yield path
            events.append("unmount")

        def run(launcher, arguments, label):
            if arguments[:2] == ["bootstrap", "install"]:
                events.append("install")
            return self.run_command(launcher, arguments, label)

        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=run), \
             mock.patch.object(prepare, "local_source_directory", side_effect=source_mount), \
             mock.patch.object(prepare, "verified_generation",
                               side_effect=lambda source, _plan, _approval: contextlib.nullcontext(source)), \
             mock.patch.object(prepare, "request_reboot", side_effect=lambda *_args: events.append("reboot")):
            prepare.apply(self.apply_arguments("--approve", approval, "--reboot"))
        self.assertEqual(events, ["mount", "install", "unmount", "reboot"])

    def test_local_source_refuses_foreign_directory_contents(self):
        private = self.private_generation()
        root = self.root / "fat"
        directory = root / "repart" / self.plan["transaction"]
        directory.mkdir(parents=True)
        foreign = directory / "operator-notes.txt"
        foreign.write_text("preserve", encoding="ascii")
        with self.assertRaisesRegex(prepare.PreparationError, "unknown files"):
            prepare.publish_local_source(self.plan, private, directory, "a" * 64)
        self.assertEqual(foreign.read_text(encoding="ascii"), "preserve")
        self.assertFalse((directory / prepare.LOCAL_SOURCE_RECORD).exists())

    def test_active_esp_capacity_includes_image_selector_and_state(self):
        plan = {
            **self.plan,
            "boot": {"mode": "uefi", "uuid": "1234-ABCD"},
        }
        private = self.private_generation(plan)
        root = self.root / "active-esp"
        root.mkdir()
        directory = root / "repart" / plan["transaction"]
        required = sum((private / name).stat().st_size for name in (
            "maintenance.efi", "selector.efi"
        )) + prepare.EFI_STATE_BYTES
        low_space = mock.Mock(free=required - 1)
        with mock.patch.object(prepare.shutil, "disk_usage", return_value=low_space):
            with self.assertRaisesRegex(prepare.PreparationError, "selector, and EFI state"):
                prepare.publish_local_source(plan, private, directory, "b" * 64)
        self.assertFalse((directory / "maintenance.efi").exists())

        with mock.patch.object(prepare.shutil, "disk_usage", return_value=mock.Mock(free=required)):
            prepare.publish_local_source(plan, private, directory, "b" * 64)
        self.assertEqual(prepare.file_sha256(directory / "maintenance.efi"),
                         digest((private / "maintenance.efi").read_bytes()))

    def test_bootstrap_checks_live_local_bytes_against_verified_activation(self):
        for mode in ("bios", "uefi"):
            with self.subTest(mode=mode):
                plan = {**self.plan, "boot": {"mode": mode}}
                private = self.private_generation(plan)
                source = self.root / f"source-{mode}"
                source.mkdir()
                for name in prepare.local_source_names(plan):
                    (source / name).write_bytes((private / name).read_bytes())
                options = mock.Mock(images=private, image_uuid=plan["recovery"]["uuid"])
                with mock.patch.object(bootstrap, "ensure_local_source") as ensure:
                    bootstrap.verify_local_source_assets(plan, options, private, source)
                    ensure.assert_called_once()
                    changed = prepare.local_source_names(plan)[0]
                    (source / changed).write_bytes(b"changed live boot file")
                    with self.assertRaisesRegex(ValueError, "does not match the approved activation"):
                        bootstrap.verify_local_source_assets(plan, options, private, source)

    def test_maintenance_plan_is_selected_only_when_its_digest_is_on_the_kernel_command_line(self):
        plan_path = self.root / "maintenance-plan.json"
        plan_path.write_bytes(json.dumps(self.plan).encode("utf-8"))
        cmdline = self.root / "cmdline"
        cmdline.write_text("quiet repart.maintenance=bad\n", encoding="ascii")
        self.assertIsNone(prepare.maintenance_plan(plan_path, cmdline))

        cmdline.write_text(f"quiet repart.maintenance={digest(json_bytes(self.plan))}\n", encoding="ascii")
        self.assertEqual(prepare.maintenance_plan(plan_path, cmdline), plan_path)

    def test_lifecycle_resolves_one_active_plan_and_rejects_ambiguous_candidates(self):
        prepared_root = self.root / "active-prepared"
        prepared_root.mkdir()

        def create_active(name, transaction):
            output = prepared_root / name
            self.plan["transaction"] = transaction
            with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
                 mock.patch.object(prepare, "run_command", side_effect=self.run_command):
                prepare.prepare(self.recipe, output, self.apply_arguments())
            receipt_path = output / prepare.PREPARATION_FILE
            receipt = json.loads(receipt_path.read_bytes())
            receipt["state"] = "installed"
            prepare.durable_file(receipt_path, json_bytes(receipt) + b"\n")
            return output / "plan.json"

        cleaned = create_active("cleaned", "33333333333333333333333333333333")
        cleaned_receipt_path = cleaned.parent / prepare.PREPARATION_FILE
        cleaned_receipt = json.loads(cleaned_receipt_path.read_bytes())
        cleaned_receipt["state"] = "cleaned"
        prepare.durable_file(cleaned_receipt_path, json_bytes(cleaned_receipt) + b"\n")

        first = create_active("first", "11111111111111111111111111111111")
        with mock.patch.object(prepare, "DEFAULT_PREPARED_ROOT", prepared_root), \
             mock.patch.object(prepare, "maintenance_plan", return_value=None):
            self.assertEqual(prepare.resolve_plan(None, "status"), first)

            second = create_active("second", "22222222222222222222222222222222")
            with self.assertRaisesRegex(prepare.PreparationError, "more than one installed transaction") as error:
                prepare.resolve_plan(None, "resume")
        self.assertIn(f"reparture resume {first}", str(error.exception))
        self.assertIn(f"reparture resume {second}", str(error.exception))
        self.assertNotIn(str(cleaned), str(error.exception))

    def test_runtime_status_stdout_is_only_the_child_output(self):
        def status(*_args, **_kwargs):
            print('{"phase":"complete"}')

        stdout, stderr = io.StringIO(), io.StringIO()
        with (redirect_stdout(stdout), redirect_stderr(stderr),
              mock.patch.object(prepare.subprocess, "run", side_effect=status)):
            prepare.run_runtime_module("repart.py", ["status", "plan.json"], "read transaction status")
        self.assertEqual(json.loads(stdout.getvalue()), {"phase": "complete"})
        self.assertEqual(stderr.getvalue(), "reparture: read transaction status\n")

    def test_resume_reports_the_protected_proof_reboot_status(self):
        plan = self.root / "plan.json"
        error = subprocess.CalledProcessError(75, "resume")
        stderr = io.StringIO()
        with (redirect_stderr(stderr),
              mock.patch.object(prepare, "require_root_linux"),
              mock.patch.object(prepare, "resolve_plan", return_value=plan),
              mock.patch.object(prepare.subprocess, "run", side_effect=error)):
            self.assertEqual(prepare.main(["resume"]), 75)
            with self.assertRaises(SystemExit) as failure:
                prepare.main(["status"])
        self.assertEqual(failure.exception.code, 1)
        self.assertIn("protected EFI proof is scheduled", stderr.getvalue())
        self.assertNotIn("resume the maintenance transaction failed", stderr.getvalue())
        self.assertIn("read transaction status failed with exit status 75", stderr.getvalue())

    def test_terminal_cleanup_removes_only_the_receipted_local_generation_after_boot_cleanup(self):
        output, plan_path, receipt_path = self.prepared_cleanup_fixture("terminal-local-cleanup")
        plan, directory, _ = self.add_local_owner_generation(plan_path, receipt_path)
        sibling = directory.parent / "other-transaction"
        sibling.mkdir()
        sentinel = sibling / "keep.txt"
        sentinel.write_text("other generation", encoding="ascii")
        events = []

        @contextlib.contextmanager
        def mounted_source(_plan):
            events.append("local-mount")
            try:
                yield directory
            finally:
                events.append("local-unmount")

        def bootstrap_cleanup(module, arguments, _label):
            self.assertEqual(module, "bootstrap.py")
            self.assertEqual(arguments, ["cleanup", plan_path, "--confirm-healthy"])
            events.append("boot-cleanup")

        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module", side_effect=bootstrap_cleanup), \
             mock.patch.object(prepare, "local_source_directory", side_effect=mounted_source):
            prepare.lifecycle(arguments)

        self.assertEqual(events, ["boot-cleanup", "local-mount", "local-unmount"])
        self.assertFalse(directory.exists())
        self.assertTrue(directory.parent.is_dir())
        self.assertEqual(sentinel.read_text(encoding="ascii"), "other generation")
        cleaned = json.loads(receipt_path.read_bytes())
        self.assertEqual(cleaned["state"], "cleaned")
        self.assertEqual(cleaned["local_source_cleanup"]["state"], "complete")
        self.assertEqual(cleaned["transaction"], plan["transaction"])

    def test_terminal_local_cleanup_replays_after_owned_files_were_partly_removed(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("partial-local-cleanup")
        _, directory, marker_bytes = self.add_local_owner_generation(plan_path, receipt_path)
        receipt = json.loads(receipt_path.read_bytes())
        receipt["local_source_cleanup"] = {
            "state": "started",
            "owner_sha256": digest(marker_bytes),
        }
        prepare.durable_file(receipt_path, json_bytes(receipt) + b"\n")
        (directory / "vmlinuz").unlink()

        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module"), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)

        self.assertFalse(directory.exists())
        cleaned = json.loads(receipt_path.read_bytes())
        self.assertEqual(cleaned["local_source_cleanup"]["state"], "complete")

    def test_unexpected_local_files_remain_and_do_not_block_terminal_boot_cleanup(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("unexpected-local-cleanup")
        _, directory, _ = self.add_local_owner_generation(plan_path, receipt_path)
        foreign = directory / "external.txt"
        foreign.write_text("preserve", encoding="ascii")
        events = []

        def bootstrap_cleanup(*_args):
            events.append("boot-cleanup")

        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        output_stream = io.StringIO()
        with redirect_stdout(output_stream), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module", side_effect=bootstrap_cleanup), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)

        self.assertEqual(events, ["boot-cleanup"])
        self.assertEqual(foreign.read_text(encoding="ascii"), "preserve")
        self.assertTrue((directory / prepare.LOCAL_SOURCE_RECORD).is_file())
        self.assertIn("local image cleanup is pending", output_stream.getvalue())
        self.assertIn(f"reparture cleanup {plan_path} --confirm-healthy", output_stream.getvalue())
        cleaned = json.loads(receipt_path.read_bytes())
        self.assertEqual(cleaned["state"], "cleaned")
        self.assertEqual(cleaned["local_source_cleanup"]["state"], "pending")

    def test_changed_local_boot_file_is_preserved_without_blocking_boot_cleanup(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("changed-local-cleanup")
        _, directory, _ = self.add_local_owner_generation(plan_path, receipt_path)
        changed = directory / "vmlinuz"
        changed.write_bytes(b"externally modified kernel")
        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module"), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)
        self.assertEqual(changed.read_bytes(), b"externally modified kernel")
        self.assertTrue((directory / prepare.LOCAL_SOURCE_RECORD).is_file())
        receipt = json.loads(receipt_path.read_bytes())
        self.assertEqual(receipt["state"], "cleaned")
        self.assertEqual(receipt["local_source_cleanup"]["state"], "pending")

    def test_mismatched_owner_marker_is_preserved_without_blocking_boot_cleanup(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("mismatched-owner-cleanup")
        _, directory, _ = self.add_local_owner_generation(plan_path, receipt_path)
        marker = directory / prepare.LOCAL_SOURCE_RECORD
        marker.write_bytes(b'{"foreign":true}\n')
        kernel = directory / "vmlinuz"
        kernel_bytes = kernel.read_bytes()
        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module"), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)
        self.assertEqual(kernel.read_bytes(), kernel_bytes)
        self.assertEqual(marker.read_bytes(), b'{"foreign":true}\n')
        self.assertEqual(
            json.loads(receipt_path.read_bytes())["local_source_cleanup"]["state"], "pending"
        )

    def test_invalid_preparation_approval_preserves_local_generation(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("invalid-cleanup-approval")
        _, directory, marker_bytes = self.add_local_owner_generation(plan_path, receipt_path)
        receipt = json.loads(receipt_path.read_bytes())
        receipt["activation_sha256"] = "f" * 64
        prepare.durable_file(receipt_path, json_bytes(receipt) + b"\n")
        kernel = directory / "vmlinuz"
        kernel_bytes = kernel.read_bytes()
        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        output_stream = io.StringIO()
        with redirect_stdout(output_stream), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module"), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)
        self.assertEqual(kernel.read_bytes(), kernel_bytes)
        self.assertEqual((directory / prepare.LOCAL_SOURCE_RECORD).read_bytes(), marker_bytes)
        updated = json.loads(receipt_path.read_bytes())
        self.assertEqual(updated["state"], "cleaned")
        self.assertEqual(updated["local_source_cleanup"]["state"], "pending")
        self.assertIn(f"reparture cleanup {plan_path} --confirm-healthy", output_stream.getvalue())

    def test_detached_local_media_keeps_cleanup_retryable_by_explicit_plan(self):
        _, plan_path, receipt_path = self.prepared_cleanup_fixture("detached-local-cleanup")
        events = []

        def bootstrap_cleanup(*_args):
            events.append("boot-cleanup")

        def detached(_plan):
            raise DonorError("maintenance image UUID 1234-ABCD is not attached")

        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(plan_path), "--confirm-healthy"
        ])
        output = io.StringIO()
        with redirect_stdout(output), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module", side_effect=bootstrap_cleanup), \
             mock.patch.object(prepare, "local_source_directory", side_effect=detached):
            prepare.lifecycle(arguments)
        pending = json.loads(receipt_path.read_bytes())
        self.assertEqual(pending["state"], "cleaned")
        self.assertEqual(pending["local_source_cleanup"]["state"], "pending")
        self.assertEqual(pending["local_source_cleanup"]["last_error"],
                         "maintenance image UUID 1234-ABCD is not attached")
        self.assertIn("Reattach or repair the approved FAT source", output.getvalue())
        self.assertEqual(events, ["boot-cleanup"])

        _, directory, _ = self.add_local_owner_generation(plan_path, receipt_path)
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module", side_effect=bootstrap_cleanup), \
             mock.patch.object(prepare, "local_source_directory", side_effect=self.local_source_mount):
            prepare.lifecycle(arguments)
        self.assertEqual(events, ["boot-cleanup", "boot-cleanup"])
        self.assertFalse(directory.exists())
        completed = json.loads(receipt_path.read_bytes())
        self.assertEqual(completed["local_source_cleanup"]["state"], "complete")

    def test_lifecycle_cleanup_requires_health_confirmation_and_marks_only_after_success(self):
        output = self.root / "cleanup-candidate"
        with mock.patch.object(prepare, "launcher_path", return_value=Path("/fake/reparture")), \
             mock.patch.object(prepare, "run_command", side_effect=self.run_command):
            prepare.prepare(self.recipe, output, self.apply_arguments())
        receipt_path = output / prepare.PREPARATION_FILE
        receipt = json.loads(receipt_path.read_bytes())
        receipt["state"] = "installed"
        prepare.durable_file(receipt_path, json_bytes(receipt) + b"\n")

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            prepare.argument_parser().parse_args(["cleanup", str(output / "plan.json")])

        arguments = prepare.argument_parser().parse_args([
            "cleanup", str(output / "plan.json"), "--confirm-healthy"
        ])
        with mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module",
                               side_effect=prepare.PreparationError("cleanup failed")):
            with self.assertRaisesRegex(prepare.PreparationError, "cleanup failed"):
                prepare.lifecycle(arguments)
        self.assertEqual(json.loads(receipt_path.read_bytes())["state"], "installed")

        with mock.patch.object(prepare, "require_root_linux"), \
             mock.patch.object(prepare, "run_runtime_module") as run_module:
            prepare.lifecycle(arguments)
        run_module.assert_called_once_with(
            "bootstrap.py", ["cleanup", output / "plan.json", "--confirm-healthy"],
            "clean up the confirmed healthy production generation",
        )
        self.assertEqual(json.loads(receipt_path.read_bytes())["state"], "cleaned")

if __name__ == "__main__":
    unittest.main()
