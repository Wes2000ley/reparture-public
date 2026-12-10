import ast
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


FIXTURE = Path(__file__).with_name("amazon-linux-2-reconstruction.py")
sys.path.insert(0, str(FIXTURE.parent.parent))
from repart import geometry_sectors

SPEC = importlib.util.spec_from_file_location("al2_reconstruction", FIXTURE)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


class AmazonLinux2ReconstructionTests(unittest.TestCase):
    def test_run_keeps_command_output_off_json_stdout(self):
        with patch.object(fixture.subprocess, "run", return_value=Mock()) as run:
            fixture.run("mkfs.fat", "-F", "32", "recovery.raw")
        self.assertIs(run.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertTrue(run.call_args.kwargs["check"])

        with patch.object(fixture.subprocess, "run", return_value=Mock()) as run:
            fixture.run("rpm", "-qp", "--qf", "%{ARCH}", "package.rpm",
                        stdout=subprocess.PIPE, text=True)
        self.assertIs(run.call_args.kwargs["stdout"], subprocess.PIPE)

    def test_ssh_commands_close_standard_input(self):
        command = fixture.ssh_arguments(2222, Path("identity"), "true")
        self.assertEqual(command[0], "ssh")
        self.assertIn("-n", command)

    def test_guest_script_upload_is_hashed_and_executed_noninteractively(self):
        temporary_root = Path(os.environ.get("TMPDIR", fixture.LAB / "fixture-entrypoints" / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            case = Path(temporary)
            script = "set -Eeuo pipefail\nprintf uploaded\\n\n"
            digest = hashlib.sha256(script.encode("utf-8")).hexdigest()

            def verified_remote_hash(port, identity, command, *, timeout):
                self.assertEqual(command.split(" -- ", 1)[0], "sha256sum")
                return Mock(stdout=f"{digest}  {command.split(' -- ', 1)[1]}\n")

            with (patch.object(fixture, "copy_to_guest") as upload,
                  patch.object(fixture, "ssh_capture", side_effect=verified_remote_hash),
                  patch.object(fixture, "ssh_command", return_value=(0, case / "prepare.log")) as execute):
                log = fixture.ssh_script(case, 2222, Path("identity"), "prepare", script, timeout=45)

            script_path = case / "prepare.script.sh"
            self.assertEqual(script_path.read_bytes(), script.encode("utf-8"))
            self.assertEqual((case / "prepare.script.sha256").read_text(encoding="ascii"),
                             f"{digest}  prepare.script.sh\n")
            self.assertEqual(log, case / "prepare.log")
            self.assertEqual(upload.call_args.args[:3], (2222, Path("identity"), script_path))
            remote_path = upload.call_args.args[3]
            self.assertRegex(remote_path, r"^/tmp/repart-al2-prepare-[a-f0-9]{32}\.sh$")
            self.assertEqual(upload.call_args.kwargs["timeout"], 45)
            executed = execute.call_args.args[4]
            self.assertEqual(executed, f"sudo -n bash {remote_path} && rm -- {remote_path}")
            self.assertEqual(execute.call_args.kwargs["timeout"], 45)

    def test_guest_script_hash_mismatch_prevents_execution(self):
        temporary_root = Path(os.environ.get("TMPDIR", fixture.LAB / "fixture-entrypoints" / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            case = Path(temporary)
            with (patch.object(fixture, "copy_to_guest"),
                  patch.object(fixture, "ssh_capture", return_value=Mock(
                      stdout="0" * 64 + "  /tmp/repart-al2-native-build-" + "a" * 32 + ".sh\n")),
                  patch.object(fixture, "ssh_command") as execute):
                with self.assertRaisesRegex(RuntimeError, "upload verification failed"):
                    fixture.ssh_script(case, 2222, Path("identity"), "native-build", "true\n")
            execute.assert_not_called()

    def test_guest_upload_timeout_has_an_actionable_error(self):
        timeout = subprocess.TimeoutExpired(["scp"], 30)
        with patch.object(fixture, "run", side_effect=timeout):
            with self.assertRaisesRegex(TimeoutError, "upload to /tmp/script.sh timed out"):
                fixture.copy_to_guest(2222, Path("identity"), Path("script.sh"),
                                      "/tmp/script.sh", timeout=30)

    def test_both_recipes_bind_the_signed_bios_media_and_live_workloads(self):
        for layout in ("normal", "shifted"):
            recipe = fixture.load_recipe(layout)
            self.assertEqual(recipe["target"], "/dev/disk/by-id/virtio-repart-al2-system")
            self.assertEqual(recipe["boot"]["write_qualification"], fixture.PROFILE)
            self.assertEqual(recipe["recovery"]["uuid"], fixture.RECOVERY_UUID)
            self.assertEqual(recipe["donor"]["uuid"], fixture.DONOR_UUID)
            self.assertEqual(set(recipe["production"]["units"]), {
                "crond.service", "repart-al2-writer.service", "repart-al2-writer.timer",
            })

    def test_shifted_recipe_moves_root_after_the_bios_boot_partition(self):
        recipe = fixture.load_recipe("shifted")
        partition = recipe["partitions"][0]
        self.assertEqual(partition["start"], "10 MiB")
        self.assertEqual(partition["size"], "20 GiB")
        self.assertEqual(partition["filesystem"], "xfs")
        self.assertEqual(partition["mountpoint"], "/")
        start = geometry_sectors(partition["start"], 512, "partition start", 1)
        size = geometry_sectors(partition["size"], 512, "partition size", 1)
        self.assertEqual((start, size), (20_480, 41_943_040))
        self.assertLess(start + size, 25_000_000_000 // 512 - 33)

    def test_apply_approval_parser_binds_the_prepared_activation_path(self):
        digest = "a" * 64
        output = (
            "reparture: prepared transaction " + "b" * 32 + "\n"
            "plan: /root/repart-al2/prepared/plan.json\n"
            "activation: /root/repart-al2/prepared/activation\n"
            f"approval SHA-256: {digest}\n"
        )
        self.assertEqual(
            fixture.parse_activation_digest(output, "/root/repart-al2/prepared/activation"), digest,
        )
        with self.assertRaisesRegex(ValueError, "prepared activation generation"):
            fixture.parse_activation_digest(output, "/root/repart-al2/other-generation")
        with self.assertRaisesRegex(ValueError, "one approval and activation path"):
            fixture.parse_activation_digest(
                "reparture: prepared transaction " + "b" * 32 + "\n" +
                "approval SHA-256: " + digest + "\n",
                "/root/repart-al2/prepared/activation",
            )
        with self.assertRaisesRegex(ValueError, "one approval and activation path"):
            fixture.parse_activation_digest(
                output + f"approval SHA-256: {digest}\n",
                "/root/repart-al2/prepared/activation",
            )

    def test_transaction_status_accepts_only_json_and_the_known_diagnostic(self):
        expected = {"phase": "complete", "transaction": "a" * 32}
        encoded = json.dumps(expected)
        self.assertEqual(fixture.parse_transaction_status(encoded), expected)
        self.assertEqual(
            fixture.parse_transaction_status("reparture: read transaction status\n" + encoded),
            expected,
        )
        with self.assertRaisesRegex(ValueError, "unexpected diagnostic prefix"):
            fixture.parse_transaction_status("warning: unexpected output\n" + encoded)
        with self.assertRaisesRegex(ValueError, "not a JSON object"):
            fixture.parse_transaction_status("[]")

    def test_production_readiness_is_bound_to_admission_and_ssh(self):
        transaction = "a" * 32
        command = fixture.production_ready_command(transaction)
        self.assertIn(f"/etc/repart/{transaction}/admitted.json", command)
        self.assertIn("systemctl is-active --quiet sshd.service", command)
        with self.assertRaisesRegex(ValueError, "transaction ID is invalid"):
            fixture.production_ready_command("../untrusted")

    def test_qemu_keeps_reboots_enabled_and_attaches_independent_devices(self):
        command = fixture.qemu_command(
            Path("source.qcow2"), Path("system.qcow2"), Path("seed.iso"),
            Path("recovery.raw"), Path("donor.raw"), Path("serial.log"), 2222, "test-uuid",
        )
        self.assertNotIn("-no-reboot", command)
        self.assertIn("virtio-blk-pci,drive=system,serial=repart-al2-system", command)
        self.assertIn("usb-storage,bus=repart-xhci.0,drive=recovery,serial=repart-al2-recovery", command)
        self.assertIn("virtio-blk-pci,drive=donor,serial=repart-al2-donor", command)

    def test_qemu_detached_boot_omits_seed_recovery_and_donor(self):
        command = fixture.qemu_command(
            Path("source.qcow2"), Path("system.qcow2"), None,
            None, None, Path("detached.serial.log"), 2223, "detached-uuid",
        )
        self.assertIn("virtio-blk-pci,drive=system,serial=repart-al2-system", command)
        self.assertFalse(any("seed" in argument for argument in command))
        self.assertFalse(any("recovery" in argument for argument in command))
        self.assertFalse(any("donor" in argument for argument in command))

    def test_final_geometry_matches_the_approved_gpt(self):
        table = {
            "partitiontable": {
                "label": "gpt",
                "id": "8f9fdf42-f88f-4273-a1b3-252210f76cec",
                "partitions": [
                    {
                        "node": "/dev/vda1", "start": 10485760, "size": 41943007,
                        "type": "0fc63daf-8483-4772-8e79-3d69d8477de4",
                        "uuid": "3b8499f5-5c83-4047-a1ab-4c511a82a7b7",
                    },
                    {
                        "node": "/dev/vda128", "start": 2048, "size": 2048,
                        "type": "21686148-6449-6e6f-744e-656564454649",
                        "uuid": "bea4b1d4-accb-4d31-aa83-06769b19eb70",
                    },
                ],
            },
        }
        plan = {
            "after": {
                "label": "gpt",
                "id": "8f9fdf42-f88f-4273-a1b3-252210f76cec",
                "blocks": 52428800,
                "sector": 512,
                "partitions": [
                    {
                        "number": 1, "start": 10485760, "size": 41943007,
                        "type": "0fc63daf-8483-4772-8e79-3d69d8477de4",
                        "uuid": "3b8499f5-5c83-4047-a1ab-4c511a82a7b7",
                    },
                    {
                        "number": 128, "start": 2048, "size": 2048,
                        "type": "21686148-6449-6e6f-744e-656564454649",
                        "uuid": "bea4b1d4-accb-4d31-aa83-06769b19eb70",
                    },
                ],
            },
        }
        temporary_root = Path(os.environ.get("TMPDIR", fixture.LAB / "fixture-entrypoints" / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            case = Path(temporary)
            with patch.object(fixture, "ssh_capture", side_effect=(
                Mock(stdout=json.dumps(table)), Mock(stdout="52428800\n"), Mock(stdout="512\n"),
            )):
                fixture.verify_final_geometry(case, 51351, Path("identity"), plan, "ordinary-reboot")
            self.assertEqual(
                json.loads((case / "ordinary-reboot-partition-table.json").read_text()),
                table,
            )

            table["partitiontable"]["partitions"][0]["start"] += 1
            with patch.object(fixture, "ssh_capture", side_effect=(
                Mock(stdout=json.dumps(table)), Mock(stdout="52428800\n"), Mock(stdout="512\n"),
            )):
                with self.assertRaisesRegex(RuntimeError, "partition 1 differs"):
                    fixture.verify_final_geometry(case, 51351, Path("identity"), plan, "detached")

    def test_normal_reboot_count_comes_from_observed_kernel_boots(self):
        serial = Mock()
        release = fixture.EXPECTED_KERNEL.encode()
        serial.read_bytes.return_value = b"Linux version " + release + b"\n" + \
            b"Linux version " + release + b"\n" + b"Linux version " + release + b"\n"
        self.assertEqual(fixture.observed_reboots(serial, fixture.EXPECTED_KERNEL), 2)

    def test_guest_profile_probe_matches_qualified_deadline_and_keeps_timeout_output(self):
        temporary_root = Path(os.environ.get("TMPDIR", fixture.LAB / "fixture-entrypoints" / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            case = Path(temporary)
            expected = "RELEASE amzn 2\nKERNEL " + fixture.EXPECTED_KERNEL + "\n"
            with patch.object(fixture, "ssh_capture", return_value=Mock(stdout=expected)) as ssh_capture:
                self.assertEqual(fixture.capture_guest_profile(case, 51351, Path("identity")), expected)
            self.assertEqual(ssh_capture.call_args.kwargs["timeout"], 90)
            self.assertIn("cloud-init --version", ssh_capture.call_args.args[2])
            self.assertEqual((case / "guest-profile.log").read_text(encoding="utf-8"), expected)

            timeout = subprocess.TimeoutExpired(["ssh"], 90, output=b"RELEASE amzn 2\n")
            with patch.object(fixture, "ssh_capture", side_effect=timeout):
                with self.assertRaisesRegex(TimeoutError, "exceeded 90 seconds"):
                    fixture.capture_guest_profile(case, 51351, Path("identity"))
            self.assertEqual((case / "guest-profile.log").read_text(encoding="utf-8"), "RELEASE amzn 2\n")

    def test_product_source_archive_is_manifested_and_contains_native_build_inputs(self):
        temporary_root = Path(os.environ.get("TMPDIR", fixture.LAB / "fixture-entrypoints" / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            case = Path(temporary)
            archive = fixture.create_product_source(case)
            self.assertTrue(archive.is_file())
            self.assertFalse(hasattr(fixture, "PRODUCT_FILES"))
            manifest = (case / "product-source.sha256").read_text(encoding="ascii")
            for name in (
                "README.md", "bios_platform.py", "build-efi.sh", "build-net.py",
                "maintenance-init", "native_image.py", "native_repositories.py",
                "selector-efi.c", "packaging/build-package.sh", "packaging/README.md",
                "packaging/reparture", "packaging/rpm/reparture.spec", "packaging/VERSION",
            ):
                self.assertIn(f"  {name}\n", manifest)
            self.assertNotIn("__pycache__", manifest)

    def test_native_image_receipt_requires_installed_amazon_linux_2_kernel_packages(self):
        packages = ["kernel-4.14.181-140.257.amzn2.x86_64"]
        manifest = {
            "native_distribution": {"id": "amzn", "version_id": "2"},
            "kernel_release": fixture.EXPECTED_KERNEL,
            "kernel_packages": {
                "source": "installed", "kernel_release": fixture.EXPECTED_KERNEL,
                "packages": packages,
            },
            "userspace": {"packages": ["systemd", "xfsprogs"]},
        }
        receipt = fixture.validate_native_image_manifest(manifest)
        self.assertEqual(receipt["distribution"], manifest["native_distribution"])
        self.assertEqual(receipt["kernel_packages"]["packages"], packages)
        self.assertEqual(receipt["userspace"], manifest["userspace"])

        invalid = dict(manifest)
        invalid["native_distribution"] = {"id": "fedora", "version_id": "2"}
        with self.assertRaisesRegex(ValueError, "Amazon Linux 2"):
            fixture.validate_native_image_manifest(invalid)
        invalid = dict(manifest)
        invalid["kernel_packages"] = dict(manifest["kernel_packages"], source="repository")
        with self.assertRaisesRegex(ValueError, "installed AL2 RPM provenance"):
            fixture.validate_native_image_manifest(invalid)

    def test_stage_only_receipts_media_without_constructing_a_qemu_command(self):
        record = {"state": "staged", "allocated_bytes": 1234}
        with (patch.object(fixture, "create_case", return_value={}) as create_case,
              patch.object(fixture, "write_stage_record", return_value=record) as write_record,
              patch.object(fixture, "qemu_command") as qemu_command,
              redirect_stdout(io.StringIO())):
            result = fixture.run_case(Path("new-case"), "shifted", 1800, stage_only=True)
        self.assertIs(result, record)
        create_case.assert_called_once_with(Path("new-case"), "shifted")
        write_record.assert_called_once_with({}, "shifted", "staged")
        qemu_command.assert_not_called()

        with patch.object(fixture, "create_case") as create_case:
            with self.assertRaisesRegex(ValueError, "cannot be combined"):
                fixture.run_case(Path("new-case"), "shifted", 1800,
                                 stage_only=True, run_staged=True)
        create_case.assert_not_called()

    def test_package_artifact_copy_uses_the_exact_guest_source_path(self):
        with patch.object(fixture, "run") as run:
            fixture.copy_from_guest(2222, Path("identity"),
                                    "/root/repart-al2/package-output/reparture-test-package.rpm",
                                    Path("reparture.rpm"))
        arguments = run.call_args.args
        self.assertEqual(arguments[0], "scp")
        self.assertIn("repart-qual@127.0.0.1:/root/repart-al2/package-output/reparture-test-package.rpm",
                      arguments)
        self.assertEqual(arguments[-1], Path("reparture.rpm"))

    def test_command_line_exposes_stage_and_verified_staged_run_modes(self):
        cases = (
            ("--stage-only", True, False),
            ("--run-staged-case", False, True),
        )
        for option, stage_only, run_staged in cases:
            with self.subTest(option=option):
                with (patch.object(fixture, "load_recipe"),
                      patch.object(fixture, "run_case") as run_case,
                      patch.object(sys, "argv", ["amazon-linux-2-reconstruction.py",
                                                  "staged-case", option])):
                    fixture.main()
                run_case.assert_called_once_with(
                    Path("staged-case"), "shifted", 1800,
                    stage_only=stage_only, run_staged=run_staged,
                )

        with (patch.object(fixture, "load_recipe"),
              patch.object(sys, "argv", ["amazon-linux-2-reconstruction.py", "staged-case",
                                          "--stage-only", "--run-staged-case"])):
            with self.assertRaises(SystemExit) as error:
                fixture.main()
        self.assertEqual(error.exception.code, 2)

    def test_remote_prepare_script_parses_as_bash_and_binds_the_emulator_profile(self):
        script = fixture.prepare_script()

        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        python_blocks = re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", script, re.DOTALL)
        self.assertEqual(len(python_blocks), 3)
        for block in python_blocks:
            ast.parse(block)

        self.assertNotIn("__RECOVERY_UUID__", script)
        self.assertNotIn("__DONOR_UUID__", script)
        self.assertNotIn("__PROFILE__", script)
        self.assertIn('qualification = plan["boot"]["write_qualification"]["profile"]', script)
        self.assertIn('qualification["id"] == "qemu-bios-test"', script)
        self.assertIn('qualification["scope"] == "emulator"', script)
        self.assertIn("rpm -q rpm-build python3 cronie", script)
        self.assertIn("yum install -y rpm-build python3 cronie", script)
        self.assertIn("command -v mkfs.ext4 >/dev/null", script)
        self.assertIn('build-package.sh" rpm "$WORK/package-output"', script)
        self.assertIn("native_dist=$(rpm --eval '%{?dist}')", script)
        self.assertIn('test "$native_dist" = ".amzn2"', script)
        self.assertIn('for candidate in "$WORK/package-output"/reparture-*.rpm; do', script)
        self.assertIn("rpm -qp --qf '%{SOURCEPACKAGE}'", script)
        self.assertIn("rpm -qp --qf '%{ARCH}' " + '"$candidate"', script)
        self.assertIn('test "$package_arch" = "x86_64"', script)
        self.assertIn("package_expected_filename=$(rpm -qp --qf", script)
        self.assertIn('%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm', script)
        self.assertIn("installed_arch=$(rpm -q --qf '%{ARCH}' reparture)", script)
        self.assertIn('test "$installed_arch" = "$package_arch"', script)
        self.assertEqual(script.count("REPARTURE_RPM_ARCH="), 1)
        self.assertIn('yum localinstall -y "$package"', script)
        self.assertIn("test -x /usr/bin/readelf", script)
        self.assertIn('/usr/bin/reparture apply "$RECIPE" --prepared-dir "$WORK/prepared"', script)
        self.assertIn('test "$(/usr/bin/reparture version)" = "$(cat "$SOURCE/packaging/VERSION")"', script)
        self.assertIn('"$WORK/prepared/PREPARATION.json"', script)
        self.assertIn('"$WORK/prepared/activation/image.json"', script)
        self.assertIn('receipt["plan_sha256"] == hashlib.sha256(plan_path.read_bytes()).hexdigest()', script)
        self.assertIn('activation["files"]["image.json"]', script)
        self.assertNotIn('/usr/bin/reparture inventory', script)
        self.assertNotIn('/usr/bin/reparture bootstrap classify-plan', script)
        self.assertNotIn('/usr/bin/reparture build-native', script)
        self.assertNotIn('/usr/bin/reparture make-image bundle', script)
        self.assertNotIn('/usr/bin/reparture publish-activation', script)
        self.assertNotIn('"$REPART/repart.py"', script)
        self.assertNotIn('"$REPART/bootstrap.py"', script)
        self.assertNotIn('"$REPART/make-image.sh"', script)
        self.assertIn('"atomic_power_loss_bytes": 512', script)
        self.assertNotIn("rm /etc/repart/bios-qualifications", script)
        self.assertIn("/etc/cron.d/repart-al2-writer", script)
        self.assertIn("tick cron", script)
        self.assertNotIn("$MEDIA", script)
        self.assertNotIn("mount ", script)
        self.assertNotIn("cp -R", script)

    def test_reconstruction_uses_high_level_apply_and_cleanup_commands(self):
        source = FIXTURE.read_text(encoding="utf-8")
        self.assertIn(
            'f"--approve {activation_digest} --reboot"',
            source,
        )
        self.assertIn(
            'f"/usr/bin/reparture apply /root/repart-al2/recipe.yaml --prepared-dir {prepared_dir} "',
            source,
        )
        self.assertIn(
            'sudo /usr/bin/reparture cleanup {prepared_dir}/plan.json --confirm-healthy',
            source,
        )
        self.assertIn('f"sudo /usr/bin/reparture status {prepared_dir}/plan.json"', source)
        self.assertIn("ordinary_reboot_verification", source)
        self.assertIn("admitted_receipt_after != admitted_receipt_before", source)


if __name__ == "__main__":
    unittest.main()
