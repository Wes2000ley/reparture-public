import ast
from contextlib import redirect_stdout
import hashlib
import importlib.util
import inspect
import io
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


FIXTURE = Path(__file__).with_name("debian-12-reconstruction.py")
SPEC = importlib.util.spec_from_file_location("debian_12_reconstruction", FIXTURE)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


class Debian12ReconstructionTests(unittest.TestCase):
    def require_artifacts(self, *paths):
        missing = [str(path) for path in paths if not path.is_file()]
        if missing:
            self.skipTest("external Debian qualification inputs are missing: " + ", ".join(missing))

    def test_pinned_release_artifacts_match_their_approved_identities(self):
        self.require_artifacts(
            fixture.RELEASE_ARTIFACTS / fixture.DEB_FILENAME,
            fixture.RELEASE_ARTIFACTS / "SOURCE-MANIFEST.sha256",
            fixture.UKIFY,
        )
        package, manifest, ukify = fixture.verify_release_package()
        self.assertEqual(package.name, fixture.DEB_FILENAME)
        self.assertEqual(fixture.file_sha256(package), fixture.DEB_SHA256)
        self.assertEqual(fixture.file_sha256(manifest), fixture.SOURCE_MANIFEST_SHA256)
        self.assertEqual(fixture.file_sha256(ukify), fixture.UKIFY_SHA256)

    def test_official_bookworm_image_is_pinned_and_readable_by_qemu(self):
        self.require_artifacts(fixture.IMAGE, fixture.IMAGE_MANIFEST)
        image = fixture.verify_official_image()
        self.assertEqual(image["sha512"], fixture.IMAGE_SHA512)
        self.assertEqual(image["sha512sums_sha256"], fixture.IMAGE_MANIFEST_SHA256)
        self.assertEqual(image["verification"], "pinned HTTPS Debian Cloud SHA512SUMS manifest")

    def test_guest_install_script_uses_the_pinned_deb_and_uki_tool(self):
        script = fixture.package_install_script(fixture.DEB_VERSION)
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn("apt-get install -y --no-install-recommends", script)
        self.assertIn("apparmor-utils", script)
        self.assertIn("apt-get install -y --no-install-recommends efibootmgr", script)
        self.assertIn("python3-pefile systemd-boot-efi zstd", script)
        self.assertIn("EFI_BOOT_ENTRIES_BEFORE_SHA256", script)
        self.assertIn("EFI_BOOT_ENTRIES_AFTER_SHA256", script)
        self.assertIn("EFI_ESP_FILES_BEFORE_SHA256", script)
        self.assertIn("EFI_ESP_FILES_AFTER_SHA256", script)
        self.assertIn('test "$efi_boot_before" = "$efi_boot_after"', script)
        self.assertIn('test "$efi_files_before" = "$efi_files_after"', script)
        self.assertIn("/usr/lib/systemd/boot/efi/linuxx64.efi.stub", script)
        self.assertIn(f'"{fixture.DEB_SHA256}"', script)
        self.assertIn(f'"{fixture.SOURCE_MANIFEST_SHA256}"', script)
        self.assertIn(f'"{fixture.UKIFY_SHA256}"', script)
        self.assertIn('python3 -c \'import pefile\'', script)
        self.assertIn("/usr/local/bin/ukify", script)
        self.assertNotIn("dpkg-deb --build", script)
        self.assertNotIn("dpkg-buildpackage", script)

    def test_integrated_admission_release_is_pinned_to_the_corrected_package(self):
        self.require_artifacts(
            fixture.ADMISSION_RELEASE_ARTIFACTS / fixture.DEB_FILENAME,
            fixture.ADMISSION_RELEASE_ARTIFACTS / "SOURCE-MANIFEST.sha256",
            fixture.UKIFY,
        )
        package, manifest, ukify = fixture.verify_admission_release_package()
        self.assertEqual(package.name, fixture.DEB_FILENAME)
        self.assertEqual(fixture.file_sha256(package), fixture.ADMISSION_DEB_SHA256)
        self.assertEqual(fixture.file_sha256(manifest), fixture.ADMISSION_SOURCE_MANIFEST_SHA256)
        self.assertEqual(fixture.file_sha256(ukify), fixture.UKIFY_SHA256)

    def test_integrated_reinstall_uses_local_dpkg_without_reseeding_or_repository_updates(self):
        release = {
            "version": fixture.DEB_VERSION,
            "deb_filename": fixture.DEB_FILENAME,
            "deb_sha256": fixture.ADMISSION_DEB_SHA256,
            "source_manifest_sha256": fixture.ADMISSION_SOURCE_MANIFEST_SHA256,
            "ukify_sha256": fixture.UKIFY_SHA256,
            "ukify_source_revision": fixture.UKIFY_SOURCE_REVISION,
        }
        script = fixture.package_reinstall_script(release)
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn('dpkg -i "$deb"', script)
        self.assertIn(f'"{fixture.ADMISSION_DEB_SHA256}"', script)
        self.assertIn(f'"{fixture.ADMISSION_SOURCE_MANIFEST_SHA256}"', script)
        self.assertIn(f'"{fixture.DEB_SHA256}"', script)
        self.assertIn("EFI_BOOT_ENTRIES_BEFORE_SHA256", script)
        self.assertIn("EFI_ESP_FILES_AFTER_SHA256", script)
        self.assertIn("dpkg -V reparture", script)
        self.assertNotIn("apt-get", script)
        self.assertNotIn("workload seed", script)
        old_ukify_path = 'sha256sum "$old_dir/ukify-v255.22"'
        self.assertNotIn(old_ukify_path, script)
        self.assertLess(script.index('sha256sum "$ukify"'),
                        script.index('install -m 0755 /tmp/repart-debian-ukify'))
        self.assertLess(script.index('install -m 0755 /tmp/repart-debian-ukify'),
                        script.index('dpkg -i "$deb"'))

    def test_cleaned_case_retry_guard_checks_source_generation_before_reinstall(self):
        script = fixture.cleaned_case_attempt_guard_script(
            "/root/repart-debian/prepared-admission-02", "a" * 32,
        )
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn("/usr/local/bin/ukify", script)
        self.assertIn("EFI/repart", script)
        self.assertIn("BootNext:", script)
        self.assertIn("PREPACKAGE_RETRY_SAFE=yes", script)
        self.assertNotIn("dpkg -i", script)

    def test_installed_release_continuation_guard_is_read_only(self):
        release = {
            "version": fixture.DEB_VERSION,
            "deb_filename": fixture.DEB_FILENAME,
            "deb_sha256": fixture.ADMISSION_DEB_SHA256,
            "source_manifest_sha256": fixture.ADMISSION_SOURCE_MANIFEST_SHA256,
            "ukify_sha256": fixture.UKIFY_SHA256,
        }
        script = fixture.installed_release_guard_script(
            release, {"boot_entries": "a" * 64, "esp_files": "b" * 64},
            "/root/repart-debian/prepared-admission-02", "c" * 32,
        )
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn(f'"{fixture.ADMISSION_DEB_SHA256}"', script)
        self.assertIn(f'"{fixture.ADMISSION_SOURCE_MANIFEST_SHA256}"', script)
        self.assertIn('"' + "a" * 64 + '"', script)
        self.assertIn('"' + "b" * 64 + '"', script)
        self.assertIn("EFI/repart", script)
        self.assertIn("INSTALLED_RELEASE_CONTINUATION_SAFE=yes", script)
        self.assertNotIn("dpkg -i", script)
        self.assertNotIn("systemctl start", script)

    def test_cleaned_case_attempt_uses_replayable_state_not_failure_text(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            stage = b'{"state":"running"}\n'
            cancellation = b'{"transaction":"' + b"a" * 32 + b'"}\n'
            (case / "stage.json").write_bytes(stage)
            (case / "cleanup-cancellation-result.json").write_bytes(cancellation)
            (case / "admission-01.serial.log").write_text(
                "Linux version 6.1.0\nPowering off.\n", encoding="utf-8",
            )
            release = {
                "deb_sha256": fixture.ADMISSION_DEB_SHA256,
                "deb_filename": fixture.DEB_FILENAME,
                "source_manifest_sha256": fixture.ADMISSION_SOURCE_MANIFEST_SHA256,
                "ukify_sha256": fixture.UKIFY_SHA256,
            }
            (case / "admission-run.json").write_text(json.dumps({
                "version": 1, "state": "interrupted", "release": release,
                "cancelled_transaction": "a" * 32,
                "original_stage_sha256": hashlib.sha256(stage).hexdigest(),
                "original_cancellation_sha256": hashlib.sha256(cancellation).hexdigest(),
                "error": "a different pre-activation failure",
            }), encoding="utf-8")
            attempt = fixture.select_cleaned_case_attempt(case, release, "a" * 32)
            self.assertEqual(attempt["run_id"], "02")
            self.assertEqual(attempt["retry_of_sha256"], fixture.file_sha256(case / "admission-run.json"))

            package_receipt = (
                f"DEB_PACKAGE={fixture.DEB_FILENAME}\n"
                f"DEB_SHA256={fixture.ADMISSION_DEB_SHA256}\n"
                f"SOURCE_MANIFEST_SHA256={fixture.ADMISSION_SOURCE_MANIFEST_SHA256}\n"
                f"UKIFY_SHA256={fixture.UKIFY_SHA256}\n"
                "EFI_BOOT_ENTRIES_UNCHANGED=yes\nEFI_ESP_FILES_UNCHANGED=yes\n"
                f"EFI_BOOT_ENTRIES_BEFORE_SHA256={'a' * 64}\n"
                f"EFI_BOOT_ENTRIES_AFTER_SHA256={'a' * 64}\n"
                f"EFI_ESP_FILES_BEFORE_SHA256={'b' * 64}\n"
                f"EFI_ESP_FILES_AFTER_SHA256={'b' * 64}\n"
            )
            (case / "admission-02-package-receipt.txt").write_text(package_receipt, encoding="utf-8")
            (case / "admission-02.serial.log").write_text(
                "Linux version 6.1.0\nPowering off.\n", encoding="utf-8",
            )
            (case / "admission-run-02.json").write_text(json.dumps({
                "version": 1, "state": "interrupted", "attempt": "02", "release": release,
                "cancelled_transaction": "a" * 32,
                "original_stage_sha256": hashlib.sha256(stage).hexdigest(),
                "original_cancellation_sha256": hashlib.sha256(cancellation).hexdigest(),
                "error": "timer workload preflight incomplete",
            }), encoding="utf-8")
            continuation = fixture.select_cleaned_case_attempt(case, release, "a" * 32)
            self.assertEqual(continuation["run_id"], "02")
            self.assertTrue(continuation["continue_after_package"])

            (case / "admission-02.serial.log").write_text(
                "repart: maintenance kernel 6.1.0\n", encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "recovery handoff"):
                fixture.select_cleaned_case_attempt(case, release, "a" * 32)

    def test_cleaned_case_workload_guard_preserves_enforcement_and_timer_activity(self):
        script = fixture.workload_preservation_guard_script()
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn(f'"{fixture.HOME_UUID}"', script)
        self.assertIn("nodev nosuid noexec", script)
        self.assertIn("repart-debian-worker (enforce)", script)
        self.assertIn("repart-debian-writer.timer", script)
        self.assertIn("systemctl restart repart-debian-profile.service", script)
        self.assertIn("systemctl start repart-debian-writer.service", script)
        self.assertIn("timer-did-not-write-after-oneshot", script)
        self.assertIn('state.get("shadow") != "denied"', script)
        self.assertNotIn("workload seed", script)

    def test_cleanup_receipt_requires_replay_and_original_geometry_to_match(self):
        source = fixture.LAB / "previously-cleaned-case"
        names = (
            "cleanup-cancellation-result.json", "cleanup-state-before-03.json",
            "cleanup-state-after-03.json", "cleanup-state-replay-04.json",
            "plan.json", "activation.sha256", "recipe.yaml",
        )
        self.require_artifacts(*(source / name for name in names))
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            for name in names:
                shutil.copyfile(source / name, case / name)
            stage = {"recipe_sha256": fixture.file_sha256(case / "recipe.yaml")}
            result, transaction = fixture.verify_cancelled_case_receipts(case, stage)
            self.assertEqual(transaction, result["transaction"])

            after_path = case / "cleanup-state-after-03.json"
            replay_path = case / "cleanup-state-replay-04.json"
            after = json.loads(after_path.read_text(encoding="utf-8"))
            replay = json.loads(replay_path.read_text(encoding="utf-8"))
            disk = "/dev/disk/by-id/virtio-repart-home"
            after["gpt"][disk]["geometry"]["partitions"][0]["size"] += 1
            replay["gpt"][disk]["geometry"]["partitions"][0]["size"] += 1
            after_path.write_text(json.dumps(after), encoding="utf-8")
            replay_path.write_text(json.dumps(replay), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "changed approved disk, boot, or production state"):
                fixture.verify_cancelled_case_receipts(case, stage)

    def test_admission_run_receipt_does_not_rewrite_original_case_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            original_stage = b'{"state":"running","prior_release":"first"}\n'
            (case / "stage.json").write_bytes(original_stage)
            (case / "admission-release-stage.json").write_text(json.dumps({
                "original_stage_sha256": hashlib.sha256(original_stage).hexdigest(),
                "original_cancellation_sha256": "a" * 64,
            }), encoding="utf-8")
            artifacts = {
                "case": case, "release": {"version": fixture.DEB_VERSION},
                "previous_transaction": "1" * 32,
                "run_id": "01", "run_path": case / "admission-run.json",
                "retry_of_sha256": None,
            }
            fixture.write_admission_run_state(artifacts, "running")
            fixture.write_admission_run_state(artifacts, "complete", transaction="2" * 32)
            self.assertEqual((case / "stage.json").read_bytes(), original_stage)
            self.assertEqual(json.loads((case / "admission-run.json").read_text())["state"], "complete")

    def test_continuation_keeps_the_interrupted_receipt_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            original_stage = b'{"state":"running"}\n'
            (case / "stage.json").write_bytes(original_stage)
            release = {"version": fixture.DEB_VERSION}
            prior = {
                "version": 1, "state": "interrupted", "attempt": "02",
                "release": release, "original_stage_sha256": hashlib.sha256(original_stage).hexdigest(),
                "error": "the timer workload preflight stopped before preparation",
            }
            run_path = case / "admission-run-02.json"
            run_path.write_text(json.dumps(prior), encoding="utf-8")
            artifacts = {
                "case": case, "release": release, "previous_transaction": "1" * 32,
                "run_id": "02", "run_path": run_path, "continue_after_package": True,
            }

            fixture.write_admission_run_state(artifacts, "running")
            running = json.loads(run_path.read_text(encoding="utf-8"))
            self.assertEqual(running["state"], "running")
            self.assertEqual(running["prior_interruption"]["error"], prior["error"])
            fixture.write_admission_run_state(artifacts, "complete", transaction="2" * 32)
            completed = json.loads(run_path.read_text(encoding="utf-8"))
            self.assertEqual(completed["state"], "complete")
            self.assertEqual(completed["prior_interruption"]["error"], prior["error"])

    def test_separate_efi_stub_install_preserves_vendor_boot_state(self):
        script = fixture.efi_stub_install_script()
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn("apt-get install -y --no-install-recommends systemd-boot-efi", script)
        self.assertIn("efibootmgr --verbose", script)
        self.assertIn("find /boot/efi -type f", script)
        self.assertIn('test "$efi_boot_before" = "$efi_boot_after"', script)
        self.assertIn('test "$efi_files_before" = "$efi_files_after"', script)
        self.assertIn("/usr/lib/systemd/boot/efi/linuxx64.efi.stub", script)
        self.assertIn(r"printf 'EFI_BOOT_ENTRIES_UNCHANGED=%s\n' yes", script)
        self.assertIn(r"printf 'EFI_ESP_FILES_UNCHANGED=%s\n' yes", script)
        self.assertNotIn("bootctl install", script)

    def test_resume_path_installs_and_records_debian_efi_stub(self):
        source = inspect.getsource(fixture.run_case)
        self.assertIn('"install-efi-stub{retry_suffix}"', source)
        self.assertIn("efi_stub_install_script()", source)
        self.assertIn('f"{evidence_prefix}efi-stub-verification.json"', source)
        self.assertIn('"efi_stub": efi_stub', source)

    def test_recovery_handoff_wait_reports_admission_refusal_immediately(self):
        with tempfile.TemporaryDirectory() as temporary:
            serial = Path(temporary) / "serial.log"
            serial.write_text(
                "reparture: published local recovery assets at /run/recovery\n"
                "repart: production boot fence would start an unapproved unit before admission: systemd-growfs@-.service\n"
                "reparture: install the explicitly approved recovery path failed with exit status 1\n",
                encoding="utf-8",
            )
            guest = SimpleNamespace(serial=serial, alive=Mock())
            with self.assertRaisesRegex(RuntimeError, "systemd-growfs@-.service"):
                fixture.wait_for_recovery_boot(guest, timeout=60)
            guest.alive.assert_not_called()

    def test_recovery_handoff_requires_published_assets_before_maintenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            serial = Path(temporary) / "serial.log"
            serial.write_text(
                "reparture: published local recovery assets at /run/recovery\n"
                "repart: maintenance kernel 6.1.0\n",
                encoding="utf-8",
            )
            guest = SimpleNamespace(serial=serial, alive=Mock())
            fixture.wait_for_recovery_boot(guest, timeout=60)
            guest.alive.assert_not_called()

            serial.write_text("repart: maintenance kernel 6.1.0\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "before its recovery assets"):
                fixture.wait_for_recovery_boot(guest, timeout=60)

    def test_preparation_retry_guard_is_valid_and_checks_the_empty_generation(self):
        script = fixture.preparation_retry_guard_script("/root/repart-debian/prepared-retry")
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn(f'"{fixture.DEB_SHA256}"', script)
        self.assertIn(f'"{fixture.UKIFY_SHA256}"', script)
        self.assertIn(".INCOMPLETE", script)
        self.assertIn('test ! -e "$directory/plan.json"', script)
        self.assertIn("Failure: compile the approved storage layout failed with exit status 1", script)
        self.assertIn("Failure: the native systemd EFI stub is unavailable", script)
        self.assertIn("bootstrap classify-plan", script)
        self.assertIn("/root/repart-debian/prepared-retry", script)
        self.assertIn("admitted.json", script)
        self.assertIn("RETRY_SAFE=preparation-only", script)

    def test_recipe_uses_only_supported_partition_change_fields(self):
        recipe = fixture.recipe_text()
        self.assertIn("filesystem: ext4", recipe)
        self.assertIn("mountpoint: /home", recipe)
        self.assertNotIn(f"uuid: {fixture.HOME_UUID}", recipe)
        self.assertIn("findmnt -n -o UUID --mountpoint /home", inspect.getsource(fixture.verify_production))

    def test_home_filesystem_is_mounted_persistently_before_the_workload(self):
        for script in (fixture.home_mount_setup_script(), fixture.preparation_retry_home_setup_script()):
            syntax = subprocess.run(
                ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, check=False,
            )
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
        setup = fixture.home_mount_setup_script()
        self.assertIn(f"UUID={fixture.HOME_UUID} /home ext4 defaults,nodev,nosuid,noexec 0 2", setup)
        self.assertIn("cp -a /home/. /mnt/repart-home/", setup)
        self.assertIn("systemctl daemon-reload", setup)
        resume = fixture.preparation_retry_home_setup_script()
        self.assertLess(resume.index("systemctl stop"), resume.index("mount /home"))

    def test_guest_fixture_uses_prepare_then_explicit_approved_apply(self):
        source = inspect.getsource(fixture.run_case)
        self.assertIn("reparture prepare", source)
        self.assertIn("--approve {activation_digest} --reboot", source)

    def test_retry_loader_accepts_only_the_known_preparation_receipt_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            lab = Path(temporary)
            case = lab / "retry-case"
            release = case / "release-artifacts"
            release.mkdir(parents=True)
            recipe = case / "recipe.yaml"
            recipe.write_text("target: test\n", encoding="utf-8")
            deb = release / fixture.DEB_FILENAME
            deb.write_bytes(b"deb")
            manifest = release / "SOURCE-MANIFEST.sha256"
            manifest.write_bytes(b"source")
            ukify = release / "ukify-v255.22"
            ukify.write_bytes(b"ukify")
            for name, value in {
                "package-install.log": "installed\n",
                "package-receipt.txt": (
                    f"DEB_PACKAGE={fixture.DEB_FILENAME}\nDEB_SHA256={fixture.DEB_SHA256}\n"
                    f"SOURCE_MANIFEST_SHA256={fixture.SOURCE_MANIFEST_SHA256}\n"
                    f"UKIFY_SHA256={fixture.UKIFY_SHA256}\n"
                    f"UKIFY_SOURCE_REVISION={fixture.UKIFY_SOURCE_REVISION}\n"
                    f"INSTALLED_PACKAGE=reparture {fixture.DEB_VERSION} amd64 install ok installed\n"
                    "PRODUCTION_KERNEL=6.1.0-56-amd64\n"
                ),
                "workload-setup.log": "repart-debian-worker (enforce)\n",
                "source-guest-profile.log": "DEB absent\n",
                "apply-prepare.log": "prepared transaction receipt is unavailable\n",
            }.items():
                (case / name).write_text(value, encoding="utf-8")
            (case / "stage.json").write_text(json.dumps({
                "version": 1,
                "state": "running",
                "source_image_sha512": fixture.IMAGE_SHA512,
                "recipe_sha256": fixture.file_sha256(recipe),
                "deb_sha256": fixture.DEB_SHA256,
                "package_source_manifest_sha256": fixture.SOURCE_MANIFEST_SHA256,
                "ukify_sha256": fixture.UKIFY_SHA256,
            }), encoding="utf-8")
            artifacts = {"deb": deb, "source_manifest": manifest, "ukify": ukify}

            with (patch.object(fixture, "LAB", lab),
                  patch.object(fixture, "verify_official_image", return_value={"sha512": fixture.IMAGE_SHA512}),
                  patch.object(fixture, "case_release_artifacts", return_value=artifacts),
                  patch.object(fixture, "verify_case_storage")):
                loaded = fixture.load_preparation_retry_case(case)
                self.assertEqual(loaded["case"], case)
                self.assertEqual(loaded["system_disk"], case / "system.qcow2")
                (case / "apply-prepare.log").write_text("other failure\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "known pre-preparation error"):
                    fixture.load_preparation_retry_case(case)

    def test_embedded_production_workload_is_valid_python_and_writes_lines(self):
        script = fixture.workload_setup_script()
        syntax = subprocess.run(
            ["bash", "-n"], input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        marker = "cat > /usr/local/sbin/repart-debian-workload <<'PY'\n"
        self.assertIn(marker, script)
        python_source = script.split(marker, 1)[1].split("\nPY\n", 1)[0]
        ast.parse(python_source)
        tick = next(line for line in python_source.splitlines() if "durable timer write" in line)
        self.assertEqual(tick.count("\\"), 1)

        probe_marker = "cat > /usr/local/sbin/repart-debian-confined-probe <<'PY'\n"
        probe_source = script.split(probe_marker, 1)[1].split("\nPY\n", 1)[0]
        ast.parse(probe_source)
        self.assertIn("audit deny /etc/shadow r,", script)
        self.assertIn("repart-debian-profile.service", fixture.recipe_text())

    def test_production_workload_selects_the_requested_admission(self):
        source = fixture.workload_setup_script().split(
            "cat > /usr/local/sbin/repart-debian-workload <<'PY'\n", 1,
        )[1].split("\nPY\n", 1)[0]
        current, historical = "a" * 32, "b" * 32
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / "workload.py"
            for old, new in (
                ("/home/repart-debian-workload", root / "workload"),
                ("/root/repart-debian/workload.json", root / "manifest.json"),
                ("/etc/repart", root / "admission"),
            ):
                source = source.replace(f'Path("{old}")', f"Path({str(new)!r})")
            script.write_text(source, encoding="utf-8")
            command = ["python3", "-B", str(script)]
            subprocess.run([*command, "seed"], check=True)
            (root / "workload/activity.log").write_text("2000000000 durable timer write\n")
            for transaction, layout in ((current, "restored"), (historical, "original")):
                admission = root / "admission" / transaction / "admitted.json"
                admission.parent.mkdir(parents=True)
                admission.write_text(json.dumps({"transaction": transaction, "layout": layout, "admitted_at": 1}))
            result = subprocess.run([*command, "verify", current], check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(result.stdout)["files"], 512)
            result = subprocess.run([*command, "verify", historical], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not have a restored admission record", result.stderr)

    def test_debian_guest_uses_the_debian_ssh_account(self):
        command = fixture.ssh_arguments(2230, Path("identity"), "true")
        self.assertIn("-n", command)
        self.assertEqual(command[-2], "debian@127.0.0.1")
        self.assertEqual(command[-1], "true")

    def test_original_guest_profile_probe_allows_the_package_to_be_absent(self):
        guest = Mock()
        guest.ssh.return_value = SimpleNamespace(stdout="DEB absent\n")
        self.assertEqual(fixture.capture_profile(guest), "DEB absent\n")
        self.assertIn("|| echo absent", guest.ssh.call_args.args[0])

    def test_stage_receipt_binds_deb_manifest_and_ukify_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            release = case / "release-artifacts"
            release.mkdir()
            recipe = case / "recipe.yaml"
            recipe.write_text("target: test\n", encoding="utf-8")
            deb = release / fixture.DEB_FILENAME
            deb.write_bytes(b"pinned deb")
            manifest = release / "SOURCE-MANIFEST.sha256"
            manifest.write_bytes(b"pinned source manifest")
            ukify = release / "ukify-v255.22"
            ukify.write_bytes(b"pinned ukify")
            artifacts = {
                "case": case,
                "recipe": recipe,
                "deb": deb,
                "source_manifest": manifest,
                "ukify": ukify,
            }

            receipt = fixture.write_stage_record(artifacts, "running")

        self.assertEqual(receipt["deb_sha256"], hashlib.sha256(b"pinned deb").hexdigest())
        self.assertEqual(receipt["package_source_manifest_sha256"],
                         hashlib.sha256(b"pinned source manifest").hexdigest())
        self.assertEqual(receipt["ukify_sha256"], hashlib.sha256(b"pinned ukify").hexdigest())

    def test_stage_only_returns_before_starting_a_guest(self):
        self.assertEqual(fixture.STAGING_ALLOCATED_LIMIT, 96 * 1024 * 1024)
        artifacts = {"case": Path("case")}
        receipt = {"state": "staged", "allocated_bytes": 1234}
        output = io.StringIO()
        with (patch.object(fixture, "create_case", return_value=artifacts),
              patch.object(fixture, "write_stage_record", return_value=receipt),
              patch.object(fixture, "DebianGuest") as guest,
              redirect_stdout(output)):
            result = fixture.run_case(Path("case"), 60, stage_only=True)

        self.assertEqual(result, receipt)
        self.assertEqual(output.getvalue(), '{\n  "allocated_bytes": 1234,\n  "state": "staged"\n}\n')
        guest.assert_not_called()


if __name__ == "__main__":
    unittest.main()
