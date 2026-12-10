import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


FIXTURE = Path(__file__).with_name("oraclelinux9-reconstruction.py")
sys.path.insert(0, str(FIXTURE.parent.parent))
SPEC = importlib.util.spec_from_file_location("oraclelinux9_reconstruction", FIXTURE)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)

KERNEL = "5.14.0-741.27.1.el9_9.x86_64"
UEK = "6.12.0-204.92.4.2.el9uek.x86_64"


def plan_fixture():
    return {
        "transaction": "a" * 32,
        "production_distribution": {"id": "ol", "version_id": "9.8", "running_kernel": KERNEL},
        "boot": {
            "mode": "bios",
            "reserve_start": 2100,
            "reserve_size": 1996,
            "existing_grub": {
                "core": 2048,
                "extents": [[2048, 2100]],
                "sha256": "1" * 64,
            },
        },
        "filesystems": {"1": {"type": "ext4"}},
        "recovery": {"source": "local"},
        "donor": {"type": "usb"},
    }


def write_bios_bundle(directory, plan):
    bundle = directory / "bundle"
    bundle.mkdir()
    plan_bytes = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    (bundle / "plan.json").write_bytes(plan_bytes)
    kernel = b"stock oracle rhck fixture kernel"
    initramfs = b"oracle native initramfs fixture"
    selector = b"oracle stock grub selector"
    base_image = b"native base archive receipt bytes"
    image = {
        "version": 1,
        "native_distribution": {"id": "ol", "version_id": "9.8"},
        "kernel_release": KERNEL,
        "kernel_packages": {"source": "installed", "kernel_release": KERNEL,
                            "packages": ["kernel-core-5.14.0-741.27.1.el9_9.x86_64"]},
        "modules": ["ext4", "vfat", "nls_cp437", "nls_iso8859-1", "loop"],
        "artifacts": {
            "vmlinuz": {"bytes": len(kernel), "sha256": hashlib.sha256(kernel).hexdigest()},
            "base.img": {"bytes": len(base_image), "sha256": hashlib.sha256(base_image).hexdigest()},
        },
    }
    image_bytes = (json.dumps(image, sort_keys=True, indent=2) + "\n").encode()
    (bundle / "image.json").write_bytes(image_bytes)
    (bundle / "base-SHA256SUMS").write_text(
        f"{hashlib.sha256(kernel).hexdigest()}  vmlinuz\n"
        f"{hashlib.sha256(base_image).hexdigest()}  base.img\n"
        f"{hashlib.sha256(image_bytes).hexdigest()}  image.json\n", encoding="ascii")
    (bundle / "vmlinuz").write_bytes(kernel)
    (bundle / "initramfs.img").write_bytes(initramfs)
    (bundle / "bios-selector.bin").write_bytes(selector)
    plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()
    selector_record = {
        "version": 2,
        "plan": plan_sha256,
        "core": {"bytes": len(selector), "sha256": hashlib.sha256(selector).hexdigest()},
        "inputs": {
            "vmlinuz": hashlib.sha256(kernel).hexdigest(),
            "initramfs.img": hashlib.sha256(initramfs).hexdigest(),
        },
        "trial_env": {
            "uuid": "1" * 8 + "-1111-4111-8111-" + "1" * 12,
            "filesystem": "ext4", "config": "/boot/grub2/grub.cfg",
            "path": "/grub2/.repart-" + plan["transaction"] + ".env",
        },
    }
    (bundle / "bios-selector.json").write_text(
        json.dumps(selector_record, sort_keys=True) + "\n", encoding="utf-8")
    fixture.refresh_bundle_checksums(bundle)
    return bundle


class OracleLinux9BiosReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ol9-bios-test-", dir="/tmp")
        self.directory = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_qemu_uses_seabios_without_ovmf_for_bios_mode(self):
        (self.directory / "machine-uuid").write_text("4d6d8fcc-d606-4fe0-8d2a-8fdc9d73f4fb\n")
        (self.directory / "OVMF_VARS.fd").write_bytes(b"vars")
        command = fixture.qemu_command(
            self.directory, "bios-probe", port=2222, media=False, seed=False, firmware="bios")
        self.assertIn("-bios", command)
        self.assertIn(str(fixture.SEABIOS), command)
        self.assertNotIn("if=pflash", " ".join(command))

        uefi = fixture.qemu_command(
            self.directory, "uefi-probe", port=2223, media=False, seed=False, firmware="uefi")
        self.assertNotIn("-bios", uefi)
        self.assertIn("if=pflash,format=raw,readonly=on", " ".join(uefi))

    def test_bios_readiness_does_not_require_a_vga_firmware_banner_on_serial(self):
        guest = object.__new__(fixture.Guest)
        guest.firmware = "bios"
        guest.wait_line = Mock()
        guest.alive = Mock()
        guest.ssh = Mock(return_value=Mock(returncode=0))
        guest.ready(timeout=30)
        guest.wait_line.assert_not_called()
        guest.ssh.assert_any_call(
            "sudo -n true", check=False, timeout=4,
            stdout=fixture.subprocess.DEVNULL, stderr=fixture.subprocess.DEVNULL)

    def test_bios_plan_uses_the_signed_profile_without_operator_geometry(self):
        table = {
            "sectorsize": 512,
            "partitions": [{
                "node": "/dev/vda1", "start": 2048, "size": 2048,
                "type": fixture.BIOS_TYPE_GUID,
            }],
        }
        boot, partition = fixture.boot_settings("bios", table)
        self.assertEqual(boot, {"mode": "bios", "write_qualification": fixture.BIOS_PROFILE_ID})
        self.assertEqual(partition["size"] * fixture.SECTOR, fixture.MIB)
        self.assertNotIn("reserve_start", boot)
        self.assertNotIn("reserve_size", boot)
        with self.assertRaisesRegex(RuntimeError, "existing 1 MiB"):
            fixture.boot_settings("bios", {"sectorsize": 4096, "partitions": table["partitions"]})

    def test_bios_qualification_is_explicitly_emulator_scoped_and_signed(self):
        fingerprint = {"platform": {"system_vendor": "QEMU", "hypervisor": "kvm"},
                       "device": {"serial": fixture.SYSTEM_SERIAL}}
        profile, encoded = fixture.bios_profile(fingerprint)
        self.assertEqual(profile["id"], fixture.BIOS_PROFILE_ID)
        self.assertEqual(profile["scope"], "emulator")
        self.assertEqual(profile["write_contract"], {
            "atomic_power_loss_bytes": 512, "flush_durable": True,
        })
        self.assertEqual(json.loads(encoded), profile)
        self.assertEqual(profile["evidence"]["sha256"],
                         hashlib.sha256(fixture.BIOS_PROFILE_EVIDENCE).hexdigest())

    def test_vendor_bios_preflight_boots_the_unmodified_overlay_without_installing_grub(self):
        table = {
            "label": "gpt",
            "sectorsize": 512,
            "partitions": [{
                "node": "/dev/vda1", "start": 2048, "size": 2048,
                "type": fixture.BIOS_TYPE_GUID, "uuid": "11111111-1111-4111-8111-111111111111",
            }],
        }
        commands = []
        old_failure = self.directory / "bios-vendor-seabios-failure.json"
        old_failure.write_text("preserve the earlier failed attempt\n", encoding="utf-8")
        old_argv = self.directory / "vendor-seabios-preflight.qemu.argv"
        old_argv.write_text("first attempt argv\n", encoding="utf-8")

        class FakeGuest:
            def __init__(self, directory, name, **_kwargs):
                self.serial = directory / f"{name}.serial.log"
                self.errors = directory / f"{name}.qemu.log"
                self.command = ["qemu-system-x86_64", "-bios", str(fixture.SEABIOS)]

            def __enter__(self):
                self.errors.with_suffix(".argv").write_text(
                    fixture.shlex.join(self.command) + "\n", encoding="utf-8")
                return self

            def __exit__(self, *_args):
                return None

            def ready(self, timeout):
                self.timeout = timeout

            def ssh(self, command, **kwargs):
                commands.append(command)
                output = ("BIOS_FIRMWARE=legacy\nBIOS_VENDOR SeaBIOS\n"
                          "BIOS_VERSION 1.17.0-17.fc45\nRELEASE ol 9.8\n"
                          "KERNEL 6.12.0-204.92.4.2.el9uek.x86_64\nSELINUX Enforcing\n"
                          if "BIOS_FIRMWARE=" in command else json.dumps({"partitiontable": table}))
                return Mock(stdout=output)

            def stop(self):
                commands.append("clean shutdown")

        packages = "grub2-install (GRUB) 2.06\n" \
                   "grub2-tools-2.06-126.0.2.el9_8.x86_64\n"
        hashes = {"mbr": "2" * 64, "bios_boot_partition": "3" * 64}
        with (
            patch.object(fixture, "Guest", side_effect=FakeGuest) as guest_constructor,
            patch.object(fixture, "qualify_bios_grub", return_value=packages),
            patch.object(fixture, "bios_boot_sector_hashes", return_value=hashes),
        ):
            result = fixture.probe_vendor_bios(self.directory)

        self.assertTrue(result["direct_vendor_boot"])
        self.assertEqual(result["boot_sector_hashes"], hashes)
        self.assertEqual(result["firmware_vendor"], "SeaBIOS")
        self.assertEqual(result["firmware_version"], "1.17.0-17.fc45")
        self.assertEqual(result["firmware_argv"]["bios"], str(fixture.SEABIOS))
        self.assertEqual(result["qemu_argv"], "vendor-seabios-preflight-02.qemu.argv")
        self.assertEqual(
            (self.directory / result["qemu_argv"]).read_text(encoding="utf-8"),
            f"qemu-system-x86_64 -bios {fixture.SEABIOS}\n")
        self.assertEqual(old_failure.read_text(encoding="utf-8"), "preserve the earlier failed attempt\n")
        self.assertEqual(old_argv.read_text(encoding="utf-8"), "first attempt argv\n")
        self.assertEqual(guest_constructor.call_args.args[1], "vendor-seabios-preflight-02")
        self.assertEqual(guest_constructor.call_args.kwargs["firmware"], "bios")
        self.assertFalse(any("grub2-install" in command for command in commands))
        self.assertFalse(any("dnf" in command for command in commands))

    def test_missing_vendor_grub_packages_refuse_without_installing_them(self):
        table = {
            "sectorsize": 512,
            "partitions": [{
                "node": "/dev/vda1", "start": 2048, "size": 2048,
                "type": fixture.BIOS_TYPE_GUID,
            }],
        }
        commands = []

        class FakeGuest:
            def ssh(self, command, **kwargs):
                commands.append(command)
                if "--json" in command:
                    return Mock(stdout=json.dumps({"partitiontable": table}))
                return Mock(returncode=1, stdout="grub2-pc is not installed")

        with (
            patch.object(fixture, "bios_boot_sector_hashes",
                         return_value={"mbr": "2" * 64, "bios_boot_partition": "3" * 64}),
            self.assertRaisesRegex(RuntimeError, "lacks its stock BIOS GRUB packages"),
        ):
            fixture.qualify_bios_grub(FakeGuest(), self.directory)
        self.assertFalse(any("dnf" in command or "grub2-install " in command for command in commands))

    def test_native_recovery_manifest_binds_the_approved_oracle_kernel_and_plan_modules(self):
        plan = plan_fixture()
        manifest = {
            "version": 1,
            "native_distribution": {"id": "ol", "version_id": "9.8"},
            "kernel_release": KERNEL,
            "kernel_packages": {"source": "installed", "kernel_release": KERNEL,
                                "packages": ["kernel-core-" + KERNEL]},
            "modules": ["ext4", "vfat", "nls_cp437", "nls_iso8859-1", "loop"],
            "artifacts": {"vmlinuz": {}, "base.img": {}},
        }
        self.assertIs(fixture.validate_native_base_manifest(manifest, plan), manifest)
        manifest["native_distribution"] = {"id": "fedora", "version_id": "9.8"}
        with self.assertRaisesRegex(RuntimeError, "Oracle Linux 9.8"):
            fixture.validate_native_base_manifest(manifest, plan)

        plan = plan_fixture()
        plan["production_distribution"]["running_kernel"] = UEK
        manifest["native_distribution"] = {"id": "ol", "version_id": "9.8"}
        manifest["kernel_release"] = UEK
        manifest["kernel_packages"] = {
            "source": "installed", "kernel_release": UEK,
            "packages": ["kernel-uek-core-" + UEK],
        }
        self.assertIs(fixture.validate_native_base_manifest(manifest, plan), manifest)

    def test_bios_setup_keeps_the_installed_uek_kernel(self):
        calls = []
        package = "kernel-uek-core-" + UEK
        setup_output = (f"NATIVE_KERNEL_IMAGE=/boot/vmlinuz-{UEK}\n"
                        f"NATIVE_KERNEL_PACKAGE={package}\nSELINUX=Enforcing\n")
        detail = (f"KERNEL={UEK}\nKERNEL_PACKAGE={package}\n"
                  "SELINUX=Enforcing\nPYTHON=Python 3.9.18\n")

        class FakeGuest:
            def ssh(self, command, **kwargs):
                calls.append((command, kwargs))
                if command.startswith("printf 'RELEASE '"):
                    return Mock(stdout=("RELEASE ol 9.8\nKERNEL " + UEK
                                        + "\nSELINUX Enforcing\nPYTHON Python 3.9.18\n"))
                if command == "sudo bash -se":
                    return Mock(returncode=0, stdout=setup_output.encode())
                if command == "uname -r":
                    return Mock(stdout=UEK + "\n")
                if command.startswith("printf 'KERNEL=%s"):
                    return Mock(stdout=detail)
                raise AssertionError(f"unexpected guest command: {command}")

            def reboot_to_rhck(self):
                raise AssertionError("BIOS staging must keep the stock UEK kernel")

        initial, kernel, selected_package, verification = fixture.configure_native_guest(
            FakeGuest(), self.directory, preserve_stock_kernel=True)
        install_script = calls[1][1]["input"].decode()
        self.assertIn("dnf -y install python3-pyyaml httpd", install_script)
        self.assertNotIn("dnf -y install python3-pyyaml httpd kernel", install_script)
        self.assertEqual(kernel, UEK)
        self.assertEqual(selected_package, package)
        self.assertIn(UEK, initial)
        self.assertIn(package, verification)
        self.assertTrue((self.directory / "native-uek-boot.txt").is_file())

    def test_native_build_uses_the_target_root_and_exact_transaction_plan(self):
        plan = plan_fixture()
        calls = []

        class FakeGuest:
            def ssh(self, command, **kwargs):
                calls.append((command, kwargs))
                return Mock(returncode=0, stdout=b"native base built\n")

        remote, digest = fixture.build_native_base(FakeGuest(), plan, self.directory)
        self.assertEqual(remote, f"/root/repart-ol9/native-base-{digest}")
        self.assertIn("native_image.py /root/repart-ol9/plan.json", calls[0][1]["input"].decode())
        self.assertIn("--sysroot /", calls[0][1]["input"].decode())
        self.assertNotIn("fedora", calls[0][1]["input"].decode().lower())
        self.assertTrue((self.directory / "native-image-build.log").is_file())

    def test_native_bios_bundle_uses_the_guest_stock_grub_without_efi_stub(self):
        calls = []

        class FakeGuest:
            def ssh(self, command, **kwargs):
                calls.append((command, kwargs))
                return Mock(returncode=0, stdout=b"repart: built BIOS selector\n")

        remote = fixture.build_bios_bundle(
            FakeGuest(), "/root/repart-ol9/native-base-" + "a" * 64, "a" * 64, self.directory)
        self.assertEqual(remote, "/root/repart-ol9/native-bundle-" + "a" * 64)
        script = calls[0][1]["input"].decode()
        self.assertIn("/usr/lib/repart/make-image.sh bundle", script)
        self.assertNotIn("linuxx64.efi.stub", script)
        self.assertTrue((self.directory / "bios-native-bundle.log").is_file())

    def test_bios_bundle_is_verified_and_reports_actual_bip_core_capacity(self):
        plan = plan_fixture()
        bip = {"node": "/dev/vda1", "start": 2048, "size": 2048}
        package_output = "grub2-tools-2.06-126.0.2.el9_8.x86_64\n" \
                         "grub2-pc-2.06-126.0.2.el9_8.x86_64"
        preflight = fixture.bios_capacity_report(plan, bip, package_output, None)
        self.assertTrue(preflight["plan_eligible"])
        self.assertFalse(preflight["selector"]["compiled"])
        self.assertIsNone(preflight["selector"]["bytes"])
        self.assertEqual(preflight["bios_boot_partition"]["bytes"], fixture.MIB)
        bundle = write_bios_bundle(self.directory, plan)
        fixture.verify_bundle(plan, bundle, "bios")
        report = fixture.bios_capacity_report(
            plan, bip, package_output, bundle,
        )
        self.assertEqual(report["bios_boot_partition"]["bytes"], fixture.MIB)
        self.assertEqual(report["original_grub"]["allocated_bytes"], 52 * fixture.SECTOR)
        self.assertGreater(report["selector"]["available_bytes"],
                           report["selector"]["sector_padded_bytes"])
        self.assertGreaterEqual(report["selector"]["remaining_bytes"], 0)
        with self.assertRaisesRegex(RuntimeError, "differs from its build manifest"):
            (bundle / "bios-selector.bin").write_bytes(b"changed selector")
            fixture.refresh_bundle_checksums(bundle)
            fixture.verify_bundle(plan, bundle, "bios")

    def test_bios_candidate_requires_committed_status_and_reboots_before_cleanup(self):
        plan = plan_fixture()
        events = []

        class FakeGuest:
            def ready(self, timeout=360):
                events.append("ready")

            def ssh(self, command, **kwargs):
                if "repart.py status" in command:
                    events.append("status")
                    return Mock(stdout=json.dumps({"phase": "complete"}))
                if "bootstrap.py cleanup" in command:
                    events.append("cleanup")
                    return Mock(stdout="")
                raise AssertionError(f"unexpected guest command: {command}")

            def reboot(self):
                events.append("reboot")
                return "before", "after"

            def stop(self):
                events.append("stop")

        production_core = plan["boot"]["existing_grub"]["core"]
        boot_observation = {"core_pointer": production_core,
                            "original_core_sha256": plan["boot"]["existing_grub"]["sha256"]}
        with (
            patch.object(fixture, "record_efi", side_effect=AssertionError("BIOS must not inspect EFI")),
            patch.object(fixture, "bios_boot_observation", return_value=boot_observation),
            patch.object(fixture, "verify_bios_boot_observation", return_value=boot_observation) as verify_boot,
            patch.object(fixture, "verify_bios_trial_consumed",
                         side_effect=lambda *_args, **_kwargs:
                         events.append("trial-consumed") or {"state": "consumed"}) as verify_trial,
            patch.object(fixture, "production_check", side_effect=lambda *_args, **_kwargs:
                         events.append("production-check") or "healthy"),
        ):
            first, boot = fixture.finish_candidate(FakeGuest(), self.directory, plan)

        self.assertEqual(first, "healthy")
        self.assertEqual(boot["ordinary_reboot_before_cleanup"]["before_boot_id"], "before")
        self.assertEqual(boot["ordinary_reboot_before_cleanup"]["after_boot_id"], "after")
        self.assertLess(events.index("reboot"), events.index("cleanup"))
        self.assertLess(events.index("cleanup"), events.index("stop"))
        self.assertEqual(events.count("production-check"), 2)
        self.assertEqual(verify_boot.call_count, 3)
        self.assertTrue(all(call.kwargs["expected_pointer"] == production_core
                            for call in verify_boot.call_args_list))
        self.assertEqual(verify_trial.call_count, 2)
        trial_events = [index for index, event in enumerate(events) if event == "trial-consumed"]
        self.assertLess(trial_events[0], events.index("reboot"))
        self.assertLess(events.index("reboot"), trial_events[1])
        self.assertLess(trial_events[1], events.index("cleanup"))

    def test_production_check_verifies_committed_marker_and_released_gate(self):
        plan = plan_fixture()

        class FakeGuest:
            def ssh(self, command, **_kwargs):
                self.command = command
                return Mock(returncode=0, stdout="production-check-ok")

        for require_admission in (True, False):
            with self.subTest(require_admission=require_admission):
                guest = FakeGuest()
                self.assertEqual(
                    fixture.production_check(guest, plan, require_admission=require_admission),
                    "production-check-ok",
                )
                self.assertIn("/etc/repart", guest.command)
                self.assertIn("admitted.json", guest.command)
                if require_admission:
                    self.assertIn("transaction_state=Journal(plan,disk_path(plan['target'])).latest()",
                                  guest.command)
                    self.assertIn("transaction_state['phase']=='complete'", guest.command)
                else:
                    self.assertIn("/var/lib/repart", guest.command)
                    self.assertIn("boot-cleanup.json", guest.command)
                    self.assertIn("transaction_state.get('status')=='complete'", guest.command)
                self.assertIn("admission_record(plan,manifest)", guest.command)
                self.assertIn("('After','Requisite')", guest.command)
                self.assertIn("admission_unit not in result.stdout.split()", guest.command)
                self.assertNotIn("grep -Fx repart-admission-", guest.command)

    def test_cli_exposes_native_bios_staging_and_no_fedora_module_override(self):
        case = self.directory / "ol9"
        with (patch.object(fixture, "LAB", self.directory),
              patch.object(sys, "argv", [str(FIXTURE), "stage", str(case), "--firmware", "bios"]),
              patch.object(fixture, "stage") as stage):
            fixture.main()
        stage.assert_called_once_with(case.resolve(), resume=False, firmware="bios")

        with (patch.object(fixture, "LAB", self.directory),
              patch.object(sys, "argv", [str(FIXTURE), "prepare-media", str(case),
                                          "--modules", "/lib/modules/fedora"])):
            with self.assertRaises(SystemExit) as error:
                fixture.main()
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
