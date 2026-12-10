import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from bios_platform import (
    canonical_json, load_authorization, observe, verify_authorization,
)


class BiosPlatformQualificationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.sys_root = self.root / "sys"
        self.by_id = self.root / "dev/disk/by-id"
        self.disk = self.root / "dev/vda"
        self.pci = self.sys_root / "devices/pci0000:00/0000:00:04.0"
        self.virtio = self.pci / "virtio1"
        self.disk.parent.mkdir(parents=True)
        self.disk.write_bytes(b"raw disk")
        self.by_id.mkdir(parents=True)
        self.stable_disk = self.by_id / "virtio-repart-target"
        self.stable_disk.symlink_to(self.disk)
        self._create_sysfs()

        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        self.udev_serial = self.root / "udev-serial"
        self.udev_serial.write_text("VIRTIO-DISK-ONE\n", encoding="ascii")
        self.udev_wwn = self.root / "udev-wwn"
        self.udev_wwn.write_text("\n", encoding="ascii")
        fake_udevadm = fake_bin / "udevadm"
        fake_udevadm.write_text(
            "#!/bin/sh\nprintf 'ID_SERIAL=%s\\n' \"$(cat \"$REPART_TEST_SERIAL\")\"\n"
            "printf 'ID_WWN=%s\\n' \"$(cat \"$REPART_TEST_WWN\")\"\n", encoding="ascii",
        )
        fake_udevadm.chmod(0o755)
        self.virtualization = self.root / "virtualization"
        self.virtualization.write_text("kvm\n", encoding="ascii")
        self.virtualization_calls = self.root / "virtualization-calls"
        fake_detect_virt = fake_bin / "systemd-detect-virt"
        fake_detect_virt.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$REPART_TEST_VIRT_CALLS\"\n"
            "cat \"$REPART_TEST_VIRT_IDENTITY\"\n", encoding="ascii",
        )
        fake_detect_virt.chmod(0o755)
        environment = mock.patch.dict(os.environ, {
            "PATH": str(fake_bin) + os.pathsep + os.environ["PATH"],
            "REPART_TEST_SERIAL": str(self.udev_serial),
            "REPART_TEST_WWN": str(self.udev_wwn),
            "REPART_TEST_VIRT_IDENTITY": str(self.virtualization),
            "REPART_TEST_VIRT_CALLS": str(self.virtualization_calls),
        })
        environment.start()
        self.addCleanup(environment.stop)

        self.config = self.root / "etc/repart"
        self.profile_directory = self.config / "bios-qualifications"
        self.profile_directory.mkdir(parents=True)
        self.authority = self.config / "bios-qualification-ca.pem"
        self.private_key = self.root / "private.pem"
        self._generate_key()

    def _write(self, relative, value):
        path = self.sys_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def _create_sysfs(self):
        pci = self.pci
        virtio = self.virtio
        block = virtio / "block/vda"
        pci.mkdir(parents=True)
        self._write("class/dmi/id/sys_vendor", "QEMU")
        self._write("class/dmi/id/product_name", "QEMU Standard PC")
        self._write("class/dmi/id/product_uuid", "11111111-2222-3333-4444-555555555555")
        self._write("class/dmi/id/board_vendor", "QEMU")
        self._write("class/dmi/id/board_name", "Q35")
        self._write("class/dmi/id/bios_vendor", "EDK II")
        self._write("class/dmi/id/bios_version", "test-firmware-1")
        self._write("hypervisor/type", "kvm")
        pci_links = self.sys_root / "bus/pci/devices"
        pci_links.mkdir(parents=True)
        (pci_links / "0000:00:04.0").symlink_to(pci)
        for name, value in {
            "vendor": "0x1af4", "device": "0x1001", "revision": "0x00", "subsystem_vendor": "0x1af4",
            "subsystem_device": "0x0002", "class": "0x010000",
        }.items():
            path = pci / name
            path.write_text(value, encoding="utf-8")
        for name, value in {"vendor": "QEMU", "model": "Virtual I/O device", "rev": "1.0",
                            "device": "0x0002"}.items():
            path = virtio / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")
        block.mkdir(parents=True, exist_ok=True)
        (block / "device").symlink_to(virtio)
        for name, value in {
            "size": "2097152", "queue/logical_block_size": "512",
            "queue/physical_block_size": "512",
        }.items():
            path = block / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")
        class_block = self.sys_root / "class/block/vda"
        class_block.parent.mkdir(parents=True, exist_ok=True)
        class_block.symlink_to(block)

    def _prepare_virtio_firmware_fallback(self):
        (self.sys_root / "hypervisor/type").unlink()
        for name in ("model", "rev", "firmware_rev"):
            try:
                (self.virtio / name).unlink()
            except FileNotFoundError:
                pass
        (self.virtio / "vendor").write_text("0x1af4", encoding="ascii")
        (self.virtio / "device").write_text("0x0002", encoding="ascii")
        (self.pci / "revision").write_text("0x00", encoding="ascii")

    def _add_duplicate_controller(self):
        duplicate = self.sys_root / "devices/pci0000:00/0000:00:05.0"
        duplicate.mkdir(parents=True)
        for name in ("vendor", "device", "revision", "subsystem_vendor", "subsystem_device", "class"):
            (duplicate / name).write_text((self.pci / name).read_text(), encoding="ascii")
        (self.sys_root / "bus/pci/devices/0000:00:05.0").symlink_to(duplicate)

    def _generate_key(self):
        subprocess.run([
            "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", str(self.private_key),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        subprocess.run([
            "openssl", "pkey", "-in", str(self.private_key), "-pubout", "-out", str(self.authority),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)

    def _signed_profile(self, *, scope="emulator", fingerprint=None):
        fingerprint = fingerprint or observe(self.stable_disk, self.disk, 512, 512,
                                             sys_root=self.sys_root, by_id_root=self.by_id)
        profile = {
            "version": 1,
            "id": "qemu-virtio-test",
            "scope": scope,
            "fingerprint": fingerprint,
            "write_contract": {"atomic_power_loss_bytes": 512, "flush_durable": True},
            "evidence": {
                "sha256": hashlib.sha256(b"disposable QEMU write profile").hexdigest(),
                "summary": "Disposable emulator storage power-loss qualification for unit tests.",
            },
        }
        profile_path = self.profile_directory / f"{profile['id']}.json"
        profile_path.write_bytes(canonical_json(profile))
        signature_path = self.root / "profile.sig"
        subprocess.run([
            "openssl", "dgst", "-sha256", "-sign", str(self.private_key), "-out", str(signature_path),
            str(profile_path),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        (self.profile_directory / f"{profile['id']}.sig").write_text(
            base64.b64encode(signature_path.read_bytes()).decode("ascii") + "\n", encoding="ascii",
        )
        return profile

    def _load(self):
        return load_authorization(
            "qemu-virtio-test", self.stable_disk, self.disk, 512, 512,
            directory=self.profile_directory, authority_file=self.authority,
            sys_root=self.sys_root, by_id_root=self.by_id,
        )

    def test_signed_emulator_profile_binds_stable_disk_and_controller(self):
        profile = self._signed_profile()
        authorization = self._load()

        self.assertEqual(authorization["profile"], profile)
        self.assertNotIn("virtual_storage", profile["fingerprint"]["device"])
        self.assertFalse(self.virtualization_calls.exists())
        verify_authorization(
            authorization, self.stable_disk, self.disk, 512, 512, authority_file=self.authority,
            sys_root=self.sys_root, by_id_root=self.by_id,
        )

    def test_maintenance_can_verify_bound_profile_without_reading_host_trust_anchor(self):
        self._signed_profile()
        authorization = self._load()
        self.authority.unlink()

        verify_authorization(
            authorization, self.stable_disk, self.disk, 512, 512,
            sys_root=self.sys_root, by_id_root=self.by_id,
        )

    def test_physical_scope_cannot_be_used_for_qemu(self):
        self._signed_profile(scope="platform")
        with self.assertRaisesRegex(ValueError, "QEMU platforms require emulator scope"):
            self._load()

    def test_emulator_scope_cannot_be_used_on_a_physical_platform(self):
        self._signed_profile()
        self._write("class/dmi/id/sys_vendor", "Example Server Vendor")
        self._write("class/dmi/id/product_name", "Example Server")
        with self.assertRaisesRegex(ValueError, "platform, controller, target identity"):
            self._load()
        self.assertFalse(self.virtualization_calls.exists())

    def test_qemu_missing_sysfs_hypervisor_binds_kvm_virtio_pci_and_serial(self):
        self._prepare_virtio_firmware_fallback()
        self._add_duplicate_controller()

        profile = self._signed_profile()
        authorization = self._load()

        virtual_storage = profile["fingerprint"]["device"]["virtual_storage"]
        self.assertEqual(profile["fingerprint"]["platform"]["hypervisor"], "kvm")
        self.assertEqual(virtual_storage, {
            "transport": "virtio-pci",
            "virtio_device": "0x0002",
            "pci": {
                "address": "0000:00:04.0",
                "vendor": "0x1af4",
                "device": "0x1001",
                "subsystem_vendor": "0x1af4",
                "subsystem_device": "0x0002",
                "class": "0x010000",
                "revision": "0x00",
            },
            "serial": "VIRTIO-DISK-ONE",
        })
        self.assertEqual(authorization["profile"], profile)
        self.assertEqual(self.virtualization_calls.read_text(encoding="ascii").splitlines(), ["--vm", "--vm"])

    def test_missing_disk_serial_refuses_virtual_fallback_even_when_wwn_exists(self):
        self._prepare_virtio_firmware_fallback()
        self.udev_serial.write_text("\n", encoding="ascii")
        self.udev_wwn.write_text("VIRTIO-WWN-ONE\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "needs the target disk's stable udev ID_SERIAL"):
            observe(self.stable_disk, self.disk, 512, 512, sys_root=self.sys_root, by_id_root=self.by_id)

    def test_non_kvm_qemu_cannot_use_the_virtio_firmware_fallback(self):
        self._prepare_virtio_firmware_fallback()
        self.virtualization.write_text("qemu\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "does not expose a firmware revision"):
            observe(self.stable_disk, self.disk, 512, 512, sys_root=self.sys_root, by_id_root=self.by_id)

    def test_nonvirtio_kvm_cannot_use_the_firmware_fallback(self):
        self._prepare_virtio_firmware_fallback()
        (self.pci / "vendor").write_text("0x1b36", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "does not expose a firmware revision"):
            observe(self.stable_disk, self.disk, 512, 512, sys_root=self.sys_root, by_id_root=self.by_id)

    def test_duplicate_physical_pci_controllers_still_require_physical_slot(self):
        self._write("class/dmi/id/sys_vendor", "Example Server Vendor")
        self._write("class/dmi/id/product_name", "Example Server")
        (self.sys_root / "hypervisor/type").unlink()
        self._add_duplicate_controller()
        with self.assertRaisesRegex(ValueError, "not uniquely identifiable by hardware"):
            observe(self.stable_disk, self.disk, 512, 512, sys_root=self.sys_root, by_id_root=self.by_id)
        self.assertFalse(self.virtualization_calls.exists())

    def test_signature_or_trust_anchor_change_stops_activation(self):
        self._signed_profile()
        authorization = self._load()
        invalid_signature = bytearray(base64.b64decode(authorization["signature"]))
        invalid_signature[0] ^= 1
        authorization["signature"] = base64.b64encode(invalid_signature).decode("ascii")

        with self.assertRaisesRegex(ValueError, "signature is invalid"):
            verify_authorization(
                authorization, self.stable_disk, self.disk, 512, 512, authority_file=self.authority,
                sys_root=self.sys_root, by_id_root=self.by_id,
            )

        authorization = self._load()
        self.authority.write_text("changed\n", encoding="ascii")

        with self.assertRaisesRegex(ValueError, "trust anchor changed"):
            verify_authorization(
                authorization, self.stable_disk, self.disk, 512, 512, authority_file=self.authority,
                sys_root=self.sys_root, by_id_root=self.by_id,
            )

    def test_changed_firmware_or_controller_stops_replay(self):
        self._signed_profile()
        authorization = self._load()
        (self.sys_root / "class/dmi/id/bios_version").write_text("changed-firmware", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "platform, controller, target identity"):
            verify_authorization(
                authorization, self.stable_disk, self.disk, 512, 512,
                sys_root=self.sys_root, by_id_root=self.by_id,
            )

    def test_changed_stable_disk_target_stops_replay(self):
        self._signed_profile()
        authorization = self._load()
        other = self.root / "dev/vdb"
        other.write_bytes(b"other disk")
        self.stable_disk.unlink()
        self.stable_disk.symlink_to(other)
        class_block = self.sys_root / "class/block/vdb"
        class_block.symlink_to((self.sys_root / "class/block/vda").resolve())
        self.udev_serial.write_text("VIRTIO-DISK-TWO\n", encoding="ascii")

        with self.assertRaisesRegex(ValueError, "target identity"):
            verify_authorization(
                authorization, self.stable_disk, other, 512, 512,
                sys_root=self.sys_root, by_id_root=self.by_id,
            )


if __name__ == "__main__":
    unittest.main()
