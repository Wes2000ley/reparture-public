#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused tests for the read-only inventory collector."""

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import inventory


class InventoryTests(unittest.TestCase):
    def test_older_sfdisk_json_uses_the_observed_kernel_sector_size(self):
        raw = json.dumps({"partitiontable": {"label": "gpt", "device": "/dev/sda",
                                             "unit": "sectors", "firstlba": 6, "lastlba": 4994,
                                             "partitions": []}})
        result = inventory.Collector.parse_sfdisk(raw, "/dev/sda", 4096)
        self.assertEqual(result["logical_sector_size"], 4096)
        with self.assertRaisesRegex(ValueError, "logical sector size"):
            inventory.Collector.parse_sfdisk(raw, "/dev/sda")

    def test_security_inventory_reports_kernel_policy_and_locked_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {
                "sys/kernel/security/lsm": "lockdown,capability,selinux,ima,evm\n",
                "sys/kernel/security/lockdown": "none [integrity] confidentiality\n",
                "sys/kernel/security/ima/policy": "# rule descriptions\nmeasure func=BPRM_CHECK\nappraise func=FILE_CHECK\n",
                "sys/kernel/security/evm": "0x4\n",
            }
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            (root / "sys/class/tpm/tpm0").mkdir(parents=True)

            def runner(arguments, **_kwargs):
                command = Path(arguments[0]).name
                output = {
                    "getenforce": "Enforcing\n",
                    "auditctl": "enabled 2\nfailure 2\n",
                    "systemctl": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
                }[command]
                return subprocess.CompletedProcess(arguments, 0, output, "")

            collector = inventory.Collector(runner=runner, root=root)
            with patch.object(inventory.shutil, "which", side_effect=lambda name: f"/test/bin/{name}"):
                observed = collector.security_state()
                (root / "sys/kernel/security/lockdown").write_text("invalid\n")
                invalid = collector.security_state()
            self.assertEqual(invalid["lockdown"]["status"], "unknown")
            self.assertEqual(observed["lockdown"]["value"], "integrity")
            self.assertEqual(observed["ima_policy"]["value"], {"rules": 2, "measures": True, "appraises": True})
            self.assertEqual(observed["evm_state"]["value"], 4)
            self.assertEqual(observed["tpm_devices"]["value"], ["tpm0"])
            self.assertEqual(observed["audit"]["value"], {"enabled": "2", "failure": "2"})
            self.assertEqual(observed["policy_services"]["usbguard.service"]["value"]["ActiveState"], "active")

    def test_docker_inventory_queries_only_the_local_socket_and_storage_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            endpoint = root / "run/docker.sock"
            endpoint.parent.mkdir()
            container = "a" * 64
            responses = [
                '{"driver":"overlay2","root":"/var/lib/docker","driver_status":[]}',
                '{"name":"work","driver":"local"}',
                container,
                f'{{"id":"{container}","mounts":[{{"Type":"bind","Source":"/data"}}]}}',
            ]
            runner = Mock(side_effect=[subprocess.CompletedProcess([], 0, output, "") for output in responses])
            collector = inventory.Collector(runner=runner, root=root)
            with socket.socket(socket.AF_UNIX) as server, patch.object(
                    inventory.shutil, "which", return_value="/usr/bin/docker"):
                server.bind(str(endpoint))
                result = collector.docker_storage()
        self.assertEqual(result["status"], "supported")
        self.assertEqual(result["value"]["engine"]["value"]["driver"], "overlay2")
        self.assertEqual(result["value"]["named_volumes"]["value"], [{"name": "work", "driver": "local"}])
        self.assertEqual(result["value"]["container_mounts"]["value"][0]["mounts"][0]["Source"], "/data")
        for call in runner.call_args_list:
            self.assertEqual(call.args[0][:3], ["/usr/bin/docker", "--host", f"unix://{endpoint}"])
            self.assertNotIn("DOCKER_HOST", call.kwargs["env"])

    def test_partition_table_preserves_sector_geometry_and_partition_number(self):
        device = "/dev/nvme0n1"
        payload = {
            "partitiontable": {
                "label": "gpt",
                "id": "AABBCCDD",
                "device": device,
                "sectorsize": 4096,
                "firstlba": 6,
                "lastlba": 4994,
                "partitions": [{
                    "node": "/dev/nvme0n1p3",
                    "start": 2048,
                    "size": 1024,
                    "type": "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
                    "uuid": "01234567-89AB-CDEF-0123-456789ABCDEF",
                    "name": "system",
                    "attrs": "LegacyBIOSBootable",
                }],
            },
        }

        result = inventory.Collector.parse_sfdisk(json.dumps(payload), device)

        self.assertEqual(result["logical_sector_size"], 4096)
        self.assertEqual(result["disk_id"], "aabbccdd")
        self.assertEqual(result["partitions"][0]["number"], 3)
        self.assertEqual(result["partitions"][0]["end_sector_exclusive"], 3072)
        self.assertEqual(result["partitions"][0]["type"], inventory.EFI_SYSTEM_GUID)

    def test_partition_table_rejects_a_response_for_another_disk(self):
        payload = {"partitiontable": {
            "label": "dos", "device": "/dev/sda", "sectorsize": 512, "partitions": []
        }}

        with self.assertRaisesRegex(ValueError, "different disk"):
            inventory.Collector.parse_sfdisk(json.dumps(payload), "/dev/sdb")

    def test_kernel_partition_view_matches_gpt_geometry(self):
        collector = inventory.Collector()
        table = collector.field("sfdisk", {
            "label": "gpt",
            "logical_sector_size": 4096,
            "partitions": [{
                "number": 3,
                "path": "/dev/nvme0n1p3",
                "partuuid": "abc",
                "start_sector": 2048,
                "size_sectors": 1024,
            }],
        })
        nodes = collector.recursive_nodes([{
            "path": "/dev/nvme0n1",
            "type": "disk",
            "children": [{
                "path": "/dev/nvme0n1p3",
                "type": "part",
                "start": 16384,
                "size": 4194304,
                "partuuid": "ABC",
            }],
        }])

        result = collector.partition_view("/dev/nvme0n1", table, nodes)

        self.assertEqual(result["status"], "supported")
        self.assertEqual(result["value"]["status"], "matched")

    def test_partition_table_reports_esp_and_unreserved_mbr_space(self):
        with tempfile.TemporaryDirectory() as temporary:
            collector = inventory.Collector(root=Path(temporary))
            disks = [{
                "path": "/dev/vda",
                "partition_table": {
                    "value": {
                        "label": "gpt",
                        "disk_id": "12345678",
                        "logical_sector_size": 512,
                        "partitions": [{
                            "number": 1,
                            "path": "/dev/vda1",
                            "type": inventory.EFI_SYSTEM_GUID,
                            "partuuid": "12345678-01",
                            "start_sector": 2048,
                            "size_sectors": 20480,
                        }],
                    },
                },
                "partitions": [{
                    "path": "/dev/vda1",
                    "type": "part",
                    "fstype": "vfat",
                    "uuid": "CAFE-BABE",
                    "mountpoints": [None],
                }],
            }, {
                "path": "/dev/vdb",
                "partition_table": {
                    "value": {
                        "label": "dos",
                        "disk_id": "0x87654321",
                        "logical_sector_size": 512,
                        "partitions": [{
                            "number": 1,
                            "path": "/dev/vdb1",
                            "type": "83",
                            "start_sector": 2048,
                            "size_sectors": 20480,
                        }],
                    },
                },
                "partitions": [{"path": "/dev/vdb1", "type": "part"}],
            }]

            result = collector.boot(disks)

        self.assertEqual(result["efi_system_partitions"][0]["filesystem_type"], "vfat")
        self.assertEqual(result["efi_system_partitions"][0]["mountpoints"], [])
        self.assertNotIn("free_bytes", result["efi_system_partitions"][0])
        self.assertEqual(result["bios_boot_partitions"], [])
        self.assertEqual(result["mbr_embedding_regions"][0]["nominal_bytes"], 1_048_064)
        self.assertIn("unreserved", result["mbr_embedding_regions"][0]["reservation_status"])

    def test_efibootmgr_parser_keeps_optional_bootnext(self):
        result = inventory.Collector.parse_boot_entries(
            "BootCurrent: 0003\n"
            "BootOrder: 0003,0001\n"
            "BootNext: 0001\n"
            "Boot0003* Linux\tHD(1,GPT,abc)/File(\\EFI\\vendor\\shim.efi)\n"
            "Boot0001  Maintenance\tVenMedia(abc)\n"
        )

        self.assertEqual(result[0], {"setting": "BootCurrent", "value": "0003"})
        self.assertEqual(result[1], {"setting": "BootOrder", "value": "0003,0001"})
        self.assertEqual(result[2], {"setting": "BootNext", "value": "0001"})
        self.assertEqual(result[3]["id"], "0003")
        self.assertTrue(result[3]["active"])
        self.assertEqual(result[4]["device_path"], "VenMedia(abc)")

    def test_secure_boot_variables_are_read_without_requiring_efi_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            efi = root / "sys/firmware/efi/efivars"
            efi.mkdir(parents=True)
            for name, enabled in (("SecureBoot", 1), ("SetupMode", 0)):
                path = efi / f"{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c"
                path.write_bytes(bytes(4) + bytes((enabled,)))

            result = inventory.Collector(root=root).secure_boot()

        self.assertEqual(result["status"], "supported")
        self.assertEqual(result["value"]["mode"], "uefi")
        self.assertIs(result["value"]["secure_boot"], True)
        self.assertIs(result["value"]["setup_mode"], False)

    def test_firmware_is_unknown_when_a_container_hides_the_host_firmware(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def fake_run(command, **kwargs):
                if command[0].endswith("/systemd-detect-virt"):
                    return subprocess.CompletedProcess(command, 0, "docker\n", "")
                raise AssertionError(f"unexpected command {command}")

            collector = inventory.Collector(runner=fake_run, root=root)
            with patch.object(inventory.shutil, "which", return_value="/usr/bin/systemd-detect-virt"):
                result = collector.secure_boot()

        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["value"]["mode"], "unknown")
        self.assertIn("docker", result["errors"][0])

    def test_bios_core_pointer_is_reported_read_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "disk.img"
            sector = bytearray(512)
            sector[:4] = b"GRUB"
            sector[0x5C:0x64] = (4096).to_bytes(8, "little")
            sector[510:] = b"\x55\xaa"
            image.write_bytes(sector)

            result = inventory.Collector().mbr_boot_record(str(image))
            contents = image.read_bytes()

        self.assertTrue(result["value"]["signature_valid"])
        self.assertEqual(result["value"]["grub_core_sector"], 4096)
        self.assertEqual(contents, bytes(sector))

    def test_by_id_collects_only_links_to_the_exact_whole_device(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            disk_dir = root / "dev/disk/by-id"
            disk_dir.mkdir(parents=True)
            target = root / "dev/sda"
            partition = root / "dev/sda1"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
            partition.touch()
            (disk_dir / "wwn-disk").symlink_to(target)
            (disk_dir / "wwn-disk-part1").symlink_to(partition)

            result = inventory.Collector(root=root).by_id(str(target))

        self.assertEqual(result, ["wwn-disk"])

    def test_old_lsblk_columns_fall_back_without_discarding_inventory(self):
        def fake_run(command, **kwargs):
            if command[0].endswith("/lsblk") and "MOUNTPOINTS" in command[-1]:
                return subprocess.CompletedProcess(command, 1, "", "unknown column: MOUNTPOINTS")
            if command[0].endswith("/lsblk"):
                return subprocess.CompletedProcess(
                    command, 0,
                    json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "size": "1024",
                                                   "children": [{"name": "sda1", "pkname": "sda",
                                                                 "type": "part", "size": "512"}]}]}), "",
                )
            raise AssertionError(f"unexpected command {command}")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            start = root / "sys/class/block/sda1/start"
            start.parent.mkdir(parents=True)
            start.write_text("1\n")
            collector = inventory.Collector(runner=fake_run, root=root)
            with patch.object(inventory.shutil, "which", return_value="/usr/bin/lsblk"):
                tree, result = collector.device_tree()

        self.assertEqual(result["status"], "supported")
        self.assertEqual(tree[0]["path"], "/dev/sda")
        self.assertEqual(tree[0]["size"], 1024)
        self.assertEqual(tree[0]["children"][0]["start"], 1)
        self.assertEqual(tree[0]["children"][0]["pkname"], "/dev/sda")
        self.assertEqual(collector.commands["lsblk:extended"]["status"], "failed")
        self.assertEqual(collector.commands["lsblk:portable"]["status"], "ok")

    def test_missing_optional_command_is_reported_as_a_prerequisite_gap(self):
        collector = inventory.Collector()
        with patch.object(inventory.shutil, "which", return_value=None):
            result = collector.probe("efi", ["efibootmgr", "-v"], lambda text: text)

        self.assertEqual(result["status"], "prerequisite_missing")
        self.assertIn("not installed", result["errors"][0])

    def test_grub_version_uses_the_available_distribution_tool(self):
        for tool in ("grub2-install", "grub-install", "grub-mkimage"):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as directory:
                binary = f"/usr/sbin/{tool}"
                version = f"{tool} (GRUB) 2.06"
                runner = Mock(return_value=subprocess.CompletedProcess([binary], 0, version + "\n", ""))
                collector = inventory.Collector(runner=runner, root=Path(directory))
                with patch.object(inventory.shutil, "which", side_effect={tool: binary}.get):
                    result = collector.host()["versions"]["grub"]

                self.assertEqual(result["value"], version)
                self.assertEqual(runner.call_args[0][0], [binary, "--version"])

    def test_block_geometry_validates_sector_alignment(self):
        self.assertEqual(
            inventory.Collector.parse_block_geometry("512\n4096\n1048576\n"),
            {"logical_sector_bytes": 512, "physical_sector_bytes": 4096, "size_bytes": 1048576},
        )
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            inventory.Collector.parse_block_geometry("4096\n4096\n1049000\n")

    def test_installed_inventory_reads_the_fat_boot_geometry_with_native_tools(self):
        output = """Boot sector contents:
       512 bytes per logical sector
      2048 bytes per cluster
         4 reserved sectors
         2 FATs, 16 bit entries
     98304 bytes per FAT (= 192 sectors)
Data area starts at byte 215040 (sector 420)
    196608 sectors total
"""
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, output, ""))
        collector = inventory.Collector(runner=runner)
        with patch.object(inventory.shutil, "which", return_value="/usr/sbin/fsck.fat"):
            [entry] = collector.filesystems([{"source": "/dev/vda128", "target": "/boot/efi", "fstype": "vfat"}])
        result = entry["features"]["fat_geometry"]
        self.assertEqual(result["status"], "supported")
        self.assertEqual(result["value"], {"sector_size": 512, "cluster_size": 2048, "reserved_sectors": 4,
                                          "fat_count": 2, "fat_type": 16, "fat_size": 192, "data_start": 420,
                                          "total_sectors": 196608, "sectors_per_cluster": 4})
        self.assertEqual(runner.call_args.args[0], ["/usr/sbin/fsck.fat", "-b", "-n", "-v", "--", "/dev/vda128"])

    def test_os_release_quotes_are_unwrapped(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = root / "etc/os-release"
            release.parent.mkdir()
            release.write_text('ID="fedora"\nPRETTY_NAME="Fedora Linux 45 (Forty Five)"\nID_LIKE=fedora\n')

            result = inventory.Collector(root=root).file_field(
                "/etc/os-release", inventory.Collector.parse_os_release
            )

        self.assertEqual(result["value"]["id"], "fedora")
        self.assertEqual(result["value"]["pretty_name"], "Fedora Linux 45 (Forty Five)")

    def test_probe_does_not_pass_ambient_credentials_to_host_commands(self):
        seen = {}

        def fake_run(command, **kwargs):
            seen.update(kwargs["env"])
            return subprocess.CompletedProcess(command, 0, "ok\n", "")

        collector = inventory.Collector(runner=fake_run)
        with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "test-secret", "AWS_SECRET_ACCESS_KEY": "test-secret"}):
            with patch.object(inventory.shutil, "which", return_value="/usr/bin/example"):
                result = collector.probe("test", ["example"], str.strip)

        self.assertEqual(result["value"], "ok")
        self.assertNotIn("AWS_ACCESS_KEY_ID", seen)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", seen)

    def test_proxy_inventory_redacts_credentials_and_keeps_host_port(self):
        collector = inventory.Collector()
        with patch.dict(os.environ, {"HTTPS_PROXY": "https://alice:secret@proxy.example:8443/path",
                                     "NO_PROXY": "localhost,.example.org"}):
            result = collector.proxy_settings()

        self.assertEqual(result["value"]["https_proxy"]["host"], "proxy.example")
        self.assertEqual(result["value"]["https_proxy"]["port"], 8443)
        self.assertEqual(result["value"]["https_proxy"]["credentials"], "configured")
        self.assertNotIn("alice", json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))
        self.assertEqual(result["value"]["no_proxy"], ["localhost", ".example.org"])


if __name__ == "__main__":
    unittest.main()
