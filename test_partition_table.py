#!/usr/bin/env python3
"""Tests for interruption-safe writes to disposable partition-table images."""

from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib
import re

import partition_table as writer


ROOT_GUID = "0ea267c4-e8ac-4802-81da-244b42d63f8d"
ESP_GUID = "5048204f-30a9-4860-8f65-0d7f0feaa541"
BIOS_GUID = "77db5fda-c7ec-4bd4-908b-f033de21ae31"
LINUX_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
BIOS_TYPE = "21686148-6449-6e6f-744e-656564454649"


class PowerCut(Exception):
    pass


def gpt_fixture(path, sector, table_length=128):
    blocks = 32 * 1024 * 1024 // sector
    entries_sectors = table_length * 128 // sector
    first = max(34, entries_sectors + 2)
    last = blocks - entries_sectors - 2
    scale = sector // 512
    esp_start, esp_size = 2048 // scale, 2048 // scale
    root_start, root_size = 4096 // scale, 8192 // scale
    bios_start, bios_size = 16384 // scale, 2048 // scale
    other_esp_start, other_esp_size = 20480 // scale, 2048 // scale
    with path.open("wb") as file:
        file.truncate(blocks * sector)
    script = [
        "label: gpt",
        "label-id: 3fdbb5ce-d767-4b8b-984a-c7173eab8912",
        "unit: sectors",
        f"sector-size: {sector}",
        f"first-lba: {first}",
        f"last-lba: {last}",
        f"table-length: {table_length}",
        "",
        f"{path}1 : start={esp_start},size={esp_size},type={ESP_TYPE},uuid={ESP_GUID},name=\"EFI System\"",
        f"{path}2 : start={root_start},size={root_size},type={LINUX_TYPE},uuid={ROOT_GUID},name=\"root fs\"",
        f"{path}127 : start={bios_start},size={bios_size},type={BIOS_TYPE},uuid={BIOS_GUID},attrs=\"LegacyBIOSBootable\"",
        f"{path}128 : start={other_esp_start},size={other_esp_size},type={ESP_TYPE},uuid=41c7ff30-430e-4c46-bb77-991f107f1f8b",
        "",
    ]
    subprocess.run(
        ["sfdisk", "--sector-size", str(sector), "--quiet", "--no-reread",
         "--no-tell-kernel", path],
        input="\n".join(script), text=True, check=True,
    )
    return {
        "label": "gpt",
        "id": "3fdbb5ce-d767-4b8b-984a-c7173eab8912",
        "sector": sector,
        "blocks": blocks,
        "first": first,
        "last": last,
        "partitions": [
            {"number": 1, "start": esp_start, "size": esp_size, "type": ESP_TYPE, "uuid": ESP_GUID,
             "name": "EFI System"},
            {"number": 2, "start": root_start, "size": root_size, "type": LINUX_TYPE, "uuid": ROOT_GUID,
             "name": "root fs"},
            {"number": 127, "start": bios_start, "size": bios_size, "type": BIOS_TYPE, "uuid": BIOS_GUID,
             "attrs": "LegacyBIOSBootable"},
            {"number": 128, "start": other_esp_start, "size": other_esp_size, "type": ESP_TYPE,
             "uuid": "41c7ff30-430e-4c46-bb77-991f107f1f8b"},
        ],
    }


def moved(table):
    result = {**table}
    result["partitions"] = [dict(partition) for partition in table["partitions"]]
    root, = (part for part in result["partitions"] if part["number"] == 2)
    scale = table["sector"] // 512
    root.update(start=8192 // scale, size=4096 // scale)
    return result


def with_temporary_esp(table):
    result = {**table, "partitions": [dict(partition) for partition in table["partitions"]]}
    result["partitions"].append({
        "number": 3, "start": 24576, "size": 1024, "type": ESP_TYPE,
        "uuid": "6f6d8ced-a6ef-49a1-b952-34c909c2f301", "name": "Recovery",
    })
    result["partitions"].sort(key=lambda entry: entry["number"])
    return result


def sfdisk_json(path, sector):
    output = subprocess.run(
        ["sfdisk", "--json", "--sector-size", str(sector), path],
        check=True, capture_output=True, text=True,
    ).stdout
    return __import__("json").loads(output)["partitiontable"]


def approved_states(path, target, *intermediate):
    states = [writer.gpt_copy_state(path, target["sector"], target["blocks"])]
    states.extend(writer.planned_gpt_copy_state(path, table)
                  for table in (*intermediate, target))
    return states


def mutate_valid_gpt_copies(path, mutation):
    with path.open("r+b", buffering=0) as disk:
        fd = disk.fileno()
        copies = {
            role: writer._parse_gpt_copy(fd, 512, os.fstat(fd).st_size // 512, lba)
            for role, lba in (("primary", 1), ("backup", os.fstat(fd).st_size // 512 - 1))
        }
        for role, copy in copies.items():
            header = bytearray(copy["header"])
            array = bytearray(copy["array"])
            mutation(role, header, array)
            entries_bytes = copy["entries_count"] * copy["entry_size"]
            struct.pack_into("<I", header, 88, zlib.crc32(array[:entries_bytes]) & 0xffffffff)
            header_size = copy["header_size"]
            struct.pack_into("<I", header, 16, 0)
            struct.pack_into("<I", header, 16, zlib.crc32(header[:header_size]) & 0xffffffff)
            os.pwrite(fd, array, copy["entries_lba"] * 512)
            os.pwrite(fd, header, copy["current"] * 512)
        os.fsync(fd)


class PartitionTableTest(unittest.TestCase):
    def test_512_byte_gpt_staging_uses_legacy_sfdisk_geometry(self):
        run = writer._run

        def legacy_sfdisk(*arguments, input_text=None):
            self.assertNotIn("--sector-size", arguments)
            self.assertNotIn("sector-size:", input_text)
            run(*arguments, input_text=input_text)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512))
            before = path.read_bytes()
            with patch.object(writer, "_run", side_effect=legacy_sfdisk):
                states = approved_states(path, table)
                self.assertEqual(path.read_bytes(), before)
                writer.write_partition_table(path, table, approved_gpt_states=states)
            self.assertEqual(writer.gpt_copy_state(path, 512, table["blocks"]), states[-1])

    def test_gpt_write_requires_plan_time_copy_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512))
            before = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "plan-bound approved GPT copy states"):
                writer.write_partition_table(path, table)
            self.assertEqual(path.read_bytes(), before)

    def test_read_only_gpt_preflight_accepts_one_approved_survivor(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512))
            states = approved_states(path, table)
            with path.open("r+b", buffering=0) as disk:
                os.pwrite(disk.fileno(), bytes(512), 512)
                os.fsync(disk.fileno())
            before = path.read_bytes()
            self.assertEqual(writer.verify_gpt_copy_state(path, table["sector"], table["blocks"], states),
                             {"backup": states[0]["backup"]})
            self.assertEqual(path.read_bytes(), before)

    def test_gpt_rewrite_preserves_identity_attributes_and_protected_bios_area(self):
        for sector in (512, 4096):
            with self.subTest(sector=sector), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "disk.img"
                table = moved(gpt_fixture(path, sector, table_length=256))
                states = approved_states(path, table)
                with path.open("r+b") as image:
                    image.seek(0)
                    image.write(bytes([0xA5]) * 440)
                mbr_before = path.read_bytes()[:512]
                bios = next(part for part in table["partitions"] if part["number"] == 127)
                protected = (bios["start"], bios["size"])
                result = writer.write_partition_table(path, table, protected_ranges=[protected],
                                                      approved_gpt_states=states)
                actual = sfdisk_json(path, sector)
                self.assertEqual(actual["id"].lower(), table["id"])
                self.assertEqual(actual["firstlba"], table["first"])
                self.assertEqual(actual["lastlba"], table["last"])
                actual_partitions = {
                    int(re.search(r"(\d+)$", entry["node"])[1]): entry
                    for entry in actual["partitions"]
                }
                self.assertEqual(len(actual_partitions), 4)
                expected = {entry["number"]: entry for entry in table["partitions"]}
                for number, item in expected.items():
                    installed = actual_partitions[number]
                    self.assertEqual(installed["start"], item["start"])
                    self.assertEqual(installed["size"], item["size"])
                    self.assertEqual(installed["type"].lower(), item["type"])
                    self.assertEqual(installed["uuid"].lower(), item["uuid"])
                    if "name" in item:
                        self.assertEqual(installed["name"], item["name"])
                    if "attrs" in item:
                        self.assertEqual(installed["attrs"], item["attrs"])
                self.assertEqual(result["written_lbas"][0][0],
                                 table["blocks"] - 1 - (256 * 128 // sector))
                self.assertEqual(path.read_bytes()[:512], mbr_before)
                self.assertEqual(result["label"], "gpt")
                subprocess.run(["sfdisk", "--verify", "--sector-size", str(sector), path],
                               check=True, capture_output=True, text=True)

    def test_protected_boot_range_overlapping_gpt_metadata_is_rejected_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512))
            states = approved_states(path, table)
            before = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "overlaps protected sectors"):
                writer.write_partition_table(path, table, protected_ranges=[(2, 1)],
                                             approved_gpt_states=states)
            self.assertEqual(path.read_bytes(), before)

    def test_replay_finishes_after_interruptions_at_every_gpt_write_boundary(self):
        for sector in (512, 4096):
            for cut in range(4):
                with self.subTest(sector=sector, cut=cut), tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "disk.img"
                    table = moved(gpt_fixture(path, sector, table_length=256))
                    states = approved_states(path, table)
                    original_writer = writer._write_exact
                    writes = 0

                    def interrupted_write(fd, offset, data, stage, target):
                        nonlocal writes
                        original_writer(fd, offset, data, stage, target)
                        if writes == cut:
                            raise PowerCut(stage)
                        writes += 1

                    with patch.object(writer, "_write_exact", side_effect=interrupted_write):
                        with self.assertRaises(PowerCut):
                            writer.write_partition_table(path, table, approved_gpt_states=states)
                    result = writer.write_partition_table(path, table, approved_gpt_states=states)
                    self.assertEqual(result["label"], "gpt")
                    self.assertEqual(len(sfdisk_json(path, sector)["partitions"]), 4)
                    subprocess.run(["sfdisk", "--verify", "--sector-size", str(sector), path],
                                   check=True, capture_output=True, text=True)

    def test_torn_write_at_every_gpt_boundary_keeps_a_valid_copy_and_replays(self):
        for sector in (512, 4096):
            for cut in range(4):
                with self.subTest(sector=sector, cut=cut), tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "disk.img"
                    table = moved(gpt_fixture(path, sector, table_length=256))
                    states = approved_states(path, table)
                    original_writer = writer._write_exact
                    writes = 0

                    def torn_write(fd, offset, data, stage, target):
                        nonlocal writes
                        if writes == cut:
                            if len(data) == sector:
                                half = len(data) // 2
                            else:
                                half = (len(data) // 2) // sector * sector
                                half = max(sector, half)
                            import os
                            os.pwrite(fd, data[:half], offset)
                            os.fsync(fd)
                            raise PowerCut(stage)
                        original_writer(fd, offset, data, stage, target)
                        writes += 1

                    with patch.object(writer, "_write_exact", side_effect=torn_write):
                        with self.assertRaises(PowerCut):
                            writer.write_partition_table(path, table, approved_gpt_states=states)
                    result = writer.write_partition_table(path, table, approved_gpt_states=states)
                    self.assertEqual(result["label"], "gpt")
                    subprocess.run(["sfdisk", "--verify", "--sector-size", str(sector), path],
                                   check=True, capture_output=True, text=True)

    def test_repeated_torn_write_preserves_the_only_surviving_gpt_copy(self):
        for sector in (512, 4096):
            with self.subTest(sector=sector), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "disk.img"
                table = moved(gpt_fixture(path, sector))
                states = approved_states(path, table)
                backup_lba = table["blocks"] - 1
                with path.open("r+b", buffering=0) as disk:
                    fd = disk.fileno()
                    backup = writer._parse_gpt_copy(fd, sector, table["blocks"], backup_lba)
                    os.pwrite(fd, bytes(sector), sector)
                    os.fsync(fd)

                def torn_retry(fd, offset, data, stage, target):
                    os.pwrite(fd, b"\xff" * sector, offset)
                    os.fsync(fd)
                    raise PowerCut(stage)

                with patch.object(writer, "_write_exact", side_effect=torn_retry):
                    with self.assertRaisesRegex(PowerCut, "primary GPT entry array"):
                        writer.write_partition_table(path, table, approved_gpt_states=states)
                with path.open("rb", buffering=0) as disk:
                    self.assertEqual(writer._parse_gpt_copy(disk.fileno(), sector, table["blocks"], backup_lba), backup)
                result = writer.write_partition_table(path, table, approved_gpt_states=states)
                self.assertEqual(result["written_lbas"][0][0], 2)
                subprocess.run(["sfdisk", "--verify", "--sector-size", str(sector), path],
                               check=True, capture_output=True, text=True)

    def test_torn_backup_repair_preserves_the_only_surviving_primary_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512, table_length=256))
            states = approved_states(path, table)
            with path.open("r+b", buffering=0) as disk:
                fd = disk.fileno()
                primary = writer._parse_gpt_copy(fd, 512, table["blocks"], 1)
                os.pwrite(fd, bytes(512), (table["blocks"] - 1) * 512)
                os.fsync(fd)

            def torn_backup_write(fd, offset, data, stage, target):
                os.pwrite(fd, data[:512], offset)
                os.fsync(fd)
                raise PowerCut(stage)

            with patch.object(writer, "_write_exact", side_effect=torn_backup_write):
                with self.assertRaisesRegex(PowerCut, "backup GPT entry array"):
                    writer.write_partition_table(path, table, approved_gpt_states=states)
            with path.open("rb", buffering=0) as disk:
                self.assertEqual(writer._parse_gpt_copy(disk.fileno(), 512, table["blocks"], 1), primary)
            result = writer.write_partition_table(path, table, approved_gpt_states=states)
            self.assertEqual(result["written_lbas"][0][0], table["blocks"] - 1 - 256 * 128 // 512)
            subprocess.run(["sfdisk", "--verify", "--sector-size", "512", path],
                           check=True, capture_output=True, text=True)

    def test_replay_accepts_the_exact_backup_first_mixed_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512, table_length=256))
            states = approved_states(path, table)
            original_writer = writer._write_exact

            def interrupt_after_backup_header(fd, offset, data, stage, target):
                original_writer(fd, offset, data, stage, target)
                if stage == "backup GPT header":
                    raise PowerCut(stage)

            with patch.object(writer, "_write_exact", side_effect=interrupt_after_backup_header):
                with self.assertRaisesRegex(PowerCut, "backup GPT header"):
                    writer.write_partition_table(path, table, approved_gpt_states=states)
            with path.open("rb", buffering=0) as disk:
                primary = writer._parse_gpt_copy(disk.fileno(), 512, table["blocks"], 1)
                backup = writer._parse_gpt_copy(disk.fileno(), 512, table["blocks"], table["blocks"] - 1)
            self.assertEqual(writer._gpt_copy_fingerprint(primary), states[0]["primary"])
            self.assertEqual(writer._gpt_copy_fingerprint(backup), states[1]["backup"])
            result = writer.write_partition_table(path, table, approved_gpt_states=states)
            self.assertEqual(result["label"], "gpt")

    def test_replay_accepts_primary_first_repair_from_the_only_backup_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512, table_length=256))
            states = approved_states(path, table)
            with path.open("r+b", buffering=0) as disk:
                os.pwrite(disk.fileno(), bytes(512), 512)
                os.fsync(disk.fileno())
            original_writer = writer._write_exact

            def interrupt_after_primary_header(fd, offset, data, stage, target):
                original_writer(fd, offset, data, stage, target)
                if stage == "primary GPT header":
                    raise PowerCut(stage)

            with patch.object(writer, "_write_exact", side_effect=interrupt_after_primary_header):
                with self.assertRaisesRegex(PowerCut, "primary GPT header"):
                    writer.write_partition_table(path, table, approved_gpt_states=states)

            with path.open("rb", buffering=0) as disk:
                primary = writer._parse_gpt_copy(disk.fileno(), 512, table["blocks"], 1)
                backup = writer._parse_gpt_copy(
                    disk.fileno(), 512, table["blocks"], table["blocks"] - 1
                )
            self.assertEqual(writer._gpt_copy_fingerprint(primary), states[-1]["primary"])
            self.assertEqual(writer._gpt_copy_fingerprint(backup), states[0]["backup"])
            self.assertEqual(
                writer.verify_gpt_copy_state(path, 512, table["blocks"], states),
                {"primary": states[-1]["primary"], "backup": states[0]["backup"]},
            )
            self.assertEqual(writer.write_partition_table(path, table, approved_gpt_states=states)["label"],
                             "gpt")

    def test_temporary_install_during_and_final_states_replay_after_power_cuts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            original = gpt_fixture(path, 512, table_length=256)
            final = moved(original)
            install = with_temporary_esp(original)
            during = with_temporary_esp(final)
            states = approved_states(path, final, install, during)
            for table in (install, during, final):
                original_writer = writer._write_exact

                def interrupt_after_backup_header(fd, offset, data, stage, target):
                    original_writer(fd, offset, data, stage, target)
                    if stage == "backup GPT header":
                        raise PowerCut(stage)

                with patch.object(writer, "_write_exact", side_effect=interrupt_after_backup_header):
                    with self.assertRaisesRegex(PowerCut, "backup GPT header"):
                        writer.write_partition_table(path, table, approved_gpt_states=states)
                writer.write_partition_table(path, table, approved_gpt_states=states)
            current = sfdisk_json(path, 512)
            self.assertEqual(len(current["partitions"]), 4)
            self.assertNotIn("Recovery", [entry.get("name") for entry in current["partitions"]])
            subprocess.run(["sfdisk", "--verify", "--sector-size", "512", path],
                           check=True, capture_output=True, text=True)

    def test_nonadjacent_final_primary_and_original_backup_pair_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            original = gpt_fixture(path, 512, table_length=256)
            final = moved(original)
            install = with_temporary_esp(original)
            during = with_temporary_esp(final)
            states = approved_states(path, final, install, during)
            with path.open("rb", buffering=0) as disk:
                original_backup = writer._parse_gpt_copy(
                    disk.fileno(), 512, original["blocks"], original["blocks"] - 1
                )

            writer.write_partition_table(path, final, approved_gpt_states=states)
            with path.open("r+b", buffering=0) as disk:
                os.pwrite(disk.fileno(), original_backup["array"],
                          original_backup["entries_lba"] * 512)
                os.pwrite(disk.fileno(), original_backup["header"],
                          original_backup["current"] * 512)
                os.fsync(disk.fileno())

            before = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "unapproved plan-state pair"):
                writer.verify_gpt_copy_state(path, 512, original["blocks"], states)
            with patch.object(writer, "_write_exact", wraps=writer._write_exact) as write:
                with self.assertRaisesRegex(ValueError, "unapproved plan-state pair"):
                    writer.write_partition_table(path, install, approved_gpt_states=states)
            write.assert_not_called()
            self.assertEqual(path.read_bytes(), before)

    def test_same_guid_valid_gpt_mutations_are_rejected_before_any_target_write(self):
        mutations = {
            "partition geometry": lambda header, array: struct.pack_into(
                "<Q", array, 32, struct.unpack_from("<Q", array, 32)[0] + 8),
            "unique partition identity": lambda header, array: array.__setitem__(16, array[16] ^ 1),
            "partition name": lambda header, array: array.__setitem__(
                slice(56, 128), "changed".encode("utf-16le") + bytes(58)),
            "partition attributes": lambda header, array: struct.pack_into(
                "<Q", array, 126 * 128 + 48, struct.unpack_from("<Q", array, 126 * 128 + 48)[0] ^ 1),
            "entry slot": lambda header, array: (
                array.__setitem__(slice(8 * 128, 9 * 128), bytes(array[:128])),
                array.__setitem__(slice(0, 128), bytes(128))),
            "unused entry bytes": lambda header, array: array.__setitem__(200 * 128 + 40, 1),
            "header padding": lambda header, array: header.__setitem__(200, header[200] ^ 1),
            "disk GUID": lambda header, array: header.__setitem__(56, header[56] ^ 1),
        }
        for name, mutation in mutations.items():
            with self.subTest(mutation=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "disk.img"
                table = moved(gpt_fixture(path, 512, table_length=256))
                states = approved_states(path, table)
                mutate_valid_gpt_copies(path, lambda role, header, array: mutation(header, array))
                changed = path.read_bytes()
                with patch.object(writer, "_write_exact", wraps=writer._write_exact) as write:
                    with self.assertRaisesRegex(ValueError, "approved plan state"):
                        writer.write_partition_table(path, table, approved_gpt_states=states)
                write.assert_not_called()
                self.assertEqual(path.read_bytes(), changed)

    def test_unapproved_valid_copy_is_rejected_even_when_the_other_copy_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512, table_length=256))
            states = approved_states(path, table)
            mutate_valid_gpt_copies(path, lambda role, header, array: array.__setitem__(56, array[56] ^ 1))
            with path.open("r+b", buffering=0) as disk:
                os.pwrite(disk.fileno(), bytes(512), 512)
                os.fsync(disk.fileno())
            before = path.read_bytes()
            with patch.object(writer, "_write_exact", wraps=writer._write_exact) as write:
                with self.assertRaisesRegex(ValueError, "approved plan state"):
                    writer.write_partition_table(path, table, approved_gpt_states=states)
            write.assert_not_called()
            self.assertEqual(path.read_bytes(), before)

    def test_valid_external_change_after_preflight_is_caught_before_first_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            table = moved(gpt_fixture(path, 512, table_length=256))
            states = approved_states(path, table)
            prepare = writer._prepare_gpt_copies
            changed_bytes = []

            def mutate_after_prepare(*arguments):
                prepared = prepare(*arguments)
                mutate_valid_gpt_copies(path, lambda role, header, array: array.__setitem__(
                    200 * 128 + 40, array[200 * 128 + 40] ^ 1))
                changed_bytes.append(path.read_bytes())
                return prepared

            with (patch.object(writer, "_prepare_gpt_copies", side_effect=mutate_after_prepare),
                  patch.object(writer, "_write_exact", wraps=writer._write_exact) as write):
                with self.assertRaisesRegex(ValueError, "approved plan state"):
                    writer.write_partition_table(path, table, approved_gpt_states=states)
            write.assert_not_called()
            self.assertEqual(path.read_bytes(), changed_bytes[0])

    def test_mbr_update_requires_atomic_sector_and_preserves_boot_code_and_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disk.img"
            blocks = 128 * 1024
            with path.open("wb") as image:
                image.truncate(blocks * 512)
            first = ("label: dos\nlabel-id: 0x65b381d2\nunit: sectors\n"
                     f"{path}1 : start=2048,size=32768,type=83\n"
                     f"{path}2 : start=40960,size=32768,type=83,bootable\n")
            subprocess.run(["sfdisk", "--quiet", "--no-reread", "--no-tell-kernel", path],
                           input=first, text=True, check=True, capture_output=True)
            old = path.read_bytes()[:512]
            new = {
                "label": "dos", "id": "0x65b381d2", "sector": 512, "blocks": blocks,
                "partitions": [
                    {"number": 1, "start": 2048, "size": 32768, "type": "83"},
                    {"number": 2, "start": 40960, "size": 16384, "type": "83", "bootable": True},
                ],
            }
            with self.assertRaisesRegex(ValueError, "atomic 512-byte"):
                writer.write_partition_table(path, new)
            self.assertEqual(path.read_bytes()[:512], old)
            result = writer.write_partition_table(path, new, atomic_logical_sector_write=True)
            current = path.read_bytes()[:512]
            self.assertEqual(current[:446], old[:446])
            self.assertEqual(current[510:], old[510:])
            self.assertTrue(result["preserved_boot_code"])
            table = sfdisk_json(path, 512)
            self.assertEqual(table["id"].lower(), "0x65b381d2")
            self.assertEqual(table["partitions"][1]["size"], 16384)
            self.assertTrue(table["partitions"][1]["bootable"])
            original_writer = writer._write_exact

            def interrupt_after_mbr(fd, offset, data, stage, target):
                original_writer(fd, offset, data, stage, target)
                raise PowerCut(stage)

            retry = {**new, "partitions": [dict(entry) for entry in new["partitions"]]}
            retry["partitions"][1]["size"] = 8192
            with patch.object(writer, "_write_exact", side_effect=interrupt_after_mbr):
                with self.assertRaises(PowerCut):
                    writer.write_partition_table(path, retry, atomic_logical_sector_write=True)
            result = writer.write_partition_table(path, retry, atomic_logical_sector_write=True)
            self.assertEqual(result["written_lbas"], [])
            self.assertEqual(sfdisk_json(path, 512)["partitions"][1]["size"], 8192)


if __name__ == "__main__":
    unittest.main()
