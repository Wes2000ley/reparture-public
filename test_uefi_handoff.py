import base64
import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from uuid import UUID

import bootstrap
from repart import ESP_TYPE, digest, efi_boot_options, qualify_production_efi_geometry, _handoff_during_table


TX = "a" * 32
ORIGINAL_UUID = "11111111-2222-3333-4444-555555555555"
HELPER_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
LOAD_PATH = r"\EFI\repart\repart.efi"


def load_option(partition=1, start=2048, size=4096, part_uuid=ORIGINAL_UUID,
                file_path=LOAD_PATH, *, attributes=1, variable_attributes=7, prefix=b"", extra=b""):
    path = bytearray(prefix)
    path.extend(struct.pack("<BBHIQQ16sBB", 4, 1, 42, partition, start, size,
                            UUID(part_uuid).bytes_le, 2, 2))
    encoded_path = file_path.encode("utf-16-le") + b"\0\0"
    path.extend(struct.pack("<BBH", 4, 4, 4 + len(encoded_path)))
    path.extend(encoded_path)
    path.extend(b"\x7f\xff\x04\x00")
    description = f"Repart {TX}".encode("utf-16-le") + b"\0\0"
    option = struct.pack("<IH", attributes, len(path)) + description + path + extra
    return struct.pack("<I", variable_attributes) + option


def table(*, with_helper=False):
    partitions = [{"number": 1, "start": 2048, "size": 4096, "type": ESP_TYPE,
                   "uuid": ORIGINAL_UUID}]
    if with_helper:
        partitions.append({"number": 3, "start": 8192, "size": 4096, "type": ESP_TYPE,
                           "uuid": HELPER_UUID})
    return {"id": "disk-guid", "label": "gpt", "sector": 512, "partitions": partitions}


def plan(*, handoff=False):
    before = table()
    after = table()
    boot = {"mode": "uefi", "esp": 1, "uuid": "1111-2222", "partition_uuid": ORIGINAL_UUID,
            "order": "0001,0002", "original": "0001"}
    if handoff:
        boot["handoff"] = {"number": 3, "start": 8192, "size": 4096, "table_id": "disk-guid",
                           "partition_uuid": HELPER_UUID, "volume_id": "aaaa-bbbb"}
    return {"version": 1, "transaction": TX, "target": "/dev/target", "before": before,
            "after": after, "boot": boot}


def final_esp_table():
    expected = table(with_helper=True)
    expected["partitions"][0].update(start=12288, size=8192)
    return expected


class UnactivatedEFICleanupTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.disk = self.root / "disk"
        self.approved = plan(handoff=True)
        self.approved["boot"]["entry_digests"] = {"0001": "1" * 64, "0002": "2" * 64}
        self.boot_digests = {**self.approved["boot"]["entry_digests"], "000A": digest(load_option())}
        self.entries = ["000A"]
        self.directory = self.root / "EFI" / "repart"
        self.directory.mkdir(parents=True)
        for name in ("repart.efi", "install.json", "slot0.env", "slot1.env"):
            (self.directory / name).write_bytes(name.encode())
        self.record = {"phase": "scheduled", "sequence": 0, "manifest": None, "layout": [], "finished": []}
        self.saved = {"entry": "000A", "entry_load_option_sha256": self.boot_digests["000A"],
                      "selector_sha256": digest(b"repart.efi")}
        self.journal = mock.Mock()
        self.journal.files.side_effect = lambda: contextlib.nullcontext([
            (self.directory / "slot0.env", 0), (self.directory / "slot1.env", 0),
        ])
        self.journal.read_records.return_value = [self.record, self.record]
        self.journal.latest.return_value = self.record

        def remove(_, entry):
            self.entries.remove(entry)
            self.boot_digests.pop(entry)

        mocks = {
            "bootstrap.verify_running": {},
            "production.unactivated_fence": {},
            "bootstrap.require_original_gpt_copies": {},
            "bootstrap.efi_order": {"return_value": ("0001,0002", "0001")},
            "bootstrap.efi_entry_digests": {"side_effect": lambda: dict(self.boot_digests)},
            "bootstrap.capture": {"side_effect": lambda *_: f"Boot000A* Repart {TX}" if self.entries else ""},
            "bootstrap.efi_installation": {"return_value": self.saved},
            "bootstrap._efi_load_option": {"return_value": bootstrap.parse_efi_load_option(load_option())},
            "bootstrap.efi_cleanup_directory": {
                "side_effect": lambda *_: contextlib.nullcontext((self.directory, self.disk, table(), 1)),
            },
            "bootstrap.remove_efi_entry": {"side_effect": remove},
            "bootstrap._sync_filesystem": {},
        }
        for path, kwargs in mocks.items():
            patch = mock.patch(path, **kwargs)
            setattr(self, path.split(".")[-1], patch.start())
            self.addCleanup(patch.stop)

    def qualify(self):
        return bootstrap.require_unactivated_uefi(self.approved, self.disk, self.journal, self.record)

    def test_cancels_and_replays_without_installation_record_or_journal(self):
        unlink = Path.unlink

        def interrupt_cleanup(path, *args, **kwargs):
            if path.parent == self.directory:
                raise OSError("power loss")
            return unlink(path, *args, **kwargs)

        with (mock.patch("bootstrap.Path", side_effect=lambda *parts: self.root.joinpath(*parts[1:])),
              mock.patch("production.cleanup") as cleanup,
              mock.patch("bootstrap.claim_targets") as claim):
            receipt = self.root / TX / "boot-cleanup.json"
            with mock.patch.object(Path, "unlink", autospec=True, side_effect=interrupt_cleanup):
                with self.assertRaisesRegex(OSError, "power loss"):
                    bootstrap.cleanup_boot(self.approved, self.disk, self.journal)
            pending = json.loads(receipt.read_text())
            self.assertTrue(pending["services_cleaned"])
            self.assertEqual(pending["status"], "cleanup pending")
            claim.assert_not_called()
            (self.directory / "install.json").unlink()
            bootstrap.cleanup_boot(self.approved, self.disk, self.journal)
            self.assertFalse(self.directory.exists())
            self.assertEqual(json.loads(receipt.read_text())["status"], "complete")
            cleanup.assert_called_once_with(self.approved, journal=self.journal, disk=self.disk,
                                            confirm_healthy=True, unactivated=True)
            self.journal.latest.assert_called_once_with()
            self.remove_efi_entry.assert_called_once_with(TX, "000A")
            claim.assert_called_once_with(self.approved, release=True)

    def test_fence_and_efi_files_survive_receipt_parent_flush_failure(self):
        fsync_directory = bootstrap._fsync_directory

        def fail_parent_flush(path):
            if path == self.root:
                raise OSError("receipt parent flush failed")
            return fsync_directory(path)

        with (mock.patch("bootstrap.Path", side_effect=lambda *parts: self.root.joinpath(*parts[1:])),
              mock.patch("bootstrap._fsync_directory", side_effect=fail_parent_flush),
              mock.patch("production.cleanup") as cleanup,
              mock.patch("bootstrap.claim_targets") as claim):
            with self.assertRaisesRegex(OSError, "receipt parent flush failed"):
                bootstrap.cleanup_boot(self.approved, self.disk, self.journal)
        cleanup.assert_not_called()
        claim.assert_not_called()
        self.remove_efi_entry.assert_not_called()
        self.assertTrue((self.directory / "repart.efi").is_file())

    def test_refuses_activated_boot_order_or_replaced_production_option(self):
        self.efi_order.return_value = ("000A,0001,0002", "0001")
        with self.assertRaisesRegex(ValueError, "not exclusively selected"):
            self.qualify()
        self.efi_order.return_value = ("0001,0002", "0001")
        self.boot_digests["0001"] = "3" * 64
        with self.assertRaisesRegex(ValueError, "original EFI load options changed"):
            self.qualify()

    def test_accepts_only_pruned_options_missing_from_both_firmware_records(self):
        self.efi_order.return_value = ("0001", "0001")
        with self.assertRaisesRegex(ValueError, "not exclusively selected"):
            self.qualify()
        del self.boot_digests["0002"]
        proof = self.qualify()
        bootstrap.clear_unactivated_uefi(self.approved, self.disk, proof)
        self.remove_efi_entry.assert_called_once_with(TX, "000A")
        self.assertEqual(self.boot_digests, {"0001": "1" * 64})
        self.assertFalse(self.directory.exists())

    def test_refuses_missing_load_option_still_in_boot_order(self):
        del self.boot_digests["0002"]
        with self.assertRaisesRegex(ValueError, "original EFI load options changed"):
            self.qualify()

    def test_refuses_reordering_or_replacement_of_other_original_options(self):
        self.efi_order.return_value = ("0002,0001", "0001")
        with self.assertRaisesRegex(ValueError, "not exclusively selected"):
            self.qualify()
        self.efi_order.return_value = ("0001,0002", "0001")
        self.boot_digests["0002"] = "3" * 64
        with self.assertRaisesRegex(ValueError, "original EFI load options changed"):
            self.qualify()

    def test_resumes_final_cleanup_after_handoff_journal_was_removed(self):
        self.journal.files.side_effect = ValueError("no journal authority")
        for name in ("install.json", "slot0.env", "slot1.env"):
            (self.directory / name).unlink()
        self.remove_efi_entry(TX, "000A")
        self.remove_efi_entry.reset_mock(side_effect=True)
        receipt_file = self.root / TX / "boot-cleanup.json"
        receipt_file.parent.mkdir()
        receipt_file.write_text(json.dumps({
            "version": 1, "plan": digest(bootstrap.json_bytes(self.approved)), "phase": "complete",
            "status": "cleanup pending", "services_cleaned": True, "efi_entry": "000A",
        }))
        with (mock.patch("bootstrap.Path", side_effect=lambda *parts: self.root.joinpath(*parts[1:])),
              mock.patch("bootstrap.require_efi_handoff") as handoff,
              mock.patch("bootstrap.claim_targets") as claim):
            bootstrap.cleanup_boot(self.approved, self.disk, self.journal)
            handoff.assert_called_once_with(self.approved)
            claim.assert_called_once_with(self.approved, release=True)
        self.assertFalse(self.directory.exists())
        self.assertEqual(json.loads(receipt_file.read_text())["status"], "complete")
        self.journal.latest.assert_not_called()
        self.journal.files.assert_not_called()

    def test_refuses_handoff_or_disagreeing_initial_journal(self):
        self.saved["handoff_entry"] = "000B"
        with self.assertRaisesRegex(ValueError, "handoff has started"):
            self.qualify()
        del self.saved["handoff_entry"]
        self.journal.read_records.return_value = [self.record, None]
        with self.assertRaisesRegex(ValueError, "journal copies do not agree"):
            self.qualify()

    def test_replay_preserves_unexpected_files_and_replaced_boot_option(self):
        receipt = self.qualify()
        self.boot_digests["000A"] = "3" * 64
        with self.assertRaisesRegex(ValueError, "staged EFI option changed"):
            bootstrap.clear_unactivated_uefi(self.approved, self.disk, receipt)
        self.boot_digests["000A"] = receipt["efi_entry_sha256"]
        unrelated = self.directory / "foreign.efi"
        unrelated.write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "staged EFI directory changed"):
            bootstrap.clear_unactivated_uefi(self.approved, self.disk, receipt)
        self.assertEqual(unrelated.read_bytes(), b"foreign")
        self.remove_efi_entry.assert_not_called()

    def test_final_cleanup_refuses_pending_recovery_boot(self):
        self.capture.side_effect = None
        self.capture.return_value = f"BootNext: 000a\nBootOrder: 0001,0002\nBoot000A* Repart {TX}\n"
        with mock.patch("bootstrap.original_efi_order", return_value="0001,0002"):
            with self.assertRaisesRegex(ValueError, "firmware still selects"):
                bootstrap.require_efi_handoff(self.approved)

    def test_final_cleanup_refuses_replaced_transaction_option(self):
        receipt = {"efi_entry": "000A", "efi_entry_sha256": self.boot_digests["000A"]}
        self.boot_digests["000A"] = "9" * 64
        with mock.patch("bootstrap.require_efi_handoff"):
            with self.assertRaisesRegex(ValueError, "finalized EFI option changed"):
                bootstrap.clear_finalized_uefi(self.approved, self.disk, self.journal,
                                               self.root / "receipt.json", receipt)
        self.remove_efi_entry.assert_not_called()
        self.assertTrue((self.directory / "repart.efi").is_file())

    def test_older_cleanup_receipt_records_verified_option_before_removal(self):
        receipt = {"efi_entry": "000A"}
        receipt_file = self.root / "receipt.json"
        expected = self.boot_digests["000A"]

        def fail_remove(_, entry):
            self.assertEqual(entry, "000A")
            self.assertEqual(json.loads(receipt_file.read_text())["efi_entry_sha256"], expected)
            raise OSError("interrupted before deleting Boot000A")

        self.remove_efi_entry.side_effect = fail_remove
        with mock.patch("bootstrap.require_efi_handoff"):
            with self.assertRaisesRegex(OSError, "interrupted before deleting"):
                bootstrap.clear_finalized_uefi(self.approved, self.disk, self.journal, receipt_file, receipt)
        self.assertTrue((self.directory / "install.json").is_file())


class EFISelectorEntryTest(unittest.TestCase):
    def test_incomplete_installation_reports_how_to_resume(self):
        approved = plan()
        saved = {"entry": None, "order": "0001,0002", "original": "0001"}
        with mock.patch("bootstrap._install_records", return_value=saved):
            with self.assertRaisesRegex(ValueError, "resume the approved installation"):
                bootstrap.efi_installation(approved, mock.Mock())

    def test_creates_helper_when_original_has_the_same_transaction_label(self):
        approved = plan(handoff=True)
        helper_table = table(with_helper=True)
        firmware_outputs = iter((
            f"Boot000A* Repart {TX} HD(1,GPT,{ORIGINAL_UUID},0x800,0x1000)",
            f"Boot000A* Repart {TX} HD(1,GPT,{ORIGINAL_UUID},0x800,0x1000)\n"
            f"Boot000B* Repart {TX} HD(3,GPT,{HELPER_UUID},0x2000,0x1000)",
        ))
        with (mock.patch("bootstrap.capture", side_effect=lambda *_args: next(firmware_outputs)),
              mock.patch("bootstrap.run") as run,
              mock.patch("bootstrap._verify_selector_entry", return_value="b" * 64) as verify):
            entry = bootstrap._ensure_selector_entry(
                approved, "/dev/target", 3, HELPER_UUID, helper_table,
                other_entries=("000A",),
            )

        self.assertEqual(entry, "000B")
        run.assert_called_once_with(
            "efibootmgr", "--create-only", "--disk", "/dev/target", "--part", 3,
            "--label", f"Repart {TX}", "--loader", r"\EFI\repart\repart.efi",
        )
        verify.assert_called_once_with(
            approved, "000B", "/dev/target", helper_table, 3, HELPER_UUID,
        )

    def test_reuses_the_matching_helper_entry_alongside_original(self):
        approved = plan(handoff=True)
        helper_table = table(with_helper=True)
        listing = (f"Boot000A* Repart {TX} HD(1,GPT,{ORIGINAL_UUID},0x800,0x1000)\n"
                   f"Boot000B* Repart {TX} HD(3,GPT,{HELPER_UUID},0x2000,0x1000)")
        with (mock.patch("bootstrap.capture", return_value=listing),
              mock.patch("bootstrap.run") as run,
              mock.patch("bootstrap._verify_selector_entry", return_value="b" * 64) as verify):
            entry = bootstrap._ensure_selector_entry(
                approved, "/dev/target", 3, HELPER_UUID, helper_table,
                other_entries=("000A",),
            )

        self.assertEqual(entry, "000B")
        run.assert_not_called()
        verify.assert_called_once_with(
            approved, "000B", "/dev/target", helper_table, 3, HELPER_UUID,
        )

    def test_rejects_multiple_unexpected_entries_for_the_transaction(self):
        approved = plan(handoff=True)
        listing = (f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}\n"
                   f"Boot000C* Repart {TX}")
        with (mock.patch("bootstrap.capture", return_value=listing),
              mock.patch("bootstrap.run") as run,
              mock.patch("bootstrap._verify_selector_entry") as verify):
            with self.assertRaisesRegex(ValueError, "multiple transaction EFI entries"):
                bootstrap._ensure_selector_entry(
                    approved, "/dev/target", 3, HELPER_UUID, table(with_helper=True),
                    other_entries=("000A",),
                )

        run.assert_not_called()
        verify.assert_not_called()

    def test_rejects_a_helper_load_option_that_does_not_match_approved_geometry(self):
        approved = plan(handoff=True)
        helper_table = table(with_helper=True)
        listing = (f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}")
        with (mock.patch("bootstrap.capture", return_value=listing),
              mock.patch("bootstrap._verify_selector_entry",
                         side_effect=ValueError("helper EFI path has unexpected geometry")) as verify):
            with self.assertRaisesRegex(ValueError, "unexpected geometry"):
                bootstrap._ensure_selector_entry(
                    approved, "/dev/target", 3, HELPER_UUID, helper_table,
                    other_entries=("000A",),
                )

        verify.assert_called_once_with(
            approved, "000B", "/dev/target", helper_table, 3, HELPER_UUID,
        )

    def test_excludes_all_verified_sibling_entries_before_creating_a_final_entry(self):
        approved = plan(handoff=True)
        helper_table = table(with_helper=True)
        firmware_outputs = iter((
            f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}",
            f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}\nBoot000C* Repart {TX}",
        ))
        with (mock.patch("bootstrap.capture", side_effect=lambda *_args: next(firmware_outputs)),
              mock.patch("bootstrap.run") as run,
              mock.patch("bootstrap._verify_selector_entry", return_value="c" * 64) as verify):
            entry = bootstrap._ensure_selector_entry(
                approved, "/dev/target", 1, ORIGINAL_UUID, helper_table,
                other_entries=("000A", "000B"),
            )

        self.assertEqual(entry, "000C")
        run.assert_called_once()
        verify.assert_called_once_with(
            approved, "000C", "/dev/target", helper_table, 1, ORIGINAL_UUID,
        )


class EFILoadOptionTest(unittest.TestCase):
    def test_decodes_active_gpt_selector_device_path_and_file(self):
        observed = bootstrap.parse_efi_load_option(load_option())
        self.assertEqual(observed["attributes"], 1)
        self.assertEqual(observed["description"], f"Repart {TX}")
        self.assertEqual(observed["partition"], {"number": 1, "start": 2048, "size": 4096,
                                                   "uuid": ORIGINAL_UUID})
        self.assertEqual(observed["file_path"], LOAD_PATH)
        self.assertEqual(observed["sha256"], digest(load_option()))

    def test_rejects_inactive_or_unsupported_load_options(self):
        for raw in (load_option(attributes=0), load_option(attributes=0x201),
                    load_option(variable_attributes=3)):
            with self.subTest(raw=raw[:12]):
                with self.assertRaises(ValueError):
                    bootstrap.parse_efi_load_option(raw)

    def test_rejects_optional_data_and_wrong_file_or_partition_geometry(self):
        with self.assertRaisesRegex(ValueError, "optional data"):
            bootstrap.parse_efi_load_option(load_option(extra=b"unexpected"))

        approved = plan()
        expected_table = table()
        for raw, message in ((load_option(file_path=r"\EFI\Other\loader.efi"), "loads"),
                             (load_option(start=4096), "partition geometry")):
            with self.subTest(message=message), mock.patch(
                    "bootstrap._efi_load_option", return_value=bootstrap.parse_efi_load_option(raw)):
                with self.assertRaisesRegex(ValueError, message):
                    bootstrap._verify_selector_entry(approved, "0008", "/dev/target", expected_table,
                                                     1, ORIGINAL_UUID)

    def test_rejects_unrecognized_selector_path_nodes(self):
        option = bootstrap.parse_efi_load_option(load_option(prefix=b"\x01\x01\x04\x00"))
        self.assertEqual(option["path_nodes"], [(1, 1), (4, 1), (4, 4), (0x7F, 0xFF)])
        approved = plan()
        with mock.patch("bootstrap._efi_load_option", return_value=option):
            with self.assertRaisesRegex(ValueError, "unsupported full device path"):
                bootstrap._verify_selector_entry(approved, "0008", "/dev/target", table(), 1,
                                                 ORIGINAL_UUID)

    def test_selector_entry_requires_exactly_active_load_option_attributes(self):
        option = bootstrap.parse_efi_load_option(load_option(attributes=3))
        approved = plan()
        with mock.patch("bootstrap._efi_load_option", return_value=option):
            with self.assertRaisesRegex(ValueError, "unexpected LoadOption attributes"):
                bootstrap._verify_selector_entry(approved, "0008", "/dev/target", table(), 1,
                                                 ORIGINAL_UUID)

    def test_firmware_entry_requires_active_text_and_raw_efivar_option(self):
        with tempfile.TemporaryDirectory() as temporary:
            variables = Path(temporary)
            variable = variables / f"Boot0008-{bootstrap.EFI_GLOBAL_GUID}"
            variable.write_bytes(load_option())
            output = f"Boot0008* Repart {TX} HD(1,GPT,{ORIGINAL_UUID},0x800,0x1000)/File({LOAD_PATH})"
            with (mock.patch("bootstrap.EFI_VARIABLES", variables),
                  mock.patch("bootstrap.capture", return_value=output)):
                observed = bootstrap._efi_load_option("0008", TX)
            self.assertEqual(observed["file_path"], LOAD_PATH)

            with (mock.patch("bootstrap.EFI_VARIABLES", variables),
                  mock.patch("bootstrap.capture", return_value=output.replace("Boot0008*", "Boot0008 "))):
                with self.assertRaisesRegex(ValueError, "inactive"):
                    bootstrap._efi_load_option("0008", TX)

            variable.write_bytes(load_option(attributes=0))
            with (mock.patch("bootstrap.EFI_VARIABLES", variables),
                  mock.patch("bootstrap.capture", return_value=output)):
                with self.assertRaisesRegex(ValueError, "inactive or has unsupported attributes"):
                    bootstrap._efi_load_option("0008", TX)


class FinalESPSelectorTest(unittest.TestCase):
    def setUp(self):
        self.approved = plan(handoff=True)
        self.table = final_esp_table()
        self.original = bootstrap.parse_efi_load_option(load_option())
        self.helper = bootstrap.parse_efi_load_option(
            load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID),
        )
        self.final = bootstrap.parse_efi_load_option(
            load_option(partition=1, start=12288, size=8192, part_uuid=ORIGINAL_UUID),
        )

    def install_data(self):
        return {
            "entry": "000A",
            "entry_load_option_sha256": self.original["sha256"],
            "handoff_entry": "000B",
            "handoff_entry_load_option_sha256": self.helper["sha256"],
            "handoff_final_entry": None,
            "handoff_final_entry_load_option_sha256": None,
        }

    def test_creates_final_entry_for_reconstructed_esp_geometry(self):
        saved = self.install_data()
        options = {"000A": self.original, "000B": self.helper}
        listing = f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}"
        with tempfile.TemporaryDirectory() as temporary:
            def capture(*arguments):
                if arguments[0] == "lsblk":
                    return temporary
                if arguments == ("efibootmgr", "--verbose"):
                    return listing
                raise AssertionError(arguments)

            with (mock.patch("bootstrap.partition_nodes", return_value={
                      1: "/dev/target1", 3: "/dev/target3",
                  }),
                  mock.patch("bootstrap.signatures", side_effect=lambda node: {
                      "UUID": "1111-2222" if node == "/dev/target1" else "aaaa-bbbb",
                  }),
                  mock.patch("bootstrap.capture", side_effect=capture),
                  mock.patch("bootstrap._verify_selector_files"),
                  mock.patch("bootstrap._efi_load_option", side_effect=lambda entry, _tx: options[entry]),
                  mock.patch("bootstrap._ensure_selector_entry", return_value="000C") as ensure,
                  mock.patch("bootstrap._verify_selector_entry", return_value=self.final["sha256"]) as verify,
                  mock.patch("bootstrap._write_install_records") as persist):
                options["000A"] = {**self.original, "sha256": "d" * 64}
                with self.assertRaisesRegex(ValueError, "conflicts with the recorded previous original selector"):
                    bootstrap._ensure_final_selector_entry(
                        self.approved, "/dev/target", mock.Mock(), saved, self.table,
                    )
                ensure.assert_not_called()

                options["000A"] = self.original
                options["000B"] = {**self.helper, "sha256": "e" * 64}
                with self.assertRaisesRegex(ValueError, "conflicts with the recorded temporary recovery selector"):
                    bootstrap._ensure_final_selector_entry(
                        self.approved, "/dev/target", mock.Mock(), saved, self.table,
                    )
                ensure.assert_not_called()

                options["000B"] = self.helper
                result = bootstrap._ensure_final_selector_entry(
                    self.approved, "/dev/target", mock.Mock(), saved, self.table,
                )

        self.assertEqual(result, ("000C", self.final["sha256"]))
        ensure.assert_called_once_with(
            self.approved, Path("/dev/target"), 1, ORIGINAL_UUID, self.table,
            other_entries=("000A", "000B"),
        )
        verify.assert_called_once_with(
            self.approved, "000C", Path("/dev/target"), self.table, 1, ORIGINAL_UUID,
        )
        self.assertEqual(saved["handoff_final_entry"], "000C")
        self.assertEqual(saved["handoff_final_entry_load_option_sha256"], self.final["sha256"])
        persist.assert_called_once()

    def test_reuses_and_digest_pins_an_existing_final_geometry_entry(self):
        saved = self.install_data()
        saved["handoff_final_entry"] = "000C"
        saved["handoff_final_entry_load_option_sha256"] = self.final["sha256"]
        options = {"000A": self.original, "000B": self.helper, "000C": self.final}
        listing = f"Boot000A* Repart {TX}\nBoot000B* Repart {TX}\nBoot000C* Repart {TX}"

        with tempfile.TemporaryDirectory() as temporary:
            def capture(*arguments):
                if arguments[0] == "lsblk":
                    return temporary
                if arguments == ("efibootmgr", "--verbose"):
                    return listing
                raise AssertionError(arguments)

            with (mock.patch("bootstrap.partition_nodes", return_value={
                      1: "/dev/target1", 3: "/dev/target3",
                  }),
                  mock.patch("bootstrap.signatures", side_effect=lambda node: {
                      "UUID": "1111-2222" if node == "/dev/target1" else "aaaa-bbbb",
                  }),
                  mock.patch("bootstrap.capture", side_effect=capture),
                  mock.patch("bootstrap._verify_selector_files"),
                  mock.patch("bootstrap._efi_load_option", side_effect=lambda entry, _tx: options[entry]),
                  mock.patch("bootstrap._ensure_selector_entry") as ensure,
                  mock.patch("bootstrap._write_install_records")):
                result = bootstrap._ensure_final_selector_entry(
                    self.approved, "/dev/target", mock.Mock(), saved, self.table,
                )
                self.assertEqual(result, ("000C", self.final["sha256"]))
                ensure.assert_not_called()

                changed_final = {**self.final, "sha256": "e" * 64}
                options["000C"] = changed_final
                with self.assertRaisesRegex(ValueError, "final selector changed after it was recorded"):
                    bootstrap._ensure_final_selector_entry(
                        self.approved, "/dev/target", mock.Mock(), saved, self.table,
                    )

    def test_renumbered_previous_entry_preserves_mirrored_identity_before_proof_schedule(self):
        saved = self.install_data()
        saved["handoff_probe"] = {
            "target": "temporary", "status": "passed", "entry": "000B",
            "load_option_sha256": self.helper["sha256"],
        }
        options = {"000D": self.original, "000B": self.helper}
        listing = f"Boot000D* Repart {TX}\nBoot000B* Repart {TX}"
        records = []
        journal = mock.Mock()

        def persist(_plan, _journal, install_data):
            records.append(json.loads(bootstrap.json_bytes(install_data)))

        with tempfile.TemporaryDirectory() as temporary:
            def capture(*arguments):
                if arguments[0] == "lsblk":
                    return temporary
                if arguments == ("efibootmgr", "--verbose"):
                    return listing
                raise AssertionError(arguments)

            with (mock.patch("bootstrap.partition_nodes", return_value={
                      1: "/dev/target1", 3: "/dev/target3",
                  }),
                  mock.patch("bootstrap.signatures", side_effect=lambda node: {
                      "UUID": "1111-2222" if node == "/dev/target1" else "aaaa-bbbb",
                  }),
                  mock.patch("bootstrap.capture", side_effect=capture),
                  mock.patch("bootstrap._verify_selector_files"),
                  mock.patch("bootstrap._efi_load_option", side_effect=lambda entry, _tx: options[entry]),
                  mock.patch("bootstrap._ensure_selector_entry", return_value="000C") as ensure,
                  mock.patch("bootstrap._verify_selector_entry", return_value=self.final["sha256"]),
                  mock.patch("bootstrap._write_install_records", side_effect=persist)):
                final_entry, final_hash = bootstrap._ensure_final_selector_entry(
                    self.approved, Path("/dev/target"), journal, saved, self.table,
                )

        self.assertEqual((final_entry, final_hash), ("000C", self.final["sha256"]))
        self.assertEqual(saved["entry"], "000A")
        self.assertEqual(saved["handoff_previous_entry"], "000D")
        self.assertEqual(saved["handoff_previous_entry_load_option_sha256"], self.original["sha256"])
        self.assertEqual(saved["handoff_final_entry"], "000C")
        ensure.assert_called_once_with(
            self.approved, Path("/dev/target"), 1, ORIGINAL_UUID, self.table,
            other_entries=("000D", "000B"),
        )
        self.assertEqual(records[0]["entry"], "000A")
        self.assertEqual(records[0]["handoff_previous_entry"], "000D")

        with (mock.patch("bootstrap._write_install_records", side_effect=persist),
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"]),
              mock.patch("bootstrap._efi_boot_state",
                         side_effect=[("000b", None), ("000b", None), ("000b", "000c")])):
            bootstrap._schedule_handoff_probe(
                self.approved, journal, saved, target="original", entry=final_entry,
                fallback_order=saved["handoff_entry"],
            )

        self.assertEqual(saved["entry"], "000A")
        self.assertEqual(saved["handoff_previous_entry"], "000D")
        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        self.assertEqual(saved["handoff_probe"]["entry"], "000C")
        self.assertEqual(saved["handoff_probe"]["fallback_order"], "000B")
        self.assertEqual(saved["handoff_probe"]["attempts"], 1)
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "000B"), ("--bootnext", "BootNext", "000C"),
        ])
        self.assertEqual([record["handoff_probe"]["status"] for record in records], [
            "passed", "pending", "scheduled",
        ])
        self.assertEqual(records[1]["handoff_probe"]["attempts"], 0)
        self.assertEqual(records[2]["handoff_probe"]["attempts"], 1)

    def test_proves_final_selector_when_firmware_boots_the_reconstructed_esp(self):
        saved = self.install_data()
        saved["handoff_final_entry"] = "000C"
        saved["handoff_final_entry_load_option_sha256"] = self.final["sha256"]
        with (mock.patch("bootstrap._efi_boot_state", return_value=("000c", None)),
              mock.patch("bootstrap._require_booted_selector", return_value=self.final["sha256"]) as verify):
            result = bootstrap._require_original_or_proven_helper(
                self.approved, "/dev/target", self.table, saved,
            )

        self.assertEqual(result, ("original", self.final["sha256"]))
        verify.assert_called_once_with(
            self.approved, "000C", "/dev/target", self.table, 1, ORIGINAL_UUID,
            self.final["sha256"], fallback_entry="000B",
        )

    def test_helper_boot_replay_accepts_pending_final_proof_before_rescheduling(self):
        saved = self.install_data()
        saved["handoff_final_entry"] = "000C"
        saved["handoff_final_entry_load_option_sha256"] = self.final["sha256"]
        saved["handoff_probe"] = {"target": "original", "status": "pending", "entry": "000C",
                                  "fallback_order": "000B"}
        with (mock.patch("bootstrap._efi_boot_state", return_value=("000b", None)),
              mock.patch("bootstrap._require_booted_selector", return_value=self.helper["sha256"]) as verify):
            result = bootstrap._require_original_or_proven_helper(
                self.approved, "/dev/target", self.table, saved,
            )

        self.assertEqual(result, ("temporary", self.helper["sha256"]))
        verify.assert_called_once_with(
            self.approved, "000B", "/dev/target", self.table, 3, HELPER_UUID,
            self.helper["sha256"], fallback_entry="000B", expected_boot_next=None,
        )

    def test_helper_replay_reproves_durably_passed_final_esp_before_reclamation(self):
        saved = self.install_data()
        proof = {
            "target": "original", "status": "passed", "entry": "000C",
            "load_option_sha256": self.final["sha256"],
            "previous_entry": None, "previous_fallback_order": None,
        }
        saved.update({
            "handoff_stage": "original-ready",
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": self.final["sha256"],
            "handoff_previous_entry": None,
            "handoff_previous_entry_load_option_sha256": None,
            "handoff_probe": proof.copy(),
            "handoff_proofs": {"original": proof.copy()},
        })
        boot_states = [
            ("000b", None), ("000b", None), ("000b", None),
            ("000b", None), ("000b", None), ("000b", "000c"),
        ]
        records = []
        with (mock.patch("bootstrap._efi_boot_state", side_effect=boot_states),
              mock.patch("bootstrap._verify_selector_entry",
                         side_effect=[self.final["sha256"], self.helper["sha256"]]) as verify,
              mock.patch("bootstrap._write_install_records",
                         side_effect=lambda _plan, _journal, record: records.append(
                             json.loads(bootstrap.json_bytes(record)))),
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"])):
            path, helper_hash = bootstrap._require_original_or_proven_helper(
                self.approved, "/dev/target", self.table, saved,
            )
            bootstrap._schedule_handoff_probe(
                self.approved, mock.Mock(), saved, target="original", entry="000C",
                fallback_order="000B",
            )

        self.assertEqual((path, helper_hash), ("temporary", self.helper["sha256"]))
        self.assertEqual(verify.call_args_list, [
            mock.call(self.approved, "000C", "/dev/target", self.table, 1,
                      ORIGINAL_UUID, self.final["sha256"]),
            mock.call(self.approved, "000B", "/dev/target", self.table, 3,
                      HELPER_UUID, self.helper["sha256"]),
        ])
        self.assertEqual(saved["handoff_probe"], {
            "target": "original", "status": "scheduled", "entry": "000C",
            "fallback_order": "000B", "attempts": 1,
        })
        self.assertEqual(saved["handoff_proofs"]["original"], proof)
        self.assertEqual([record["handoff_probe"]["status"] for record in records], [
            "pending", "scheduled",
        ])
        self.assertEqual([record["handoff_probe"]["attempts"] for record in records], [0, 1])
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "000B"),
            ("--bootnext", "BootNext", "000C"),
        ])

    def test_handoff_probe_refuses_non_string_optional_entry_before_state_changes(self):
        saved = self.install_data()
        saved["handoff_previous_entry"] = 9

        with (mock.patch("bootstrap._efi_boot_state") as boot_state,
              mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable):
            with self.assertRaisesRegex(ValueError, "handoff_previous_entry: expected a string or null"):
                bootstrap._schedule_handoff_probe(
                    self.approved, mock.Mock(), saved, target="original", entry="000C",
                    fallback_order="000B",
                )

        boot_state.assert_not_called()
        persist.assert_not_called()
        set_variable.assert_not_called()

    def test_verified_original_entry_is_a_fallback_when_previous_entry_is_null(self):
        saved = self.install_data()
        saved.update({
            "handoff_previous_entry": None,
            "handoff_previous_entry_load_option_sha256": None,
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": self.final["sha256"],
            "handoff_probe": {
                "target": "temporary", "status": "passed", "entry": "000B",
                "load_option_sha256": self.helper["sha256"],
            },
        })
        journal = mock.Mock()
        records = []
        boot_states = [("000a", None), ("000a", None), ("000a", None), ("000a", "000c")]

        with (mock.patch("bootstrap._efi_boot_state", side_effect=boot_states),
              mock.patch("bootstrap._verify_selector_entry",
                         side_effect=[self.original["sha256"], self.helper["sha256"]]) as verify,
              mock.patch("bootstrap._write_install_records",
                         side_effect=lambda _plan, _journal, record: records.append(
                             json.loads(bootstrap.json_bytes(record)))),
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"])):
            path, helper_hash = bootstrap._require_original_or_proven_helper(
                self.approved, "/dev/target", self.table, saved,
            )
            self.assertEqual((path, helper_hash), ("temporary", self.helper["sha256"]))
            bootstrap._schedule_handoff_probe(
                self.approved, journal, saved, target="original", entry="000C",
                fallback_order="000B",
            )

        self.assertEqual(verify.call_args_list, [
            mock.call(self.approved, "000a", "/dev/target", self.approved["before"],
                      1, ORIGINAL_UUID, self.original["sha256"]),
            mock.call(self.approved, "000B", "/dev/target", self.table,
                      3, HELPER_UUID, self.helper["sha256"]),
        ])
        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        self.assertEqual(saved["handoff_probe"]["attempts"], 1)
        self.assertEqual([record["handoff_probe"]["status"] for record in records], [
            "pending", "scheduled",
        ])
        self.assertEqual([record["handoff_probe"]["attempts"] for record in records], [0, 1])
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "000B"),
            ("--bootnext", "BootNext", "000C"),
        ])

    def test_durable_final_proof_replay_refuses_unexpected_firmware_state(self):
        for current, boot_next in (("000F", None), ("000B", "000F"), ("000B", "000C")):
            saved = self.install_data()
            proof = {
                "target": "original", "status": "passed", "entry": "000C",
                "load_option_sha256": self.final["sha256"],
            }
            saved.update({
                "handoff_final_entry": "000C",
                "handoff_final_entry_load_option_sha256": self.final["sha256"],
                "handoff_probe": proof.copy(),
                "handoff_proofs": {"original": proof.copy()},
            })
            with self.subTest(current=current, boot_next=boot_next), \
                    mock.patch("bootstrap._efi_boot_state", return_value=(current.lower(), boot_next)):
                with self.assertRaisesRegex(ValueError, "active helper with BootNext absent"):
                    bootstrap._schedule_handoff_probe(
                        self.approved, mock.Mock(), saved, target="original", entry="000C",
                        fallback_order="000B",
                    )
            self.assertEqual(saved["handoff_probe"], proof)

    def test_consumed_original_bootnext_retries_once_from_verified_helper(self):
        saved = self.install_data()
        saved.update({
            "handoff_previous_entry": "000A",
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": self.final["sha256"],
            "handoff_probe": {
                "target": "original", "status": "scheduled", "entry": "000C",
                "fallback_order": "000B",
            },
        })
        records = []

        def set_variable(command, label, value):
            if label == "BootNext":
                self.assertEqual(records[-1]["handoff_probe"]["attempts"], 2)

        with (mock.patch("bootstrap._write_install_records",
                         side_effect=lambda _plan, _journal, record: records.append(
                             json.loads(bootstrap.json_bytes(record)))),
              mock.patch("bootstrap.set_efi_variable", side_effect=set_variable) as set_variable_mock,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"]),
              mock.patch("bootstrap._efi_boot_state",
                         side_effect=[("000b", None), ("000b", None), ("000b", "000c")] )):
            bootstrap._schedule_handoff_probe(
                self.approved, mock.Mock(), saved, target="original", entry="000C",
                fallback_order="000B",
            )

        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        self.assertEqual(saved["handoff_probe"]["attempts"], 2)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["handoff_probe"]["status"], "scheduled")
        self.assertEqual(records[0]["handoff_probe"]["attempts"], 2)
        self.assertEqual([call.args for call in set_variable_mock.call_args_list], [
            ("--bootorder", "BootOrder", "000B"), ("--bootnext", "BootNext", "000C"),
        ])

    def test_consumed_original_bootnext_holds_after_bounded_retry(self):
        saved = self.install_data()
        saved.update({
            "handoff_previous_entry": "000A",
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": self.final["sha256"],
            "handoff_probe": {
                "target": "original", "status": "scheduled", "entry": "000C",
                "fallback_order": "000B", "attempts": 2,
            },
        })
        with (mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"]),
              mock.patch("bootstrap._efi_boot_state", side_effect=[("000b", None), ("000b", None)])):
            with self.assertRaisesRegex(ValueError, "failed BootCurrent proof after 2 attempts"):
                bootstrap._schedule_handoff_probe(
                    self.approved, mock.Mock(), saved, target="original", entry="000C",
                    fallback_order="000B",
                )

        persist.assert_not_called()
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "000B"),
        ])
        self.assertEqual(saved["handoff_probe"]["attempts"], 2)

    def test_original_bootnext_retry_refuses_unapproved_bootcurrent(self):
        saved = self.install_data()
        saved.update({
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": self.final["sha256"],
            "handoff_probe": {
                "target": "original", "status": "scheduled", "entry": "000C",
                "fallback_order": "000B", "attempts": 1,
            },
        })
        with (mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"]),
              mock.patch("bootstrap._efi_boot_state", side_effect=[("000f", None), ("000f", None)])):
            with self.assertRaisesRegex(ValueError, "not an approved recovery fallback"):
                bootstrap._schedule_handoff_probe(
                    self.approved, mock.Mock(), saved, target="original", entry="000C",
                    fallback_order="000B",
                )

        persist.assert_not_called()
        set_variable.assert_not_called()

    def test_helper_replay_with_consumed_bootnext_rearms_without_gpt_write(self):
        saved = self.install_data()
        saved["handoff_stage"] = "original-ready"
        saved["handoff_final_entry"] = "000C"
        saved["handoff_final_entry_load_option_sha256"] = self.final["sha256"]
        saved["handoff_probe"] = {"target": "original", "status": "scheduled", "entry": "000C",
                                  "fallback_order": "000B"}
        journal = mock.Mock()
        disk = Path("/dev/target")
        during = _handoff_during_table(self.approved)
        with (mock.patch("bootstrap._install_records", return_value=saved),
              mock.patch("bootstrap.geometry", return_value=during),
              mock.patch("bootstrap._ensure_final_selector_entry",
                         return_value=("000C", self.final["sha256"])),
              mock.patch("bootstrap._efi_boot_state", return_value=("000b", "000c")) as boot_state,
              mock.patch("bootstrap._verify_selector_entry", return_value=self.helper["sha256"]) as verify,
              mock.patch("bootstrap._schedule_handoff_probe") as schedule,
              mock.patch("bootstrap._persist_handoff_proof") as prove,
              mock.patch("partition_table.write_partition_table") as write_gpt):
            self.assertEqual(bootstrap.install_temporary_esp(
                self.approved, disk, journal, verified_archives={},
            ), "reboot")
            verify.assert_called_once_with(self.approved, "000B", disk, during,
                                           3, HELPER_UUID, self.helper["sha256"])
            schedule.assert_called_once_with(self.approved, journal, saved, target="original",
                                             entry="000C", fallback_order="000B")
            boot_state.return_value = ("000b", None)
            self.assertEqual(bootstrap.install_temporary_esp(
                self.approved, disk, journal, verified_archives={},
            ), "reboot")
            boot_state.return_value = ("000b", "000f")
            with self.assertRaisesRegex(ValueError, "unrelated EFI BootNext"):
                bootstrap.install_temporary_esp(self.approved, disk, journal, verified_archives={})
        self.assertEqual(schedule.call_count, 2)
        prove.assert_not_called()
        write_gpt.assert_not_called()


class EFIEntryReconciliationTest(unittest.TestCase):
    def test_reconcile_keeps_shared_record_stable_until_temporary_stage(self):
        approved = plan(handoff=True)
        original_option = bootstrap.parse_efi_load_option(load_option())
        helper_option = bootstrap.parse_efi_load_option(
            load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID),
        )
        options = {"000C": original_option, "000D": helper_option}
        listing = f"Boot000C* Repart {TX}\nBoot000D* Repart {TX}"
        install_data = {
            "entry": "000A",
            "entry_load_option_sha256": original_option["sha256"],
            "handoff_entry": "000B",
            "handoff_entry_load_option_sha256": helper_option["sha256"],
            "handoff_stage": "original",
        }

        with (mock.patch("bootstrap.capture", return_value=listing),
              mock.patch("bootstrap._efi_load_option", side_effect=lambda entry, _tx: options[entry]),
              mock.patch("bootstrap._efi_boot_state", return_value=("000c", None)),
              mock.patch("bootstrap._write_install_records") as persist):
            original_entry, helper_entry = bootstrap._reconcile_original_selector_entry(
                approved, Path("/dev/target"), mock.Mock(), install_data,
                table(), table(with_helper=True),
            )

        self.assertEqual((original_entry, helper_entry), ("000C", "000D"))
        self.assertEqual(install_data["entry"], "000A")
        self.assertEqual(install_data["entry_load_option_sha256"], original_option["sha256"])
        self.assertEqual(install_data["handoff_previous_entry"], "000C")
        self.assertEqual(install_data["handoff_previous_entry_load_option_sha256"], original_option["sha256"])
        self.assertEqual(install_data["handoff_entry"], "000D")
        self.assertEqual(install_data["handoff_entry_load_option_sha256"], helper_option["sha256"])
        persist.assert_not_called()

        install_data["handoff_stage"] = "temporary"
        with tempfile.TemporaryDirectory() as temporary:
            directories = [Path(temporary) / "original", Path(temporary) / "helper"]
            for directory in directories:
                directory.mkdir()

            @contextlib.contextmanager
            def selector_directories(*_args):
                yield directories

            with mock.patch("bootstrap._selector_directories", side_effect=selector_directories):
                bootstrap._write_install_records(approved, mock.Mock(), install_data)

            written = [json.loads((directory / "install.json").read_bytes())
                       for directory in directories]

        self.assertEqual([record["entry"] for record in written], ["000A", "000A"])
        self.assertEqual([record["handoff_previous_entry"] for record in written], ["000C", "000C"])
        self.assertEqual([record["handoff_entry"] for record in written], ["000D", "000D"])
        self.assertEqual([record["handoff_stage"] for record in written], ["temporary", "temporary"])


class ProductionEFIGeometryTest(unittest.TestCase):
    def test_planner_reads_live_efi_boot_options_without_directory_override(self):
        option = load_option()
        variable = mock.Mock()
        variable.name = f"Boot0001-{bootstrap.EFI_GLOBAL_GUID}"
        variable.read_bytes.return_value = option
        with mock.patch.object(Path, "glob", autospec=True, return_value=[variable]) as glob:
            self.assertEqual(efi_boot_options(), {"0001": option})
        glob.assert_called_once_with(Path("/sys/firmware/efi/efivars"), f"Boot????-{bootstrap.EFI_GLOBAL_GUID}")

    def test_short_hd_file_end_path_allows_changed_start_and_size(self):
        before = table()
        after = final_esp_table()
        option = load_option()

        qualify_production_efi_geometry("0001", {"0001": option}, before, after, 1)

    def test_inactive_full_path_in_boot_order_does_not_check_geometry(self):
        inactive = load_option(attributes=0, prefix=b"\x01\x01\x04\x00")
        qualify_production_efi_geometry("0001,0002", {"0001": load_option(), "0002": inactive},
                                        table(), final_esp_table(), 1)

    def test_full_path_to_reconstructed_esp_is_refused(self):
        before = table()
        after = final_esp_table()
        option = load_option(prefix=b"\x01\x01\x04\x00")

        with self.assertRaisesRegex(ValueError, "uses a full device path"):
            qualify_production_efi_geometry("0001", {"0001": option}, before, after, 1)

    def test_changed_loadoption_partition_number_or_guid_is_refused(self):
        before = table()
        changed_number_option = load_option(partition=2)
        with self.assertRaisesRegex(ValueError, "refers to an ESP whose partition number or GUID changes"):
            qualify_production_efi_geometry(
                "0001", {"0001": changed_number_option}, before, final_esp_table(), 1,
            )

        changed_guid = final_esp_table()
        changed_guid["partitions"][0]["uuid"] = "99999999-8888-7777-6666-555555555555"
        with self.assertRaisesRegex(ValueError, "production ESP partition number and GPT GUID must remain stable"):
            qualify_production_efi_geometry("0001", {"0001": load_option()}, before, changed_guid, 1)

        changed_number = final_esp_table()
        changed_number["partitions"][0]["number"] = 2
        with self.assertRaisesRegex(ValueError, "retain its selected partition number"):
            qualify_production_efi_geometry("0001", {"0001": load_option()}, before, changed_number, 1)


class EFIHandoffProofTest(unittest.TestCase):
    def test_bootcurrent_must_be_the_requested_entry_and_bootnext_consumed(self):
        with (mock.patch("bootstrap._efi_boot_state", return_value=("0008", None)),
              mock.patch("bootstrap._verify_selector_entry") as verify):
            with self.assertRaisesRegex(ValueError, "BootCurrent=0008, expected Boot0009"):
                bootstrap._require_booted_selector(plan(), "0009", "/dev/target", table(),
                                                   1, ORIGINAL_UUID, None, fallback_entry="0008")
        verify.assert_not_called()

        with mock.patch("bootstrap._efi_boot_state", return_value=("0009", "0009")):
            with self.assertRaisesRegex(ValueError, "BootNext=0009"):
                bootstrap._require_booted_selector(plan(), "0009", "/dev/target", table(),
                                                   1, ORIGINAL_UUID, None)

    def test_pending_probe_returning_to_fallback_is_held_without_retry(self):
        saved = {"entry": "0008", "handoff_entry": "0009", "handoff_probe": {
            "target": "temporary", "status": "pending", "entry": "0009",
        }}
        with mock.patch("bootstrap._efi_boot_state", return_value=("0008", None)):
            with self.assertRaisesRegex(ValueError, "UEFI handoff proof failed"):
                bootstrap._require_proven_temporary_path(plan(handoff=True), "/dev/target",
                                                        table(with_helper=True), saved)

    def test_replay_accepts_null_optional_previous_entry_in_probe(self):
        original_hash = bootstrap.parse_efi_load_option(load_option())["sha256"]
        helper_hash = bootstrap.parse_efi_load_option(
            load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID),
        )["sha256"]
        final_hash = "f" * 64
        saved = {
            "entry": "000A",
            "entry_load_option_sha256": original_hash,
            "handoff_previous_entry": None,
            "handoff_previous_entry_load_option_sha256": None,
            "handoff_entry": "000B",
            "handoff_entry_load_option_sha256": helper_hash,
            "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": final_hash,
            "handoff_probe": {
                "target": "original", "status": "pending", "entry": "000C",
                "fallback_order": "000B", "previous_entry": None,
                "previous_fallback_order": None,
            },
        }

        for current in ("000a", "000b"):
            with self.subTest(current=current), \
                    mock.patch("bootstrap._efi_boot_state", return_value=(current, None)), \
                    mock.patch("bootstrap._verify_selector_entry",
                               side_effect=[original_hash, helper_hash]), \
                    mock.patch("bootstrap._require_booted_selector", return_value=helper_hash):
                self.assertEqual(
                    bootstrap._require_original_or_proven_helper(
                        plan(handoff=True), "/dev/target", table(with_helper=True), saved,
                    ),
                    ("temporary", helper_hash),
                )

    def test_durable_helper_proof_allows_safe_replay_after_original_fallback(self):
        observed = plan(handoff=True)
        helper_raw = load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID)
        helper_hash = bootstrap.parse_efi_load_option(helper_raw)["sha256"]
        original_raw = load_option()
        original_hash = bootstrap.parse_efi_load_option(original_raw)["sha256"]
        saved = {"entry": "0008", "handoff_entry": "0009",
                 "handoff_entry_load_option_sha256": helper_hash,
                 "entry_load_option_sha256": original_hash,
                 "handoff_proofs": {"temporary": {"target": "temporary", "status": "passed",
                                                     "entry": "0009", "load_option_sha256": helper_hash}}}
        with (mock.patch("bootstrap._efi_boot_state", return_value=("0008", None)),
              mock.patch("bootstrap._efi_boot_order", return_value=["0008"]),
              mock.patch("bootstrap._verify_selector_entry", side_effect=[helper_hash, original_hash])):
            path, load_hash = bootstrap._require_proven_temporary_path(
                observed, "/dev/target", table(with_helper=True), saved,
            )
        self.assertEqual((path, load_hash), ("original", helper_hash))

    def test_helper_first_bootorder_return_to_original_is_held(self):
        observed = plan(handoff=True)
        helper_hash = bootstrap.parse_efi_load_option(
            load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID),
        )["sha256"]
        saved = {"entry": "0008", "handoff_entry": "0009",
                 "handoff_entry_load_option_sha256": helper_hash,
                 "handoff_proofs": {"temporary": {"status": "passed", "entry": "0009",
                                                     "load_option_sha256": helper_hash}}}
        with (mock.patch("bootstrap._efi_boot_state", return_value=("0008", None)),
              mock.patch("bootstrap._efi_boot_order", return_value=["0009"]),
              mock.patch("bootstrap._verify_selector_entry") as verify):
            with self.assertRaisesRegex(ValueError, "firmware returned to Boot0008"):
                bootstrap._require_proven_temporary_path(
                    observed, "/dev/target", table(with_helper=True), saved,
                )
        verify.assert_not_called()

    def test_replay_from_original_fallback_arms_helper_once_after_file_verification(self):
        observed = plan(handoff=True)
        observed["before"]["id"] = "disk-guid"
        helper_hash = "a" * 64
        original_hash = "f" * 64
        helper_proof = {"target": "temporary", "status": "passed", "entry": "0009",
                        "load_option_sha256": helper_hash}
        saved = {"entry": "0008", "entry_load_option_sha256": original_hash,
                 "handoff_entry": "0009", "handoff_entry_load_option_sha256": helper_hash,
                 "handoff_stage": "temporary", "handoff_probe": helper_proof,
                 "handoff_proofs": {"temporary": helper_proof}}
        with (mock.patch("bootstrap.efi_installation", return_value=saved),
              mock.patch("bootstrap.geometry", return_value=_handoff_during_table(observed)),
              mock.patch("bootstrap._efi_boot_state", return_value=("0008", None)),
              mock.patch("bootstrap._efi_boot_order", return_value=["0008"]),
              mock.patch("bootstrap._verify_selector_entry", side_effect=[helper_hash, original_hash]),
              mock.patch("bootstrap._persist_handoff_proof"),
              mock.patch("bootstrap.set_efi_variable") as set_variable):
            bootstrap.keep_recovery_first(observed, "/dev/target", mock.Mock())
        set_variable.assert_called_once_with("--bootorder", "BootOrder", "0009")

    def test_pending_probe_replays_bootnext_after_interrupted_schedule(self):
        saved = {"entry": "0008", "handoff_entry": "0009", "handoff_probe": {
            "target": "temporary", "status": "pending", "entry": "0009",
            "fallback_order": "0008",
        }}
        journal = mock.Mock()
        with (mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["0008"]),
              mock.patch("bootstrap._efi_boot_state",
                         side_effect=[("0008", None), ("0008", None), ("0008", "0009")])):
            bootstrap._schedule_handoff_probe(plan(handoff=True), journal, saved,
                                              target="temporary", entry="0009", fallback_order="0008")
        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        persist.assert_called_once()
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "0008"), ("--bootnext", "BootNext", "0009"),
        ])

    def test_scheduled_probe_with_bootnext_is_left_armed(self):
        saved = {"entry": "0008", "handoff_entry": "0009", "handoff_probe": {
            "target": "temporary", "status": "scheduled", "entry": "0009",
            "fallback_order": "0008",
        }}
        with (mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["0008"]),
              mock.patch("bootstrap._efi_boot_state", return_value=("0008", "0009"))):
            bootstrap._schedule_handoff_probe(plan(handoff=True), mock.Mock(), saved,
                                              target="temporary", entry="0009", fallback_order="0008")

        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        persist.assert_not_called()
        set_variable.assert_called_once_with("--bootorder", "BootOrder", "0008")

    def test_scheduled_probe_with_consumed_bootnext_holds_with_actionable_error(self):
        saved = {"entry": "0008", "handoff_entry": "0009", "handoff_probe": {
            "target": "temporary", "status": "scheduled", "entry": "0009",
            "fallback_order": "0008",
        }}
        with (mock.patch("bootstrap._write_install_records") as persist,
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["0008"]),
              mock.patch("bootstrap._efi_boot_state", return_value=("0008", None))):
            with self.assertRaisesRegex(ValueError, "consumed without BootCurrent proof"):
                bootstrap._schedule_handoff_probe(
                    plan(handoff=True), mock.Mock(), saved,
                    target="temporary", entry="0009", fallback_order="0008",
                )

        persist.assert_not_called()
        set_variable.assert_called_once_with("--bootorder", "BootOrder", "0008")

    def test_recovery_only_bootorder_requires_verified_current_selector(self):
        with tempfile.TemporaryDirectory() as temporary:
            selector_dir = Path(temporary)
            (selector_dir / "repart.efi").write_bytes(b"selector")
            (selector_dir / "slot0.env").write_bytes(b"slot0")
            (selector_dir / "slot1.env").write_bytes(b"slot1")
            saved = {"entry": "0008", "original": "0001", "order": "0001,0002",
                     "entry_load_option_sha256": "f" * 64,
                     "selector_sha256": digest(b"selector")}
            journal = mock.Mock()
            journal.latest.return_value = {"phase": "backed-up"}

            @contextlib.contextmanager
            def selector_directories(*_args):
                yield [selector_dir]

            with (mock.patch("bootstrap.efi_installation", return_value=saved),
                  mock.patch("bootstrap.selector_esp", return_value=("/dev/target", 1, "/dev/target1")),
                  mock.patch("bootstrap.geometry", return_value=table()),
                  mock.patch("bootstrap._reconcile_selector_entry", return_value=("0008", "f" * 64)),
                  mock.patch("bootstrap._require_booted_selector", return_value="f" * 64),
                  mock.patch("bootstrap._selector_directories", side_effect=selector_directories),
                  mock.patch("bootstrap.set_efi_variable") as set_variable):
                bootstrap.arm_recovery_only(plan(), "/dev/target", journal)
            set_variable.assert_called_once_with("--bootorder", "BootOrder", "0008")

    def test_recovery_only_bootorder_does_not_change_before_current_path_verification(self):
        saved = {"entry": "0008", "original": "0001", "order": "0001,0002",
                 "entry_load_option_sha256": "f" * 64}
        journal = mock.Mock()
        journal.latest.return_value = {"phase": "backed-up"}
        with (mock.patch("bootstrap.efi_installation", return_value=saved),
              mock.patch("bootstrap.selector_esp", return_value=("/dev/target", 1, "/dev/target1")),
              mock.patch("bootstrap.geometry", return_value=table()),
              mock.patch("bootstrap._reconcile_selector_entry", return_value=("0008", "f" * 64)),
              mock.patch("bootstrap._require_booted_selector", side_effect=ValueError("wrong BootCurrent")),
              mock.patch("bootstrap.set_efi_variable") as set_variable):
            with self.assertRaisesRegex(ValueError, "wrong BootCurrent"):
                bootstrap.arm_recovery_only(plan(), "/dev/target", journal)
        set_variable.assert_not_called()

    def test_current_helper_is_validated_as_a_complete_active_load_option(self):
        observed = plan(handoff=True)
        saved = {"entry": "0008", "handoff_entry": "0009",
                 "handoff_entry_load_option_sha256": "a" * 64}
        with (mock.patch("bootstrap._efi_boot_state", return_value=("0009", None)),
              mock.patch("bootstrap._verify_selector_entry", return_value="a" * 64) as verify):
            path, load_hash = bootstrap._require_proven_temporary_path(
                observed, "/dev/target", table(with_helper=True), saved,
            )
        self.assertEqual((path, load_hash), ("temporary", "a" * 64))
        verify.assert_called_once_with(observed, "0009", "/dev/target", table(with_helper=True),
                                       3, HELPER_UUID, "a" * 64)

    def test_finish_does_not_reclaim_temporary_path_before_original_proof(self):
        observed = plan(handoff=True)
        current = _handoff_during_table(observed)
        saved = {"entry": "0008", "handoff_entry": "0009", "handoff_stage": "original-ready",
                 "handoff_final_entry": "000C", "handoff_final_entry_load_option_sha256": "c" * 64,
                 "handoff_probe": {"target": "original", "status": "pending", "entry": "000C"}}
        journal = mock.Mock()
        with (mock.patch("bootstrap._install_records", return_value=saved),
              mock.patch("bootstrap.geometry", return_value=current),
              mock.patch("bootstrap._ensure_final_selector_entry", return_value=("000C", "c" * 64)),
              mock.patch("bootstrap._require_original_or_proven_helper",
                         side_effect=ValueError("UEFI handoff proof failed")),
              mock.patch("bootstrap.remove_efi_entry") as remove,
              mock.patch("bootstrap.apply_layout") as apply):
            with self.assertRaisesRegex(ValueError, "UEFI handoff proof failed"):
                bootstrap.finish_temporary_esp_handoff(observed, "/dev/target", journal)
        remove.assert_not_called()
        apply.assert_not_called()

    def test_helper_fallback_after_original_proof_retries_boot_before_reclamation(self):
        approved = plan(handoff=True)
        during = _handoff_during_table(approved)
        final_hash = digest(load_option(
            partition=1, start=12288, size=8192, part_uuid=ORIGINAL_UUID,
        ))
        helper_hash = digest(load_option(
            partition=3, start=8192, size=4096, part_uuid=HELPER_UUID,
        ))
        proof = {
            "target": "original", "status": "passed", "entry": "000C",
            "load_option_sha256": final_hash,
        }
        saved = {
            "entry": "000A", "entry_load_option_sha256": "a" * 64,
            "handoff_entry": "000B", "handoff_entry_load_option_sha256": helper_hash,
            "handoff_stage": "original-ready", "handoff_final_entry": "000C",
            "handoff_final_entry_load_option_sha256": final_hash,
            "handoff_probe": proof.copy(), "handoff_proofs": {"original": proof.copy()},
        }
        record_writes = []
        boot_states = [
            ("000b", None), ("000b", None), ("000b", None),
            ("000b", None), ("000b", None), ("000b", "000c"),
        ]
        with (mock.patch("bootstrap._install_records", return_value=saved),
              mock.patch("bootstrap.geometry", return_value=during),
              mock.patch("bootstrap._ensure_final_selector_entry",
                         return_value=("000C", final_hash)),
              mock.patch("bootstrap._efi_boot_state", side_effect=boot_states),
              mock.patch("bootstrap._verify_selector_entry",
                         side_effect=[final_hash, helper_hash]) as verify,
              mock.patch("bootstrap._write_install_records",
                         side_effect=lambda _plan, _journal, record: record_writes.append(
                             json.loads(bootstrap.json_bytes(record)))),
              mock.patch("bootstrap.set_efi_variable") as set_variable,
              mock.patch("bootstrap._efi_boot_order", return_value=["000b"]),
              mock.patch("bootstrap.apply_layout") as apply,
              mock.patch("bootstrap.remove_efi_entry") as remove):
            self.assertTrue(bootstrap.finish_temporary_esp_handoff(
                approved, "/dev/target", mock.Mock(),
            ))

        self.assertEqual(verify.call_args_list, [
            mock.call(approved, "000C", "/dev/target", during, 1,
                      ORIGINAL_UUID, final_hash),
            mock.call(approved, "000B", "/dev/target", during, 3,
                      HELPER_UUID, helper_hash),
        ])
        self.assertEqual(saved["handoff_probe"]["status"], "scheduled")
        self.assertEqual(saved["handoff_proofs"]["original"], proof)
        self.assertEqual([record["handoff_probe"]["status"] for record in record_writes], [
            "pending", "scheduled",
        ])
        self.assertEqual([call.args for call in set_variable.call_args_list], [
            ("--bootorder", "BootOrder", "000B"),
            ("--bootnext", "BootNext", "000C"),
        ])
        apply.assert_not_called()
        remove.assert_not_called()

    def test_original_proof_keeps_helper_entry_until_final_gpt_readback(self):
        observed = plan(handoff=True)
        observed["approved_gpt_states"] = ["approved-state"]
        during = _handoff_during_table(observed)
        proof = {"target": "original", "status": "passed", "entry": "000C",
                 "load_option_sha256": "f" * 64}
        saved = {"entry": "0008", "entry_load_option_sha256": "f" * 64,
                 "handoff_entry": "0009", "handoff_entry_load_option_sha256": "a" * 64,
                 "handoff_final_entry": "000C", "handoff_final_entry_load_option_sha256": "f" * 64,
                 "handoff_stage": "original-ready", "handoff_probe": proof,
                 "handoff_proofs": {"original": proof}, "selector_sha256": digest(b"selector")}
        journal = mock.Mock()
        journal.latest.return_value = {"manifest": "a" * 64, "layout": [0], "finished": []}
        events = []
        with tempfile.TemporaryDirectory() as temporary:
            selector_dir = Path(temporary) / bootstrap.EFI_DIRECTORY
            selector_dir.mkdir(parents=True)
            (selector_dir / "repart.efi").write_bytes(b"selector")
            (selector_dir / "slot0.env").write_bytes(b"slot0")
            (selector_dir / "slot1.env").write_bytes(b"slot1")
            options = "Boot0008* Repart " + TX + "\nBoot0009* Repart " + TX + "\nBoot000C* Repart " + TX

            def capture(*arguments):
                if arguments[0] == "lsblk":
                    return temporary
                if arguments == ("efibootmgr", "--verbose"):
                    return options
                raise AssertionError(arguments)

            def set_variable(*_args):
                events.append("bootorder")

            def apply(*_args, **_kwargs):
                events.append("layout")

            def remove(*_args, **_kwargs):
                events.append("remove-helper")

            with (mock.patch("bootstrap._install_records", return_value=saved),
                  mock.patch("bootstrap.geometry", side_effect=[during, observed["after"]]),
                  mock.patch("bootstrap._ensure_final_selector_entry",
                             return_value=("000C", "f" * 64)),
                  mock.patch("bootstrap._require_original_or_proven_helper",
                             return_value=("original", "f" * 64)),
                  mock.patch("bootstrap.partition_nodes", return_value={1: "/dev/original", 3: "/dev/helper"}),
                  mock.patch("bootstrap.signatures", return_value={"UUID": "1111-2222"}),
                  mock.patch("bootstrap.capture", side_effect=capture),
                  mock.patch("bootstrap._verify_selector_entry", return_value="a" * 64),
                  mock.patch("bootstrap._write_install_records"),
                  mock.patch("bootstrap.set_efi_variable", side_effect=set_variable),
                  mock.patch("bootstrap.remove_efi_entry", side_effect=remove),
                  mock.patch("bootstrap.apply_layout", side_effect=apply)):
                bootstrap.finish_temporary_esp_handoff(observed, "/dev/target", journal)
        self.assertEqual(events, ["bootorder", "layout", "bootorder", "remove-helper", "remove-helper"])

    def test_original_ready_replay_cleans_stale_helper_after_final_gpt_reclaim(self):
        approved = plan(handoff=True)
        final_table = table()
        final_table["partitions"][0].update(start=12288, size=8192)
        approved["after"] = final_table
        approved["approved_gpt_states"] = ["approved-state"]
        proof_hash = bootstrap.parse_efi_load_option(
            load_option(partition=1, start=12288, size=8192, part_uuid=ORIGINAL_UUID),
        )["sha256"]
        original = bootstrap.parse_efi_load_option(load_option())
        helper = bootstrap.parse_efi_load_option(
            load_option(partition=3, start=8192, size=4096, part_uuid=HELPER_UUID),
        )
        final = bootstrap.parse_efi_load_option(
            load_option(partition=1, start=12288, size=8192, part_uuid=ORIGINAL_UUID),
        )
        proof = {"target": "original", "status": "passed", "entry": "000C",
                 "load_option_sha256": proof_hash}
        # This durable record plus final GPT and stale helper option is the post-power-loss state.
        saved = {"entry": "0008", "entry_load_option_sha256": original["sha256"],
                 "handoff_entry": "0009", "handoff_entry_load_option_sha256": helper["sha256"],
                 "handoff_final_entry": "000C", "handoff_final_entry_load_option_sha256": proof_hash,
                 "handoff_previous_entry": "0008",
                 "handoff_previous_entry_load_option_sha256": original["sha256"],
                 "handoff_stage": "original-ready", "handoff_probe": proof.copy(),
                 "handoff_proofs": {"original": proof.copy()}, "selector_sha256": digest(b"selector")}
        options = {"0008": original, "0009": helper, "000C": final}
        journal = mock.Mock()
        journal.latest.return_value = {"manifest": "a" * 64, "layout": [0], "finished": []}
        events = []
        writes = []

        with tempfile.TemporaryDirectory() as temporary:
            def capture(*arguments):
                if arguments[0] == "lsblk":
                    return temporary
                if arguments == ("efibootmgr", "--verbose"):
                    return "\n".join(f"Boot{entry}* Repart {TX}" for entry in options)
                raise AssertionError(arguments)

            def remove(_transaction, entry):
                events.append(("remove", entry))
                del options[entry]

            with (mock.patch("bootstrap._install_records", return_value=saved),
                  mock.patch("bootstrap.geometry", return_value=final_table),
                  mock.patch("bootstrap.partition_nodes", return_value={1: "/dev/original"}),
                  mock.patch("bootstrap.signatures", return_value={"UUID": "1111-2222"}),
                  mock.patch("bootstrap.capture", side_effect=capture),
                  mock.patch("bootstrap._efi_load_option", side_effect=lambda entry, _tx: options[entry]),
                  mock.patch("bootstrap._selector_load_option", side_effect=lambda _plan, entry: options[entry]),
                  mock.patch("bootstrap._verify_selector_files") as verify_files,
                  mock.patch("bootstrap._write_install_records",
                             side_effect=lambda _plan, _journal, data: writes.append(
                                 json.loads(bootstrap.json_bytes(data)))),
                  mock.patch("bootstrap.set_efi_variable",
                             side_effect=lambda *args: events.append(("bootorder", args[-1]))),
                  mock.patch("bootstrap.apply_layout", side_effect=lambda *_args: events.append(("layout",))),
                  mock.patch("bootstrap.remove_efi_entry", side_effect=remove),
                  mock.patch("bootstrap._efi_boot_state", return_value=("000c", None))):
                saved["handoff_proofs"] = {}
                with self.assertRaisesRegex(ValueError,
                                            "reclaimed helper ESP.*durable original selector proof"):
                    bootstrap._ensure_final_selector_entry(
                        approved, "/dev/target", journal, saved, final_table,
                    )

                saved["handoff_proofs"] = {"original": proof.copy()}
                self.assertFalse(bootstrap.finish_temporary_esp_handoff(
                    approved, "/dev/target", journal,
                ))

        self.assertEqual(events[0][0], "bootorder")
        self.assertEqual(events[0][1].split(",")[0].lower(), "000c")
        self.assertEqual(events[1:], [
            ("layout",), ("bootorder", "000C"), ("remove", "0009"), ("remove", "0008"),
        ])
        self.assertEqual(list(options), ["000C"])
        self.assertEqual(saved["handoff_stage"], "final")
        self.assertIsNone(saved["handoff_entry"])
        self.assertEqual(writes[-1]["handoff_stage"], "final")
        self.assertEqual([call.args[0] for call in verify_files.call_args_list], [
            Path(temporary) / bootstrap.EFI_DIRECTORY,
            Path(temporary) / bootstrap.EFI_DIRECTORY,
            Path(temporary) / bootstrap.EFI_DIRECTORY,
        ])


class LocalImageInstallTest(unittest.TestCase):
    def test_local_source_uses_the_mounted_directory_and_verified_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            mountpoint = Path(temporary) / "media"
            source_images = mountpoint / "repart" / TX
            source_images.mkdir(parents=True)
            verified_images = Path(temporary) / "verified"
            verified_images.mkdir()
            (verified_images / "maintenance.efi").write_bytes(b"verified EFI image")
            options = mock.Mock(images=verified_images, image_uuid="B4D1-8A52")
            approved = {"transaction": TX, "boot": {"handoff": {}}}

            with (mock.patch("bootstrap.resolved_members", return_value=[]),
                  mock.patch("bootstrap.local_image_device", return_value="/dev/media1"),
                  mock.patch("bootstrap.capture", return_value=str(mountpoint))):
                with self.assertRaisesRegex(ValueError, "mount the approved FAT image storage"):
                    bootstrap.ensure_local_source(approved, options, uefi=True)
                bootstrap.ensure_local_source(approved, options, uefi=True, source_images=source_images)

    def test_install_separates_verified_activation_from_plan_bound_local_path(self):
        for mode, install_name in (("uefi", "install_uefi"), ("bios", "install_bios")):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                source_images = Path(temporary) / "media" / "repart" / TX
                source_images.mkdir(parents=True)
                activation_images = Path(temporary) / "activation"
                activation_images.mkdir()
                verified_images = Path(temporary) / "verified" / "private-generation"
                verified_images.mkdir(parents=True)
                names = ("maintenance.efi",) if mode == "uefi" else ("vmlinuz", "initramfs.img")
                files = {}
                activation_names = names + (("selector.efi",) if mode == "uefi" else ())
                for name in activation_names:
                    content = f"approved {mode} {name}".encode("ascii")
                    (activation_images / name).write_bytes(content)
                    files[name] = {"bytes": len(content), "sha256": digest(content)}
                    if name in names:
                        (verified_images / name).write_bytes(content)
                        (source_images / name).write_bytes(content)
                (verified_images / "activation.json").write_text(json.dumps({"files": files}),
                                                                  encoding="ascii")
                approved_plan = {
                    "transaction": TX,
                    "target": "/dev/target",
                    "recovery": {"source": "local", "uuid": "B4D1-8A52"},
                    "boot": {"mode": mode},
                    "before": {},
                    "after": {},
                    "security": {"root_growth_guard": None},
                }

                scratch_override = "" if mode == "uefi" else temporary
                events = []

                @contextlib.contextmanager
                def verified_generation(directory, _plan, _approval, *, scratch):
                    self.assertEqual(directory, activation_images)
                    self.assertEqual(scratch, scratch_override or "/run")
                    events.append("verified_generation")
                    yield verified_images

                def check_udev_rules(root, *, plan):
                    self.assertIs(plan, approved_plan)
                    events.append(("udev_preflight", root))
                    return "f" * 64

                def check_local_path(*_args, **_kwargs):
                    events.append("local_path_check")

                argv = ["reparture", "install", "/plan.json", "--images", str(activation_images),
                        "--local-source-images", str(source_images), "--approve", "a" * 64]
                with contextlib.ExitStack() as patches:
                    patches.enter_context(mock.patch.object(sys, "argv", argv))
                    patches.enter_context(mock.patch.dict("bootstrap.os.environ", {"TMPDIR": scratch_override}))
                    patches.enter_context(mock.patch("bootstrap.load_plan", return_value=approved_plan))
                    patches.enter_context(mock.patch("bootstrap.verified_generation",
                                                     new=verified_generation))
                    patches.enter_context(mock.patch("bootstrap.os.geteuid", return_value=0))
                    patches.enter_context(mock.patch("bootstrap.disk_path", return_value="/dev/target"))
                    patches.enter_context(mock.patch("bootstrap.transaction_lock",
                                                     return_value=contextlib.nullcontext()))
                    patches.enter_context(mock.patch("bootstrap.Journal"))
                    patches.enter_context(mock.patch("bootstrap.require_geometry"))
                    patches.enter_context(mock.patch("bootstrap.require_root_disk", return_value="/dev/root"))
                    patches.enter_context(mock.patch("bootstrap.production_security"))
                    patches.enter_context(mock.patch("bootstrap.root_growth_guard", return_value=None))
                    patches.enter_context(mock.patch("bootstrap.partition_nodes", return_value={}))
                    patches.enter_context(mock.patch("bootstrap.ensure_local_source",
                                                     side_effect=check_local_path))
                    patches.enter_context(mock.patch(
                        "production.require_supported_udev_rules", side_effect=check_udev_rules))
                    patches.enter_context(mock.patch(
                        "bootstrap.claim_targets", side_effect=lambda *_args: events.append("claim")))
                    installer = patches.enter_context(mock.patch(
                        f"bootstrap.{install_name}",
                        side_effect=lambda *_args, **_kwargs: events.append("selector_install")))
                    self.assertEqual(bootstrap.main(), 0)

                options = installer.call_args.args[2]
                self.assertEqual(options.images, verified_images)
                self.assertEqual(options.image_uuid, "B4D1-8A52")
                self.assertEqual(installer.call_args.kwargs["source_images"], source_images)
                self.assertEqual(installer.call_args.kwargs["udev_rules_sha256"], "f" * 64)
                self.assertEqual(events, [
                    "verified_generation", "local_path_check", ("udev_preflight", Path("/")),
                    "claim", "selector_install",
                ])


class EFIInstallRecordTest(unittest.TestCase):
    def test_conflicting_mirrored_handoff_stages_are_rejected(self):
        approved = plan(handoff=True)
        first = {"transaction": TX, "plan": digest(bootstrap.json_bytes(approved)),
                 "handoff_stage": "temporary", "handoff_probe": {
                     "target": "temporary", "status": "passed", "entry": "0009",
                     "load_option_sha256": "a" * 64,
                 }}
        second = {**first, "handoff_probe": {
            "target": "temporary", "status": "pending", "entry": "0009",
            "fallback_order": "0008",
        }}
        with tempfile.TemporaryDirectory() as temporary:
            directories = [Path(temporary) / "original", Path(temporary) / "helper"]
            for directory, record in zip(directories, (first, second)):
                directory.mkdir()
                (directory / "install.json").write_bytes(bootstrap.json_bytes(record))

            @contextlib.contextmanager
            def selector_directories(*_args):
                yield directories

            with mock.patch("bootstrap._selector_directories", side_effect=selector_directories):
                with self.assertRaisesRegex(ValueError, "mirrored EFI installation records conflict"):
                    bootstrap._install_records(approved, mock.Mock())


class CandidateEFIEntryRestoreTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.variables = self.root / "efivars"
        self.variables.mkdir()
        self.disk = "/dev/test-target"
        self.approved = plan()
        self.vendor = b"\x07\x00\x00\x00approved vendor EFI LoadOption"
        self.other = b"\x07\x00\x00\x00second approved EFI option"
        self.recovery = load_option()
        self.approved["boot"].update(
            esp=1, order="0009,0002", original="0009", partition_uuid=ORIGINAL_UUID,
            entry_digests={"0009": digest(self.vendor), "0002": digest(self.other)},
        )
        self.saved = {
            "entry": "0008", "entry_load_option_sha256": digest(self.recovery),
            "order": "0009,0002", "original": "0009", "handoff_stage": "original",
        }
        self.journal = mock.Mock()
        self.manifest = "a" * 64
        self.listing = "\n".join(
            ["BootCurrent: 0008", "BootOrder: 0008,0002"]
            + [f"Boot{entry}* Existing option" for entry in (
                "0000", "0001", "0002", "0003", "0004", "0005", "0006", "0007",
                "0008", "0009",
            )]
        )

    def write_option(self, entry, data):
        path = self.variables / f"Boot{entry}-{bootstrap.EFI_GLOBAL_GUID}"
        path.write_bytes(data)
        return path

    def patches(self, stack, *, recovery_state=("0008,0002", "0008")):
        stack.enter_context(mock.patch("bootstrap.EFI_VARIABLES", self.variables))
        stack.enter_context(mock.patch("bootstrap.efi_installation", return_value=self.saved))
        self.require_recovery = stack.enter_context(mock.patch(
            "bootstrap._require_candidate_recovery_path", return_value=recovery_state,
        ))
        self.efi_order = stack.enter_context(
            mock.patch("bootstrap.efi_order", return_value=recovery_state),
        )
        stack.enter_context(mock.patch("bootstrap.capture", return_value=self.listing))
        self.write_records = stack.enter_context(mock.patch("bootstrap._write_install_records"))
        self.donor = stack.enter_context(mock.patch("bootstrap.Donor"))
        self.store = object()
        self.donor.return_value.open.return_value = contextlib.nullcontext(self.store)
        self.reader = stack.enter_context(mock.patch("bootstrap.read_sealed_efi_entry"))

    def test_missing_exact_option_is_restored_under_one_reserved_unused_number(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            self.reader.return_value = self.vendor
            resolved = bootstrap._candidate_efi_entry(
                self.approved, self.disk, self.journal, self.manifest,
            )

        self.assertEqual(resolved, "000A")
        self.assertEqual((self.variables / f"Boot000A-{bootstrap.EFI_GLOBAL_GUID}").read_bytes(), self.vendor)
        self.assertEqual(self.saved["production_entry_restore"], {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        })
        self.write_records.assert_called_once_with(self.approved, self.journal, self.saved)
        self.require_recovery.assert_called_once_with(self.approved, self.disk, self.saved)
        self.donor.return_value.open.assert_called_once_with(read_only=True)
        self.reader.assert_called_once_with(self.store, self.approved, self.manifest, "0009")

    def test_exact_reserved_copy_replays_without_consuming_another_number(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        self.write_option("000A", self.vendor)
        self.saved["production_entry_restore"] = {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        }
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            resolved = bootstrap._candidate_efi_entry(
                self.approved, self.disk, self.journal, self.manifest,
            )

        self.assertEqual(resolved, "000A")
        self.donor.return_value.open.assert_not_called()
        self.reader.assert_not_called()
        self.write_records.assert_not_called()
        self.require_recovery.assert_called_once_with(
            self.approved, self.disk, self.saved, allow_pending_entry=None,
        )
        self.assertEqual(len(list(self.variables.glob(f"Boot????-{bootstrap.EFI_GLOBAL_GUID}"))), 4)

    def test_explicit_candidate_retry_allows_only_its_reserved_bootnext(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        self.write_option("000A", self.vendor)
        self.saved["production_entry_restore"] = {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        }
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            resolved = bootstrap._candidate_efi_entry(
                self.approved, self.disk, self.journal, self.manifest,
                allow_pending_candidate=True,
            )

        self.assertEqual(resolved, "000A")
        self.require_recovery.assert_called_once_with(
            self.approved, self.disk, self.saved, allow_pending_entry="000A",
        )
        self.donor.return_value.open.assert_not_called()

    def test_competing_exact_firmware_identity_is_refused(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        self.write_option("000A", self.vendor)
        self.write_option("000B", self.vendor)
        self.saved["production_entry_restore"] = {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        }
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                bootstrap._candidate_efi_entry(
                    self.approved, self.disk, self.journal, self.manifest,
                )

        self.require_recovery.assert_not_called()
        self.donor.return_value.open.assert_not_called()
        self.write_records.assert_not_called()

    def test_stale_bootnext_cannot_be_overwritten_by_candidate_authorization(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        self.write_option("000A", self.vendor)
        self.saved["production_entry_restore"] = {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        }
        require_recovery = bootstrap._require_candidate_recovery_path
        self.journal.latest.return_value = {"phase": "restored", "manifest": self.manifest}
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            self.require_recovery.side_effect = require_recovery
            stack.enter_context(mock.patch("bootstrap.require_geometry"))
            stack.enter_context(mock.patch(
                "bootstrap._efi_boot_state", return_value=("0008", "000f"),
            ))
            set_variable = stack.enter_context(mock.patch("bootstrap.set_efi_variable"))
            with self.assertRaisesRegex(ValueError, "unexpected BootNext=000f"):
                bootstrap.authorize_candidate(self.approved, self.disk, self.journal)

        self.journal.persist.assert_not_called()
        set_variable.assert_not_called()

    def test_conflicting_reserved_number_fails_without_overwrite_or_new_id(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        conflicting = b"unexpected EFI variable content"
        target = self.write_option("000A", conflicting)
        self.saved["production_entry_restore"] = {
            "entry": "000A", "source": "0009", "sha256": digest(self.vendor),
            "manifest": self.manifest,
        }
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            self.reader.return_value = self.vendor
            with self.assertRaisesRegex(ValueError, "refusing to overwrite"):
                bootstrap._candidate_efi_entry(
                    self.approved, self.disk, self.journal, self.manifest,
                )

        self.assertEqual(target.read_bytes(), conflicting)
        self.donor.return_value.open.assert_not_called()
        self.reader.assert_not_called()

    def test_invalid_sealed_option_fails_before_reserving_or_writing(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            self.reader.return_value = b"wrong sealed bytes"
            with self.assertRaisesRegex(ValueError, "approved plan identity"):
                bootstrap._candidate_efi_entry(
                    self.approved, self.disk, self.journal, self.manifest,
                )

        self.write_records.assert_not_called()
        self.assertEqual(len(list(self.variables.glob(f"Boot????-{bootstrap.EFI_GLOBAL_GUID}"))), 3)

    def test_recovery_proof_failure_prevents_donor_read_and_reservation(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            stack.enter_context(mock.patch(
                "bootstrap._require_candidate_recovery_path",
                side_effect=ValueError("recovery path is not proven"),
            ))
            self.reader.return_value = self.vendor
            with self.assertRaisesRegex(ValueError, "not proven"):
                bootstrap._candidate_efi_entry(
                    self.approved, self.disk, self.journal, self.manifest,
                )

        self.donor.return_value.open.assert_not_called()
        self.write_records.assert_not_called()
        self.assertEqual(len(list(self.variables.glob(f"Boot????-{bootstrap.EFI_GLOBAL_GUID}"))), 3)

    def test_ordinary_exact_binder_path_keeps_existing_behavior(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", self.vendor)
        self.write_option("0002", self.other)
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            resolved = bootstrap._candidate_efi_entry(
                self.approved, self.disk, self.journal, self.manifest,
            )

        self.assertEqual(resolved, "0009")
        self.donor.return_value.open.assert_not_called()
        self.reader.assert_not_called()
        self.write_records.assert_not_called()
        self.require_recovery.assert_not_called()
        self.assertFalse((self.variables / f"Boot000A-{bootstrap.EFI_GLOBAL_GUID}").exists())

    def test_recovery_path_must_be_first_in_bootorder(self):
        with (mock.patch("bootstrap.efi_order", return_value=("0002,0008", "0008")),
              mock.patch("bootstrap._efi_boot_state", return_value=("0008", None))):
            with self.assertRaisesRegex(ValueError, "recovery first in BootOrder"):
                bootstrap._require_candidate_recovery_path(
                    self.approved, self.disk, self.saved,
                )

    def test_pending_boot_change_immediately_before_write_stops_after_reservation(self):
        self.write_option("0008", self.recovery)
        self.write_option("0009", b"firmware-replaced vendor option")
        self.write_option("0002", self.other)
        with contextlib.ExitStack() as stack:
            self.patches(stack)
            self.reader.return_value = self.vendor
            self.efi_order.side_effect = [
                ("0008,0002", "0008"),
                ValueError("an existing EFI BootNext request must be completed first"),
            ]
            with self.assertRaisesRegex(ValueError, "BootNext"):
                bootstrap._candidate_efi_entry(
                    self.approved, self.disk, self.journal, self.manifest,
                )

        self.write_records.assert_called_once()
        self.assertEqual(self.saved["production_entry_restore"]["entry"], "000A")
        self.assertFalse((self.variables / f"Boot000A-{bootstrap.EFI_GLOBAL_GUID}").exists())

    def test_efivar_writer_refuses_existing_number_without_overwrite(self):
        conflicting = b"existing live EFI option"
        path = self.write_option("000A", conflicting)
        with mock.patch("bootstrap.EFI_VARIABLES", self.variables):
            with self.assertRaises(FileExistsError):
                bootstrap._write_new_efi_entry("000A", self.vendor)
        self.assertEqual(path.read_bytes(), conflicting)


class CandidateRecoveryProofTest(unittest.TestCase):
    def setUp(self):
        self.approved = plan()
        self.approved["boot"].update(esp=1, partition_uuid=ORIGINAL_UUID)
        self.saved = {
            "entry": "0008", "entry_load_option_sha256": digest(load_option()),
            "handoff_stage": "original",
        }
        self.table = table()

    def prove(self, *, next_entry=None, allowed_next=None, handoff=False, observed=None):
        approved = plan(handoff=handoff)
        approved["boot"].update(esp=1, partition_uuid=ORIGINAL_UUID)
        saved = {**self.saved, "handoff_stage": "final" if handoff else "original"}
        order = "0008,0002"
        current = "0008"
        with contextlib.ExitStack() as stack:
            efi_order = stack.enter_context(mock.patch(
                "bootstrap.efi_order", return_value=(order, current),
            ))
            stack.enter_context(mock.patch(
                "bootstrap._efi_boot_state", return_value=(current, next_entry),
            ))
            stack.enter_context(mock.patch(
                "bootstrap.geometry", return_value=observed or approved["after"],
            ))
            stack.enter_context(mock.patch(
                "bootstrap.selector_esp", return_value=("/dev/target", 1, "/dev/target1"),
            ))
            verify = stack.enter_context(mock.patch("bootstrap._verify_selector_entry"))
            result = bootstrap._require_candidate_recovery_path(
                approved, "/dev/target", saved, allow_pending_entry=allowed_next,
            )
        efi_order.assert_called_once_with(allow_pending=allowed_next is not None)
        verify.assert_called_once()
        return result

    def test_reservation_replay_requires_current_recovery_first_and_approved_geometry(self):
        self.assertEqual(self.prove(), ("0008,0002", "0008"))
        with self.assertRaisesRegex(ValueError, "unexpected BootNext"):
            self.prove(next_entry="000f")

        with self.assertRaisesRegex(ValueError, "final-ESP recovery path"):
            self.prove(handoff=True, observed=final_esp_table())

    def test_explicit_retry_accepts_only_absent_or_exact_candidate_bootnext(self):
        self.prove(allowed_next="000A")
        self.prove(next_entry="000a", allowed_next="000A")
        with self.assertRaisesRegex(ValueError, "unexpected BootNext=000f"):
            self.prove(next_entry="000f", allowed_next="000A")

    def test_bootcurrent_must_still_be_the_recovery_selector(self):
        with mock.patch("bootstrap.efi_order", return_value=("0008,0002", "0002")), \
                mock.patch("bootstrap._efi_boot_state", return_value=("0002", None)):
            with self.assertRaisesRegex(ValueError, "persistent boot through the recorded recovery selector"):
                bootstrap._require_candidate_recovery_path(
                    self.approved, "/dev/target", self.saved,
                )


class SealedEFIEntryMetadataTest(unittest.TestCase):
    def test_returns_only_plan_bound_raw_loadoption_and_rejects_corrupt_object(self):
        approved = plan()
        first, second = b"exact vendor option", b"second option"
        approved["boot"].update(order="0009,0002", original="0009",
                                 entry_digests={"0009": digest(first), "0002": digest(second)})
        approved["additional_disks"] = []
        approved["donor"] = {"type": "local"}
        boot_object = bootstrap.json_bytes({
            "version": 1, "disk_snapshot_sizes": [0], "volume_groups": [],
            "efi_entries": {"Boot0009": base64.b64encode(first).decode("ascii"),
                            "Boot0002": base64.b64encode(second).decode("ascii")},
        }) + b"\n"
        envelope = {
            "version": 1, "plan": digest(bootstrap.json_bytes(approved)),
            "metadata": {"plan.json": digest(bootstrap.json_bytes(approved)),
                         "boot.bin": digest(boot_object)},
        }
        manifest = digest(bootstrap.json_bytes(envelope))

        class Store:
            @staticmethod
            def read_sealed_manifest(_plan):
                return envelope, manifest

            @staticmethod
            @contextlib.contextmanager
            def read(_name):
                yield io.BytesIO(boot_object)

        self.assertEqual(bootstrap.read_sealed_efi_entry(Store(), approved, manifest, "0009"), first)

        altered = dict(envelope)
        altered["metadata"] = {**envelope["metadata"], "boot.bin": "0" * 64}

        class CorruptStore(Store):
            @staticmethod
            def read_sealed_manifest(_plan):
                return altered, manifest

        with self.assertRaisesRegex(ValueError, "incomplete or failed its checksum"):
            bootstrap.read_sealed_efi_entry(CorruptStore(), approved, manifest, "0009")

    def test_rejects_non_object_and_overlong_boot_headers(self):
        approved = plan()
        first, second = b"exact vendor option", b"second option"
        approved["boot"].update(order="0009,0002", original="0009",
                                 entry_digests={"0009": digest(first), "0002": digest(second)})
        approved["additional_disks"] = []
        approved["donor"] = {"type": "local"}

        def sealed_store(header):
            boot_object = header + b"\n"
            envelope = {
                "version": 1, "plan": digest(bootstrap.json_bytes(approved)),
                "metadata": {"plan.json": digest(bootstrap.json_bytes(approved)),
                             "boot.bin": digest(boot_object)},
            }
            manifest = digest(bootstrap.json_bytes(envelope))

            class Store:
                @staticmethod
                def read_sealed_manifest(_plan):
                    return envelope, manifest

                @staticmethod
                @contextlib.contextmanager
                def read(_name):
                    yield io.BytesIO(boot_object)

            return Store(), manifest

        store, manifest = sealed_store(b"[]")
        with self.assertRaisesRegex(ValueError, "header is not an object"):
            bootstrap.read_sealed_efi_entry(store, approved, manifest, "0009")

        store, manifest = sealed_store(b"123456")
        with mock.patch("repart.MAX_MANIFEST", 5):
            with self.assertRaisesRegex(ValueError, "header exceeds its size limit"):
                bootstrap.read_sealed_efi_entry(store, approved, manifest, "0009")


if __name__ == "__main__":
    unittest.main()
