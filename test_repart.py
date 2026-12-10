import base64
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import bootstrap
import filesystems
import repart
from bootstrap import claim_targets, original_efi_order, remove_efi_entry, require_efi_handoff, resolve_efi_order
from donors import DonorError
from repart import (
    BIOS_CORE_POINTER, BIOS_TYPE, EFI_GLOBAL_GUID, ESP_TYPE, Journal, SLOT_SIZE, bios_guard_data, bios_guard_sector,
    decode_slot, digest, encode_slot, grub_first_stage_digest, json_bytes,
    _free_extents, _handoff_during_table, _handoff_install_table, _temporary_esp, _with_temporary_esp,
    btrfs_root_device, cloud_growpart_policy, current_audit_policy, disk_physical_sector,
    existing_grub_core, network_settings,
    abort_original_fallback, boot_state, capacity_scratch_record, install_root_growth_guard, local_image_device,
    maintenance_kernel_arguments, maintenance_policy, production_security,
    read_manifest, readback_object, recovery_pci_driver, requested_geometry, require_maintenance_cryptography, resolved_members,
    root_growth_guard, _local_image_reconstruction, qualify_mountpoint_persistence,
    restore_additional_image_member, target_members, _systemd_mount_unit, _fstab_mount_entries, show_plan,
    discover_uefi_esp, efi_entry_snapshot, require_gpt_plan_authorization, select_bios_recovery_area,
    verify_archives,
    _efi_journal_authority, verify_zero_extent, resume,
    transaction_lock,
)


def sample_plan():
    before = {"label": "gpt", "sector": 512, "blocks": 5000, "first": 34, "last": 4966,
              "partitions": [{"number": 1, "start": 2048, "size": 1024,
                              "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"},
                             {"number": 2, "start": 3072, "size": 1895, "type": "filesystem"}]}
    return {"version": 1, "transaction": "a" * 32, "target": "/dev/disk/by-id/test",
            "boot": {"mode": "bios", "reserve_start": 0, "reserve_size": 19},
            "before": before, "after": before, "additional_disks": [],
            "filesystems": {"2": {"member": 0}}}


class BIOSProductionDiscoveryTest(unittest.TestCase):
    def test_automatic_discovery_records_the_xfs_config_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "boot/grub2/grub.cfg"
            config.parent.mkdir(parents=True)
            config.write_text("menuentry production {\n linux /vmlinuz\n}\n", encoding="utf-8")
            node = Path("/dev/vda1")
            filesystem_uuid = "12345678-1234-1234-1234-123456789abc"

            def capture(*arguments):
                return filesystem_uuid if arguments[0] == "/usr/sbin/grub2-probe" else str(root)

            with mock.patch.object(repart, "BIOS_GRUB_CONFIGS", (config,)), \
                    mock.patch.object(repart.shutil, "which", return_value="/usr/sbin/grub2-probe"), \
                    mock.patch.object(repart, "partition_nodes", return_value={1: node}), \
                    mock.patch.object(repart, "capture", side_effect=capture), \
                    mock.patch.object(repart, "resolve_uuid", return_value=node), \
                    mock.patch.object(repart, "signatures", return_value={"TYPE": "xfs"}):
                observed = repart.discover_bios_production("/dev/vda")

        self.assertEqual(observed, (filesystem_uuid, "/boot/grub2/grub.cfg", "xfs"))

    def test_ambiguous_automatic_discovery_gives_plan_time_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            configs = (root / "boot/grub2/grub.cfg", root / "etc/grub.cfg")
            for config in configs:
                config.parent.mkdir(parents=True, exist_ok=True)
                config.write_text("menuentry production {\n linux /vmlinuz\n}\n", encoding="utf-8")
            node = Path("/dev/vda1")
            filesystem_uuid = "12345678-1234-1234-1234-123456789abc"

            def capture(*arguments):
                return filesystem_uuid if arguments[0] == "/usr/sbin/grub2-probe" else str(root)

            with mock.patch.object(repart, "BIOS_GRUB_CONFIGS", configs), \
                    mock.patch.object(repart.shutil, "which", return_value="/usr/sbin/grub2-probe"), \
                    mock.patch.object(repart, "partition_nodes", return_value={1: node}), \
                    mock.patch.object(repart, "capture", side_effect=capture), \
                    mock.patch.object(repart, "resolve_uuid", return_value=node), \
                    mock.patch.object(repart, "signatures", return_value={"TYPE": "xfs"}):
                with self.assertRaisesRegex(ValueError, "--production-partition N --production-config"):
                    repart.discover_bios_production("/dev/vda")

    def test_explicit_partition_and_filesystem_relative_config_select_the_identity(self):
        node = Path("/dev/vda2")
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        with mock.patch.object(repart, "partition_nodes", return_value={2: node}), \
                mock.patch.object(repart, "signatures", return_value={"UUID": filesystem_uuid, "TYPE": "xfs"}), \
                mock.patch.object(repart, "resolve_uuid", return_value=node):
            observed = repart.discover_bios_production("/dev/vda", 2, "/grub2/grub.cfg")
        self.assertEqual(observed, (filesystem_uuid, "/grub2/grub.cfg", "xfs"))

    def test_legacy_vfat_production_remains_discoverable_but_new_trials_refuse_it(self):
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        config = "/grub2/grub.cfg"
        node = Path("/dev/vda2")
        production = (filesystem_uuid, config, "vfat")
        with mock.patch.object(repart, "partition_nodes", return_value={2: node}), \
                mock.patch.object(repart, "signatures", return_value={"UUID": filesystem_uuid, "TYPE": "vfat"}), \
                mock.patch.object(repart, "resolve_uuid", return_value=node):
            self.assertEqual(repart.discover_bios_production("/dev/vda", 2, config), production)

        legacy_plan = {"boot": {"mode": "bios"}}
        with mock.patch.object(bootstrap, "discover_bios_production", return_value=production):
            self.assertEqual(bootstrap.bios_production_spec("/dev/vda", plan=legacy_plan), production)
        with mock.patch.object(repart, "discover_bios_production", return_value=production):
            with self.assertRaisesRegex(ValueError, "qualified only on ext4 and XFS"):
                repart.bios_production_plan_record("/dev/vda")

    def test_approved_descriptor_avoids_ambiguous_late_autodiscovery(self):
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        config = "/boot/grub2/grub.cfg"
        node = Path("/dev/vda2")
        plan = {"transaction": "a" * 32, "boot": {"production_grub": {
            "uuid": filesystem_uuid, "config": config, "filesystem": "xfs",
        }}}
        with mock.patch.object(bootstrap, "resolve_uuid", return_value=node), \
                mock.patch.object(bootstrap, "partition_nodes", return_value={2: node}), \
                mock.patch.object(bootstrap, "discover_bios_production",
                                  return_value=(filesystem_uuid, config, "xfs")) as discover:
            observed = bootstrap.bios_production_spec(Path("/dev/vda"), plan=plan)
        self.assertEqual(observed, (filesystem_uuid, config, "xfs"))
        discover.assert_called_once_with(Path("/dev/vda"), 2, config)

    def test_late_bootstrap_override_cannot_change_the_plan_bound_filesystem(self):
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        config = "/boot/grub2/grub.cfg"
        plan = {"transaction": "a" * 32, "boot": {"production_grub": {
            "uuid": filesystem_uuid, "config": config, "filesystem": "xfs",
        }}}
        with mock.patch.object(bootstrap, "discover_bios_production",
                               return_value=(filesystem_uuid, config, "ext4")):
            with self.assertRaisesRegex(ValueError, "changed since BIOS plan approval"):
                bootstrap.bios_production_spec(Path("/dev/vda"), 2, config, plan=plan)

    def test_plan_cli_passes_explicit_production_selection_to_compilation(self):
        with mock.patch.object(repart.sys, "argv", [
                "repart", "plan", "recipe.yaml", "plan.json",
                "--production-partition", "2", "--production-config", "/grub2/grub.cfg"]), \
                mock.patch.object(repart.platform, "machine", return_value="x86_64"), \
                mock.patch.object(repart.os, "geteuid", return_value=0), \
                mock.patch.object(repart, "parse_recipe", return_value={}), \
                mock.patch.object(repart, "make_plan", return_value={"transaction": "a" * 32}) as compile_plan, \
                mock.patch.object(repart, "durable_file"):
            self.assertEqual(repart.main(), 0)
        compile_plan.assert_called_once_with(
            {}, production_partition=2, production_config="/grub2/grub.cfg",
        )


class ManifestVerificationTest(unittest.TestCase):
    def test_durable_readback_accepts_short_chunks_and_rejects_extra_bytes(self):
        class ShortReader(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 3))

        class Store:
            data = b""

            @contextlib.contextmanager
            def write(self, name):
                target = io.BytesIO()
                yield target
                self.data = target.getvalue()

            @contextlib.contextmanager
            def read(self, name):
                yield ShortReader(self.data)

        store = Store()
        self.assertEqual(readback_object(store, "plan.json", b"short chunks"), digest(b"short chunks"))
        store.read = lambda name: contextlib.nullcontext(ShortReader(store.data + b"!"))
        with self.assertRaisesRegex(ValueError, "readback failed"):
            readback_object(store, "plan.json", b"short chunks")

    def test_recovery_reverifies_only_archives_that_still_need_restoring(self):
        manifest = {"1": {"archive": "1.tar"}, "2": {"archive": "2.tar"}}
        store = object()
        with mock.patch("repart.verify_archive") as verify_archive:
            verify_archives(store, manifest, skip={"1"})
        verify_archive.assert_called_once_with(store, "2", manifest["2"])
        with self.assertRaisesRegex(ValueError, "skip set"):
            verify_archives(store, manifest, skip={"3"})

    def test_legacy_archive_snapshots_are_not_retained_across_a_generation(self):
        class Proof:
            def __init__(self, kind):
                self.objects = {"archive": {"kind": kind}}
                self.closed = False

            def close(self):
                self.closed = True

        legacy = Proof("snapshot")
        indexed = Proof("segments")
        proofs = {"1": legacy, "2": indexed}
        retained = {}
        with mock.patch("repart.verify_archive", side_effect=lambda _store, number, _entry: proofs[number]):
            verify_archives(object(), {"1": {}, "2": {}}, verified_archives=retained)
        self.assertTrue(legacy.closed)
        self.assertFalse(indexed.closed)
        self.assertEqual(retained, {"2": indexed})
        indexed.close()


    def test_manifest_read_skips_replayed_archives_but_still_verifies_metadata(self):
        plan = sample_plan()
        plan["donor"] = {"type": "local", "uuid": "00112233-4455-6677-8899-aabbccddeeff"}
        plan_data = json_bytes(plan)
        metadata = {"plan.json": plan_data, "boot.bin": b"boot metadata"}
        envelope = {
            "version": 1,
            "plan": digest(plan_data),
            "filesystems": plan["filesystems"],
            "metadata": {name: digest(value) for name, value in metadata.items()},
        }
        encoded_manifest = json_bytes(envelope)

        class ShortReader(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 7))

        class Store:
            @contextlib.contextmanager
            def read(self, name):
                yield ShortReader({"manifest.json": encoded_manifest, **metadata}[name])

        store = Store()
        with mock.patch("repart.verify_archives") as verify:
            observed = read_manifest(store, plan, digest(encoded_manifest), skip_archives={"2"})
        self.assertEqual(observed, plan["filesystems"])
        verify.assert_called_once_with(store, observed, skip={"2"})


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.plan = sample_plan()
        self.plan["before"]["partitions"][1]["uuid"] = "b" * 36
        self.plan["filesystems"]["2"].update({
            "partition": 2,
            "type": "ext4",
            "uuid": "3a6f903b-1bf3-4761-a5cf-06494e0cc179",
            "mountpoint": "/home",
        })
        self.manifest = "d" * 64
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.disk = Path(self.scratch.name) / "disk"
        self.disk.write_bytes(bytes(self.plan["boot"]["reserve_size"] * 512))
        self.journal = Journal(self.plan, self.disk)
        qualification_patch = mock.patch("repart.verify_bios_write_qualification")
        self.qualification = qualification_patch.start()
        self.addCleanup(qualification_patch.stop)
        self.journal.persist("scheduled", initial=True)

    def test_bios_journal_refuses_to_write_when_platform_qualification_changes(self):
        before = self.disk.read_bytes()
        self.qualification.side_effect = ValueError("qualified platform identity changed")

        with self.assertRaisesRegex(ValueError, "qualified platform identity changed"):
            self.journal.persist("backed-up", self.manifest)

        self.assertEqual(self.disk.read_bytes(), before)

    def test_torn_slot_retains_the_committed_filesystem_and_repairs_readback(self):
        self.journal.persist("backed-up", self.manifest)
        self.journal.persist("rebuilding", self.manifest, layout=[0])
        previous = self.journal.latest()
        new = {**previous, "finished": ["2"], "sequence": previous["sequence"] + 1}
        with self.disk.open("r+b", buffering=0) as disk:
            disk.seek(-2 * SLOT_SIZE, os.SEEK_END)
            disk.write(encode_slot(self.plan, new))
            disk.write(bytes(91))
            os.fsync(disk.fileno())
        self.assertEqual(self.journal.latest(), new)
        self.journal.persist("restored", self.manifest)
        records = self.disk.read_bytes()[-2 * SLOT_SIZE:]
        self.assertEqual(records[:SLOT_SIZE], records[SLOT_SIZE:])
        self.assertEqual(self.journal.latest()["finished"], ["2"])

    def test_interruption_during_each_mirror_write_keeps_an_authoritative_copy(self):
        self.journal.persist("backed-up", self.manifest)
        self.journal.persist("rebuilding", self.manifest, layout=[0])
        old_state = self.journal.latest()
        original = self.disk.read_bytes()
        disk_size = len(original)
        slot_offsets = (disk_size - 2 * SLOT_SIZE, disk_size - SLOT_SIZE)

        for invalid_index in (0, 1):
            for cut_after in (0, 1):
                with self.subTest(invalid_slot=invalid_index, completed_writes=cut_after):
                    invalid = slot_offsets[invalid_index]
                    valid = slot_offsets[1 - invalid_index]
                    self.disk.write_bytes(original[:invalid] + bytes(SLOT_SIZE) + original[invalid + SLOT_SIZE:])
                    attempted = []
                    original_write = self.journal.write_record

                    def write_with_cut(path, offset, data):
                        if offset in slot_offsets:
                            attempted.append(offset)
                            if len(attempted) == cut_after + 1:
                                original_write(path, offset, bytes(91))
                                raise OSError("power cut during journal write")
                        original_write(path, offset, data)

                    with mock.patch.object(self.journal, "write_record", side_effect=write_with_cut):
                        with self.assertRaisesRegex(OSError, "power cut"):
                            self.journal.persist("rebuilding", self.manifest, finished=["2"])
                    self.assertEqual(attempted, [invalid, valid][:cut_after + 1])
                    if cut_after:
                        self.assertEqual(self.journal.latest()["finished"], ["2"])
                    else:
                        self.assertEqual(self.journal.latest(), old_state)
                        self.assertEqual(self.disk.read_bytes()[valid:valid + SLOT_SIZE],
                                         original[valid:valid + SLOT_SIZE])
                    self.journal.persist("rebuilding", self.manifest, finished=["2"])
                    self.assertEqual(self.journal.latest()["finished"], ["2"])
                    self.assertEqual(self.disk.read_bytes()[-2 * SLOT_SIZE:-SLOT_SIZE],
                                     self.disk.read_bytes()[-SLOT_SIZE:])

    def test_recreates_a_missing_efi_mirror_without_touching_the_survivor_first(self):
        self.plan["boot"]["mode"] = "uefi"
        first, second = (Path(self.scratch.name) / name for name in ("slot0.env", "slot1.env"))
        locations = [(first, 0), (second, 0)]
        with mock.patch.object(self.journal, "files", side_effect=lambda: contextlib.nullcontext(locations)):
            self.journal.persist("scheduled", initial=True)
            old = first.read_bytes()
            second.unlink()
            with mock.patch("repart.durable_file", side_effect=OSError("ESP write failed")):
                with self.assertRaisesRegex(OSError, "ESP write failed"):
                    self.journal.persist("backed-up", self.manifest)
            self.assertEqual(first.read_bytes(), old)
            self.assertEqual(self.journal.latest()["phase"], "scheduled")
            self.journal.persist("backed-up", self.manifest)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(self.journal.latest()["phase"], "backed-up")
            with self.assertRaisesRegex(ValueError, "cannot initialize an active journal"):
                self.journal.persist("scheduled", initial=True)

    def test_does_not_reinitialize_unreadable_existing_efi_slots(self):
        self.plan["boot"]["mode"] = "uefi"
        first, second = (Path(self.scratch.name) / name for name in ("slot0.env", "slot1.env"))
        first.write_bytes(b"corrupt state")
        locations = [(first, 0), (second, 0)]
        with mock.patch.object(self.journal, "files", side_effect=lambda: contextlib.nullcontext(locations)):
            with self.assertRaisesRegex(ValueError, "existing EFI journal slots are unreadable"):
                self.journal.persist("scheduled", initial=True)
        self.assertEqual(first.read_bytes(), b"corrupt state")
        self.assertFalse(second.exists())

    def test_unreadable_slots_and_illegal_fallback_are_rejected(self):
        self.journal.persist("backed-up", self.manifest)
        self.journal.persist("rebuilding", self.manifest)
        with self.assertRaisesRegex(ValueError, "invalid journal transition"):
            self.journal.persist("aborted", self.manifest)
        with self.assertRaisesRegex(ValueError, "invalid journal checkpoint"):
            self.journal.persist("restored", self.manifest)
        disk = self.disk.read_bytes()
        data = disk[-2 * SLOT_SIZE:-SLOT_SIZE].replace(b"-recovery", b"-invalid!")
        self.assertIsNone(decode_slot(self.plan, data))
        self.disk.write_bytes(disk[:-2 * SLOT_SIZE] + data * 2)
        with self.assertRaisesRegex(ValueError, "both journal slots"):
            self.journal.latest()

    def test_restore_checkpoint_cannot_be_removed(self):
        self.journal.persist("backed-up", self.manifest)
        self.journal.persist("rebuilding", self.manifest, layout=[0])
        self.journal.persist("rebuilding", self.manifest, finished=["2"])
        with self.assertRaisesRegex(ValueError, "cannot be undone"):
            self.journal.persist("rebuilding", self.manifest, finished=[])

    def test_guard_retires_safe_boot_before_writing_destructive_journal(self):
        guard = bios_guard_sector(self.plan) * 512
        self.assertEqual(self.disk.read_bytes()[guard:guard + 512], bios_guard_data(self.plan, "safe"))
        self.journal.persist("backed-up", self.manifest)
        original = self.journal.write_record

        def interrupted(path, offset, data):
            if offset >= self.disk.stat().st_size - 2 * SLOT_SIZE:
                raise OSError("power cut before writing rebuilding slots")
            original(path, offset, data)

        self.journal.write_record = interrupted
        with self.assertRaisesRegex(OSError, "power cut"):
            self.journal.persist("rebuilding", self.manifest)
        self.assertEqual(self.journal.latest()["phase"], "backed-up")
        self.assertEqual(self.disk.read_bytes()[guard:guard + 512], bios_guard_data(self.plan, "recovery"))

    def test_capacity_scratch_receipt_holds_recovery_until_source_cleanup_is_durable(self):
        self.journal.persist("backed-up", self.manifest)
        receipt = capacity_scratch_record(self.plan, "2", "2")
        guard_offset = bios_guard_sector(self.plan) * 512
        original_write = self.journal.write_record
        active_writes = []

        def record_active(path, offset, data):
            active_writes.append((offset, data))
            original_write(path, offset, data)

        with mock.patch.object(self.journal, "write_record", side_effect=record_active):
            self.journal.persist("backed-up", self.manifest, capacity_scratch=receipt)

        active = self.journal.latest()
        self.assertEqual(active["capacity_scratch"], receipt)
        self.assertEqual(active_writes[0], (guard_offset, bios_guard_data(self.plan, "recovery")))
        self.assertEqual(boot_state("backed-up", receipt), "recovery")
        self.assertIn(b"repart_boot=" + self.plan["transaction"].encode() + b"-recovery",
                      encode_slot(self.plan, active))

        release_writes = []

        def record_release(path, offset, data):
            release_writes.append((offset, data))
            original_write(path, offset, data)

        with mock.patch.object(self.journal, "write_record", side_effect=record_release):
            self.journal.persist("backed-up", self.manifest, capacity_scratch=None)

        released = self.journal.latest()
        self.assertIsNone(released.get("capacity_scratch"))
        self.assertEqual(boot_state("backed-up"), "safe")
        self.assertEqual(release_writes[-1], (guard_offset, bios_guard_data(self.plan, "safe")))

    def test_capacity_scratch_receipt_is_rejected_after_reconstruction_starts(self):
        self.journal.persist("backed-up", self.manifest)
        receipt = capacity_scratch_record(self.plan, "2", "2")
        with self.assertRaisesRegex(ValueError, "only be recorded before reconstruction"):
            self.journal.persist("rebuilding", self.manifest, capacity_scratch=receipt)
        self.assertEqual(self.journal.latest()["phase"], "backed-up")


class OriginalFallbackScratchTest(unittest.TestCase):
    def receipt(self):
        return {"source_number": "2", "target_number": "9"}

    def test_fallback_reclaims_source_scratch_before_committing_aborted(self):
        class FakeJournal:
            def __init__(self):
                self.record = {"phase": "backed-up", "manifest": "d" * 64,
                               "capacity_scratch": self_receipt}
                self.events = []

            def latest(self):
                return self.record

            def persist(self, phase, manifest):
                self.events.append(("persist", phase, manifest))
                self.record = {"phase": phase, "manifest": manifest, "capacity_scratch": None}

        self_receipt = self.receipt()
        journal = FakeJournal()
        events = []

        def reclaim(_plan, _journal, _record):
            events.append("reclaim")
            journal.record["capacity_scratch"] = None

        with mock.patch("repart.reclaim_capacity_scratch", side_effect=reclaim), \
                mock.patch("repart.require_geometry", side_effect=lambda _plan, _state: events.append("geometry")):
            abort_original_fallback(sample_plan(), journal, journal.record)

        self.assertEqual(events, ["reclaim", "geometry"])
        self.assertEqual(journal.events, [("persist", "aborted", "d" * 64)])

    def test_cleanup_failure_keeps_the_original_fallback_uncommitted(self):
        class FakeJournal:
            record = {"phase": "backed-up", "manifest": "d" * 64,
                      "capacity_scratch": {"source_number": "2", "target_number": "9"}}

            def latest(self):
                return self.record

            def persist(self, phase, manifest):
                raise AssertionError(f"unexpected journal transition to {phase} {manifest}")

        journal = FakeJournal()
        with mock.patch("repart.reclaim_capacity_scratch", side_effect=OSError("filesystem unavailable")):
                with self.assertRaisesRegex(OSError, "filesystem unavailable"):
                    abort_original_fallback(sample_plan(), journal, journal.record)

    def test_unreceipted_legacy_scratch_refusal_keeps_backed_up_phase(self):
        class FakeJournal:
            record = {"phase": "backed-up", "manifest": "d" * 64}

            def latest(self):
                return self.record

            def persist(self, phase, manifest):
                raise AssertionError(f"unexpected journal transition to {phase} {manifest}")

        journal = FakeJournal()
        with mock.patch("repart.require_no_unjournaled_capacity_scratch",
                        side_effect=ValueError("unreceipted legacy scratch is present")), \
                mock.patch("repart.require_geometry") as geometry:
            with self.assertRaisesRegex(ValueError, "unreceipted legacy scratch"):
                abort_original_fallback(sample_plan(), journal, journal.record)
        geometry.assert_not_called()


class GeometryTest(unittest.TestCase):
    def test_missing_archive_codec_stops_before_donor_and_journal_writes(self):
        plan = sample_plan()
        plan["filesystems"]["2"]["archive_compression"] = "zstd"
        journal = mock.Mock()
        journal.latest.return_value = {"phase": "scheduled", "sequence": 0, "plan": "a" * 64}
        with (mock.patch("repart.require_host"),
              mock.patch("repart.require_gpt_plan_authorization"),
              mock.patch("repart.verify_gpt_plan_states"),
              mock.patch("repart.verify_bios_write_qualification"),
              mock.patch("repart.require_maintenance_cryptography"),
              mock.patch("repart.shutil.which", return_value=None),
              mock.patch("repart.Donor") as donor):
            with self.assertRaisesRegex(ValueError, "approved plan uses zstd archives"):
                resume(plan, "/dev/test", journal)
        journal.persist.assert_not_called()
        donor.assert_not_called()

    def test_legacy_gpt_plan_without_raw_copy_fingerprints_is_not_resumable(self):
        plan = sample_plan()
        with self.assertRaisesRegex(ValueError, "lacks plan-time raw-copy fingerprints"):
            require_gpt_plan_authorization(plan)
        plan["approved_gpt_states"] = [{"primary": "0" * 64, "backup": "1" * 64}]
        require_gpt_plan_authorization(plan)

    def test_bios_gpt_writer_qualification_comes_from_the_signed_profile(self):
        plan = sample_plan()
        plan["boot"]["write_qualification"] = {"profile": {
            "write_contract": {"atomic_power_loss_bytes": 512, "flush_durable": True},
        }}

        self.assertTrue(target_members(plan)[0]["atomic"])

        plan["boot"]["write_qualification"]["profile"]["write_contract"]["flush_durable"] = False
        self.assertFalse(target_members(plan)[0]["atomic"])
        plan["boot"]["mode"] = "uefi"
        self.assertFalse(target_members(plan)[0]["atomic"])

    def test_same_disk_efi_handoff_uses_only_a_common_aligned_unallocated_extent(self):
        before = {"label": "gpt", "sector": 512, "blocks": 120_000, "first": 2048, "last": 119_966,
                  "id": "disk-guid", "partitions": [
                      {"number": 1, "start": 2048, "size": 4096, "type": "esp"},
                      {"number": 2, "start": 6144, "size": 20_000, "type": "linux"},
                      {"number": 127, "start": 110_000, "size": 1000, "type": "reserved"},
                  ]}
        final = {**before, "partitions": [
            {**before["partitions"][0], "start": 8192, "size": 8192},
            {**before["partitions"][1], "start": 16_384, "size": 12_000},
            before["partitions"][2],
        ]}
        with tempfile.NamedTemporaryFile() as disk:
            disk.truncate(before["blocks"] * before["sector"])
            unallocated_start = 28_672
            os.pwrite(disk.fileno(), b"occupied", unallocated_start * before["sector"])
            helper = _temporary_esp(disk.name, before, final, 128)
            self.assertEqual(helper["start"], unallocated_start + 2048)
            verify_zero_extent(disk.name, helper["start"], helper["size"], before["sector"])
            self.assertEqual(os.pread(disk.fileno(), 8, unallocated_start * before["sector"]),
                             b"occupied")
        self.assertEqual(helper["start"] % 2048, 0)
        self.assertEqual(helper["size"], 32 * 2048)
        during = _with_temporary_esp(final, helper)
        self.assertEqual(len(during["partitions"]), len(final["partitions"]) + 1)
        self.assertNotIn(helper["number"], [entry["number"] for entry in final["partitions"]])
        extent = (helper["start"], helper["start"] + helper["size"])
        self.assertTrue(any(start <= extent[0] and extent[1] <= end for start, end in _free_extents(before)))
        self.assertTrue(any(start <= extent[0] and extent[1] <= end for start, end in _free_extents(final)))

    def test_temporary_esp_format_check_ignores_gpt_fields_and_reuses_only_its_fat_uuid(self):
        self.assertTrue(bootstrap.temporary_esp_needs_format({
            "DEVNAME": "/dev/vda4", "PART_ENTRY_SCHEME": "gpt",
            "PART_ENTRY_TYPE": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
        }, "76b5-282b"))
        self.assertFalse(bootstrap.temporary_esp_needs_format({
            "TYPE": "vfat", "UUID": "76b5-282b", "VERSION": "FAT16",
        }, "76b5-282b"))
        with self.assertRaisesRegex(ValueError, "unrelated filesystem"):
            bootstrap.temporary_esp_needs_format({"TYPE": "xfs", "UUID": "other"}, "76b5-282b")
        with self.assertRaisesRegex(ValueError, "unrelated filesystem"):
            bootstrap.temporary_esp_needs_format({"TYPE": "vfat", "UUID": "other"}, "76b5-282b")

    def test_temporary_esp_new_staging_requires_a_zero_extent(self):
        with tempfile.NamedTemporaryFile() as disk:
            disk.truncate(8192)
            verify_zero_extent(disk.name, 0, 1, 512)
            os.pwrite(disk.fileno(), b"x", 4096)
            with self.assertRaisesRegex(ValueError, "nonzero data"):
                verify_zero_extent(disk.name, 8, 1, 512)

    def test_same_disk_efi_handoff_refuses_dirty_unallocated_space(self):
        sector = 4096
        alignment = 1024**2 // sector
        start = alignment
        size = 32 * alignment
        table = {"sector": sector, "first": start, "last": start + size - 1, "partitions": []}
        with tempfile.NamedTemporaryFile() as disk:
            disk.truncate((start + size) * sector)
            os.pwrite(disk.fileno(), b"occupied", start * sector)
            with self.assertRaisesRegex(ValueError, "extent verified to contain only zeros"):
                _temporary_esp(disk.name, table, table, 128)

    def test_same_disk_efi_handoff_preflights_extent_before_rebuilding_journal(self):
        handoff = {"start": 4096, "size": 65536}
        plan = {"transaction": "a" * 32, "boot": {"mode": "uefi", "handoff": handoff},
                "before": {"sector": 512}, "filesystems": {}, "restore_order": [], "lvm": None}
        state = {"phase": "backed-up", "manifest": "b" * 64, "plan": "c" * 64,
                 "sequence": 2, "layout": [], "finished": []}
        journal = mock.Mock()
        journal.latest.return_value = state
        store_context = mock.MagicMock()
        store_context.__enter__.return_value = object()
        store_context.__exit__.return_value = False
        donor = mock.Mock()
        donor.open.return_value = store_context
        donor.open_capacity_scratch.return_value = contextlib.nullcontext(None)

        with (mock.patch("repart.require_host"),
              mock.patch("repart.require_gpt_plan_authorization"),
              mock.patch("repart.verify_gpt_plan_states"),
              mock.patch("repart.require_maintenance_cryptography"),
              mock.patch("repart.resolved_members", return_value=[]),
              mock.patch("repart.Donor", return_value=donor),
              mock.patch("repart.read_manifest", return_value={}),
              mock.patch("repart.require_geometry"),
              mock.patch("repart.verify_zero_extent", side_effect=ValueError("nonzero data")) as verify):
            with self.assertRaisesRegex(ValueError, "nonzero data"):
                resume(plan, "/dev/test", journal)

        verify.assert_called_once_with("/dev/test", handoff["start"], handoff["size"], 512)
        journal.persist.assert_not_called()

    def test_temporary_esp_boot_order_places_helper_first_without_duplicates(self):
        self.assertEqual(
            bootstrap.merge_efi_orders("0007", "0006", "0000,0001,0006"),
            "0007,0006,0000,0001",
        )

    def test_temporary_esp_journal_authority_ignores_stale_original_archive_slots(self):
        original = ("original", {"handoff_stage": "original"}, ["original-slots"])
        helper = ("helper", {"handoff_stage": "temporary"}, ["helper-slots"])
        returned = ("original", {"handoff_stage": "original-ready"}, ["returned-slots"])
        self.assertEqual(_efi_journal_authority([original, helper]), [helper])
        self.assertEqual(_efi_journal_authority([helper, returned]), [returned])
        self.assertEqual(_efi_journal_authority([original]), [original])

    def test_same_disk_efi_handoff_refuses_no_common_extent_or_no_gpt_slot(self):
        before = {"label": "gpt", "sector": 512, "blocks": 80_000, "first": 2048, "last": 79_966,
                  "id": "disk-guid", "partitions": [
                      {"number": 1, "start": 2048, "size": 40_000, "type": "esp"},
                      {"number": 2, "start": 42_048, "size": 37_919, "type": "linux"},
                  ]}
        with self.assertRaisesRegex(ValueError, "common free 32 MiB"):
            _temporary_esp("/dev/unused", before, before, 128)
        after = {**before, "partitions": [
            before["partitions"][0], {**before["partitions"][1], "start": 45_000},
        ]}
        with self.assertRaisesRegex(ValueError, "GPT partition slot"):
            _temporary_esp("/dev/unused", before, after, 2)

    def test_efi_helper_can_borrow_from_a_selected_filesystem_on_a_full_disk(self):
        esp = {"number": 1, "start": 2048, "size": 20_480, "type": "esp"}
        data = {"number": 2, "start": 22_528, "size": 172_032, "type": "linux"}
        reserved = {"number": 3, "start": 194_560, "size": 4096, "type": "vendor"}
        before = {"label": "gpt", "sector": 512, "blocks": 198_690, "first": 2048,
                  "last": 198_655, "id": "disk-guid", "partitions": [esp, data, reserved]}
        final_esp = {**esp, "size": 28_672}
        final_data = {**data, "start": 30_720, "size": 163_840}
        after = {**before, "partitions": [final_esp, final_data, reserved]}
        self.assertEqual(_free_extents(before), [])
        self.assertEqual(_free_extents(after), [])
        with self.assertRaisesRegex(ValueError, "space in a filesystem scheduled for reconstruction"):
            _temporary_esp("/dev/unused", before, after, 128,
                           [{"member": 1, "partition": 2, "type": "xfs"}])
        helper = _temporary_esp("/dev/unused", before, after, 128,
                                [{"member": 0, "partition": 2, "type": "xfs"}])
        self.assertEqual(helper["borrowed_partition"], 2)
        self.assertEqual(helper["deferred_partitions"], [2])
        self.assertGreaterEqual(helper["start"], final_esp["start"] + final_esp["size"])
        self.assertLessEqual(helper["start"] + helper["size"], reserved["start"])
        plan = {"before": before, "after": after, "boot": {"handoff": helper}}
        staging = _handoff_install_table(plan)["partitions"]
        during = _handoff_during_table(plan)["partitions"]
        self.assertEqual(staging[:2], [esp, reserved])
        self.assertEqual(during[:2], [final_esp, reserved])
        self.assertEqual(staging[2], during[2])

    def test_temporary_esp_sizes_workspace_for_an_affected_local_image(self):
        esp = {"number": 1, "start": 2048, "size": 128 * 2048, "type": "esp"}
        data = {"number": 2, "start": 129 * 2048, "size": 255 * 2048, "type": "linux"}
        before = {"label": "gpt", "sector": 512, "first": 2048, "last": 384 * 2048 - 1,
                  "partitions": [esp, data]}
        after = {**before, "partitions": [{**esp, "size": 143 * 2048},
                                          {**data, "start": 144 * 2048, "size": 240 * 2048}]}
        helper = _temporary_esp("/dev/unused", before, after, 128,
                                [{"member": 0, "partition": 2, "type": "xfs"}],
                                image_partition=1)
        self.assertEqual(helper["image_partition"], 1)
        self.assertNotIn("image_member", helper)
        self.assertEqual(helper["size"] * before["sector"], 132 * 1024**2)
        self.assertEqual(helper["borrowed_partition"], 2)
        self.assertGreaterEqual(helper["start"], 144 * 2048)

    def test_temporary_esp_sizes_and_records_an_additional_local_image(self):
        esp = {"number": 1, "start": 2048, "size": 128 * 2048, "type": "esp"}
        data = {"number": 2, "start": 129 * 2048, "size": 255 * 2048, "type": "linux"}
        before = {"label": "gpt", "sector": 512, "first": 2048, "last": 384 * 2048 - 1,
                  "partitions": [esp, data]}
        after = {**before, "partitions": [{**esp, "size": 143 * 2048},
                                          {**data, "start": 144 * 2048, "size": 240 * 2048}]}

        helper = _temporary_esp(
            "/dev/unused", before, after, 128, [{"member": 0, "partition": 2, "type": "xfs"}],
            image_partition=2, image_member=1, image_size_bytes=64 * 1024**2,
        )

        self.assertEqual(helper["image_partition"], 2)
        self.assertEqual(helper["image_member"], 1)
        self.assertEqual(helper["size"] * before["sector"], 68 * 1024**2)
        self.assertEqual(helper["borrowed_partition"], 2)

    def test_temporary_esp_refuses_an_oversized_additional_image_without_primary_workspace(self):
        esp = {"number": 1, "start": 2048, "size": 64 * 2048, "type": "esp"}
        data = {"number": 2, "start": 66 * 2048, "size": 93 * 2048, "type": "linux"}
        table = {"label": "gpt", "sector": 512, "first": 2048, "last": 160 * 2048 - 34,
                 "partitions": [esp, data]}
        with self.assertRaisesRegex(ValueError, "common free 260 MiB extent"):
            _temporary_esp(
                "/dev/unused", table, table, 128, [{"member": 0, "partition": 2, "type": "xfs"}],
                image_partition=2, image_member=1, image_size_bytes=256 * 1024**2,
            )

    def test_bios_core_blocklist_counts_rs_sectors_in_the_reserved_prefix(self):
        bios_type = "21686148-6449-6e6f-744e-656564454649"
        table = {"label": "gpt", "partitions": [
            {"number": 127, "start": 40, "size": 40, "type": bios_type},
        ]}
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(80 * 512)
        mbr = bytearray(512)
        mbr[:4] = b"GRUB"
        mbr[0x5C:0x64] = struct.pack("<Q", 40)
        mbr[510:512] = b"\x55\xaa"
        os.pwrite(image.fileno(), mbr, 0)
        core = bytearray(512)
        struct.pack_into("<QHH", core, 500, 40, 5, 0x820)
        struct.pack_into("<QHH", core, 488, 45, 3, 0x820)
        os.pwrite(image.fileno(), core, 40 * 512)

        observed_mbr, pointer, spans, checksum = existing_grub_core(image.fileno(), table)

        self.assertEqual(observed_mbr, bytes(mbr))
        self.assertEqual(pointer, 40)
        self.assertEqual(spans, [(40, 41), (40, 45), (45, 48)])
        self.assertEqual(len(checksum), 64)

    def test_bios_gpt_uses_the_suffix_after_all_grub_allocations(self):
        bios_type = "21686148-6449-6e6f-744e-656564454649"
        before = {"label": "gpt", "sector": 512, "partitions": [
            {"number": 127, "start": 40, "size": 2048, "type": bios_type},
        ]}
        boot = {"mode": "bios", "write_qualification": {"profile": {"scope": "emulator"}}}
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(2088 * 512)

        self.assertEqual(select_bios_recovery_area(image.fileno(), before, boot, [(40, 41), (41, 900)]),
                         (900, 1188, [], None))
        self.assertEqual(select_bios_recovery_area(image.fileno(), before, {
            **boot, "reserve_start": 1024, "reserve_size": 1064,
        }, [(40, 41), (41, 900)]), (1024, 1064, [], None))

        with self.assertRaisesRegex(ValueError, "overlaps the installed GRUB"):
            select_bios_recovery_area(image.fileno(), before, {**boot, "reserve_start": 899, "reserve_size": 1189},
                                      [(40, 900)])

    def test_bios_gpt_avoids_occupied_regions_and_refuses_insufficient_space(self):
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(4096 * 512)
        os.pwrite(image.fileno(), b"r" * (40 * 512), 950 * 512)
        os.pwrite(image.fileno(), b"s" * (188 * 512), 1900 * 512)

        bios_type = "21686148-6449-6e6f-744e-656564454649"
        before = {"label": "gpt", "sector": 512, "partitions": [
            {"number": 127, "start": 40, "size": 2048, "type": bios_type},
        ]}
        boot = {"mode": "bios", "write_qualification": {"profile": {"scope": "emulator"}}}
        self.assertEqual(select_bios_recovery_area(image.fileno(), before, boot, [(40, 900)]),
                         (990, 910, [(950, 990), (1900, 2088)], None))
        with self.assertRaisesRegex(ValueError, "overlaps unrecognized occupied sectors"):
            select_bios_recovery_area(image.fileno(), before, {**boot, "reserve_start": 900,
                                                              "reserve_size": 100}, [(40, 900)])
        with self.assertRaisesRegex(ValueError, "BIOS reserve is too small"):
            select_bios_recovery_area(image.fileno(), before, boot, [(40, 41), (41, 2070)])

    def test_bios_https_selects_disjoint_compact_core_and_loader_extents(self):
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(2088 * 512)
        os.pwrite(image.fileno(), b"r" * (100 * 512), 1300 * 512)
        os.pwrite(image.fileno(), b"s" * (388 * 512), 1700 * 512)
        before = {"label": "gpt", "sector": 512, "partitions": [
            {"number": 127, "start": 40, "size": 2048, "type": BIOS_TYPE},
        ]}
        boot = {"mode": "bios", "write_qualification": {"profile": {"scope": "emulator"}}}

        selected = select_bios_recovery_area(
            image.fileno(), before, boot, [(40, 900)], loader_required=True,
        )

        self.assertEqual(selected, (900, 400, [(1300, 1400), (1700, 2088)], (1400, 1700)))

    def test_physical_bios_requires_explicit_workspace_and_never_auto_selects_loader(self):
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(2088 * 512)
        os.pwrite(image.fileno(), b"r" * (100 * 512), 1300 * 512)
        os.pwrite(image.fileno(), b"s" * (388 * 512), 1700 * 512)
        before = {"label": "gpt", "sector": 512, "partitions": [
            {"number": 127, "start": 40, "size": 2048, "type": BIOS_TYPE},
        ]}
        boot = {"mode": "bios", "write_qualification": {"profile": {"scope": "platform"}}}

        with self.assertRaisesRegex(ValueError, "physical BIOS requires explicitly approved"):
            select_bios_recovery_area(image.fileno(), before, boot, [(40, 900)])

        explicit = {**boot, "reserve_start": 900, "reserve_size": 400}
        self.assertEqual(
            select_bios_recovery_area(image.fileno(), before, explicit, [(40, 900)], loader_required=True),
            (900, 400, [(1300, 1400), (1700, 2088)], None),
        )

    def test_physical_https_uses_only_approved_combined_extent(self):
        plan = sample_plan()
        plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
        plan["boot"].update(
            reserve_start=2674, reserve_size=400, workspace_source="explicit",
            write_qualification={"profile": {"scope": "platform"}},
        )
        with tempfile.TemporaryDirectory() as directory:
            loader = Path(directory) / "ipxe.lkrn"
            loader.write_bytes(b"L" * (20 * 512))
            with mock.patch("bootstrap.network_asset", return_value=loader):
                network, payload, start, separate = bootstrap.bios_network_payload(plan, Path(directory))
                self.assertEqual(network, ("ipxe.lkrn", f"(hd0){start}+20"))
                self.assertEqual(payload, loader.read_bytes())
                self.assertFalse(separate)
                self.assertGreater(start, plan["boot"]["reserve_start"])
                bootstrap.require_bios_size(plan, 174080, len(payload))
                with self.assertRaisesRegex(ValueError, "approved separate BIOS loader extent is too small"):
                    bootstrap.bios_network_payload(plan, Path(directory), separate=True)
                with self.assertRaisesRegex(ValueError, "BIOS core and loader need"):
                    bootstrap.require_bios_size(plan, 185000, len(payload))

    def test_physical_bios_preactivation_refuses_old_automatic_plan(self):
        plan = sample_plan()
        plan["boot"].update(
            reserve_start=2700, reserve_size=1296, workspace_source="emulator-auto",
            write_qualification={"profile": {"scope": "platform"}},
        )
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            with disk.open("wb") as image:
                image.truncate(4096 * 512)
                mbr = bytearray(512)
                struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
                os.pwrite(image.fileno(), mbr, 0)
            journal = mock.Mock()

            with self.assertRaisesRegex(ValueError, "explicitly approved reserve_start and reserve_size"):
                bootstrap.require_physical_bios_workspace(plan, disk, journal)

            journal.latest.assert_not_called()

    def test_physical_bios_preactivation_rejects_an_independent_loader_extent(self):
        plan = {"boot": {
            "write_qualification": {"profile": {"scope": "platform"}},
            "workspace_source": "explicit", "reserve_start": 900, "reserve_size": 300,
            "loader_start": 1500, "loader_size": 300,
        }}
        journal = mock.Mock()
        with self.assertRaisesRegex(ValueError, "loader must fit inside the explicitly approved recovery extent"):
            bootstrap.require_physical_bios_workspace(plan, Path("/unopened"), journal)
        journal.latest.assert_not_called()

    def test_physical_bios_preactivation_preserves_verified_legacy_replay(self):
        plan = sample_plan()
        plan["boot"].update(
            reserve_start=2700, reserve_size=1296,
            write_qualification={"profile": {"scope": "platform"}},
        )
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            with disk.open("wb") as image:
                image.truncate(4096 * 512)
                mbr = bytearray(512)
                struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, plan["boot"]["reserve_start"])
                os.pwrite(image.fileno(), mbr, 0)
            journal = mock.Mock()
            journal.latest.return_value = {"phase": "scheduled"}

            with mock.patch("bootstrap.require_bios_recovery") as recovery:
                bootstrap.require_physical_bios_workspace(plan, disk, journal)

            journal.latest.assert_called_once_with()
            recovery.assert_called_once_with(plan, disk)

    def test_bios_https_loader_uses_the_approved_lba_and_core_only_capacity(self):
        plan = sample_plan()
        plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
        plan["boot"].update(reserve_start=2674, reserve_size=400, loader_start=3100, loader_size=300)
        with tempfile.TemporaryDirectory() as directory:
            loader = Path(directory) / "ipxe.lkrn"
            loader.write_bytes(b"I" * (231 * 512))
            with mock.patch("bootstrap.network_asset", return_value=loader):
                combined, payload, combined_start, combined_separate = bootstrap.bios_network_payload(
                    plan, Path(directory),
                )
                separate, split_payload, split_start, separate_used = bootstrap.bios_network_payload(
                    plan, Path(directory), separate=True,
                )
                record = bootstrap.bios_artifact_record(plan, Path(directory), b"core",
                                                        loader_start=split_start)
                combined_record = bootstrap.bios_artifact_record(plan, Path(directory), b"core")
        self.assertEqual(combined, ("ipxe.lkrn", "(hd0)2824+231"))
        self.assertEqual(combined_start, 2824)
        self.assertFalse(combined_separate)
        self.assertEqual(separate, ("ipxe.lkrn", "(hd0)3100+231"))
        self.assertEqual(split_payload, payload)
        self.assertEqual(split_start, 3100)
        self.assertTrue(separate_used)
        self.assertEqual(record["loader_start"], 3100)
        self.assertNotIn("loader_start", combined_record)
        with self.assertRaisesRegex(ValueError, "the BIOS core and loader need"):
            bootstrap.require_bios_size(plan, 174080, len(payload))
        bootstrap.require_bios_size(plan, 174080, len(payload), loader_start=split_start)
        with self.assertRaisesRegex(ValueError, "separately approved BIOS loader extent"):
            bootstrap.require_bios_size(plan, 174080, 301 * 512, loader_start=split_start)

    def test_bios_mbr_requires_qualified_ownership_and_protects_grub_spans(self):
        before = {"label": "dos", "sector": 512, "partitions": [
            {"number": 1, "start": 2048, "size": 1000, "type": "filesystem"},
        ]}
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(2048 * 512)
        with self.assertRaisesRegex(ValueError, "signed, platform-qualified"):
            select_bios_recovery_area(image.fileno(), before, {"mode": "bios"}, [(1, 100)])

        self.assertEqual(select_bios_recovery_area(image.fileno(), before, {
            "mode": "bios", "write_qualification": {"profile": {"scope": "emulator"}},
            "mbr_embedding_owned": True,
        }, [(1, 200)]), (200, 1848, [], None))
        self.assertEqual(select_bios_recovery_area(image.fileno(), before, {
            "mode": "bios", "write_qualification": {"profile": {"scope": "platform"}}, "reserve_start": 300,
            "reserve_size": 1748,
        }, [(1, 200)]), (300, 1748, [], None))
        with self.assertRaisesRegex(ValueError, "overlaps the installed GRUB"):
            select_bios_recovery_area(image.fileno(), before, {
                "mode": "bios", "write_qualification": {"profile": {"scope": "platform"}}, "reserve_start": 100,
                "reserve_size": 1948,
            }, [(1, 200)])

    def test_bios_mbr_split_loader_requires_embedding_gap_ownership(self):
        before = {"label": "dos", "sector": 512, "partitions": [
            {"number": 1, "start": 2048, "size": 1000, "type": "filesystem"},
        ]}
        image = tempfile.TemporaryFile()
        self.addCleanup(image.close)
        image.truncate(2048 * 512)
        os.pwrite(image.fileno(), b"r" * (100 * 512), 700 * 512)
        os.pwrite(image.fileno(), b"s" * (848 * 512), 1200 * 512)
        manual = {"mode": "bios", "write_qualification": {"profile": {"scope": "emulator"}},
                  "reserve_start": 200, "reserve_size": 500}

        self.assertEqual(
            select_bios_recovery_area(image.fileno(), before, manual, [(1, 200)], loader_required=True),
            (200, 500, [(700, 800), (1200, 2048)], None),
        )
        self.assertEqual(
            select_bios_recovery_area(
                image.fileno(), before, {**manual, "mbr_embedding_owned": True},
                [(1, 200)], loader_required=True,
            ),
            (200, 500, [(700, 800), (1200, 2048)], (800, 1200)),
        )

    def test_bios_requires_the_active_recovery_core_and_loader_before_reconstruction(self):
        start = 2700
        plan = sample_plan()
        plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048, "type": BIOS_TYPE}]
        plan["boot"].update(reserve_start=start, reserve_size=4096 - start)
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        original = b"G" * 1024
        plan["boot"]["existing_grub"] = {"first_stage_sha256": grub_first_stage_digest(mbr),
                                            "extents": [[2048, 2050]], "sha256": digest(original)}
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, start)
        first = bytearray(512)
        struct.pack_into("<QHH", first, 500, start + 1, 1, 0x820)
        core = first + b"G" * 512
        loader = b"L" * 512
        guard = bios_guard_sector(plan)
        marker = json_bytes({"transaction": plan["transaction"], "selector": digest(core),
                             "loader": digest(loader), "loader_bytes": len(loader)})
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            with disk.open("w+b", buffering=0) as image:
                image.truncate(4096 * 512)

                def put(sector, data):
                    os.pwrite(image.fileno(), data, sector * 512)

                put(0, mbr)
                put(2048, original)
                put(start, core)
                put(guard - 1, loader)
                put(guard + 1, marker)
                bootstrap.require_bios_recovery(plan, disk)

                put(2049, b"!")
                with self.assertRaisesRegex(ValueError, "preserved production GRUB core changed"):
                    bootstrap.require_bios_recovery(plan, disk)
                put(2048, original)
                put(guard - 1, b"!")
                with self.assertRaisesRegex(ValueError, "recovery loader differs"):
                    bootstrap.require_bios_recovery(plan, disk)
                put(guard - 1, loader)
                put(start + 1, b"!")
                with self.assertRaisesRegex(ValueError, "recovery core differs"):
                    bootstrap.require_bios_recovery(plan, disk)
                put(start, core)
                mbr[20] = 1
                put(0, mbr)
                with self.assertRaisesRegex(ValueError, "first-stage boot code changed"):
                    bootstrap.require_bios_recovery(plan, disk)

    def test_bios_recovery_verifies_the_plan_bound_disjoint_loader(self):
        reserve_start = 2700
        loader_start = 2200
        plan = sample_plan()
        plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
        plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048, "type": BIOS_TYPE}]
        plan["boot"].update(reserve_start=reserve_start, reserve_size=4096 - reserve_start,
                            loader_start=loader_start, loader_size=16)
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        original = b"G" * 1024
        plan["boot"]["existing_grub"] = {"first_stage_sha256": grub_first_stage_digest(mbr),
                                          "extents": [[2048, 2050]], "sha256": digest(original)}
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, reserve_start)
        first = bytearray(512)
        struct.pack_into("<QHH", first, 500, reserve_start + 1, 1, 0x820)
        core = first + b"G" * 512
        loader = b"L" * 512
        guard = bios_guard_sector(plan)
        marker = json_bytes({"transaction": plan["transaction"], "selector": digest(core),
                             "loader": digest(loader), "loader_bytes": len(loader),
                             "loader_start": loader_start})
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            with disk.open("w+b", buffering=0) as image:
                image.truncate(4096 * 512)
                for sector, data in ((0, mbr), (2048, original), (reserve_start, core),
                                     (loader_start, loader), (guard + 1, marker)):
                    os.pwrite(image.fileno(), data, sector * 512)
                bootstrap.require_bios_recovery(plan, disk)

                os.pwrite(image.fileno(), b"!", loader_start * 512)
                with self.assertRaisesRegex(ValueError, "recovery loader differs"):
                    bootstrap.require_bios_recovery(plan, disk)
                os.pwrite(image.fileno(), loader, loader_start * 512)
                plan["boot"]["loader_start"] += 1
                with self.assertRaisesRegex(ValueError, "saved BIOS loader extent differs"):
                    bootstrap.require_bios_recovery(plan, disk)

    def test_bios_split_loader_preflight_checks_the_full_extent_before_writing(self):
        plan = sample_plan()
        plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
        plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048,
                                         "type": BIOS_TYPE}]
        plan["boot"].update(reserve_start=2700, reserve_size=4096 - 2700,
                            loader_start=2200, loader_size=16)
        plan["boot"]["existing_grub"] = {"extents": [[2048, 2050]]}
        payload = b"L" * 1024
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            disk.write_bytes(bytes(4096 * 512))
            fd = os.open(disk, os.O_RDWR)
            try:
                os.pwrite(fd, b"X", (2200 + 15) * 512)
                with self.assertRaisesRegex(ValueError, "approved separate BIOS loader extent is occupied"):
                    bootstrap.verify_bios_loader_extent(
                        fd, plan, 2200, payload, [[2048, 2050]], replay=False,
                    )
                self.assertEqual(os.pread(fd, 1, 2700 * 512), b"\0")
                self.assertEqual(os.pread(fd, 1, (2200 + 15) * 512), b"X")
                os.pwrite(fd, bytes(16 * 512), 2200 * 512)
                os.pwrite(fd, payload, 2200 * 512)
                bootstrap.verify_bios_loader_extent(
                    fd, plan, 2200, payload, [[2048, 2050]], replay=True,
                )
                os.pwrite(fd, b"!", 2200 * 512)
                with self.assertRaisesRegex(ValueError, "unexpected data during activation replay"):
                    bootstrap.verify_bios_loader_extent(
                        fd, plan, 2200, payload, [[2048, 2050]], replay=True,
                    )
                self.assertEqual(os.pread(fd, 1, 2700 * 512), b"\0")
            finally:
                os.close(fd)

    def test_bios_split_install_preflights_and_replays_after_power_loss(self):
        loader_start = 2200
        payload = b"L" * 1024
        legacy_exists = Path.exists
        calls = []

        def make_fixture(root, dirty_loader_tail=False):
            plan = sample_plan()
            plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
            plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048,
                                             "type": BIOS_TYPE}]
            mbr = bytearray(512)
            mbr[100:104] = b"GRUB"
            mbr[510:512] = b"\x55\xaa"
            struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
            original = bytearray(1024)
            struct.pack_into("<QHH", original, 500, 2049, 1, 0x820)
            plan["boot"].update(
                reserve_start=2700,
                reserve_size=4096 - 2700,
                loader_start=loader_start,
                loader_size=16,
                write_qualification={"profile": {}},
                existing_grub={
                    "core": 2048,
                    "extents": [[2048, 2049], [2049, 2050]],
                    "sha256": digest(original),
                    "first_stage_sha256": grub_first_stage_digest(mbr),
                    "first_stage": base64.b64encode(mbr).decode("ascii"),
                },
            )
            plan["approved_gpt_states"] = []
            images = root / "images"
            images.mkdir()
            core = b"C" * 1024
            (images / "bios-selector.bin").write_bytes(core)
            (images / "ipxe.lkrn").write_bytes(payload)
            record = bootstrap.bios_artifact_record(plan, images, core, loader_start=loader_start)
            (images / "bios-selector.json").write_bytes(json_bytes(record))
            disk = root / "target.raw"
            with disk.open("wb") as target:
                target.truncate(4096 * 512)
                os.pwrite(target.fileno(), mbr, 0)
                os.pwrite(target.fileno(), original, 2048 * 512)
                if dirty_loader_tail:
                    os.pwrite(target.fileno(), b"X", (loader_start + 15) * 512)
            options = type("Options", (), {
                "production_partition": None,
                "production_config": None,
                "image_uuid": None,
                "images": images,
            })()
            return plan, disk, options

        def run_install(plan, disk, options, directory):
            def exists(path):
                if os.fspath(path) == "/sys/firmware/efi":
                    return False
                return legacy_exists(path)

            def switch_and_record(*args):
                calls.append("switch")
                return switch(*args)

            network = ("ipxe.lkrn", f"(hd0){loader_start}+2")
            with mock.patch.object(Path, "exists", new=exists), \
                    mock.patch("bootstrap.bios_network_payload",
                               return_value=(network, payload, loader_start, True)), \
                    mock.patch("bootstrap.verify_bios_write_qualification",
                               side_effect=lambda *_args, **_kwargs: calls.append("qualified")), \
                    mock.patch("repart.verify_bios_write_qualification"), \
                    mock.patch("partition_table.verify_gpt_copy_state", side_effect=lambda *_args: calls.append("gpt")), \
                    mock.patch("bootstrap.switch_bios", side_effect=switch_and_record), \
                    mock.patch("bootstrap.fence_services"):
                bootstrap.install_bios(plan, disk, options, directory)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan, disk, options = make_fixture(root, dirty_loader_tail=True)
            before = disk.read_bytes()
            with self.assertRaisesRegex(ValueError, "approved separate BIOS loader extent is occupied"):
                run_install(plan, disk, options, root)
            self.assertEqual(disk.read_bytes(), before)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan, disk, options = make_fixture(root)
            calls.clear()
            switch = bootstrap.switch_bios
            persist = bootstrap.persist_at

            def cut_after_loader(fd, data, offset):
                calls.append(("write", offset))
                persist(fd, data, offset)
                if offset == loader_start * 512:
                    raise OSError("simulated power loss")

            with mock.patch("bootstrap.persist_at", side_effect=cut_after_loader):
                with self.assertRaisesRegex(OSError, "simulated power loss"):
                    run_install(plan, disk, options, root)
            mbr_after_cut = disk.read_bytes()[:512]
            self.assertEqual(struct.unpack_from("<Q", mbr_after_cut, BIOS_CORE_POINTER)[0], 2048)

            calls.clear()
            original_persist = bootstrap.persist_at

            def record_write(fd, data, offset):
                calls.append(("write", offset))
                return original_persist(fd, data, offset)

            with mock.patch("bootstrap.persist_at", side_effect=record_write):
                run_install(plan, disk, options, root)
            first_write = next(index for index, item in enumerate(calls) if isinstance(item, tuple))
            switch_index = calls.index("switch")
            self.assertEqual(calls[0], "qualified")
            self.assertEqual(calls[1], "gpt")
            self.assertLess(calls.index("gpt"), first_write)
            self.assertEqual(calls[switch_index - 2], "gpt")
            self.assertEqual(calls[switch_index - 1], "qualified")
            active = disk.read_bytes()
            self.assertEqual(struct.unpack_from("<Q", active, BIOS_CORE_POINTER)[0], 2700)
            run_install(plan, disk, options, root)
            self.assertEqual(disk.read_bytes(), active)

    def test_bios_production_handoff_rechecks_qualification_before_mbr_restore(self):
        plan = sample_plan()
        start = 2700
        plan["boot"].update(reserve_start=start, reserve_size=4096 - start)
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, start)
        plan["boot"]["existing_grub"] = {
            "first_stage_sha256": grub_first_stage_digest(mbr),
            "extents": [[2048, 2050]],
        }
        original_core = b"G" * 1024
        saved = {"transaction": plan["transaction"], "core": 2048, "spans": [[2048, 2050]],
                 "sha256": digest(original_core)}
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        disk = Path(temporary.name) / "target.raw"
        with disk.open("wb") as image:
            image.truncate(4096 * 512)
            os.pwrite(image.fileno(), mbr, 0)
            os.pwrite(image.fileno(), original_core, 2048 * 512)
            os.pwrite(image.fileno(), json_bytes(saved).ljust(512, b"\0"),
                      (bios_guard_sector(plan) + 1) * 512)

        events = []

        class CompletedJournal:
            def latest(self):
                return {"phase": "complete", "manifest": "verified"}

            def persist(self, phase, manifest):
                events.append(("persist", phase, manifest))

        with mock.patch("bootstrap.verify_running"), \
                mock.patch("bootstrap.verify_bios_write_qualification",
                           side_effect=lambda *_args, **_kwargs: events.append("qualified")), \
                mock.patch("bootstrap.switch_bios",
                           side_effect=lambda *_args: events.append("switch")):
            bootstrap.finish_boot(plan, disk, CompletedJournal())

        self.assertEqual(events[-2:], ["qualified", "switch"])

    def test_bios_loader_cleanup_replays_after_both_power_cut_boundaries(self):
        loader_start = 2200
        loader = b"L" * 512
        for cut_after in ("cleanup-intent", "loader-clear"):
            with self.subTest(cut_after=cut_after), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                plan = sample_plan()
                plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
                plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048,
                                                 "type": BIOS_TYPE}]
                plan["boot"].update(reserve_start=2700, reserve_size=4096 - 2700,
                                    loader_start=loader_start, loader_size=16,
                                    existing_grub={"extents": [[2048, 2050]]})
                disk = root / "target.raw"
                with disk.open("wb") as image:
                    image.truncate(4096 * 512)
                    image.seek(loader_start * 512)
                    image.write(loader)
                receipt_file = root / "boot-cleanup.json"
                receipt = {"loader_start": loader_start, "loader_bytes": len(loader),
                           "loader_sha256": digest(loader), "loader_clear_started": False}
                durable = bootstrap.durable_file
                if cut_after == "cleanup-intent":
                    with mock.patch("bootstrap.persist_at", side_effect=OSError("power cut")):
                        with self.assertRaisesRegex(OSError, "power cut"):
                            bootstrap.clear_bios_loader(plan, disk, receipt_file, receipt)
                else:
                    def cut_after_clear(path, data):
                        if json.loads(data).get("loader_cleared"):
                            raise OSError("power cut")
                        durable(path, data)

                    with mock.patch("bootstrap.durable_file", side_effect=cut_after_clear):
                        with self.assertRaisesRegex(OSError, "power cut"):
                            bootstrap.clear_bios_loader(plan, disk, receipt_file, receipt)
                saved_receipt = json.loads(receipt_file.read_bytes())
                self.assertTrue(saved_receipt["loader_clear_started"])
                bootstrap.clear_bios_loader(plan, disk, receipt_file, saved_receipt)
                self.assertTrue(json.loads(receipt_file.read_bytes())["loader_cleared"])
                with disk.open("rb") as image:
                    image.seek(loader_start * 512)
                    self.assertEqual(image.read(len(loader)), bytes(len(loader)))

    def test_bios_cleanup_verifies_the_production_boot_path_before_loader_clear(self):
        def fixture(root, selector_active=False, modified_first_stage=False):
            plan = sample_plan()
            plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
            plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048,
                                             "type": BIOS_TYPE}]
            plan["boot"].update(reserve_start=2700, reserve_size=4096 - 2700,
                                loader_start=2200, loader_size=16)
            mbr = bytearray(512)
            mbr[100:104] = b"GRUB"
            mbr[510:512] = b"\x55\xaa"
            pointer = plan["boot"]["reserve_start"] if selector_active else 2048
            struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, pointer)
            approved_mbr = bytes(mbr)
            if modified_first_stage:
                mbr[20] ^= 1
            original = bytearray(1024)
            struct.pack_into("<QHH", original, 500, 2049, 1, 0x820)
            plan["boot"]["existing_grub"] = {
                "first_stage_sha256": grub_first_stage_digest(approved_mbr),
                "extents": [[2048, 2050]],
                "sha256": digest(original),
            }
            selector = bytearray(512)
            struct.pack_into("<QHH", selector, 500, 2701, 1, 0x820)
            loader = b"L" * 512
            disk = root / "target.raw"
            with disk.open("wb") as image:
                image.truncate(4096 * 512)
                os.pwrite(image.fileno(), mbr, 0)
                os.pwrite(image.fileno(), original, 2048 * 512)
                if selector_active:
                    os.pwrite(image.fileno(), selector, 2700 * 512)
                os.pwrite(image.fileno(), loader, 2200 * 512)
            receipt_file = root / "boot-cleanup.json"
            receipt = {"original_core": 2048, "original_core_sha256": digest(original),
                       "loader_start": 2200, "loader_bytes": len(loader),
                       "loader_sha256": digest(loader), "loader_clear_started": False}
            return plan, disk, receipt_file, receipt, loader

        for selector_active, modified_first_stage, expected_error in (
            (True, False, "original BIOS bootloader changed"),
            (False, True, "first-stage boot code changed"),
        ):
            with self.subTest(selector_active=selector_active, modified_first_stage=modified_first_stage), \
                    tempfile.TemporaryDirectory() as directory:
                plan, disk, receipt_file, receipt, loader = fixture(
                    Path(directory), selector_active, modified_first_stage,
                )
                with (mock.patch("bootstrap.verify_bios_write_qualification"),
                      mock.patch("bootstrap.clear_bios_loader") as clear):
                    with self.assertRaisesRegex(ValueError, expected_error):
                        bootstrap.clear_bios_boot_storage(plan, disk, receipt_file, receipt)
                clear.assert_not_called()
                with disk.open("rb") as image:
                    image.seek(2200 * 512)
                    self.assertEqual(image.read(len(loader)), loader)

        with tempfile.TemporaryDirectory() as directory:
            plan, disk, receipt_file, receipt, loader = fixture(Path(directory))
            with mock.patch("bootstrap.verify_bios_write_qualification"):
                bootstrap.clear_bios_boot_storage(plan, disk, receipt_file, receipt)
            self.assertTrue(json.loads(receipt_file.read_bytes())["loader_cleared"])
            with disk.open("rb") as image:
                image.seek(2200 * 512)
                self.assertEqual(image.read(len(loader)), bytes(len(loader)))
                image.seek(2700 * 512)
                self.assertEqual(image.read((4096 - 2700) * 512), bytes((4096 - 2700) * 512))

    def test_unactivated_bios_cleanup_requires_both_raw_journals_and_original_boot(self):
        plan = sample_plan()
        plan["before"]["partitions"][0]["type"] = BIOS_TYPE
        plan["boot"].update(reserve_start=2300, reserve_size=700)
        original_gpt = {"primary": "a" * 64, "backup": "b" * 64}
        plan["approved_gpt_states"] = [original_gpt, {"primary": "c" * 64, "backup": "d" * 64}]
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        original = bytearray(1024)
        struct.pack_into("<QHH", original, 500, 2049, 1, 0x820)
        plan["boot"]["existing_grub"] = {
            "core": 2048, "first_stage": base64.b64encode(mbr).decode("ascii"),
            "first_stage_sha256": grub_first_stage_digest(mbr),
            "extents": [[2048, 2049], [2049, 2050]], "sha256": digest(original),
        }
        selector = bytearray(1024)
        struct.pack_into("<QHH", selector, 500, 2301, 1, 0x820)
        saved = {"transaction": plan["transaction"], "core": 2048, "spans": plan["boot"]["existing_grub"]["extents"],
                 "sha256": digest(original), "selector": digest(selector)}
        guard = bios_guard_sector(plan)
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "disk"
            with disk.open("wb") as image:
                image.truncate(5000 * 512)
                os.pwrite(image.fileno(), mbr, 0)
                os.pwrite(image.fileno(), original, 2048 * 512)
                os.pwrite(image.fileno(), selector, 2300 * 512)
                os.pwrite(image.fileno(), json_bytes(saved).ljust(512, b"\0"), (guard + 1) * 512)
            journal = Journal(plan, disk)
            with mock.patch("repart.verify_bios_write_qualification"):
                journal.persist("scheduled", initial=True)
            record = journal.latest()
            with (mock.patch("bootstrap.verify_running"), mock.patch("production.unactivated_fence"),
                  mock.patch("bootstrap.resolved_members", return_value=[(target_members(plan)[0], disk)]),
                  mock.patch("partition_table.verify_gpt_copy_state", return_value=original_gpt) as verify_gpt):
                _, _, proof = bootstrap.require_unactivated_bios(plan, disk, record)
                verify_gpt.assert_called_once_with(disk, 512, 5000, [original_gpt])
                verify_gpt.return_value = {"primary": original_gpt["primary"]}
                with self.assertRaisesRegex(ValueError, "original GPT copy is missing"):
                    bootstrap.require_unactivated_bios(plan, disk, record)
                verify_gpt.return_value = original_gpt
                with disk.open("rb+") as image:
                    os.pwrite(image.fileno(), struct.pack("<Q", 2300), BIOS_CORE_POINTER)
                with self.assertRaisesRegex(ValueError, "original BIOS boot path differs"):
                    bootstrap.require_unactivated_bios(plan, disk, record)
                with disk.open("rb+") as image:
                    os.pwrite(image.fileno(), mbr, 0)
                with journal.files() as slots:
                    path, offset = slots[1]
                journal.write_record(path, offset, bytes(SLOT_SIZE))
                with self.assertRaisesRegex(ValueError, "two initial BIOS journal copies do not agree"):
                    bootstrap.require_unactivated_bios(plan, disk, record)
                receipt = {"unactivated": True, "original_core": 2048, "original_core_sha256": digest(original),
                           **proof}
                receipt_file = Path(directory) / "boot-cleanup.json"
                with mock.patch("bootstrap.verify_bios_write_qualification"):
                    with disk.open("rb+") as image:
                        os.pwrite(image.fileno(), b"changed", (2300 + 10) * 512)
                    with self.assertRaisesRegex(ValueError, "storage changed after cancellation began"):
                        bootstrap.clear_bios_boot_storage(plan, disk, receipt_file, receipt)
                    with disk.open("rb+") as image:
                        self.assertEqual(os.pread(image.fileno(), 7, (2300 + 10) * 512), b"changed")
                        os.pwrite(image.fileno(), bytes(512), (2300 + 10) * 512)
                    bootstrap.clear_bios_boot_storage(plan, disk, receipt_file, receipt)
                    bootstrap.clear_bios_boot_storage(plan, disk, receipt_file, receipt)
                with disk.open("rb") as image:
                    self.assertEqual(os.pread(image.fileno(), 700 * 512, 2300 * 512), bytes(700 * 512))
                    self.assertEqual(os.pread(image.fileno(), 512, 0), mbr)

    def test_unactivated_bios_cleanup_keeps_durable_receipt_across_retries(self):
        plan = sample_plan()
        record = {"phase": "scheduled", "manifest": None}
        journal = mock.Mock()
        journal.latest.return_value = record
        saved = {"core": 2048, "sha256": "b" * 64}
        proof = {"reserve_sector_sha256": ["c" * 64]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt_file = root / plan["transaction"] / "boot-cleanup.json"
            with (mock.patch("bootstrap.Path", side_effect=lambda *parts: root.joinpath(*parts[1:])),
                  mock.patch("bootstrap.require_unactivated_bios", return_value=(saved, None, proof)) as qualify,
                  mock.patch("bootstrap.verify_running") as verify,
                  mock.patch("production.cleanup", side_effect=[OSError("during service cleanup"), None]) as units,
                  mock.patch("bootstrap.clear_bios_boot_storage", side_effect=[OSError("during sector clear"), None]) as clear,
                  mock.patch("bootstrap.claim_targets") as claim):
                disk = root / "disk"
                with self.assertRaisesRegex(OSError, "during service cleanup"):
                    bootstrap.cleanup_boot(plan, disk, journal)
                saved_receipt = json.loads(receipt_file.read_text())
                self.assertFalse(saved_receipt["services_cleaned"])
                self.assertEqual(saved_receipt["status"], "cleanup pending")
                self.assertEqual(saved_receipt["reserve_sector_sha256"], proof["reserve_sector_sha256"])
                claim.assert_not_called()
                with self.assertRaisesRegex(OSError, "during sector clear"):
                    bootstrap.cleanup_boot(plan, disk, journal)
                self.assertTrue(json.loads(receipt_file.read_text())["services_cleaned"])
                claim.assert_not_called()
                bootstrap.cleanup_boot(plan, disk, journal)
                bootstrap.cleanup_boot(plan, disk, journal)
                terminal = json.loads(receipt_file.read_text())
                self.assertEqual((terminal["phase"], terminal["status"]), ("aborted", "complete"))
                self.assertNotIn("reserve_sector_sha256", terminal)
                qualify.assert_called_once_with(plan, disk, record)
                journal.latest.assert_called_once_with()
                self.assertEqual((verify.call_count, units.call_count, clear.call_count), (3, 2, 2))
                self.assertEqual(claim.call_args_list, [mock.call(plan, release=True)] * 2)

    def test_bios_selector_binds_the_native_production_stage(self):
        plan = sample_plan()
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        plan["boot"]["existing_grub"] = {
            "core": 2048, "first_stage_sha256": grub_first_stage_digest(mbr),
            "first_stage": base64.b64encode(mbr).decode("ascii"),
        }
        config, modules, _ = bootstrap.selector(plan, None, image_uuid="7E10-22AA")
        self.assertIn("chainloader (memdisk)/production.mbr", config)
        self.assertIn("set root=hd0", config)
        self.assertIn("chain", modules)
        self.assertTrue({"search", "part_gpt", "part_msdos", "fat"} <= set(modules))
        self.assertNotIn("configfile", modules)
        _, remote_modules, _ = bootstrap.selector(plan, None, network=("ipxe.lkrn", "(hd0)2650+230"))
        self.assertTrue({"chain", "true"} <= set(remote_modules))
        self.assertFalse({"search", "part_gpt", "part_msdos", "fat"}.intersection(remote_modules))
        self.assertEqual(bootstrap.approved_bios_first_stage(plan), mbr)
        mbr[99] = 1
        plan["boot"]["existing_grub"]["first_stage"] = base64.b64encode(mbr).decode("ascii")
        with self.assertRaisesRegex(ValueError, "first-stage bytes do not match"):
            bootstrap.approved_bios_first_stage(plan)

    def test_bios_candidate_uses_the_approved_filesystem_trial_file(self):
        plan = sample_plan()
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        plan["boot"]["existing_grub"] = {
            "core": 2048, "first_stage_sha256": grub_first_stage_digest(mbr),
            "first_stage": base64.b64encode(mbr).decode("ascii"),
        }
        production = ("12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "xfs")
        plan["boot"]["production_grub"] = {
            "uuid": production[0], "config": production[1], "filesystem": production[2],
        }
        environment = bootstrap.bios_trial_environment(plan, production)
        config, modules, _ = bootstrap.selector(
            plan, None, network=("ipxe.lkrn", "(hd0)2650+230"), candidate_env=environment,
        )
        candidate = config[config.index(f'if [ "$rp_a" = "{plan["transaction"]}-candidate"'):
                            config.index("echo 'repart: selecting maintenance'")]
        self.assertIn(f"search --no-floppy --fs-uuid --set=repart_trial_root {environment['uuid']}", candidate)
        self.assertIn(f'load_env --file="($repart_trial_root){environment["path"]}" repart_trial', candidate)
        self.assertIn(f'set repart_trial={plan["transaction"]}-consumed', candidate)
        self.assertIn(f'if [ "$repart_trial" = "{plan["transaction"]}-consumed" ]; then', candidate)
        self.assertIn("save_env --file=", candidate)
        self.assertNotIn("(hd0)2+1", candidate)
        self.assertIn("chainloader (memdisk)/production.mbr", config)
        self.assertTrue({"chain", "search", "part_gpt", "part_msdos", "xfs", "true"} <= set(modules))
        with self.assertRaisesRegex(ValueError, "changed since BIOS plan approval"):
            bootstrap.bios_trial_environment(plan, (production[0], production[1], "ext4"))
        with self.assertRaisesRegex(ValueError, "qualified only on ext4 and XFS"):
            bootstrap.bios_trial_environment(plan, (production[0], production[1], "vfat"))

    def test_bios_v2_install_revalidates_and_saves_the_trial_filesystem_identity(self):
        plan = sample_plan()
        plan["recovery"] = {"source": "https", "url": "https://example.invalid"}
        plan["before"]["partitions"] = [{"number": 1, "start": 2048, "size": 2048, "type": BIOS_TYPE}]
        plan["boot"].update(reserve_start=2700, reserve_size=4096 - 2700, loader_start=2200,
                            loader_size=16, write_qualification={"profile": {}})
        mbr = bytearray(512)
        mbr[100:104] = b"GRUB"
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        original = bytearray(1024)
        struct.pack_into("<QHH", original, 500, 2049, 1, 0x820)
        plan["boot"]["existing_grub"] = {
            "core": 2048, "extents": [[2048, 2049], [2049, 2050]], "sha256": digest(original),
            "first_stage_sha256": grub_first_stage_digest(mbr),
            "first_stage": base64.b64encode(mbr).decode("ascii"),
        }
        plan["approved_gpt_states"] = []
        production = ("12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "xfs")
        trial_env = bootstrap.bios_trial_environment(plan, production)
        payload = b"L" * 1024
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            images = root / "images"
            images.mkdir()
            core = b"C" * 1024
            (images / "bios-selector.bin").write_bytes(core)
            (images / "ipxe.lkrn").write_bytes(payload)
            (images / "bios-selector.json").write_bytes(json_bytes(
                bootstrap.bios_artifact_record(plan, images, core, loader_start=2200, trial_env=trial_env)
            ))
            disk = root / "target.raw"
            with disk.open("wb") as target:
                target.truncate(4096 * 512)
                os.pwrite(target.fileno(), mbr, 0)
                os.pwrite(target.fileno(), original, 2048 * 512)
            options = type("Options", (), {
                "production_partition": None, "production_config": None,
                "image_uuid": None, "images": images,
            })()
            events = []
            journal = mock.Mock()
            journal.persist.side_effect = lambda *_args, **_kwargs: events.append("journal")
            switch = bootstrap.switch_bios

            def switch_and_record(*args):
                events.append("switch")
                return switch(*args)

            persist = bootstrap.persist_at

            def record_write(*args):
                events.append("disk-write")
                return persist(*args)

            def require_absent(*_args):
                events.append("trial-preflight")

            legacy_exists = Path.exists
            def exists(path):
                return False if os.fspath(path) == "/sys/firmware/efi" else legacy_exists(path)

            with mock.patch.object(Path, "exists", new=exists), \
                    mock.patch("bootstrap.bios_production_spec", return_value=production), \
                    mock.patch("bootstrap.require_bios_trial_file_absent", side_effect=require_absent), \
                    mock.patch("bootstrap.bios_network_payload",
                               return_value=(("ipxe.lkrn", "(hd0)2200+2"), payload, 2200, True)), \
                    mock.patch("bootstrap.verify_bios_write_qualification"), \
                    mock.patch("repart.verify_bios_write_qualification"), \
                    mock.patch("partition_table.verify_gpt_copy_state"), \
                    mock.patch("bootstrap.fence_services", side_effect=lambda *_args, **_kwargs: events.append("fence")), \
                    mock.patch("bootstrap.switch_bios", side_effect=switch_and_record), \
                    mock.patch("bootstrap.persist_at", side_effect=record_write), \
                    mock.patch("bootstrap.Journal", return_value=journal):
                bootstrap.install_bios(plan, disk, options, root)

            self.assertLess(events.index("trial-preflight"), events.index("disk-write"))
            self.assertLess(events.index("fence"), events.index("switch"))
            self.assertEqual(struct.unpack_from("<Q", disk.read_bytes(), BIOS_CORE_POINTER)[0], 2700)
            marker_offset = (bios_guard_sector(plan) + 1) * 512
            saved = json.loads(disk.read_bytes()[marker_offset:marker_offset + 512].rstrip(b"\0"))
            self.assertEqual(saved["trial"], [trial_env["uuid"], trial_env["config"], trial_env["filesystem"]])
            self.assertEqual(bootstrap.normalize_bios_install_record(plan, saved)["trial_env"], trial_env)
            self.assertLessEqual(len(json_bytes(saved)) + 1, 512)
            journal.persist.assert_called_once_with("scheduled", initial=True)

    def test_bios_trial_install_record_fits_one_sector_for_local_and_https(self):
        plan = sample_plan()
        trial = ["12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "xfs"]
        for spans in ([[2048, 2050]], [[2048, 2049], [2049, 2050]]):
            for https in (False, True):
                with self.subTest(spans=spans, https=https):
                    saved = {
                        "transaction": plan["transaction"], "core": 2048, "spans": spans,
                        "sha256": "a" * 64, "selector": "b" * 64, "loader": "c" * 64,
                        "loader_bytes": 1024 if https else 0, "trial": trial,
                    }
                    if https:
                        saved["loader_start"] = 2200
                    self.assertLessEqual(len(json_bytes(saved)) + 1, 512)

    def test_build_bios_binds_the_live_production_grub_filesystem(self):
        plan = sample_plan()
        plan["recovery"] = {"source": "local", "uuid": "7E10-22AA"}
        mbr = bytearray(512)
        mbr[510:512] = b"\x55\xaa"
        struct.pack_into("<Q", mbr, BIOS_CORE_POINTER, 2048)
        plan["boot"]["existing_grub"] = {
            "core": 2048, "first_stage_sha256": grub_first_stage_digest(mbr),
            "first_stage": base64.b64encode(mbr).decode("ascii"),
        }
        production = ("12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "ext4")
        with tempfile.TemporaryDirectory() as directory:
            images = Path(directory)
            (images / "vmlinuz").write_bytes(b"kernel")
            (images / "initramfs.img").write_bytes(b"initramfs")
            options = type("Options", (), {"images": images, "modules": None})()
            with mock.patch("bootstrap.disk_path", return_value=Path("/dev/test")), \
                    mock.patch("bootstrap.bios_production_spec", return_value=production), \
                    mock.patch("bootstrap.require_bios_trial_file_absent") as preflight, \
                    mock.patch("bootstrap.compile_bios_selector",
                               return_value=(b"selector", b"", None, None)) as compile_selector:
                bootstrap.build_bios(plan, options)
            expected = bootstrap.bios_trial_environment(plan, production)
            compile_selector.assert_called_once()
            self.assertEqual(compile_selector.call_args.kwargs["candidate_env"], expected)
            preflight.assert_called_once_with(plan, Path("/dev/test"), expected)
            saved = json.loads((images / "bios-selector.json").read_bytes())
            self.assertEqual(saved["version"], 2)
            self.assertEqual(saved["trial_env"], expected)

    def test_bios_candidate_trial_file_is_durable_allocated_and_retry_safe(self):
        plan = sample_plan()
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        environment = bootstrap.bios_trial_environment(
            plan, (filesystem_uuid, "/boot/grub2/grub.cfg", "xfs"),
        )
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            config = root / environment["config"].lstrip("/")
            config.parent.mkdir(parents=True)
            config.write_text("linux /vmlinuz\n", encoding="ascii")

            @contextlib.contextmanager
            def mounted(*_args):
                yield root

            node = Path("/dev/repart-trial-test")
            with mock.patch("bootstrap.resolve_uuid", return_value=node), \
                    mock.patch("bootstrap.partition_nodes", return_value={2: node}), \
                    mock.patch("bootstrap.signatures", return_value={"UUID": filesystem_uuid, "TYPE": "xfs"}), \
                    mock.patch("bootstrap.mounted", side_effect=mounted), \
                    mock.patch("bootstrap._sync_filesystem"):
                bootstrap.write_bios_trial_environment(plan, "/dev/test", environment)
                path = root / environment["path"].lstrip("/")
                self.assertEqual(path.stat().st_size, 1024)
                self.assertGreaterEqual(path.stat().st_blocks * 512, 1024)
                self.assertEqual(path.read_bytes(), bootstrap.bios_trial_data(plan, "once"))

                path.write_bytes(bootstrap.bios_trial_data(plan, "once")[:31])
                bootstrap.write_bios_trial_environment(plan, "/dev/test", environment)
                self.assertEqual(path.read_bytes(), bootstrap.bios_trial_data(plan, "once"))

                path.write_bytes(bootstrap.bios_trial_data(plan, "consumed"))
                bootstrap.write_bios_trial_environment(plan, "/dev/test", environment, retry=True)
                self.assertEqual(path.read_bytes(), bootstrap.bios_trial_data(plan, "once"))

                path.write_bytes(b"unrelated contents")
                with self.assertRaisesRegex(ValueError, "unexpected contents"):
                    bootstrap.write_bios_trial_environment(plan, "/dev/test", environment)
                self.assertEqual(path.read_bytes(), b"unrelated contents")
                bootstrap.write_bios_trial_environment(plan, "/dev/test", environment, retry=True)
                self.assertEqual(path.read_bytes(), bootstrap.bios_trial_data(plan, "once"))

                path.write_bytes(bootstrap.bios_trial_data(plan, "consumed"))
                receipt_file = root / "boot-cleanup.json"
                receipt = {"phase": "complete", "trial_env": environment}
                with mock.patch("bootstrap.capture", side_effect=[str(root), "xfs", "rw,relatime"] * 2), \
                        mock.patch("bootstrap.mounted") as mount:
                    bootstrap.clear_bios_trial_environment(plan, "/dev/test", receipt_file, receipt)
                    mount.assert_not_called()
                self.assertFalse(path.exists())
                self.assertTrue(receipt["trial_clear_started"])
                self.assertTrue(receipt["trial_cleared"])
                bootstrap.clear_bios_trial_environment(plan, "/dev/test", receipt_file, receipt)

    def test_bios_trial_cleanup_refuses_a_parent_symlink_escape(self):
        plan = sample_plan()
        filesystem_uuid = "12345678-1234-1234-1234-123456789abc"
        environment = bootstrap.bios_trial_environment(
            plan, (filesystem_uuid, "/boot/grub2/grub.cfg", "xfs"),
        )
        with tempfile.TemporaryDirectory(dir="/tmp") as directory, \
                tempfile.TemporaryDirectory(dir="/tmp") as outside_directory:
            root = Path(directory)
            config_dir = root / "boot/grub2"
            config_dir.mkdir(parents=True)
            (config_dir / "grub.cfg").write_text("linux /vmlinuz\n", encoding="ascii")
            outside = Path(outside_directory)
            (outside / "grub.cfg").write_text("linux /vmlinuz\n", encoding="ascii")
            outside_file = outside / Path(environment["path"]).name
            outside_file.write_bytes(bootstrap.bios_trial_data(plan, "consumed"))
            config_dir.rename(root / "boot/grub2-original")
            config_dir.symlink_to(outside, target_is_directory=True)
            node = Path("/dev/repart-trial-test")
            receipt = {"phase": "complete", "trial_env": environment}
            with mock.patch("bootstrap.resolve_uuid", return_value=node), \
                    mock.patch("bootstrap.partition_nodes", return_value={2: node}), \
                    mock.patch("bootstrap.signatures", return_value={"UUID": filesystem_uuid, "TYPE": "xfs"}), \
                    mock.patch("bootstrap.capture", side_effect=[str(root), "xfs", "rw,relatime"]), \
                    mock.patch("bootstrap.mounted") as mount:
                with self.assertRaisesRegex(ValueError, "escaped its filesystem"):
                    bootstrap.clear_bios_trial_environment(plan, "/dev/test", root / "receipt.json", receipt)
                mount.assert_not_called()
            self.assertEqual(outside_file.read_bytes(), bootstrap.bios_trial_data(plan, "consumed"))

    def test_bios_candidate_writes_file_marker_before_candidate_checkpoint(self):
        plan = sample_plan()
        environment = bootstrap.bios_trial_environment(
            plan, ("12345678-1234-1234-1234-123456789abc", "/boot/grub2/grub.cfg", "xfs"),
        )
        record = {"phase": "restored", "manifest": {"generation": "verified"}}
        journal = mock.Mock()
        journal.latest.return_value = record
        events = []
        with mock.patch("bootstrap.require_geometry"), \
                mock.patch("bootstrap.require_bios_recovery", return_value={"trial_env": environment}), \
                mock.patch("bootstrap.write_bios_trial_environment",
                           side_effect=lambda *_args, **_kwargs: events.append("trial-file")) as write_trial:
            journal.persist.side_effect = lambda *_args: events.append("candidate-checkpoint")
            bootstrap.authorize_candidate(plan, "/dev/test", journal)
        self.assertEqual(events, ["trial-file", "candidate-checkpoint"])
        write_trial.assert_called_once_with(plan, "/dev/test", environment, retry=False)
        journal.persist.assert_called_once_with("candidate", record["manifest"])

    def test_bios_v1_candidate_replay_retains_legacy_raw_marker(self):
        plan = sample_plan()
        record = {"phase": "restored", "manifest": {"generation": "legacy"}}
        journal = mock.Mock()
        journal.latest.return_value = record
        with tempfile.TemporaryDirectory() as directory:
            disk = Path(directory) / "target.raw"
            disk.write_bytes(bytes(4096 * 512))
            with mock.patch("bootstrap.require_geometry"), \
                    mock.patch("bootstrap.require_bios_recovery", return_value={}):
                bootstrap.authorize_candidate(plan, disk, journal)
            attempt = plan["boot"]["reserve_start"] + plan["boot"]["reserve_size"] - (2 * SLOT_SIZE // 512) - 1
            with disk.open("rb") as target:
                target.seek(attempt * 512)
                self.assertEqual(target.read(512), bootstrap.bios_trial_data(plan, "once")[:512])
            journal.persist.assert_called_once_with("candidate", record["manifest"])

    def test_cloud_init_guard_protects_approved_root_gap_and_refuses_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            cloud = root / "usr/bin/cloud-init"
            cloud.parent.mkdir(parents=True)
            cloud.touch()
            device = Path("/dev/test2")
            before = sample_plan()["before"]
            after = {**before, "partitions": [
                before["partitions"][0], {**before["partitions"][1], "size": 1024},
            ]}
            with mock.patch("repart.cloud_growpart_policy") as probe:
                self.assertIsNone(root_growth_guard(before, before, device, {2: device}, root=root))
                probe.assert_not_called()
            with mock.patch("repart.cloud_growpart_policy", return_value=["auto", ["/"], False]), \
                    mock.patch("repart.signatures", return_value={"TYPE": "ext4", "UUID": "root"}):
                self.assertEqual(root_growth_guard(before, after, device, {2: device}, root=root),
                                 {"partition": 2, "type": "ext4", "uuid": "root"})
            with mock.patch("repart.cloud_growpart_policy", return_value=["auto", ["/"], True]):
                with self.assertRaisesRegex(ValueError, "disable custom cloud-init"):
                    root_growth_guard(before, after, device, {2: device}, root=root)
            filled_root = {**before, "partitions": [
                {**before["partitions"][0], "start": 2000}, before["partitions"][1],
            ]}
            with mock.patch("repart.cloud_growpart_policy") as probe:
                self.assertIsNone(root_growth_guard(before, filled_root, device, {2: device}, root=root))
                probe.assert_not_called()

    def test_cloud_init_guard_reads_the_effective_policy_for_installed_version(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "cloud-init"
            program.write_text("#!/usr/bin/python2 -s\n")
            with mock.patch("repart.run", side_effect=[
                "/usr/bin/cloud-init 19.3\n", '["auto", ["/"], true]\n',
            ]) as probe:
                self.assertEqual(cloud_growpart_policy(program), ["auto", ["/"], True])
                self.assertEqual(probe.call_args_list[1][0][:3], ("/usr/bin/python2", "-Es", "-c"))
            program.write_text("#!/usr/bin/python3\n")
            with mock.patch("repart.run", side_effect=[
                "/usr/bin/cloud-init 23.4\n", '["off", ["/"], false]\n',
            ]) as probe:
                self.assertEqual(cloud_growpart_policy(program), ["off", ["/"], False])
                self.assertEqual(probe.call_args_list[1][0][:3], ("/usr/bin/python3", "-Es", "-c"))
                source = probe.call_args_list[1][0][3]
                self.assertIn("from cloudinit.config.modules import Modules", source)
                self.assertIn("from cloudinit.settings import CFG_ENV_NAME", source)
                self.assertIn("stage.datasource = cached_datasource", source)
                self.assertIn("stage._reset()", source)
                self.assertIn("cfg = Modules(stage).cfg.get('growpart', {})", source)
                self.assertNotIn("merged_cfg", source)
                self.assertNotIn("stage.fetch(", source)
                self.assertIn("vendor2_cloud_config", source)
                self.assertIn("vendor_cloud_config", source)
            with mock.patch("repart.run", side_effect=["/usr/bin/cloud-init 19.3\n", ""]):
                with self.assertRaisesRegex(ValueError, "cannot verify.*growpart policy"):
                    cloud_growpart_policy(program)

    def test_cloud_init_probe_merges_instance_policy_and_rejects_unbound_config(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            self.skipTest("cloud-init cache ownership probe requires root")
        with tempfile.TemporaryDirectory(dir="/root") as directory:
            root = Path(directory)
            cloud_dir = root / "var/lib/cloud"
            instance_dir = cloud_dir / "instances/current"
            instance_dir.mkdir(parents=True)
            cache = instance_dir / "obj.pkl"
            cache.touch()
            cache.chmod(0o600)
            instance_id = root / "instance-id"
            instance_id.write_text("current-id\n")
            fetch_calls = []
            module_calls = []
            probe_errors = []
            system_growpart = {"mode": "off", "devices": [], "ignore_growroot_disabled": False}
            instance_growpart = {"mode": "auto", "devices": ["/"]}

            class FakeDatasource:
                def get_instance_id(self):
                    return "cached-id"

            class FakePaths:
                def __init__(self):
                    self.cloud_dir = str(cloud_dir)

                def get_ipath_cur(self, name):
                    return str(cache if name == "obj_pkl" else instance_dir / name)

                def get_runpath(self, name):
                    return str(instance_id)

            paths = FakePaths()

            class FakeInit:
                def __init__(self):
                    self.paths = paths
                    self.datasource = None

                def _restore_from_cache(self):
                    return FakeDatasource()

                def fetch(self, **kwargs):
                    fetch_calls.append(kwargs)

                def _reset(self):
                    pass

            class FakeModules:
                def __init__(self, stage):
                    module_calls.append(stage)
                    effective = dict(system_growpart)
                    effective.update(instance_growpart)
                    self.cfg = {"growpart": effective}

            cloudinit = types.ModuleType("cloudinit")
            cloudinit.__path__ = []
            stages = types.ModuleType("cloudinit.stages")
            stages.Init = FakeInit
            config = types.ModuleType("cloudinit.config")
            config.__path__ = []
            modules = types.ModuleType("cloudinit.config.modules")
            modules.Modules = FakeModules
            settings = types.ModuleType("cloudinit.settings")
            settings.CFG_ENV_NAME = "CLOUD_CFG"
            cloudinit.stages = stages
            cloudinit.config = config
            cloudinit.settings = settings
            config.modules = modules
            program = root / "cloud-init"
            program.write_text("#!/usr/bin/python3\n")

            def run_probe(*arguments, **kwargs):
                if arguments[1] == "--version":
                    return "/usr/bin/cloud-init 23.4\n"
                output = io.StringIO()
                try:
                    with contextlib.redirect_stdout(output):
                        exec(arguments[3], {"__name__": "__main__"})
                except SystemExit as exc:
                    probe_errors.append(str(exc))
                    raise subprocess.CalledProcessError(1, arguments, stderr=str(exc))
                return output.getvalue()

            with mock.patch.dict(sys.modules, {
                "cloudinit": cloudinit,
                "cloudinit.stages": stages,
                "cloudinit.config": config,
                "cloudinit.config.modules": modules,
                "cloudinit.settings": settings,
            }), mock.patch("repart.run", side_effect=run_probe), \
                    mock.patch.object(sys, "path", ["/safe"] + sys.path[1:]):
                with mock.patch.dict(os.environ, {}, clear=True):
                    with self.assertRaisesRegex(ValueError, "cannot verify.*growpart policy"):
                        cloud_growpart_policy(program)
                with mock.patch.dict(os.environ, {"CLOUD_CFG": "/tmp/off.yml"}):
                    with self.assertRaisesRegex(ValueError, "bind the environment override"):
                        cloud_growpart_policy(program)
                instance_id.write_text("cached-id\n")
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(cloud_growpart_policy(program), ["auto", ["/"], False])
                system_growpart.update({"mode": "auto", "devices": ["/"]})
                instance_growpart.clear()
                instance_growpart.update({"mode": "off"})
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(cloud_growpart_policy(program), ["off", ["/"], False])

            self.assertEqual(fetch_calls, [])
            self.assertEqual(len(module_calls), 2)
            self.assertEqual(probe_errors, [
                "cloud-init datasource cache does not match the current instance",
                "cloud-init environment config cannot be matched to production boot",
            ])

    def test_cloud_init_policy_explains_missing_runpath_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "cloud-init"
            program.write_text("#!/usr/bin/python3\n")
            missing_identity = subprocess.CalledProcessError(
                1, "cloud-init probe", stderr="cloud-init has no current instance ID\n")
            with mock.patch("repart.run", side_effect=["/usr/bin/cloud-init 23.4\n", missing_identity]):
                with self.assertRaisesRegex(ValueError, "available only on the running host"):
                    cloud_growpart_policy(program)

    def test_cloud_init_guard_uses_effective_instance_policy_for_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            cloud = root / "usr/bin/cloud-init"
            cloud.parent.mkdir(parents=True)
            cloud.touch()
            device = Path("/dev/test2")
            before = sample_plan()["before"]
            after = {**before, "partitions": [
                before["partitions"][0], {**before["partitions"][1], "size": 1024},
            ]}

            # System config says off, but the cached instance config enables
            # growth. The effective module setting must keep the guard enabled.
            with mock.patch("repart.cloud_growpart_policy", return_value=["auto", ["/"], False]), \
                    mock.patch("repart.signatures", return_value={"TYPE": "ext4", "UUID": "root"}):
                self.assertEqual(root_growth_guard(before, after, device, {2: device}, root=root),
                                 {"partition": 2, "type": "ext4", "uuid": "root"})

            # A user-data opt-out overrides a system default; do not add a
            # cloud-init guard when the effective module policy is off.
            with mock.patch("repart.cloud_growpart_policy", return_value=["off", ["/"], False]):
                self.assertIsNone(root_growth_guard(before, after, device, {2: device}, root=root))

            # An instance override that ignores the marker cannot be fenced by
            # the growth guard and must be rejected during planning.
            with mock.patch("repart.cloud_growpart_policy", return_value=["auto", ["/"], True]):
                with self.assertRaisesRegex(ValueError, "disable custom cloud-init"):
                    root_growth_guard(before, after, device, {2: device}, root=root)

    def test_cloud_init_guard_is_replayable_and_preserves_existing_opt_out(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            etc = root / "etc"
            etc.mkdir()
            marker = etc / "growroot-disabled"
            install_root_growth_guard(root)
            self.assertTrue(marker.is_file())
            marker.write_bytes(b"operator policy\n")
            install_root_growth_guard(root)
            self.assertEqual(marker.read_bytes(), b"operator policy\n")

    def test_btrfs_root_requires_the_single_live_member_used_by_the_kernel(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            node = root / "vda3"
            node.touch()
            identity = {"TYPE": "btrfs", "UUID": "80129846-4abf-44d1-99a0-776a1ca220a1"}
            sysfs = root / "btrfs"
            devices = sysfs / identity["UUID"] / "devices"
            devinfo = devices.parent / "devinfo"
            devices.mkdir(parents=True)
            devinfo.mkdir()
            kernel_node = root / "kernel" / node.name
            kernel_node.mkdir(parents=True)
            (devices / node.name).symlink_to(kernel_node)
            (devinfo / "1").mkdir()
            with mock.patch("repart.capture", return_value=str(node)) as find, \
                    mock.patch.object(Path, "is_block_device", return_value=True), \
                    mock.patch("repart.signatures", return_value=identity), \
                    mock.patch("repart.block_sysfs_path", return_value=kernel_node) as actual:
                self.assertEqual(btrfs_root_device(sysfs=sysfs), node)
                find.assert_called_once_with("findmnt", "-n", "--nofsroot", "-o", "SOURCE", "--target", "/")
                actual.return_value = root / "unrelated"
                with self.assertRaisesRegex(ValueError, "requires one live block device"):
                    btrfs_root_device(sysfs=sysfs)
                actual.return_value = kernel_node
                (devinfo / "2").mkdir()
                with self.assertRaisesRegex(ValueError, "multi-device or degraded"):
                    btrfs_root_device(sysfs=sysfs)

    def test_hardened_production_must_preserve_selinux_and_fips_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            enforcement = root / "sys/fs/selinux/enforce"
            enforcement.parent.mkdir(parents=True)
            enforcement.write_text("1")
            (enforcement.parent / "booleans").mkdir()
            security = production_security(root=root)
            self.assertTrue(security["selinux_enforcing"])
            self.assertFalse(security["fips_enabled"])
            plan = {"security": security}
            production_security(plan, root=root)
            enforcement.write_text("0")
            with self.assertRaisesRegex(ValueError, "SELinux enforcement"):
                production_security(plan, root=root)
            fips = root / "proc/sys/crypto/fips_enabled"
            fips.parent.mkdir(parents=True)
            fips.write_text("1\n")
            enforcement.write_text("1")
            with self.assertRaisesRegex(ValueError, "production FIPS state"):
                production_security(plan, root=root)
            configuration = root / "etc/crypto-policies/config"
            configuration.parent.mkdir(parents=True)
            configuration.write_text("FIPS\n")
            enabled = {"security": production_security(root=root)}
            self.assertTrue(enabled["security"]["fips_enabled"])
            production_security(enabled, root=root)
            configuration.write_text("DEFAULT\n")
            with self.assertRaisesRegex(ValueError, "production FIPS configuration"):
                production_security(enabled, root=root)

    def test_production_selinux_rejects_boolean_and_enforcement_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selinux = root / "sys/fs/selinux"
            booleans = selinux / "booleans"
            booleans.mkdir(parents=True)
            (selinux / "enforce").write_text("0")
            visible = booleans / "httpd_enable_homedirs"
            visible.write_text("1 1")
            plan = {"security": production_security(root=root)}
            self.assertTrue(plan["security"]["selinux_enabled"])
            self.assertFalse(plan["security"]["selinux_enforcing"])
            self.assertEqual(plan["security"]["selinux_booleans"], {"httpd_enable_homedirs": True})
            production_security(plan, root=root)
            visible.write_text("0 1")
            with self.assertRaisesRegex(ValueError, "httpd_enable_homedirs has a pending change"):
                production_security(plan, root=root)
            visible.write_text("0 0")
            with self.assertRaisesRegex(ValueError, "booleans differ .*httpd_enable_homedirs"):
                production_security(plan, root=root)
            (selinux / "enforce").unlink()
            with self.assertRaisesRegex(ValueError, "SELinux state differs"):
                production_security(plan, root=root)

    def test_admission_checks_apparmor_secure_boot_and_lockdown(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apparmor = root / "sys/module/apparmor/parameters/enabled"
            profiles = root / "sys/kernel/security/apparmor/profiles"
            lockdown = root / "sys/kernel/security/lockdown"
            secure_boot = root / "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            for path in (apparmor, profiles, secure_boot):
                path.parent.mkdir(parents=True)
            apparmor.write_text("Y\n")
            approved_profiles = "repart-test (enforce)\n:apps://worker (complain)\n"
            profiles.write_text(approved_profiles)
            lockdown.write_text("none [integrity] confidentiality\n")
            secure_boot.write_bytes(b"\x07\x00\x00\x00\x01")
            plan = {"security": production_security(root=root)}
            self.assertTrue(plan["security"]["apparmor_enforcing"])
            self.assertEqual(plan["security"]["apparmor_profiles"],
                             {"repart-test": "enforce", ":apps://worker": "complain"})
            self.assertTrue(plan["security"]["secure_boot"])
            self.assertEqual(plan["security"]["kernel_lockdown"], "integrity")
            production_security(plan, root=root)
            profiles.write_text("unrelated (enforce)\n:apps://worker (complain)\n")
            with self.assertRaisesRegex(ValueError, "missing: repart-test"):
                production_security(plan, root=root)
            profiles.write_text("repart-test (enforce)\n:apps://worker (enforce)\n")
            with self.assertRaisesRegex(ValueError, "changed mode: :apps://worker"):
                production_security(plan, root=root)
            profiles.write_text("repart-test (complain)\n")
            with self.assertRaisesRegex(ValueError, "no enforcing AppArmor profiles"):
                production_security(plan, root=root)
            profiles.write_text(approved_profiles)
            lockdown.write_text("[none] integrity confidentiality\n")
            with self.assertRaisesRegex(ValueError, "production kernel lockdown"):
                production_security(plan, root=root)
            secure_boot.write_bytes(b"\x07\x00\x00\x00\x00")
            with self.assertRaisesRegex(ValueError, "production Secure Boot state"):
                production_security(plan, root=root)

    def test_production_integrity_policy_detects_boot_and_kernel_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cmdline = root / "proc/cmdline"
            policy = root / "sys/kernel/security/ima/policy"
            evm = policy.parent.parent / "evm"
            cmdline.parent.mkdir()
            policy.parent.mkdir(parents=True)
            cmdline.write_text("root=UUID=old ima_policy=tcb ima_hash=sha256")
            policy.write_text("measure func=BPRM_CHECK\n")
            evm.write_text("2")
            plan = {"security": production_security(root=root)}
            self.assertEqual(plan["security"]["integrity"], {
                "boot_options": ["ima_policy=tcb", "ima_hash=sha256"],
                "ima_policy_sha256": digest(policy.read_bytes()),
                "evm_flags": 2,
            })
            cmdline.write_text("root=UUID=new ima_policy=tcb ima_hash=sha256")
            production_security(plan, root=root)
            for path, replacement in (
                (cmdline, "root=UUID=new ima_policy=tcb ima_hash=sha1"),
                (policy, "measure func=MODULE_CHECK\n"),
                (evm, "0"),
            ):
                original = path.read_text()
                path.write_text(replacement)
                with self.assertRaisesRegex(ValueError, "IMA/EVM policy differs"):
                    production_security(plan, root=root)
                path.write_text(original)
            policy.unlink()
            with self.assertRaisesRegex(ValueError, "IMA/EVM policy differs"):
                production_security(plan, root=root)
            production_security({"security": {"fips_enabled": False}}, root=root)

    def test_production_audit_preserves_locked_settings_rules_and_required_daemons(self):
        status = ("enabled 2\nfailure 2\npid 502\nrate_limit 0\nbacklog_limit 8192\n"
                  "lost 2\nbacklog 3\nbacklog_wait_time 60000\nloginuid_immutable 1 locked")
        rule = "-a always,exit -F arch=b64 -S openat -F dir=/var/log/audit -k audit_write"
        with mock.patch("repart.shutil.which", return_value="/usr/sbin/auditctl"), \
                mock.patch("repart.capture", side_effect=[status, rule,
                    status.replace("pid 502", "pid 911").replace("lost 2", "lost 7"), rule]):
            audit = current_audit_policy()
            self.assertEqual(current_audit_policy(), audit)
        self.assertEqual(audit["status"]["enabled"], 2)
        self.assertEqual(audit["status"]["failure"], 2)
        self.assertEqual(audit["status"]["loginuid_immutable"], ["1", "locked"])
        self.assertEqual(audit["rules_sha256"], digest(rule.encode()))

        with mock.patch("repart.current_audit_policy", return_value=audit) as observed, \
                mock.patch("repart.active_security_services", return_value=["auditd.service"]) as services:
            plan = {"security": production_security()}
            production_security(plan)
            observed.return_value = {**audit, "rules_sha256": "changed"}
            with self.assertRaisesRegex(ValueError, "loaded rules differ"):
                production_security(plan)
            observed.return_value = audit
            services.return_value = []
            with self.assertRaisesRegex(ValueError, "security services did not resume: auditd.service"):
                production_security(plan)

    def test_fips_host_requires_explicit_maintenance_policy(self):
        security, recovery, donor = {"fips_enabled": True}, {"source": "local"}, {"type": "usb"}
        with self.assertRaisesRegex(ValueError, "explicitly approve"):
            maintenance_policy({}, security, recovery, donor)
        standard = maintenance_policy({"crypto_policy": "standard"}, security, recovery, donor)
        self.assertNotIn("fips=1", maintenance_kernel_arguments({"maintenance": standard}))
        with self.assertRaisesRegex(ValueError, "approved base image"):
            maintenance_policy({"crypto_policy": "fips"}, security, recovery, donor)
        approved = {"crypto_policy": "fips", "approved_fips_base": "a" * 64}
        with self.assertRaisesRegex(ValueError, "local or USB donor"):
            maintenance_policy(approved, security, recovery, {"type": "s3"})
        plan = {"maintenance": maintenance_policy(approved, security, recovery, donor)}
        self.assertIn("fips=1", maintenance_kernel_arguments(plan))
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "enabled FIPS kernel"):
                require_maintenance_cryptography(plan, root=Path(directory))
        stdout, stderr = io.StringIO(), io.StringIO()
        with (mock.patch("repart.kernel_fips_enabled", return_value=True),
              mock.patch("repart.capture", return_value="Providers:\n  fips\n"),
              mock.patch("repart.run") as run, contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
            require_maintenance_cryptography(plan)
        run.assert_called_once_with("openssl", "dgst", "-sha256", "-propquery", "fips=yes", "/dev/null", capture=True)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("verified the maintenance FIPS kernel", stderr.getvalue())

    def test_original_esp_can_change_only_with_independent_selector(self):
        before = sample_plan()["before"]
        requested = [{"number": 1, "size": 1050}, {"number": 2, "start": 3100, "size": 1800}]
        with self.assertRaisesRegex(ValueError, "independent EFI"):
            requested_geometry(before, requested)
        after, changed = requested_geometry(before, requested, external_esp=True)
        self.assertEqual(changed, {1, 2})
        self.assertEqual(after["partitions"][0]["size"], 1050)
        self.assertEqual(before["partitions"][0]["size"], 1024)

    def test_static_network_requires_selected_nic_and_matching_gateway(self):
        with self.assertRaisesRegex(ValueError, "static networking requires"):
            network_settings({"address": "10.20.0.30/24"})
        settings = {"mac": "02:AA:BB:CC:DD:EE", "address": "10.20.0.30/24", "gateway": "10.20.0.1",
                    "dns": ["10.20.0.2"]}
        self.assertEqual(network_settings(settings), {**settings, "mac": "02:aa:bb:cc:dd:ee"})
        with self.assertRaisesRegex(ValueError, "on the selected subnet"):
            network_settings({**settings, "gateway": "10.21.0.1"})

    def test_automatic_geometry_uses_recipe_order_without_moving_other_partitions(self):
        before = {
            "first": 6, "last": 4095, "sector": 4096,
            "partitions": [
                {"number": 1, "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "start": 256, "size": 512},
                {"number": 2, "type": "linux", "start": 768, "size": 512},
                {"number": 3, "type": "linux", "start": 1280, "size": 512},
                {"number": 4, "type": "linux", "start": 3072, "size": 256},
            ],
        }
        after, changed = requested_geometry(before, [
            {"number": 3, "start": "auto", "size": "3 MiB"},
            {"number": 2, "start": "auto", "size": "1 MiB"},
            {"number": 4, "start": "13 MiB"},
        ])
        self.assertEqual(changed, {2, 3, 4})
        first, second, third, fourth = after["partitions"]
        self.assertEqual(first, before["partitions"][0])
        self.assertEqual((third["start"], third["size"]), (768, 768))
        self.assertEqual((second["start"], second["size"]), (1536, 256))
        self.assertEqual((fourth["start"], fourth["size"]), (3328, 256))
        with self.assertRaisesRegex(ValueError, "4096-byte logical sector"):
            requested_geometry(before, [{"number": 2, "size": "1 KiB"}])
        with self.assertRaisesRegex(ValueError, "no 1 MiB-aligned free extent fits"):
            requested_geometry(before, [{"number": 2, "start": "auto", "size": "6 MiB"}])

    def test_logical_and_physical_sector_profiles_are_distinct_and_bound_to_the_plan(self):
        disk = Path("/dev/vda")
        with mock.patch("repart.capture") as capture:
            for logical, physical in ((512, 512), (512, 4096), (4096, 4096)):
                with self.subTest(logical=logical, physical=physical):
                    capture.return_value = str(physical)
                    self.assertEqual(disk_physical_sector(disk, logical), physical)
            capture.assert_called_with("blockdev", "--getpbsz", disk)
            capture.return_value = "1024"
            with self.assertRaisesRegex(ValueError, "unsupported logical/physical sectors 512/1024"):
                disk_physical_sector(disk, 512)
        plan = sample_plan()
        plan["target_physical_sector"] = 4096
        with mock.patch("repart.disk_path", return_value=disk), \
                mock.patch("repart.disk_physical_sector", return_value=4096) as observed:
            self.assertEqual(resolved_members(plan)[0][1], disk)
            observed.return_value = 512
            with self.assertRaisesRegex(ValueError, "physical sector size changed"):
                resolved_members(plan)

    def test_missing_target_names_the_approved_device(self):
        plan = sample_plan()
        missing = FileNotFoundError(2, "No such file or directory", "/dev/disk")
        with mock.patch.object(Path, "resolve", side_effect=missing), \
                mock.patch("repart.capture") as capture:
            with self.assertRaises(ValueError) as raised:
                resolved_members(plan)
        self.assertIn(plan["target"], str(raised.exception))
        self.assertIn("udev discovery", str(raised.exception))
        capture.assert_not_called()

    def test_local_image_can_use_an_unchanged_partition_on_a_selected_gpt_disk(self):
        plan = sample_plan()
        disk, image = Path("/dev/vda"), Path("/dev/vda1")
        with (mock.patch("repart.resolve_uuid", return_value=image),
              mock.patch("repart.signatures", return_value={"TYPE": "vfat"}),
              mock.patch("repart.leaf_disks", return_value={disk}),
              mock.patch("repart.partition_nodes", return_value={1: image, 2: Path("/dev/vda2")})):
            self.assertEqual(local_image_device("ABCD-1234", [(plan, disk)]), image)
            plan["after"], _ = requested_geometry(plan["before"], [
                {"number": 1, "start": 2000},
            ], external_esp=True)
            with self.assertRaisesRegex(ValueError, "unchanged GPT partition"):
                local_image_device("ABCD-1234", [(plan, disk)])
            self.assertEqual(local_image_device("ABCD-1234", [(plan, disk)], handoff_disk=disk), image)
            with self.assertRaisesRegex(ValueError, "approved same-disk UEFI handoff"):
                local_image_device("ABCD-1234", [(plan, disk)], handoff_disk=Path("/dev/other"))

    def test_local_image_on_additional_gpt_disk_uses_primary_handoff_only_when_changed(self):
        primary_disk, extra_disk = Path("/dev/vda"), Path("/dev/vdb")
        image = Path("/dev/vdb2")
        primary = {"before": {"label": "gpt", "partitions": [{"number": 1, "type": "esp"}]},
                   "after": {"label": "gpt", "partitions": [{"number": 1, "type": "esp"}]}}
        extra_before = {"label": "gpt", "sector": 512, "partitions": [
            {"number": 2, "start": 2048, "size": 131072, "type": "filesystem"},
        ]}
        extra = {"before": extra_before, "after": extra_before}
        members = [(primary, primary_disk), (extra, extra_disk)]
        targets = {primary_disk: {1: Path("/dev/vda1")}, extra_disk: {2: image}}
        independent = Path("/dev/vdc1")

        def leaves(device):
            if device in {extra_disk, image}:
                return {extra_disk}
            if device == independent:
                return {Path("/dev/vdc")}
            return {primary_disk}

        with (mock.patch("repart.resolve_uuid", return_value=image),
              mock.patch("repart.signatures", return_value={"TYPE": "vfat"}),
              mock.patch("repart.leaf_disks", side_effect=leaves),
              mock.patch("repart.partition_nodes", side_effect=lambda disk: targets[disk])):
            self.assertEqual(local_image_device("ABCD-1234", members), image)
            self.assertIsNone(_local_image_reconstruction(image, members, {}))

            extra["after"] = {**extra_before, "partitions": [
                {"number": 2, "start": 4096, "size": 129024, "type": "filesystem"},
            ]}
            with self.assertRaisesRegex(ValueError, "unchanged GPT partition"):
                local_image_device("ABCD-1234", members)
            self.assertEqual(local_image_device("ABCD-1234", members, handoff_disk=primary_disk), image)
            handoff = _local_image_reconstruction(image, members, {
                "7": {"member": 1, "partition": 2, "type": "vfat"},
                "lv": {"member": 1, "lv": "recovery-data"},
            })
            self.assertEqual(handoff, {"member": 1, "partition": 2, "size_bytes": 131072 * 512})
            self.assertIsNone(_local_image_reconstruction(image, members, {}))

            with mock.patch("repart.resolve_uuid", return_value=independent):
                self.assertEqual(local_image_device("ABCD-1234", members), independent)

    def test_additional_image_layout_and_restore_replay_before_helper_reclamation(self):
        before = {"label": "gpt", "sector": 512, "id": "extra-before", "partitions": [
            {"number": 2, "start": 2048, "size": 8192, "type": "filesystem"},
        ]}
        after = {**before, "id": "extra-after", "partitions": [
            {"number": 2, "start": 4096, "size": 6144, "type": "filesystem"},
        ]}
        extra = {"target": "/dev/vdb", "before": before, "after": after, "atomic": False}
        plan = sample_plan()
        plan["additional_disks"] = [extra]
        plan["filesystems"] = {
            "7": {"member": 1, "partition": 2, "type": "vfat",
                  "uuid": "ABCD-1234", "mountpoint": "/mnt/recovery"},
            "8": {"member": 1, "lv": "recovery-data"},
        }
        plan["boot"]["handoff"] = {"image_partition": 2, "image_member": 1,
                                    "borrowed_partition": 3}
        primary = target_members(plan)[0]
        members = [(primary, Path("/dev/vda")), (extra, Path("/dev/vdb"))]
        node = Path("/dev/vdb2")
        store, archive_hash = object(), "a" * 64
        verified = {"7": object()}
        manifest = {"7": {"archive_bytes": 4096}}
        layouts, finished = set(), set()
        journal = mock.Mock()
        output = io.StringIO()

        with (contextlib.redirect_stdout(output),
              mock.patch("repart.apply_layout") as apply,
              mock.patch("repart.verify_kernel_geometry", return_value={2: node}),
              mock.patch("repart.restore_verified_filesystem", side_effect=OSError("power loss")) as restore):
            with self.assertRaisesRegex(OSError, "power loss"):
                restore_additional_image_member(
                    plan, members, plan["boot"]["handoff"], "temporary", store, manifest, archive_hash, verified,
                    layouts, finished, journal,
                )
        apply.assert_called_once_with(extra, Path("/dev/vdb"))
        self.assertEqual(layouts, {1})
        self.assertEqual(finished, set())
        self.assertIn("repart: disk 2 layout durable before local recovery image restore", output.getvalue())
        journal.persist.assert_called_once_with("rebuilding", archive_hash, layout={1})
        restore.assert_called_once()

        journal.persist.reset_mock()
        apply.reset_mock()
        with (mock.patch("repart.geometry", return_value=after),
              mock.patch("repart.verify_kernel_geometry", return_value={2: node}),
              mock.patch("repart.restore_verified_filesystem") as restore):
            restore_additional_image_member(
                plan, members, plan["boot"]["handoff"], "temporary", store, manifest, archive_hash, verified,
                layouts, finished, journal,
            )
            restore.assert_called_once_with(store, "7", node, plan["filesystems"]["7"], manifest["7"],
                                            verified_archive=verified["7"])
        apply.assert_not_called()
        self.assertEqual(finished, {"7"})
        journal.persist.assert_called_once_with("rebuilding", archive_hash, finished={"7"})

        journal.persist.reset_mock()
        with (mock.patch("repart.geometry", return_value=after),
              mock.patch("repart.verify_kernel_geometry", return_value={2: node}),
              mock.patch("repart.verify_restored_filesystem") as verify_restored,
              mock.patch("repart.restore_verified_filesystem") as restore):
            restore_additional_image_member(
                plan, members, plan["boot"]["handoff"], "temporary", store, manifest, archive_hash, verified,
                layouts, finished, journal,
            )
        restore.assert_not_called()
        verify_restored.assert_called_once_with(
            node, plan["filesystems"]["7"], manifest["7"], store=store, number="7",
        )
        journal.persist.assert_not_called()

        for stage in ("original-ready", "final"):
            with self.subTest(stage=stage):
                with self.assertRaisesRegex(ValueError, "must be restored before the temporary ESP handoff advances"):
                    restore_additional_image_member(
                        plan, members, plan["boot"]["handoff"], stage, store, manifest, archive_hash, verified,
                        layouts, set(), journal,
                    )
                journal.persist.reset_mock()
                with (mock.patch("repart.geometry", return_value=after),
                      mock.patch("repart.verify_kernel_geometry", return_value={2: node}),
                      mock.patch("repart.verify_restored_filesystem") as verify_restored,
                      mock.patch("repart.apply_layout") as apply,
                      mock.patch("repart.restore_verified_filesystem") as restore):
                    restore_additional_image_member(
                        plan, members, plan["boot"]["handoff"], stage, store, manifest, archive_hash, verified,
                        layouts, finished, journal,
                    )
                apply.assert_not_called()
                restore.assert_not_called()
                verify_restored.assert_called_once_with(
                    node, plan["filesystems"]["7"], manifest["7"], store=store, number="7",
                )
                journal.persist.assert_not_called()

    def test_free_primary_helper_logs_additional_layout_before_image_restore_and_reclamation(self):
        extra_before = {"label": "gpt", "sector": 512, "blocks": 50_000, "first": 2048,
                        "last": 49_966, "id": "extra-before", "partitions": [
                            {"number": 2, "start": 2048, "size": 8192, "type": "filesystem"},
                        ]}
        extra_after = {**extra_before, "partitions": [
            {"number": 2, "start": 4096, "size": 6144, "type": "filesystem"},
        ]}
        extra = {"target": "/dev/vdb", "before": extra_before, "after": extra_after,
                 "atomic": False, "physical_sector": 512,
                 "approved_gpt_states": ["extra-before", "extra-after"]}
        plan = sample_plan()
        plan["target"] = "/dev/vda"
        plan["before"]["id"] = "primary"
        plan["after"]["id"] = "primary"
        plan["approved_gpt_states"] = ["primary-before", "primary-install", "primary-during", "primary-after"]
        plan["boot"].update(mode="uefi", esp=1, uuid="1111-2222", handoff={
            "number": 3, "start": 20_000, "size": 16_384, "partition_uuid": "helper-guid",
            "volume_id": "2222-3333", "image_partition": 2, "image_member": 1,
            "borrowed_partition": 2, "table_id": "primary",
        })
        plan["additional_disks"] = [extra]
        plan["filesystems"] = {"7": {"member": 1, "partition": 2, "type": "vfat",
                                      "uuid": "ABCD-1234", "mountpoint": "/mnt/recovery"}}
        plan["restore_order"] = ["7"]
        plan["donor"] = {"type": "local", "uuid": "donor-guid"}
        plan["lvm"] = None
        plan["security"] = {}
        primary = {"target": "/dev/vda", "before": plan["before"], "after": plan["after"],
                   "atomic": False}
        members = [(primary, Path("/dev/vda")), (extra, Path("/dev/vdb"))]
        state = {"phase": "backed-up", "manifest": "a" * 64, "plan": "c" * 64,
                 "sequence": 2, "layout": [], "finished": []}
        journal = mock.Mock()
        journal.latest.return_value = state
        node = Path("/dev/vdb2")
        helper_node = Path("/dev/vda3")
        manifest = {"2": {"archive_bytes": 4096}, "7": {"archive_bytes": 4096}}
        events, output, durable_records, capacity_calls = [], io.StringIO(), [], []
        verified_archive = mock.Mock()

        @contextlib.contextmanager
        def donor_open(*_args, **_kwargs):
            yield object()

        @contextlib.contextmanager
        def mounted_volume(_plan, nodes, filesystem):
            yield nodes[filesystem["member"]][filesystem["partition"]]

        def capture(command, option, target):
            if command != "blockdev":
                raise AssertionError(f"unexpected command {command}")
            sizes = {"/dev/vda": plan["before"]["blocks"] * plan["before"]["sector"],
                     "/dev/vdb": extra_before["blocks"] * extra_before["sector"]}
            return str(sizes[str(target)] if option == "--getsize64" else 512)

        def restore(*_args, **_kwargs):
            events.append("restore")
            print("test: restored additional local image")

        def read_manifest(*_args, verified_archives=None, **_kwargs):
            verified_archives["2"] = mock.Mock()
            verified_archives["7"] = verified_archive
            return manifest

        def persist(phase, *_args, **kwargs):
            durable_records.append((phase, dict(kwargs)))
            state.update(kwargs)
            state["phase"] = phase

        journal.persist.side_effect = persist

        def schedule_original_probe(*_args, **_kwargs):
            checkpoint = next(values for _, values in reversed(durable_records) if "layout" in values)
            self.assertIn(0, checkpoint["layout"])
            self.assertIn("7", checkpoint["finished"])
            events.append("original-proof-reboot")
            print("test: original ESP proof reboot requested")
            return True

        @contextlib.contextmanager
        def rehearsal_scratch(*args, **kwargs):
            capacity_calls.append((args, kwargs))
            yield Path("/tmp/repart-restore-rehearsal")

        donor = mock.Mock()
        donor.open.side_effect = donor_open
        donor.open_capacity_scratch.return_value = contextlib.nullcontext(None)
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(output))
            stack.enter_context(mock.patch("repart.require_host"))
            stack.enter_context(mock.patch("repart.require_gpt_plan_authorization"))
            stack.enter_context(mock.patch("repart.verify_gpt_plan_states"))
            stack.enter_context(mock.patch("repart.verify_bios_write_qualification"))
            stack.enter_context(mock.patch("repart.require_maintenance_cryptography"))
            stack.enter_context(mock.patch("repart.resolved_members", return_value=members))
            stack.enter_context(mock.patch("repart.capture", side_effect=capture))
            stack.enter_context(mock.patch("repart.ensure_offline"))
            stack.enter_context(mock.patch("repart.Donor", return_value=donor))
            stack.enter_context(mock.patch("repart.read_manifest", side_effect=read_manifest))
            stack.enter_context(mock.patch("repart.capacity_rehearsal_scratch", side_effect=rehearsal_scratch))
            stack.enter_context(mock.patch("repart.qualify_restore_capacity", return_value={
                "destination_bytes": 4096,
            }))
            stack.enter_context(mock.patch("repart.require_geometry"))
            stack.enter_context(mock.patch("repart.verify_zero_extent"))
            stack.enter_context(mock.patch("bootstrap.arm_recovery_only"))
            stack.enter_context(mock.patch("bootstrap.verify_local_image_handoff"))
            install = stack.enter_context(mock.patch("bootstrap.install_temporary_esp", return_value="temporary"))
            keep = stack.enter_context(mock.patch("bootstrap.keep_recovery_first"))
            finish = stack.enter_context(mock.patch("bootstrap.finish_temporary_esp_handoff",
                                                    side_effect=schedule_original_probe))
            stack.enter_context(mock.patch("repart._handoff_during_table", return_value=plan["after"]))
            apply = stack.enter_context(mock.patch("repart.apply_layout"))
            stack.enter_context(mock.patch("repart.disk_path", return_value=Path("/dev/vda")))
            stack.enter_context(mock.patch("repart.partition_nodes", return_value={2: node, 3: helper_node}))
            stack.enter_context(mock.patch("repart.signatures", return_value={"UUID": "ABCD-1234"}))
            stack.enter_context(mock.patch("repart.verify_kernel_geometry", side_effect=[{}, {2: node}]))
            stack.enter_context(mock.patch("repart.maintenance_volume", side_effect=mounted_volume))
            restore_call = stack.enter_context(mock.patch("repart.restore_verified_filesystem", side_effect=restore))
            persist_call = journal.persist
            self.assertEqual(resume(plan, "/dev/vda", journal), 75)
            self.assertEqual(len(capacity_calls), 1)
            self.assertEqual(capacity_calls[0][0][3:], (plan["transaction"], "7"))
            self.assertEqual(capacity_calls[0][1]["source_candidates"], [])
            self.assertEqual(events, ["restore", "original-proof-reboot"])
            primary_checkpoint = next(values for _, values in reversed(durable_records) if "layout" in values)
            self.assertIn(0, primary_checkpoint["layout"])
            self.assertIn("7", primary_checkpoint["finished"])
            persist_call.assert_called()
            finish.assert_called_once()

            state["layout"] = [0]
            state["finished"] = []
            install.return_value = "final"
            keep.reset_mock()
            finish.reset_mock()
            apply.reset_mock()
            restore_call.reset_mock()
            with self.assertRaisesRegex(ValueError, "must be restored before the temporary ESP handoff advances"):
                resume(plan, "/dev/vda", journal)
            keep.assert_not_called()
            finish.assert_not_called()
            apply.assert_not_called()
            restore_call.assert_not_called()

        observed = output.getvalue()
        marker = "repart: disk 2 layout durable before local recovery image restore"
        self.assertIn("repart: disk 2 layout durable before local recovery image restore", observed)
        self.assertLess(observed.index(marker), observed.index("test: restored additional local image"))
        self.assertLess(observed.index("test: restored additional local image"),
                        observed.index("repart: disk 1 layout durable before original ESP proof reboot"))
        self.assertLess(observed.index("repart: disk 1 layout durable before original ESP proof reboot"),
                        observed.index("test: original ESP proof reboot requested"))
        self.assertEqual(events, ["restore", "original-proof-reboot"])

    def test_absent_local_image_identifies_the_missing_recovery_media(self):
        absent = subprocess.CompletedProcess([], 2, "", "")
        with mock.patch("donors.subprocess.run", return_value=absent):
            with self.assertRaisesRegex(DonorError, "maintenance image UUID ABCD-1234 is not attached"):
                local_image_device("ABCD-1234", [])

    def test_recovery_ipxe_target_uses_the_selected_pci_ethernet_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            interfaces = root / "net"
            interfaces.mkdir()
            (interfaces / "lo").mkdir()
            for name, index, vendor, product in (("ens1", "1", "8086", "100e"),
                                                 ("ens2", "2", "1af4", "1041")):
                interface = interfaces / name
                interface.mkdir()
                (interface / "type").write_text("1\n")
                (interface / "address").write_text(f"02:00:00:00:00:0{index}\n")
                device = root / f"pci{index}"
                device.mkdir()
                (device / "subsystem").symlink_to(root / "pci")
                (device / "vendor").write_text(f"0x{vendor}\n")
                (device / "device").write_text(f"0x{product}\n")
                if name == "ens2":
                    device = device / "virtio2"
                    device.mkdir()
                    (device / "subsystem").symlink_to(root / "virtio")
                (interface / "device").symlink_to(device)
                if name == "ens1":
                    self.assertEqual(recovery_pci_driver({}, interfaces=interfaces), "8086100e")
            with self.assertRaisesRegex(ValueError, "select network.mac"):
                recovery_pci_driver({}, interfaces=interfaces)
            self.assertEqual(recovery_pci_driver({"mac": "02:00:00:00:00:02"}, interfaces=interfaces), "1af41041")
            with self.assertRaisesRegex(ValueError, "no PCI Ethernet adapter matches"):
                recovery_pci_driver({"mac": "02:00:00:00:00:04"}, interfaces=interfaces)

    def test_a_durable_claim_blocks_overlap_and_releases_only_its_generation(self):
        plan = sample_plan()
        plan["before"]["id"] = "primary"
        other = {**plan, "transaction": "f" * 32,
                 "before": {**plan["before"], "id": "other"},
                 "additional_disks": [{"before": plan["before"]}]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repart" / "claims"
            with mock.patch("bootstrap._fsync_directory", wraps=bootstrap._fsync_directory) as fsync_directory:
                claim_targets(plan, create=True, directory=root)
                claim_targets(plan, create=True, directory=root)
            self.assertEqual(fsync_directory.call_args_list,
                             [mock.call(root), mock.call(root.parent), mock.call(root.parent.parent)] * 2)
            with self.assertRaisesRegex(ValueError, "already claimed"):
                claim_targets(other, create=True, directory=root)
            self.assertEqual(len(list(root.iterdir())), 1)
            with mock.patch("bootstrap.run", side_effect=AssertionError("external sync is not required")):
                with mock.patch("bootstrap._fsync_directory", wraps=bootstrap._fsync_directory) as fsync_directory:
                    claim_targets(plan, release=True, directory=root)
            fsync_directory.assert_called_once_with(root)
            claim_targets(other, create=True, directory=root)
            claim_targets(plan, release=True, directory=root)
            self.assertEqual(len(list(root.iterdir())), 2)

    def test_filesystem_fence_uses_syncfs_and_reports_the_kernel_error(self):
        path = Path("/mounted/efi")
        libc = mock.Mock()
        libc.syncfs.return_value = 0
        with mock.patch("filesystems.ctypes.CDLL", return_value=libc), \
                mock.patch("bootstrap.os.open", return_value=17) as open_directory, \
                mock.patch("bootstrap.os.close") as close_directory:
            bootstrap._sync_filesystem(path)
        open_directory.assert_called_once_with(path, os.O_RDONLY | os.O_DIRECTORY)
        libc.syncfs.assert_called_once_with(17)
        close_directory.assert_called_once_with(17)

        libc.syncfs.return_value = -1
        with mock.patch("filesystems.ctypes.CDLL", return_value=libc), \
                mock.patch("bootstrap.os.open", return_value=18), \
                mock.patch("bootstrap.os.close"), \
                mock.patch("filesystems.ctypes.get_errno", return_value=5):
            with self.assertRaisesRegex(OSError, "Input/output error"):
                bootstrap._sync_filesystem(path)

    def test_efi_handoff_preserves_original_order_when_firmware_drops_a_removable_entry(self):
        boot = {"order": "0002,0004,0001", "original": "0002",
                "entry_digests": {"0002": "system", "0004": "removable", "0001": "shell"}}
        with mock.patch("bootstrap.efi_entry_digests", return_value={"0002": "system", "0001": "shell",
                                                                    "0005": "other"}):
            self.assertEqual(original_efi_order(boot), "0002,0001")
        with mock.patch("bootstrap.efi_entry_digests", return_value={"0004": "removable", "0001": "shell"}):
            with self.assertRaisesRegex(ValueError, "original EFI production entry"):
                original_efi_order(boot)

    def test_efi_handoff_follows_saved_options_when_firmware_recycles_their_numbers(self):
        boot = {"order": "0000,0001,0003,0004,0002", "original": "0003",
                "entry_digests": {"0000": "shell", "0001": "dvd", "0003": "system",
                                  "0004": "data", "0002": "donor"}}
        live = {"0000": "shell", "0001": "dvd", "0002": "system", "0003": "data",
                "0004": "donor", "0005": "recovery"}
        with mock.patch("bootstrap.efi_entry_digests", return_value=live):
            self.assertEqual(resolve_efi_order(boot), ("0002", "0000,0001,0002,0003,0004"))
        with mock.patch("bootstrap.efi_entry_digests", return_value={**live, "0006": "system"}):
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                resolve_efi_order(boot)

    def test_efi_backup_saves_the_approved_option_when_a_boot_number_is_recycled(self):
        production = b"\x07\0\0\0production"
        data = b"\x07\0\0\0data"
        removable = b"\x07\0\0\0removable"
        boot = {"order": "0003,0004,0002", "original": "0003", "entry_digests": {
            "0003": digest(production), "0004": digest(data), "0002": digest(removable),
        }}
        with tempfile.TemporaryDirectory() as directory:
            variables = Path(directory)
            original = variables / f"Boot0002-{EFI_GLOBAL_GUID}"
            original.write_bytes(production)
            (variables / f"Boot0003-{EFI_GLOBAL_GUID}").write_bytes(data)
            snapshot = efi_entry_snapshot(boot, variables)
            self.assertEqual(base64.b64decode(snapshot["Boot0003"]), production)
            self.assertEqual(base64.b64decode(snapshot["Boot0004"]), data)
            self.assertIsNone(snapshot["Boot0002"])
            original.unlink()
            with self.assertRaisesRegex(ValueError, "original EFI production entry"):
                efi_entry_snapshot(boot, variables)

    def test_efi_cleanup_preserves_a_boot_number_reused_by_firmware(self):
        transaction = "a" * 32
        shell = "Boot0008* EFI Internal Shell\n"
        owned = f"Boot0008* Repart {transaction}\tHD(1,GPT,example)\n"
        with (mock.patch("bootstrap.capture", return_value=shell), mock.patch("bootstrap.run") as run):
            remove_efi_entry(transaction, "0008")
            run.assert_not_called()
        with (mock.patch("bootstrap.capture", side_effect=[owned, shell]), mock.patch("bootstrap.run") as run):
            remove_efi_entry(transaction, "0008")
            run.assert_called_once_with("efibootmgr", "--bootnum", "0008", "--delete-bootnum")

    def test_efi_cleanup_accepts_new_boot_options_while_preserving_original_order(self):
        plan = {"transaction": "a" * 32, "boot": {"order": "0002,0001", "original": "0002"}}
        foreign = "BootOrder: 0002,0001,0008\nBoot0008* EFI Internal Shell\n"
        with (mock.patch("bootstrap.original_efi_order", return_value="0002,0001"),
              mock.patch("bootstrap.capture", return_value=foreign)):
            require_efi_handoff(plan)
        owned = f"BootOrder: 0002,0001,0008\nBoot0008* Repart {plan['transaction']}\n"
        with (mock.patch("bootstrap.original_efi_order", return_value="0002,0001"),
              mock.patch("bootstrap.capture", return_value=owned)):
            with self.assertRaisesRegex(ValueError, "still selects"):
                require_efi_handoff(plan)


class MountpointPersistenceTest(unittest.TestCase):
    def setUp(self):
        self.uuid = "11111111-2222-3333-4444-555555555555"
        self.filesystem = {"type": "ext4", "uuid": self.uuid, "mountpoint": "/home",
                           "member": 0, "partition": 2}
        self.recipe = {"partitions": [{"number": 2}], "additional_disks": []}
        self.device = mock.Mock()
        self.device.stat.return_value.st_rdev = 259

    def qualify(self, filesystem=None, recipe=None, entries=None, unit=None, local_image_uuid=None,
                source_number=259):
        filesystem = filesystem or self.filesystem
        with (mock.patch("repart._fstab_mount_entries", return_value=entries or []),
              mock.patch("repart._systemd_mount_unit", return_value=unit),
              mock.patch("repart._filesystem_mount_identity",
                         return_value=(filesystem["type"], filesystem["uuid"], self.device)),
              mock.patch("repart._mount_source_device", return_value=source_number)):
            qualify_mountpoint_persistence(recipe or self.recipe, {"2": filesystem}, local_image_uuid)

    def test_matching_automatic_fstab_entry_is_accepted(self):
        entry = {"source": "/dev/vda2", "target": "/home", "fstype": "ext4", "options": "defaults"}
        self.qualify(entries=[entry])

    def test_fstab_auto_type_is_bound_to_the_exact_planned_device(self):
        entry = {"source": "/dev/vda2", "target": "/home", "fstype": "auto", "options": "defaults"}
        self.qualify(entries=[entry])
        with self.assertRaisesRegex(ValueError, "planned filesystem UUID"):
            self.qualify(entries=[entry], source_number=260)

    def test_fstab_requires_matching_type_source_and_automatic_activation(self):
        cases = [
            ({"source": "/dev/vda2", "target": "/home", "fstype": "xfs", "options": "defaults"},
             259, "filesystem type"),
            ({"source": "/dev/vda3", "target": "/home", "fstype": "ext4", "options": "defaults"},
             260, "planned filesystem UUID"),
            ({"source": "/dev/vda2", "target": "/home", "fstype": "ext4", "options": "noauto"},
             259, "remove noauto"),
        ]
        for entry, source_number, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.qualify(entries=[entry], source_number=source_number)

    def test_duplicate_fstab_targets_are_rejected(self):
        entry = {"source": "/dev/vda2", "target": "/home", "fstype": "ext4", "options": "defaults"}
        with self.assertRaisesRegex(ValueError, "multiple entries"):
            self.qualify(entries=[entry, entry])

    def test_fstab_inventory_uses_supported_libmount_json_columns(self):
        entry = {"source": "UUID=" + self.uuid, "target": "/home", "fstype": "auto", "options": "defaults"}
        output = json.dumps({"filesystems": [entry]})
        with (mock.patch("repart.Path.is_file", return_value=True),
              mock.patch("repart.capture", return_value=output) as capture):
            self.assertEqual(_fstab_mount_entries("/home"), [entry])
        capture.assert_called_once_with("findmnt", "--fstab", "--json",
                                        "--output", "SOURCE,TARGET,FSTYPE,OPTIONS")

    def test_matching_enabled_systemd_mount_is_accepted(self):
        properties = {"What": "/dev/vda2", "Where": "/home", "Type": "ext4", "Options": "defaults"}
        self.qualify(unit=("home.mount", properties))

    def test_native_systemd_mount_requires_a_persistent_enabled_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            unit_directory = Path(directory) / "systemd" / "system"
            unit_directory.mkdir(parents=True)
            fragment = unit_directory / "home.mount"
            fragment.write_text("[Mount]\nWhat=/dev/vda2\nWhere=/home\nType=ext4\n")
            properties = ("LoadState=loaded\nWhat=/dev/vda2\nWhere=/home\nType=ext4\n"
                          f"Options=defaults\nFragmentPath={fragment}\n")
            state = {"value": "enabled"}

            def capture(*arguments):
                if arguments == ("systemd-escape", "--path", "--suffix=mount", "/home"):
                    return "home.mount"
                if arguments[0:2] == ("systemctl", "show"):
                    return properties
                if arguments == ("systemctl", "is-enabled", "home.mount"):
                    return state["value"]
                raise AssertionError(arguments)

            for activation in ("enabled", "static"):
                with self.subTest(activation=activation):
                    state["value"] = activation
                    with (mock.patch("repart.SYSTEMD_UNIT_DIRECTORIES", (unit_directory,)),
                          mock.patch("repart.capture", side_effect=capture)):
                        unit, values = _systemd_mount_unit("/home")
                    self.assertEqual(unit, "home.mount")
                    self.assertEqual(values["Where"], "/home")

            def disabled(*arguments):
                if arguments == ("systemd-escape", "--path", "--suffix=mount", "/home"):
                    return "home.mount"
                if arguments[0:2] == ("systemctl", "show"):
                    return properties
                if arguments == ("systemctl", "is-enabled", "home.mount"):
                    raise subprocess.CalledProcessError(1, arguments, output="disabled\n")
                raise AssertionError(arguments)

            with (mock.patch("repart.SYSTEMD_UNIT_DIRECTORIES", (unit_directory,)),
                  mock.patch("repart.capture", side_effect=disabled),
                  self.assertRaisesRegex(ValueError, "disabled for boot")):
                _systemd_mount_unit("/home")

    def test_missing_unit_does_not_query_systemctl_for_transient_image_mount(self):
        filesystem = {"type": "vfat", "uuid": "ABCD-1234", "mountpoint": "/media",
                      "member": 0, "partition": 2}
        with tempfile.TemporaryDirectory() as directory:
            unit_directory = Path(directory) / "systemd" / "system"
            unit_directory.mkdir(parents=True)

            def escape_only(*arguments):
                if arguments == ("systemd-escape", "--path", "--suffix=mount", "/media"):
                    return "media.mount"
                raise AssertionError(f"unexpected system command for absent unit: {arguments}")

            with (mock.patch("repart.SYSTEMD_UNIT_DIRECTORIES", (unit_directory,)),
                  mock.patch("repart._fstab_mount_entries", return_value=[]),
                  mock.patch("repart.capture", side_effect=escape_only)):
                qualify_mountpoint_persistence(self.recipe, {"2": filesystem}, "ABCD-1234")
        self.assertIsNone(filesystem["mountpoint"])
        self.assertEqual(filesystem["staging_mountpoint"], "/media")

    def test_unloaded_persistent_unit_is_not_classified_as_transient_image(self):
        filesystem = {"type": "vfat", "uuid": "ABCD-1234", "mountpoint": "/media",
                      "member": 0, "partition": 2}
        with tempfile.TemporaryDirectory() as directory:
            unit_directory = Path(directory) / "systemd" / "system"
            unit_directory.mkdir(parents=True)
            (unit_directory / "media.mount").write_text("[Mount]\nWhat=/dev/vda2\nWhere=/media\n")

            def capture(*arguments):
                if arguments == ("systemd-escape", "--path", "--suffix=mount", "/media"):
                    return "media.mount"
                if arguments[0:2] == ("systemctl", "show"):
                    return "LoadState=not-found\n"
                raise AssertionError(arguments)

            with (mock.patch("repart.SYSTEMD_UNIT_DIRECTORIES", (unit_directory,)),
                  mock.patch("repart._fstab_mount_entries", return_value=[]),
                  mock.patch("repart.capture", side_effect=capture),
                  self.assertRaisesRegex(ValueError, "persistent systemd mount unit .* is not loaded")):
                qualify_mountpoint_persistence(self.recipe, {"2": filesystem}, "ABCD-1234")
        self.assertEqual(filesystem["mountpoint"], "/media")
        self.assertNotIn("staging_mountpoint", filesystem)

    def test_root_mount_does_not_require_a_persistent_mount_record(self):
        filesystem = {**self.filesystem, "mountpoint": "/"}
        with (mock.patch("repart._fstab_mount_entries") as fstab,
              mock.patch("repart._systemd_mount_unit") as unit):
            qualify_mountpoint_persistence(self.recipe, {"2": filesystem})
        fstab.assert_not_called()
        unit.assert_not_called()

    def test_transient_local_image_mount_is_staging_only_when_not_explicit(self):
        filesystem = {"type": "vfat", "uuid": "ABCD-1234", "mountpoint": "/media",
                      "member": 0, "partition": 2}
        self.qualify(filesystem=filesystem, local_image_uuid="abcd-1234")
        self.assertIsNone(filesystem["mountpoint"])
        self.assertEqual(filesystem["staging_mountpoint"], "/media")

    def test_plan_summary_says_staging_mount_is_not_a_production_mount(self):
        plan = sample_plan()
        plan.update(
            filesystems={"2": {"member": 0, "partition": 2, "type": "vfat", "uuid": "ABCD-1234",
                                "mountpoint": None, "staging_mountpoint": "/media"}},
            restore_order=["2"], recovery={"source": "local", "uuid": "ABCD-1234"},
            donor={"type": "local", "uuid": "donor-guid"}, retention="retain",
            production={"units": []}, maintenance={"crypto_policy": "standard"}, security={},
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            show_plan(plan)
        self.assertIn("/media (local image staging only; no production mount)", output.getvalue())

    def test_persistent_local_image_mountpoint_is_preserved(self):
        filesystem = {"type": "vfat", "uuid": "ABCD-1234", "mountpoint": "/media",
                      "member": 0, "partition": 2}
        entry = {"source": "/dev/vda2", "target": "/media", "fstype": "vfat", "options": "defaults"}
        self.qualify(filesystem=filesystem, entries=[entry], local_image_uuid="ABCD-1234")
        self.assertEqual(filesystem["mountpoint"], "/media")
        self.assertNotIn("staging_mountpoint", filesystem)

    def test_explicit_local_image_mountpoint_without_persistence_is_rejected(self):
        filesystem = {"type": "vfat", "uuid": "ABCD-1234", "mountpoint": "/media",
                      "member": 0, "partition": 2}
        recipe = {"partitions": [{"number": 2, "mountpoint": "/media"}], "additional_disks": []}
        with self.assertRaisesRegex(ValueError, "explicitly requested production mountpoint"):
            self.qualify(filesystem=filesystem, recipe=recipe, local_image_uuid="ABCD-1234")

    def test_selected_transient_mount_fails_with_fstab_or_unit_action(self):
        with self.assertRaisesRegex(ValueError, "will not be recreated on production boot"):
            self.qualify()


class EFIRecoveryEntryTest(unittest.TestCase):
    def test_staged_local_image_replaces_only_after_digest_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.efi"
            target = Path(directory) / "helper" / "maintenance.efi"
            data = b"signed maintenance"
            source.write_bytes(data)
            record = {"local_image_sha256": digest(data)}
            bootstrap._copy_local_image(source, target, record)
            self.assertEqual(target.read_bytes(), data)
            source.write_bytes(b"unapproved image")
            with self.assertRaisesRegex(ValueError, "differs from the verified installation"):
                bootstrap._copy_local_image(source, target, record)
            self.assertEqual(target.read_bytes(), data)
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_selector_install_records_stay_inside_their_mount_lifetime(self):
        plan = {"transaction": "a" * 32, "boot": {"mode": "uefi"}}
        install_data = {"transaction": plan["transaction"], "plan": digest(json_bytes(plan)),
                        "entry": "0008", "order": "0002,0001", "original": "0002"}
        for operation in ("read", "write"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                selector = Path(directory) / "EFI" / "repart"
                selector.mkdir(parents=True)
                captured = {}

                @contextlib.contextmanager
                def mounted_files():
                    if operation == "read":
                        (selector / "install.json").write_bytes(json_bytes(install_data))
                    yield [(selector / "slot0.env", 0)]
                    captured["record"] = (selector / "install.json").read_bytes()

                journal = mock.Mock()
                journal.files.side_effect = mounted_files
                if operation == "read":
                    self.assertEqual(bootstrap._install_records(plan, journal), install_data)
                else:
                    with mock.patch("bootstrap.run"):
                        bootstrap._write_install_records(plan, journal, install_data)
                self.assertEqual(captured["record"], json_bytes(install_data))

    def test_temporary_install_record_is_written_to_the_helper_before_the_original(self):
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / "original" / "EFI" / "repart"
            helper = Path(directory) / "helper" / "EFI" / "repart"
            original.mkdir(parents=True)
            helper.mkdir(parents=True)
            journal = mock.Mock()

            @contextlib.contextmanager
            def mounted_files():
                yield [(original / "slot0.env", 0), (helper / "slot0.env", 0)]

            journal.files.side_effect = mounted_files
            plan = {"transaction": "a" * 32, "boot": {"mode": "uefi", "handoff": {"number": 3}}}
            record = {"handoff_stage": "temporary"}
            with (mock.patch("bootstrap.durable_file", wraps=bootstrap.durable_file) as durable_file,
                  mock.patch("bootstrap.run")):
                bootstrap._write_install_records(plan, journal, record)
            destinations = [call.args[0] for call in durable_file.call_args_list]
            self.assertEqual(destinations, [helper / "install.json", original / "install.json"])

    def test_network_selector_hashes_only_the_executables_during_handoff(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selector = b"selector"
            loader = b"network loader"
            (root / "repart.efi").write_bytes(selector)
            (root / "ipxe.efi").write_bytes(loader)
            for slot in ("slot0.env", "slot1.env"):
                (root / slot).write_bytes(b"transaction journal")
            record = {"selector_sha256": digest(selector), "asset": "ipxe.efi",
                      "asset_sha256": digest(loader)}
            bootstrap._verify_selector_files(root, record)
            (root / "ipxe.efi").write_bytes(b"changed network loader")
            with self.assertRaisesRegex(ValueError, "changed before ESP handoff: ipxe.efi"):
                bootstrap._verify_selector_files(root, record)

    def test_reclaim_resumes_after_helper_efi_entry_was_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selector = root / "EFI" / "repart"
            selector.mkdir(parents=True)
            (selector / "repart.efi").write_bytes(b"restored selector")
            for slot in ("slot0.env", "slot1.env"):
                (selector / slot).touch()
            plan = sample_plan()
            handoff = {"number": 3, "start": 1024, "size": 1024,
                       "partition_uuid": "helper-guid", "volume_id": "2222-3333"}
            plan["boot"] = {"mode": "uefi", "uuid": "1111-2222", "esp": 1,
                            "partition_uuid": "original-guid", "handoff": handoff}
            plan["before"]["partitions"][0]["uuid"] = "original-guid"
            during = _with_temporary_esp(plan["after"], handoff)
            state = {"manifest": "a" * 64, "layout": [0], "finished": ["2"]}
            proof = {"target": "original", "status": "passed", "entry": "0008",
                     "load_option_sha256": "f" * 64}
            record = {"entry": "0008", "entry_load_option_sha256": "f" * 64,
                      "original": "0001", "order": "0001,0002", "handoff_entry": None,
                      "handoff_final_entry": "0008",
                      "handoff_final_entry_load_option_sha256": "f" * 64,
                      "handoff_stage": "original-ready", "handoff_probe": proof,
                      "handoff_proofs": {"original": proof},
                      "selector_sha256": digest(b"restored selector")}
            plan["approved_gpt_states"] = ["approved-state"]
            journal = mock.Mock()
            journal.latest.return_value = state
            output = f"Boot0008* Repart {plan['transaction']}\nBoot0009* Unrelated firmware entry"
            for current in (during, plan["after"]):
                with (self.subTest(current=current),
                      mock.patch("bootstrap.geometry", side_effect=[current, plan["after"]]),
                      mock.patch("bootstrap.partition_nodes", return_value={1: "/dev/original"}),
                      mock.patch("bootstrap.signatures", return_value={"UUID": "1111-2222"}),
                      mock.patch("bootstrap.capture", side_effect=[str(root), output, output]),
                      mock.patch("bootstrap._install_records", return_value=record.copy()),
                      mock.patch("bootstrap._ensure_final_selector_entry", return_value=("0008", "f" * 64)),
                      mock.patch("bootstrap._require_original_or_proven_helper",
                                 return_value=("original", "f" * 64)),
                      mock.patch("bootstrap._verify_selector_entry", return_value="f" * 64),
                      mock.patch("bootstrap._write_install_records") as save,
                      mock.patch("bootstrap.remove_efi_entry") as remove,
                      mock.patch("bootstrap.set_efi_variable") as set_variable,
                      mock.patch("bootstrap.apply_layout") as apply):
                    bootstrap.finish_temporary_esp_handoff(plan, "/dev/disk", journal)
                self.assertEqual([call.args for call in set_variable.call_args_list], [
                    ("--bootorder", "BootOrder", "0008"),
                    ("--bootorder", "BootOrder", "0008"),
                ])
                remove.assert_not_called()
                apply.assert_called_once_with({"before": during, "after": plan["after"], "atomic": False,
                                               "approved_gpt_states": ["approved-state"]},
                                              "/dev/disk")
                self.assertEqual(save.call_args.args[2]["handoff_stage"], "final")

    def test_borrowed_helper_refuses_missing_verified_archive_before_writing(self):
        plan = sample_plan()
        handoff = {"number": 3, "start": 4096, "size": 512, "table_id": "disk-guid",
                   "partition_uuid": "temporary-guid", "volume_id": "2222-3333",
                   "borrowed_partition": 2}
        plan["before"]["id"] = handoff["table_id"]
        plan["boot"].update(mode="uefi", esp=1, uuid="1111-2222",
                            partition_uuid="original-guid", handoff=handoff)
        record = {"entry": "0008", "entry_load_option_sha256": "f" * 64,
                  "handoff_stage": "original"}
        journal = mock.Mock()
        with (mock.patch("bootstrap._install_records", return_value=record),
              mock.patch("bootstrap.geometry", return_value=plan["before"]),
              mock.patch("bootstrap._require_booted_selector", return_value="f" * 64),
              mock.patch("bootstrap.partition_nodes") as nodes,
              mock.patch("partition_table.write_partition_table") as write_table):
            with self.assertRaisesRegex(ValueError, "no verified archive object"):
                bootstrap.install_temporary_esp(plan, "/dev/target", journal, verified_archives={})
        nodes.assert_not_called()
        write_table.assert_not_called()

    def test_committed_temporary_esp_with_lost_signature_is_never_formatted(self):
        plan = sample_plan()
        handoff = {"number": 3, "start": 1024, "size": 1024, "table_id": "test",
                   "partition_uuid": "temporary-guid", "volume_id": "2222-3333"}
        plan["boot"].update(mode="uefi", esp=1, uuid="1111-2222",
                            partition_uuid="original-guid", handoff=handoff)
        plan["before"]["id"] = handoff["table_id"]
        table = _handoff_install_table(plan)
        nodes = {3: "/dev/temporary"}
        record = {"entry": "0008", "entry_load_option_sha256": "f" * 64,
                  "handoff_entry": "0009", "handoff_entry_load_option_sha256": "a" * 64,
                  "handoff_stage": "temporary",
                  "handoff_probe": {"target": "temporary", "status": "passed", "entry": "0009",
                                    "load_option_sha256": "a" * 64},
                  "handoff_proofs": {"temporary": {"target": "temporary", "status": "passed",
                                                     "entry": "0009", "load_option_sha256": "a" * 64}}}
        with (mock.patch("bootstrap._install_records", return_value=record),
              mock.patch("bootstrap.partition_nodes", return_value=nodes),
              mock.patch("bootstrap.geometry", return_value=table),
              mock.patch("bootstrap.verify_kernel_geometry", return_value=nodes),
              mock.patch("bootstrap.signatures", return_value={}),
              mock.patch("bootstrap._require_proven_temporary_path", return_value=("temporary", "a" * 64)),
              mock.patch("bootstrap.run") as run):
            with self.assertRaisesRegex(ValueError, "keep the surviving recovery path"):
                bootstrap.install_temporary_esp(plan, "/dev/target", object(), verified_archives={})
        run.assert_not_called()

    def test_additional_local_image_must_verify_before_the_borrowed_esp_is_reclaimed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "maintenance.efi"
            image.write_bytes(b"tampered")
            plan = sample_plan()
            handoff = {"number": 3, "start": 1024, "size": 1024,
                       "partition_uuid": "temporary-guid", "volume_id": "2222-3333",
                       "image_partition": 2, "image_member": 1, "borrowed_partition": 3}
            plan["boot"].update(mode="uefi", esp=1, uuid="1111-2222",
                                partition_uuid="original-guid", handoff=handoff)
            helper_proof = {"target": "temporary", "status": "passed", "entry": "0009",
                            "load_option_sha256": "a" * 64}
            install_record = {"handoff_stage": "temporary", "entry": "0008",
                              "entry_load_option_sha256": "f" * 64,
                              "handoff_entry": "0009", "handoff_entry_load_option_sha256": "a" * 64,
                              "handoff_probe": helper_proof, "handoff_proofs": {"temporary": helper_proof},
                              "local_image_sha256": digest(b"approved")}
            during = _handoff_during_table(plan)

            @contextlib.contextmanager
            def local_image(*_args):
                yield image

            with (mock.patch("bootstrap._install_records", return_value=install_record),
                  mock.patch("bootstrap.geometry", return_value=during),
                  mock.patch("bootstrap._require_proven_temporary_path", return_value=("temporary", "a" * 64)),
                  mock.patch("bootstrap.partition_nodes", return_value={1: "/dev/original"}),
                  mock.patch("bootstrap.signatures", return_value={"UUID": "1111-2222"}),
                  mock.patch("bootstrap.capture", return_value=str(root)),
                  mock.patch("bootstrap._local_handoff_image", side_effect=local_image),
                  mock.patch("bootstrap._write_install_records") as save,
                  mock.patch("bootstrap.remove_efi_entry") as remove,
                  mock.patch("bootstrap.set_efi_variable") as set_variable,
                  mock.patch("bootstrap.apply_layout") as apply):
                with self.assertRaisesRegex(ValueError, "differs from the verified installation"):
                    bootstrap.finish_temporary_esp_handoff(plan, "/dev/disk", mock.Mock())

            save.assert_not_called()
            remove.assert_not_called()
            set_variable.assert_not_called()
            apply.assert_not_called()

    def test_local_handoff_image_defaults_to_legacy_primary_member_and_accepts_an_additional_member(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            primary, extra = Path("/dev/vda"), Path("/dev/vdb")
            primary_image, extra_image = Path("/dev/vda2"), Path("/dev/vdb2")
            plan = sample_plan()
            plan["recovery"] = {"source": "local", "uuid": "ABCD-1234"}
            plan["additional_disks"] = [{"target": str(extra), "before": plan["before"],
                                         "after": plan["after"], "atomic": False}]
            plan["boot"].update(esp=1, handoff={"image_partition": 2})
            members = [({}, primary), ({}, extra)]
            mounted_sources = []
            image_path = root / "repart" / plan["transaction"] / "maintenance.efi"
            image_path.parent.mkdir(parents=True)
            payload = b"approved local maintenance image"
            image_path.write_bytes(payload)
            record = {"local_image_sha256": digest(payload)}

            @contextlib.contextmanager
            def mounted(source, _kind, _options):
                mounted_sources.append(source)
                yield root

            with (mock.patch("bootstrap.resolved_members", return_value=members),
                  mock.patch("bootstrap.partition_nodes",
                             side_effect=lambda disk: {primary: {2: primary_image},
                                                      extra: {2: extra_image}}[disk]),
                  mock.patch("bootstrap.signatures", return_value={"UUID": "ABCD-1234"}),
                  mock.patch("bootstrap.mounted", side_effect=mounted)):
                with bootstrap._local_handoff_image(plan, primary) as image:
                    self.assertEqual(image, root / "repart" / plan["transaction"] / "maintenance.efi")
                    bootstrap._verify_local_image(image, record)
                plan["boot"]["handoff"]["image_member"] = 1
                with bootstrap._local_handoff_image(plan, primary) as image:
                    self.assertEqual(image, root / "repart" / plan["transaction"] / "maintenance.efi")
                    bootstrap._verify_local_image(image, record)
                image_path.write_bytes(b"tampered maintenance image")
                with bootstrap._local_handoff_image(plan, primary) as image:
                    with self.assertRaisesRegex(ValueError, "differs from the verified installation"):
                        bootstrap._verify_local_image(image, record)

            self.assertEqual(mounted_sources, [primary_image, extra_image, extra_image])

    def test_ordinary_uefi_install_passes_the_plan_to_selector_entry_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            images = root / "images"
            images.mkdir()
            esp_mount = root / "esp"
            esp_mount.mkdir()
            image, asset = images / "selector.efi", images / "ipxe.efi"
            image.write_bytes(b"selector image")
            asset.write_bytes(b"maintenance image")
            plan = {"transaction": "a" * 32, "boot": {
                "mode": "uefi", "order": "0002,0001", "original": "0002",
                "entry_digests": {"0002": "system"}, "partition_uuid": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
            }}
            manifest = {"version": 1, "plan_sha256": digest(json_bytes(plan)), "asset": asset.name,
                        "asset_sha256": bootstrap.hash_path(asset), "selector_sha256": bootstrap.hash_path(image),
                        "bytes": image.stat().st_size}
            (images / "selector-manifest.json").write_bytes(json_bytes(manifest))
            selector_table = {"id": "selector-disk", "partitions": [{
                "number": 1, "start": 2048, "size": 4096, "type": ESP_TYPE,
                "uuid": plan["boot"]["partition_uuid"],
            }]}
            entry = f"Boot0008* Repart {plan['transaction']}\tHD(1,GPT,{plan['boot']['partition_uuid']},0x800,0x1000)"
            options = mock.Mock(images=images, image_uuid=None, sign_cert=None, sign_key=None)
            def install(free, order="0002,0001"):
                with (mock.patch("bootstrap.Path.is_dir", return_value=True),
                      mock.patch("bootstrap.firmware_secure_boot", return_value=False),
                      mock.patch("bootstrap.selector_esp", return_value=("/dev/target", 1, "/dev/target1")),
                      mock.patch("bootstrap.geometry", return_value=selector_table),
                      mock.patch("bootstrap.capture", side_effect=[str(esp_mount), "BootOrder: 0002,0001",
                                                                   "", entry, entry]),
                      mock.patch("bootstrap.efi_order", return_value=(order, "0002")),
                      mock.patch("bootstrap.efi_entry_digests", return_value={"0002": "system"}),
                      mock.patch("bootstrap.uefi_asset", return_value=("ipxe", asset)),
                      mock.patch("bootstrap._verify_selector_entry", return_value="f" * 64),
                      mock.patch("bootstrap.shutil.disk_usage", return_value=mock.Mock(free=free)),
                      mock.patch("bootstrap.durable_file", wraps=bootstrap.durable_file) as write,
                      mock.patch("bootstrap.Journal") as journal,
                      mock.patch("bootstrap.run") as run,
                      mock.patch("bootstrap.fence_services"),
                      mock.patch("bootstrap.set_efi_variable") as set_variable):
                    journal.return_value.latest.return_value = {"phase": "scheduled"}
                    bootstrap.install_uefi(plan, "/dev/target", options)
                return journal, run, set_variable, {call.args[0].name for call in write.call_args_list}

            with self.assertRaisesRegex(ValueError, "EFI staging needs .* bytes .* 1 bytes are available"):
                install(free=1)
            self.assertFalse((esp_mount / bootstrap.EFI_DIRECTORY).exists())

            journal, run, set_variable, written = install(free=bootstrap.EFI_LIMIT - 4096)
            self.assertEqual(written, {"install.json", "repart.efi", "ipxe.efi"})
            journal.return_value.persist.assert_called_once_with("scheduled", initial=True)
            run.assert_any_call("efibootmgr", "--create-only", "--disk", "/dev/target", "--part", 1,
                                "--label", f"Repart {plan['transaction']}", "--loader",
                                r"\EFI\repart\repart.efi")
            set_variable.assert_any_call("--bootnext", "BootNext", "0008")
            _, _, _, replayed = install(free=32 * 1024)
            self.assertEqual(replayed, {"install.json"})
            (esp_mount / bootstrap.EFI_DIRECTORY / "ipxe.efi").write_bytes(b"changed staged loader")
            with self.assertRaisesRegex(ValueError, "installed EFI recovery files"):
                install(free=32 * 1024, order="0008,0002,0001")

    def test_uefi_esp_uses_current_entry_gpt_guid(self):
        table = {"partitions": [
            {"number": 3, "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
             "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
            {"number": 4, "type": "filesystem", "uuid": "11111111-2222-3333-4444-555555555555"},
        ]}
        output = "Boot0002* Linux Boot HD(3,GPT,AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE,0x800,0x1000)"
        with mock.patch("repart.capture", return_value=output) as capture:
            self.assertEqual(discover_uefi_esp("/dev/target", table, "0002"), 3)
        capture.assert_called_once_with("efibootmgr", "--verbose")

    def test_uefi_esp_uses_one_standard_mounted_target_esp(self):
        with tempfile.TemporaryDirectory() as directory:
            esp = Path(directory) / "partition1"
            esp.touch()
            table = {"partitions": [
                {"number": 1, "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "uuid": "esp-guid"},
            ]}

            def capture(*arguments):
                if arguments == ("efibootmgr", "--verbose"):
                    return "Boot0002* Linux Boot"
                if "/boot/efi" in arguments:
                    return f"{esp} vfat"
                raise subprocess.CalledProcessError(1, arguments)

            with (mock.patch("repart.capture", side_effect=capture),
                  mock.patch("repart.partition_nodes", return_value={1: esp})):
                self.assertEqual(discover_uefi_esp("/dev/target", table, "0002"), 1)

    def test_uefi_esp_rejects_ambiguous_standard_mounts(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory) / "partition1", Path(directory) / "partition2"
            first.touch()
            second.touch()
            table = {"partitions": [
                {"number": 1, "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "uuid": "esp-one"},
                {"number": 2, "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "uuid": "esp-two"},
            ]}

            def capture(*arguments):
                if arguments == ("efibootmgr", "--verbose"):
                    return "Boot0002* Linux Boot"
                if "/boot/efi" in arguments:
                    return f"{first} vfat"
                if "/efi" in arguments:
                    return f"{second} vfat"
                raise AssertionError(arguments)

            with (mock.patch("repart.capture", side_effect=capture),
                  mock.patch("repart.partition_nodes", return_value={1: first, 2: second})):
                with self.assertRaisesRegex(ValueError, "cannot infer boot.esp"):
                    discover_uefi_esp("/dev/target", table, "0002")

    def test_recovery_entry_validation_supports_existing_and_temporary_esp_stages(self):
        cases = ("original", "temporary", "original-ready", "final")
        for stage in cases:
            with self.subTest(stage=stage):
                plan = sample_plan()
                plan["transaction"] = "a" * 32
                plan["boot"].update(mode="uefi", esp=1, uuid="1111-2222",
                                    partition_uuid="original-guid", order="0001,0002", original="0001")
                handoff = {"number": 3, "start": 4096, "size": 512, "table_id": "disk-guid",
                           "partition_uuid": "temporary-guid", "volume_id": "2222-3333"}
                plan["before"]["id"] = handoff["table_id"]
                plan["after"]["id"] = handoff["table_id"]
                plan["before"]["partitions"][0]["uuid"] = "original-guid"
                plan["after"]["partitions"][0]["uuid"] = "original-guid"
                if stage != "original":
                    plan["boot"]["handoff"] = handoff
                original_proof = {"target": "original", "status": "passed", "entry": "0008",
                                  "load_option_sha256": "f" * 64}
                temporary_proof = {"target": "temporary", "status": "passed", "entry": "0009",
                                   "load_option_sha256": "a" * 64}
                saved = {"entry": "0008", "entry_load_option_sha256": "f" * 64,
                         "handoff_final_entry": "0008",
                         "handoff_final_entry_load_option_sha256": "f" * 64,
                         "original": "0001", "order": "0001,0002", "handoff_stage": stage,
                         "handoff_entry": "0009" if stage != "original" else None,
                         "handoff_entry_load_option_sha256": "a" * 64 if stage != "original" else None,
                         "handoff_probe": original_proof if stage in {"original-ready", "final"}
                         else temporary_proof if stage == "temporary" else None,
                         "handoff_proofs": {"original": original_proof, "temporary": temporary_proof}}
                current_table = (_handoff_during_table(plan)
                                 if stage in {"temporary", "original-ready"} else plan["after"])
                selector_disk = "/dev/target"
                with (mock.patch("bootstrap.efi_installation", return_value=saved),
                      mock.patch("bootstrap.capture", return_value=f"Boot0008* Repart {plan['transaction']}\n"
                                                                   f"Boot0009* Repart {plan['transaction']}"),
                      mock.patch("bootstrap.selector_esp", return_value=(selector_disk, 1, "/dev/target1")),
                      mock.patch("bootstrap.geometry", return_value=current_table),
                      mock.patch("bootstrap._require_booted_selector", return_value="f" * 64),
                      mock.patch("bootstrap._require_proven_temporary_path",
                                 return_value=("temporary", "a" * 64)),
                      mock.patch("bootstrap._require_original_or_proven_helper",
                                 return_value=("original", "f" * 64)),
                      mock.patch("bootstrap._ensure_final_selector_entry", return_value=("0008", "f" * 64)),
                      mock.patch("bootstrap._persist_handoff_proof"),
                      mock.patch("bootstrap._verify_selector_entry", return_value="a" * 64),
                      mock.patch("bootstrap._write_install_records"),
                      mock.patch("bootstrap.set_efi_variable") as set_variable):
                    bootstrap.keep_recovery_first(plan, "/dev/target", object())
                expected = {"original": "0008", "temporary": "0009", "original-ready": "0008,0009",
                            "final": "0008"}[stage]
                set_variable.assert_called_once_with("--bootorder", "BootOrder", expected)


class PackageUpdateLockTest(unittest.TestCase):
    @staticmethod
    def _members(*device_numbers):
        members = []
        for number in device_numbers:
            disk = mock.Mock()
            disk.stat.return_value = mock.Mock(st_rdev=os.makedev(7, number))
            members.append((number, disk))
        return members

    def test_independent_transactions_share_package_lock(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / "run" / "repart"
            with mock.patch("repart.resolved_members", side_effect=(self._members(1), self._members(2))):
                with contextlib.ExitStack() as locks:
                    locks.enter_context(transaction_lock(plan, runtime=runtime))
                    locks.enter_context(transaction_lock(plan, runtime=runtime))
            self.assertTrue((runtime / "package.lock").is_file())

    def test_package_update_lock_rejects_transaction_start(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / "run" / "repart"
            runtime.mkdir(parents=True)
            lock_fd = os.open(runtime / "package.lock", os.O_RDWR | os.O_CREAT, 0o600)
            with os.fdopen(lock_fd, "r+") as package_lock:
                fcntl.flock(package_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(ValueError, "package update is in progress"):
                    with transaction_lock(plan, runtime=runtime):
                        self.fail("transaction entered while package update held its lock")

    def test_stale_package_marker_blocks_recovery_until_resolved(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / "run" / "repart"
            runtime.mkdir(parents=True)
            (runtime / "package-update").write_text("reparture-package-transaction\n")
            with self.assertRaisesRegex(ValueError, "package update marker .* remains"):
                with transaction_lock(plan, runtime=runtime):
                    self.fail("transaction entered with an unresolved package marker")

    def test_unsafe_package_lock_symlink_is_rejected(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "run" / "repart"
            runtime.mkdir(parents=True)
            target = root / "attacker-controlled-lock"
            target.write_text("")
            (runtime / "package.lock").symlink_to(target)
            with self.assertRaises(OSError):
                with transaction_lock(plan, runtime=runtime):
                    self.fail("transaction accepted a symlinked package lock")

    def test_unsafe_runtime_directory_symlink_is_rejected(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "other-runtime"
            target.mkdir()
            runtime = root / "run" / "repart"
            runtime.parent.mkdir()
            runtime.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "root-owned non-writable real directory"):
                with transaction_lock(plan, runtime=runtime):
                    self.fail("transaction accepted a symlinked runtime directory")


class RootGrowthGuardCheckpointTests(unittest.TestCase):
    def _root(self, parent):
        root = Path(parent)
        etc = root / "etc"
        etc.mkdir()
        (etc / "policy.conf").write_text("approved policy\n")
        os.utime(etc, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
        return root

    def _entry(self, root, receipt, kind="ext4", store=None):
        if kind == "xfs":
            digest_version = filesystems.XFS_PROJECT_TREE_DIGEST_VERSION
            self.assertIsNotNone(store)

            def metadata(path, filesystem_type, mode, mount_options=None, *, include_xfs_project_id=False):
                if include_xfs_project_id:
                    return [], self._xfs_project_id(path)
                return []

            include_inode_flags = True
        else:
            digest_version = filesystems.SPARSE_TREE_DIGEST_VERSION
            metadata = lambda *_args, **_kwargs: []
            include_inode_flags = False
        with mock.patch.object(filesystems, "check_inode_metadata", side_effect=metadata):
            measured = filesystems.measured_tree(
                root, kind, include_inode_flags=include_inode_flags,
                tree_digest_version=digest_version)
        timestamps = None
        if kind == "xfs":
            with mock.patch.object(filesystems, "xfs_inode_metadata_fd",
                                   side_effect=self._xfs_project_metadata_fd):
                timestamps = filesystems.write_timestamp_metadata(
                    root, store, "1", include_project_ids=True,
                )
            timestamps["segment_index"] = filesystems._create_segment_index(
                store, timestamps["archive"], "1.times.segments",
                timestamps["sha256"], timestamps["archive_bytes"],
            )
        entry = {
            "archive_version": filesystems.ARCHIVE_VERSION,
            "filesystem_type": kind,
            "archive_format": "xfsdump" if kind == "xfs" else "tar-pax",
            "tree_digest_version": digest_version,
            "inode_flags_version": filesystems.XFS_INODE_FLAGS_VERSION if kind == "xfs" else 0,
            "tree_sha256": measured["tree_sha256"],
        }
        if kind == "xfs":
            entry["xfs_project_metadata_version"] = filesystems.XFS_PROJECT_METADATA_VERSION
            entry["timestamps"] = timestamps
            entry["inode_flags"] = []
        if receipt is not None:
            entry["root_growth_guard"] = receipt
        return entry

    def _verify(self, root, entry, store=None):
        kind = entry["filesystem_type"]
        filesystem = {"type": kind, "uuid": "12345678-1234-1234-1234-123456789abc",
                      "mountpoint": "/", "mount_options": {}}
        with mock.patch.object(filesystems, "require_block_device_offline"), \
                mock.patch.object(filesystems, "verify_identity"), \
                mock.patch.object(filesystems, "source_check"), \
                mock.patch.object(filesystems, "xfs_inode_metadata_fd",
                                  side_effect=self._xfs_project_metadata_fd), \
                mock.patch.object(filesystems, "check_inode_metadata", side_effect=self._inode_metadata(kind)), \
                mock.patch.object(filesystems, "mounted", return_value=contextlib.nullcontext(root)):
            return filesystems.verify_restored_filesystem(
                "/dev/test-root", filesystem, entry, root_growth_guard=True,
                store=store, number="1")

    @staticmethod
    def _xfs_project_id(path):
        return 37 if path.name in {"etc", "policy.conf", "growroot-disabled"} else 0

    @classmethod
    def _xfs_project_metadata_fd(cls, descriptor):
        path = Path(os.readlink(f"/proc/self/fd/{descriptor}"))
        return [], cls._xfs_project_id(path)

    @staticmethod
    def _inode_metadata(kind):
        if kind != "xfs":
            return lambda *_args, **_kwargs: []

        def metadata(path, filesystem_type, mode, mount_options=None, *, include_xfs_project_id=False):
            if include_xfs_project_id:
                return [], RootGrowthGuardCheckpointTests._xfs_project_id(path)
            return []

        return metadata

    def test_replay_omits_only_the_exact_generated_guard_and_restores_etc_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            receipt = filesystems.capture_root_growth_guard_receipt(root)
            self.assertIsNotNone(receipt)
            entry = self._entry(root, receipt)
            install_root_growth_guard(root)
            self.assertNotEqual((root / "etc").stat().st_mtime_ns, receipt["etc_mtime_ns"])

            restored = self._verify(root, entry)
            self.assertEqual(restored["tree_sha256"], entry["tree_sha256"])

            marker = root / filesystems.ROOT_GROWTH_GUARD_PATH
            marker.write_bytes(b"changed\n")
            with self.assertRaisesRegex(ValueError, "contents differ"):
                self._verify(root, entry)

            marker.write_bytes(filesystems.ROOT_GROWTH_GUARD_CONTENT)
            marker.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "ownership or permissions"):
                self._verify(root, entry)

            marker.chmod(0o600)
            (root / "etc" / "unapproved.conf").write_text("outside the sealed generation\n")
            with self.assertRaisesRegex(ValueError, "checkpoint differs from the sealed tree"):
                self._verify(root, entry)

    def test_receipt_does_not_mask_an_absent_guard_or_selinux_label_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            receipt = filesystems.capture_root_growth_guard_receipt(root)
            entry = self._entry(root, receipt)
            restored = self._verify(root, entry)
            self.assertEqual(restored["tree_sha256"], entry["tree_sha256"])

            install_root_growth_guard(root)
            with mock.patch.object(filesystems, "_xattr_or_none", side_effect=[b"wrong", None]):
                with self.assertRaisesRegex(ValueError, "SELinux label"):
                    self._verify(root, entry)

    def test_existing_operator_opt_out_remains_part_of_the_sealed_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            marker = root / filesystems.ROOT_GROWTH_GUARD_PATH
            marker.write_text("operator policy\n")
            original = marker.read_bytes()
            receipt = filesystems.capture_root_growth_guard_receipt(root)
            self.assertIsNone(receipt)
            entry = self._entry(root, receipt)

            install_root_growth_guard(root)
            restored = self._verify(root, entry)
            self.assertEqual(marker.read_bytes(), original)
            self.assertEqual(restored["tree_sha256"], entry["tree_sha256"])

    def test_xfs_project_metadata_remains_in_the_guarded_root_digest(self):
        from test_filesystems import FileStore

        # The mocked verifier mount cannot enforce noatime; keep reads on relatime storage.
        with tempfile.TemporaryDirectory(prefix="repart-xfs-guard-", dir="/var/tmp") as directory:
            root = Path(directory) / "rootfs"
            root.mkdir()
            root = self._root(root)
            receipt = filesystems.capture_root_growth_guard_receipt(root)

            donor = Path(directory) / "donor"
            donor.mkdir()
            store = FileStore(donor)
            for path in (root, *root.rglob("*")):
                metadata = path.lstat()
                atime_ns = max(metadata.st_mtime_ns, metadata.st_ctime_ns, 1_900_000_000_000_000_000)
                os.utime(path, ns=(atime_ns, metadata.st_mtime_ns), follow_symlinks=False)
            entry = self._entry(root, receipt, "xfs", store)
            install_root_growth_guard(root)
            with mock.patch.object(filesystems, "xfs_inode_metadata_fd",
                                   side_effect=self._xfs_project_metadata_fd):
                filesystems.restore_timestamp_metadata(
                    store, root, entry["timestamps"], verify_readback=True,
                )
            restored = self._verify(root, entry, store)
            self.assertEqual(restored["tree_sha256"], entry["tree_sha256"])


if __name__ == "__main__":
    unittest.main()
