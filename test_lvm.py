#!/usr/bin/env python3
"""Pure planner tests and an opt-in, disposable loop-device LVM integration test."""

import contextlib
import copy
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import lvm


def fixture_inventory():
    extent_bytes = 4 * 1024 * 1024
    return {
        "schema": lvm.SCHEMA,
        "pvs": [{
            "path": "/dev/loop0", "uuid": "PV-0001", "vg_name": "vgtest",
            "size_sectors": 1024 * 1024, "free_sectors": 512 * 1024,
            "extent_count": 128, "free_extents": 64, "attributes": "a--",
        }],
        "vgs": [{
            "name": "vgtest", "uuid": "VG-0001", "sequence": 3, "attributes": "wz--n-",
            "extent_sectors": extent_bytes // 512, "extent_bytes": extent_bytes,
            "extent_count": 128, "free_extents": 8, "pv_uuids": ["PV-0001"],
            "pvs": ["/dev/loop0"], "lock_type": "", "clustered": "", "shared": "",
            "lvs": [
                {
                    "name": "data", "uuid": "LV-DATA", "path": "/dev/vgtest/data",
                    "size_sectors": 256 * 1024, "size_bytes": 128 * 1024 * 1024, "extents": 32,
                    "attributes": "-wi-a-----", "pool_lv": "", "origin": "",
                    "role": "public", "layout": "linear", "segments": 1, "eligible": True,
                    "ineligible_reason": "", "active": True, "open": False,
                },
                {
                    "name": "grow", "uuid": "LV-GROW", "path": "/dev/vgtest/grow",
                    "size_sectors": 128 * 1024, "size_bytes": 64 * 1024 * 1024, "extents": 16,
                    "attributes": "-wi-a-----", "pool_lv": "", "origin": "",
                    "role": "public", "layout": "linear", "segments": 1, "eligible": True,
                    "ineligible_reason": "", "active": True, "open": False,
                },
            ],
        }],
    }


class StandaloneApplyTests(unittest.TestCase):
    def test_standalone_apply_refuses_before_resizing(self):
        for arguments in (
                ["lvm.py", "apply", "plan.json", "--backup-sealed"],
                ["lvm.py", "apply", "plan.json"],
                ["lvm.py", "apply"]):
            with self.subTest(arguments=arguments):
                error = io.StringIO()
                with (mock.patch.object(lvm.sys, "argv", arguments),
                      mock.patch.object(lvm, "apply_resize_plan") as resize,
                      contextlib.redirect_stderr(error)):
                    self.assertEqual(lvm.main(), 1)
                resize.assert_not_called()
                self.assertIn("standalone LVM apply is disabled", error.getvalue())
                self.assertIn("reparture apply", error.getvalue())


class PlannerTests(unittest.TestCase):
    def test_shrinks_precede_extensions_and_reuse_their_extents(self):
        inventory = fixture_inventory()
        targets = {"LV-DATA": 64 * 1024 * 1024, "LV-GROW": 128 * 1024 * 1024}
        plan = lvm.make_resize_plan(inventory, targets)
        self.assertEqual([op["lv_uuid"] for op in plan["operations"]], ["LV-DATA", "LV-GROW"])
        self.assertEqual(plan["operations"][0]["target_extents"], 16)
        self.assertEqual(plan["operations"][1]["target_extents"], 32)

    def test_rejects_sizes_that_are_not_exact_extents(self):
        inventory = fixture_inventory()
        with self.assertRaisesRegex(lvm.LVMError, "multiple of"):
            lvm.make_resize_plan(inventory, {"LV-DATA": 65 * 1024 * 1024})

    def test_rejects_grow_when_free_and_reclaimed_extents_are_insufficient(self):
        inventory = fixture_inventory()
        inventory["vgs"][0]["free_extents"] = 1
        with self.assertRaisesRegex(lvm.LVMError, "only 1 will be available"):
            lvm.make_resize_plan(inventory, {"LV-GROW": 128 * 1024 * 1024})

    def test_rejects_complex_or_open_lvs(self):
        inventory = fixture_inventory()
        inventory["vgs"][0]["lvs"][0]["eligible"] = False
        with self.assertRaisesRegex(lvm.LVMError, "plain writable linear"):
            lvm.make_resize_plan(inventory, {"LV-DATA": 64 * 1024 * 1024})
        inventory = fixture_inventory()
        inventory["vgs"][0]["lvs"][0]["open"] = True
        inventory["vgs"][0]["lvs"][0]["attributes"] = "-wi-ao----"
        plan = lvm.make_resize_plan(inventory, {"LV-DATA": 64 * 1024 * 1024})
        self.assertTrue(plan["operations"][0]["planned_open"])

    def test_resize_and_activate_accept_plain_success_text(self):
        with tempfile.NamedTemporaryFile() as device:
            resolved = str(Path(device.name).resolve())

            def succeed(stdout):
                def run(args, **kwargs):
                    self.assertNotIn("--readonly", args)
                    self.assertIn(resolved, args)
                    return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")
                return run

            with mock.patch.object(lvm.subprocess, "run", side_effect=succeed(
                    "  Logical volume vg/lv successfully resized.\n")):
                self.assertIsNone(lvm._run_lvm(
                    "resize", [device.name], "--yes", "--extents", "10", "vg/lv",
                    read_only=False))
            with mock.patch.object(lvm.subprocess, "run", side_effect=succeed("")):
                self.assertIsNone(lvm._run_lvm(
                    "activate", [device.name], "--activate", "n", "vg/lv",
                    read_only=False))

    def test_report_commands_still_require_json(self):
        with tempfile.NamedTemporaryFile() as device:
            def run(args, **kwargs):
                return subprocess.CompletedProcess(args, 0, stdout="not json\n", stderr="")

            with mock.patch.object(lvm.subprocess, "run", side_effect=run):
                with self.assertRaisesRegex(lvm.LVMError, "invalid JSON"):
                    lvm._run_lvm("lvs", [device.name], read_only=True)

    def test_plan_checksum_detects_edits(self):
        plan = lvm.make_resize_plan(fixture_inventory(), {"LV-DATA": 64 * 1024 * 1024})
        changed = copy.deepcopy(plan)
        changed["operations"][0]["target_extents"] = 12
        with self.assertRaisesRegex(lvm.LVMError, "checksum"):
            lvm._verify_plan(changed)


@unittest.skipUnless(os.getenv("LVM_LOOP_TEST") == "1" and os.geteuid() == 0,
                     "set LVM_LOOP_TEST=1 as root in Fedora WSL for the disposable loop-device test")
class LoopDeviceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="codex-lvm-loop-")
        self.root = Path(self.temporary.name)
        self.vg_name = f"codex_lvm_{os.getpid()}"
        self.loops = []
        self.selectors = []
        for index in range(2):
            image = self.root / f"pv-{index}.raw"
            with image.open("wb") as file:
                file.truncate(256 * 1024 * 1024)
            loop = subprocess.run(
                ["losetup", "--find", "--show", str(image)], check=True,
                text=True, capture_output=True,
            ).stdout.strip()
            self.loops.append(loop)
            selector = self.root / f"pv-{index}"
            selector.symlink_to(loop)
            self.selectors.append(str(selector))
            self._command("pvcreate", "--yes", loop)
        self._command("vgcreate", self.vg_name, *self.loops)
        self._command("lvcreate", "--yes", "--size", "128M", "--name", "data", self.vg_name)
        self._command("lvcreate", "--yes", "--size", "64M", "--name", "grow", self.vg_name)

    def tearDown(self):
        if self.loops:
            for command, args in (
                ("lvremove", ("--yes", self.vg_name)),
                ("vgremove", ("--yes", self.vg_name)),
            ):
                command_args = [command]
                for loop in self.loops:
                    command_args.extend(("--devices", loop))
                command_args.extend(args)
                subprocess.run(
                    command_args,
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            for loop in self.loops:
                subprocess.run(
                    ["pvremove", "--yes", "--devices", loop, loop],
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                subprocess.run(["losetup", "--detach", loop], check=False)
        self.temporary.cleanup()

    def _command(self, command, *arguments):
        environment = os.environ.copy()
        environment["LVM_SUPPRESS_FD_WARNINGS"] = "1"
        devices = [part for loop in self.loops for part in ("--devices", loop)]
        return subprocess.run(
            [command, *devices, *arguments], check=True,
            text=True, capture_output=True, env=environment,
        )

    def test_exact_shrink_then_extend_and_replay(self):
        inventory = lvm.inspect(self.selectors)
        self.assertEqual(len(inventory["pvs"]), 2)
        with self.assertRaisesRegex(lvm.LVMError, "PV"):
            lvm.inspect(self.selectors[:1])
        vg = inventory["vgs"][0]
        self.assertEqual(vg["name"], self.vg_name)
        volumes = {lv["name"]: lv for lv in vg["lvs"]}
        self.assertTrue(volumes["data"]["eligible"])
        self.assertTrue(volumes["grow"]["eligible"])
        plan = lvm.make_resize_plan(inventory, {
            volumes["data"]["uuid"]: 64 * 1024 * 1024,
            volumes["grow"]["uuid"]: 400 * 1024 * 1024,
        })
        growth_extents = 400 * 1024 * 1024 // vg["extent_bytes"] - volumes["grow"]["extents"]
        reclaimed_extents = volumes["data"]["extents"] - 64 * 1024 * 1024 // vg["extent_bytes"]
        self.assertGreater(growth_extents, vg["free_extents"])
        self.assertLessEqual(growth_extents, vg["free_extents"] + reclaimed_extents)
        with Path(f"/dev/{self.vg_name}/data").open("rb") as source:
            self.assertTrue(source.read(1))
            live_inventory = lvm.inspect(self.selectors)
            live_volumes = {lv["name"]: lv for lv in live_inventory["vgs"][0]["lvs"]}
            self.assertTrue(live_volumes["data"]["open"])
            live_plan = lvm.make_resize_plan(live_inventory, {
                live_volumes["data"]["uuid"]: 64 * 1024 * 1024,
            })
            self.assertTrue(live_plan["operations"][0]["planned_open"])
            with self.assertRaisesRegex(lvm.LVMError, "became open"):
                lvm.apply_resize_plan(live_plan, backup_sealed=True)
        grow_operation = next(operation for operation in plan["operations"]
                              if operation["lv_name"] == "grow")
        data_active_before = next(lv for lv in vg["lvs"] if lv["name"] == "data")["active"]
        with lvm.active_device(plan, grow_operation) as device:
            self.assertEqual(int(subprocess.run(
                ["blockdev", "--getsize64", str(device)],
                check=True, capture_output=True, text=True,
            ).stdout.strip()), 64 * 1024 * 1024)
        state = {lv["name"]: lv for lv in lvm.inspect(self.selectors)["vgs"][0]["lvs"]}
        self.assertFalse(state["grow"]["active"])
        self.assertEqual(state["data"]["active"], data_active_before)
        with self.assertRaisesRegex(RuntimeError, "simulated archive failure"):
            with lvm.active_device(plan, grow_operation) as device:
                self.assertEqual(int(subprocess.run(
                    ["blockdev", "--getsize64", str(device)],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()), 64 * 1024 * 1024)
                raise RuntimeError("simulated archive failure")
        self.assertFalse(next(
            lv for lv in lvm.inspect(self.selectors)["vgs"][0]["lvs"] if lv["name"] == "grow"
        )["active"])
        with self.assertRaisesRegex(lvm.LVMError, "sealed-backup"):
            lvm.apply_resize_plan(plan)
        original_run_lvm = lvm._run_lvm
        resize_count = 0

        def stop_after_first_resize(command, *arguments, **options):
            nonlocal resize_count
            result = original_run_lvm(command, *arguments, **options)
            if command == "resize":
                resize_count += 1
                if resize_count == 1:
                    raise RuntimeError("simulated process interruption")
            return result

        with mock.patch.object(lvm, "_run_lvm", side_effect=stop_after_first_resize):
            with self.assertRaisesRegex(RuntimeError, "simulated process interruption"):
                lvm.apply_resize_plan(plan, backup_sealed=True)
        interrupted = {
            lv["name"]: lv["size_bytes"] for lv in lvm.inspect(self.selectors)["vgs"][0]["lvs"]
        }
        self.assertEqual(interrupted["data"], 64 * 1024 * 1024)
        self.assertEqual(interrupted["grow"], 64 * 1024 * 1024)
        result = lvm.apply_resize_plan(plan, backup_sealed=True)
        self.assertEqual(set(result["completed"]), {volumes["data"]["uuid"], volumes["grow"]["uuid"]})
        current = lvm.inspect(self.selectors)["vgs"][0]
        sizes = {lv["name"]: lv["size_bytes"] for lv in current["lvs"]}
        self.assertEqual(sizes["data"], 64 * 1024 * 1024)
        self.assertEqual(sizes["grow"], 400 * 1024 * 1024)
        with lvm.active_device(plan, grow_operation) as device:
            self.assertEqual(int(subprocess.run(
                ["blockdev", "--getsize64", str(device)],
                check=True, capture_output=True, text=True,
            ).stdout.strip()), 400 * 1024 * 1024)
            subprocess.run(
                ["dd", f"if={device}", "of=/dev/null", "bs=4096", "count=1", "status=none"],
                check=True, capture_output=True,
            )
        self.assertFalse(next(
            lv for lv in lvm.inspect(self.selectors)["vgs"][0]["lvs"] if lv["name"] == "grow"
        )["active"])
        replay = lvm.apply_resize_plan(plan, backup_sealed=True)
        self.assertEqual(set(replay["completed"]), {volumes["data"]["uuid"], volumes["grow"]["uuid"]})
        for name in ("data", "grow"):
            operation = next(item for item in plan["operations"] if item["lv_name"] == name)
            with lvm.active_device(plan, operation) as device:
                subprocess.run(
                    ["mkfs.ext4", "-F", str(device)],
                    check=True, capture_output=True, text=True,
                )
                subprocess.run(
                    ["e2fsck", "-fn", str(device)],
                    check=True, capture_output=True, text=True,
                )


if __name__ == "__main__":
    unittest.main()
