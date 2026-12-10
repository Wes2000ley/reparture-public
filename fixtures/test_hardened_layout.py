import importlib.util
from pathlib import Path
import tempfile
import unittest


LAYOUT_PATH = Path(__file__).with_name("hardened-layout.py")
SPEC = importlib.util.spec_from_file_location("hardened_layout", LAYOUT_PATH)
layout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(layout)


class HardenedLayoutTests(unittest.TestCase):
    def test_full_profile_fills_source_disks_and_reorders_data_partitions(self):
        system, data, system_size, data_size = layout.entries_for("full")
        layout.validate_layout(system, data, system_size, data_size)

        self.assertGreater(max(start + size for _, _, start, size, _, _ in system),
                           system_size * 0.99)
        self.assertGreater(max(start + size for _, _, start, size, _, _ in data),
                           data_size * 0.99)
        self.assertEqual(
            [entry[0] for entry in sorted(data, key=lambda entry: entry[4])],
            list(range(len(data), 0, -1)),
        )
        self.assertEqual(len(system) + len(data), 15)
        self.assertTrue(all(entry[2] != entry[4] for entry in system + data))
        self.assertLess(sum(entry[5] for entry in system),
                        sum(entry[3] for entry in system))
        self.assertLess(sum(entry[5] for entry in data),
                        sum(entry[3] for entry in data))
        self.assertGreaterEqual(sum(entry[5] > entry[3] for entry in data), 4)
        self.assertTrue(all(size > 300 for _, _, _, _, _, size in system + data))

    def test_full_profile_separates_all_required_mounts(self):
        system, data, _, _ = layout.entries_for("full")
        mounts = {entry[1] for entry in system + data}

        self.assertTrue({
            "/", "/boot", "/root", "/home", "/tmp", "/var", "/var/lib",
            "/var/log", "/var/log/audit", "/var/tmp", "/var/lib/docker",
            "/var/lib/pgsql", "/var/lib/pgsql/wal",
            "/var/lib/pgsql/tablespaces", "/srv",
        } <= mounts)

    def test_mixed_profile_uses_both_filesystem_families(self):
        for profile in ("basic", "full"):
            system, data, _, _ = layout.entries_for(profile)
            filesystems = layout.filesystems_for("mixed", system, data)
            labels = [layout.filesystem_label(mountpoint) for mountpoint in filesystems]

            self.assertEqual(set(filesystems.values()), {"xfs", "ext4"})
            self.assertEqual(set(filesystems), {entry[1] for entry in system + data})
            self.assertEqual(len(labels), len(set(labels)))
            self.assertTrue(all(len(label) <= 12 for label in labels))

    def test_full_fstab_matches_mount_families_and_restrictive_options(self):
        system, data, _, _ = layout.entries_for("full")
        filesystems = layout.filesystems_for("mixed", system, data)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "etc").mkdir()
            layout.write_fstab(root, system, data, filesystems)
            entries = {}
            for line in (root / "etc/fstab").read_text().splitlines():
                source, target, kind, options, *_ = line.split()
                entries[target] = (source, kind, set(options.split(",")))

        for mountpoint, kind in filesystems.items():
            source, observed_kind, options = entries[mountpoint]
            self.assertEqual(source, f"UUID={layout.filesystem_uuid(mountpoint)}")
            self.assertEqual(observed_kind, kind)
            if mountpoint != "/":
                self.assertTrue({"nodev", "nosuid"} <= options)
        self.assertIn("noexec", entries["/var/lib/pgsql"][2])
        self.assertNotIn("noexec", entries["/var/lib/docker"][2])
        self.assertEqual(entries["/boot/efi"][1], "vfat")
        self.assertTrue({"nodev", "nosuid", "noexec"} <= entries["/boot/efi"][2])

    def test_full_efi_grub_stub_loads_config_from_separate_boot(self):
        boot_uuid = layout.filesystem_uuid("/boot")
        config = layout.grub_esp_config(boot_uuid)

        self.assertIn(f"search.fs_uuid {boot_uuid} root", config)
        self.assertIn("set prefix=($root)'/grub2'", config)
        self.assertIn("configfile $prefix/grub.cfg", config)
        self.assertNotIn("/boot/grub2", config)

    def test_full_bls_paths_are_relative_to_the_separate_boot_filesystem(self):
        with tempfile.TemporaryDirectory() as temporary:
            boot = Path(temporary)
            entries = boot / "loader/entries"
            entries.mkdir(parents=True)
            entry = entries / "kernel.conf"
            entry.write_text(
                "title Test\nlinux /boot/vmlinuz-test\n"
                "initrd /boot/initramfs-test.img\noptions root=UUID=test\n")

            layout.rewrite_bls_boot_paths(boot)

            self.assertEqual(entry.read_text(),
                             "title Test\nlinux /vmlinuz-test\n"
                             "initrd /initramfs-test.img\noptions root=UUID=test\n")

    def test_overlapping_target_layout_is_rejected(self):
        system, data, system_size, data_size = layout.entries_for("full")
        home = list(system[1])
        home[4] = system[0][4] + system[0][5] - 1
        invalid_system = system[:1] + (tuple(home),) + system[2:]

        with self.assertRaisesRegex(ValueError, "target system layout overlaps"):
            layout.validate_layout(invalid_system, data, system_size, data_size)


if __name__ == "__main__":
    unittest.main()
