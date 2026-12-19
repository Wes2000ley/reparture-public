"""Focused tests for native XFS feature discovery and formatter selection."""

import subprocess
import unittest
from unittest import mock

import filesystems


AL2_INFO = """meta-data=/dev/test isize=512 agcount=4, agsize=1000 blks
         =                       sectsz=512 attr=2, projid32bit=1
         =                       crc=1 finobt=1 spinodes=0
data     =                       bsize=4096 blocks=1000, imaxpct=25
         =                       sunit=0 swidth=0 blks
naming   =version 2              bsize=4096 ascii-ci=0 ftype=1
log      =internal log           bsize=4096 blocks=128, version=2
         =                       sectsz=512 sunit=0 blks, lazy-count=1
realtime =none                   extsz=4096 blocks=0, rtextents=0
"""

OL8_INFO = """meta-data=/dev/test isize=512 agcount=4, agsize=1000 blks
         =                       sectsz=512 attr=2, projid32bit=1
         =                       crc=1 finobt=1, sparse=1, rmapbt=0
         =                       reflink=1 bigtime=0 inobtcount=0
data     =                       bsize=4096 blocks=1000, imaxpct=25
         =                       sunit=0 swidth=0 blks
naming   =version 2              bsize=4096 ascii-ci=0 ftype=1
log      =internal log           bsize=4096 blocks=128, version=2
         =                       sectsz=512 sunit=0 blks, lazy-count=1
realtime =none                   extsz=4096 blocks=0, rtextents=0
"""

AL2_DATABASE = """versionnum = 0xb4b5
features2 = 0x18a
bad_features2 = 0x18a
features_compat = 0
features_ro_compat = 0x1
features_incompat = 0x1
features_log_incompat = 0
qflags = 0
"""

AL2_USAGE = """Usage: mkfs.xfs
/* blocksize */ [-b log=n|size=num]
/* metadata */ [-m crc=0|1,finobt=0|1,uuid=xxx]
/* data subvol */ [-d agcount=n,file,name=xxx,size=num,(sunit=value,swidth=value),sectsize=num]
/* sectorsize */ [-s log=n|size=num]
/* inode size */ [-i log=n|size=num,maxpct=n,attr=0|1|2,projid32bit=0|1,sparse=0|1]
/* log subvol */ [-l internal,size=num,version=n,sectsize=num,lazy-count=0|1]
/* naming */ [-n size=num,version=2|ci,ftype=0|1]
"""

OL8_USAGE = """Usage: mkfs.xfs
/* blocksize */ [-b size=num]
/* metadata */ [-m crc=0|1,finobt=0|1,rmapbt=0|1,reflink=0|1,inobtcount=0|1,bigtime=0|1]
/* data subvol */ [-d agcount=n,file,name=xxx,size=num,(sunit=value,swidth=value),sectsize=num]
/* sectorsize */ [-s size=num]
/* inode size */ [-i size=num,maxpct=n,attr=0|1|2,projid32bit=0|1,sparse=0|1]
/* log subvol */ [-l internal,size=num,version=n,sectsize=num,lazy-count=0|1]
/* naming */ [-n size=num,version=2|ci,ftype=0|1]
"""

AL2_EXT4_REPORT = """Filesystem features: has_journal ext_attr resize_inode dir_index filetype extent 64bit flex_bg sparse_super large_file huge_file uninit_bg dir_nlink extra_isize
Block size:               4096
Inode size:               256
Block count:              131072
Reserved block count:     6553
"""


def run_options(info=AL2_INFO, database=AL2_DATABASE, usage=AL2_USAGE):
    with mock.patch.object(filesystems, "capture", side_effect=[info, database]), \
            mock.patch.object(
                filesystems.subprocess, "run",
                return_value=subprocess.CompletedProcess(
                    ["mkfs.xfs", "-m", "help"], 1, stdout=usage
                ),
            ):
        return filesystems.xfs_options("/dev/test")


class XfsOptionDiscoveryTest(unittest.TestCase):
    def test_stripe_alignment_converts_filesystem_blocks_to_512_byte_formatter_units(self):
        info = AL2_INFO.replace("sunit=0 swidth=0 blks", "sunit=128 swidth=128 blks")
        info = info.replace("sectsz=512", "sectsz=4096")
        info = info.replace("sunit=0 blks, lazy-count=1", "sunit=4 blks, lazy-count=1")
        usage = AL2_USAGE.replace("sectsize=num,lazy-count", "sectsize=num,sunit=num,lazy-count")
        options = run_options(info=info, usage=usage)
        self.assertEqual(options[options.index("-s") + 1], "size=4096")
        self.assertEqual(options[options.index("-l") + 1], "version=2,lazy-count=1,sunit=32")
        self.assertEqual(options[options.index("-d") + 1], "sunit=1024,swidth=1024")

    def test_quota_accounting_and_enforcement_flags_fail_before_format_selection(self):
        database = AL2_DATABASE.replace("qflags = 0", "qflags = 0x8")
        with mock.patch.object(
                filesystems.subprocess, "run",
                side_effect=AssertionError("formatter selection must not run")):
            with self.assertRaisesRegex(ValueError, "qflags=0x8"):
                run_options(database=database)

    def test_quota_flag_inventory_keeps_shared_group_project_enforcement_explicit(self):
        state = filesystems.parse_xfs_quota_flags(0x7F | 0x80)
        self.assertEqual(state["qflags"], 0xFF)
        self.assertTrue(state["user_accounting"])
        self.assertTrue(state["user_enforcement"])
        self.assertTrue(state["user_checked"])
        self.assertTrue(state["project_accounting"])
        self.assertTrue(state["group_project_enforcement"])
        self.assertTrue(state["group_project_checked"])
        self.assertTrue(state["group_accounting"])
        self.assertEqual(state["unknown_flags"], 0x80)

    def test_quota_state_reads_only_the_superblock_qflags_field(self):
        with mock.patch.object(filesystems, "capture", return_value="qflags = 0x8") as capture:
            state = filesystems.xfs_quota_state("/dev/test")
        self.assertEqual(state["qflags"], 8)
        self.assertTrue(state["project_accounting"])
        capture.assert_called_once_with("xfs_db", "-r", "-c", "sb 0", "-c", "p qflags", "/dev/test")

    def test_al2_old_xfs_info_uses_superblock_masks_for_omitted_features(self):
        self.assertEqual(
            run_options(),
            ["-b", "size=4096", "-s", "size=512",
             "-m", "crc=1,finobt=1",
             "-i", "sparse=0,projid32bit=1,attr=2,size=512,maxpct=25",
             "-n", "version=2,ftype=1",
             "-l", "version=2,lazy-count=1"],
        )

    def test_data_and_log_geometry_are_read_from_their_own_xfs_info_lines(self):
        info = AL2_INFO.replace("log      =internal log           bsize=4096",
                                "log      =internal log           bsize=1024")
        info = info.replace("sectsz=512 sunit=0 blks, lazy-count=1",
                            "sectsz=4096 sunit=0 blks, lazy-count=1")
        options = run_options(info)
        self.assertIn("size=4096", options)
        self.assertIn("version=2,lazy-count=1,sectsize=4096", options)

    def test_ol8_reflink_and_sparse_are_preserved_but_absent_new_options_are_omitted(self):
        database = AL2_DATABASE.replace("features_ro_compat = 0x1", "features_ro_compat = 0x5")
        database = database.replace("features_incompat = 0x1", "features_incompat = 0x3")
        options = run_options(OL8_INFO, database, OL8_USAGE)
        rendered = " ".join(options)
        self.assertIn("rmapbt=0,reflink=1,bigtime=0,inobtcount=0", rendered)
        self.assertIn("sparse=1,projid32bit=1,attr=2,size=512,maxpct=25", rendered)
        self.assertFalse(any("nrext64" in item or "exchange" in item or "parent" in item
                             for item in options))

    def test_enabled_feature_without_native_formatter_support_fails(self):
        database = AL2_DATABASE.replace("features_ro_compat = 0x1", "features_ro_compat = 0x5")
        with self.assertRaisesRegex(ValueError, "reflink is enabled.*cannot reproduce"):
            run_options(database=database)

    def test_info_cannot_override_superblock_feature_bits(self):
        info = OL8_INFO.replace("reflink=1", "reflink=0")
        database = AL2_DATABASE.replace("features_ro_compat = 0x1", "features_ro_compat = 0x5")
        database = database.replace("features_incompat = 0x1", "features_incompat = 0x3")
        with self.assertRaisesRegex(ValueError, "xfs_info reflink disagrees"):
            run_options(info, database, OL8_USAGE)

    def test_unknown_incompatible_bits_fail_before_formatter_selection(self):
        database = AL2_DATABASE.replace("features_incompat = 0x1", "features_incompat = 0x801")
        with mock.patch.object(filesystems, "capture", side_effect=[AL2_INFO, database]), \
                mock.patch.object(filesystems.subprocess, "run") as formatter:
            with self.assertRaisesRegex(ValueError, "unknown incompatible feature bits"):
                filesystems.xfs_options("/dev/test")
        formatter.assert_not_called()

    def test_features2_mismatch_is_rejected(self):
        database = AL2_DATABASE.replace("bad_features2 = 0x18a", "bad_features2 = 0")
        with self.assertRaisesRegex(ValueError, "features2 copies disagree"):
            run_options(database=database)

    def test_v4_superblock_features_are_decoded_without_v5_fields(self):
        version4 = AL2_DATABASE.replace("0xb4b5", "0xbcb4").replace("0x18a", "0x28a")
        version4 = "\n".join(line for line in version4.splitlines()
                               if not line.startswith(("features_compat", "features_ro_compat",
                                                       "features_incompat", "features_log_incompat")))
        info = AL2_INFO.replace("crc=1 finobt=1", "crc=0 finobt=0")
        options = run_options(info, version4, AL2_USAGE)
        self.assertIn("crc=0,finobt=0", options)
        self.assertIn("version=2,lazy-count=1", options)


class OldExt4FeatureCompatibilityTest(unittest.TestCase):
    def test_al2_uninit_bg_is_preserved_instead_of_rejected_as_unknown(self):
        with mock.patch.object(filesystems, "capture", return_value=AL2_EXT4_REPORT):
            options = filesystems.ext4_options("/dev/test")
        self.assertEqual(options[:6], ["-b", "4096", "-I", "256", "-m", "0"])
        self.assertEqual(options[options.index("reserved_blocks") + 1], "6553")
        self.assertIn("uninit_bg", options[options.index("-O") + 1].split(","))

    def test_subpercent_reserved_blocks_keep_their_exact_count(self):
        report = AL2_EXT4_REPORT.replace(
            "Block count:              131072", "Block count:              10000",
        ).replace("Reserved block count:     6553", "Reserved block count:     50")
        with mock.patch.object(filesystems, "capture", return_value=report):
            options = filesystems.ext4_options("/dev/test")
        self.assertEqual(options[:6], ["-b", "4096", "-I", "256", "-m", "0"])
        self.assertEqual(options[options.index("reserved_blocks") + 1], "50")

    def test_make_filesystem_applies_reserved_blocks_with_tune2fs(self):
        options = ["-b", "4096", "-I", "256", "-m", "0", "-O", "none,has_journal",
                   "reserved_blocks", "50"]
        calls = []

        def record(*arguments, **_kwargs):
            calls.append([str(item) for item in arguments])
            return subprocess.CompletedProcess(list(arguments), 0)

        with mock.patch.object(filesystems, "run", side_effect=record):
            filesystems.make_filesystem(
                "/dev/test",
                {"type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc",
                 "label": "root"},
                options,
            )
        mke2fs = next(call for call in calls if call and call[0] == "mke2fs")
        self.assertNotIn("reserved_blocks", mke2fs)
        self.assertNotIn("-r", mke2fs)
        self.assertIn("-m", mke2fs)
        self.assertEqual(mke2fs[mke2fs.index("-m") + 1], "0")
        self.assertIn(["tune2fs", "-r", "50", "/dev/test"], calls)

    def test_dry_run_skips_tune2fs_reserved_blocks(self):
        options = ["-b", "4096", "-I", "256", "-m", "0", "reserved_blocks", "50"]
        calls = []

        def record(*arguments, **_kwargs):
            calls.append([str(item) for item in arguments])
            return subprocess.CompletedProcess(list(arguments), 0)

        with mock.patch.object(filesystems, "run", side_effect=record):
            filesystems.make_filesystem(
                "/dev/test",
                {"type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc",
                 "label": "root"},
                options,
                dry_run=True,
            )
        self.assertTrue(any(call and call[0] == "mke2fs" for call in calls))
        self.assertFalse(any(call and call[0] == "tune2fs" for call in calls))

    def test_unknown_ext4_features_remain_rejected(self):
        report = AL2_EXT4_REPORT.replace("uninit_bg", "unknown_feature")
        with mock.patch.object(filesystems, "capture", return_value=report):
            with self.assertRaisesRegex(ValueError, "unknown_feature"):
                filesystems.ext4_options("/dev/test")

if __name__ == "__main__":
    unittest.main(verbosity=2)
