import hashlib
import importlib.util
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import Mock


MATRIX_PATH = Path(__file__).with_name("hardened-matrix.py")
SPEC = importlib.util.spec_from_file_location("hardened_matrix", MATRIX_PATH)
matrix = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(matrix)


class MatrixHarnessTests(unittest.TestCase):
    def test_full_topology_requires_both_postgresql_mounts(self):
        self.assertTrue(matrix.uses_full_topology({
            "/var/lib/pgsql/wal", "/var/lib/pgsql/tablespaces", "/var/lib/pgsql",
        }))
        self.assertFalse(matrix.uses_full_topology({
            "/var/lib/pgsql/tablespaces", "/var/lib/pgsql",
        }))

    def test_full_topology_stages_persistent_deny_ptrace_from_off_to_on(self):
        guest = Mock()
        guest.ssh.side_effect = [
            subprocess.CompletedProcess([], 0, stdout="deny_ptrace --> off\n"),
            subprocess.CompletedProcess([], 0, stdout=""),
            subprocess.CompletedProcess([], 0, stdout="deny_ptrace --> on\n"),
        ]

        record = matrix.stage_deny_ptrace_persistence(guest)

        self.assertEqual(
            record,
            "SELINUX_BOOLEAN phase=baseline name=deny_ptrace initial=off staged=on current=on\n",
        )
        self.assertEqual(guest.ssh.call_args_list[1].args[0], "sudo setsebool -P deny_ptrace on")

    def test_full_topology_rejects_nondefault_deny_ptrace_baseline(self):
        guest = Mock()
        guest.ssh.return_value = subprocess.CompletedProcess([], 0, stdout="deny_ptrace --> on\n")

        with self.assertRaisesRegex(RuntimeError, "initially off"):
            matrix.stage_deny_ptrace_persistence(guest)

        self.assertEqual(guest.ssh.call_count, 1)

    def test_selinux_persistence_witness_requires_on_after_reconstruction(self):
        guest = Mock()
        guest.ssh.return_value = subprocess.CompletedProcess([], 0, stdout="deny_ptrace --> on\n")

        self.assertEqual(
            matrix.selinux_persistence_witness(guest, "detached"),
            "SELINUX_BOOLEAN phase=detached name=deny_ptrace initial=off staged=on current=on\n",
        )

        guest.ssh.return_value = subprocess.CompletedProcess([], 0, stdout="deny_ptrace --> off\n")
        with self.assertRaisesRegex(RuntimeError, "not preserved through candidate"):
            matrix.selinux_persistence_witness(guest, "candidate")

    def test_post_admission_write_requires_acknowledged_row_513(self):
        guest = Mock()
        guest.ssh.return_value = subprocess.CompletedProcess([], 0, stdout="513\n")

        record = matrix.acknowledge_post_admission_row(guest)

        self.assertEqual(record, "POST_ADMISSION_WRITE_ACKED row=513\n")
        command = guest.ssh.call_args.args[0]
        self.assertIn("INSERT INTO repart_ledger VALUES (513", command)
        self.assertIn("RETURNING id", command)
        self.assertEqual(
            shlex.split(command)[-1],
            "INSERT INTO repart_ledger VALUES (513, "
            "encode(sha256(convert_to('repart:513','UTF8')),'hex')) RETURNING id",
        )

        guest.ssh.return_value = subprocess.CompletedProcess([], 0, stdout="512\n")
        with self.assertRaisesRegex(RuntimeError, "did not acknowledge durable row 513"):
            matrix.acknowledge_post_admission_row(guest)

    def test_in_place_input_manifest_hashes_each_mutable_disk_and_metadata_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            template = Path(temporary)
            content = {
                "system.raw": b"system raw input",
                "data.raw": b"data raw input",
                "layout.json": b'{"topology":"full"}\n',
                "OVMF_VARS.fd": b"firmware variables",
            }
            for name, data in content.items():
                (template / name).write_bytes(data)

            observed = matrix.input_digests(template)

        self.assertEqual(set(observed), set(content))
        for name, data in content.items():
            self.assertEqual(observed[name], hashlib.sha256(data).hexdigest())

    def test_recipe_only_enables_requested_archive_compression(self):
        with tempfile.TemporaryDirectory() as temporary:
            template = Path(temporary)
            (template / "layout.json").write_text(
                '{"family":"ext4","system":[[1,"/",12,6144,2192,7168]],'
                '"data":[],"filesystems":{"/":"ext4"}}\n')

            plain, _ = matrix.recipe(template, "https", "https://10.0.3.254:443")
            compressed, _ = matrix.recipe(template, "https", "https://10.0.3.254:443",
                                          archive_compression="zstd")

        self.assertNotIn("archive_compression", plain["maintenance"])
        self.assertEqual(compressed["maintenance"]["archive_compression"], "zstd")

    def test_s3_recipe_selects_only_the_changed_data_filesystem(self):
        with tempfile.TemporaryDirectory() as temporary:
            template = Path(temporary)
            (template / "layout.json").write_text(
                '{"family":"xfs",'
                '"system":[[1,"/",2048,4096,2048,4096]],'
                '"data":[[1,"/var/log/audit",1024,2048,3072,4096],'
                '[2,"/home",7168,2048,7168,2048]],'
                '"filesystems":{"/":"xfs","/var/log/audit":"xfs","/home":"ext4"}}\n')

            recipe, _ = matrix.recipe(
                template, "https", "https://169.254.169.254:443", donor_type="s3",
                donor_endpoint="https://169.254.169.254:8443", auth_uuid="7E12-22CC",
                archive_compression="zstd",
            )

        self.assertEqual(recipe["partitions"], [])
        self.assertEqual(recipe["additional_disks"][0]["partitions"], [{
            "number": 1,
            "start": 3072 * 2048,
            "size": 4096 * 2048,
            "filesystem": "xfs",
            "mountpoint": "/var/log/audit",
        }])
        self.assertEqual(recipe["maintenance"]["archive_compression"], "zstd")


if __name__ == "__main__":
    unittest.main()
