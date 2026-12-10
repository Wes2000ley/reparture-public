import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock


MODULE_PATH = Path(__file__).with_name("build-net.py")
SPEC = importlib.util.spec_from_file_location("build_net", MODULE_PATH)
build_net = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build_net)


class IpxeProvenanceTests(unittest.TestCase):
    def test_signer_identity_works_without_python_39_string_methods(self):
        class LegacyText(str):
            def removeprefix(self, _prefix):
                raise AssertionError("removeprefix is unavailable on Python 3.7")

        with mock.patch.object(build_net, "openssl_text",
                               return_value=LegacyText("subject=O=Fixture,CN=repart-signer")):
            self.assertEqual(build_net.signer_identity("fixture.pem"), "repart-signer")

    def test_dirty_and_untracked_build_sources_are_snapshotted_exactly(self):
        with tempfile.TemporaryDirectory(prefix="ipxe-provenance-") as temporary:
            root = Path(temporary) / "ipxe"
            source = root / "src"
            (source / "config/local").mkdir(parents=True)
            (source / "Makefile").write_text("BASE=one\n")
            tracked = source / "config/local/general.h"
            tracked.write_text("#define BASE\n")
            git_env = os.environ.copy()
            git_env.pop("GIT_CONFIG_COUNT", None)
            git_env.pop("GIT_CONFIG_PARAMETERS", None)
            subprocess.run(["git", "init", "-q", str(root)], check=True, env=git_env)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Fixture"],
                           check=True, env=git_env)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "fixture@example.invalid"],
                           check=True, env=git_env)
            subprocess.run(["git", "-C", str(root), "add", "src"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture source"],
                           check=True, env=git_env)

            (source / "Makefile").write_text("BASE=modified\n")
            (source / "untracked.c").write_text("int fixture;\n")
            state = build_net.git_source_state(root)
            copied = Path(temporary) / "copied-src"
            shutil.copytree(source, copied, ignore=shutil.ignore_patterns("bin", "bin-*"))
            entries, tree_sha256 = build_net.source_tree(copied)
            first = Path(temporary) / "first.tar.gz"
            second = Path(temporary) / "second.tar.gz"
            build_net.archive_source(copied, first)
            build_net.archive_source(copied, second)

            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(state["commit"], subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, env=git_env,
                stdout=subprocess.PIPE, text=True).stdout.strip())
            self.assertTrue(state["working_tree_status_sha256"])
            self.assertIn("untracked.c", {entry["path"] for entry in entries})
            self.assertTrue(tree_sha256)
            with tarfile.open(first, "r:gz") as archive:
                self.assertEqual(archive.extractfile("src/Makefile").read(), b"BASE=modified\n")
                self.assertEqual(archive.extractfile("src/untracked.c").read(), b"int fixture;\n")
                self.assertEqual(archive.extractfile("src/config/local/general.h").read(), b"#define BASE\n")


if __name__ == "__main__":
    unittest.main()
