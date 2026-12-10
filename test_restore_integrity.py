import contextlib
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import donors
import filesystems


class DirectoryStore:
    def __init__(self, root):
        self.root = Path(root)

    @contextlib.contextmanager
    def write(self, name):
        with (self.root / name).open("wb") as output:
            yield output

    @contextlib.contextmanager
    def read(self, name):
        with (self.root / name).open("rb", buffering=0) as source:
            yield source


def write_archive_fixture(store, number, payload, segment_bytes):
    name = f"{number}.tar"
    content_sha256 = hashlib.sha256(payload).hexdigest()
    with store.write(name) as output:
        output.write(payload)

    segment_hashes = b"".join(
        hashlib.sha256(payload[offset:offset + segment_bytes]).digest()
        for offset in range(0, len(payload), segment_bytes)
    )
    segment_count = len(segment_hashes) // 32
    index_data = filesystems.SEGMENT_INDEX_HEADER.pack(
        donors.SEGMENT_INDEX_MAGIC, donors.LEGACY_SEGMENT_INDEX_VERSION, segment_bytes,
        len(payload), segment_count, bytes.fromhex(content_sha256),
    ) + segment_hashes
    index_name = f"{number}.segments"
    with store.write(index_name) as output:
        output.write(index_data)

    return {
        "archive_version": filesystems.ARCHIVE_VERSION,
        "filesystem_type": "ext4",
        "archive_format": "tar-pax",
        "archive": name,
        "sha256": content_sha256,
        "archive_bytes": len(payload),
        "inode_flags_version": 0,
        "segment_index": {
            "version": donors.LEGACY_SEGMENT_INDEX_VERSION,
            "object": index_name,
            "sha256": hashlib.sha256(index_data).hexdigest(),
            "index_bytes": len(index_data),
            "content_sha256": content_sha256,
            "content_bytes": len(payload),
            "segment_bytes": segment_bytes,
            "segment_count": segment_count,
        },
    }


class RestoreIntegrityTest(unittest.TestCase):
    def test_mutation_after_preflight_never_reaches_reader_and_corruption_prevents_format(self):
        with tempfile.TemporaryDirectory(prefix="repart-restore-integrity-", dir="/run") as temporary:
            store = DirectoryStore(temporary)
            number = "1"
            segment_bytes = 64 * 1024
            payload = b"g" * segment_bytes + b"B" * segment_bytes
            entry = write_archive_fixture(store, number, payload, segment_bytes)

            with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
                verified = filesystems.verify_archive(store, number, entry)
            try:
                sink = bytearray()
                with store.root.joinpath(entry["archive"]).open("r+b") as mutable:
                    with self.assertRaisesRegex(ValueError, "segment 1 failed integrity verification"):
                        with verified.open(store) as source:
                            sink.extend(source.read(segment_bytes // 2))
                            sink.extend(source.read(segment_bytes // 2))
                            mutable.seek(segment_bytes)
                            mutable.write(b"evil")
                            mutable.flush()
                            while chunk := source.read(segment_bytes // 2):
                                sink.extend(chunk)
                self.assertEqual(sink, payload[:segment_bytes])
            finally:
                verified.close()

            entry = write_archive_fixture(store, number, payload, segment_bytes)
            with store.root.joinpath(entry["archive"]).open("r+b") as mutable:
                mutable.seek(segment_bytes)
                mutable.write(b"evil")
            filesystem = {"type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc"}
            with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
                with mock.patch.object(filesystems, "make_filesystem") as make_filesystem:
                    with self.assertRaisesRegex(ValueError, "segment 1 failed integrity verification"):
                        filesystems.restore_fs(store, number, "/dev/unused", filesystem, entry)
            make_filesystem.assert_not_called()

    def test_finished_filesystem_checkpoint_detects_changed_tree(self):
        with tempfile.TemporaryDirectory(prefix="repart-finished-checkpoint-", dir="/run") as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.write_bytes(b"original data")
            filesystem = {"type": "ext4", "uuid": "12345678-1234-1234-1234-123456789abc"}
            with mock.patch.object(filesystems, "inode_flags_fd", return_value=[]):
                tree_sha256 = filesystems.measured_tree(root, "ext4")["tree_sha256"]
            entry = {
                "archive_version": filesystems.ARCHIVE_VERSION,
                "filesystem_type": "ext4",
                "archive_format": "tar-pax",
                "tree_sha256": tree_sha256,
                "inode_flags_version": 0,
            }
            with (mock.patch.object(
                      filesystems, "mounted",
                      side_effect=lambda node, kind, options: contextlib.nullcontext(root),
                  ) as mounted,
                  mock.patch.object(filesystems, "require_block_device_offline"),
                  mock.patch.object(filesystems, "verify_identity"),
                  mock.patch.object(filesystems, "source_check"),
                  mock.patch.object(filesystems, "inode_flags_fd", return_value=[]) as flags):
                filesystems.verify_restored_filesystem("/dev/target", filesystem, entry)
                self.assertIn("ro,noload", mounted.call_args.args[2])
                payload.write_bytes(b"changed data")
                with self.assertRaisesRegex(ValueError, "differs from the sealed tree"):
                    filesystems.verify_restored_filesystem("/dev/target", filesystem, entry)
                self.assertEqual(flags.call_count, 4)


if __name__ == "__main__":
    unittest.main()
