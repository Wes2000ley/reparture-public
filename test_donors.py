#!/usr/bin/env python3
"""Focused tests for donor namespace, streaming, sealing, and authentication."""

import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import struct
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import donors
import filesystems


TRANSACTION = "ab12cd34" * 4
PLAN = {
    "version": 1,
    "transaction": TRANSACTION,
    "filesystems": {
        "1": {"type": "xfs", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
    },
}


def make_manifest(entries, metadata):
    return {
        "version": 1,
        "plan": donors._digest(donors._json_bytes(PLAN)),
        "filesystems": entries,
        "metadata": metadata,
    }


def write_and_readback(store, name, data):
    with store.write(name) as output:
        output.write(data)
    with store.read(name) as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write_segment_index(store, name, content, content_sha256):
    segment_hash = hashlib.sha256(content).digest()
    index = struct.pack(
        ">8sIQQQ32s", donors.SEGMENT_INDEX_MAGIC, donors.LEGACY_SEGMENT_INDEX_VERSION,
        donors.ARCHIVE_SEGMENT_BYTES, len(content), 1, bytes.fromhex(content_sha256),
    ) + segment_hash
    checksum = write_and_readback(store, name, index)
    return {
        "version": donors.LEGACY_SEGMENT_INDEX_VERSION,
        "object": name,
        "sha256": checksum,
        "index_bytes": len(index),
        "content_sha256": content_sha256,
        "content_bytes": len(content),
        "segment_bytes": donors.ARCHIVE_SEGMENT_BYTES,
        "segment_count": 1,
    }


def make_ext4_backup(store, plan, root):
    root.mkdir()
    document = root / "data"
    document.write_bytes(b"archived ext4 data")
    timestamp = filesystems.write_timestamp_metadata(root, store, "1")
    timestamp["segment_index"] = filesystems._create_segment_index(
        store, timestamp["archive"], "1.times.segments", timestamp["sha256"],
        timestamp["archive_bytes"],
    )
    with store.write_archive("1.tar") as writer:
        with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            archive.add(root, arcname=".")
    entry = {
        "archive": "1.tar",
        "archive_version": filesystems.ARCHIVE_VERSION,
        "archive_format": "tar-pax",
        "filesystem_type": "ext4",
        "sha256": writer.sha256,
        "archive_bytes": writer.size,
        "segment_index": filesystems._finish_archive_index(
            store, "1", writer.sha256, writer.size, writer.segment_hashes, writer,
        ),
        "timestamps": timestamp,
    }
    plan_digest = write_and_readback(store, "plan.json", donors._json_bytes(plan))
    boot_digest = write_and_readback(store, "boot.bin", b"saved boot metadata")
    return {
        "version": 1,
        "plan": plan_digest,
        "filesystems": {"1": entry},
        "metadata": {"plan.json": plan_digest, "boot.bin": boot_digest},
    }


def write_physical_segment_index(store, name, content, segment_bytes):
    segment_hashes = [
        hashlib.sha256(content[offset:offset + segment_bytes]).digest()
        for offset in range(0, len(content), segment_bytes)
    ]
    content_sha256 = hashlib.sha256(content).hexdigest()
    encoded = struct.pack(
        ">8sIQQQ32s", donors.SEGMENT_INDEX_MAGIC, 2, segment_bytes, len(content),
        len(segment_hashes), bytes.fromhex(content_sha256),
    ) + b"".join(segment_hashes)
    index_sha256 = write_and_readback(store, name, encoded)
    return {
        "version": 2,
        "object": name,
        "sha256": index_sha256,
        "index_bytes": len(encoded),
        "content_sha256": content_sha256,
        "content_bytes": len(content),
        "segment_bytes": segment_bytes,
        "segment_count": len(segment_hashes),
    }


class ShortReadStream:
    def __init__(self, content, maximum=2):
        self.content = content
        self.maximum = maximum
        self.offset = 0

    def read(self, size=-1):
        if size == 0:
            return b""
        remaining = len(self.content) - self.offset
        size = remaining if size < 0 else min(size, remaining)
        size = min(size, self.maximum)
        data = self.content[self.offset:self.offset + size]
        self.offset += len(data)
        return data


class PhysicalDeviceDiscoveryTests(unittest.TestCase):
    def test_leaf_disks_uses_compatible_lsblk_name_column(self):
        output = (
            '{"blockdevices":[{"name":"/dev/vda","type":"disk","maj:min":"252:0",'
            '"children":[{"name":"/dev/vda1","type":"part","maj:min":"252:1"}]}]}'
        )
        with mock.patch.object(donors, "_capture", return_value=output) as capture:
            self.assertEqual(donors.leaf_disks("/dev/vda1"), {"252:0"})

        capture.assert_called_once_with(
            "lsblk", "--json", "--paths", "--inverse", "--output", "NAME,TYPE,MAJ:MIN", "/dev/vda1"
        )


class MemorySFTPArchiveStore(donors.ArchiveStore):
    def __init__(self, objects=None, fail_reads=()):
        self.objects = {} if objects is None else objects
        self.write_calls = []
        self.read_calls = []
        self.list_calls = 0
        self.fail_reads = set(fail_reads)
        super().__init__(f"backup:repart/{TRANSACTION}", env={})
        self._plan = PLAN
        self._plan_digest = donors._digest(donors._json_bytes(PLAN))

    def _run(self, command, *arguments):
        if command == "lsf":
            self.list_calls += 1
            return "\n".join(
                f"{name}|{len(data)}" for name, data in sorted(self.objects.items())
            )
        if command == "deletefile":
            self.objects.pop(arguments[0].rsplit("/", 1)[-1], None)
        return ""

    @contextlib.contextmanager
    def _write_stream(self, name):
        output = io.BytesIO()
        try:
            yield output
        except BaseException:
            raise
        else:
            self.objects[name] = output.getvalue()
            self.write_calls.append(name)
        finally:
            output.close()

    @contextlib.contextmanager
    def read(self, name, *, allow_owner=False):
        del allow_owner
        self.read_calls.append(name)
        if name in self.fail_reads:
            raise donors.DonorError(f"synthetic SFTP read failed for {name}")
        source = io.BytesIO(self.objects[name])
        stream = donors._HashingReader(source)
        try:
            yield stream
        except BaseException:
            raise
        else:
            if stream.eof:
                self._verified[name] = stream.hexdigest()
        finally:
            source.close()


class ArchiveStoreTests(unittest.TestCase):
    def make_store(self, root):
        root.mkdir(mode=0o700, parents=True)
        store = donors.ArchiveStore(root)
        store.ensure_owned(TRANSACTION, PLAN)
        return store

    def test_hashing_reader_requires_empty_read_to_mark_eof(self):
        content = b"abcdef"
        reader = donors._HashingReader(ShortReadStream(content))
        self.assertEqual(reader.read(0), b"")
        self.assertFalse(reader.eof)
        self.assertEqual(reader.readinto(bytearray()), 0)
        self.assertFalse(reader.eof)

        buffer = bytearray(4)
        self.assertEqual(reader.readinto(buffer), 2)
        self.assertEqual(buffer[:2], b"ab")
        self.assertFalse(reader.eof)
        self.assertEqual(reader.read(4), b"cd")
        self.assertFalse(reader.eof)
        self.assertEqual(reader.read(4), b"ef")
        self.assertFalse(reader.eof)
        self.assertEqual(reader.read(4), b"")
        self.assertTrue(reader.eof)
        self.assertEqual(reader.hexdigest(), hashlib.sha256(content).hexdigest())

    def test_crypto_luks_manifest_accepts_only_the_explicit_raw_archive(self):
        archive = b"raw encrypted device"
        plan = {
            "version": 1,
            "transaction": TRANSACTION,
            "filesystems": {
                "1": {
                    "type": "crypto_LUKS",
                    "uuid": "c0ffee00-0000-4000-8000-000000000001",
                    "version": 2,
                    "device_bytes": len(archive),
                },
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / TRANSACTION
            root.mkdir(mode=0o700)
            store = donors.ArchiveStore(root)
            store.ensure_owned(TRANSACTION, plan)
            archive_digest = write_and_readback(store, "1.luks", archive)
            plan_digest = write_and_readback(store, "plan.json", donors._json_bytes(plan))
            boot_digest = write_and_readback(store, "boot.bin", b"boot snapshot")
            entry = {
                "archive": "1.luks",
                "filesystem_type": "crypto_LUKS",
                "archive_format": "luks-raw",
                "luks_uuid": plan["filesystems"]["1"]["uuid"],
                "luks_version": 2,
                "device_bytes": len(archive),
                "archive_bytes": len(archive),
                "sha256": archive_digest,
            }
            manifest = {
                "version": 1,
                "plan": donors._digest(donors._json_bytes(plan)),
                "filesystems": {"1": entry},
                "metadata": {"plan.json": plan_digest, "boot.bin": boot_digest},
            }
            with store.write("manifest.json") as output:
                output.write(donors._json_bytes(manifest))
            self.assertEqual(store.read_sealed_manifest(plan)[0], manifest)

            wrong_name = {**manifest, "filesystems": {"1": {**entry, "archive": "1.tar"}}}
            with self.assertRaisesRegex(donors.DonorError, "invalid filename or digest"):
                store._manifest_references(wrong_name)
            wrong_format = {**manifest, "filesystems": {"1": {**entry, "archive_format": "tar-pax"}}}
            with self.assertRaisesRegex(donors.DonorError, "raw LUKS format"):
                store._manifest_references(wrong_format)

    def test_local_stream_is_durable_and_manifest_seals_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = self.make_store(Path(temporary) / "repart" / TRANSACTION)
            payload = (b"storage archive\0" * 97_000) + b"end"
            archive_digest = write_and_readback(store, "1.xfsdump", payload)
            timestamps = b"compressed XFS timestamp sidecar"
            timestamp_digest = write_and_readback(store, "1.times.zlib", timestamps)
            archive_index = write_segment_index(store, "1.segments", payload, archive_digest)
            timestamp_index = write_segment_index(
                store, "1.times.segments", timestamps, timestamp_digest
            )
            plan_file = donors._json_bytes(PLAN)
            plan_digest = write_and_readback(store, "plan.json", plan_file)
            boot = b"captured original disk boot regions"
            boot_digest = write_and_readback(store, "boot.bin", boot)
            manifest = make_manifest({
                "1": {
                    "archive": "1.xfsdump",
                    "sha256": archive_digest,
                    "archive_bytes": len(payload),
                    "segment_index": archive_index,
                    "timestamps": {
                        "archive": "1.times.zlib",
                        "sha256": timestamp_digest,
                        "archive_bytes": len(timestamps),
                        "segment_index": timestamp_index,
                    },
                    "options": [],
                }
            }, {
                "plan.json": plan_digest,
                "boot.bin": boot_digest,
            })
            encoded = donors._json_bytes(manifest)
            with store.write("manifest.json") as output:
                output.write(encoded)

            original = Path(temporary) / "repart" / TRANSACTION / "1.xfsdump"
            self.assertEqual(original.read_bytes(), payload)
            with store.write("1.xfsdump") as output:
                output.write(payload)
            self.assertEqual(original.read_bytes(), payload)

            with self.assertRaisesRegex(donors.DonorError, "sealed backup generation"):
                with store.write("1.xfsdump") as output:
                    output.write(payload + b"changed")
            with self.assertRaisesRegex(donors.DonorError, "sealed backup generation"):
                with store.write("1.segments") as output:
                    output.write(b"changed index")

            with self.assertRaisesRegex(donors.DonorError, "not listed"):
                with store.write("2.xfsdump") as output:
                    output.write(b"unlisted")

            with store.read("manifest.json") as source:
                self.assertEqual(source.read(), encoded)
            observed, sealed_digest = store.read_sealed_manifest(PLAN)
            self.assertEqual(observed, manifest)
            self.assertEqual(sealed_digest, hashlib.sha256(encoded).hexdigest())

            read_only = donors.ArchiveStore(Path(temporary) / "repart" / TRANSACTION, read_only=True)
            read_only.verify_owned(TRANSACTION, PLAN)
            self.assertEqual(read_only.read_sealed_manifest(PLAN)[0], manifest)
            with self.assertRaisesRegex(donors.DonorError, "read-only"):
                with read_only.write("1.xfsdump"):
                    pass
            with self.assertRaisesRegex(donors.DonorError, "read-only"):
                read_only.remove("1.xfsdump")

            store.remove_transaction(TRANSACTION, PLAN)
            self.assertFalse(store.directory.exists())

    def test_ext4_timestamp_sidecar_survives_donor_seal_reopen_and_cleanup(self):
        plan = {**PLAN, "filesystems": {"1": {**PLAN["filesystems"]["1"], "type": "ext4"}}}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / TRANSACTION
            directory.mkdir(mode=0o700)
            store = donors.ArchiveStore(directory)
            store.ensure_owned(TRANSACTION, plan)
            manifest = make_ext4_backup(store, plan, Path(temporary) / "source")
            entry = manifest["filesystems"]["1"]
            for fields in ({"filesystem_type": "vfat"}, {"archive_format": "fs-raw"},
                           {"timestamps": {**entry["timestamps"], "version": 1}}):
                with self.subTest(fields=fields):
                    invalid = {**manifest, "filesystems": {"1": {**entry, **fields}}}
                    with self.assertRaisesRegex(donors.DonorError, "invalid ext4 timestamp metadata"):
                        with store.write(donors.MANIFEST) as output:
                            output.write(donors._json_bytes(invalid))
                    self.assertFalse((directory / donors.MANIFEST).exists())
            with store.write(donors.MANIFEST) as output:
                output.write(donors._json_bytes(manifest))
            restored = donors.ArchiveStore(directory, read_only=True)
            restored.verify_owned(TRANSACTION, plan)
            sealed, _ = restored.read_sealed_manifest(plan)
            self.assertEqual(sealed, manifest)
            verified = filesystems.verify_archive(restored, "1", sealed["filesystems"]["1"])
            verified.close()
            store.remove_transaction(TRANSACTION, plan)
            self.assertFalse(directory.exists())

    def test_physical_archive_parts_are_readback_verified_and_immutable_after_seal(self):
        import filesystems

        plan = {
            "version": 1,
            "transaction": TRANSACTION,
            "filesystems": {
                "1": {"type": "ext4", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            },
        }
        segment_bytes = 8
        payload = b"0123456789abcdefghi"
        with tempfile.TemporaryDirectory(prefix="local-archive-parts-") as temporary:
            root = Path(temporary) / "repart" / TRANSACTION
            root.mkdir(mode=0o700, parents=True)
            store = donors.ArchiveStore(root)
            store.ensure_owned(TRANSACTION, plan)
            with (mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes),
                  mock.patch.object(filesystems, "ARCHIVE_SEGMENT_BYTES", segment_bytes)):
                with store.write_archive("1.tar") as output:
                    output.write(payload[:5])
                    output.write(payload[5:14])
                    output.write(payload[14:])
                expected_segment_hashes = b"".join(
                    hashlib.sha256(payload[offset:offset + segment_bytes]).digest()
                    for offset in range(0, len(payload), segment_bytes)
                )
                self.assertEqual(output.index_version, 2)
                self.assertEqual(output.size, len(payload))
                self.assertEqual(output.sha256, hashlib.sha256(payload).hexdigest())
                self.assertEqual(output.segment_count, 3)
                self.assertEqual(output.segment_hashes, expected_segment_hashes)

                part_names = [f"1.tar.part{number:08d}" for number in range(3)]
                self.assertEqual(store.list_objects(), part_names)
                part_bytes = [(root / name).read_bytes() for name in part_names]
                self.assertEqual(part_bytes, [payload[:8], payload[8:16], payload[16:]])
                segment_index = write_physical_segment_index(
                    store, "1.segments", payload, segment_bytes
                )
                plan_bytes = donors._json_bytes(plan)
                metadata = {
                    "plan.json": write_and_readback(store, "plan.json", plan_bytes),
                    "boot.bin": write_and_readback(store, "boot.bin", b"saved boot"),
                }
                entry = {
                    "archive": "1.tar",
                    "filesystem_type": "ext4",
                    "archive_format": "tar-pax",
                    "sha256": segment_index["content_sha256"],
                    "archive_bytes": len(payload),
                    "segment_index": segment_index,
                }
                manifest = {
                    "version": 1,
                    "plan": donors._digest(plan_bytes),
                    "filesystems": {"1": entry},
                    "metadata": metadata,
                }
                encoded = donors._json_bytes(manifest)
                with store.write(donors.MANIFEST) as output:
                    output.write(encoded)

                original_parts = {name: (root / name).read_bytes() for name in part_names}
                with store.write_archive("1.tar") as output:
                    output.write(payload)
                self.assertEqual(
                    {name: (root / name).read_bytes() for name in part_names}, original_parts
                )
                with self.assertRaises(donors.DonorError):
                    with store.write_archive("1.tar") as output:
                        output.write(payload + b"changed")
                self.assertEqual(
                    {name: (root / name).read_bytes() for name in part_names}, original_parts
                )

                reopened = donors.ArchiveStore(root, read_only=True)
                reopened.verify_owned(TRANSACTION, plan)
                self.assertEqual(reopened.read_sealed_manifest(plan)[0], manifest)
                archived = filesystems._verified_object(
                    reopened, "1", "1.tar", entry, "1.segments"
                )
                verified = filesystems.VerifiedArchive("1", entry, {"1.tar": archived})
                with verified.open(reopened) as source:
                    restored = bytearray()
                    while True:
                        chunk = source.read(5)
                        if not chunk:
                            break
                        restored.extend(chunk)
                self.assertEqual(bytes(restored), payload)
                verified.close()

            sibling = root.parent / "another-transaction"
            sibling.mkdir()
            keep = sibling / "keep.tar"
            keep.write_bytes(b"unrelated transaction")
            store.remove_transaction(TRANSACTION, plan)
            self.assertFalse(root.exists())
            self.assertEqual(keep.read_bytes(), b"unrelated transaction")

    def test_unsealed_archive_replay_replaces_only_its_parts_and_prunes_stale_parts(self):
        plan = {
            "version": 1,
            "transaction": TRANSACTION,
            "filesystems": {
                "1": {"type": "ext4", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            },
        }
        segment_bytes = 8
        with tempfile.TemporaryDirectory(prefix="local-archive-replay-") as temporary:
            transactions = Path(temporary) / "repart"
            root = transactions / TRANSACTION
            root.mkdir(mode=0o700, parents=True)
            store = donors.ArchiveStore(root)
            store.ensure_owned(TRANSACTION, plan)
            with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
                with store.write_archive("1.tar") as output:
                    output.write(b"012345670123456701234567")
                self.assertEqual(
                    store.list_objects(), [
                        f"1.tar.part{number:08d}" for number in range(3)
                    ]
                )

                reopened = donors.ArchiveStore(root)
                reopened.verify_owned(TRANSACTION, plan)
                with self.assertRaisesRegex(RuntimeError, "interrupted"):
                    with reopened.write_archive("1.tar") as output:
                        output.write(b"new-part")
                        raise RuntimeError("interrupted")

                resumed = donors.ArchiveStore(root)
                resumed.ensure_owned(TRANSACTION, plan)
                with resumed.write_archive("1.tar") as output:
                    output.write(b"new")
                self.assertEqual(resumed.list_objects(), ["1.tar.part00000000"])
                self.assertEqual((root / "1.tar.part00000000").read_bytes(), b"new")

            sibling = transactions / "another-transaction"
            sibling.mkdir()
            keep = sibling / "keep.tar"
            keep.write_bytes(b"unrelated transaction")
            resumed.remove_transaction(TRANSACTION, plan)
            self.assertFalse(root.exists())
            self.assertEqual(keep.read_bytes(), b"unrelated transaction")

    def test_sftp_unsealed_replay_reuses_matching_archive_parts(self):
        segment_bytes = 8
        payload = b"01234567" * 3
        part_names = [f"1.xfsdump.part{number:08d}" for number in range(3)]
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            initial = MemorySFTPArchiveStore()
            with initial.write_archive("1.xfsdump") as archive:
                archive.write(payload)

            self.assertEqual(initial.write_calls, part_names)
            self.assertEqual(initial.read_calls, part_names)
            self.assertEqual(initial.list_calls, 3)

            resumed = MemorySFTPArchiveStore(initial.objects)
            with resumed.write_archive("1.xfsdump") as replay:
                replay.write(payload)

            self.assertEqual(replay.segment_hashes, b"".join(
                hashlib.sha256(payload[offset:offset + segment_bytes]).digest()
                for offset in range(0, len(payload), segment_bytes)
            ))
            self.assertEqual(resumed.write_calls, [])
            self.assertEqual(resumed.read_calls, part_names)
            self.assertEqual(resumed.list_calls, 3)
            self.assertEqual(resumed.objects, initial.objects)

    def test_sftp_unsealed_replay_reuploads_only_wrong_sized_or_changed_parts(self):
        segment_bytes = 8
        payload = b"01234567" * 3
        part_names = [f"1.xfsdump.part{number:08d}" for number in range(3)]
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            initial = MemorySFTPArchiveStore()
            with initial.write_archive("1.xfsdump") as archive:
                archive.write(payload)

            initial.objects[part_names[0]] = b"oversized stale part"
            initial.objects[part_names[1]] = b"changed!"
            stale_name = "1.xfsdump.part00000003"
            initial.objects[stale_name] = b"stale archive part"
            resumed = MemorySFTPArchiveStore(initial.objects)
            with resumed.write_archive("1.xfsdump") as replay:
                replay.write(payload)

            self.assertEqual(replay.segment_hashes, b"".join(
                hashlib.sha256(payload[offset:offset + segment_bytes]).digest()
                for offset in range(0, len(payload), segment_bytes)
            ))
            self.assertEqual(resumed.write_calls, part_names[:2])
            self.assertEqual(resumed.read_calls, [
                part_names[0],
                part_names[1], part_names[1],
                part_names[2],
            ])
            self.assertEqual(resumed.list_calls, 3)
            self.assertNotIn(stale_name, resumed.objects)
            self.assertEqual(resumed.objects, {
                name: payload[offset:offset + segment_bytes]
                for name, offset in zip(part_names, range(0, len(payload), segment_bytes))
            })

    def test_sftp_unsealed_replay_does_not_replace_parts_when_candidate_read_fails(self):
        segment_bytes = 8
        payload = b"01234567" * 3
        part_names = [f"1.xfsdump.part{number:08d}" for number in range(3)]
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            initial = MemorySFTPArchiveStore()
            with initial.write_archive("1.xfsdump") as archive:
                archive.write(payload)
            previous = dict(initial.objects)

            resumed = MemorySFTPArchiveStore(initial.objects, fail_reads={part_names[0]})
            with self.assertRaisesRegex(donors.DonorError, "synthetic SFTP read failed"):
                with resumed.write_archive("1.xfsdump") as replay:
                    replay.write(payload)

            self.assertEqual(resumed.write_calls, [])
            self.assertEqual(resumed.objects, previous)

    def test_archive_writer_streams_over_four_gib_without_staging_the_archive(self):
        plan = {
            "version": 1,
            "transaction": TRANSACTION,
            "filesystems": {
                "1": {"type": "ext4", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            },
        }
        with tempfile.TemporaryDirectory(prefix="logical-fat-limit-") as temporary:
            root = Path(temporary) / TRANSACTION
            root.mkdir(mode=0o700)
            store = donors.ArchiveStore(root)
            store.ensure_owned(TRANSACTION, plan)
            segment_bytes = donors.ARCHIVE_SEGMENT_BYTES
            full_segment = b"\0" * segment_bytes
            recorded = []

            def record_part(name, data, checksum):
                recorded.append((name, len(data), checksum))

            with (mock.patch.object(store, "_write_archive_part", side_effect=record_part),
                  mock.patch.object(store, "_remove_stale_archive_parts")):
                with store.write_archive("1.tar") as archive:
                    for _ in range((4 * 1024 * 1024 * 1024) // segment_bytes):
                        archive.write(full_segment)
                    archive.write(b"\0")

            logical_bytes = 4 * 1024 * 1024 * 1024 + 1
            self.assertEqual(archive.size, logical_bytes)
            self.assertEqual(archive.segment_count, 65)
            self.assertEqual(len(recorded), 65)
            self.assertTrue(all(size == segment_bytes for _, size, _ in recorded[:-1]))
            self.assertEqual(recorded[-1][1], 1)
            self.assertEqual(recorded[0][0], "1.tar.part00000000")
            self.assertEqual(recorded[-1][0], "1.tar.part00000064")
            self.assertTrue(all(re.fullmatch(r"[a-f0-9]{64}", checksum)
                                for _, _, checksum in recorded))
            self.assertEqual(store.list_objects(), [])

    def test_manifest_preserves_large_inode_and_runtime_socket_inventories(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "repart" / TRANSACTION
            store = self.make_store(directory)
            archive = b"xfs archive"
            archive_digest = write_and_readback(store, "1.xfsdump", archive)
            timestamp_data = b"timestamp sidecar"
            timestamp_digest = write_and_readback(store, "1.times.zlib", timestamp_data)
            plan_digest = write_and_readback(store, "plan.json", donors._json_bytes(PLAN))
            boot_digest = write_and_readback(store, "boot.bin", b"boot metadata")

            flags = [
                [f"var/lib/app/files/{number:06d}", ["immutable"]]
                for number in range(30_000)
            ]
            sockets = [f"run/app/worker/{number:06d}.sock" for number in range(10_000)]
            manifest = make_manifest({
                "1": {
                    "archive": "1.xfsdump",
                    "sha256": archive_digest,
                    "archive_bytes": len(archive),
                    "timestamps": {
                        "archive": "1.times.zlib",
                        "sha256": timestamp_digest,
                        "archive_bytes": len(timestamp_data),
                    },
                    "inode_flags_version": 1,
                    "inode_flags": flags,
                    "runtime_socket_paths": sockets,
                }
            }, {"plan.json": plan_digest, "boot.bin": boot_digest})
            encoded = donors._json_bytes(manifest)
            self.assertGreater(len(encoded), 1024 * 1024)
            self.assertLessEqual(len(encoded), donors.MAX_MANIFEST)

            with store.write(donors.MANIFEST) as output:
                output.write(encoded)

            reopened = donors.ArchiveStore(directory, read_only=True)
            reopened.verify_owned(TRANSACTION, PLAN)
            sealed, manifest_digest = reopened.read_sealed_manifest(PLAN)
            self.assertEqual(sealed, manifest)
            self.assertEqual(manifest_digest, hashlib.sha256(encoded).hexdigest())

    def test_manifest_size_limit_is_enforced_for_write_and_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / TRANSACTION
            store = self.make_store(directory)
            oversized = b"x" * 4097

            with mock.patch.object(donors, "MAX_MANIFEST", 4096):
                with self.assertRaisesRegex(donors.DonorError, "4,096-byte limit"):
                    with store.write(donors.MANIFEST) as output:
                        output.write(oversized)
            self.assertNotIn(donors.MANIFEST, store.list_objects())

            (directory / donors.MANIFEST).write_bytes(oversized)
            reader = donors.ArchiveStore(directory, read_only=True)
            reader.verify_owned(TRANSACTION, PLAN)
            with mock.patch.object(donors, "MAX_MANIFEST", 4096):
                with self.assertRaisesRegex(donors.DonorError, "4,096-byte limit"):
                    reader.read_sealed_manifest(PLAN)

    def test_interrupted_local_stream_never_publishes_partial_object(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = self.make_store(Path(temporary) / TRANSACTION)
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with store.write("1.tar") as output:
                    output.write(b"partial bytes")
                    raise RuntimeError("interrupted")

            self.assertNotIn("1.tar", store.list_objects())
            self.assertFalse(any("partial-" in name for name in store.list_objects()))

    def test_ownership_rejects_unrelated_existing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / TRANSACTION
            directory.mkdir()
            (directory / "other-transaction.tar").write_bytes(b"owned by something else")
            store = donors.ArchiveStore(directory)
            with self.assertRaisesRegex(donors.DonorError, "refusing to adopt"):
                store.ensure_owned(TRANSACTION, PLAN)
            self.assertEqual((directory / "other-transaction.tar").read_bytes(),
                             b"owned by something else")

    def test_reopen_removes_only_partial_archives_for_this_plan(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / TRANSACTION
            store = self.make_store(directory)
            child = os.fork()
            if child == 0:
                with store.write("1.xfsdump") as output:
                    output.write(b"interrupted archive")
                    os._exit(77)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 77)

            prior_partial = directory / ".1.xfsdump.partial-iqgrqn5y"
            prior_partial.write_bytes(b"interrupted archive from an earlier writer")
            unrelated = directory / ".2.xfsdump.partial-iqgrqn5y"
            unrelated.write_bytes(b"unrelated")
            reopening = donors.ArchiveStore(directory)
            with self.assertRaisesRegex(donors.DonorError, "unrelated object"):
                reopening.ensure_owned(TRANSACTION, PLAN)
            self.assertEqual(unrelated.read_bytes(), b"unrelated")
            self.assertTrue(prior_partial.is_file())

            unrelated.unlink()
            reopening.ensure_owned(TRANSACTION, PLAN)
            self.assertFalse(reopening.list_objects())
            self.assertTrue((directory / donors.OWNER).is_file())
            with reopening.write("1.xfsdump") as output:
                output.write(b"complete archive")
            self.assertEqual((directory / "1.xfsdump").read_bytes(), b"complete archive")

    def test_ownership_rejects_another_plan_for_same_transaction_id(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = self.make_store(Path(temporary) / TRANSACTION)
            different = {**PLAN, "version": 2}
            with self.assertRaisesRegex(donors.DonorError, "belongs to another plan"):
                store.ensure_owned(TRANSACTION, different)

    def test_explicit_transaction_cleanup_removes_only_its_owned_namespace(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / TRANSACTION
            store = self.make_store(directory)
            with store.write("1.xfsdump") as output:
                output.write(b"disposable backup")
            sibling = root / "another-transaction"
            sibling.mkdir()
            (sibling / "keep.tar").write_bytes(b"unrelated")

            store.remove_transaction(TRANSACTION, PLAN)

            self.assertFalse(directory.exists())
            self.assertEqual((sibling / "keep.tar").read_bytes(), b"unrelated")

    def test_local_cleanup_resumes_after_losing_the_deleting_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / TRANSACTION
            store = self.make_store(directory)
            for name in ("1.xfsdump", "boot.bin"):
                with store.write(name) as output:
                    output.write(b"disposable backup")
            sibling = root / "another-transaction"
            sibling.mkdir()
            (sibling / "keep.tar").write_bytes(b"unrelated")

            child = os.fork()
            if child == 0:
                remove = store.remove

                def cut_after_remove(name):
                    remove(name)
                    os.kill(os.getpid(), signal.SIGKILL)

                with mock.patch.object(store, "remove", side_effect=cut_after_remove):
                    store.remove_transaction(TRANSACTION, PLAN)
                os._exit(1)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
            self.assertTrue((directory / donors.OWNER).is_file())
            self.assertEqual(store.list_objects(), ["boot.bin"])

            store = donors.ArchiveStore(directory)
            store.ensure_owned(TRANSACTION, PLAN)
            child = os.fork()
            if child == 0:
                with mock.patch.object(Path, "rmdir", side_effect=lambda: os.kill(os.getpid(), signal.SIGKILL)):
                    store.remove_transaction(TRANSACTION, PLAN)
                os._exit(1)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
            self.assertEqual(list(directory.iterdir()), [])

            store = donors.ArchiveStore(directory)
            store.ensure_owned(TRANSACTION, PLAN)
            store.remove_transaction(TRANSACTION, PLAN)
            self.assertFalse(directory.exists())
            self.assertEqual((sibling / "keep.tar").read_bytes(), b"unrelated")

    def test_local_filesystem_backend_reopens_and_compares_the_sealed_generation(self):
        with tempfile.TemporaryDirectory(prefix="repart-rclone-") as temporary:
            env = {
                "PATH": os.defpath,
                "HOME": f"{temporary}/empty-home",
                "TMPDIR": temporary,
                "RCLONE_CONFIG": "/dev/null",
                "RCLONE_CONFIG_DIR": f"{temporary}/rclone",
                "RCLONE_CONFIG_BACKUP_TYPE": "local",
            }
            remote = f"backup:{temporary}/remote/{TRANSACTION}"
            store = donors.ArchiveStore(remote, env)
            store.ensure_owned(TRANSACTION, PLAN)
            directory = Path(temporary) / "remote" / TRANSACTION
            partial = directory / f"{donors.OWNER}.partial-{'0' * 32}"
            partial.write_bytes(b"interrupted owner upload")
            store.ensure_owned(TRANSACTION, PLAN)
            self.assertFalse(partial.exists())
            payload = b"local-rclone remote protocol check"
            archive_digest = write_and_readback(store, "1.xfsdump", payload)
            timestamp_digest = write_and_readback(store, "1.times.zlib", b"timestamps")
            plan_digest = write_and_readback(store, "plan.json", donors._json_bytes(PLAN))
            boot_digest = write_and_readback(store, "boot.bin", b"boot")
            entry = {"archive": "1.xfsdump", "sha256": archive_digest,
                     "timestamps": {"archive": "1.times.zlib", "sha256": timestamp_digest,
                                    "archive_bytes": len(b"timestamps")}}
            manifest = donors._json_bytes(make_manifest(
                {"1": entry}, {"plan.json": plan_digest, "boot.bin": boot_digest}
            ))
            with store.write("manifest.json") as output:
                output.write(manifest)
            with store.read("1.xfsdump") as source:
                self.assertEqual(source.read(), payload)
            with store.write("1.xfsdump") as output:
                output.write(payload)
            self.assertIn("manifest.json", store.list_objects())
            store.remove("1.xfsdump")
            self.assertNotIn("1.xfsdump", store.list_objects())


class DonorConfigurationTests(unittest.TestCase):
    def test_complete_donor_construction_accepts_all_six_adapters(self):
        settings_list = [
            {"type": "local", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            {"type": "usb", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            {"type": "nfs", "server": "backup.example.org", "export": "/archive"},
            {"type": "smb", "server": "backup.example.org", "share": "archive",
             "credentials": "/run/repart/credentials/smb"},
            {"type": "ssh", "server": "backup.example.org", "user": "recovery",
             "path": "/archive", "known_hosts": "/run/repart/credentials/known_hosts",
             "key_file": "/run/repart/credentials/id_ed25519", "durable_server": True},
            {"type": "s3", "bucket": "server-recovery", "region": "us-gov-west-1"},
            {"type": "smb", "server": "backup.example.org", "share": "archive",
             "credentials": "smb", "auth_source_uuid": "ffeeddcc-bbaa-9988-7766-554433221100"},
            {"type": "ssh", "server": "backup.example.org", "user": "recovery",
             "path": "/archive", "known_hosts": "ssh/known_hosts", "key_file": "ssh/id_ed25519",
             "auth_source_uuid": "ffeeddcc-bbaa-9988-7766-554433221100", "durable_server": True},
        ]
        for settings in settings_list:
            with self.subTest(kind=settings["type"]):
                operation = {"version": 1, "transaction": TRANSACTION,
                             "filesystems": PLAN["filesystems"], "donor": settings}
                self.assertIsInstance(donors.Donor(operation, "/dev/target"), donors.Donor)

    def test_s3_selects_the_versioned_store(self):
        settings = {"type": "s3", "bucket": "server-recovery", "region": "us-gov-west-1"}
        plan = {**PLAN, "donor": settings}
        with (mock.patch.object(donors, "leaf_disks", return_value={"8:0"}),
              mock.patch("s3_store.S3ArchiveStore") as versioned):
            with donors.Donor(plan, "/dev/target").open(read_only=True) as store:
                self.assertIs(store, versioned.return_value)
                versioned.assert_called_once_with(settings, TRANSACTION, plan, read_only=True)
                store.verify_owned.assert_called_once_with(TRANSACTION, plan)
            store.close.assert_called_once()

    def test_s3_private_endpoint_ca_uses_a_protected_separate_filesystem(self):
        settings = {
            "type": "s3",
            "bucket": "server-recovery",
            "region": "us-east-1",
            "endpoint": "https://10.0.3.254:9443",
            "auth_source_uuid": "ffeeddcc-bbaa-9988-7766-554433221100",
            "ca_bundle": "trust/root-ca.crt",
        }
        self.assertEqual(donors.validate_settings(settings), settings)
        with self.assertRaisesRegex(donors.DonorError, "protected authentication filesystem"):
            donors.validate_settings({key: value for key, value in settings.items()
                                      if key != "auth_source_uuid"})
        with self.assertRaisesRegex(donors.DonorError, "custom S3 endpoint"):
            donors.validate_settings({**settings, "endpoint": "http://10.0.3.254:9443"})

    def test_s3_custom_ca_is_resolved_only_inside_its_read_only_authentication_volume(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            certificate = root / "trust/root-ca.crt"
            certificate.parent.mkdir()
            certificate.write_text("synthetic public test CA")
            certificate.chmod(0o644)
            plan = {
                "version": 1,
                "transaction": TRANSACTION,
                "filesystems": PLAN["filesystems"],
                "donor": {
                    "type": "s3",
                    "bucket": "server-recovery",
                    "region": "us-east-1",
                    "endpoint": "https://10.0.3.254:9443",
                    "auth_source_uuid": "ffeeddcc-bbaa-9988-7766-554433221100",
                    "ca_bundle": "trust/root-ca.crt",
                },
            }
            donor = donors.Donor(plan, "/dev/target")

            @contextlib.contextmanager
            def protected_mount(_source, _filesystem, options, *, expected_source, read_only):
                self.assertIn("nodev", options)
                self.assertIn("noexec", options)
                self.assertTrue(read_only)
                yield root

            with (mock.patch.object(donors, "resolve_uuid", return_value=Path("/dev/auth-volume")),
                  mock.patch.object(donor, "_require_separate"),
                  mock.patch.object(donor, "_require_unmounted"),
                  mock.patch.object(donor, "_device_signatures", return_value={"TYPE": "vfat"}),
                  mock.patch.object(donor, "_mounted", protected_mount)):
                with contextlib.ExitStack() as stack:
                    resolved = stack.enter_context(
                        donor._settings_with_auth_source(stack, {"target"})
                    )
                    self.assertEqual(resolved["ca_bundle"], str(certificate))

    def test_ssh_backend_requires_qualified_server_persistence(self):
        settings = {"type": "ssh", "server": "backup.example.org", "user": "recovery",
                    "path": "/archive", "known_hosts": "/run/repart/known_hosts", "key_file": "/run/repart/key"}
        with self.assertRaisesRegex(donors.DonorError, "synchronous server writes and renames"):
            donors.validate_settings(settings)

    def test_ssh_backend_requires_pinned_known_hosts_and_root_private_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / "key"
            known_hosts = Path(temporary) / "known_hosts"
            key.write_text("synthetic private-key reference")
            known_hosts.write_text("synthetic pinned-host-key reference")
            key.chmod(0o600)
            known_hosts.chmod(0o644)
            settings = {
                "type": "ssh", "server": "backup.example.org", "user": "recovery",
                "path": "/backups", "known_hosts": str(known_hosts), "key_file": str(key),
                "durable_server": True,
            }
            with mock.patch.object(donors.os, "environ", {"PATH": "/usr/bin"}):
                remote, env = donors._rclone_remote(settings, TRANSACTION)

        self.assertEqual(remote, f"backup:/backups/repart/{TRANSACTION}")
        self.assertEqual(env["RCLONE_CONFIG_BACKUP_KNOWN_HOSTS_FILE"], str(known_hosts))
        self.assertEqual(env["RCLONE_CONFIG_BACKUP_KEY_FILE"], str(key))
        self.assertEqual(env["RCLONE_CONFIG_BACKUP_SHELL_TYPE"], "none")
        self.assertFalse(any(name.startswith("AWS_") for name in env))

    def test_ssh_credentials_can_come_from_a_protected_read_only_volume(self):
        with tempfile.TemporaryDirectory() as temporary:
            credential_root = Path(temporary)
            (credential_root / "ssh").mkdir()
            key = credential_root / "ssh/id_ed25519"
            known_hosts = credential_root / "ssh/known_hosts"
            key.write_text("synthetic private-key reference")
            known_hosts.write_text("synthetic pinned-host-key reference")
            key.chmod(0o600)
            known_hosts.chmod(0o644)
            donor = donors.Donor({
                "version": 1,
                "transaction": TRANSACTION,
                "filesystems": PLAN["filesystems"],
                "donor": {
                    "type": "ssh", "server": "backup.example.org", "user": "recovery",
                    "path": "/archive", "known_hosts": "ssh/known_hosts",
                    "key_file": "ssh/id_ed25519",
                    "auth_source_uuid": "ffeeddcc-bbaa-9988-7766-554433221100", "durable_server": True,
                },
            }, "/dev/target")

            @contextlib.contextmanager
            def protected_mount(_source, _filesystem, options, *, expected_source, read_only):
                self.assertEqual(options.split(",")[0], "ro")
                self.assertTrue(read_only)
                yield credential_root

            with (mock.patch.object(donors, "resolve_uuid", return_value=Path("/dev/auth-volume")),
                  mock.patch.object(donor, "_require_separate"),
                  mock.patch.object(donor, "_require_unmounted"),
                  mock.patch.object(donor, "_device_signatures", return_value={"TYPE": "vfat"}),
                  mock.patch.object(donor, "_mounted", protected_mount)):
                with contextlib.ExitStack() as stack:
                    resolved = stack.enter_context(
                        donor._settings_with_auth_source(stack, {"target"})
                    )
                    remote, env = donors._rclone_remote(resolved, TRANSACTION)

        self.assertEqual(remote, f"backup:/archive/repart/{TRANSACTION}")
        self.assertEqual(env["RCLONE_CONFIG_BACKUP_KEY_FILE"], str(key))
        self.assertEqual(env["RCLONE_CONFIG_BACKUP_KNOWN_HOSTS_FILE"], str(known_hosts))

    def test_remote_paths_reject_traversal_and_endpoint_secrets(self):
        for path in ("/backup/../other", "backup/./other", "/backup/.."):
            with self.subTest(path=path), self.assertRaises(donors.DonorError):
                donors._safe_remote_path(path, "test path")
        settings = {
            "type": "s3", "bucket": "server-recovery", "region": "us-east-1",
            "endpoint": "https://user:secret@example.org",
        }
        with self.assertRaisesRegex(donors.DonorError, "HTTPS"):
            donors.validate_settings(settings)

    def test_capabilities_separate_image_boot_state_and_data_access(self):
        result = donors.donor_capabilities({"type": "s3"})
        self.assertFalse(result["image_delivery"])
        self.assertTrue(result["linux_backup_write"])
        self.assertTrue(result["linux_backup_read"])
        self.assertFalse(result["transaction_journal"])
        self.assertTrue(result["immutable_object_versions"])
        self.assertIn("IMDSv2", result["authentication"])

    def test_local_donor_namespaces_by_uuid_and_rejects_target_disk_overlap(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan = {
                **PLAN,
                "donor": {"type": "local", "uuid": "ffeeddcc-bbaa-9988-7766-554433221100"},
            }
            root = Path(temporary)
            donor = donors.Donor(plan, "/dev/disk/by-id/example-target")

            @contextlib.contextmanager
            def mounted(*_args, **_kwargs):
                yield root

            with (mock.patch.object(donors, "resolve_uuid", return_value=Path("/dev/example-donor")),
                  mock.patch.object(donor, "_device_signatures", return_value={"TYPE": "ext4"}),
                  mock.patch.object(donors, "leaf_disks", side_effect=[{"8:16"}, {"8:0"}]),
                  mock.patch.object(donor, "_mounted", mounted)):
                with donor.open() as store:
                    self.assertEqual(store.directory, root / "repart" / TRANSACTION)
                    self.assertIn(donors.OWNER, store._list())

            with (mock.patch.object(donors, "resolve_uuid", return_value=Path("/dev/example-donor")),
                  mock.patch.object(donor, "_device_signatures", return_value={"TYPE": "ext4"}),
                  mock.patch.object(donors, "leaf_disks", side_effect=[{"8:0"}, {"8:0"}]),
                  mock.patch.object(donor, "_mounted", mounted)):
                with self.assertRaisesRegex(donors.DonorError, "shares a physical disk"):
                    with donor.open():
                        self.fail("overlapping donor must be rejected before mounting")

    def test_read_only_local_donor_allows_filesystem_log_recovery(self):
        for filesystem in ("xfs", "ext4"):
            with self.subTest(filesystem=filesystem), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "repart" / TRANSACTION).mkdir(parents=True)
                plan = {
                    **PLAN,
                    "donor": {"type": "local", "uuid": "ffeeddcc-bbaa-9988-7766-554433221100"},
                }
                donor = donors.Donor(plan, "/dev/disk/by-id/example-target")
                observed = []

                @contextlib.contextmanager
                def mounted(source, kind, options, *, expected_source, read_only):
                    observed.append((source, kind, options, expected_source, read_only))
                    yield root

                with (mock.patch.object(donors, "resolve_uuid", return_value=Path("/dev/example-donor")),
                      mock.patch.object(donor, "_device_signatures", return_value={"TYPE": filesystem}),
                      mock.patch.object(donor, "_require_separate"),
                      mock.patch.object(donor, "_require_unmounted"),
                      mock.patch.object(donor, "_mounted", mounted)):
                    with contextlib.ExitStack() as stack:
                        store = donor._open_local(stack, plan["donor"], set(), read_only=True)

                self.assertEqual(store.directory, root / "repart" / TRANSACTION)
                self.assertEqual(observed, [(
                    Path("/dev/example-donor"), filesystem, "ro,nodev,nosuid,noexec",
                    "/dev/example-donor", True,
                )])

    def test_sftp_backend_streams_reads_seals_and_cleans_a_loopback_sshd(self):
        sshd = os.environ.get("REPART_TEST_SSHD") or shutil.which("sshd")
        helpers = os.environ.get("REPART_TEST_SSHD_HELPERS", "/usr/libexec/openssh")
        nfs_rehearsal = os.environ.get("REPART_TEST_NFS_SCRATCH") == "1"
        if os.geteuid() != 0 or not sshd or not Path(helpers).is_dir() or not shutil.which("rclone"):
            self.skipTest("root, rclone, and a disposable OpenSSH server runtime are required")
        if nfs_rehearsal and not os.environ.get("REPART_TEST_NFS_EXPORT_DIR"):
            self.fail("REPART_TEST_NFS_EXPORT_DIR is required for the opt-in NFS scratch rehearsal")

        # OpenSSH checks ownership and permissions on every chroot path component.
        with (tempfile.TemporaryDirectory(prefix="repart-sftp-test-", dir="/run") as temporary,
              contextlib.ExitStack() as mounts):
            root = Path(temporary)
            host_key = root / "host_key"
            client_key = root / "client_key"
            for key in (host_key, client_key):
                subprocess.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )

            authorized_keys = root / "authorized_keys"
            authorized_keys.write_text(client_key.with_suffix(".pub").read_text())
            authorized_keys.chmod(0o600)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            host_public = host_key.with_suffix(".pub").read_text().split()
            known_hosts = root / "known_hosts"
            known_hosts.write_text(f"[127.0.0.1]:{port} {host_public[0]} {host_public[1]}\n")
            known_hosts.chmod(0o600)
            chroot = root / "chroot"
            donor_path = chroot / "donor"
            donor_path.mkdir(mode=0o755, parents=True)
            chroot.chmod(0o755)
            image = root / "donor.img"
            with image.open("wb") as output:
                output.truncate(64 * 1024 * 1024)
            loop = subprocess.check_output(["losetup", "--find", "--show", image], text=True).strip()
            mounts.callback(subprocess.run, ["losetup", "-d", loop], check=True)
            subprocess.run(["mkfs.ext4", "-q", "-F", loop], check=True)
            subprocess.run(["mount", "-o", "sync", loop, donor_path], check=True)
            mounts.callback(subprocess.run, ["umount", donor_path], check=True)
            options = subprocess.check_output(["findmnt", "-n", "-o", "OPTIONS", "--mountpoint", donor_path],
                                              text=True)
            self.assertIn("sync", options.strip().split(","))
            passwd = root / "passwd"
            passwd.write_text("root:x:0:0:root:/root:/bin/bash\n"
                              "sshd:x:74:74:Privilege-separated SSH:/var/empty:/sbin/nologin\n")
            group = root / "group"
            group.write_text("root:x:0:\nsshd:x:74:\n")
            shadow = root / "shadow"
            shadow.write_text("root:x:19000:0:99999:7:::\nsshd:!:19000:0:99999:7:::\n")
            config = root / "sshd_config"
            config.write_text(
                f"""Port {port}
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {root / "sshd.pid"}
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile {authorized_keys}
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers root
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTTY no
UseDNS no
StrictModes yes
LogLevel VERBOSE
Subsystem sftp internal-sftp
ChrootDirectory {chroot}
ForceCommand internal-sftp -d /donor
"""
            )
            log_path = root / "sshd.log"
            with log_path.open("wb") as log:
                server = subprocess.Popen(
                    ["unshare", "--mount", "--propagation", "private", "bash", "-e", "-c",
                     'mount --bind "$4" /etc/passwd && mount --bind "$5" /etc/group && '
                     'mount --bind "$6" /etc/shadow && '
                     'mount -t tmpfs tmpfs /usr/share && mkdir -m 0755 /usr/share/empty.sshd && '
                     'mount -t tmpfs tmpfs /usr/libexec && mkdir /usr/libexec/openssh && '
                     'mount --bind "$1" /usr/libexec/openssh && "$2" -t -f "$3" && '
                     'exec "$2" -D -e -f "$3"',
                     "_", helpers, sshd, config, passwd, group, shadow],
                    stdout=log, stderr=log,
                )
                try:
                    for _ in range(100):
                        if server.poll() is not None:
                            self.fail(log_path.read_text(errors="replace"))
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            if probe.connect_ex(("127.0.0.1", port)) == 0:
                                break
                        time.sleep(0.05)
                    else:
                        self.fail("disposable sshd did not listen on its loopback test port")

                    filesystem = {
                        "type": "ext4",
                        "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                    }
                    plan = {
                        "version": 1,
                        "transaction": TRANSACTION,
                        "filesystems": {"1": filesystem},
                        "donor": {
                            "type": "ssh", "server": "127.0.0.1", "port": str(port),
                            "durable_server": True,
                            "user": "root", "path": "/donor",
                            "known_hosts": str(known_hosts), "key_file": str(client_key),
                        },
                    }
                    if nfs_rehearsal:
                        plan["capacity_scratch"] = {"server": "127.0.0.1", "export": "/"}
                        import filesystems

                        source_image = root / "source.img"
                        with source_image.open("wb") as output:
                            output.truncate(128 * 1024 * 1024)
                        source_loop = subprocess.check_output(
                            ["losetup", "--find", "--show", source_image], text=True
                        ).strip()
                        mounts.callback(subprocess.run, ["losetup", "-d", source_loop], check=True)
                        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", filesystem["uuid"],
                                        source_loop], check=True)
                        source_mount = root / "source"
                        source_mount.mkdir(mode=0o700)
                        with contextlib.ExitStack() as source_mounts:
                            subprocess.run(["mount", "-o", "rw,noatime,nodev,nosuid,noexec",
                                            source_loop, source_mount], check=True)
                            source_mounts.callback(subprocess.run, ["umount", source_mount], check=True)
                            (source_mount / "payload.bin").write_bytes(os.urandom(512 * 1024))
                            (source_mount / "nested").mkdir()
                            (source_mount / "nested" / "state.txt").write_text(
                                "SFTP donor with NFS sparse rehearsal\n"
                            )
                            subprocess.run(["sync", "-f", source_mount], check=True)

                    with mock.patch.object(donors.Donor, "_protected_disks", return_value={"test-target"}):
                        try:
                            with donors.Donor(plan, "/dev/test-target").open() as store:
                                if nfs_rehearsal:
                                    target_bytes = 2 * 1024**3
                                    entry = filesystems.archive_fs(
                                        store, "1", source_loop, filesystem, target_bytes
                                    )
                                    hashes = {
                                        "plan.json": write_and_readback(
                                            store, "plan.json", donors._json_bytes(plan)
                                        ),
                                        "boot.bin": write_and_readback(
                                            store, "boot.bin", b"original boot block snapshot"
                                        ),
                                    }
                                    manifest = {
                                        "version": 1,
                                        "plan": donors._digest(donors._json_bytes(plan)),
                                        "filesystems": {"1": entry},
                                        "metadata": hashes,
                                    }
                                else:
                                    payloads = {
                                        "1.tar": b"streamed SFTP archive" * 16000,
                                        "plan.json": donors._json_bytes(plan),
                                        "boot.bin": b"original boot block snapshot",
                                    }
                                    hashes = {}
                                    for name, data in payloads.items():
                                        with store.write(name) as output:
                                            output.write(data)
                                        with store.read(name) as source:
                                            hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
                                        self.assertEqual(hashes[name], hashlib.sha256(data).hexdigest())
                                    manifest = {
                                        "version": 1,
                                        "plan": donors._digest(donors._json_bytes(plan)),
                                        "filesystems": {
                                            "1": {"archive": "1.tar", "sha256": hashes["1.tar"]},
                                        },
                                        "metadata": {
                                            "plan.json": hashes["plan.json"], "boot.bin": hashes["boot.bin"],
                                        },
                                    }
                                with store.write("manifest.json") as output:
                                    output.write(donors._json_bytes(manifest))
                        except donors.DonorError as exc:
                            self.fail(f"{exc}\n{log_path.read_text(errors='replace')}")

                        with donors.Donor(plan, "/dev/test-target").open(read_only=True) as store:
                            sealed, checksum = store.read_sealed_manifest(plan)
                            self.assertEqual(sealed, manifest)
                            self.assertEqual(checksum, hashlib.sha256(donors._json_bytes(manifest)).hexdigest())
                            if nfs_rehearsal:
                                verified = filesystems.verify_archive(store, "1", entry)
                                try:
                                    donor = donors.Donor(plan, "/dev/test-target")
                                    with donor.open_capacity_scratch() as remote_scratch:
                                        stats = os.statvfs(remote_scratch)
                                        scratch_bytes = stats.f_blocks * stats.f_frsize
                                        self.assertLess(scratch_bytes, target_bytes)
                                        observed = {}
                                        remove_trial = filesystems._remove_capacity_trial

                                        def capture_allocated_image(work, image, attached_loop, scratch_fs):
                                            observed["image_allocated_bytes"] = image.stat().st_blocks * 512
                                            current = os.statvfs(remote_scratch)
                                            observed["export_allocated_bytes"] = (
                                                current.f_blocks - current.f_bfree
                                            ) * current.f_frsize
                                            return remove_trial(work, image, attached_loop, scratch_fs)

                                        with mock.patch.object(
                                                filesystems, "_remove_capacity_trial",
                                                side_effect=capture_allocated_image):
                                            with filesystems.capacity_rehearsal_scratch(
                                                    store, entry, [], TRANSACTION, "1",
                                                    remote_scratch=remote_scratch) as scratch:
                                                result = filesystems.qualify_restore_capacity(
                                                    store, "1", filesystem, entry, target_bytes, scratch,
                                                    transaction=TRANSACTION, verified_archive=verified,
                                                    scratch_owner_uid=remote_scratch.stat().st_uid,
                                                )
                                        self.assertEqual(list(remote_scratch.iterdir()), [])
                                        self.assertEqual(result["capacity_status"], "verified")
                                        self.assertTrue(result["scratch_image_sparse"])
                                        self.assertLess(result["scratch_image_allocated_bytes"], target_bytes)
                                        self.assertGreater(observed["image_allocated_bytes"], 0)
                                        print(
                                            "SFTP donor plus NFSv4.2 exact rehearsal passed: "
                                            f"target={target_bytes} bytes, export={scratch_bytes} bytes, "
                                            f"formatted_image={result['scratch_image_allocated_bytes']} bytes, "
                                            f"peak_image={observed['image_allocated_bytes']} bytes, "
                                            f"peak_export={observed['export_allocated_bytes']} bytes, "
                                            "scratch_after_cleanup=0 objects"
                                        )
                                finally:
                                    verified.close()
                            else:
                                with store.read("1.tar") as source:
                                    self.assertEqual(hashlib.file_digest(source, "sha256").hexdigest(),
                                                     hashes["1.tar"])

                        with donors.Donor(plan, "/dev/test-target").open() as store:
                            store.remove_transaction(TRANSACTION, plan)
                finally:
                    if server.poll() is None:
                        server.terminate()
                    server.wait(timeout=10)

    def test_smb_backend_streams_reads_seals_and_cleans_a_private_share(self):
        smbd = os.environ.get("REPART_TEST_SMBD")
        samba_root = os.environ.get("REPART_TEST_SAMBA_ROOT")
        mount_helper = shutil.which("mount.cifs")
        if os.geteuid() != 0 or not smbd or not samba_root or not mount_helper:
            self.skipTest("root, cifs-utils, and a disposable Samba runtime are required")
        if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
            self.skipTest("run the Samba donor test inside unshare --net")
        if os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino:
            self.skipTest("run the Samba donor test inside unshare --mount")

        module_loaded = Path("/sys/module/cifs").exists()
        if not module_loaded:
            loaded = subprocess.run(["modprobe", "cifs"], capture_output=True, text=True)
            if loaded.returncode:
                self.skipTest(f"the WSL kernel has no loadable CIFS client: {loaded.stderr.strip()}")

        try:
            subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True)
            with tempfile.TemporaryDirectory(prefix="repart-smb-test-") as temporary:
                root = Path(temporary)
                share = root / "share"
                share.mkdir(mode=0o700)
                for name in ("private", "lock", "state", "cache", "pid", "ncalrpc", "log"):
                    (root / name).mkdir(mode=0o700)
                config = root / "smb.conf"
                config.write_text(
                    f"""[global]
workgroup = WORKGROUP
netbios name = REPARTTEST
server role = standalone server
security = user
passdb backend = smbpasswd:{root / "smbpasswd"}
map to guest = Never
interfaces = 127.0.0.1
bind interfaces only = yes
disable netbios = yes
smb ports = 445
server min protocol = SMB3_11
server max protocol = SMB3_11
server signing = mandatory
smb encrypt = required
load printers = no
printing = bsd
printcap name = /dev/null
private dir = {root / "private"}
lock directory = {root / "lock"}
state directory = {root / "state"}
cache directory = {root / "cache"}
pid directory = {root / "pid"}
ncalrpc dir = {root / "ncalrpc"}
log file = {root / "log/smbd.log"}
log level = 1

[recovery]
path = {share}
read only = no
valid users = root
force user = root
force group = root
create mask = 0600
directory mask = 0700
guest ok = no
"""
                )
                passdb = root / "smbpasswd"
                lct = f"{int(time.time()):08X}"
                passdb.write_text(
                    f"root:0:{'0' * 32}:f8828d1288f336302e692c553356ca3f:[U          ]:LCT-{lct}:\n"
                )
                passdb.chmod(0o600)
                credentials = root / "credentials"
                credentials.write_text("username=root\npassword=SmbTest-2026!\n")
                credentials.chmod(0o600)
                testparm = Path(samba_root) / "usr/bin/testparm"

                mount_points = root / "system-lib64"
                mount_points.mkdir()
                lib64_overlay = root / "lib64-overlay"
                lib64_overlay.mkdir()
                for entry in Path("/usr/lib64").iterdir():
                    if entry.name == "samba":
                        continue
                    resolved = entry.resolve(strict=False)
                    try:
                        relative = resolved.relative_to("/usr/lib64")
                    except ValueError:
                        target = str(resolved)
                    else:
                        target = str(mount_points / relative)
                    (lib64_overlay / entry.name).symlink_to(target)
                (lib64_overlay / "samba").symlink_to(Path(samba_root) / "usr/lib64/samba")
                server_log = root / "smbd.log"
                server_script = (
                    'mount --bind /usr/lib64 "$1/system-lib64" && '
                    'mount -t tmpfs tmpfs /var/log && mkdir /var/log/samba && '
                    'mount -t tmpfs tmpfs /usr/libexec && mkdir /usr/libexec/samba && '
                    'mount --bind "$2/usr/libexec/samba" /usr/libexec/samba && '
                    'mount -t tmpfs tmpfs /usr/share && mkdir /usr/share/samba && '
                    'mount --bind "$2/usr/share/samba" /usr/share/samba && '
                    'mount --bind "$1/lib64-overlay" /usr/lib64 && '
                    'export LD_LIBRARY_PATH="$1/system-lib64:$2/usr/lib64:$2/usr/lib64/samba" && '
                    '"$5" -s "$4" && exec "$3" -F --no-process-group -s "$4" -d 1'
                )
                with server_log.open("wb") as log:
                    server = subprocess.Popen(
                        ["unshare", "--mount", "--propagation", "private", "bash", "-e", "-c",
                         server_script, "_", root, samba_root, smbd, config, testparm],
                        stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                    )
                    try:
                        for _ in range(100):
                            if server.poll() is not None:
                                self.fail(server_log.read_text(errors="replace"))
                            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                                if probe.connect_ex(("127.0.0.1", 445)) == 0:
                                    break
                            time.sleep(0.05)
                        else:
                            self.fail("disposable smbd did not listen on loopback TCP 445")

                        plan = {
                            "version": 1,
                            "transaction": TRANSACTION,
                            "filesystems": {
                                "1": {"type": "ext4", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                            },
                            "donor": {
                                "type": "smb", "server": "127.0.0.1", "share": "recovery",
                                "credentials": str(credentials),
                            },
                        }
                        payloads = {
                            "1.tar": b"streamed SMB archive" * 12000,
                            "plan.json": donors._json_bytes(plan),
                            "boot.bin": b"original boot block snapshot",
                        }
                        hashes = {}
                        with mock.patch.object(donors.Donor, "_protected_disks", return_value={"test-target"}):
                            try:
                                with donors.Donor(plan, "/dev/test-target").open() as store:
                                    for name, data in payloads.items():
                                        with store.write(name) as output:
                                            output.write(data)
                                        with store.read(name) as source:
                                            hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
                                        self.assertEqual(hashes[name], hashlib.sha256(data).hexdigest())
                                    manifest = {
                                        "version": 1,
                                        "plan": donors._digest(donors._json_bytes(plan)),
                                        "filesystems": {
                                            "1": {"archive": "1.tar", "sha256": hashes["1.tar"]},
                                        },
                                        "metadata": {
                                            "plan.json": hashes["plan.json"], "boot.bin": hashes["boot.bin"],
                                        },
                                    }
                                    with store.write("manifest.json") as output:
                                        output.write(donors._json_bytes(manifest))

                                with donors.Donor(plan, "/dev/test-target").open(read_only=True) as store:
                                    sealed, checksum = store.read_sealed_manifest(plan)
                                    self.assertEqual(sealed, manifest)
                                    self.assertEqual(checksum, hashlib.sha256(
                                        donors._json_bytes(manifest)
                                    ).hexdigest())
                                    with store.read("1.tar") as source:
                                        self.assertEqual(hashlib.file_digest(source, "sha256").hexdigest(),
                                                         hashes["1.tar"])

                                with donors.Donor(plan, "/dev/test-target").open() as store:
                                    store.remove_transaction(TRANSACTION, plan)
                            except donors.DonorError as exc:
                                self.fail(f"{exc}\n{server_log.read_text(errors='replace')}")
                    finally:
                        if server.poll() is None:
                            server.terminate()
                        server.wait(timeout=10)
        finally:
            if not module_loaded:
                subprocess.run(["modprobe", "-r", "cifs"], capture_output=True, text=True)


if __name__ == "__main__":
    unittest.main()
