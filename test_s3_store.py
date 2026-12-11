#!/usr/bin/env python3
"""Tests for version-pinned S3 donor storage using a synthetic client."""

import hashlib
import io
import os
from pathlib import Path
import struct
import tempfile
import types
import unittest
from unittest import mock

import donors
import filesystems
import s3_store
from test_donors import make_ext4_backup


TRANSACTION = "ab12cd34" * 4
PLAN = {
    "version": 1,
    "transaction": TRANSACTION,
    "filesystems": {
        "1": {"type": "xfs", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
    },
}
SETTINGS = {"type": "s3", "bucket": "test-recovery", "region": "us-gov-west-1"}


class FakeS3:
    def __init__(self, versioning="Enabled"):
        self.versioning = versioning
        self.objects = {}
        self.uploads = {}
        self.next_version = 0
        self.next_upload = 0
        self.fail_upload_part = False
        self.version_list_calls = 0
        self.version_records_returned = 0
        self.put_object_calls = 0
        self.get_object_calls = 0
        self.head_object_calls = 0

    def get_bucket_versioning(self, **_):
        return {"Status": self.versioning} if self.versioning else {}

    def put_object(self, *, Bucket, Key, Body, IfNoneMatch=None, Metadata=None, **_):
        del Bucket
        self.put_object_calls += 1
        if IfNoneMatch == "*" and self._latest(Key) is not None:
            raise RuntimeError("conditional write found an existing key")
        return self._new_version(Key, bytes(Body), metadata=Metadata)

    def create_multipart_upload(self, *, Bucket, Key, **_):
        del Bucket
        self.next_upload += 1
        upload_id = f"upload-{self.next_upload}"
        self.uploads[upload_id] = {"key": Key, "parts": {}}
        return {"UploadId": upload_id}

    def upload_part(self, *, Bucket, Key, UploadId, PartNumber, Body):
        del Bucket
        if self.fail_upload_part:
            raise RuntimeError("injected part failure")
        upload = self.uploads[UploadId]
        if upload["key"] != Key:
            raise AssertionError("multipart key changed")
        upload["parts"][PartNumber] = bytes(Body)
        return {"ETag": f'"part-{PartNumber}"'}

    def complete_multipart_upload(self, *, Bucket, Key, UploadId, MultipartUpload):
        del Bucket
        upload = self.uploads.pop(UploadId)
        if upload["key"] != Key:
            raise AssertionError("multipart key changed")
        numbers = [part["PartNumber"] for part in MultipartUpload["Parts"]]
        body = b"".join(upload["parts"][number] for number in numbers)
        return self._new_version(Key, body)

    def abort_multipart_upload(self, *, Bucket, Key, UploadId):
        del Bucket
        upload = self.uploads.pop(UploadId, None)
        if upload is not None and upload["key"] != Key:
            raise AssertionError("multipart abort key changed")
        return {}

    def get_object(self, *, Bucket, Key, VersionId):
        del Bucket
        self.get_object_calls += 1
        version = self._find(Key, VersionId)
        return {"Body": io.BytesIO(version["body"]), "VersionId": VersionId,
                "ContentLength": len(version["body"])}

    def head_object(self, *, Bucket, Key, VersionId):
        del Bucket
        self.head_object_calls += 1
        version = self._find(Key, VersionId)
        return {"VersionId": VersionId, "ContentLength": len(version["body"])}

    def list_object_versions(self, *, Bucket, Prefix, MaxKeys=1000, **_):
        del Bucket
        self.version_list_calls += 1
        versions = []
        for key in sorted(key for key in self.objects if key.startswith(Prefix)):
            for version in reversed(self.objects[key]):
                versions.append({"Key": key, "VersionId": version["version_id"],
                                 "IsLatest": version is self.objects[key][-1],
                                 "Size": len(version["body"])})
        page = versions[:MaxKeys]
        self.version_records_returned += len(page)
        truncated = len(versions) > MaxKeys
        result = {"Versions": page, "DeleteMarkers": [], "IsTruncated": truncated}
        if truncated:
            last = page[-1]
            result["NextKeyMarker"] = last["Key"]
            result["NextVersionIdMarker"] = last["VersionId"]
        return result

    def list_multipart_uploads(self, *, Bucket, Prefix, **_):
        del Bucket
        uploads = [{"Key": upload["key"], "UploadId": upload_id}
                   for upload_id, upload in self.uploads.items()
                   if upload["key"].startswith(Prefix)]
        return {"Uploads": uploads, "IsTruncated": False}

    def delete_objects(self, *, Bucket, Delete):
        del Bucket
        errors = []
        for item in Delete["Objects"]:
            versions = self.objects.get(item["Key"], [])
            filtered = [version for version in versions
                        if version["version_id"] != item["VersionId"]]
            if len(filtered) == len(versions):
                errors.append({"Key": item["Key"], "VersionId": item["VersionId"],
                               "Code": "NoSuchVersion"})
            elif filtered:
                self.objects[item["Key"]] = filtered
            else:
                self.objects.pop(item["Key"], None)
        return {"Errors": errors}

    def _new_version(self, key, body, metadata=None):
        self.next_version += 1
        version_id = f"version-{self.next_version}"
        self.objects.setdefault(key, []).append({"version_id": version_id, "body": body,
                                                 "metadata": dict(metadata or {})})
        return {"VersionId": version_id}

    def _latest(self, key):
        versions = self.objects.get(key, [])
        return versions[-1] if versions else None

    def _find(self, key, version_id):
        for version in self.objects.get(key, []):
            if version["version_id"] == version_id:
                return version
        raise RuntimeError(f"missing version {version_id}")


class ShortReadBody:
    def __init__(self, source, maximum=3):
        self.source = source
        self.maximum = maximum
        self.closed = False

    def read(self, size=-1):
        if size == 0:
            return b""
        size = self.maximum if size < 0 else min(size, self.maximum)
        return self.source.read(size)

    def close(self):
        self.closed = True
        self.source.close()


def make_manifest(store, checksums):
    return {
        "version": 1,
        "plan": donors._digest(donors._json_bytes(PLAN)),
        "filesystems": {
            "1": {
                "archive": "1.xfsdump",
                "sha256": checksums["1.xfsdump"],
                "timestamps": {
                    "archive": "1.times.zlib",
                    "sha256": checksums["1.times.zlib"],
                    "archive_bytes": 11,
                },
                "options": [],
            }
        },
        "metadata": {
            "plan.json": checksums["plan.json"],
            "boot.bin": checksums["boot.bin"],
        },
        "object_versions": store.object_versions(),
    }


def read_all(stream):
    chunks = []
    while chunk := stream.read(64 * 1024):
        chunks.append(chunk)
    return b"".join(chunks)


def write_readback(store, name, data):
    with store.write(name) as stream:
        stream.write(data)
    with store.read(name) as stream:
        actual = read_all(stream)
    if actual != data:
        raise AssertionError(f"readback mismatch for {name}")
    return hashlib.sha256(data).hexdigest()


def write_segment_index(store, name, content, content_sha256):
    index = struct.pack(
        ">8sIQQQ32s", donors.SEGMENT_INDEX_MAGIC, donors.LEGACY_SEGMENT_INDEX_VERSION,
        donors.ARCHIVE_SEGMENT_BYTES, len(content), 1, bytes.fromhex(content_sha256),
    ) + hashlib.sha256(content).digest()
    checksum = write_readback(store, name, index)
    return index, {
        "version": donors.LEGACY_SEGMENT_INDEX_VERSION,
        "object": name,
        "sha256": checksum,
        "index_bytes": len(index),
        "content_sha256": content_sha256,
        "content_bytes": len(content),
        "segment_bytes": donors.ARCHIVE_SEGMENT_BYTES,
        "segment_count": 1,
    }


def write_archive_segment_index(store, name, writer):
    index = struct.pack(
        ">8sIQQQ32s", donors.SEGMENT_INDEX_MAGIC, writer.index_version,
        donors.ARCHIVE_SEGMENT_BYTES, writer.size, writer.segment_count,
        bytes.fromhex(writer.sha256),
    ) + bytes(writer.segment_hashes)
    checksum = write_readback(store, name, index)
    return {
        "version": writer.index_version,
        "object": name,
        "sha256": checksum,
        "index_bytes": len(index),
        "content_sha256": writer.sha256,
        "content_bytes": writer.size,
        "segment_bytes": donors.ARCHIVE_SEGMENT_BYTES,
        "segment_count": writer.segment_count,
    }


class S3ArchiveStoreTests(unittest.TestCase):
    def make_store(self, client, read_only=False):
        return s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, PLAN,
                                      client=client, read_only=read_only)

    def test_shorter_rewrite_forgets_deleted_part_versions(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        archive = "1.xfsdump"
        for number, body in enumerate((b"aaaa", b"bbbb")):
            store._write_archive_part(
                f"{archive}.part{number:08d}", body, hashlib.sha256(body).hexdigest())
        store._remove_stale_archive_parts(archive, 1)
        versions = store.object_versions()
        self.assertIn(f"{archive}.part00000000", versions)
        self.assertNotIn(f"{archive}.part00000001", versions)
        self.assertNotIn(f"{archive}.part00000001", store._written)

    def test_hashing_reader_requires_empty_read_to_mark_eof(self):
        content = b"abcdef"
        reader = s3_store._HashingReader(ShortReadBody(io.BytesIO(content), maximum=2))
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

    def test_requires_enabled_bucket_versioning_before_writing(self):
        client = FakeS3("Suspended")
        with self.assertRaisesRegex(donors.DonorError, "versioning must be Enabled"):
            self.make_store(client)
        self.assertFalse(client.objects)

    def test_owner_record_requires_a_real_version_id(self):
        class NoVersionIdS3(FakeS3):
            def _new_version(self, key, body, metadata=None):
                return {"VersionId": "null"}

        store = self.make_store(NoVersionIdS3())
        with self.assertRaisesRegex(donors.DonorError, "durable VersionId"):
            store.ensure_owned(TRANSACTION, PLAN)

    def test_luks_raw_archive_is_version_pinned_and_reopened_read_only(self):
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
        client = FakeS3()
        store = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, plan, client=client)
        store.ensure_owned(TRANSACTION, plan)
        checksums = {
            "1.luks": write_readback(store, "1.luks", archive),
            "plan.json": write_readback(store, "plan.json", donors._json_bytes(plan)),
            "boot.bin": write_readback(store, "boot.bin", b"boot snapshot"),
        }
        entry = {
            "archive": "1.luks",
            "filesystem_type": "crypto_LUKS",
            "archive_format": "luks-raw",
            "luks_uuid": plan["filesystems"]["1"]["uuid"],
            "luks_version": 2,
            "device_bytes": len(archive),
            "archive_bytes": len(archive),
            "sha256": checksums["1.luks"],
        }
        manifest = {
            "version": 1,
            "plan": donors._digest(donors._json_bytes(plan)),
            "filesystems": {"1": entry},
            "metadata": {"plan.json": checksums["plan.json"], "boot.bin": checksums["boot.bin"]},
            "object_versions": store.object_versions(),
        }
        encoded = donors._json_bytes(manifest)
        with store.write("manifest.json") as output:
            output.write(encoded)
        sealed, digest = store.read_sealed_manifest(plan)
        self.assertEqual(sealed, manifest)

        restored = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, plan, client=client, read_only=True)
        restored.verify_owned(TRANSACTION, plan)
        restored.select_manifest(digest)
        self.assertEqual(restored.read_sealed_manifest(plan)[0], manifest)
        with restored.read("1.luks") as source:
            self.assertEqual(read_all(source), archive)
        self.assertEqual(restored.verified_sha256("1.luks"), checksums["1.luks"])

        wrong_name = {**manifest, "filesystems": {"1": {**entry, "archive": "1.tar"}}}
        with self.assertRaisesRegex(donors.DonorError, "invalid name or digest"):
            store._manifest_references(wrong_name)
        wrong_format = {**manifest, "filesystems": {"1": {**entry, "archive_format": "tar-pax"}}}
        with self.assertRaisesRegex(donors.DonorError, "raw LUKS format"):
            store._manifest_references(wrong_format)
        store.remove_transaction(TRANSACTION, plan)

    def test_manifest_preserves_large_inode_and_runtime_socket_inventories(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        checksums = {
            "1.xfsdump": write_readback(store, "1.xfsdump", b"archive"),
            "1.times.zlib": write_readback(store, "1.times.zlib", b"timestamps!"),
            "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
            "boot.bin": write_readback(store, "boot.bin", b"boot metadata"),
        }
        manifest = make_manifest(store, checksums)
        manifest["filesystems"]["1"]["inode_flags_version"] = 1
        manifest["filesystems"]["1"]["inode_flags"] = [
            [f"var/lib/app/files/{number:06d}", ["immutable"]]
            for number in range(30_000)
        ]
        manifest["filesystems"]["1"]["runtime_socket_paths"] = [
            f"run/app/worker/{number:06d}.sock" for number in range(10_000)
        ]
        encoded = donors._json_bytes(manifest)
        self.assertGreater(len(encoded), 1024 * 1024)
        self.assertLessEqual(len(encoded), donors.MAX_MANIFEST)

        with store.write("manifest.json") as output:
            output.write(encoded)
        sealed, manifest_digest = store.read_sealed_manifest(PLAN)
        self.assertEqual(sealed, manifest)
        self.assertEqual(manifest_digest, hashlib.sha256(encoded).hexdigest())

        reopened = self.make_store(client, read_only=True)
        reopened.verify_owned(TRANSACTION, PLAN)
        reopened.select_manifest(manifest_digest)
        self.assertEqual(reopened.read_sealed_manifest(PLAN)[0], manifest)
        store.remove_transaction(TRANSACTION, PLAN)

    def test_manifest_size_limit_is_enforced_without_publishing_to_s3(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)

        with mock.patch.object(s3_store, "MAX_MANIFEST", 4096):
            with self.assertRaisesRegex(donors.DonorError, "4,096-byte limit"):
                with store.write("manifest.json") as output:
                    output.write(b"x" * 4097)

        self.assertNotIn(store._key("manifest.json"), client.objects)
        self.assertFalse(client.uploads)

    def test_instance_role_client_excludes_every_other_credential_provider(self):
        class Provider:
            def __init__(self, method):
                self.METHOD = method

        class Resolver:
            def __init__(self):
                self.providers = [Provider("env"), Provider("shared-credentials-file"),
                                  Provider("iam-role")]

        class Session:
            def __init__(self):
                self.resolver = Resolver()

            def get_component(self, name):
                self.asserted_component = name
                return self.resolver

            def get_credentials(self):
                self.environment_at_lookup = dict(os.environ)
                return type("Credentials", (), {"method": "iam-role"})()

        class FakeBoto3Session:
            def __init__(self, botocore_session):
                self.session = botocore_session

            def client(self, service, **kwargs):
                self.asserted_service = service
                self.asserted_kwargs = kwargs
                return self

        class Config:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        fake_boto3 = type("Module", (), {"Session": FakeBoto3Session})
        fake_botocore_session = types.ModuleType("botocore.session")
        fake_botocore = type("Module", (), {"session": fake_botocore_session})
        credentials_session = Session()
        fake_botocore_session.Session = lambda: credentials_session
        with mock.patch.dict("sys.modules", {
            "boto3": fake_boto3,
            "botocore": fake_botocore,
            "botocore.session": fake_botocore_session,
            "botocore.config": type("Module", (), {"Config": Config}),
        }):
            client = s3_store.s3_client_from_instance_role(
                {**SETTINGS, "ca_bundle": "/run/repart/credentials/aws-root.crt"}
            )
            default_ca_client = s3_store.s3_client_from_instance_role(SETTINGS)

        self.assertIs(client.session, credentials_session)
        self.assertEqual([provider.METHOD for provider in credentials_session.resolver.providers],
                         ["iam-role"])
        self.assertEqual(credentials_session.environment_at_lookup["AWS_CONFIG_FILE"], "/dev/null")
        self.assertEqual(credentials_session.environment_at_lookup["AWS_SHARED_CREDENTIALS_FILE"], "/dev/null")
        self.assertEqual(credentials_session.environment_at_lookup["AWS_EC2_METADATA_V1_DISABLED"], "true")
        self.assertEqual(credentials_session.environment_at_lookup["AWS_METADATA_SERVICE_TIMEOUT"], "3")
        self.assertEqual(credentials_session.environment_at_lookup["AWS_METADATA_SERVICE_NUM_ATTEMPTS"], "3")
        self.assertNotIn("AWS_ACCESS_KEY_ID", credentials_session.environment_at_lookup)
        self.assertNotIn("AWS_PROFILE", credentials_session.environment_at_lookup)
        self.assertEqual(
            client.asserted_kwargs["verify"], "/run/repart/credentials/aws-root.crt"
        )
        self.assertEqual(default_ca_client.asserted_kwargs["verify"], "/etc/repart/ca-bundle.pem")

    def test_streaming_upload_seals_and_replays_exact_object_versions(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        with mock.patch.object(s3_store, "PART_SIZE", 4):
            archive = b"xfs archive contents split across multiple S3 parts"
            timestamps = b"timestamps!"
            checksums = {
                "1.xfsdump": write_readback(store, "1.xfsdump", archive),
                "1.times.zlib": write_readback(store, "1.times.zlib", timestamps),
                "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
                "boot.bin": write_readback(store, "boot.bin", b"saved boot metadata"),
            }
            archive_index_bytes, archive_index = write_segment_index(
                store, "1.segments", archive, checksums["1.xfsdump"]
            )
            timestamp_index_bytes, timestamp_index = write_segment_index(
                store, "1.times.segments", timestamps, checksums["1.times.zlib"]
            )
        first_pin = store.object_versions()["1.xfsdump"]["version_id"]
        first_index_pin = store.object_versions()["1.segments"]["version_id"]
        first_timestamp_index_pin = store.object_versions()["1.times.segments"]["version_id"]
        manifest = make_manifest(store, checksums)
        manifest["filesystems"]["1"]["archive_bytes"] = len(archive)
        manifest["filesystems"]["1"]["segment_index"] = archive_index
        manifest["filesystems"]["1"]["timestamps"]["segment_index"] = timestamp_index
        encoded = donors._json_bytes(manifest)
        with store.write("manifest.json") as stream:
            stream.write(encoded)
        with store.read("manifest.json") as stream:
            self.assertEqual(read_all(stream), encoded)

        sealed, manifest_digest = store.read_sealed_manifest(PLAN)
        self.assertEqual(sealed, manifest)
        self.assertEqual(manifest_digest, hashlib.sha256(encoded).hexdigest())

        restored = self.make_store(client, read_only=True)
        restored.verify_owned(TRANSACTION, PLAN)
        client._new_version(f"{store.prefix}manifest.json", b"later invalid manifest version")
        selected = restored.select_manifest(manifest_digest)
        self.assertEqual(selected, store._version_ids["manifest.json"])
        sealed, actual_digest = restored.read_sealed_manifest(PLAN)
        self.assertEqual(actual_digest, manifest_digest)
        self.assertEqual(sealed["object_versions"]["1.xfsdump"]["version_id"], first_pin)
        self.assertEqual(sealed["object_versions"]["1.segments"]["version_id"], first_index_pin)
        self.assertEqual(sealed["object_versions"]["1.times.segments"]["version_id"],
                         first_timestamp_index_pin)

        # A later upload under the same S3 key cannot change the selected generation.
        client._new_version(store._key("1.xfsdump"), b"changed latest version")
        client._new_version(store._key("1.segments"), b"changed archive index")
        client._new_version(store._key("1.times.segments"), b"changed timestamp index")
        with restored.read("1.xfsdump") as source:
            self.assertEqual(read_all(source), archive)
        self.assertEqual(restored.verified_sha256("1.xfsdump"), checksums["1.xfsdump"])
        with restored.read("1.segments") as source:
            self.assertEqual(read_all(source), archive_index_bytes)
        with restored.read("1.times.segments") as source:
            self.assertEqual(read_all(source), timestamp_index_bytes)
        store.remove_transaction(TRANSACTION, PLAN)
        self.assertEqual(client.objects, {})

    def test_ext4_timestamp_sidecar_is_version_pinned_through_cleanup(self):
        plan = {**PLAN, "filesystems": {"1": {**PLAN["filesystems"]["1"], "type": "ext4"}}}
        client = FakeS3()
        store = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, plan, client=client)
        store.ensure_owned(TRANSACTION, plan)
        with tempfile.TemporaryDirectory() as temporary:
            manifest = make_ext4_backup(store, plan, Path(temporary) / "source")
        manifest["object_versions"] = store.object_versions()
        with store.write(donors.MANIFEST) as output:
            output.write(donors._json_bytes(manifest))
        sealed, digest = store.read_sealed_manifest(plan)
        self.assertEqual(sealed, manifest)
        self.assertIn("1.times.zlib", sealed["object_versions"])
        self.assertIn("1.times.segments", sealed["object_versions"])
        client._new_version(store._key("1.times.zlib"), b"changed timestamp sidecar")
        restored = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, plan, client=client, read_only=True)
        restored.verify_owned(TRANSACTION, plan)
        restored.select_manifest(digest)
        verified = filesystems.verify_archive(restored, "1", sealed["filesystems"]["1"])
        verified.close()
        store.remove_transaction(TRANSACTION, plan)
        self.assertEqual(client.objects, {})

    def test_physical_archive_parts_pin_versions_and_replay_as_one_verified_stream(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        archive_name = "1.xfsdump"
        segment_bytes = 128
        segment_size_patch = mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes)
        segment_size_patch.start()
        self.addCleanup(segment_size_patch.stop)
        archive = bytes(range(256)) + b"0123456789abcdef" * 9
        parts = [archive[offset:offset + segment_bytes]
                 for offset in range(0, len(archive), segment_bytes)]
        client.put_object_calls = 0
        client.get_object_calls = 0
        client.head_object_calls = 0

        # The logical archive is larger than the S3 per-object profile in this
        # test. Each independently pinned physical part stays within that cap.
        with (mock.patch.object(s3_store, "PART_SIZE", 64),
              mock.patch.object(s3_store, "MAX_OBJECT_BYTES", segment_bytes)):
            with store.write_archive(archive_name) as writer:
                writer.write(archive[:17])
                writer.write(archive[17:segment_bytes + 31])
                writer.write(archive[segment_bytes + 31:])
        self.assertEqual(client.put_object_calls, len(parts))
        self.assertEqual(client.get_object_calls, len(parts))
        self.assertEqual(client.head_object_calls, 0)
        self.assertEqual(writer.index_version, 2)
        self.assertEqual(writer.size, len(archive))
        self.assertEqual(writer.sha256, hashlib.sha256(archive).hexdigest())
        self.assertEqual(writer.segment_count, len(parts))
        self.assertEqual(writer.segment_hashes, b"".join(
            hashlib.sha256(part).digest() for part in parts
        ))

        index_name = "1.segments"
        segment_index = write_archive_segment_index(store, index_name, writer)
        self.assertEqual(filesystems._read_segment_index(store, segment_index),
                         writer.segment_hashes)

        part_names = [f"{archive_name}.part{number:08d}"
                      for number in range(len(parts))]
        self.assertNotIn(store._key(archive_name), client.objects)
        self.assertEqual(set(part_names), {
            key.rsplit("/", 1)[-1]
            for key in client.objects
            if key.startswith(store.prefix) and key.rsplit("/", 1)[-1].startswith(archive_name + ".part")
        })

        checksums = {
            "1.xfsdump": writer.sha256,
            "1.times.zlib": write_readback(store, "1.times.zlib", b"timestamps!"),
            "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
            "boot.bin": write_readback(store, "boot.bin", b"saved boot metadata"),
        }
        manifest = make_manifest(store, checksums)
        entry = manifest["filesystems"]["1"]
        entry["archive_bytes"] = writer.size
        entry["archive_format"] = "xfsdump"
        entry["segment_index"] = segment_index
        encoded = donors._json_bytes(manifest)
        with store.write("manifest.json") as output:
            output.write(encoded)

        sealed, manifest_digest = store.read_sealed_manifest(PLAN)
        self.assertEqual(sealed, manifest)
        for part_name, part in zip(part_names, parts):
            pin = manifest["object_versions"][part_name]
            self.assertEqual(pin["sha256"], hashlib.sha256(part).hexdigest())
            self.assertEqual(pin["size"], len(part))
            self.assertEqual(pin["version_id"], client._latest(store._key(part_name))["version_id"])
        self.assertNotIn(archive_name, manifest["object_versions"])
        self.assertNotIn(archive_name, {key.rsplit("/", 1)[-1]
                                       for key in client.objects if key.startswith(store.prefix)})

        # Newer object versions cannot replace the archived parts or segment
        # index selected by the sealed manifest.
        for number, part_name in enumerate(part_names):
            client._new_version(store._key(part_name), b"changed part " + str(number).encode())
        client._new_version(store._key(index_name), b"changed segment index")
        other_transaction = "repart/another-transaction/keep.tar"
        client._new_version(other_transaction, b"keep")

        restored = self.make_store(client, read_only=True)
        restored.verify_owned(TRANSACTION, PLAN)
        restored.select_manifest(manifest_digest)
        for part_name, part in zip(part_names, parts):
            with restored.read(part_name) as source:
                self.assertEqual(read_all(source), part)
            self.assertEqual(restored.verified_sha256(part_name),
                             hashlib.sha256(part).hexdigest())

        spec = filesystems._verified_object(restored, "1", archive_name, entry, index_name)
        verified = filesystems.VerifiedArchive("1", {"archive": archive_name},
                                               {archive_name: spec})
        try:
            with verified.open(restored) as source:
                self.assertEqual(read_all(source), archive)
        finally:
            verified.close()

        store.remove_transaction(TRANSACTION, PLAN)
        self.assertFalse(any(key.startswith(store.prefix) for key in client.objects))
        self.assertIn(other_transaction, client.objects)

    def test_replay_reuses_only_archive_parts_verified_against_fresh_bytes(self):
        segment_bytes = 4
        archive = b"abcdefghijkl"
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            client = FakeS3()
            initial = self.make_store(client)
            initial.ensure_owned(TRANSACTION, PLAN)
            with initial.write_archive("1.xfsdump") as writer:
                writer.write(archive)

            part_names = [f"1.xfsdump.part{number:08d}"
                          for number in range(writer.segment_count)]
            first_versions = {
                name: client._latest(initial._key(name))["version_id"]
                for name in part_names
            }
            resumed = self.make_store(client)
            resumed.ensure_owned(TRANSACTION, PLAN)
            client.put_object_calls = 0
            client.get_object_calls = 0
            client.head_object_calls = 0

            with resumed.write_archive("1.xfsdump") as replay:
                replay.write(archive)

            self.assertEqual(client.put_object_calls, 0)
            self.assertEqual(client.get_object_calls, len(part_names))
            self.assertEqual(client.head_object_calls, 0)
            self.assertEqual(replay.segment_hashes, b"".join(
                hashlib.sha256(archive[start:start + segment_bytes]).digest()
                for start in range(0, len(archive), segment_bytes)
            ))
            for name in part_names:
                self.assertEqual(client._latest(resumed._key(name))["version_id"],
                                 first_versions[name])
                self.assertEqual(resumed._object_versions[name]["version_id"],
                                 first_versions[name])

            # Keep the original SHA metadata but corrupt the stored bytes.
            # Replay must hash the exact version's content instead of trusting
            # the metadata hint before it can reuse that version.
            changed_name = part_names[1]
            changed_part = client._latest(resumed._key(changed_name))
            expected_part = archive[segment_bytes:2 * segment_bytes]
            self.assertEqual(changed_part["metadata"]["repart-sha256"],
                             hashlib.sha256(expected_part).hexdigest())
            changed_part["body"] = b"XXXX"

            recovered = self.make_store(client)
            recovered.ensure_owned(TRANSACTION, PLAN)
            client.put_object_calls = 0
            client.get_object_calls = 0
            client.head_object_calls = 0
            with recovered.write_archive("1.xfsdump") as replay:
                replay.write(archive)

            self.assertEqual(client.put_object_calls, 1)
            self.assertEqual(client.get_object_calls, len(part_names) + 1)
            self.assertEqual(client.head_object_calls, 0)
            for number, name in enumerate(part_names):
                expected = archive[number * segment_bytes:(number + 1) * segment_bytes]
                latest = client._latest(recovered._key(name))
                self.assertEqual(latest["body"], expected)
                pin = recovered.object_versions()[name]
                self.assertEqual(pin["version_id"], latest["version_id"])
                self.assertEqual(pin["size"], len(expected))
                self.assertEqual(pin["sha256"], hashlib.sha256(expected).hexdigest())

    def test_replay_does_not_replace_a_part_when_exact_version_read_fails(self):
        segment_bytes = 4
        archive = b"abcdefgh"
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            client = FakeS3()
            initial = self.make_store(client)
            initial.ensure_owned(TRANSACTION, PLAN)
            with initial.write_archive("1.xfsdump") as writer:
                writer.write(archive)

            name = "1.xfsdump.part00000000"
            key = initial._key(name)
            version = client._latest(key)["version_id"]
            resumed = self.make_store(client)
            resumed.ensure_owned(TRANSACTION, PLAN)
            client.put_object_calls = 0
            failed_reads = []
            get_object = client.get_object

            def unavailable_candidate(**arguments):
                if arguments["Key"] == key:
                    failed_reads.append(arguments["VersionId"])
                    raise RuntimeError("injected temporary S3 read outage")
                return get_object(**arguments)

            with mock.patch.object(client, "get_object", side_effect=unavailable_candidate):
                with self.assertRaisesRegex(donors.DonorError, "S3 get_object failed"):
                    with resumed.write_archive("1.xfsdump") as replay:
                        replay.write(archive)

            self.assertEqual(failed_reads, [version])
            self.assertEqual(client.put_object_calls, 0)
            self.assertEqual(client._latest(key)["version_id"], version)
            self.assertEqual(client._latest(key)["body"], archive[:segment_bytes])

    def test_replay_rejects_inconsistent_candidate_length_and_closes_the_body(self):
        segment_bytes = 4
        archive = b"abcdefgh"
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            client = FakeS3()
            initial = self.make_store(client)
            initial.ensure_owned(TRANSACTION, PLAN)
            with initial.write_archive("1.xfsdump") as writer:
                writer.write(archive)

            name = "1.xfsdump.part00000000"
            key = initial._key(name)
            version = client._latest(key)["version_id"]
            resumed = self.make_store(client)
            resumed.ensure_owned(TRANSACTION, PLAN)
            client.put_object_calls = 0
            bodies = []
            get_object = client.get_object

            def inconsistent_candidate(**arguments):
                response = get_object(**arguments)
                if arguments["Key"] == key:
                    bodies.append(response["Body"])
                    response["ContentLength"] -= 1
                return response

            with mock.patch.object(client, "get_object", side_effect=inconsistent_candidate):
                with self.assertRaisesRegex(donors.DonorError, "inconsistent content length"):
                    with resumed.write_archive("1.xfsdump") as replay:
                        replay.write(archive)

            self.assertEqual(len(bodies), 1)
            self.assertTrue(bodies[0].closed)
            self.assertEqual(client.put_object_calls, 0)
            self.assertEqual(client._latest(key)["version_id"], version)
            self.assertEqual(client._latest(key)["body"], archive[:segment_bytes])

    def test_replay_bounds_candidate_body_and_distinguishes_size_errors(self):
        segment_bytes = 4
        archive = b"abcdefgh"
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            client = FakeS3()
            initial = self.make_store(client)
            initial.ensure_owned(TRANSACTION, PLAN)
            with initial.write_archive("1.xfsdump") as writer:
                writer.write(archive)

            name = "1.xfsdump.part00000000"
            key = initial._key(name)
            version = client._latest(key)["version_id"]
            resumed = self.make_store(client)
            resumed.ensure_owned(TRANSACTION, PLAN)
            client.put_object_calls = 0
            get_object = client.get_object

            class CountingBody(io.BytesIO):
                def __init__(self, content):
                    super().__init__(content)
                    self.bytes_read = 0

                def read(self, size=-1):
                    data = super().read(size)
                    self.bytes_read += len(data)
                    return data

            cases = (
                (b"abcd" + b"x" * 128, "exceeds its listed size", segment_bytes + 1),
                (b"abc", "ended before its listed size", 3),
            )

            for content, message, expected_read in cases:
                with self.subTest(message=message):
                    bodies = []

                    def candidate_body(**arguments):
                        if arguments["Key"] == key:
                            body = CountingBody(content)
                            bodies.append(body)
                            return {"Body": body, "VersionId": version,
                                    "ContentLength": segment_bytes}
                        return get_object(**arguments)

                    with mock.patch.object(client, "get_object", side_effect=candidate_body):
                        with self.assertRaisesRegex(donors.DonorError, message):
                            with resumed.write_archive("1.xfsdump") as replay:
                                replay.write(archive)

                    self.assertEqual(len(bodies), 1)
                    self.assertTrue(bodies[0].closed)
                    self.assertEqual(bodies[0].bytes_read, expected_read)
                    self.assertEqual(client.put_object_calls, 0)
                    self.assertEqual(client._latest(key)["version_id"], version)

    def test_latest_versions_rejects_out_of_prefix_listing_records(self):
        client = FakeS3()
        store = self.make_store(client)
        foreign_key = "x" * len(store.prefix) + "1.xfsdump.part00000000"
        with mock.patch.object(client, "list_object_versions", return_value={
                "Versions": [{"Key": foreign_key, "VersionId": "foreign-version",
                              "IsLatest": True, "Size": 4}],
                "DeleteMarkers": [], "IsTruncated": False,
        }):
            with self.assertRaisesRegex(donors.DonorError,
                                        "outside the transaction namespace"):
                store._latest_versions()

    def test_stale_part_replay_scans_s3_versions_in_linear_passes(self):
        segment_bytes = 8
        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            results = []
            for old_part_count in (8, 64):
                client = FakeS3()
                store = self.make_store(client)
                store.ensure_owned(TRANSACTION, PLAN)
                with store.write_archive("1.xfsdump") as writer:
                    writer.write(b"o" * segment_bytes * old_part_count)
                self.assertEqual(writer.segment_count, old_part_count)

                resumed = self.make_store(client)
                resumed.ensure_owned(TRANSACTION, PLAN)
                unrelated_key = resumed._key("keep.tar")
                client._new_version(unrelated_key, b"leave this object alone")
                client.version_list_calls = 0
                client.version_records_returned = 0
                client.put_object_calls = 0
                client.get_object_calls = 0
                client.head_object_calls = 0

                with resumed.write_archive("1.xfsdump") as replay:
                    replay.write(b"n")

                stale_keys = [resumed._key(f"1.xfsdump.part{number:08d}")
                              for number in range(1, old_part_count)]
                first_part_key = resumed._key("1.xfsdump.part00000000")
                self.assertTrue(all(key not in client.objects for key in stale_keys))
                self.assertEqual(client.objects[first_part_key][-1]["body"], b"n")
                self.assertEqual(client.objects[unrelated_key][-1]["body"], b"leave this object alone")
                self.assertEqual(client.put_object_calls, 1)
                self.assertEqual(client.get_object_calls, 1)
                self.assertEqual(client.head_object_calls, 0)

                # The replay checks the unsealed generation and then obtains
                # all version IDs for stale deletion once, regardless of how
                # many old archive parts it has to prune.
                self.assertEqual(client.version_list_calls, 2)
                self.assertEqual(client.version_records_returned, 2 * old_part_count + 5)
                results.append((client.version_list_calls, client.version_records_returned))

        self.assertEqual(results, [(2, 21), (2, 133)])

    def test_part_hash_mismatch_fails_before_a_verified_archive_can_be_opened(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        archive_name = "1.xfsdump"
        segment_bytes = 128
        archive = bytes(range(128)) + b"tail"

        with mock.patch.object(donors, "ARCHIVE_SEGMENT_BYTES", segment_bytes):
            with store.write_archive(archive_name) as writer:
                writer.write(archive)
            bad_hashes = bytearray(writer.segment_hashes)
            bad_hashes[:32] = b"\x00" * 32
            bad_index = struct.pack(
                ">8sIQQQ32s", donors.SEGMENT_INDEX_MAGIC, writer.index_version,
                segment_bytes, writer.size, writer.segment_count, bytes.fromhex(writer.sha256),
            ) + bytes(bad_hashes)
            index_name = "1.segments"
            index_sha256 = write_readback(store, index_name, bad_index)
            segment_index = {
                "version": writer.index_version,
                "object": index_name,
                "sha256": index_sha256,
                "index_bytes": len(bad_index),
                "content_sha256": writer.sha256,
                "content_bytes": writer.size,
                "segment_bytes": segment_bytes,
                "segment_count": writer.segment_count,
            }

            checksums = {
                "1.xfsdump": writer.sha256,
                "1.times.zlib": write_readback(store, "1.times.zlib", b"timestamps!"),
                "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
                "boot.bin": write_readback(store, "boot.bin", b"saved boot metadata"),
            }
            manifest = make_manifest(store, checksums)
            entry = manifest["filesystems"]["1"]
            entry["archive_bytes"] = writer.size
            entry["archive_format"] = "xfsdump"
            entry["segment_index"] = segment_index
            encoded = donors._json_bytes(manifest)
            with self.assertRaisesRegex(
                    donors.DonorError, "does not match its sealed segment index"):
                with store.write("manifest.json") as output:
                    output.write(encoded)
            self.assertNotIn(store._key("manifest.json"), client.objects)

        store.remove_transaction(TRANSACTION, PLAN)

    def test_failed_multipart_upload_is_aborted_without_publishing_an_object(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        client.fail_upload_part = True
        with mock.patch.object(s3_store, "PART_SIZE", 4):
            with self.assertRaisesRegex(donors.DonorError, "upload_part failed"):
                with store.write("1.xfsdump") as stream:
                    stream.write(b"more than one S3 part")
        self.assertNotIn(store._key("1.xfsdump"), client.objects)
        self.assertFalse(client.uploads)

    def test_object_bound_aborts_before_exceeding_the_multipart_profile(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        with (mock.patch.object(s3_store, "PART_SIZE", 4),
              mock.patch.object(s3_store, "MAX_OBJECT_BYTES", 8)):
            with self.assertRaisesRegex(donors.DonorError, "8-byte multipart profile limit"):
                with store.write("1.xfsdump") as output:
                    output.write(b"12345678")
                    output.write(b"9")
        self.assertNotIn(store._key("1.xfsdump"), client.objects)
        self.assertFalse(client.uploads)

    def test_cleanup_removes_only_transaction_versions_and_orphaned_uploads(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        client._new_version(store._key("1.xfsdump"), b"one")
        client._new_version(store._key("1.xfsdump"), b"two")
        client.create_multipart_upload(Bucket="test-recovery", Key=store._key("1.xfsdump"))
        client._new_version("repart/another-transaction/keep.tar", b"keep")

        store.remove_transaction(TRANSACTION, PLAN)

        self.assertNotIn(store.prefix + donors.OWNER, client.objects)
        self.assertNotIn(store._key("1.xfsdump"), client.objects)
        self.assertIn("repart/another-transaction/keep.tar", client.objects)
        self.assertFalse(client.uploads)

    def test_unknown_transaction_key_prevents_cleanup(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        unknown = store.prefix + "other-transaction.tar"
        client._new_version(unknown, b"preserve")

        with self.assertRaisesRegex(donors.DonorError, "unrelated object"):
            store.remove_transaction(TRANSACTION, PLAN)
        self.assertIn(unknown, client.objects)
        self.assertIn(store.prefix + donors.OWNER, client.objects)

    def test_manifest_selection_refuses_unavailable_or_modified_pins(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        checksums = {
            "1.xfsdump": write_readback(store, "1.xfsdump", b"archive"),
            "1.times.zlib": write_readback(store, "1.times.zlib", b"timestamps!"),
            "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
            "boot.bin": write_readback(store, "boot.bin", b"boot"),
        }
        manifest = donors._json_bytes(make_manifest(store, checksums))
        with store.write("manifest.json") as stream:
            stream.write(manifest)
        expected = hashlib.sha256(manifest).hexdigest()

        client.objects.pop(store._key("1.xfsdump"))
        restored = self.make_store(client, read_only=True)
        restored.verify_owned(TRANSACTION, PLAN)
        with self.assertRaisesRegex(donors.DonorError, "NoSuchVersion|missing version"):
            restored.select_manifest(expected)

    def test_manifest_selection_reads_until_eof_after_short_positive_reads(self):
        client = FakeS3()
        store = self.make_store(client)
        store.ensure_owned(TRANSACTION, PLAN)
        checksums = {
            "1.xfsdump": write_readback(store, "1.xfsdump", b"archive"),
            "1.times.zlib": write_readback(store, "1.times.zlib", b"timestamps!"),
            "plan.json": write_readback(store, "plan.json", donors._json_bytes(PLAN)),
            "boot.bin": write_readback(store, "boot.bin", b"boot"),
        }
        encoded = donors._json_bytes(make_manifest(store, checksums))
        with store.write("manifest.json") as stream:
            stream.write(encoded)

        restored = self.make_store(client, read_only=True)
        restored.verify_owned(TRANSACTION, PLAN)
        expected = hashlib.sha256(encoded).hexdigest()
        bodies = []
        get_object = client.get_object

        def short_read_object(**kwargs):
            response = get_object(**kwargs)
            response["Body"] = ShortReadBody(response["Body"], maximum=7)
            bodies.append(response["Body"])
            return response

        with mock.patch.object(client, "get_object", side_effect=short_read_object):
            selected = restored.select_manifest(expected)
            self.assertEqual(restored.read_sealed_manifest(PLAN)[0], make_manifest(store, checksums))

        self.assertEqual(selected, store._version_ids["manifest.json"])
        self.assertGreater(len(bodies), 0)
        self.assertTrue(all(body.closed for body in bodies))


if __name__ == "__main__":
    unittest.main()
