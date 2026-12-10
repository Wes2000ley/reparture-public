#!/usr/bin/env python3
"""Optional local HTTP S3 protocol test using Moto and synthetic credentials."""

import hashlib
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import donors
import filesystems
import s3_store


TRANSACTION = "cd34ef56" * 4
PLAN = {
    "version": 1,
    "transaction": TRANSACTION,
    "filesystems": {
        "1": {"type": "xfs", "uuid": "00112233-4455-6677-8899-aabbccddeeff"},
    },
}
SETTINGS = {"type": "s3", "bucket": "wire-test-recovery", "region": "us-gov-west-1"}


def read_all(stream):
    chunks = []
    while chunk := stream.read(64 * 1024):
        chunks.append(chunk)
    return b"".join(chunks)


@unittest.skipUnless(importlib.util.find_spec("moto") and importlib.util.find_spec("boto3"),
                     "install boto3 and moto in a temporary WSL virtual environment")
class MotoS3WireTests(unittest.TestCase):
    def test_multipart_version_pins_seal_restore_and_owned_cleanup(self):
        from botocore.credentials import InstanceMetadataProvider, RefreshableCredentials
        from moto.server import ThreadedMotoServer

        server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
        server.start()
        client = None
        store = None
        try:
            host, port = server.get_host_and_port()
            endpoint = f"http://{host}:{port}"
            expiry = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
            metadata = {
                "access_key": "synthetic-access-key",
                "secret_key": "synthetic-secret-key",
                "token": "synthetic-session-token",
                "expiry_time": expiry,
            }
            refresh_calls = []

            def refresh_role_credentials():
                refresh_calls.append(True)
                refreshed = dict(metadata)
                refreshed["expiry_time"] = (
                    datetime.now(timezone.utc) + timedelta(minutes=30)
                ).isoformat()
                return refreshed

            credentials = RefreshableCredentials.create_from_metadata(
                metadata=metadata,
                refresh_using=refresh_role_credentials,
                method="iam-role",
            )
            with mock.patch.object(InstanceMetadataProvider, "load", return_value=credentials):
                client = s3_store.s3_client_from_instance_role({**SETTINGS, "endpoint": endpoint})
            self.assertEqual(client._request_signer._credentials.method, "iam-role")
            client.create_bucket(
                Bucket=SETTINGS["bucket"],
                CreateBucketConfiguration={"LocationConstraint": SETTINGS["region"]},
            )
            client.put_bucket_versioning(
                Bucket=SETTINGS["bucket"], VersioningConfiguration={"Status": "Enabled"}
            )
            self.assertTrue(refresh_calls, "botocore did not refresh near-expiry synthetic role credentials")
            store = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, PLAN, client=client)
            store.ensure_owned(TRANSACTION, PLAN)

            payload = b"xfs-multipart-payload-"
            archive = payload * (donors.ARCHIVE_SEGMENT_BYTES // len(payload) + 1)
            with store.write_archive("1.xfsdump") as archive_writer:
                archive_writer.write(archive)
            self.assertEqual(archive_writer.segment_count, 2)
            part_names = [donors.archive_part_name("1.xfsdump", number)
                          for number in range(archive_writer.segment_count)]
            versions_before_replay = store.object_versions()
            part_versions = {
                name: versions_before_replay[name]["version_id"] for name in part_names
            }
            with store.write_archive("1.xfsdump") as replay_writer:
                replay_writer.write(archive)
            self.assertEqual(replay_writer.segment_hashes, archive_writer.segment_hashes)
            versions_after_replay = store.object_versions()
            self.assertEqual({name: versions_after_replay[name]["version_id"]
                              for name in part_names}, part_versions)
            archive_index = filesystems._write_segment_index(
                store, "1.segments", archive_writer.sha256, archive_writer.size,
                bytes(archive_writer.segment_hashes), version=archive_writer.index_version,
            )
            checksums = {
                "1.xfsdump": archive_writer.sha256,
                "1.times.zlib": self.write_readback(store, "1.times.zlib", b"timestamps!"),
                "plan.json": self.write_readback(store, "plan.json", donors._json_bytes(PLAN)),
                "boot.bin": self.write_readback(store, "boot.bin", b"boot metadata"),
            }
            manifest = {
                "version": 1,
                "plan": donors._digest(donors._json_bytes(PLAN)),
                "filesystems": {
                    "1": {
                        "archive": "1.xfsdump",
                        "sha256": checksums["1.xfsdump"],
                        "archive_bytes": archive_writer.size,
                        "segment_index": archive_index,
                        "timestamps": {"archive": "1.times.zlib",
                                       "sha256": checksums["1.times.zlib"],
                                       "archive_bytes": 11},
                        "options": [],
                    }
                },
                "metadata": {
                    "plan.json": checksums["plan.json"],
                    "boot.bin": checksums["boot.bin"],
                },
                "object_versions": store.object_versions(),
            }
            encoded = donors._json_bytes(manifest)
            with store.write("manifest.json") as output:
                output.write(encoded)
            with store.read("manifest.json") as source:
                self.assertEqual(read_all(source), encoded)
            manifest_digest = hashlib.sha256(encoded).hexdigest()
            archive_part = donors.archive_part_name("1.xfsdump", 0)
            archive_version = manifest["object_versions"][archive_part]["version_id"]
            store = None

            restored = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, PLAN,
                                                client=client, read_only=True)
            restored.verify_owned(TRANSACTION, PLAN)
            client.put_object(Bucket=SETTINGS["bucket"],
                              Key=restored._key("manifest.json"), Body=b"later invalid manifest version")
            restored.select_manifest(manifest_digest)
            sealed, observed_digest = restored.read_sealed_manifest(PLAN)
            self.assertEqual(observed_digest, manifest_digest)
            self.assertEqual(sealed["object_versions"][archive_part]["version_id"], archive_version)

            client.put_object(Bucket=SETTINGS["bucket"],
                              Key=restored._key(archive_part), Body=b"newer object version")
            spec = filesystems._verified_object(
                restored, "1", "1.xfsdump", sealed["filesystems"]["1"], "1.segments"
            )
            verified = filesystems.VerifiedArchive(
                "1", {"archive": "1.xfsdump"}, {"1.xfsdump": spec}
            )
            try:
                with verified.open(restored) as source:
                    self.assertEqual(read_all(source), archive)
            finally:
                verified.close()
            self.assertEqual(restored.verified_sha256(archive_part),
                             manifest["object_versions"][archive_part]["sha256"])

            cleanup = s3_store.S3ArchiveStore(SETTINGS, TRANSACTION, PLAN, client=client)
            cleanup.remove_transaction(TRANSACTION, PLAN)
            remaining = client.list_object_versions(Bucket=SETTINGS["bucket"], Prefix=cleanup.prefix)
            self.assertFalse(remaining.get("Versions"))
            self.assertFalse(remaining.get("DeleteMarkers"))
            client.close()
            client = None
        finally:
            if store is not None:
                store.close()
            if client is not None:
                client.close()
            server.stop()

    @staticmethod
    def write_readback(store, name, data):
        with store.write(name) as output:
            output.write(data)
        with store.read(name) as source:
            observed = read_all(source)
        if observed != data:
            raise AssertionError(f"S3 readback differs for {name}")
        return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    unittest.main()
