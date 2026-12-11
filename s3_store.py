#!/usr/bin/env python3
"""Version-pinned, streaming S3 storage for a reconstruction transaction."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import tempfile

from donors import (ARCHIVE_SEGMENT_BYTES, DonorError, LEGACY_SEGMENT_INDEX_VERSION, MANIFEST,
                    MAX_MANIFEST, OBJECT_NAME, OWNER, SEGMENT_INDEX_VERSION, SHA256, TRANSACTION,
                    _ArchivePartStore, _add_archive_references, _archive_part_for_plan,
                    _archive_part_references, _digest, _json_bytes, _plan_archive_objects, _require,
                    _segment_index_reference, _timestamp_reference, _verify_v2_part_pins,
                    filesystem_archive_name)


PART_SIZE = 64 * 1024 * 1024
MAX_PARTS = 10_000
MAX_OBJECT_BYTES = PART_SIZE * MAX_PARTS
MAX_BATCH_DELETE = 1000


def s3_client_from_instance_role(settings):
    """Build an S3 client whose only credential source is EC2 instance metadata."""
    try:
        import boto3
        import botocore.session
        from botocore.config import Config
    except ImportError as exc:
        raise DonorError("S3 donor support requires boto3 and botocore in the maintenance image") from exc

    safe_environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/usr/sbin:/bin:/sbin"),
        "AWS_CONFIG_FILE": "/dev/null",
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "AWS_EC2_METADATA_DISABLED": "false",
        "AWS_EC2_METADATA_V1_DISABLED": "true",
        "AWS_METADATA_SERVICE_TIMEOUT": "3",
        "AWS_METADATA_SERVICE_NUM_ATTEMPTS": "3",
    }
    with _cleared_environment(safe_environment):
        session = botocore.session.Session()
        resolver = session.get_component("credential_provider")
        resolver.providers = [provider for provider in resolver.providers if provider.METHOD == "iam-role"]
        _require(len(resolver.providers) == 1,
                 "botocore does not provide its refreshable EC2 instance-role credential provider")
        credentials = session.get_credentials()
        _require(credentials is not None and credentials.method == "iam-role",
                 "no EC2 instance-role credentials are available from IMDSv2")
        sdk = boto3.Session(botocore_session=session)
        verify = settings.get("ca_bundle")
        if verify is None:
            verify = "/etc/repart/ca-bundle.pem"
        client = sdk.client(
            "s3",
            region_name=settings["region"],
            endpoint_url=settings.get("endpoint"),
            verify=verify,
            config=Config(
                signature_version="s3v4",
                retries={"mode": "standard", "max_attempts": 4},
                connect_timeout=15,
                read_timeout=120,
                max_pool_connections=2,
                proxies={},
            ),
        )
    return client


@contextlib.contextmanager
def _cleared_environment(values):
    previous = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(values)
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)


class _HashingReader:
    def __init__(self, stream):
        self.stream = stream
        self._hash = hashlib.sha256()
        self.eof = False

    def read(self, size=-1):
        data = self.stream.read(size)
        if data:
            self._hash.update(data)
        elif size != 0:
            self.eof = True
        return data

    def readinto(self, buffer):
        if not buffer:
            return 0
        data = self.stream.read(len(buffer))
        if not data:
            self.eof = True
            return 0
        buffer[:len(data)] = data
        self._hash.update(data)
        return len(data)

    def hexdigest(self):
        return self._hash.hexdigest()

    def readable(self):
        return True

    @property
    def mode(self):
        return "rb"


class _MultipartWriter:
    def __init__(self, store, name):
        self.store = store
        self.name = name
        self.key = store._key(name)
        self.upload_id = None
        self.parts = []
        self.buffer = bytearray()
        self.size = 0
        self.hash = hashlib.sha256()

    def write(self, data):
        view = memoryview(data)
        _require(self.size + len(view) <= MAX_OBJECT_BYTES,
                 f"S3 object {self.name} exceeds the {MAX_OBJECT_BYTES}-byte multipart profile limit")
        self.hash.update(view)
        self.size += len(view)
        while view:
            count = min(PART_SIZE - len(self.buffer), len(view))
            self.buffer.extend(view[:count])
            view = view[count:]
            if len(self.buffer) == PART_SIZE:
                self._upload_part(bytes(self.buffer))
                self.buffer.clear()
        return len(data)

    def flush(self):
        return None

    def finish(self):
        checksum = self.hash.hexdigest()
        if not self.size:
            response = self.store._call(
                "put_object",
                Bucket=self.store.bucket,
                Key=self.key,
                Body=b"",
                Metadata={"repart-sha256": checksum},
            )
        else:
            if self.buffer:
                self._upload_part(bytes(self.buffer))
                self.buffer.clear()
            response = self.store._call(
                "complete_multipart_upload",
                Bucket=self.store.bucket,
                Key=self.key,
                UploadId=self.upload_id,
                MultipartUpload={"Parts": self.parts},
            )
            self.upload_id = None
        version_id = response.get("VersionId")
        _require(_valid_version_id(version_id),
                 f"S3 did not return a durable VersionId for {self.name}; verify bucket versioning")
        self.store._version_ids[self.name] = version_id
        self.store._object_versions[self.name] = {
            "version_id": version_id,
            "sha256": checksum,
            "size": self.size,
        }
        self.store._written[self.name] = checksum

    def _upload_part(self, body):
        if self.upload_id is None:
            result = self.store._call(
                "create_multipart_upload",
                Bucket=self.store.bucket,
                Key=self.key,
            )
            self.upload_id = result.get("UploadId")
            _require(isinstance(self.upload_id, str) and self.upload_id,
                     f"S3 did not create a multipart upload for {self.name}")
        number = len(self.parts) + 1
        _require(number <= MAX_PARTS, "S3 multipart upload exceeded its 10,000-part limit")
        response = self.store._call(
            "upload_part",
            Bucket=self.store.bucket,
            Key=self.key,
            UploadId=self.upload_id,
            PartNumber=number,
            Body=body,
        )
        etag = response.get("ETag")
        _require(isinstance(etag, str) and etag, f"S3 did not return an ETag for part {number}")
        self.parts.append({"PartNumber": number, "ETag": etag})

    def abort(self):
        if self.upload_id is not None:
            upload_id = self.upload_id
            self.upload_id = None
            self.store._call(
                "abort_multipart_upload",
                Bucket=self.store.bucket,
                Key=self.key,
                UploadId=upload_id,
            )


def _valid_version_id(value):
    return isinstance(value, str) and value not in {"", "null"}


class S3ArchiveStore(_ArchivePartStore):
    """S3 object storage with explicit version pins and bounded multipart memory."""

    def __init__(self, settings, transaction, plan, *, client=None, read_only=False):
        _require(TRANSACTION.fullmatch(transaction or "") is not None,
                 "transaction ID must be 32 lowercase hexadecimal digits")
        self.bucket = settings["bucket"]
        self.region = settings["region"]
        self.prefix = f"repart/{transaction}/"
        self.transaction = transaction
        self.plan = plan
        self.client = client or s3_client_from_instance_role(settings)
        self.read_only = read_only
        self._plan_digest = _digest(_json_bytes(plan))
        self._version_ids = {}
        self._object_versions = {}
        self._pinned_versions = {}
        self._verified = {}
        self._written = {}
        self._latest_object_versions = None
        self._manifest_digest = None
        self._manifest = None
        status = self._call("get_bucket_versioning", Bucket=self.bucket).get("Status")
        _require(status == "Enabled",
                 "S3 donor bucket versioning must be Enabled before a transaction can write backups")

    def close(self):
        close = getattr(self.client, "close", None)
        if close is not None:
            close()

    def _call(self, method, **arguments):
        try:
            return getattr(self.client, method)(**arguments)
        except DonorError:
            raise
        except Exception as exc:
            response = getattr(exc, "response", None)
            code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
            label = code or type(exc).__name__
            detail = str(exc)
            if len(detail) > 600:
                detail = detail[-600:]
            raise DonorError(f"S3 {method} failed ({label})" + (f": {detail}" if detail else "")) from exc

    def _key(self, name):
        self._name(name, allow_owner=name == OWNER)
        return self.prefix + name

    @staticmethod
    def _name(name, *, allow_owner=False):
        valid = isinstance(name, str) and (OBJECT_NAME.fullmatch(name) is not None
                                           or (allow_owner and name == OWNER))
        _require(valid and (allow_owner or name != OWNER) and name not in {".", ".."},
                 "archive object name is invalid or reserved")
        return name

    def _all_versions(self):
        records = []
        key_marker = None
        version_marker = None
        seen_markers = set()
        while True:
            arguments = {"Bucket": self.bucket, "Prefix": self.prefix, "MaxKeys": 1000}
            if key_marker is not None:
                arguments["KeyMarker"] = key_marker
                if version_marker is not None:
                    arguments["VersionIdMarker"] = version_marker
            page = self._call("list_object_versions", **arguments)
            for entry in page.get("Versions", []):
                size = entry.get("Size")
                _require(type(size) is int and size >= 0,
                         "S3 returned an invalid object-version size")
                records.append({"key": entry["Key"], "version_id": entry["VersionId"],
                                "latest": bool(entry.get("IsLatest")), "delete_marker": False,
                                "size": size})
            for entry in page.get("DeleteMarkers", []):
                records.append({"key": entry["Key"], "version_id": entry["VersionId"],
                                "latest": bool(entry.get("IsLatest")), "delete_marker": True})
            if not page.get("IsTruncated"):
                return records
            key_marker = page.get("NextKeyMarker")
            version_marker = page.get("NextVersionIdMarker")
            marker = (key_marker, version_marker)
            _require(key_marker is not None and marker not in seen_markers,
                     "S3 returned an invalid object-version continuation marker")
            seen_markers.add(marker)

    def _latest_versions(self):
        latest = {}
        for record in self._all_versions():
            key = record["key"]
            _require(isinstance(key, str) and key.startswith(self.prefix),
                     "S3 returned an object outside the transaction namespace")
            if record["latest"]:
                name = key[len(self.prefix):]
                _require(name and "/" not in name,
                         "S3 transaction namespace contains a nested or malformed object key")
                _require(name not in latest, f"S3 returned duplicate current versions for {name}")
                latest[name] = record
        self._latest_object_versions = latest
        return latest

    def _list(self):
        return set(self._latest_versions())

    def list_objects(self):
        return sorted(self._list() - {OWNER})

    @contextlib.contextmanager
    def read(self, name, *, allow_owner=False):
        name = self._name(name, allow_owner=allow_owner)
        pin = self._pinned_versions.get(name)
        version_id = pin["version_id"] if pin else self._version_ids.get(name)
        if version_id is None:
            current = self._latest_versions().get(name)
            _require(current is not None and not current["delete_marker"],
                     f"archive object is missing: {name}")
            version_id = current["version_id"]
        _require(_valid_version_id(version_id), f"S3 has no usable VersionId for {name}")
        response = self._call("get_object", Bucket=self.bucket, Key=self._key(name), VersionId=version_id)
        observed = response.get("VersionId")
        _require(observed == version_id,
                 f"S3 returned a different VersionId while reading {name}")
        body = response["Body"]
        stream = _HashingReader(body)
        try:
            yield stream
            if stream.eof:
                checksum = stream.hexdigest()
                expected = pin.get("sha256") if pin else None
                _require(expected is None or checksum == expected,
                         f"S3 object {name} differs from its pinned SHA-256")
                self._version_ids[name] = observed
                self._verified[name] = checksum
        finally:
            body.close()

    def _read_limited(self, name, limit, *, allow_owner=False):
        result = bytearray()
        with self.read(name, allow_owner=allow_owner) as stream:
            while True:
                chunk = stream.read(min(64 * 1024, limit + 1 - len(result)))
                if not chunk:
                    break
                result.extend(chunk)
                _require(len(result) <= limit, f"{name} exceeds its {limit}-byte limit")
        return bytes(result)

    def verified_sha256(self, name):
        return self._verified.get(self._name(name))

    def object_versions(self):
        """Return read-back-verified version IDs for objects going into the seal."""
        result = {}
        for name, checksum in self._written.items():
            if name in {OWNER, MANIFEST}:
                continue
            _require(self._verified.get(name) == checksum,
                     f"S3 object {name} has not been read back and verified")
            record = self._object_versions.get(name)
            _require(record is not None and record["sha256"] == checksum,
                     f"S3 object {name} has no durable version record")
            result[name] = dict(record)
        return result

    def _manifest_references(self, manifest):
        _require(isinstance(manifest, dict) and set(manifest) == {
            "version", "plan", "filesystems", "metadata", "object_versions"
        } and manifest.get("version") == 1 and type(manifest.get("version")) is int
            and isinstance(manifest.get("plan"), str)
            and SHA256.fullmatch(manifest["plan"]),
            "sealed S3 donor manifest has an unsupported envelope")
        _require(manifest["plan"] == self._plan_digest,
                 "sealed donor manifest belongs to another plan")
        filesystems = manifest["filesystems"]
        metadata = manifest["metadata"]
        _require(isinstance(filesystems, dict) and filesystems and isinstance(metadata, dict)
                 and set(filesystems) == set(self.plan["filesystems"])
                 and set(metadata) == {"plan.json", "boot.bin"},
                 "sealed donor manifest omits planned filesystems or metadata")
        names = {}
        part_sizes = {}
        for number, entry in filesystems.items():
            _require(isinstance(number, str) and re.fullmatch(r"[1-9][0-9]*", number)
                     and isinstance(entry, dict)
                     and set(entry) >= {"archive", "sha256"},
                     f"filesystem archive entry {number!r} is malformed")
            filesystem = self.plan["filesystems"][number]
            expected_archive = filesystem_archive_name(number, filesystem)
            archive = entry["archive"]
            checksum = entry["sha256"]
            _require(isinstance(archive, str) and OBJECT_NAME.fullmatch(archive)
                     and archive == expected_archive and isinstance(checksum, str)
                     and SHA256.fullmatch(checksum)
                     and entry.get("archive_compression", "none") == filesystem.get("archive_compression", "none"),
                     f"filesystem archive entry {number!r} has an invalid name or digest")
            if filesystem["type"] == "crypto_LUKS":
                _require(entry.get("filesystem_type") == "crypto_LUKS"
                         and entry.get("archive_format") == "luks-raw",
                         f"LUKS archive {number} must declare its raw LUKS format")
            if expected_archive.endswith(".fsraw"):
                _require(entry.get("filesystem_type") == filesystem["type"]
                         and entry.get("archive_format") == "fs-raw"
                         and entry.get("filesystem_uuid") == filesystem["uuid"]
                         and entry.get("archive_bytes") == filesystem["device_bytes"],
                         f"byte-exact filesystem archive {number} differs from the approved plan")
            _add_archive_references(
                names, number, archive, checksum, entry, f"{number}.segments"
            )
            segment_index = entry.get("segment_index")
            if segment_index and segment_index["version"] == SEGMENT_INDEX_VERSION:
                for part_number, part_name in enumerate(_archive_part_references(
                        archive, segment_index["segment_count"])):
                    part_sizes[part_name] = min(
                        segment_index["segment_bytes"],
                        segment_index["content_bytes"] - part_number * segment_index["segment_bytes"],
                    )
            timestamp = _timestamp_reference(number, filesystem, expected_archive, entry)
            if timestamp is not None:
                _add_archive_references(
                    names, number, timestamp["archive"], timestamp["sha256"], timestamp,
                    f"{number}.times.segments",
                )
                timestamp_index = timestamp.get("segment_index")
                if timestamp_index and timestamp_index["version"] == SEGMENT_INDEX_VERSION:
                    for part_number, part_name in enumerate(_archive_part_references(
                            timestamp["archive"], timestamp_index["segment_count"])):
                        part_sizes[part_name] = min(
                            timestamp_index["segment_bytes"],
                            timestamp_index["content_bytes"]
                            - part_number * timestamp_index["segment_bytes"],
                        )
        for name, checksum in metadata.items():
            _require(isinstance(name, str) and OBJECT_NAME.fullmatch(name)
                     and name not in names and isinstance(checksum, str)
                     and SHA256.fullmatch(checksum),
                     f"metadata object {name!r} has an invalid name or digest")
            names[name] = checksum
        _require(metadata["plan.json"] == manifest["plan"],
                 "plan.json digest differs from the sealed plan identity")
        versions = manifest["object_versions"]
        _require(isinstance(versions, dict) and set(versions) == set(names),
                 "S3 manifest must pin every archived object version exactly once")
        for name, checksum in names.items():
            pin = versions[name]
            _require(isinstance(pin, dict) and set(pin) == {"version_id", "sha256", "size"}
                     and _valid_version_id(pin.get("version_id"))
                     and isinstance(pin.get("sha256"), str)
                     and SHA256.fullmatch(pin.get("sha256", ""))
                     and (checksum is None or pin.get("sha256") == checksum)
                     and type(pin.get("size")) is int and 0 <= pin["size"] <= MAX_OBJECT_BYTES
                     and (checksum is not None or pin["size"] == part_sizes.get(name)),
                     f"S3 manifest has an invalid VersionId or digest for {name}")
        allowed = _plan_archive_objects(self.plan)
        _require(all(name in allowed or name in part_sizes for name in names),
                 "S3 manifest references an unsupported donor object")
        return names

    def _pin_manifest(self, manifest, version_id, data):
        refs = self._manifest_references(manifest)
        pins = manifest["object_versions"]
        for name, pin in pins.items():
            result = self._call("head_object", Bucket=self.bucket, Key=self._key(name),
                                VersionId=pin["version_id"])
            _require(result.get("VersionId") == pin["version_id"]
                     and result.get("ContentLength") == pin["size"],
                     f"S3 VersionId or size does not match the sealed object {name}")
            self._pinned_versions[name] = dict(pin)
            self._version_ids[name] = pin["version_id"]
        self._pinned_versions.pop(OWNER, None)
        self._version_ids[MANIFEST] = version_id
        self._pinned_versions[MANIFEST] = {
            "version_id": version_id,
            "sha256": _digest(data),
            "size": len(data),
        }
        self._manifest = manifest
        self._manifest_digest = _digest(data)
        _verify_v2_part_pins(self, manifest)
        return refs

    def _decode_manifest(self, data, version_id):
        try:
            manifest = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DonorError("S3 donor manifest is not valid JSON") from exc
        self._pin_manifest(manifest, version_id, data)
        return manifest

    def _sealed_manifest(self):
        if MANIFEST not in self._list():
            return None
        data = self._read_limited(MANIFEST, MAX_MANIFEST)
        version_id = self._version_ids.get(MANIFEST)
        _require(_valid_version_id(version_id), "S3 donor manifest has no pinned VersionId")
        manifest = self._decode_manifest(data, version_id)
        names = self._manifest_references(manifest)
        expected = set(names) | {OWNER, MANIFEST}
        _require(self._list() == expected,
                 "sealed S3 donor generation contains missing or unreferenced objects")
        return manifest, _digest(data)

    def read_sealed_manifest(self, plan=None):
        if plan is not None:
            _require(self._plan_digest == _digest(_json_bytes(plan)),
                     "donor ownership has not been verified for this plan")
        sealed = self._sealed_manifest()
        return sealed

    def select_manifest(self, expected_digest):
        """Select the exact journaled manifest version before reading its archives."""
        _require(SHA256.fullmatch(expected_digest or "") is not None,
                 "expected S3 manifest digest must be a SHA-256 value")
        key = self._key(MANIFEST)
        matches = [record for record in self._all_versions()
                   if record["key"] == key and not record["delete_marker"]]
        for record in matches:
            response = self._call("get_object", Bucket=self.bucket, Key=key,
                                  VersionId=record["version_id"])
            body = response["Body"]
            data = bytearray()
            try:
                while len(data) <= MAX_MANIFEST:
                    chunk = body.read(min(64 * 1024, MAX_MANIFEST + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
            finally:
                body.close()
            if len(data) > MAX_MANIFEST or _digest(data) != expected_digest:
                continue
            _require(response.get("VersionId") == record["version_id"],
                     "S3 returned a different VersionId while selecting the journaled manifest")
            self._manifest_digest = expected_digest
            self._version_ids[MANIFEST] = record["version_id"]
            self._pinned_versions[MANIFEST] = {
                "version_id": record["version_id"], "sha256": expected_digest, "size": len(data)
            }
            self._decode_manifest(data, record["version_id"])
            return record["version_id"]
        raise DonorError("journaled S3 manifest digest has no matching retained object version")

    def _check_manifest_readbacks(self, manifest):
        for name, checksum in self._manifest_references(manifest).items():
            written = self._written.get(name)
            _require(written is not None and self._verified.get(name) == written
                     and (checksum is None or written == checksum),
                     f"S3 donor object {name} has not been read back and verified against the manifest")
        _verify_v2_part_pins(self, manifest)

    @contextlib.contextmanager
    def _write_stream(self, name):
        writer = _MultipartWriter(self, name)
        try:
            yield writer
            writer.finish()
        except BaseException:
            with contextlib.suppress(DonorError):
                writer.abort()
            raise

    def _write_archive_part(self, name, data, checksum):
        name = self._name(name)
        _require(not self.read_only and _archive_part_for_plan(name, self.plan)
                 and 0 < len(data) <= ARCHIVE_SEGMENT_BYTES and SHA256.fullmatch(checksum),
                 "archive part write is invalid")
        body = data if isinstance(data, (bytes, bytearray)) else bytes(data)
        if self._latest_object_versions is None:
            self._latest_versions()
        candidate = self._latest_object_versions.get(name)
        if candidate is not None and not candidate["delete_marker"]:
            version_id = candidate["version_id"]
            size = candidate["size"]
            if _valid_version_id(version_id) and size == len(body):
                response = self._call("get_object", Bucket=self.bucket, Key=self._key(name),
                                      VersionId=version_id)
                source = response["Body"]
                observed = hashlib.sha256()
                length = 0
                try:
                    _require(response.get("VersionId") == version_id,
                             f"S3 returned a different VersionId while verifying archive part {name}")
                    _require(response.get("ContentLength") == size,
                             f"S3 archive part {name} has an inconsistent content length")
                    while True:
                        chunk = source.read(min(1024 * 1024, size - length + 1))
                        if not chunk:
                            break
                        _require(length + len(chunk) <= size,
                                 f"S3 archive part {name} exceeds its listed size")
                        observed.update(chunk)
                        length += len(chunk)
                finally:
                    source.close()
                _require(length == size,
                         f"S3 archive part {name} ended before its listed size")
                if observed.hexdigest() == checksum:
                    record = {"version_id": version_id, "sha256": checksum, "size": size}
                    self._version_ids[name] = version_id
                    self._object_versions[name] = record
                    self._written[name] = checksum
                    self._verified[name] = checksum
                    return

        self._version_ids.pop(name, None)
        self._object_versions.pop(name, None)
        self._verified.pop(name, None)
        self._written.pop(name, None)
        if self._latest_object_versions is not None:
            self._latest_object_versions.pop(name, None)
        response = self._call(
            "put_object", Bucket=self.bucket, Key=self._key(name), Body=body,
            Metadata={"repart-sha256": checksum},
        )
        version_id = response.get("VersionId")
        _require(_valid_version_id(version_id),
                 f"S3 archive part {name} has no durable VersionId")
        record = {"version_id": version_id, "sha256": checksum, "size": len(body)}
        self._version_ids[name] = version_id
        self._object_versions[name] = record
        self._written[name] = checksum
        if self._latest_object_versions is not None:
            self._latest_object_versions[name] = {
                "key": self._key(name), "version_id": version_id, "latest": True,
                "delete_marker": False, "size": len(body),
            }
        observed = hashlib.sha256()
        length = 0
        with self.read(name) as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                observed.update(chunk)
                length += len(chunk)
        _require(length == len(body) and observed.hexdigest() == checksum,
                 f"S3 readback does not match archive part {name}")

    def _remove_stale_archive_parts(self, archive, keep_count):
        _require(not self.read_only,
                 "cannot replace archive parts in a read-only S3 donor")
        archive = self._name(archive)
        _require(type(keep_count) is int and keep_count >= 0,
                 "archive part count is invalid")

        # S3 deletion needs every version ID. Fetch the namespace once, then
        # remove all versions of each stale key in batches. Calling remove()
        # for every stale part would relist every version on each iteration.
        records = self._all_versions()
        latest = set()
        for record in records:
            key = record["key"]
            _require(key.startswith(self.prefix),
                     "S3 returned an object outside the transaction namespace")
            if not record["latest"]:
                continue
            name = key[len(self.prefix):]
            _require(name and "/" not in name,
                     "S3 transaction namespace contains a nested or malformed object key")
            _require(name not in latest,
                     f"S3 returned duplicate current versions for {name}")
            latest.add(name)

        if MANIFEST in latest:
            self._sealed_manifest()
            _require(False, "cannot replace parts after the donor generation is sealed")

        pattern = re.compile(re.escape(archive) + r"\.part([0-9]{8})\Z")
        stale = set()
        for name in latest:
            if name == archive:
                stale.add(name)
                continue
            match = pattern.fullmatch(name)
            if match and int(match[1]) >= keep_count:
                stale.add(name)
        if stale:
            self._delete_records([
                record for record in records
                if record["key"][len(self.prefix):] in stale
            ])
            for name in stale:
                self._forget_object(name)

    @contextlib.contextmanager
    def _write_sealed(self, name, sealed):
        manifest, manifest_digest = sealed
        references = self._manifest_references(manifest)
        expected = manifest_digest if name == MANIFEST else references.get(name)
        _require(expected is not None, f"archive object {name} is not listed in the sealed manifest")
        stream = _DigestStream()
        yield stream
        _require(stream.hexdigest() == expected,
                 f"replayed {name} differs from the sealed S3 backup generation")

    @contextlib.contextmanager
    def write(self, name):
        _require(not self.read_only, "read-only S3 donor handle cannot write objects")
        name = self._name(name)
        _require(name != OWNER, "transaction ownership record cannot be replaced")
        sealed = self._sealed_manifest()
        if sealed is not None:
            with self._write_sealed(name, sealed) as stream:
                yield stream
            return
        if name == MANIFEST:
            with tempfile.SpooledTemporaryFile(max_size=MAX_MANIFEST, mode="w+b") as stream:
                yield stream
                size = stream.tell()
                _require(size <= MAX_MANIFEST,
                         f"S3 donor manifest exceeds its {MAX_MANIFEST:,}-byte limit")
                stream.seek(0)
                data = stream.read()
                try:
                    manifest = json.loads(data)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise DonorError("S3 donor manifest is not valid JSON") from exc
                references = self._manifest_references(manifest)
                expected = set(references) | {OWNER}
                _require(self._list() == expected,
                         "S3 backup cannot be sealed until every referenced archive is present")
                self._check_manifest_readbacks(manifest)
                for object_name, checksum in references.items():
                    written = self._written.get(object_name)
                    _require(written is not None and (checksum is None or written == checksum),
                             f"S3 donor stream for {object_name} differs from its manifest digest")
                with self._write_stream(name) as output:
                    output.write(data)
            return
        with self._write_stream(name) as output:
            writer = _HashingWriter(output)
            yield writer
        self._written[name] = writer.hexdigest()

    def ensure_owned(self, transaction, plan):
        _require(not self.read_only, "read-only S3 donor handle cannot reserve a transaction")
        _require(transaction == self.transaction and TRANSACTION.fullmatch(transaction or "") is not None,
                 "S3 transaction ID differs from its namespace")
        expected = _json_bytes({"format": 1, "transaction": transaction,
                                "plan": _digest(_json_bytes(plan))}) + b"\n"
        names = self._list()
        if OWNER in names:
            _require(self._read_limited(OWNER, 4096, allow_owner=True) == expected,
                     "S3 transaction namespace belongs to another plan")
        else:
            _require(not names, "refusing to adopt a non-empty S3 transaction namespace")
            response = self._call("put_object", Bucket=self.bucket, Key=self._key(OWNER), Body=expected,
                                  Metadata={"repart-sha256": _digest(expected)}, IfNoneMatch="*")
            version_id = response.get("VersionId")
            _require(_valid_version_id(version_id),
                     "S3 owner record did not receive a durable VersionId")
            self._version_ids[OWNER] = version_id
        self._plan = plan
        self._plan_digest = _digest(_json_bytes(plan))
        self._require_plan_objects(plan)

    def verify_owned(self, transaction, plan):
        _require(transaction == self.transaction and TRANSACTION.fullmatch(transaction or "") is not None,
                 "S3 transaction ID differs from its namespace")
        expected = _json_bytes({"format": 1, "transaction": transaction,
                                "plan": _digest(_json_bytes(plan))}) + b"\n"
        _require(OWNER in self._list(), "S3 transaction namespace has no owner record")
        _require(self._read_limited(OWNER, 4096, allow_owner=True) == expected,
                 "S3 transaction namespace belongs to another plan")
        self._plan = plan
        self._plan_digest = _digest(_json_bytes(plan))
        self._require_plan_objects(plan)

    def _require_plan_objects(self, plan):
        allowed = _plan_archive_objects(plan) | {OWNER, MANIFEST}
        for name in self._list():
            _require(name in allowed or _archive_part_for_plan(name, plan),
                     f"unrelated object in S3 transaction namespace: {name}")

    def remove(self, name):
        _require(not self.read_only, "read-only S3 donor handle cannot remove objects")
        name = self._name(name)
        _require(name != OWNER, "S3 transaction owner cannot be removed separately")
        records = [record for record in self._all_versions() if record["key"] == self._key(name)]
        self._delete_records(records)

    def remove_transaction(self, transaction, plan):
        _require(not self.read_only, "read-only S3 donor handle cannot remove a transaction")
        self.verify_owned(transaction, plan)
        self._require_plan_objects(plan)
        allowed = _plan_archive_objects(plan) | {OWNER, MANIFEST}
        records = self._all_versions()
        for record in records:
            name = record["key"][len(self.prefix):]
            _require(name in allowed or _archive_part_for_plan(name, plan),
                     f"unrelated object in S3 transaction namespace: {name}")
        self._abort_multipart_uploads(allowed, plan)
        self._delete_records([record for record in records
                              if record["key"] != self._key(OWNER)])
        owner = [record for record in records if record["key"] == self._key(OWNER)]
        self._delete_records(owner)

    def _forget_object(self, name):
        self._version_ids.pop(name, None)
        self._object_versions.pop(name, None)
        self._pinned_versions.pop(name, None)
        self._verified.pop(name, None)
        self._written.pop(name, None)
        if self._latest_object_versions is not None:
            self._latest_object_versions.pop(name, None)

    def _delete_records(self, records):
        for start in range(0, len(records), MAX_BATCH_DELETE):
            objects = [{"Key": record["key"], "VersionId": record["version_id"]}
                       for record in records[start:start + MAX_BATCH_DELETE]]
            if not objects:
                continue
            self._latest_object_versions = None
            result = self._call("delete_objects", Bucket=self.bucket,
                                Delete={"Objects": objects, "Quiet": True})
            errors = result.get("Errors", [])
            _require(not errors, f"S3 could not remove {len(errors)} versions from the owned transaction")

    def _abort_multipart_uploads(self, allowed_names, plan=None):
        key_marker = None
        upload_marker = None
        while True:
            arguments = {"Bucket": self.bucket, "Prefix": self.prefix, "MaxUploads": 1000}
            if key_marker is not None:
                arguments["KeyMarker"] = key_marker
                arguments["UploadIdMarker"] = upload_marker
            page = self._call("list_multipart_uploads", **arguments)
            uploads = page.get("Uploads", [])
            for upload in uploads:
                name = upload["Key"][len(self.prefix):]
                _require(name in allowed_names or plan is not None
                         and _archive_part_for_plan(name, plan),
                         f"unrelated incomplete multipart upload in S3 transaction namespace: {name}")
                self._call("abort_multipart_upload", Bucket=self.bucket, Key=upload["Key"],
                           UploadId=upload["UploadId"])
            if not page.get("IsTruncated"):
                return
            key_marker = page.get("NextKeyMarker")
            upload_marker = page.get("NextUploadIdMarker")
            _require(key_marker is not None and upload_marker is not None,
                     "S3 returned an invalid multipart-upload continuation marker")


class _HashingWriter:
    def __init__(self, stream):
        self.stream = stream
        self._hash = hashlib.sha256()

    def write(self, data):
        result = self.stream.write(data)
        self._hash.update(data)
        return len(data) if result is None else result

    def flush(self):
        return self.stream.flush()

    def hexdigest(self):
        return self._hash.hexdigest()


class _DigestStream:
    def __init__(self):
        self._hash = hashlib.sha256()

    def write(self, data):
        self._hash.update(data)
        return len(data)

    def hexdigest(self):
        return self._hash.hexdigest()
