#!/usr/bin/env python3
"""Check the loopback S3 and IMDSv2 donor fixtures with synthetic test credentials."""

import argparse
import re
import time
import uuid
from urllib.parse import urlsplit

import boto3
import botocore.session
from botocore.config import Config
from botocore.credentials import CredentialResolver, InstanceMetadataFetcher, InstanceMetadataProvider

CONTROL_KEY = "fixture-control/release-scope.txt"
CONTROL_BODY = b"preserve the unrelated versioned S3 control object\n"


def _require_loopback_url(value, scheme, label):
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError(f"{label} is not a valid URL") from exc
    if (parsed.scheme != scheme or parsed.hostname != "127.0.0.1" or port is None
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise RuntimeError(f"{label} must be a {scheme} loopback URL on 127.0.0.1")


def _require_empty_transaction(client, bucket, transaction):
    prefix = f"repart/{transaction}/"
    for page in client.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        if page.get("Versions") or page.get("DeleteMarkers"):
            raise RuntimeError(f"S3 transaction cleanup left object versions under {prefix}")
    for page in client.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix):
        if page.get("Uploads"):
            raise RuntimeError(f"S3 transaction cleanup left multipart uploads under {prefix}")
    print(f"S3 cleanup verified: no versions, delete markers, or multipart uploads under {prefix}")


def _require_control_version(client, bucket):
    versions = []
    delete_markers = []
    for page in client.get_paginator("list_object_versions").paginate(
        Bucket=bucket, Prefix=CONTROL_KEY
    ):
        versions.extend(item for item in page.get("Versions", [])
                        if item.get("Key") == CONTROL_KEY)
        delete_markers.extend(item for item in page.get("DeleteMarkers", [])
                              if item.get("Key") == CONTROL_KEY)
    if len(versions) != 1 or delete_markers:
        raise RuntimeError("the unrelated S3 control object version was deleted or changed")
    version_id = versions[0].get("VersionId")
    if not isinstance(version_id, str) or version_id in {"", "null"}:
        raise RuntimeError("the unrelated S3 control object has no durable VersionId")
    response = client.get_object(Bucket=bucket, Key=CONTROL_KEY, VersionId=version_id)
    try:
        body = response["Body"].read()
    finally:
        response["Body"].close()
    if response.get("VersionId") != version_id or body != CONTROL_BODY:
        raise RuntimeError("the unrelated S3 control object contents or VersionId changed")
    print(f"S3 control version preserved outside transaction: {CONTROL_KEY} VersionId={version_id}")
    return version_id


def _verify_transaction_cleanup(args):
    session = botocore.session.Session()
    session.set_config_variable("config_file", "/dev/null")
    session.set_config_variable("credentials_file", "/dev/null")
    session.set_config_variable("profile", None)
    client = boto3.Session(botocore_session=session).client(
        "s3",
        region_name="us-east-1",
        endpoint_url=args.endpoint,
        aws_access_key_id="fixture-publisher-only",
        aws_secret_access_key="fixture-publisher-secret-only",
        verify=args.ca,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )
    try:
        if client.get_bucket_versioning(Bucket=args.bucket).get("Status") != "Enabled":
            raise RuntimeError("the synthetic S3 donor bucket is not versioned")
        _require_empty_transaction(client, args.bucket, args.expect_empty_transaction)
        if args.expect_control_key:
            _require_control_version(client, args.bucket)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--metadata-endpoint", required=True)
    parser.add_argument("--bucket", default="repart-backups")
    parser.add_argument("--expect-empty-transaction")
    parser.add_argument("--expect-control-key", action="store_true",
                        help="require the unrelated versioned control object to survive cleanup")
    args = parser.parse_args()

    if (args.expect_empty_transaction is not None
            and not re.fullmatch(r"[0-9a-f]{32}", args.expect_empty_transaction)):
        parser.error("--expect-empty-transaction must be 32 lowercase hexadecimal digits")
    if args.expect_control_key and args.expect_empty_transaction is None:
        parser.error("--expect-control-key requires --expect-empty-transaction")
    _require_loopback_url(args.endpoint, "https", "S3 endpoint")
    _require_loopback_url(args.metadata_endpoint, "http", "IMDS endpoint")
    if args.expect_empty_transaction is not None:
        _verify_transaction_cleanup(args)
        return
    fetcher = InstanceMetadataFetcher(
        timeout=3, num_attempts=3, base_url=args.metadata_endpoint.rstrip("/") + "/",
        env={"AWS_EC2_METADATA_DISABLED": "false"},
        config={"ec2_metadata_v1_disabled": True},
    )
    started = time.monotonic()
    session = botocore.session.Session()
    session.set_config_variable("config_file", "/dev/null")
    session.set_config_variable("credentials_file", "/dev/null")
    session.set_config_variable("profile", None)
    session.register_component(
        "credential_provider", CredentialResolver([InstanceMetadataProvider(fetcher)])
    )
    credentials = session.get_credentials()
    elapsed = time.monotonic() - started
    if credentials is None or credentials.method != "iam-role":
        raise RuntimeError("the synthetic IMDSv2 role provider returned no credentials")
    if elapsed < 0.4:
        raise RuntimeError("the synthetic IMDSv2 request did not include its delayed failure")
    first_access_key = credentials.get_frozen_credentials().access_key

    client = boto3.Session(botocore_session=session).client(
        "s3",
        region_name="us-east-1",
        endpoint_url=args.endpoint,
        verify=args.ca,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )
    signed_access_keys = []

    def record_signed_access_key(request, **_kwargs):
        authorization = request.headers.get("Authorization", "")
        if isinstance(authorization, bytes):
            authorization = authorization.decode("ascii", errors="replace")
        match = re.search(r"Credential=([^/]+)/", authorization)
        if match is None:
            raise RuntimeError("the Moto S3 request did not use a SigV4 role credential")
        signed_access_keys.append(match.group(1))

    client.meta.events.register("before-send.s3", record_signed_access_key)
    key = f"repart/protocol-probe-{uuid.uuid4().hex}/1.tar"
    payload = b"loopback S3 donor readback probe\n"
    version = None
    try:
        if client.get_bucket_versioning(Bucket=args.bucket).get("Status") != "Enabled":
            raise RuntimeError("the synthetic S3 donor bucket is not versioned")
        stored = client.put_object(Bucket=args.bucket, Key=key, Body=payload)
        version = stored.get("VersionId")
        if not isinstance(version, str) or version in {"", "null"}:
            raise RuntimeError("the synthetic S3 donor did not create a pinned object version")
        result = client.get_object(Bucket=args.bucket, Key=key, VersionId=version)
        if result["Body"].read() != payload:
            raise RuntimeError("the synthetic S3 donor returned different archive bytes")
        result["Body"].close()
        if any(not access_key.startswith("fixture-access-") for access_key in signed_access_keys):
            raise RuntimeError("the Moto S3 request was not signed with synthetic role credentials")
        if first_access_key in signed_access_keys or len(set(signed_access_keys)) < 2:
            raise RuntimeError("Botocore did not renew its IMDS role credentials for signed S3 requests")
        print(f"Botocore IMDSv2 retried a delayed token failure in {elapsed:.2f}s and renewed role credentials")
        print(f"TLS-verified S3 version upload/readback passed ({version})")
    finally:
        try:
            if version is not None:
                client.delete_object(Bucket=args.bucket, Key=key, VersionId=version)
                remaining = client.list_object_versions(Bucket=args.bucket, Prefix=key)
                if any(item["Key"] == key for item in remaining.get("Versions", [])
                       + remaining.get("DeleteMarkers", [])):
                    raise RuntimeError("the synthetic S3 donor retained the deleted archive version")
        finally:
            client.close()


if __name__ == "__main__":
    main()
