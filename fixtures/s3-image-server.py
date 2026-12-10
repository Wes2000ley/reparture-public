#!/usr/bin/env python3
"""Publish a test recovery bundle to a loopback-only Moto S3 server."""

import argparse
import json
from pathlib import Path
import threading
import time

import boto3
from botocore.config import Config
from moto.server import create_backend_app
from werkzeug.serving import make_server


def interrupt_image_download(app, path, trigger):
    def request(environ, start_response):
        body = app(environ, start_response)
        if environ["REQUEST_METHOD"] != "GET" or environ["PATH_INFO"] != path or not trigger.is_file():
            return body

        def split_response():
            remaining = 2 * 1024 * 1024
            try:
                for chunk in body:
                    if remaining:
                        prefix = chunk[:remaining]
                        remaining -= len(prefix)
                        if prefix:
                            yield prefix
                        if not remaining:
                            witness = trigger.with_suffix(".witness")
                            witness.write_text("2097152 bytes sent before the guest power cut\n")
                            witness.replace(trigger.with_suffix(".reached"))
                            deadline = time.monotonic() + 120
                            while trigger.is_file() and time.monotonic() < deadline:
                                time.sleep(0.05)
                        chunk = chunk[len(prefix):]
                    if chunk:
                        yield chunk
            finally:
                if hasattr(body, "close"):
                    body.close()

        return split_response()
    return request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("ca", type=Path)
    parser.add_argument("certificate", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("port", type=int)
    parser.add_argument("--download-cut", type=Path)
    args = parser.parse_args()
    bucket = "repart-images"
    app = create_backend_app("s3")
    if args.download_cut:
        app = interrupt_image_download(app, f"/{bucket}/maintenance.efi", args.download_cut)
    server = make_server("127.0.0.1", args.port, app, threaded=True,
                         ssl_context=(str(args.certificate), str(args.key)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # This client is pinned to the loopback emulator and uses synthetic test values.
        client = boto3.client(
            "s3", region_name="us-east-1", endpoint_url=f"https://127.0.0.1:{args.port}",
            aws_access_key_id="fixture-access", aws_secret_access_key="fixture-secret",
            verify=str(args.ca), config=Config(s3={"addressing_style": "path"}),
        )
        client.create_bucket(Bucket=bucket)
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        client.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                           "Resource": f"arn:aws:s3:::{bucket}/*"}],
        }))
        for name in ("maintenance.efi", "vmlinuz", "initramfs.img"):
            with (args.bundle / name).open("rb") as content:
                response = client.put_object(Bucket=bucket, Key=name, Body=content, ACL="public-read")
            print(f"Published s3://{bucket}/{name} version {response['VersionId']}", flush=True)
        client.close()
        print("S3_RECOVERY_READY", flush=True)
        thread.join()
    finally:
        server.shutdown()
        thread.join()


if __name__ == "__main__":
    main()
