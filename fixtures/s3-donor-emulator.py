#!/usr/bin/env python3
"""Serve a versioned loopback Moto S3 donor and synthetic IMDSv2 role credentials."""

import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import signal
import threading
import time

import boto3
from botocore.config import Config
from moto.server import create_backend_app
from werkzeug.serving import make_server

CONTROL_KEY = "fixture-control/release-scope.txt"
CONTROL_BODY = b"preserve the unrelated versioned S3 control object\n"


class MetadataHandler(BaseHTTPRequestHandler):
    def do_PUT(self):
        if self.path != "/latest/api/token":
            self.send_error(404)
            return
        self.server.token_requests += 1
        if self.server.token_requests == 1:
            body = b"synthetic transient metadata failure"
            self.server.token_failures += 1
            time.sleep(0.5)
            self.send_response(503)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = self.server.token.encode()
        self.send_response(200)
        self.send_header("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("X-Aws-Ec2-Metadata-Token") != self.server.token:
            self.send_error(401)
            return
        self.server.requests += 1
        if self.path == "/latest/meta-data/iam/security-credentials/":
            body = (self.server.role + "\n").encode()
        elif self.path == f"/latest/meta-data/iam/security-credentials/{self.server.role}":
            self.server.credential_requests += 1
            body = json.dumps({
                "Code": "Success",
                "LastUpdated": datetime.now(timezone.utc).isoformat(),
                "Type": "AWS-HMAC",
                "AccessKeyId": f"fixture-access-{self.server.requests:06d}",
                "SecretAccessKey": "fixture-secret-only",
                "Token": "fixture-session-token-only",
                "Expiration": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
            }).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *args):
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ca")
    parser.add_argument("certificate")
    parser.add_argument("key")
    parser.add_argument("port", type=int)
    parser.add_argument("metadata_port", type=int)
    parser.add_argument("bucket")
    args = parser.parse_args()

    s3 = make_server("127.0.0.1", args.port, create_backend_app("s3"), threaded=True,
                     ssl_context=(args.certificate, args.key))
    metadata = ThreadingHTTPServer(("127.0.0.1", args.metadata_port), MetadataHandler)
    metadata.token = "fixture-imdsv2-token"
    metadata.role = "repart-test-role"
    metadata.token_requests = 0
    metadata.token_failures = 0
    metadata.requests = 0
    metadata.credential_requests = 0
    s3_thread = threading.Thread(target=s3.serve_forever, daemon=True)
    metadata_thread = threading.Thread(target=metadata.serve_forever, daemon=True)
    signal.signal(signal.SIGTERM, lambda _signum, _frame:
                   threading.Thread(target=s3.shutdown, daemon=True).start())
    s3_thread.start()
    metadata_thread.start()
    publisher = boto3.client(
        "s3", region_name="us-east-1", endpoint_url=f"https://127.0.0.1:{args.port}",
        aws_access_key_id="fixture-publisher-only",
        aws_secret_access_key="fixture-publisher-secret-only",
        verify=args.ca, config=Config(s3={"addressing_style": "path"}),
    )
    try:
        publisher.create_bucket(Bucket=args.bucket)
        publisher.put_bucket_versioning(
            Bucket=args.bucket, VersioningConfiguration={"Status": "Enabled"}
        )
        control = publisher.put_object(
            Bucket=args.bucket, Key=CONTROL_KEY, Body=CONTROL_BODY
        )
        control_version = control.get("VersionId")
        if not isinstance(control_version, str) or control_version in {"", "null"}:
            raise RuntimeError("Moto did not version the out-of-transaction control object")
        print(f"S3_DONOR_CONTROL_VERSION_ID {control_version}", flush=True)
        publisher.close()
        publisher = None
        print("S3_DONOR_READY", flush=True)
        s3_thread.join()
        print(f"IMDSv2_TOKEN_REQUESTS {metadata.token_requests} TOKEN_FAILURES {metadata.token_failures} "
              f"ROLE_METADATA_REQUESTS {metadata.requests} "
              f"CREDENTIAL_REFRESHES {metadata.credential_requests}", flush=True)
    finally:
        if publisher is not None:
            publisher.close()
        s3.shutdown()
        metadata.shutdown()
        s3_thread.join()
        metadata_thread.join()
        s3.server_close()
        metadata.server_close()


if __name__ == "__main__":
    main()
