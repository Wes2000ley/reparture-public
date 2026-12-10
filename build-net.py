#!/usr/bin/env python3
"""Build a trusted, NIC-specific iPXE loader for a maintenance transaction."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse

from repart import IPXE_TARGET, MIB, digest, json_bytes, load_plan, require, run
from recovery_artifacts import ensure_unpublished


def openssl_text(*arguments):
    return subprocess.run(["openssl", *map(str, arguments)], check=True, text=True,
                          stdout=subprocess.PIPE).stdout.strip()


def signer_identity(certificate):
    subject = openssl_text("x509", "-in", certificate, "-noout", "-subject", "-nameopt", "RFC2253")
    if subject.startswith("subject="):
        subject = subject[len("subject="):]
    match = re.search(r"(?:^|,)CN=([^,]+)", subject)
    require(match and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", match[1]),
            "the signing certificate needs a simple common name for iPXE signer pinning")
    return match[1]


def certificate_fingerprint(certificate):
    fingerprint = openssl_text("x509", "-in", certificate, "-noout", "-fingerprint", "-sha256")
    return fingerprint.partition("=")[2].replace(":", "").lower()


def verify_root(certificate, description):
    constraints = openssl_text("x509", "-in", certificate, "-noout", "-ext", "basicConstraints")
    require("CA:TRUE" in constraints, f"{description} must be a CA certificate")


def validate_signing(options):
    signer = signer_identity(options.sign_cert)
    signer_fingerprint = certificate_fingerprint(options.sign_cert)
    ca_fingerprint = certificate_fingerprint(options.ca)
    verify_root(options.ca, "image trust anchor")
    signer_key = openssl_text("x509", "-in", options.sign_cert, "-pubkey", "-noout")
    private_key = openssl_text("pkey", "-in", options.sign_key, "-pubout")
    require(signer_key == private_key, "signing key does not match the image-signing certificate")
    command = ["openssl", "verify", "-CAfile", str(options.ca)]
    if options.intermediates:
        command.extend(("-untrusted", str(options.intermediates)))
    result = subprocess.run([*command, "-purpose", "codesign", str(options.sign_cert)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require(result.returncode == 0, f"image signer is not trusted for code signing: {result.stdout.strip()}")
    return signer, signer_fingerprint, ca_fingerprint


def validate_url(value):
    require(value.isascii() and not any(character.isspace() or ord(character) < 0x20
                                        or ord(character) == 0x7f for character in value),
            "image source cannot contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment,
            "image source must use HTTPS without embedded credentials, a query, or a fragment")
    require(re.fullmatch(r"[A-Za-z0-9.-]+", parsed.hostname)
            and not parsed.hostname.startswith(".") and not parsed.hostname.endswith("."),
            "image source needs a DNS hostname or IPv4 address")
    require(parsed.port is None or 1 <= parsed.port <= 65535, "image source has an invalid HTTPS port")
    require(not parsed.path or re.fullmatch(r"/[A-Za-z0-9._~/%-]*", parsed.path),
            "image source path contains characters that cannot be embedded safely")
    require(not any(part in {".", ".."} for part in parsed.path.split("/")),
            "image source path cannot contain dot segments")
    return value.rstrip("/")


def sign_image(source, destination, options, certificate_chain):
    run("openssl", "cms", "-sign", "-binary", "-noattr", "-md", "sha256", "-in", source,
        "-signer", options.sign_cert, "-inkey", options.sign_key, "-certfile", certificate_chain,
        "-outform", "DER", "-out", destination)
    command = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(destination),
               "-content", str(source), "-CAfile", str(options.ca)]
    if options.intermediates:
        command.extend(("-untrusted", str(options.intermediates)))
    result = subprocess.run([*command, "-purpose", "codesign", "-out", os.devnull],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require(result.returncode == 0, f"generated CMS signature failed verification: {result.stdout.strip()}")


def file_record(path):
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while True:
            block = source.read(1024 * 1024)
            if not block:
                break
            hasher.update(block)
            size += len(block)
    return {"bytes": size, "sha256": hasher.hexdigest()}


def source_tree(root):
    entries = []
    paths = sorted(root.rglob("*"), key=lambda path: path.relative_to(root).as_posix())
    for path in paths:
        relative = path.relative_to(root).as_posix()
        metadata = path.lstat()
        mode = stat.S_IMODE(metadata.st_mode)
        if stat.S_ISDIR(metadata.st_mode):
            entries.append({"path": relative, "type": "directory", "mode": mode})
        elif stat.S_ISREG(metadata.st_mode):
            entries.append({"path": relative, "type": "file", "mode": mode, **file_record(path)})
        else:
            raise ValueError(f"iPXE build source contains an unsupported filesystem object: {relative}")
    return entries, digest(json_bytes(entries))


def archive_source(root, destination):
    with destination.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                paths = [root, *sorted(root.rglob("*"), key=lambda path: path.relative_to(root).as_posix())]
                for path in paths:
                    relative = Path("src") if path == root else Path("src") / path.relative_to(root)
                    info = archive.gettarinfo(os.fspath(path), arcname=relative.as_posix())
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    if info.isfile():
                        with path.open("rb") as source:
                            archive.addfile(info, source)
                    else:
                        archive.addfile(info)


def git_source_state(repository):
    environment = os.environ.copy()
    environment.pop("GIT_CONFIG_COUNT", None)
    environment.pop("GIT_CONFIG_PARAMETERS", None)

    def git(*arguments):
        return subprocess.run(["git", "-C", str(repository), *arguments], check=True,
                              stdout=subprocess.PIPE, env=environment).stdout

    commit = git("rev-parse", "HEAD").decode("ascii").strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "could not resolve the pinned iPXE source commit")
    status = git("status", "--porcelain=v1", "-z", "--untracked-files=all")
    source_diff = git("diff", "--binary", "HEAD", "--", "src")
    return {
        "commit": commit,
        "working_tree_status_base64": base64.b64encode(status).decode("ascii"),
        "working_tree_status_sha256": hashlib.sha256(status).hexdigest(),
        "tracked_src_diff_bytes": len(source_diff),
        "tracked_src_diff_sha256": hashlib.sha256(source_diff).hexdigest(),
    }


def tool_versions():
    versions = {}
    for name in ("make", "gcc", "ld", "as", "objcopy", "openssl"):
        result = subprocess.run([name, "--version"], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        versions[name] = result.stdout.splitlines()[0]
    return versions


def script_for(mode, url, plan_hash, signer):
    signer_option = f"--signer {signer}"
    if mode == "uefi":
        steps = [f"imgfetch --name maintenance {url}/maintenance.efi || goto failed",
                 f"imgverify {signer_option} maintenance maintenance.efi.sig || goto failed",
                 f"imgexec maintenance repart.maintenance={plan_hash} "
                 "console=tty0 console=ttyS0,115200 || goto failed"]
    else:
        steps = [f"kernel --name vmlinuz {url}/vmlinuz repart.maintenance={plan_hash} "
                 "console=tty0 console=ttyS0,115200 || goto failed",
                 f"imgverify {signer_option} vmlinuz vmlinuz.sig || goto failed",
                 f"initrd --name repart-initrd {url}/initramfs.img || goto failed",
                 f"imgverify {signer_option} repart-initrd initramfs.img.sig || goto failed",
                 "imgexec vmlinuz || goto failed"]
    failure = ["sleep 15", "reboot"] if mode == "bios" else ["exit 1"]
    return ["#!ipxe", "imgtrust --permanent || goto failed", "dhcp || goto failed",
            *steps, ":failed", "echo repart: authenticated image boot failed", *failure]


def build(options):
    plan = load_plan(options.plan)
    mode = plan.get("boot", {}).get("mode")
    require(mode in {"bios", "uefi"}, "boot mode in plan must be bios or uefi")
    recovery = plan.get("recovery", {})
    driver = options.driver or recovery.get("driver")
    requested_url = options.url or recovery.get("url")
    require(isinstance(driver, str) and IPXE_TARGET.fullmatch(driver),
            "driver must be an iPXE target such as 8086100e, ena, or ipxe")
    require(isinstance(requested_url, str), "the build needs an HTTPS recovery URL")
    url = validate_url(requested_url)
    if recovery:
        require(recovery["source"] == "https" and recovery["driver"] == driver
                and validate_url(recovery["url"]) == url,
                "the requested iPXE build differs from the approved recovery driver or URL")
    require(options.source.joinpath("src/Makefile").is_file(), "source must be the root of an iPXE checkout")
    source_state = git_source_state(options.source)
    source_commit = source_state["commit"]
    require(options.ca.is_file() and options.sign_cert.is_file() and options.sign_key.is_file(),
            "the CA, signing certificate, and private key must be readable files")
    require(not options.intermediates or options.intermediates.is_file(),
            "the intermediate certificate bundle is not readable")
    image_ca = options.ca.resolve(strict=True)
    tls_ca = (options.tls_ca or options.ca).resolve(strict=True)
    tls_intermediates = options.tls_intermediates
    require(tls_ca.is_file() and (not tls_intermediates or tls_intermediates.is_file()),
            "HTTPS trust certificates must be readable files")
    verify_root(tls_ca, "HTTPS trust anchor")
    for path in (image_ca, tls_ca):
        require(not re.search(r"[\s,]", str(path)),
                "trust anchor paths cannot contain spaces or commas")
    require(bool(options.efi_key) == bool(options.efi_cert), "provide both EFI signing key and certificate")
    require(mode == "uefi" or not options.efi_key, "EFI signing applies only to UEFI images")
    ensure_unpublished(options.bundle)
    bundle = options.bundle.resolve(strict=True)
    output = bundle / ("ipxe.efi" if mode == "uefi" else "ipxe.lkrn")
    require(not output.is_symlink(),
            "refusing to replace a symlink in the published bundle")
    signer, signer_fingerprint, ca_fingerprint = validate_signing(options)
    tls_ca_fingerprint = certificate_fingerprint(tls_ca)
    assets = ["maintenance.efi"] if mode == "uefi" else ["vmlinuz", "initramfs.img"]
    for name in assets:
        require((bundle / name).is_file(), f"missing recovery asset {name}")
    require(sum((bundle / name).stat().st_size for name in assets) <= 256 * MIB,
            "network maintenance assets exceed the 256 MiB budget")

    with tempfile.TemporaryDirectory(prefix="repart-ipxe-") as temporary:
        work = Path(temporary)
        certificate_chain = work / "certificate-chain.pem"
        signing_chain = options.ca.read_bytes() + (
            options.intermediates.read_bytes() if options.intermediates else b"")
        certificate_chain.write_bytes(signing_chain)
        certificate_store = work / "certificate-store.pem"
        certificate_store.write_bytes(signing_chain + (
            tls_ca.read_bytes() + (tls_intermediates.read_bytes() if tls_intermediates else b"")
            if tls_ca_fingerprint != ca_fingerprint or tls_intermediates else b""))
        signatures = {}
        for name in assets:
            signed = work / f"{name}.sig"
            sign_image(bundle / name, signed, options, certificate_chain)
            signatures[signed.name] = signed.read_bytes()
        script = "\n".join(script_for(mode, url, digest(json_bytes(plan)), signer)) + "\n"
        source = work / "src"
        shutil.copytree(options.source / "src", source,
                        ignore=shutil.ignore_patterns("bin", "bin-*"))
        require(git_source_state(options.source) == source_state,
                "iPXE source changed while its build snapshot was being made")
        entries, source_tree_sha256 = source_tree(source)
        snapshot = work / "ipxe-source.tar.gz"
        archive_source(source, snapshot)
        require(source_tree(source) == (entries, source_tree_sha256),
                "iPXE source snapshot changed while it was being archived")
        snapshot_record = file_record(snapshot)
        source_provenance = {
            "version": 1,
            **source_state,
            "tree_sha256": source_tree_sha256,
            "entries": entries,
            "snapshot": {"file": snapshot.name, **snapshot_record},
        }
        (work / "ipxe-source.json").write_text(
            json.dumps(source_provenance, indent=2) + "\n", encoding="utf-8"
        )
        (source / "config/local/general.h").write_text(
            "#define DOWNLOAD_PROTO_HTTPS\n#define IMAGE_TRUST_CMD\n#define REBOOT_CMD\n",
            encoding="ascii")
        (source / "config/local/console.h").write_text(
            "#define CONSOLE_SERIAL\n#define CONSOLE_DEBUGCON\n",
            encoding="ascii")
        embedded = source / "repart.ipxe"
        embedded.write_text(script, encoding="ascii")
        script_digest = hashlib.sha256(script.encode("ascii")).hexdigest()
        generated_inputs = {
            name: file_record(source / name)
            for name in ("config/local/general.h", "config/local/console.h", "repart.ipxe")
        }
        generated_inputs["certificate-store.pem"] = file_record(certificate_store)
        platform = "x86_64-efi" if mode == "uefi" else "x86_64-pcbios"
        extension = ".efi" if mode == "uefi" else ".lkrn"
        target = f"bin-{platform}/{driver}{extension}"
        debug_arguments = [f"DEBUG={options.debug}"] if options.debug else []
        if options.debug:
            require(re.fullmatch(r"[a-z0-9_,]+", options.debug),
                    "debug selector must be a comma-separated list of iPXE object names")
        embedded_signatures = [work / name for name in signatures]
        embedded_files = ",".join(map(str, [embedded, *embedded_signatures]))
        trusted_roots = [image_ca]
        if tls_ca_fingerprint != ca_fingerprint:
            trusted_roots.append(tls_ca)
        trust_argument = ",".join(map(str, trusted_roots))
        run("make", "-s", "-j", min(12, os.cpu_count() or 1), "-C", source,
            f"EMBED={embedded_files}", f"TRUST={trust_argument}",
            f"CERT={certificate_store}", f"GITVERSION={source_commit}",
            *debug_arguments, target)
        image = source / target
        require(image.is_file(), f"iPXE build did not produce {target}")
        data = image.read_bytes()
        if mode == "bios":
            data += bytes(-len(data) % 512)
        if options.efi_key:
            signed = work / "ipxe-signed.efi"
            run("sbsign", "--key", options.efi_key, "--cert", options.efi_cert,
                "--output", signed, image)
            run("sbverify", "--cert", options.efi_cert, signed)
            data = signed.read_bytes()

        manifest = {
            "version": 1,
            "plan_sha256": digest(json_bytes(plan)),
            "boot_mode": mode,
            "build_target": target,
            "source_commit": source_commit,
            "source_tree_sha256": source_tree_sha256,
            "source_snapshot_sha256": snapshot_record["sha256"],
            "source_status_sha256": source_state["working_tree_status_sha256"],
            "builder_tools": tool_versions(),
            "https_url": url,
            "embedded_script_sha256": script_digest,
            "generated_inputs": generated_inputs,
            "debug": options.debug,
            "signer_common_name": signer,
            "signer_certificate_sha256": signer_fingerprint,
            "root_certificate_sha256": ca_fingerprint,
            "tls_root_certificate_sha256": tls_ca_fingerprint,
            "embedded_signatures": {
                name: {"bytes": len(signature), "sha256": hashlib.sha256(signature).hexdigest()}
                for name, signature in signatures.items()
            },
            "artifacts": {
                output.name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                **{name: {"bytes": len(signature), "sha256": hashlib.sha256(signature).hexdigest()}
                   for name, signature in signatures.items()},
            },
        }
        (work / output.name).write_bytes(data)
        (work / "ipxe-build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        for name, signature in signatures.items():
            (work / name).write_bytes(signature)

        for name in [output.name, "ipxe-build.json", *signatures,
                     "ipxe-source.json", "ipxe-source.tar.gz"]:
            staged = work / name
            destination = bundle / name
            require(not destination.is_symlink(), f"refusing to replace symlink {destination}")
            temporary_path = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
            shutil.copyfile(staged, temporary_path)
            os.replace(temporary_path, destination)

    print(f"repart: built {target} as {output.name} ({output.stat().st_size} bytes)")
    if mode == "bios":
        from bootstrap import approved_bios_first_stage, build_bios

        if approved_bios_first_stage(plan) is not None:
            build_bios(plan, argparse.Namespace(images=bundle, modules=None))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "plan", "bundle", "ca", "sign-cert", "sign-key"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--driver", help="iPXE target from the plan, such as 8086100e, ena, or ipxe")
    parser.add_argument("--url", help="stable HTTPS base URL from the plan")
    parser.add_argument("--efi-key", type=Path)
    parser.add_argument("--efi-cert", type=Path)
    parser.add_argument("--debug", help="temporary iPXE debug objects for lab diagnostics")
    parser.add_argument("--intermediates", type=Path,
                        help="optional PEM bundle of issuing certificates between signer and root")
    parser.add_argument("--tls-ca", type=Path,
                        help="HTTPS trust root; defaults to the image-signing CA")
    parser.add_argument("--tls-intermediates", type=Path,
                        help="optional PEM bundle of issuing certificates between HTTPS server and TLS root")
    try:
        build(parser.parse_args())
        return 0
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as exc:
        print(f"repart: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
