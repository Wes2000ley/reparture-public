#!/usr/bin/env python3
"""Prepare and explicitly approve a native Reparture recovery generation."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import stat
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

from donors import DonorError
from repart import (
    LOCAL_IMAGE_LIMIT, PROOF_REBOOT_REQUIRED, capture, digest, durable_file, json_bytes, load_plan, require,
    local_image_device, mounted, partition_nodes, resolved_members,
)
from recovery_artifacts import copy_verified_native_base, verified_generation


RECIPE_HASH_SIZE = 64
PREPARATION_FILE = "PREPARATION.json"
INCOMPLETE_FILE = ".INCOMPLETE"
DEFAULT_PREPARED_ROOT = Path("/var/lib/repart/prepared")
SYSTEMD_EFI_STUB = Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
SYSTEMD_UKIFY = Path("/usr/lib/systemd/ukify")
CHUNK_SIZE = 1024 * 1024
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
LOCAL_SOURCE_RECORD = ".reparture-local-source.json"
LOCAL_SOURCE_PENDING = ".reparture-local-source.pending"
LOCAL_SOURCE_PARTIAL = ".reparture-partial"
EFI_STATE_BYTES = 32 * 1024


class PreparationError(Exception):
    pass


def file_sha256(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(CHUNK_SIZE), b""):
            checksum.update(block)
    return checksum.hexdigest()


def recipe_identity(path):
    path = Path(path).expanduser().resolve(strict=True)
    if not path.is_file():
        raise PreparationError(f"recipe is not a regular file: {path}")
    return path, file_sha256(path)


def require_root_linux():
    if os.geteuid() != 0 or platform.machine() != "x86_64":
        raise PreparationError("run preparation and apply as root on an x86-64 Linux host")


def require_production_context():
    if any(argument.startswith("repart.maintenance=")
           for argument in Path("/proc/cmdline").read_text().split()):
        raise PreparationError("prepare and apply must run on production, not inside maintenance")


def launcher_path():
    candidates = (
        Path(__file__).resolve().parent / "packaging" / "reparture",
        Path("/usr/bin/reparture"),
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(str(candidate), os.X_OK):
            return candidate.resolve()
    raise PreparationError("the Reparture command launcher is unavailable")


def run_command(launcher, arguments, label):
    print(f"reparture: {label}", flush=True)
    try:
        subprocess.run([str(launcher), *[str(argument) for argument in arguments]],
                       check=True, env={**os.environ, "PATH": SYSTEM_PATH, "LC_ALL": "C"})
    except subprocess.CalledProcessError as exc:
        raise PreparationError(f"{label} failed with exit status {exc.returncode}")
    except OSError as exc:
        raise PreparationError(f"could not run {label}: {exc}")


def run_runtime_module(module, arguments, label, *, reboot_status=None):
    script = Path(__file__).resolve().parent / module
    if not script.is_file():
        raise PreparationError(f"the packaged {module} runtime is unavailable")
    print(f"reparture: {label}", file=sys.stderr, flush=True)
    try:
        subprocess.run([sys.executable, str(script), *[str(argument) for argument in arguments]],
                       check=True, env={**os.environ, "PATH": SYSTEM_PATH, "LC_ALL": "C"})
    except subprocess.CalledProcessError as exc:
        if exc.returncode == reboot_status:
            return exc.returncode
        raise PreparationError(f"{label} failed with exit status {exc.returncode}")
    except OSError as exc:
        raise PreparationError(f"could not run {label}: {exc}")
    return 0


def option_path(value, name):
    if value is None:
        return None
    path = Path(value).expanduser().resolve(strict=True)
    if not path.is_file():
        raise PreparationError(f"{name} must name a regular file")
    return path


def option_directory(value, name):
    if value is None:
        return None
    path = Path(value).expanduser()
    if path.is_symlink():
        raise PreparationError(f"{name} must name a real directory, not a symlink")
    try:
        path = path.resolve(strict=True)
    except OSError as exc:
        raise PreparationError(f"{name} directory is unavailable: {exc}") from exc
    if not path.is_dir():
        raise PreparationError(f"{name} must name a directory")
    return path


def require_pair(first, second, first_name, second_name):
    if bool(first) != bool(second):
        raise PreparationError(f"provide both {first_name} and {second_name}")


def validate_build_options(arguments):
    pairs = (
        (arguments.kernel_sign_key, arguments.kernel_sign_cert,
         "--kernel-sign-key", "--kernel-sign-cert"),
        (arguments.selector_sign_key, arguments.selector_sign_cert,
         "--selector-sign-key", "--selector-sign-cert"),
        (arguments.image_sign_key, arguments.image_sign_cert,
         "--image-sign-key", "--image-sign-cert"),
        (arguments.ipxe_efi_key, arguments.ipxe_efi_cert,
         "--ipxe-efi-key", "--ipxe-efi-cert"),
    )
    for first, second, first_name, second_name in pairs:
        require_pair(first, second, first_name, second_name)

    names = (
        ("efi_stub", "--efi-stub"),
        ("kernel_sign_key", "--kernel-sign-key"),
        ("kernel_sign_cert", "--kernel-sign-cert"),
        ("selector_sign_key", "--selector-sign-key"),
        ("selector_sign_cert", "--selector-sign-cert"),
        ("ipxe_source", "--ipxe-source"),
        ("image_ca", "--image-ca"),
        ("image_sign_cert", "--image-sign-cert"),
        ("image_sign_key", "--image-sign-key"),
        ("image_intermediates", "--image-intermediates"),
        ("tls_ca", "--tls-ca"),
        ("tls_intermediates", "--tls-intermediates"),
        ("ipxe_efi_key", "--ipxe-efi-key"),
        ("ipxe_efi_cert", "--ipxe-efi-cert"),
    )
    paths = {name: option_path(getattr(arguments, name), option)
             for name, option in names}
    paths["native_base_dir"] = option_directory(
        getattr(arguments, "native_base_dir", None), "--native-base-dir",
    )
    paths["native_base_image_sha256"] = getattr(arguments, "native_base_image_sha256", None)
    require_pair(paths["native_base_dir"], paths["native_base_image_sha256"],
                "--native-base-dir", "--native-base-image-sha256")
    if paths["native_base_image_sha256"] is not None:
        value = paths["native_base_image_sha256"]
        if (not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)):
            raise PreparationError("--native-base-image-sha256 must be 64 lowercase hexadecimal characters")
    ukify = getattr(arguments, "ukify", None)
    paths["ukify"] = Path(ukify).expanduser() if ukify is not None else None
    return paths


def native_base_requirements(plan):
    """Resolve native userspace and kernel requirements from this target host."""
    from native_image import (discover_kernel, host_requirements, kernel_filesystem_modules,
                              native_distribution, plan_modules)
    from native_payload import required_program_names, required_python_modules

    root = Path("/")
    distribution = native_distribution(root)
    approved = plan.get("production_distribution")
    require(isinstance(approved, dict)
            and distribution.get("id") == approved.get("id")
            and distribution.get("version_id") == approved.get("version_id"),
            "the target distribution changed since the storage plan was approved")
    release = approved.get("running_kernel")
    require(isinstance(release, str) and platform.release() == release,
            "the target stock kernel changed since the storage plan was approved")
    crypto_profile = plan.get("maintenance", {}).get("crypto_policy")
    kernel = discover_kernel(
        root, release, efi=plan["boot"]["mode"] == "uefi", fips=crypto_profile == "fips",
    )
    extra_filesystems, drivers = host_requirements(plan)
    modules = kernel_filesystem_modules(kernel, plan_modules(plan) | extra_filesystems)
    modules.update(name for name, _ in drivers)
    return modules, required_program_names(plan), required_python_modules(plan)


def discover_efi_stub(explicit):
    if explicit is not None:
        return explicit
    if SYSTEMD_EFI_STUB.is_file():
        return SYSTEMD_EFI_STUB
    raise PreparationError(
        f"the native systemd EFI stub is unavailable at {SYSTEMD_EFI_STUB}. "
        "Install the native package that supplies it, such as systemd-boot-efi on Debian "
        "or systemd-boot-unsigned on Amazon Linux 2023, or pass --efi-stub PATH."
    )


def discover_ukify(explicit):
    if explicit is not None:
        candidate = Path(explicit).expanduser()
        if not candidate.is_file() or not os.access(str(candidate), os.X_OK):
            raise PreparationError(f"--ukify must name an executable file: {candidate}")
    else:
        candidate = Path(shutil.which("ukify", path=SYSTEM_PATH) or SYSTEMD_UKIFY)
        if not candidate.is_file() or not os.access(str(candidate), os.X_OK):
            raise PreparationError(
                "the UKI builder 'ukify' is unavailable in the trusted system PATH or at "
                f"{SYSTEMD_UKIFY}; install the distribution package that provides ukify "
                "or pass --ukify PATH"
            )
    return Path(candidate).resolve()


def remote_profile(plan, paths):
    source = plan["recovery"]["source"]
    network_options = ("ipxe_source", "image_ca", "image_sign_cert", "image_sign_key",
                       "image_intermediates", "tls_ca", "tls_intermediates", "ipxe_efi_key",
                       "ipxe_efi_cert")
    configured = any(paths[name] is not None for name in network_options)
    if source != "https":
        if configured:
            raise PreparationError("HTTPS image options apply only when recovery.source is https")
        return
    required = ("ipxe_source", "image_ca", "image_sign_cert", "image_sign_key")
    missing = [name for name in required if paths[name] is None]
    if missing:
        flags = {
            "ipxe_source": "--ipxe-source",
            "image_ca": "--image-ca",
            "image_sign_cert": "--image-sign-cert",
            "image_sign_key": "--image-sign-key",
        }
        raise PreparationError("HTTPS recovery requires " + ", ".join(flags[name] for name in missing))
    if plan["boot"]["mode"] != "uefi" and paths["ipxe_efi_key"] is not None:
        raise PreparationError("--ipxe-efi-key and --ipxe-efi-cert apply only to UEFI recovery")


def validate_plan_signing(plan, paths):
    uefi = plan["boot"]["mode"] == "uefi"
    secure_boot = plan.get("security", {}).get("secure_boot") is True
    signing_names = ("efi_stub", "ukify", "kernel_sign_key", "kernel_sign_cert",
                     "selector_sign_key", "selector_sign_cert")
    if not uefi and any(paths[name] is not None for name in signing_names):
        raise PreparationError("EFI stubs, ukify, and EFI signing options apply only to UEFI plans")
    if not uefi:
        return

    if secure_boot:
        required = ("kernel_sign_key", "kernel_sign_cert", "selector_sign_key", "selector_sign_cert")
        missing = [name for name in required if paths[name] is None]
        if plan["recovery"]["source"] == "https":
            missing.extend(name for name in ("ipxe_efi_key", "ipxe_efi_cert")
                           if paths[name] is None)
        if missing:
            flags = {
                "kernel_sign_key": "--kernel-sign-key",
                "kernel_sign_cert": "--kernel-sign-cert",
                "selector_sign_key": "--selector-sign-key",
                "selector_sign_cert": "--selector-sign-cert",
                "ipxe_efi_key": "--ipxe-efi-key",
                "ipxe_efi_cert": "--ipxe-efi-cert",
            }
            raise PreparationError("Secure Boot requires " + ", ".join(flags[name] for name in missing))

    selector_cert = paths["selector_sign_cert"]
    if selector_cert is not None:
        asset_cert = (paths["ipxe_efi_cert"] if plan["recovery"]["source"] == "https"
                      else paths["kernel_sign_cert"])
        if asset_cert is None or file_sha256(selector_cert) != file_sha256(asset_cert):
            raise PreparationError(
                "the selected EFI asset and selector must use the same signing certificate "
                "because bootstrap install verifies both with one enrolled certificate"
            )


def _create_output(path):
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        raise PreparationError(f"output already exists; refusing to overwrite it: {path}")
    return path


def _write_incomplete(path, stage, reason=""):
    detail = ("Reparture preparation is incomplete. This directory is not approved for install.\n"
              f"Last stage: {stage}\n"
              "After confirming no process is using it, the entire directory can be removed.\n")
    if reason:
        detail += f"Failure: {reason}\n"
    try:
        durable_file(path / INCOMPLETE_FILE, detail.encode("utf-8"))
    except OSError:
        pass


def build_arguments(plan_path, base, staging, activation, plan, paths):
    commands = []
    if paths.get("native_base_dir") is None:
        commands.append(("build the native maintenance base", ["build-native", plan_path, base]))

    bundle = ["make-image", "bundle", base, plan_path, staging]
    if plan["boot"]["mode"] == "uefi":
        bundle.append(discover_efi_stub(paths["efi_stub"]))
        bundle.extend(("--ukify", discover_ukify(paths["ukify"])))
        if paths["kernel_sign_key"] is not None:
            bundle.extend((paths["kernel_sign_key"], paths["kernel_sign_cert"]))
    commands.append(("build the transaction maintenance image", bundle))

    if plan["recovery"]["source"] == "https":
        network = ["build-net", "--source", paths["ipxe_source"], "--plan", plan_path,
                   "--bundle", staging, "--ca", paths["image_ca"],
                   "--sign-cert", paths["image_sign_cert"], "--sign-key", paths["image_sign_key"]]
        if paths["image_intermediates"] is not None:
            network.extend(("--intermediates", paths["image_intermediates"]))
        if paths["tls_ca"] is not None:
            network.extend(("--tls-ca", paths["tls_ca"]))
        if paths["tls_intermediates"] is not None:
            network.extend(("--tls-intermediates", paths["tls_intermediates"]))
        if paths["ipxe_efi_key"] is not None:
            network.extend(("--efi-key", paths["ipxe_efi_key"], "--efi-cert", paths["ipxe_efi_cert"]))
        commands.append(("build the authenticated HTTPS recovery loader", network))

    if plan["boot"]["mode"] == "uefi":
        selector = ["bootstrap", "build-uefi", plan_path, "--images", staging]
        if paths["selector_sign_key"] is not None:
            selector.extend(("--sign-key", paths["selector_sign_key"],
                             "--sign-cert", paths["selector_sign_cert"]))
        commands.append(("build the EFI selector", selector))

    commands.append(("publish the immutable activation generation",
                     ["bootstrap", "publish-activation", plan_path,
                      "--images", staging, "--output", activation]))
    return commands


def remote_files(plan, manifest):
    if plan["recovery"]["source"] != "https":
        return []
    names = (("maintenance.efi", "maintenance.efi.sig")
             if plan["boot"]["mode"] == "uefi"
             else ("vmlinuz", "vmlinuz.sig", "initramfs.img", "initramfs.img.sig"))
    files = manifest.get("files", {})
    missing = [name for name in names if name not in files]
    if missing:
        raise PreparationError("activation is missing HTTPS assets: " + ", ".join(missing))
    return [{"name": name, "bytes": files[name]["bytes"], "sha256": files[name]["sha256"]}
            for name in names]


def _prepared_record(output, recipe_hash, plan_path, activation, paths):
    plan = load_plan(plan_path)
    manifest_path = activation / "activation.json"
    manifest = json.loads(manifest_path.read_bytes())
    activation_hash = file_sha256(manifest_path)
    if manifest.get("plan", {}).get("sha256") != digest(json_bytes(plan)):
        raise PreparationError("published activation belongs to a different plan")
    base_image = manifest.get("base_image")
    base_manifest_sha256 = (base_image.get("manifest_sha256")
                            if isinstance(base_image, dict) else None)
    if (not isinstance(base_manifest_sha256, str) or len(base_manifest_sha256) != 64
            or any(char not in "0123456789abcdef" for char in base_manifest_sha256)):
        raise PreparationError("published activation has no valid native base manifest digest")
    if (paths["native_base_image_sha256"] is not None
            and base_manifest_sha256 != paths["native_base_image_sha256"]):
        raise PreparationError("published activation differs from the independently approved native base")
    receipt = {
        "version": 1,
        "recipe_sha256": recipe_hash,
        "transaction": plan["transaction"],
        "plan_sha256": file_sha256(plan_path),
        "activation_sha256": activation_hash,
        "native_base_image_sha256": base_manifest_sha256,
        "state": "ready",
        "remote_assets": remote_files(plan, manifest),
    }
    if plan["recovery"]["source"] == "https":
        ca = paths["tls_ca"] or paths["image_ca"]
        receipt["https_root_ca_sha256"] = file_sha256(ca)
        receipt["https_root_ca_path"] = str(ca)
        if paths["tls_intermediates"] is not None:
            receipt["https_intermediates_sha256"] = file_sha256(paths["tls_intermediates"])
            receipt["https_intermediates_path"] = str(paths["tls_intermediates"])
    if paths["selector_sign_cert"] is not None:
        receipt["selector_cert_sha256"] = file_sha256(paths["selector_sign_cert"])
        receipt["selector_cert_path"] = str(paths["selector_sign_cert"])
    durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
    return receipt, plan


def _print_remote_assets(plan, receipt, activation):
    if not receipt["remote_assets"]:
        return
    base = plan["recovery"]["url"].rstrip("/")
    print("reparture: publish these exact HTTPS recovery assets before approval:")
    for item in receipt["remote_assets"]:
        print(f"  {base}/{item['name']}  {item['bytes']} bytes  SHA-256 {item['sha256']}")
        print(f"    local source: {activation / item['name']}")


def _print_approval_command(recipe, output, plan, receipt):
    command = ["reparture", "apply", shlex.quote(str(recipe)), "--prepared-dir",
               shlex.quote(str(output)),
               "--approve", receipt["activation_sha256"]]
    if receipt.get("selector_cert_path"):
        command.extend(("--selector-sign-cert", shlex.quote(receipt["selector_cert_path"])))
    if receipt.get("https_root_ca_path"):
        command.extend(("--tls-ca", shlex.quote(receipt["https_root_ca_path"])))
    if receipt.get("https_intermediates_path"):
        command.extend(("--tls-intermediates", shlex.quote(receipt["https_intermediates_path"])))
    print("next: " + " ".join(command))
    if receipt.get("selector_cert_sha256"):
        print("the enrolled selector certificate is public; private signing keys are not retained")
    if receipt["remote_assets"]:
        _print_remote_assets(plan, receipt, output / "activation")


def prepare(recipe, output, options):
    require_root_linux()
    require_production_context()
    recipe, recipe_hash = recipe_identity(recipe)
    paths = validate_build_options(options)
    output = _create_output(output)
    stage = "initializing"
    _write_incomplete(output, stage)
    work = output / ".build"
    plan_path = output / "plan.json"
    base = work / "base"
    staging = work / "staging"
    activation = output / "activation"

    try:
        work.mkdir(mode=0o700)
        stage = "compiling plan"
        _write_incomplete(output, stage)
        launcher = launcher_path()
        run_command(launcher, ["plan", recipe, plan_path], "compile the approved storage layout")
        plan = load_plan(plan_path)
        stage = "verifying the compiled plan identity"
        _write_incomplete(output, stage)
        run_command(launcher, ["bootstrap", "classify-plan", plan_path],
                    "verify the compiled plan identity")
        if plan["boot"]["mode"] not in {"bios", "uefi"}:
            raise PreparationError("compiled plan has an unsupported boot mode")
        remote_profile(plan, paths)
        validate_plan_signing(plan, paths)
        if paths["native_base_dir"] is not None:
            stage = "verifying and copying the supplied native base"
            _write_incomplete(output, stage)
            modules, programs, python_modules = native_base_requirements(plan)
            try:
                copy_verified_native_base(
                    paths["native_base_dir"], base, plan,
                    paths["native_base_image_sha256"],
                    required_modules=modules,
                    required_programs=programs,
                    required_python_modules=python_modules,
                )
            except (OSError, ValueError) as exc:
                raise PreparationError(f"supplied native base was refused: {exc}") from exc
        stage = "building recovery artifacts"
        for label, command in build_arguments(plan_path, base, staging, activation, plan, paths):
            stage = label
            _write_incomplete(output, stage)
            run_command(launcher, command, label)

        stage = "recording prepared generation"
        receipt, plan = _prepared_record(output, recipe_hash, plan_path, activation, paths)
        shutil.rmtree(work)
        incomplete = output / INCOMPLETE_FILE
        incomplete.unlink()
        parent_fd = os.open(str(output), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        print(f"reparture: prepared transaction {plan['transaction']}")
        print(f"plan: {plan_path}")
        print(f"activation: {activation}")
        print(f"approval SHA-256: {receipt['activation_sha256']}")
        _print_approval_command(recipe, output, plan, receipt)
        return output, receipt, plan
    except (OSError, ValueError, KeyError, PreparationError, subprocess.CalledProcessError) as exc:
        _write_incomplete(output, stage, str(exc))
        raise


def prepared_directory(recipe_hash, requested):
    if requested is not None:
        return Path(os.path.abspath(os.path.expanduser(str(requested))))
    return DEFAULT_PREPARED_ROOT / recipe_hash


def load_prepared(output, recipe_hash):
    output = Path(output)
    if not output.is_dir() or output.is_symlink():
        raise PreparationError(f"prepared transaction directory is unavailable: {output}")
    incomplete = output / INCOMPLETE_FILE
    if incomplete.exists():
        details = incomplete.read_text(encoding="utf-8", errors="replace").strip()
        raise PreparationError(f"{output} contains an incomplete preparation. {details}")
    receipt_path = output / PREPARATION_FILE
    if not receipt_path.is_file():
        raise PreparationError(f"prepared transaction receipt is unavailable: {receipt_path}")
    receipt = json.loads(receipt_path.read_bytes())
    if (receipt.get("version") != 1 or receipt.get("recipe_sha256") != recipe_hash
            or len(recipe_hash) != RECIPE_HASH_SIZE
            or any(char not in "0123456789abcdef" for char in recipe_hash)):
        raise PreparationError(
            "prepared transaction was created from different recipe bytes; choose a new --prepared-dir"
        )
    plan_path = output / "plan.json"
    activation = output / "activation"
    if not plan_path.is_file() or file_sha256(plan_path) != receipt.get("plan_sha256"):
        raise PreparationError("prepared plan is missing or changed")
    plan = load_plan(plan_path)
    manifest_path = activation / "activation.json"
    if not manifest_path.is_file() or file_sha256(manifest_path) != receipt.get("activation_sha256"):
        raise PreparationError("prepared activation manifest is missing or changed")
    manifest = json.loads(manifest_path.read_bytes())
    if manifest.get("plan", {}).get("sha256") != digest(json_bytes(plan)):
        raise PreparationError("prepared activation no longer matches its plan")
    return output, receipt, plan, plan_path, activation


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def verify_remote_assets(plan, receipt, activation, tls_ca, tls_intermediates):
    if not receipt["remote_assets"]:
        return
    ca_path = tls_ca
    if ca_path is None:
        raise PreparationError("provide the approved HTTPS trust anchor again with --tls-ca or --image-ca")
    if file_sha256(ca_path) != receipt.get("https_root_ca_sha256"):
        raise PreparationError("HTTPS trust anchor differs from the approved preparation")
    context = ssl.create_default_context(cafile=str(ca_path))
    expected_intermediates = receipt.get("https_intermediates_sha256")
    if expected_intermediates:
        if tls_intermediates is None:
            raise PreparationError("provide the approved HTTPS intermediate bundle again with --tls-intermediates")
        if file_sha256(tls_intermediates) != expected_intermediates:
            raise PreparationError("HTTPS intermediate certificates differ from the approved preparation")
        context.load_verify_locations(cafile=str(tls_intermediates))
    opener = urllib.request.build_opener(
        NoRedirectHandler(), urllib.request.HTTPSHandler(context=context)
    )
    base = plan["recovery"]["url"].rstrip("/")
    failures = []
    for item in receipt["remote_assets"]:
        url = f"{base}/{item['name']}"
        checksum = hashlib.sha256()
        total = 0
        try:
            with opener.open(url, timeout=20) as response:
                if response.status != 200:
                    raise PreparationError(f"HTTP status {response.status}")
                while True:
                    block = response.read(min(CHUNK_SIZE, item["bytes"] + 1 - total))
                    if not block:
                        break
                    total += len(block)
                    if total > item["bytes"]:
                        break
                    checksum.update(block)
        except (OSError, urllib.error.URLError, urllib.error.HTTPError,
                ssl.SSLError, PreparationError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            failures.append(f"{url}: {exc}")
            continue
        if total != item["bytes"] or checksum.hexdigest() != item["sha256"]:
            failures.append(
                f"{url}: expected {item['bytes']} bytes with SHA-256 {item['sha256']}"
            )
    if failures:
        listing = "\n".join(f"  {item}" for item in failures)
        raise PreparationError(
            "HTTPS recovery assets are unavailable or do not match the approved generation. "
            "The transaction remains unarmed. Publish each exact local file at its listed URL, "
            "then retry.\n"
            + listing
            + "\nLocal source files:\n"
            + "\n".join(f"  {activation / item['name']}  {item['bytes']} bytes  SHA-256 {item['sha256']}"
                         for item in receipt["remote_assets"])
        )
    print("reparture: all published HTTPS recovery assets match the approved generation")


def local_source_names(plan):
    return ("maintenance.efi",) if plan["boot"]["mode"] == "uefi" else ("vmlinuz", "initramfs.img")


def _local_source_device(plan):
    handoff = plan["boot"].get("handoff", {})
    partition = handoff.get("image_partition")
    members = resolved_members(plan)
    handoff_disk = members[0][1] if partition is not None else None
    device = local_image_device(plan["recovery"]["uuid"], members, handoff_disk=handoff_disk)
    if partition is not None:
        member = handoff.get("image_member", 0)
        if type(member) is not int or not 0 <= member < len(members):
            raise PreparationError("the approved local recovery image member is invalid")
        node = partition_nodes(members[member][1]).get(partition)
        if node is None or node.resolve() != device.resolve():
            raise PreparationError("the mounted local recovery image differs from the approved handoff partition")
    return device


def _device_major_minor(device):
    metadata = Path(device).stat()
    if not stat.S_ISBLK(metadata.st_mode):
        raise PreparationError(f"the approved local image source is not a block device: {device}")
    return f"{os.major(metadata.st_rdev)}:{os.minor(metadata.st_rdev)}"


def _verify_local_mount(device, root):
    expected = _device_major_minor(device)
    actual = capture("findmnt", "-n", "-o", "MAJ:MIN", "--target", root)
    filesystem = capture("findmnt", "-n", "-o", "FSTYPE", "--target", root)
    options = set(capture("findmnt", "-n", "-o", "OPTIONS", "--target", root).split(","))
    if actual != expected or filesystem != "vfat":
        raise PreparationError("the approved local recovery UUID is not mounted from its planned FAT device")
    if "ro" in options or "rw" not in options:
        raise PreparationError(
            f"local recovery FAT is mounted read-only at {root}; remount that approved volume read-write and retry"
        )


@contextlib.contextmanager
def local_source_directory(plan):
    device = _local_source_device(plan)
    mountpoint = capture("lsblk", "-dn", "-o", "MOUNTPOINT", device)
    with contextlib.ExitStack() as mounts:
        if mountpoint:
            if "\n" in mountpoint:
                raise PreparationError("the local recovery FAT has multiple mountpoints; leave one mounted and retry")
            root = Path(mountpoint).resolve(strict=True)
        else:
            root = mounts.enter_context(mounted(device, "vfat", "rw,nodev,nosuid,noexec"))
            root = Path(root).resolve(strict=True)
        _verify_local_mount(device, root)
        yield root / "repart" / plan["transaction"]


def _sync_directory(path):
    descriptor = os.open(os.fspath(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _matches_file_bytes(path, expected):
    try:
        descriptor = os.open(os.fspath(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_size != len(expected)):
            return False
        offset = 0
        while offset < len(expected):
            block = source.read(min(CHUNK_SIZE, len(expected) - offset))
            if not block or block != expected[offset:offset + len(block)]:
                return False
            offset += len(block)
        return source.read(1) == b""


def _matches_file_sha256(path, expected_bytes, expected_sha256):
    try:
        descriptor = os.open(os.fspath(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_size != expected_bytes):
            return False
        checksum = hashlib.sha256()
        for block in iter(lambda: source.read(CHUNK_SIZE), b""):
            checksum.update(block)
        return source.read(1) == b"" and checksum.hexdigest() == expected_sha256


def _local_directory_names(directory, allowed):
    names = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in allowed:
                raise PreparationError(
                    f"local recovery directory contains an unrelated file; preserved: {entry.name}"
                )
            names.add(entry.name)
    return names


def _real_directory(path, *, create=False):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        if not create:
            return False
        path.mkdir(mode=0o755)
        _sync_directory(path.parent)
        return True
    if not stat.S_ISDIR(metadata.st_mode):
        raise PreparationError(f"local recovery path is occupied by a non-directory: {path}")
    return True


def _local_asset_records(plan, private_images):
    manifest_path = private_images / "activation.json"
    manifest = json.loads(manifest_path.read_bytes())
    records = manifest.get("files")
    if not isinstance(records, dict):
        raise PreparationError("verified activation has no boot-artifact inventory")
    assets = {}
    for name in local_source_names(plan):
        record = records.get(name)
        source = private_images / name
        if (not isinstance(record, dict) or set(record) != {"bytes", "sha256"}
                or type(record.get("bytes")) is not int or record["bytes"] < 0
                or not isinstance(record.get("sha256"), str)):
            raise PreparationError(f"verified activation is missing an approved local boot artifact: {name}")
        if not _matches_file_sha256(source, record["bytes"], record["sha256"]):
            raise PreparationError(f"private verified activation artifact changed: {name}")
        assets[name] = dict(record)
    total = sum(record["bytes"] for record in assets.values())
    if total > LOCAL_IMAGE_LIMIT:
        raise PreparationError(
            f"approved local recovery boot assets need {total} bytes, exceeding the {LOCAL_IMAGE_LIMIT}-byte FAT budget"
        )
    return assets


def _local_source_receipt(plan, approval, assets):
    return {
        "version": 1,
        "transaction": plan["transaction"],
        "plan_sha256": digest(json_bytes(plan)),
        "activation_sha256": approval,
        "files": assets,
    }


def _write_local_receipt(directory, expected):
    marker = directory / LOCAL_SOURCE_RECORD
    pending = directory / LOCAL_SOURCE_PENDING
    content = json_bytes(expected) + b"\n"
    if marker.is_symlink() or pending.is_symlink():
        raise PreparationError("local recovery publication receipt is a symlink; preserve the FAT volume for review")
    if marker.exists():
        if not _matches_file_bytes(marker, content):
            raise PreparationError("local recovery path belongs to a different activation generation")
        if pending.exists():
            if not _matches_file_bytes(pending, content):
                raise PreparationError("an incomplete local recovery receipt is unexpected; preserve it for review")
            pending.unlink()
            _sync_directory(directory)
        return
    if pending.exists():
        if not _matches_file_bytes(pending, content):
            raise PreparationError("an incomplete local recovery receipt is unexpected; preserve it for review")
    else:
        descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as receipt:
            receipt.write(content)
            receipt.flush()
            os.fsync(receipt.fileno())
    os.replace(pending, marker)
    _sync_directory(directory)


def _local_source_capacity(plan, private_images, root, assets, missing_bytes):
    required = missing_bytes
    if plan["boot"]["mode"] == "uefi" and plan["recovery"]["uuid"] == plan["boot"].get("uuid"):
        for component in (root / "EFI", root / "EFI" / "repart"):
            if component.exists() or component.is_symlink():
                if not stat.S_ISDIR(component.lstat().st_mode):
                    raise PreparationError(f"active ESP recovery path is occupied by a non-directory: {component}")
        firmware = root / "EFI" / "repart"
        selector = firmware / "repart.efi"
        selector_source = private_images / "selector.efi"
        if not selector_source.is_file():
            raise PreparationError("verified UEFI activation has no selector loader")
        selector_record = file_sha256(selector_source)
        if selector.exists() or selector.is_symlink():
            metadata = selector.lstat()
            if not stat.S_ISREG(metadata.st_mode) or file_sha256(selector) != selector_record:
                raise PreparationError(
                    f"active ESP selector path is occupied by different bytes: {selector}; preserve it and inspect the existing transaction"
                )
        else:
            required += selector_source.stat().st_size
        required += EFI_STATE_BYTES
    available = shutil.disk_usage(root).free
    if required > available:
        suffix = ", selector, and EFI state" if required > missing_bytes else ""
        raise PreparationError(
            f"approved FAT recovery source at {root} needs {required} additional bytes for the boot assets{suffix}, "
            f"but only {available} are available"
        )


def _copy_local_asset(source, destination, partial, record):
    if destination.exists() or destination.is_symlink():
        metadata = destination.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_size != record["bytes"]
                or file_sha256(destination) != record["sha256"]):
            raise PreparationError(
                f"local recovery file is occupied by different bytes and will not be overwritten: {destination}"
            )
        return

    if partial.is_symlink():
        raise PreparationError(f"local recovery partial path is a symlink: {partial}")
    if partial.exists():
        metadata = partial.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise PreparationError(f"local recovery partial path is not a standalone file: {partial}")
        if metadata.st_size == record["bytes"] and file_sha256(partial) == record["sha256"]:
            os.replace(partial, destination)
            _sync_directory(destination.parent)
            return
        partial.unlink()
        _sync_directory(partial.parent)

    checksum = hashlib.sha256()
    total = 0
    with source.open("rb") as source_file, partial.open("xb") as target_file:
        while True:
            block = source_file.read(CHUNK_SIZE)
            if not block:
                break
            target_file.write(block)
            checksum.update(block)
            total += len(block)
        target_file.flush()
        os.fsync(target_file.fileno())
    if total != record["bytes"] or checksum.hexdigest() != record["sha256"]:
        raise PreparationError(f"local recovery copy failed manifest verification: {source.name}")
    os.replace(partial, destination)
    _sync_directory(destination.parent)


def _reconcile_local_partials(directory, assets):
    for name, record in assets.items():
        destination = directory / name
        partial = directory / f".{name}{LOCAL_SOURCE_PARTIAL}"
        if partial.is_symlink():
            raise PreparationError(f"local recovery partial path is a symlink: {partial}")
        if not partial.exists():
            continue
        metadata = partial.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise PreparationError(f"local recovery partial path is not a standalone file: {partial}")
        if destination.exists() or destination.is_symlink():
            metadata = destination.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or metadata.st_size != record["bytes"]
                    or file_sha256(destination) != record["sha256"]):
                raise PreparationError(
                    f"local recovery file is occupied by different bytes and will not be overwritten: {destination}"
                )
            partial.unlink()
            _sync_directory(directory)
        elif (metadata.st_size == record["bytes"]
              and file_sha256(partial) == record["sha256"]):
            os.replace(partial, destination)
            _sync_directory(directory)
        else:
            partial.unlink()
            _sync_directory(directory)


def publish_local_source(plan, private_images, directory, approval):
    assets = _local_asset_records(plan, private_images)
    root = directory.parent.parent
    repart_directory = root / "repart"
    _real_directory(repart_directory, create=True)
    _real_directory(directory, create=True)

    expected_receipt = _local_source_receipt(plan, approval, assets)
    existing_names = set(os.listdir(directory))
    allowed_names = set(assets) | {LOCAL_SOURCE_RECORD, LOCAL_SOURCE_PENDING}
    partial_names = {f".{name}{LOCAL_SOURCE_PARTIAL}" for name in assets}
    if existing_names - allowed_names - partial_names:
        unexpected = sorted(existing_names - allowed_names - partial_names)
        raise PreparationError(
            "local recovery transaction directory contains unknown files; preserve them and inspect: "
            + ", ".join(unexpected)
        )

    marker = directory / LOCAL_SOURCE_RECORD
    if marker.exists() or marker.is_symlink():
        _write_local_receipt(directory, expected_receipt)
    else:
        if existing_names & partial_names:
            raise PreparationError("unowned partial local recovery files exist; preserve the FAT directory for review")
        for name, record in assets.items():
            path = directory / name
            if path.exists() or path.is_symlink():
                metadata = path.lstat()
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                        or metadata.st_size != record["bytes"]
                        or file_sha256(path) != record["sha256"]):
                    raise PreparationError(
                        f"unowned local recovery path contains different bytes; will not adopt or overwrite {path}"
                    )
        _write_local_receipt(directory, expected_receipt)

    _reconcile_local_partials(directory, assets)
    missing_bytes = 0
    for name, record in assets.items():
        path = directory / name
        if path.exists() or path.is_symlink():
            metadata = path.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or metadata.st_size != record["bytes"]
                    or file_sha256(path) != record["sha256"]):
                raise PreparationError(
                    f"local recovery file is occupied by different bytes and will not be overwritten: {path}"
                )
        else:
            missing_bytes += record["bytes"]
    _local_source_capacity(plan, private_images, root, assets, missing_bytes)

    for name, record in assets.items():
        _copy_local_asset(private_images / name, directory / name,
                          directory / f".{name}{LOCAL_SOURCE_PARTIAL}", record)
    _sync_directory(directory)
    print(f"reparture: published local recovery assets at {directory}")


def install_prepared(output, receipt, plan, plan_path, activation, approval, *, reboot,
                     selector_cert=None, tls_ca=None, tls_intermediates=None):
    expected = receipt["activation_sha256"]
    if approval != expected:
        raise PreparationError(
            f"approval does not match this activation generation; expected SHA-256 {expected}"
        )
    state = receipt.get("state", "ready")
    if state in {"installed", "reboot_requested"}:
        if state == "reboot_requested":
            print(f"reparture: a maintenance reboot was previously requested for {plan['transaction']}")
        else:
            print(f"reparture: transaction {plan['transaction']} is already installed")
        if reboot:
            phase = transaction_phase(plan_path)
            if phase in {"scheduled", "backed-up"}:
                request_reboot(output, receipt)
            else:
                print(f"reparture: transaction phase is {phase}; no additional reboot was requested")
        return
    if state not in {"ready", "installing", "install_failed"}:
        raise PreparationError(
            f"transaction state {state!r} cannot be installed; select a new --prepared-dir for another run"
        )

    expected_certificate = receipt.get("selector_cert_sha256")
    if expected_certificate and selector_cert is None:
        raise PreparationError("provide the approved Secure Boot certificate with --selector-sign-cert")
    if expected_certificate and file_sha256(selector_cert) != expected_certificate:
        raise PreparationError("Secure Boot certificate differs from the approved preparation")
    if selector_cert is not None and not expected_certificate:
        raise PreparationError("this activation was prepared without --selector-sign-cert")

    if receipt.get("remote_assets"):
        verify_remote_assets(plan, receipt, activation, tls_ca, tls_intermediates)
    elif tls_ca is not None or tls_intermediates is not None:
        raise PreparationError("HTTPS trust options were not part of this prepared activation")

    install_arguments = ["bootstrap", "install", plan_path, "--images", activation,
                         "--approve", expected]
    if selector_cert is not None:
        install_arguments.extend(("--sign-cert", selector_cert))

    def install(local_source=None, *, reboot_after_mount=True):
        if local_source is not None:
            install_arguments.extend(("--local-source-images", local_source))
        receipt["state"] = "installing"
        durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
        try:
            run_command(launcher_path(), install_arguments, "install the explicitly approved recovery path")
        except PreparationError as exc:
            receipt["state"] = "install_failed"
            receipt["last_error"] = str(exc)
            durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
            raise
        receipt.pop("last_error", None)
        receipt["state"] = "installed"
        durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
        print(f"reparture: transaction {plan['transaction']} is installed and awaiting reboot")
        if reboot and reboot_after_mount:
            request_reboot(output, receipt)

    if plan["recovery"]["source"] == "local":
        with local_source_directory(plan) as local_source:
            with verified_generation(activation, plan, expected) as private_images:
                publish_local_source(plan, private_images, local_source, expected)
            install(local_source, reboot_after_mount=False)
        if reboot:
            request_reboot(output, receipt)
    else:
        install()


def request_reboot(output, receipt):
    receipt["state"] = "reboot_requested"
    durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
    print("reparture: requesting the planned reboot into maintenance", flush=True)
    try:
        subprocess.run(["systemctl", "reboot"], check=True,
                       env={**os.environ, "PATH": SYSTEM_PATH, "LC_ALL": "C"})
    except subprocess.CalledProcessError as exc:
        receipt["state"] = "installed"
        durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
        raise PreparationError(f"systemctl reboot failed with exit status {exc.returncode}")
    except OSError as exc:
        receipt["state"] = "installed"
        durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
        raise PreparationError(f"could not request the maintenance reboot: {exc}")


def transaction_phase(plan_path):
    script = Path(__file__).resolve().parent / "repart.py"
    try:
        result = subprocess.run(
            [sys.executable, str(script), "status", str(plan_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "PATH": SYSTEM_PATH, "LC_ALL": "C"},
        )
        record = json.loads(result.stdout)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise PreparationError(f"cannot verify the transaction phase before retrying a reboot: {exc}")
    if not isinstance(record, dict):
        raise PreparationError("transaction status is not a JSON object; refusing another reboot")
    phase = record.get("phase")
    if phase not in {"scheduled", "backed-up", "rebuilding", "restored", "candidate", "complete", "aborted"}:
        raise PreparationError("transaction status returned an unknown phase; refusing another reboot")
    return phase


def apply(arguments):
    require_root_linux()
    require_production_context()
    recipe, recipe_hash = recipe_identity(arguments.recipe)
    if arguments.reboot and not arguments.approve:
        raise PreparationError("--reboot requires --approve with the exact activation SHA-256")
    if arguments.approve is not None and (
            len(arguments.approve) != RECIPE_HASH_SIZE
            or any(char not in "0123456789abcdef" for char in arguments.approve)):
        raise PreparationError("--approve must be the lowercase SHA-256 printed for the activation generation")

    output = prepared_directory(recipe_hash, arguments.prepared_dir)
    if output.exists() and (getattr(arguments, "native_base_dir", None) is not None
                            or getattr(arguments, "native_base_image_sha256", None) is not None):
        raise PreparationError(
            "native base options apply only when preparing a new generation; choose a new --prepared-dir"
        )
    if not output.exists():
        if arguments.approve:
            raise PreparationError(
                f"no prepared transaction exists at {output}; run apply without --approve first"
            )
        output, receipt, plan = prepare(recipe, output, arguments)
        return

    output, receipt, plan, plan_path, activation = load_prepared(output, recipe_hash)
    if arguments.approve is None:
        state = receipt.get("state", "ready")
        if state == "installed":
            print(f"reparture: transaction {plan['transaction']} is installed")
        elif state == "reboot_requested":
            print(f"reparture: reboot into maintenance was requested for {plan['transaction']}")
        elif state == "cleaned":
            raise PreparationError(
                f"transaction {plan['transaction']} was cleaned; choose a new --prepared-dir for another run"
            )
        else:
            print(f"reparture: prepared transaction {plan['transaction']} is awaiting explicit approval")
        print(f"approval SHA-256: {receipt['activation_sha256']}")
        print(f"plan: {plan_path}")
        print(f"activation: {activation}")
        _print_approval_command(recipe, output, plan, receipt)
        return
    selector_cert = option_path(arguments.selector_sign_cert, "--selector-sign-cert")
    if selector_cert is None and receipt.get("selector_cert_path"):
        selector_cert = option_path(receipt["selector_cert_path"], "saved selector certificate")
    tls_ca = option_path(arguments.tls_ca or arguments.image_ca, "--tls-ca or --image-ca")
    if tls_ca is None and receipt.get("https_root_ca_path"):
        tls_ca = option_path(receipt["https_root_ca_path"], "saved HTTPS trust anchor")
    tls_intermediates = option_path(arguments.tls_intermediates, "--tls-intermediates")
    if tls_intermediates is None and receipt.get("https_intermediates_path"):
        tls_intermediates = option_path(receipt["https_intermediates_path"], "saved HTTPS intermediate bundle")
    install_prepared(output, receipt, plan, plan_path, activation, arguments.approve,
                     reboot=arguments.reboot, selector_cert=selector_cert,
                     tls_ca=tls_ca, tls_intermediates=tls_intermediates)


def maintenance_plan(plan_path=Path("/etc/repart/plan.json"), cmdline_path=Path("/proc/cmdline")):
    path = Path(plan_path)
    if not path.is_file():
        return None
    plan = load_plan(path)
    expected = f"repart.maintenance={digest(json_bytes(plan))}"
    if expected in Path(cmdline_path).read_text().split():
        return path
    return None


def active_prepared_plans(action):
    if not DEFAULT_PREPARED_ROOT.is_dir():
        return []
    active_states = {"installing", "install_failed", "installed", "reboot_requested"}
    plans = []
    cleaned = []
    for output in sorted(DEFAULT_PREPARED_ROOT.iterdir()):
        if output.is_symlink() or not output.is_dir():
            continue
        receipt_path = output / PREPARATION_FILE
        if not receipt_path.is_file():
            continue
        try:
            receipt = json.loads(receipt_path.read_bytes())
        except (OSError, ValueError) as exc:
            raise PreparationError(
                f"cannot read transaction state {receipt_path}; select a plan path explicitly ({exc})"
            )
        state = receipt.get("state")
        if state not in active_states and not (action == "status" and state == "cleaned"):
            continue
        recipe_hash = receipt.get("recipe_sha256")
        if not isinstance(recipe_hash, str) or len(recipe_hash) != RECIPE_HASH_SIZE:
            raise PreparationError(f"active transaction state has no valid recipe identity: {receipt_path}")
        _, _, plan, plan_path, _ = load_prepared(output, recipe_hash)
        if receipt.get("transaction") != plan["transaction"]:
            raise PreparationError(f"active transaction identity differs from its plan: {receipt_path}")
        target = plans if state in active_states else cleaned
        target.append((plan_path, receipt))
    return plans or cleaned


def resolve_plan(explicit, action):
    if explicit is not None:
        path = Path(explicit).expanduser().resolve(strict=True)
        load_plan(path)
        return path

    pinned = maintenance_plan()
    if pinned is not None:
        return pinned

    candidates = active_prepared_plans(action)
    if len(candidates) == 1:
        return candidates[0][0]

    verb = {"status": "status", "resume": "resume", "cleanup": "cleanup"}[action]
    if candidates:
        commands = []
        for path, receipt in candidates:
            if action == "cleanup":
                commands.append(f"reparture cleanup {shlex.quote(str(path))} --confirm-healthy")
            else:
                commands.append(f"reparture {verb} {shlex.quote(str(path))}")
        raise PreparationError("more than one installed transaction is available. Select one explicitly:\n  "
                               + "\n  ".join(commands))
    if action == "cleanup":
        example = "reparture cleanup PLAN --confirm-healthy"
    else:
        example = f"reparture {verb} PLAN"
    raise PreparationError(f"no active plan can be selected automatically; run {example}")


def transaction_record(plan_path):
    path = Path(plan_path).resolve()
    output = path.parent
    receipt_path = output / PREPARATION_FILE
    if not receipt_path.is_file():
        return None, None
    try:
        receipt = json.loads(receipt_path.read_bytes())
    except (OSError, ValueError):
        return None, None
    plan = load_plan(path)
    if (receipt.get("transaction") != plan["transaction"]
            or receipt.get("plan_sha256") != file_sha256(path)):
        return None, None
    return output, receipt


def prepared_generation_for_cleanup(plan_path, plan, output, receipt):
    recipe_hash = receipt.get("recipe_sha256")
    if (not isinstance(recipe_hash, str) or len(recipe_hash) != RECIPE_HASH_SIZE
            or any(char not in "0123456789abcdef" for char in recipe_hash)):
        return None, "the prepared receipt has no valid recipe identity; local recovery files were preserved"
    try:
        output, receipt, approved_plan, approved_plan_path, activation = load_prepared(output, recipe_hash)
    except (OSError, ValueError, KeyError, PreparationError) as exc:
        return None, f"the prepared activation cannot be verified ({exc}); local recovery files were preserved"
    if (approved_plan_path.resolve() != Path(plan_path).resolve()
            or digest(json_bytes(approved_plan)) != digest(json_bytes(plan))):
        return None, "the prepared receipt belongs to another plan; local recovery files were preserved"
    return (output, receipt, activation), None


def _local_source_owner_bytes(plan, receipt, activation):
    assets = _local_asset_records(plan, activation)
    owner = _local_source_receipt(plan, receipt["activation_sha256"], assets)
    return assets, json_bytes(owner) + b"\n"


def _cleanup_owned_local_source(plan, output, receipt, activation):
    assets, owner_bytes = _local_source_owner_bytes(plan, receipt, activation)
    owner_sha256 = digest(owner_bytes)
    progress = receipt.get("local_source_cleanup", {})
    if not isinstance(progress, dict):
        raise PreparationError("local recovery cleanup receipt is malformed; preserve the FAT volume")
    state = progress.get("state")
    if state not in {None, "pending", "started"}:
        raise PreparationError("local recovery cleanup receipt has an unknown state; preserve the FAT volume")
    started = state == "started"
    if started and progress.get("owner_sha256") != owner_sha256:
        raise PreparationError("local cleanup intent no longer matches the approved recovery generation")

    with local_source_directory(plan) as directory:
        repart_directory = directory.parent
        repart_exists = _real_directory(repart_directory)
        directory_exists = _real_directory(directory)
        if not repart_exists or not directory_exists:
            if started:
                return owner_sha256
            raise PreparationError(
                f"owned local recovery directory is missing at {directory}; inspect the media before retrying"
            )

        marker = directory / LOCAL_SOURCE_RECORD
        expected_names = set(assets)
        names = _local_directory_names(directory, expected_names | {LOCAL_SOURCE_RECORD})
        if LOCAL_SOURCE_RECORD not in names:
            if started and not names:
                directory.rmdir()
                _sync_directory(repart_directory)
                return owner_sha256
            raise PreparationError(
                f"the local recovery owner marker is missing at {marker}; preserve the directory"
            )
        if not _matches_file_bytes(marker, owner_bytes):
            raise PreparationError(
                f"the local recovery owner marker differs from the approved transaction: {marker}"
            )
        if state != "started" and names != expected_names | {LOCAL_SOURCE_RECORD}:
            raise PreparationError("local recovery generation is incomplete; no files were removed")

        for name in sorted(names & expected_names):
            path = directory / name
            record = assets[name]
            if not _matches_file_sha256(path, record["bytes"], record["sha256"]):
                raise PreparationError(
                    f"local recovery file differs from the approved generation; preserved: {path}"
                )

        if state != "started":
            receipt["local_source_cleanup"] = {"state": "started", "owner_sha256": owner_sha256}
            durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")

        for name in sorted(names & expected_names):
            (directory / name).unlink()
        _sync_directory(directory)
        if _local_directory_names(directory, {LOCAL_SOURCE_RECORD}) != {LOCAL_SOURCE_RECORD}:
            raise PreparationError("local recovery directory changed during cleanup; preserved the owner marker")
        if not _matches_file_bytes(marker, owner_bytes):
            raise PreparationError("local recovery owner marker changed during cleanup; preserved it")
        marker.unlink()
        _sync_directory(directory)
        directory.rmdir()
        _sync_directory(repart_directory)
    return owner_sha256


def _record_local_source_cleanup_pending(output, receipt, reason):
    progress = receipt.get("local_source_cleanup")
    if not isinstance(progress, dict) or progress.get("state") != "started":
        progress = {"state": "pending"}
    progress["last_error"] = reason
    receipt["local_source_cleanup"] = progress
    receipt["state"] = "cleaned"
    durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")


def cleanup_prepared_local_source(plan_path, plan):
    output, receipt = transaction_record(plan_path)
    retry = f"reparture cleanup {shlex.quote(str(plan_path))} --confirm-healthy"
    if plan["recovery"]["source"] != "local":
        return (output, receipt) if output is not None else None
    if output is None:
        print(
            "reparture: boot cleanup completed; no matching preparation receipt exists, "
            f"so local recovery files were preserved. Restore the matching receipt to retry: {retry}"
        )
        return None
    prepared, error = prepared_generation_for_cleanup(plan_path, plan, output, receipt)
    if prepared is None:
        _record_local_source_cleanup_pending(output, receipt, error)
        print(
            f"reparture: boot cleanup completed; local image cleanup skipped: {error}\n"
            f"Repair the preparation receipt or activation, then retry: {retry}"
        )
        return output, receipt
    output, receipt, activation = prepared
    local_cleanup = receipt.get("local_source_cleanup")
    if isinstance(local_cleanup, dict) and local_cleanup.get("state") == "complete":
        if receipt.get("state") != "cleaned":
            receipt["state"] = "cleaned"
            durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
        return output, receipt
    try:
        owner_sha256 = _cleanup_owned_local_source(plan, output, receipt, activation)
    except (DonorError, OSError, ValueError, KeyError, subprocess.CalledProcessError,
            PreparationError) as exc:
        reason = str(exc)
        _record_local_source_cleanup_pending(output, receipt, reason)
        print(
            f"reparture: boot cleanup completed; local image cleanup is pending: {reason}\n"
            f"Reattach or repair the approved FAT source, then retry: {retry}"
        )
        return output, receipt
    receipt["state"] = "cleaned"
    receipt["local_source_cleanup"] = {"state": "complete", "owner_sha256": owner_sha256}
    durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")
    print("reparture: removed the owned local recovery image generation")
    return output, receipt


def lifecycle(arguments):
    require_root_linux()
    path = resolve_plan(arguments.plan, arguments.action)
    if arguments.action == "status":
        command = [path]
        if arguments.human:
            command.append("--human")
        run_runtime_module("repart.py", ["status", *command], "read transaction status")
        return
    if arguments.action == "resume":
        status = run_runtime_module("repart.py", ["resume", path], "resume the maintenance transaction",
                                    reboot_status=PROOF_REBOOT_REQUIRED)
        if status == PROOF_REBOOT_REQUIRED:
            print("reparture: protected EFI proof is scheduled. Reboot into maintenance to continue.",
                  file=sys.stderr, flush=True)
        return status

    run_runtime_module("bootstrap.py", ["cleanup", path, "--confirm-healthy"],
                       "clean up the confirmed healthy production generation")
    plan = load_plan(path)
    prepared = cleanup_prepared_local_source(path, plan)
    if prepared is not None and plan["recovery"]["source"] != "local":
        output, receipt = prepared
        receipt["state"] = "cleaned"
        durable_file(output / PREPARATION_FILE, json_bytes(receipt) + b"\n")


def add_build_options(parser):
    parser.add_argument("--native-base-dir", type=Path,
                        help="use a prebuilt native base from a trusted compatible builder")
    parser.add_argument("--native-base-image-sha256", metavar="SHA256",
                        help="independently supplied lowercase SHA-256 of that base's image.json")
    parser.add_argument("--efi-stub", type=Path)
    parser.add_argument("--ukify", type=Path,
                        help="use this executable for the standard systemd UKI build")
    parser.add_argument("--kernel-sign-key", type=Path)
    parser.add_argument("--kernel-sign-cert", type=Path)
    parser.add_argument("--selector-sign-key", type=Path)
    parser.add_argument("--selector-sign-cert", type=Path)
    parser.add_argument("--ipxe-source", type=Path)
    parser.add_argument("--image-ca", type=Path)
    parser.add_argument("--image-sign-cert", type=Path)
    parser.add_argument("--image-sign-key", type=Path)
    parser.add_argument("--image-intermediates", type=Path)
    parser.add_argument("--tls-ca", type=Path)
    parser.add_argument("--tls-intermediates", type=Path)
    parser.add_argument("--ipxe-efi-key", type=Path)
    parser.add_argument("--ipxe-efi-cert", type=Path)


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("prepare", help="build and publish a recovery generation without arming it")
    create.add_argument("recipe", type=Path)
    create.add_argument("output", type=Path)
    add_build_options(create)
    run = commands.add_parser("apply", help="prepare, explicitly approve, and install a recovery generation")
    run.add_argument("recipe", type=Path)
    run.add_argument("--prepared-dir", type=Path,
                     help="new alternate preparation directory for a fresh transaction")
    run.add_argument("--approve", metavar="ACTIVATION_SHA256",
                     help="install only the exact activation whose digest was displayed by the previous run")
    run.add_argument("--reboot", action="store_true",
                     help="request the maintenance reboot after the approved path is installed")
    add_build_options(run)
    status = commands.add_parser("status", help="show the sole active transaction or an explicit plan")
    status.add_argument("plan", nargs="?", type=Path)
    status.add_argument("--human", action="store_true")
    resume = commands.add_parser("resume", help="resume maintenance using its pinned or an explicit plan")
    resume.add_argument("plan", nargs="?", type=Path)
    cleanup = commands.add_parser("cleanup", help="release recovery infrastructure after production health is confirmed")
    cleanup.add_argument("plan", nargs="?", type=Path)
    cleanup.add_argument("--confirm-healthy", action="store_true", required=True)
    return parser


def main(argv=None):
    parser = argument_parser()
    arguments = parser.parse_args(argv)
    try:
        if arguments.action == "prepare":
            prepare(arguments.recipe, arguments.output, arguments)
        elif arguments.action == "apply":
            apply(arguments)
        else:
            return lifecycle(arguments) or 0
        return 0
    except (PreparationError, DonorError, OSError, ValueError, KeyError, subprocess.CalledProcessError,
            json.JSONDecodeError) as exc:
        parser.exit(1, f"reparture: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
