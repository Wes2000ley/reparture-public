#!/usr/bin/env python3
"""Qualify the installed DEB through a stock Debian 12 reconstruction."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import uuid


FIXTURES = Path(__file__).resolve().parent
LAB = Path(os.getenv("REPART_LAB_DIR") or "/var/lib/reparture-lab").resolve() / "distributions/debian-12"
IMAGE = LAB / "debian-12-generic-amd64.qcow2"
IMAGE_MANIFEST = LAB / "SHA512SUMS"
IMAGE_SHA512 = (
    "d597a8b422a0fa7f7cf1a0477d23be7f7514f32e57ccb8d0c69156e1be4a7e1"
    "712fb64aee6298520d70aa573b801d0cfe3392ab5de39829728760c0cf99ef4ec"
)
IMAGE_MANIFEST_SHA256 = "a5cbddc5a3b0344747a01309aa39749f55f80925328651498f7472ea3b8c4f10"
RELEASE_ARTIFACTS = LAB / "inputs" / "first-release"
ADMISSION_RELEASE_ARTIFACTS = LAB / "inputs" / "admission-release"
DEB_FILENAME = "reparture_0.1.0_amd64.deb"
DEB_VERSION = "0.1.0"
DEB_SHA256 = "944fd2fb6c949ca013128a438088450c4942078a7e0bdbc7ac9debec0d3a0003"
SOURCE_MANIFEST_SHA256 = "5d3b5a754d433c0f6a40d120d2a5cf537104a4bbea76493b3e90aa2472893245"
ADMISSION_DEB_SHA256 = "6ef81de29924cf83cfb7df4332c0569db1612374b9e8d694b905714c7f42e5d4"
ADMISSION_SOURCE_MANIFEST_SHA256 = "c3fbc99706322790c4cfa919fd99f926b933520d7b8008a0d1f5387b0ee9b539"
UKIFY = LAB / "inputs" / "ukify"
UKIFY_SHA256 = "55d5671b42065a5a8faa2e21bf77d9c67737ced0b80ccae23291dbb941dfbd30"
UKIFY_SOURCE_REVISION = "systemd-v255.22"
SYSTEM_SERIAL = "repart-system"
HOME_SERIAL = "repart-home"
HOME_UUID = "71cf9979-2b98-41d0-8d46-5b6ea21b8025"
HOME_PARTUUID = "4e6d1187-0a9a-47dd-b342-582c38fa226a"
MEDIA_ESP_UUID = "7E10-22AA"
DONOR_UUID = "2e604258-138c-4b43-9f2d-98f7d7ffe233"
STAGING_ALLOCATED_LIMIT = 96 * 1024 * 1024
SSH_USER = "debian"


def load_shared_guest_helpers():
    path = FIXTURES / "ubuntu-reconstruction.py"
    spec = importlib.util.spec_from_file_location("ubuntu_guest_helpers", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the shared UEFI guest helpers from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GUEST_HELPERS = load_shared_guest_helpers()


def run(*arguments, **keywords):
    keywords.setdefault("stdout", subprocess.DEVNULL)
    return subprocess.run([str(argument) for argument in arguments], check=True, **keywords)


def file_sha256(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def file_sha512(path):
    value = hashlib.sha512()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def debian_package_metadata(package):
    output = run("dpkg-deb", "--field", package, "Package", "Version", "Architecture",
                 stdout=subprocess.PIPE, text=True).stdout.splitlines()
    metadata = {}
    for line in output:
        name, separator, value = line.partition(": ")
        if not separator or name in metadata:
            raise ValueError(f"the DEB control metadata is malformed: {output}")
        metadata[name] = value
    if tuple(metadata) != ("Package", "Version", "Architecture"):
        raise ValueError(f"the DEB control metadata has unexpected fields: {output}")
    return tuple(metadata.get(name) for name in ("Package", "Version", "Architecture"))


def verify_release_package():
    package = RELEASE_ARTIFACTS / DEB_FILENAME
    source_manifest = RELEASE_ARTIFACTS / "SOURCE-MANIFEST.sha256"
    if not package.is_file() or not source_manifest.is_file() or not UKIFY.is_file():
        raise FileNotFoundError(f"Supply the pinned DEB and source manifest at {RELEASE_ARTIFACTS} and ukify at {UKIFY}")
    if file_sha256(package) != DEB_SHA256:
        raise ValueError("the pinned first-release DEB checksum changed")
    if file_sha256(source_manifest) != SOURCE_MANIFEST_SHA256:
        raise ValueError("the pinned first-release source manifest checksum changed")
    if file_sha256(UKIFY) != UKIFY_SHA256:
        raise ValueError("the pinned systemd 255.22 ukify checksum changed")
    metadata = debian_package_metadata(package)
    if metadata != ("reparture", DEB_VERSION, "amd64"):
        raise ValueError(f"the pinned DEB metadata is unexpected: {metadata}")
    return package, source_manifest, UKIFY


def verify_admission_release_package():
    package = ADMISSION_RELEASE_ARTIFACTS / DEB_FILENAME
    source_manifest = ADMISSION_RELEASE_ARTIFACTS / "SOURCE-MANIFEST.sha256"
    if not package.is_file() or not source_manifest.is_file() or not UKIFY.is_file():
        raise FileNotFoundError(f"Supply the pinned DEB and source manifest at {ADMISSION_RELEASE_ARTIFACTS} and ukify at {UKIFY}")
    if file_sha256(package) != ADMISSION_DEB_SHA256:
        raise ValueError("the pinned integrated DEB checksum changed")
    if file_sha256(source_manifest) != ADMISSION_SOURCE_MANIFEST_SHA256:
        raise ValueError("the pinned integrated source manifest checksum changed")
    if file_sha256(UKIFY) != UKIFY_SHA256:
        raise ValueError("the pinned systemd 255.22 ukify checksum changed")
    metadata = debian_package_metadata(package)
    if metadata != ("reparture", DEB_VERSION, "amd64"):
        raise ValueError(f"the pinned integrated DEB metadata is unexpected: {metadata}")
    return package, source_manifest, UKIFY


def verify_official_image():
    if not IMAGE.is_file() or not IMAGE_MANIFEST.is_file():
        raise FileNotFoundError("the pinned Debian Bookworm cloud image and checksum manifest are required")
    if file_sha256(IMAGE_MANIFEST) != IMAGE_MANIFEST_SHA256:
        raise ValueError("the pinned official Debian Cloud SHA512SUMS manifest changed")
    if file_sha512(IMAGE) != IMAGE_SHA512:
        raise ValueError("the Debian Bookworm image differs from its pinned official SHA-512")
    run("sha512sum", "--ignore-missing", "--check", IMAGE_MANIFEST, cwd=LAB)
    info = json.loads(run("qemu-img", "info", "--output=json", IMAGE,
                          stdout=subprocess.PIPE, text=True).stdout)
    if (info.get("format") != "qcow2" or info.get("virtual-size") != 3 * 1024 ** 3
            or info.get("dirty-flag") is not False):
        raise ValueError("the pinned Debian image is not the qualified clean 3 GiB QCOW2")
    run("qemu-img", "check", IMAGE)
    return {
        "path": str(IMAGE), "sha512": IMAGE_SHA512,
        "sha256": file_sha256(IMAGE),
        "sha512sums_sha256": IMAGE_MANIFEST_SHA256,
        "verification": "pinned HTTPS Debian Cloud SHA512SUMS manifest",
    }


def recipe_text():
    return f"""\
version: 1
target: /dev/disk/by-id/virtio-{SYSTEM_SERIAL}
partitions: []
additional_disks:
  - target: /dev/disk/by-id/virtio-{HOME_SERIAL}
    partitions:
      - number: 1
        start: 4 MiB
        size: 1280 MiB
        filesystem: ext4
        mountpoint: /home
boot:
  mode: uefi
  esp: 15
recovery:
  source: local
  uuid: {MEDIA_ESP_UUID}
donor:
  type: usb
  uuid: {DONOR_UUID}
production:
  units:
    - repart-debian-writer.service
    - repart-debian-writer.timer
    - repart-debian-profile.service
maintenance:
  on_failure: hold
  console: true
  archive_compression: zstd
"""


def create_case(case_path):
    lab = LAB.resolve(strict=True)
    case = Path(case_path).resolve(strict=False)
    if not case.is_relative_to(lab):
        raise ValueError(f"the Debian case must be inside {lab}")
    if case.exists() or case.is_symlink():
        raise FileExistsError(f"refusing to reuse an existing Debian case: {case}")
    image = verify_official_image()
    package, source_manifest, ukify = verify_release_package()
    case.mkdir(mode=0o700, parents=True)
    identity = case / "identity"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity)
    (case / "machine-uuid").write_text(str(uuid.uuid4()) + "\n", encoding="ascii")
    (case / "OVMF_VARS.fd").write_bytes(
        Path("/usr/share/edk2/ovmf/OVMF_VARS.fd").read_bytes(),
    )
    system_disk = case / "system.qcow2"
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", IMAGE, system_disk)
    GUEST_HELPERS.create_home_disk(case / "home.raw")
    GUEST_HELPERS.make_seed(case, identity)
    GUEST_HELPERS.create_media(case)
    recipe = case / "recipe.yaml"
    recipe.write_text(recipe_text(), encoding="utf-8")
    (case / "source-image.json").write_text(json.dumps(image, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
    artifacts_dir = case / "release-artifacts"
    artifacts_dir.mkdir(mode=0o700)
    local_package = artifacts_dir / DEB_FILENAME
    local_source_manifest = artifacts_dir / "SOURCE-MANIFEST.sha256"
    local_ukify = artifacts_dir / "ukify-v255.22"
    shutil.copyfile(package, local_package)
    shutil.copyfile(source_manifest, local_source_manifest)
    shutil.copyfile(ukify, local_ukify)
    return {
        "case": case, "identity": identity, "image": IMAGE, "system_disk": system_disk,
        "recipe": recipe, "deb": local_package, "source_manifest": local_source_manifest,
        "ukify": local_ukify,
    }


def write_stage_record(artifacts, state):
    case = artifacts["case"]
    files = {}
    sparse = {"system.qcow2", "home.raw", "usb.raw"}
    for path in sorted(case.rglob("*")):
        if path.name == "stage.json" or not path.is_file() or path.is_symlink():
            continue
        info = path.stat()
        entry = {"bytes": info.st_size, "allocated_bytes": info.st_blocks * 512}
        if path.name not in sparse:
            entry["sha256"] = file_sha256(path)
        files[path.relative_to(case).as_posix()] = entry
    allocated = sum(item["allocated_bytes"] for item in files.values())
    if state == "staged" and allocated > STAGING_ALLOCATED_LIMIT:
        raise RuntimeError(
            f"the staged Debian case allocated {allocated} bytes, above the "
            f"{STAGING_ALLOCATED_LIMIT}-byte cap"
        )
    record = {
        "version": 1,
        "state": state,
        "source_image_sha512": IMAGE_SHA512,
        "image_manifest_sha256": IMAGE_MANIFEST_SHA256,
        "recipe_sha256": file_sha256(artifacts["recipe"]),
        "deb_sha256": file_sha256(artifacts["deb"]),
        "package_source_manifest_sha256": file_sha256(artifacts["source_manifest"]),
        "ukify_sha256": file_sha256(artifacts["ukify"]),
        "files": files,
        "apparent_bytes": sum(item["bytes"] for item in files.values()),
        "allocated_bytes": allocated,
    }
    (case / "stage.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
    return record


def case_release_artifacts(case):
    artifacts = {
        "deb": case / "release-artifacts" / DEB_FILENAME,
        "source_manifest": case / "release-artifacts" / "SOURCE-MANIFEST.sha256",
        "ukify": case / "release-artifacts" / "ukify-v255.22",
    }
    expected = {
        "deb": DEB_SHA256,
        "source_manifest": SOURCE_MANIFEST_SHA256,
        "ukify": UKIFY_SHA256,
    }
    for name, path in artifacts.items():
        if not path.is_file() or file_sha256(path) != expected[name]:
            raise ValueError(f"the Debian case {name} differs from its approved identity")
    return artifacts


def verify_case_storage(case):
    GUEST_HELPERS.verify_media(case)
    home_table = json.loads(run("sfdisk", "--json", case / "home.raw",
                                stdout=subprocess.PIPE, text=True).stdout)["partitiontable"]
    partitions = home_table.get("partitions", [])
    if (len(partitions) != 1 or int(partitions[0].get("start", -1)) != 2048
            or int(partitions[0].get("size", -1)) != 2097152
            or str(partitions[0].get("uuid", "")).lower() != HOME_PARTUUID.lower()):
        raise ValueError("the Debian /home source disk changed")
    run("qemu-img", "check", case / "system.qcow2")
    chain = json.loads(run("qemu-img", "info", "--backing-chain", "--output=json",
                           case / "system.qcow2", stdout=subprocess.PIPE, text=True).stdout)
    if (not isinstance(chain, list) or not chain
            or Path(chain[-1]["filename"]).resolve() != IMAGE.resolve()
            or any(not Path(item["filename"]).resolve().is_relative_to(LAB.resolve()) for item in chain)):
        raise ValueError("the Debian QCOW2 overlay is not backed by the pinned official image")
    if subprocess.run(["fuser", "-s", str(case / "system.qcow2")], check=False).returncode == 0:
        raise RuntimeError("another process still has the Debian overlay open")


def verify_cancelled_case_receipts(case, stage):
    result_path = case / "cleanup-cancellation-result.json"
    before_path = case / "cleanup-state-before-03.json"
    after_path = case / "cleanup-state-after-03.json"
    replay_path = case / "cleanup-state-replay-04.json"
    for path in (result_path, before_path, after_path, replay_path, case / "plan.json",
                 case / "activation.sha256"):
        if not path.is_file():
            raise FileNotFoundError(f"the cleaned Debian case is missing {path.name}")

    result = json.loads(result_path.read_text(encoding="utf-8"))
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))
    replay = json.loads(replay_path.read_text(encoding="utf-8"))
    plan_bytes = (case / "plan.json").read_bytes()
    plan = json.loads(plan_bytes)
    transaction = result.get("transaction")
    if (result.get("result") != "unactivated UEFI install cancelled via private cleanup runtime; cleanup replay passed"
            or re.fullmatch(r"[a-f0-9]{32}", str(transaction)) is None
            or plan.get("transaction") != transaction
            or file_sha256(case / "plan.json") != result.get("plan_file_sha256")
            or stage.get("recipe_sha256") != file_sha256(case / "recipe.yaml")
            or result.get("package") != {
                "architecture": "amd64", "deb_sha256": DEB_SHA256,
                "source_manifest_sha256": SOURCE_MANIFEST_SHA256, "version": DEB_VERSION,
            }
            or result.get("activation_sha256") != (case / "activation.sha256").read_text(
                encoding="ascii").strip()):
        raise ValueError("the prior Debian run is not bound to the pinned first-release transaction")

    cleanup = after.get("cleanup_receipt")
    previous = before.get("efi", {})
    current = after.get("efi", {})
    entry = cleanup.get("efi_entry") if isinstance(cleanup, dict) else None
    if (before.get("transaction") != transaction or after.get("transaction") != transaction
            or replay.get("transaction") != transaction
            or cleanup is None or cleanup.get("status") != "complete"
            or cleanup.get("phase") != "aborted" or cleanup.get("unactivated") is not True
            or cleanup.get("services_cleaned") is not True
            or after.get("preparation_receipt", {}).get("state") != "cleaned"
            or after.get("preparation_receipt", {}).get("transaction") != transaction
            or after.get("admitted_marker_exists") is not False
            or after.get("all_claims") != [] or after.get("transaction_systemd_paths") != []
            or current.get("transaction_entries") != []
            or previous.get("transaction_entries") != [entry]
            or previous.get("boot_current") != current.get("boot_current")
            or previous.get("boot_current") == entry
            or previous.get("boot_next") is not None or current.get("boot_next") is not None
            or previous.get("boot_order") != current.get("boot_order")
            or not isinstance(previous.get("entry_load_option_sha256"), dict)
            or not isinstance(current.get("entry_load_option_sha256"), dict)):
        raise ValueError("the Debian cancellation receipt does not prove a completed unactivated cleanup")

    original_entries = dict(previous["entry_load_option_sha256"])
    original_entries.pop(entry, None)
    if (not original_entries or current["entry_load_option_sha256"] != original_entries
            or before.get("gpt") != after.get("gpt")
            or before.get("stable_production_files") != after.get("stable_production_files")
            or before.get("mounts") != after.get("mounts")
            or before.get("default_target") != after.get("default_target")):
        raise ValueError("the Debian cancellation changed approved disk, boot, or production state")

    original_esp = {name: digest for name, digest in before.get("esp", {}).get("files", {}).items()
                    if not name.startswith("EFI/repart/")}
    restored_esp = after.get("esp", {}).get("files", {})
    if (not original_esp or restored_esp != original_esp
            or any(name.startswith("EFI/repart/") for name in restored_esp)):
        raise ValueError("the Debian cancellation did not restore the original ESP contents")

    home = after.get("mounts", {}).get("/home", "")
    units = after.get("units", {})
    if (after.get("apparmor_enabled") != "Y"
            or after.get("confined_profile") != "repart-debian-worker (enforce)"
            or HOME_UUID not in home or not all(option in home for option in ("nosuid", "nodev", "noexec"))
            or any(units.get(name, {}).get("ActiveState") != "active"
                   for name in ("apparmor.service", "repart-debian-profile.service",
                                "repart-debian-writer.timer"))):
        raise ValueError("the Debian cancellation did not preserve its AppArmor and restricted /home workload")

    comparable_after = {key: value for key, value in after.items() if key != "captured_at_utc"}
    comparable_replay = {key: value for key, value in replay.items() if key != "captured_at_utc"}
    if comparable_after != comparable_replay:
        raise ValueError("the repeated Debian cleanup did not produce the same durable state")
    return result, transaction


def select_cleaned_case_attempt(case, release, previous_transaction):
    stage_path = case / "stage.json"
    cancellation_path = case / "cleanup-cancellation-result.json"
    existing_runs = sorted(case.glob("admission-run*.json"))
    result_files = tuple(case.glob("admission-result*.json"))
    if result_files:
        raise ValueError("an integrated Debian result already exists; preserve it and inspect the case")
    if not existing_runs:
        return {
            "run_id": "01", "run_path": case / "admission-run.json", "retry_of_sha256": None,
            "retry_interrupted_run": False,
        }

    numbered = []
    for path in existing_runs:
        if path.name == "admission-run.json":
            numbered.append((1, path))
            continue
        match = re.fullmatch(r"admission-run-([0-9]{2})\.json", path.name)
        if match is None:
            raise ValueError("the Debian case has an unsupported integrated-attempt receipt")
        numbered.append((int(match[1]), path))
    numbered.sort(key=lambda item: item[0])
    numbers = [number for number, _path in numbered]
    if numbers != list(range(1, len(numbers) + 1)) or len(numbers) > 2:
        raise ValueError("the Debian case has an incomplete or unsupported attempt history")

    prior_number, prior_path = numbered[-1]
    prior = json.loads(prior_path.read_text(encoding="utf-8"))
    if (prior.get("version") != 1 or prior.get("state") != "interrupted"
            or prior.get("release") != release
            or prior.get("cancelled_transaction") != previous_transaction
            or prior.get("attempt", f"{prior_number:02}") != f"{prior_number:02}"
            or prior.get("original_stage_sha256") != file_sha256(stage_path)
            or prior.get("original_cancellation_sha256") != file_sha256(cancellation_path)):
        raise ValueError("the interrupted Debian attempt does not match the cancelled case and pinned release")

    prior_prefix = "admission-" if prior_number == 1 else f"admission-{prior_number:02}-"
    serial_name = "admission-01.serial.log" if prior_number == 1 else f"admission-{prior_number:02}.serial.log"
    serial_path = case / serial_name
    if not serial_path.is_file():
        raise FileNotFoundError("the interrupted Debian attempt is missing its QEMU serial evidence")
    serial = serial_path.read_text(encoding="utf-8", errors="replace")
    if ("Powering off." not in serial
            or "reparture: published local recovery assets" in serial
            or "repart: maintenance kernel" in serial):
        raise ValueError("the prior Debian attempt reached a recovery handoff and cannot be replayed automatically")
    if any((case / f"{prior_prefix}{name}").exists() for name in (
            "plan.json", "prepared-receipt.json", "activation-manifest.json",
            "activation.sha256", "install-activation.log", "transaction-status.json")):
        raise ValueError("the prior Debian attempt created a transaction plan; inspect it before resuming")
    if prior_number == 1:
        run_id = "02"
        if (case / "admission-02-package-receipt.txt").exists():
            raise ValueError("the Debian attempt 02 package receipt exists without its run receipt")
        if any(case.glob(f"admission-{run_id}-*")) or any(case.glob(f"admission-{run_id}.*")):
            raise ValueError(f"the Debian attempt {run_id} output path is already in use")
        return {
            "run_id": run_id, "run_path": case / "admission-run-02.json",
            "retry_of_sha256": file_sha256(prior_path), "retry_interrupted_run": True,
            "continue_after_package": False,
        }

    package_receipt_path = case / "admission-02-package-receipt.txt"
    if not package_receipt_path.is_file():
        raise ValueError("the interrupted Debian attempt has no verified integrated package receipt")
    receipt_lines = package_receipt_path.read_text(encoding="utf-8", errors="replace").splitlines()
    required = (
        f"DEB_PACKAGE={release['deb_filename']}",
        f"DEB_SHA256={release['deb_sha256']}",
        f"SOURCE_MANIFEST_SHA256={release['source_manifest_sha256']}",
        f"UKIFY_SHA256={release['ukify_sha256']}",
        "EFI_BOOT_ENTRIES_UNCHANGED=yes", "EFI_ESP_FILES_UNCHANGED=yes",
    )
    if any(line not in receipt_lines for line in required):
        raise ValueError("the interrupted Debian attempt did not verify the installed release and EFI state")
    verified_efi = {}
    for name, first, second in (
            ("boot_entries", "EFI_BOOT_ENTRIES_BEFORE_SHA256", "EFI_BOOT_ENTRIES_AFTER_SHA256"),
            ("esp_files", "EFI_ESP_FILES_BEFORE_SHA256", "EFI_ESP_FILES_AFTER_SHA256")):
        first_values = [line.split("=", 1)[1] for line in receipt_lines if line.startswith(first + "=")]
        second_values = [line.split("=", 1)[1] for line in receipt_lines if line.startswith(second + "=")]
        if len(first_values) != 1 or first_values != second_values:
            raise ValueError("the interrupted Debian package receipt has inconsistent EFI hashes")
        verified_efi[name] = second_values[0]
    continuation_prefix = "admission-02-continuation-"
    if (any(case.glob(continuation_prefix + "*"))
            or (case / "admission-02-continuation.serial.log").exists()):
        raise ValueError("the Debian package continuation output path is already in use")
    return {
        "run_id": "02", "run_path": prior_path,
        "retry_of_sha256": None, "retry_interrupted_run": False,
        "continue_after_package": True,
        "continuation_of_sha256": file_sha256(prior_path),
        "verified_efi": verified_efi,
    }


def load_cleaned_case(case_path):
    case = Path(case_path)
    if case.is_symlink():
        raise ValueError("refusing to resume a symlinked Debian case")
    case = case.resolve(strict=True)
    if not case.is_relative_to(LAB.resolve(strict=True)) or not case.is_dir():
        raise ValueError(f"the cleaned Debian case must be inside {LAB}")
    if any((case / name).exists() for name in (
            ".admission-release-artifacts.pending",
            "result.json", "qemu-command.json")):
        raise ValueError("the Debian case already contains a terminal result or incomplete artifact stage")

    original_stage_path = case / "stage.json"
    stage = json.loads(original_stage_path.read_text(encoding="utf-8"))
    if stage.get("version") != 1 or stage.get("state") != "running":
        raise ValueError("the Debian case is not the stopped first-release case awaiting integrated qualification")
    image = verify_official_image()
    recipe = case / "recipe.yaml"
    if (stage.get("source_image_sha512") != image["sha512"]
            or stage.get("recipe_sha256") != file_sha256(recipe)
            or stage.get("deb_sha256") != DEB_SHA256
            or stage.get("package_source_manifest_sha256") != SOURCE_MANIFEST_SHA256
            or stage.get("ukify_sha256") != UKIFY_SHA256):
        raise ValueError("the Debian case stage does not match the original pinned package and recipe")
    case_release_artifacts(case)
    result, previous_transaction = verify_cancelled_case_receipts(case, stage)
    if (not (case / "package-receipt.txt").is_file()
            or not (case / "workload-setup.log").is_file()
            or not (case / "source-guest-profile.log").is_file()):
        raise FileNotFoundError("the first-release Debian package and production-workload receipts are incomplete")
    verify_case_storage(case)

    package, source_manifest, ukify = verify_admission_release_package()
    release = {
        "version": DEB_VERSION, "deb_filename": DEB_FILENAME,
        "deb_sha256": ADMISSION_DEB_SHA256,
        "source_manifest_sha256": ADMISSION_SOURCE_MANIFEST_SHA256,
        "ukify_sha256": UKIFY_SHA256, "ukify_source_revision": UKIFY_SOURCE_REVISION,
    }
    stage_record = {
        "version": 1, "state": "ready", "release": release,
        "source_image_sha512": IMAGE_SHA512,
        "original_stage_sha256": file_sha256(original_stage_path),
        "original_cancellation_sha256": file_sha256(case / "cleanup-cancellation-result.json"),
        "cancelled_transaction": previous_transaction,
        "package_source": str(package), "source_manifest_source": str(source_manifest),
    }
    temporary = case / ".admission-release-artifacts.pending"
    release_dir = case / "admission-release-artifacts"
    admission_stage_path = case / "admission-release-stage.json"
    if admission_stage_path.is_symlink() or release_dir.is_symlink():
        raise ValueError("refusing symlinked integrated-release artifacts")
    if admission_stage_path.exists() != release_dir.exists():
        raise ValueError("the integrated Debian artifact stage is incomplete")
    if admission_stage_path.exists():
        recorded_stage = json.loads(admission_stage_path.read_text(encoding="utf-8"))
        if recorded_stage != stage_record:
            raise ValueError("the staged integrated Debian release does not match its original receipts")
        staged_artifacts = {
            "deb": release_dir / DEB_FILENAME,
            "source_manifest": release_dir / "SOURCE-MANIFEST.sha256",
            "ukify": release_dir / "ukify-v255.22",
        }
    else:
        temporary.mkdir(mode=0o700)
        try:
            shutil.copyfile(package, temporary / DEB_FILENAME)
            shutil.copyfile(source_manifest, temporary / "SOURCE-MANIFEST.sha256")
            shutil.copyfile(ukify, temporary / "ukify-v255.22")
            temporary.rename(release_dir)
            staged_artifacts = {
                "deb": release_dir / DEB_FILENAME,
                "source_manifest": release_dir / "SOURCE-MANIFEST.sha256",
                "ukify": release_dir / "ukify-v255.22",
            }
            with admission_stage_path.open("x", encoding="utf-8") as stream:
                json.dump(stage_record, stream, indent=2, sort_keys=True)
                stream.write("\n")
        except BaseException:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
    expected = {
        "deb": release["deb_sha256"],
        "source_manifest": release["source_manifest_sha256"],
        "ukify": release["ukify_sha256"],
    }
    if set(path.name for path in release_dir.iterdir()) != {
            DEB_FILENAME, "SOURCE-MANIFEST.sha256", "ukify-v255.22"}:
        raise ValueError("the staged integrated Debian release contains unexpected files")
    for name, path in staged_artifacts.items():
        if not path.is_file() or path.is_symlink() or file_sha256(path) != expected[name]:
            raise ValueError(f"the staged integrated Debian {name} failed its checksum")
    attempt = select_cleaned_case_attempt(case, release, previous_transaction)
    return {
        "case": case, "identity": case / "identity", "image": IMAGE,
        "system_disk": case / "system.qcow2", "recipe": recipe,
        "deb": release_dir / DEB_FILENAME,
        "source_manifest": release_dir / "SOURCE-MANIFEST.sha256",
        "ukify": release_dir / "ukify-v255.22", "release": release,
        "previous_transaction": previous_transaction, "cancellation": result,
        **attempt,
    }


def load_staged_case(case_path):
    case = Path(case_path)
    if case.is_symlink():
        raise ValueError("refusing to resume a symlinked Debian case")
    case = case.resolve(strict=True)
    if not case.is_relative_to(LAB.resolve(strict=True)) or not case.is_dir():
        raise ValueError(f"the staged Debian case must be inside {LAB}")
    receipt = json.loads((case / "stage.json").read_text(encoding="utf-8"))
    if receipt.get("version") != 1 or receipt.get("state") != "staged":
        raise ValueError("the Debian stage receipt is not ready to run")
    image = verify_official_image()
    if receipt.get("source_image_sha512") != image["sha512"]:
        raise ValueError("the staged Debian case uses a different official image")
    actual = {path.relative_to(case).as_posix(): path for path in case.rglob("*")
              if path.is_file() and not path.is_symlink() and path.name != "stage.json"}
    if set(actual) != set(receipt.get("files", {})):
        raise ValueError("the staged Debian case files differ from their receipt")
    sparse = {"system.qcow2", "home.raw", "usb.raw"}
    for relative, path in actual.items():
        expected = receipt["files"][relative]
        info = path.stat()
        if (info.st_size != expected.get("bytes")
                or info.st_blocks * 512 != expected.get("allocated_bytes")
                or (path.name not in sparse and file_sha256(path) != expected.get("sha256"))):
            raise ValueError(f"staged Debian artifact changed: {relative}")
    if receipt.get("recipe_sha256") != file_sha256(case / "recipe.yaml"):
        raise ValueError("the staged Debian recipe changed")
    artifacts = case_release_artifacts(case)
    if (receipt.get("deb_sha256") != DEB_SHA256
            or receipt.get("package_source_manifest_sha256") != SOURCE_MANIFEST_SHA256
            or receipt.get("ukify_sha256") != UKIFY_SHA256):
        raise ValueError("the staged Debian release receipt has unexpected artifact identities")
    verify_case_storage(case)
    if any((case / name).exists() for name in ("result.json", "qemu-command.json")):
        raise ValueError("the Debian case already launched; preserve its evidence and make a fresh case")
    return {
        "case": case, "identity": case / "identity", "image": IMAGE,
        "system_disk": case / "system.qcow2", "recipe": case / "recipe.yaml",
        **artifacts,
    }


def load_preparation_retry_case(case_path):
    case = Path(case_path)
    if case.is_symlink():
        raise ValueError("refusing to resume a symlinked Debian case")
    case = case.resolve(strict=True)
    if not case.is_relative_to(LAB.resolve(strict=True)) or not case.is_dir():
        raise ValueError(f"the Debian retry case must be inside {LAB}")
    receipt = json.loads((case / "stage.json").read_text(encoding="utf-8"))
    if receipt.get("version") != 1 or receipt.get("state") != "running":
        raise ValueError("the Debian case is not a running case awaiting safe preparation retry")
    image = verify_official_image()
    if receipt.get("source_image_sha512") != image["sha512"]:
        raise ValueError("the Debian retry case uses a different official image")
    recipe = case / "recipe.yaml"
    if receipt.get("recipe_sha256") != file_sha256(recipe):
        raise ValueError("the Debian retry recipe changed")
    artifacts = case_release_artifacts(case)
    if (receipt.get("deb_sha256") != DEB_SHA256
            or receipt.get("package_source_manifest_sha256") != SOURCE_MANIFEST_SHA256
            or receipt.get("ukify_sha256") != UKIFY_SHA256):
        raise ValueError("the Debian retry receipt has unexpected release artifact identities")
    for name in ("package-install.log", "package-receipt.txt", "workload-setup.log",
                 "source-guest-profile.log", "apply-prepare.log"):
        if not (case / name).is_file():
            raise FileNotFoundError(f"the Debian preparation retry is missing {name}")
    package_output = (case / "package-receipt.txt").read_text(encoding="utf-8")
    expected_receipt = (
        f"DEB_PACKAGE={DEB_FILENAME}",
        f"DEB_SHA256={DEB_SHA256}",
        f"SOURCE_MANIFEST_SHA256={SOURCE_MANIFEST_SHA256}",
        f"UKIFY_SHA256={UKIFY_SHA256}",
        f"UKIFY_SOURCE_REVISION={UKIFY_SOURCE_REVISION}",
        f"INSTALLED_PACKAGE=reparture {DEB_VERSION} amd64 install ok installed",
    )
    if (any(line not in package_output.splitlines() for line in expected_receipt)
            or re.search(r"^PRODUCTION_KERNEL=\S+$", package_output, re.MULTILINE) is None
            or "DEB absent" not in (case / "source-guest-profile.log").read_text(encoding="utf-8")
            or "repart-debian-worker (enforce)" not in (case / "workload-setup.log").read_text(
                encoding="utf-8", errors="replace")):
        raise ValueError("the Debian retry lacks the expected installed-package and AppArmor receipts")
    failure_logs = [case / "apply-prepare.log", *case.glob("prepare-resume*.log")]
    failure_log = max(failure_logs, key=lambda path: path.stat().st_mtime_ns)
    failure = failure_log.read_text(encoding="utf-8", errors="replace")
    known_failures = (
        "prepared transaction receipt is unavailable",
        "partition changes accept number, start, size, filesystem, mountpoint, and preserve_inode_identity",
        "the native systemd EFI stub is unavailable",
    )
    if not any(message in failure for message in known_failures):
        raise ValueError("the prior Debian failure is not a known pre-preparation error")
    if any((case / name).exists() for name in (
            "result.json", "plan.json", "prepared-receipt.json", "activation-manifest.json",
            "transaction-status.json", "cleanup-receipt.json")):
        raise ValueError("the Debian case contains transaction results and cannot use pre-preparation retry")
    verify_case_storage(case)
    return {
        "case": case, "identity": case / "identity", "image": IMAGE,
        "system_disk": case / "system.qcow2", "recipe": recipe, **artifacts,
    }


def ssh_arguments(port, identity, command):
    return [
        "ssh", "-n", "-p", str(port), "-i", str(identity), "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        f"{SSH_USER}@127.0.0.1", command,
    ]


class DebianGuest(GUEST_HELPERS.Guest):
    def ssh(self, command, *, check=True, **kwargs):
        return subprocess.run(
            ssh_arguments(self.port, self.directory / "identity", command),
            stdin=subprocess.DEVNULL, check=check, **kwargs,
        )


def ssh_capture(port, identity, command, *, timeout=60, check=True):
    return subprocess.run(
        ssh_arguments(port, identity, command), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=timeout, check=check,
    )


def copy_to_guest(port, identity, source, destination, *, timeout=1800):
    run("scp", "-P", str(port), "-i", identity, "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        source, f"{SSH_USER}@127.0.0.1:{destination}", timeout=timeout)


def ssh_script(case, guest, label, script, *, timeout=1800):
    if re.fullmatch(r"[a-z0-9-]+", label) is None:
        raise ValueError("Debian remote script labels must use lowercase letters, digits, and hyphens")
    script_path = case / f"{label}.script.sh"
    if script_path.exists():
        raise FileExistsError(f"refusing to overwrite the Debian script artifact: {script_path}")
    data = script.encode("utf-8")
    script_path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    remote = f"/tmp/repart-debian-{label}-{uuid.uuid4().hex}.sh"
    copy_to_guest(guest.port, case / "identity", script_path, remote, timeout=min(timeout, 300))
    observed = ssh_capture(guest.port, case / "identity", f"sha256sum -- {shlex.quote(remote)}",
                           timeout=60).stdout.strip()
    if observed != f"{digest}  {remote}":
        raise RuntimeError(f"Debian script transfer checksum failed for {remote}")
    log = case / f"{label}.log"
    with log.open("wb") as output:
        result = subprocess.run(
            ssh_arguments(guest.port, case / "identity",
                          f"sudo -n bash {shlex.quote(remote)} && rm -- {shlex.quote(remote)}"),
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
            timeout=timeout, check=False,
        )
    if result.returncode:
        raise RuntimeError(f"Debian remote step {label!r} failed with status {result.returncode}; see {log}")
    return log


def package_install_script(version):
    return f'''set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
work=/root/repart-debian
deb="$work/release-artifacts/{DEB_FILENAME}"
manifest="$work/release-artifacts/SOURCE-MANIFEST.sha256"
ukify=/usr/local/bin/ukify
install -d -m 0700 "$work/release-artifacts"
install -m 0600 /tmp/{DEB_FILENAME} "$deb"
install -m 0600 /tmp/SOURCE-MANIFEST.sha256 "$manifest"
install -m 0755 /tmp/repart-debian-ukify "$ukify"
test -s "$deb" && test -s "$manifest" && test -x "$ukify"
test "$(sha256sum "$deb" | cut -d' ' -f1)" = "{DEB_SHA256}"
test "$(sha256sum "$manifest" | cut -d' ' -f1)" = "{SOURCE_MANIFEST_SHA256}"
test "$(sha256sum "$ukify" | cut -d' ' -f1)" = "{UKIFY_SHA256}"
apt-get update
test "$(dpkg-deb -f "$deb" Package)" = reparture
test "$(dpkg-deb -f "$deb" Version)" = "{version}"
test "$(dpkg-deb -f "$deb" Architecture)" = amd64
apt-get install -y --no-install-recommends efibootmgr
efi_boot_before=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_before=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
apt-get install -y --no-install-recommends apparmor-utils gcc gnu-efi python3-pefile systemd-boot-efi zstd "$deb"
efi_boot_after=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_after=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
test "$efi_boot_before" = "$efi_boot_after"
test "$efi_files_before" = "$efi_files_after"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{version}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(dpkg-query -S /usr/bin/reparture | cut -d: -f1)" = reparture
test "$(dpkg-query -S /usr/lib/repart/native_image.py | cut -d: -f1)" = reparture
test "$(/usr/bin/reparture version)" = "{version}"
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
test -s "$stub"
test "$(dpkg-query -W -f='${{Status}}' systemd-boot-efi)" = 'install ok installed'
python3 -c 'import pefile'
printf 'DEBIAN_VERSION=%s\\n' "$(cat /etc/debian_version)"
printf 'PRODUCTION_KERNEL=%s\\n' "$(uname -r)"
printf 'PYTHON_VERSION=%s\\n' "$(python3 --version 2>&1)"
printf 'DPKG_VERSION=%s\\n' "$(dpkg-query -W -f='${{Version}}' dpkg)"
printf 'DEB_PACKAGE=%s\\n' "$(basename "$deb")"
printf 'DEB_SHA256=%s\\n' "{DEB_SHA256}"
printf 'SOURCE_MANIFEST_SHA256=%s\\n' "{SOURCE_MANIFEST_SHA256}"
printf 'UKIFY_SHA256=%s\\n' "{UKIFY_SHA256}"
printf 'UKIFY_SOURCE_REVISION=%s\\n' "{UKIFY_SOURCE_REVISION}"
printf 'PEFILE_VERSION=%s\\n' "$(dpkg-query -W -f='${{Version}}' python3-pefile)"
printf 'EFI_STUB_PACKAGE=%s\\n' "$(dpkg-query -W -f='${{Version}}' systemd-boot-efi)"
printf 'EFI_STUB_SHA256=%s\\n' "$(sha256sum "$stub" | cut -d' ' -f1)"
printf 'EFI_BOOT_ENTRIES_BEFORE_SHA256=%s\\n' "$efi_boot_before"
printf 'EFI_BOOT_ENTRIES_AFTER_SHA256=%s\\n' "$efi_boot_after"
printf 'EFI_ESP_FILES_BEFORE_SHA256=%s\\n' "$efi_files_before"
printf 'EFI_ESP_FILES_AFTER_SHA256=%s\\n' "$efi_files_after"
printf 'EFI_BOOT_ENTRIES_UNCHANGED=%s\\n' yes
printf 'EFI_ESP_FILES_UNCHANGED=%s\\n' yes
printf 'INSTALLED_PACKAGE=%s\\n' "$(dpkg-query -W -f='${{Package}} ${{Version}} ${{Architecture}} ${{Status}}' reparture)"
'''


def package_reinstall_script(release):
    deb_filename = release["deb_filename"]
    return f'''set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
work=/root/repart-debian
release_dir="$work/admission-release-artifacts"
deb="$release_dir/{deb_filename}"
manifest="$release_dir/SOURCE-MANIFEST.sha256"
ukify=/usr/local/bin/ukify
old_dir="$work/release-artifacts"
install -d -m 0700 "$release_dir"
install -m 0600 /tmp/{deb_filename} "$deb"
install -m 0600 /tmp/SOURCE-MANIFEST.sha256 "$manifest"
test -s "$deb" && test -s "$manifest" && test -x "$ukify"
test "$(sha256sum "$deb" | cut -d' ' -f1)" = "{release['deb_sha256']}"
test "$(sha256sum "$manifest" | cut -d' ' -f1)" = "{release['source_manifest_sha256']}"
test "$(sha256sum "$old_dir/{DEB_FILENAME}" | cut -d' ' -f1)" = "{DEB_SHA256}"
test "$(sha256sum "$old_dir/SOURCE-MANIFEST.sha256" | cut -d' ' -f1)" = "{SOURCE_MANIFEST_SHA256}"
test "$(sha256sum "$ukify" | cut -d' ' -f1)" = "{UKIFY_SHA256}"
test "$(sha256sum /tmp/repart-debian-ukify | cut -d' ' -f1)" = "{release['ukify_sha256']}"
install -m 0755 /tmp/repart-debian-ukify "$ukify"
test "$(sha256sum "$ukify" | cut -d' ' -f1)" = "{release['ukify_sha256']}"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{release['version']}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test -s /usr/lib/systemd/boot/efi/linuxx64.efi.stub
test "$(dpkg-query -W -f='${{Status}}' systemd-boot-efi)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Status}}' efibootmgr)" = 'install ok installed'
python3 -c 'import pefile'
efi_boot_before=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_before=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
dpkg -i "$deb"
efi_boot_after=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_after=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
test "$efi_boot_before" = "$efi_boot_after"
test "$efi_files_before" = "$efi_files_after"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{release['version']}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(dpkg-query -S /usr/bin/reparture | cut -d: -f1)" = reparture
test "$(dpkg-query -S /usr/lib/repart/native_image.py | cut -d: -f1)" = reparture
test "$(/usr/bin/reparture version)" = "{release['version']}"
test -z "$(dpkg -V reparture)"
printf 'DEBIAN_VERSION=%s\\n' "$(cat /etc/debian_version)"
printf 'PRODUCTION_KERNEL=%s\\n' "$(uname -r)"
printf 'PYTHON_VERSION=%s\\n' "$(python3 --version 2>&1)"
printf 'DPKG_VERSION=%s\\n' "$(dpkg-query -W -f='${{Version}}' dpkg)"
printf 'DEB_PACKAGE=%s\\n' "$(basename "$deb")"
printf 'DEB_SHA256=%s\\n' "{release['deb_sha256']}"
printf 'SOURCE_MANIFEST_SHA256=%s\\n' "{release['source_manifest_sha256']}"
printf 'UKIFY_SHA256=%s\\n' "{release['ukify_sha256']}"
printf 'UKIFY_SOURCE_REVISION=%s\\n' "{release['ukify_source_revision']}"
printf 'PEFILE_VERSION=%s\\n' "$(dpkg-query -W -f='${{Version}}' python3-pefile)"
printf 'EFI_STUB_PACKAGE=%s\\n' "$(dpkg-query -W -f='${{Version}}' systemd-boot-efi)"
printf 'EFI_STUB_SHA256=%s\\n' "$(sha256sum /usr/lib/systemd/boot/efi/linuxx64.efi.stub | cut -d' ' -f1)"
printf 'EFI_BOOT_ENTRIES_BEFORE_SHA256=%s\\n' "$efi_boot_before"
printf 'EFI_BOOT_ENTRIES_AFTER_SHA256=%s\\n' "$efi_boot_after"
printf 'EFI_ESP_FILES_BEFORE_SHA256=%s\\n' "$efi_files_before"
printf 'EFI_ESP_FILES_AFTER_SHA256=%s\\n' "$efi_files_after"
printf 'EFI_BOOT_ENTRIES_UNCHANGED=%s\\n' yes
printf 'EFI_ESP_FILES_UNCHANGED=%s\\n' yes
printf 'INSTALLED_PACKAGE=%s\\n' "$(dpkg-query -W -f='${{Package}} ${{Version}} ${{Architecture}} ${{Status}}' reparture)"
rm -f -- /tmp/{deb_filename} /tmp/SOURCE-MANIFEST.sha256 /tmp/repart-debian-ukify
'''


def cleaned_case_attempt_guard_script(prepared_dir, previous_transaction):
    if re.fullmatch(r"[a-f0-9]{32}", previous_transaction) is None:
        raise ValueError("the cancelled Debian transaction ID is invalid")
    return f'''set -Eeuo pipefail
work=/root/repart-debian
old_dir="$work/release-artifacts"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{DEB_VERSION}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(/usr/bin/reparture version)" = "{DEB_VERSION}"
test "$(sha256sum "$old_dir/{DEB_FILENAME}" | cut -d' ' -f1)" = "{DEB_SHA256}"
test "$(sha256sum "$old_dir/SOURCE-MANIFEST.sha256" | cut -d' ' -f1)" = "{SOURCE_MANIFEST_SHA256}"
test "$(sha256sum /usr/local/bin/ukify | cut -d' ' -f1)" = "{UKIFY_SHA256}"
test ! -e {shlex.quote(prepared_dir)}
test ! -e /boot/efi/EFI/repart
test ! -s /etc/repart/{previous_transaction}/admitted.json
efi=$(efibootmgr --verbose)
if printf '%s\\n' "$efi" | grep -q '^BootNext:'; then exit 1; fi
systemctl is-active apparmor.service repart-debian-profile.service repart-debian-writer.timer
grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles
printf 'PREPACKAGE_RETRY_SAFE=yes\\n'
'''


def installed_release_guard_script(release, expected_efi, prepared_dir, previous_transaction):
    if (re.fullmatch(r"[a-f0-9]{32}", previous_transaction) is None
            or re.fullmatch(r"[a-f0-9]{64}", expected_efi.get("boot_entries", "")) is None
            or re.fullmatch(r"[a-f0-9]{64}", expected_efi.get("esp_files", "")) is None):
        raise ValueError("the integrated Debian continuation receipt is malformed")
    return f'''set -Eeuo pipefail
work=/root/repart-debian
release_dir="$work/admission-release-artifacts"
deb="$release_dir/{release['deb_filename']}"
manifest="$release_dir/SOURCE-MANIFEST.sha256"
test "$(sha256sum "$deb" | cut -d' ' -f1)" = "{release['deb_sha256']}"
test "$(sha256sum "$manifest" | cut -d' ' -f1)" = "{release['source_manifest_sha256']}"
test "$(sha256sum /usr/local/bin/ukify | cut -d' ' -f1)" = "{release['ukify_sha256']}"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{release['version']}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(/usr/bin/reparture version)" = "{release['version']}"
test -s /usr/lib/systemd/boot/efi/linuxx64.efi.stub
test "$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)" = "{expected_efi['boot_entries']}"
test "$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)" = "{expected_efi['esp_files']}"
test ! -e {shlex.quote(prepared_dir)}
test ! -e /boot/efi/EFI/repart
test ! -s /etc/repart/{previous_transaction}/admitted.json
efi=$(efibootmgr --verbose)
if printf '%s\\n' "$efi" | grep -q '^BootNext:'; then exit 1; fi
test -z "$(dpkg -V reparture)"
printf 'INSTALLED_RELEASE_CONTINUATION_SAFE=yes\\n'
'''


def installed_release_guard_script(release, expected_efi, prepared_dir, previous_transaction):
    if (re.fullmatch(r"[a-f0-9]{32}", previous_transaction) is None
            or re.fullmatch(r"[a-f0-9]{64}", expected_efi.get("boot_entries", "")) is None
            or re.fullmatch(r"[a-f0-9]{64}", expected_efi.get("esp_files", "")) is None):
        raise ValueError("the integrated Debian continuation receipt is malformed")
    return f'''set -Eeuo pipefail
work=/root/repart-debian
release_dir="$work/admission-release-artifacts"
deb="$release_dir/{release['deb_filename']}"
manifest="$release_dir/SOURCE-MANIFEST.sha256"
test "$(sha256sum "$deb" | cut -d' ' -f1)" = "{release['deb_sha256']}"
test "$(sha256sum "$manifest" | cut -d' ' -f1)" = "{release['source_manifest_sha256']}"
test "$(sha256sum /usr/local/bin/ukify | cut -d' ' -f1)" = "{release['ukify_sha256']}"
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{release['version']}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(/usr/bin/reparture version)" = "{release['version']}"
test -s /usr/lib/systemd/boot/efi/linuxx64.efi.stub
test "$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)" = "{expected_efi['boot_entries']}"
test "$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)" = "{expected_efi['esp_files']}"
test ! -e {shlex.quote(prepared_dir)}
test ! -e /boot/efi/EFI/repart
test ! -s /etc/repart/{previous_transaction}/admitted.json
efi=$(efibootmgr --verbose)
if printf '%s\\n' "$efi" | grep -q '^BootNext:'; then exit 1; fi
test -z "$(dpkg -V reparture)"
printf 'INSTALLED_RELEASE_CONTINUATION_SAFE=yes\\n'
'''


def workload_preservation_guard_script():
    return f'''set -Eeuo pipefail
test "$(findmnt -n -o UUID --mountpoint /home)" = "{HOME_UUID}"
test "$(findmnt -n -o FSTYPE --mountpoint /home)" = ext4
options=$(findmnt -n -o OPTIONS --mountpoint /home)
for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done
test "$(cat /sys/module/apparmor/parameters/enabled)" = Y
systemctl is-active apparmor.service repart-debian-profile.service repart-debian-writer.timer
grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles
activity=/home/repart-debian-workload/activity.log
service_state=/home/repart-debian-workload/service-state.json
if test -s "$activity"; then initial_activity=present; else initial_activity=missing; fi
if test -s "$service_state"; then initial_service_state=present; else initial_service_state=missing; fi
printf 'WORKLOAD_INITIAL_ACTIVITY=%s\\n' "$initial_activity"
printf 'WORKLOAD_INITIAL_SERVICE_STATE=%s\\n' "$initial_service_state"
python3 - <<'PY'
import hashlib
import json
import os
from pathlib import Path

root = Path("/home/repart-debian-workload")
manifest = json.loads(Path("/root/repart-debian/workload.json").read_text())
for relative, expected in manifest["files"].items():
    path = root / relative
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit(f"workload content changed before reconstruction: {{relative}}")
if os.stat(root / "hardlink.dat").st_ino != os.stat(root / "000/00000.dat").st_ino:
    raise SystemExit("the original hard link is missing before reconstruction")
if os.readlink(root / "symlink.dat") != "000/00000.dat":
    raise SystemExit("the original symlink changed before reconstruction")
sparse = root / "sparse.dat"
if (sparse.stat().st_size != manifest["sparse_bytes"]
        or sparse.stat().st_blocks * 512 >= sparse.stat().st_size):
    raise SystemExit("the original sparse file changed before reconstruction")
PY
systemctl restart repart-debian-profile.service
test -s "$service_state"
python3 - <<'PY'
import json
from pathlib import Path

state = json.loads(Path("/home/repart-debian-workload/service-state.json").read_text())
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
if state.get("shadow") != "denied" or state.get("boot_id") != boot_id:
    raise SystemExit("the confined Debian oneshot did not write current-boot enforced state")
PY
printf 'CONFINED_ONESHOT=systemd-restart\\n'
before=0
if test -s "$activity"; then before=$(wc -l < "$activity"); fi
if test "$before" -eq 0; then
    printf 'ACTIVITY_BOOTSTRAP=systemd-start-writer\\n'
fi
systemctl start repart-debian-writer.service
after_oneshot=$(wc -l < "$activity")
if test "$after_oneshot" -le "$before"; then
    printf 'WORKLOAD_PREFLIGHT_FAIL=writer-oneshot-did-not-write\\n'
    exit 1
fi
timer_after=$after_oneshot
for attempt in $(seq 1 40); do
    sleep 1
    timer_after=$(wc -l < "$activity")
    if test "$timer_after" -gt "$after_oneshot"; then break; fi
done
if test "$timer_after" -le "$after_oneshot"; then
    printf 'WORKLOAD_PREFLIGHT_FAIL=timer-did-not-write-after-oneshot\\n'
    printf 'TIMER_ONESHOT_LINES=%s\\n' "$after_oneshot"
    printf 'TIMER_LATER_LINES=%s\\n' "$timer_after"
    exit 1
fi
systemctl is-active apparmor.service repart-debian-profile.service repart-debian-writer.timer
grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles
test "$(cat /sys/module/apparmor/parameters/enabled)" = Y
printf 'WORKLOAD_PRESERVED=yes\\n'
printf 'APPARMOR_ENFORCING=yes\\n'
printf 'HOME_POLICY=%s\\n' "$options"
printf 'TIMER_ONESHOT_LINES=%s\\n' "$after_oneshot"
printf 'TIMER_LATER_LINES=%s\\n' "$timer_after"
'''


def efi_stub_install_script():
    return f'''set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
apt-get update
efi_boot_before=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_before=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
apt-get install -y --no-install-recommends systemd-boot-efi
efi_boot_after=$(efibootmgr --verbose | sha256sum | cut -d' ' -f1)
efi_files_after=$(find /boot/efi -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
test "$efi_boot_before" = "$efi_boot_after"
test "$efi_files_before" = "$efi_files_after"
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
test -s "$stub"
test "$(dpkg-query -W -f='${{Status}}' systemd-boot-efi)" = 'install ok installed'
printf 'EFI_STUB_PACKAGE=%s\\n' "$(dpkg-query -W -f='${{Version}}' systemd-boot-efi)"
printf 'EFI_STUB_SHA256=%s\\n' "$(sha256sum "$stub" | cut -d' ' -f1)"
printf 'EFI_BOOT_ENTRIES_BEFORE_SHA256=%s\\n' "$efi_boot_before"
printf 'EFI_BOOT_ENTRIES_AFTER_SHA256=%s\\n' "$efi_boot_after"
printf 'EFI_ESP_FILES_BEFORE_SHA256=%s\\n' "$efi_files_before"
printf 'EFI_ESP_FILES_AFTER_SHA256=%s\\n' "$efi_files_after"
printf 'EFI_BOOT_ENTRIES_UNCHANGED=%s\\n' yes
printf 'EFI_ESP_FILES_UNCHANGED=%s\\n' yes
'''


def preparation_retry_guard_script(prepared_dir):
    return f'''set -Eeuo pipefail
test "$(dpkg-query -W -f='${{Status}}' reparture)" = 'install ok installed'
test "$(dpkg-query -W -f='${{Version}}' reparture)" = "{DEB_VERSION}"
test "$(dpkg-query -W -f='${{Architecture}}' reparture)" = amd64
test "$(/usr/bin/reparture version)" = "{DEB_VERSION}"
test "$(sha256sum /root/repart-debian/release-artifacts/{DEB_FILENAME} | cut -d' ' -f1)" = "{DEB_SHA256}"
test "$(sha256sum /root/repart-debian/release-artifacts/SOURCE-MANIFEST.sha256 | cut -d' ' -f1)" = "{SOURCE_MANIFEST_SHA256}"
test "$(sha256sum /usr/local/bin/ukify | cut -d' ' -f1)" = "{UKIFY_SHA256}"
python3 -c 'import pefile'
for directory in /root/repart-debian/prepared /root/repart-debian/prepared-retry*; do
    test -d "$directory" || continue
    test -n "$(find "$directory" -mindepth 1 -maxdepth 1 -print -quit)" || continue
    test -s "$directory/.INCOMPLETE"
    if grep -Fq 'Last stage: compiling plan' "$directory/.INCOMPLETE"; then
        grep -F 'Failure: compile the approved storage layout failed with exit status 1' "$directory/.INCOMPLETE"
        test ! -e "$directory/plan.json"
    elif grep -Fq 'Last stage: building recovery artifacts' "$directory/.INCOMPLETE"; then
        grep -F 'Failure: the native systemd EFI stub is unavailable' "$directory/.INCOMPLETE"
        test -s "$directory/plan.json"
        /usr/bin/reparture bootstrap classify-plan "$directory/plan.json"
    else
        exit 1
    fi
    test ! -e "$directory/PREPARATION.json"
    test ! -e "$directory/activation"
done
test ! -e {shlex.quote(prepared_dir)}
test -z "$(find /etc/repart -type f -name admitted.json -print -quit 2>/dev/null || true)"
grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles
systemctl is-active apparmor.service repart-debian-profile.service repart-debian-writer.timer
grep -F '\"shadow\": \"denied\"' /home/repart-debian-workload/service-state.json
test -s /home/repart-debian-workload/activity.log
printf 'RETRY_SAFE=preparation-only\\n'
'''


def home_mount_setup_script():
    return f'''if mountpoint -q /home; then
    test "$(findmnt -n -o UUID --mountpoint /home)" = "{HOME_UUID}"
else
    install -d -m 0755 /mnt/repart-home
    mount -t ext4 -o nodev,nosuid,noexec UUID={HOME_UUID} /mnt/repart-home
    cp -a /home/. /mnt/repart-home/
    sync
    umount /mnt/repart-home
    grep -q 'UUID={HOME_UUID} /home ' /etc/fstab || printf 'UUID={HOME_UUID} /home ext4 defaults,nodev,nosuid,noexec 0 2\\n' >> /etc/fstab
    sync
    mount /home
fi
systemctl daemon-reload
test "$(findmnt -n -o UUID --mountpoint /home)" = "{HOME_UUID}"
'''


def preparation_retry_home_setup_script():
    return f'''set -Eeuo pipefail
systemctl stop repart-debian-writer.timer repart-debian-writer.service repart-debian-profile.service
{home_mount_setup_script()}
systemctl start repart-debian-profile.service
systemctl start repart-debian-writer.timer
systemctl is-active apparmor.service repart-debian-profile.service repart-debian-writer.timer
findmnt -n -o SOURCE,FSTYPE,UUID,OPTIONS --mountpoint /home
'''


def workload_setup_script():
    return (
        "set -Eeuo pipefail\n"
        "install -d -m 0700 /root/repart-debian\n"
        + home_mount_setup_script()
        + r'''cat > /usr/local/sbin/repart-debian-workload <<'PY'
#!/usr/bin/python3
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

root = Path("/home/repart-debian-workload")
manifest = Path("/root/repart-debian/workload.json")

def payload(index):
    return (f"Debian durable record {index:05d}\n" +
            hashlib.sha256(str(index).encode()).hexdigest() + "\n").encode()

if sys.argv[1] == "seed":
    files = {}
    for index in range(512):
        path = root / f"{index // 64:03d}" / f"{index:05d}.dat"
        path.parent.mkdir(parents=True, exist_ok=True)
        data = payload(index)
        path.write_bytes(data)
        os.chmod(path, 0o640)
        files[str(path.relative_to(root))] = hashlib.sha256(data).hexdigest()
    os.link(root / "000/00000.dat", root / "hardlink.dat")
    (root / "symlink.dat").symlink_to("000/00000.dat")
    sparse = root / "sparse.dat"
    with sparse.open("wb") as stream:
        stream.truncate(32 * 1024 * 1024)
        stream.write(b"DEBIAN-SPARSE-START\n")
        stream.seek(32 * 1024 * 1024 - 4096)
        stream.write(b"DEBIAN-SPARSE-END\n")
        stream.flush()
        os.fsync(stream.fileno())
    manifest.write_text(json.dumps({"files": files, "sparse_bytes": sparse.stat().st_size},
                                   sort_keys=True) + "\n")
elif sys.argv[1] == "tick":
    path = root / "activity.log"
    with path.open("ab") as stream:
        stream.write(f"{time.time_ns()} durable timer write\n".encode())
        stream.flush()
        os.fsync(stream.fileno())
elif sys.argv[1] == "verify":
    if len(sys.argv) != 3 or re.fullmatch(r"[a-f0-9]{32}", sys.argv[2]) is None:
        raise SystemExit("usage: repart-debian-workload verify TRANSACTION")
    transaction = sys.argv[2]
    approved = json.loads(manifest.read_text())
    for relative, expected in approved["files"].items():
        if hashlib.sha256((root / relative).read_bytes()).hexdigest() != expected:
            raise SystemExit(f"content mismatch: {relative}")
    if (root / "hardlink.dat").stat().st_ino != (root / "000/00000.dat").stat().st_ino:
        raise SystemExit("hard-link identity changed")
    if os.readlink(root / "symlink.dat") != "000/00000.dat":
        raise SystemExit("symbolic link changed")
    sparse = root / "sparse.dat"
    if (sparse.stat().st_size != approved["sparse_bytes"]
            or sparse.stat().st_blocks * 512 >= sparse.stat().st_size):
        raise SystemExit("sparse-file allocation changed")
    activity = (root / "activity.log").read_text().splitlines()
    admission = json.loads((Path("/etc/repart") / transaction / "admitted.json").read_text())
    if admission.get("transaction") != transaction or admission.get("layout") != "restored":
        raise SystemExit("the requested transaction does not have a restored admission record")
    admitted_at = admission["admitted_at"]
    if not any(int(line.split()[0]) // 1_000_000_000 > admitted_at for line in activity):
        raise SystemExit("the systemd timer did not write after production admission")
    print(json.dumps({"files": len(approved["files"]), "timer_writes": len(activity),
                      "hard_link": True, "symbolic_link": True,
                      "sparse_bytes": sparse.stat().st_size}, sort_keys=True))
else:
    raise SystemExit("usage: repart-debian-workload seed|tick|verify TRANSACTION")
PY
chmod 0755 /usr/local/sbin/repart-debian-workload
cat > /etc/systemd/system/repart-debian-writer.service <<'UNIT'
[Unit]
Description=Debian reconstruction qualification writer
After=local-fs.target
RequiresMountsFor=/home/repart-debian-workload

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/repart-debian-workload tick
UNIT
cat > /etc/systemd/system/repart-debian-writer.timer <<'UNIT'
[Unit]
Description=Repeat the Debian reconstruction qualification write

[Timer]
OnBootSec=10s
OnUnitActiveSec=15s
Persistent=true
Unit=repart-debian-writer.service

[Install]
WantedBy=timers.target
UNIT
install -d -m 0750 /home/repart-debian-workload
printf 'persistent Debian AppArmor workload\n' > /home/repart-debian-workload/input.txt
cat > /usr/local/sbin/repart-debian-confined-probe <<'PY'
#!/usr/bin/python3
import errno
import json
import os
from pathlib import Path

try:
    with open("/etc/shadow", "rb") as protected:
        protected.read(1)
except OSError as error:
    if error.errno != errno.EACCES:
        raise
    shadow = "denied"
else:
    raise SystemExit("AppArmor unexpectedly permitted access to /etc/shadow")

root = Path("/home/repart-debian-workload")
input_text = (root / "input.txt").read_text().strip()
if input_text != "persistent Debian AppArmor workload":
    raise SystemExit("AppArmor did not permit the expected workload input read")
state = {
    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    "input": input_text,
    "shadow": shadow,
    "uid": os.geteuid(),
    "write": "permitted",
}
(root / "service-state.json").write_text(json.dumps(state, sort_keys=True) + "\n")
print(json.dumps(state, sort_keys=True), flush=True)
PY
chmod 0755 /usr/local/sbin/repart-debian-confined-probe
cat > /etc/apparmor.d/repart-debian-worker <<'PROFILE'
#include <tunables/global>

profile repart-debian-worker {
  #include <abstractions/base>
  /usr/bin/python3 ix,
  /usr/bin/python3.11 ix,
  /usr/lib/python3.11/** mr,
  /usr/local/sbin/repart-debian-confined-probe r,
  /proc/sys/kernel/random/boot_id r,
  /home/ r,
  /home/repart-debian-workload/ rw,
  /home/repart-debian-workload/** rw,
  audit deny /etc/shadow r,
}
PROFILE
systemctl enable --now apparmor.service
apparmor_parser -r /etc/apparmor.d/repart-debian-worker
grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles
cat > /etc/systemd/system/repart-debian-profile.service <<'UNIT'
[Unit]
Description=Confined Debian storage reconstruction workload
After=apparmor.service local-fs.target
Requires=apparmor.service
RequiresMountsFor=/home/repart-debian-workload

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/aa-exec -p repart-debian-worker -- /usr/bin/python3 -S /usr/local/sbin/repart-debian-confined-probe

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
/usr/local/sbin/repart-debian-workload seed
systemctl enable --now repart-debian-writer.timer
systemctl enable --now repart-debian-profile.service
sleep 25
test -s /home/repart-debian-workload/activity.log
test "$(python3 -c 'import json; print(json.load(open("/home/repart-debian-workload/service-state.json"))["shadow"])')" = denied
systemctl is-active apparmor.service
test "$(cat /sys/module/apparmor/parameters/enabled)" = Y
'''
    )


def parse_activation_digest(output, generation):
    digests = [line for line in output.splitlines() if line.startswith("approval SHA-256: ")]
    activations = [line for line in output.splitlines() if line.startswith("activation: ")]
    if len(digests) != 1 or len(activations) != 1:
        raise ValueError("Debian apply preparation did not print one approval and activation path")
    match = re.fullmatch(r"approval SHA-256: ([a-f0-9]{64})", digests[0])
    path = activations[0][len("activation: "):]
    if match is None or Path(path) != Path(generation):
        raise ValueError("Debian apply output does not identify the prepared activation generation")
    return match.group(1)


def parse_transaction_status(output):
    lines = output.splitlines()
    if lines and lines[0] == "reparture: read transaction status":
        lines = lines[1:]
    if not lines or not lines[0].lstrip().startswith(("{", "[")):
        raise ValueError("Debian transaction status has an unexpected diagnostic prefix")
    status = json.loads("\n".join(lines))
    if not isinstance(status, dict):
        raise ValueError("Debian transaction status is not a JSON object")
    return status


def production_ready_command(transaction):
    if re.fullmatch(r"[a-f0-9]{32}", transaction) is None:
        raise ValueError("the Debian transaction ID is invalid")
    return (f"sudo -n test -s /etc/repart/{transaction}/admitted.json && "
            "sudo -n systemctl is-active --quiet ssh.service && echo READY")


def wait_for_returned_guest(guest, transaction, timeout):
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        guest.alive()
        result = guest.ssh(
            production_ready_command(transaction), check=False,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=min(8, max(1, deadline - time.monotonic())),
        )
        if result.returncode == 0 and result.stdout.strip().endswith("READY"):
            return
        last = result.stdout.strip()
        time.sleep(1)
    raise TimeoutError(f"Debian did not return to admitted SSH production: {last}")


def capture_profile(guest):
    command = (
        "printf 'RELEASE '; . /etc/os-release; printf '%s %s\\n' \"$ID\" \"$VERSION_ID\"; "
        "printf 'KERNEL '; uname -r; printf 'SYSTEMD '; systemctl --version | head -1; "
        "printf 'ROOT '; findmnt -n -o SOURCE,FSTYPE --target /; "
        "printf 'HOME '; findmnt -n -o SOURCE,FSTYPE,OPTIONS --target /home; "
        "printf 'EFI '; if test -d /sys/firmware/efi; then echo present; else echo absent; fi; "
        "printf 'APPARMOR '; cat /sys/module/apparmor/parameters/enabled; "
        "printf 'APPARMOR_SERVICE '; systemctl is-active apparmor.service; "
        "printf 'DEB '; dpkg-query -W -f='${Version} ${Architecture}' reparture 2>/dev/null || echo absent"
    )
    return guest.ssh(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                     text=True, timeout=90).stdout


def verify_disk_geometry(case, guest, plan, member_index, target, checkpoint):
    expected = plan["after"] if member_index == 0 else plan["additional_disks"][member_index - 1]["after"]
    output = guest.ssh(f"sudo sfdisk --json {shlex.quote(target)}", stdout=subprocess.PIPE,
                       text=True, timeout=45).stdout
    (case / f"{checkpoint}-disk-{member_index}-partition-table.json").write_text(
        output, encoding="utf-8",
    )
    observed = json.loads(output).get("partitiontable")
    if (not isinstance(observed, dict) or observed.get("label") != expected["label"]
            or str(observed.get("id", "")).lower() != expected["id"].lower()):
        raise RuntimeError(f"Debian {checkpoint} disk {member_index} GPT identity differs from the approved plan")
    blocks = int(guest.ssh(f"sudo blockdev --getsz {shlex.quote(target)}",
                           stdout=subprocess.PIPE, text=True).stdout.strip())
    sector_size = int(guest.ssh(f"sudo blockdev --getss {shlex.quote(target)}",
                                stdout=subprocess.PIPE, text=True).stdout.strip())
    if blocks != expected["blocks"] or sector_size != expected["sector"]:
        raise RuntimeError(f"Debian {checkpoint} disk {member_index} geometry differs from the approved plan")
    actual = {}
    for partition in observed.get("partitions", []):
        match = re.search(r"([0-9]+)$", str(partition.get("node", "")))
        if match is None or int(match.group(1)) in actual:
            raise RuntimeError(f"Debian {checkpoint} GPT has a malformed or duplicate partition node")
        actual[int(match.group(1))] = partition
    approved = {partition["number"]: partition for partition in expected["partitions"]}
    if actual.keys() != approved.keys():
        raise RuntimeError(f"Debian {checkpoint} partition numbers differ from the approved plan")
    for number, wanted in approved.items():
        got = actual[number]
        if (int(got.get("start", -1)) != wanted["start"]
                or int(got.get("size", -1)) != wanted["size"]
                or str(got.get("type", "")).lower() != wanted["type"].lower()
                or str(got.get("uuid", "")).lower() != wanted["uuid"].lower()):
            raise RuntimeError(f"Debian {checkpoint} partition {number} differs from the approved plan")


def verify_production(guest, transaction, timeout=90):
    command = (
        production_ready_command(transaction) + " && "
        f"sudo /usr/local/sbin/repart-debian-workload verify {transaction} && "
        "sudo systemctl is-active apparmor.service && "
        "sudo grep -Fx 'repart-debian-worker (enforce)' /sys/kernel/security/apparmor/profiles && "
        "sudo systemctl is-active repart-debian-profile.service && "
        "sudo grep -F '\"shadow\": \"denied\"' /home/repart-debian-workload/service-state.json && "
        "test \"$(cat /sys/module/apparmor/parameters/enabled)\" = Y && "
        "sudo systemctl is-active repart-debian-writer.timer && "
        "test \"$(findmnt -n -o FSTYPE --mountpoint /home)\" = ext4 && "
        f"test \"$(findmnt -n -o UUID --mountpoint /home)\" = {HOME_UUID} && "
        "options=$(findmnt -n -o OPTIONS --mountpoint /home); "
        "for option in nodev nosuid noexec; do case ,$options, in *,$option,*) ;; *) exit 1 ;; esac; done && "
        "test \"$(/usr/bin/reparture version)\" = \"$(dpkg-query -W -f='${Version}' reparture)\""
    )
    result = guest.ssh(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=timeout)
    return result.stdout


def wait_for_recovery_boot(guest, timeout):
    deadline = time.monotonic() + timeout
    published = "reparture: published local recovery assets at "
    booted = "repart: maintenance kernel"
    failures = (
        "reparture: install the explicitly approved recovery path failed",
        "production boot fence would start an unapproved unit before admission:",
    )
    while True:
        if guest.serial.exists():
            output = guest.serial.read_text(errors="replace")
            failure_line = next(
                (line for line in output.splitlines()
                 if any(marker in line for marker in failures)),
                None,
            )
            if failure_line is not None:
                raise RuntimeError(f"Debian recovery boot handoff failed: {failure_line}")
            boot_position = output.find(booted)
            if boot_position >= 0:
                published_position = output.find(published)
                if published_position < 0 or published_position > boot_position:
                    raise RuntimeError("Debian maintenance boot appeared before its recovery assets were published")
                return
        guest.alive()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Debian did not boot its approved maintenance kernel")
        time.sleep(min(0.25, remaining))


def write_admission_run_state(artifacts, state, **details):
    path = artifacts["run_path"]
    continuing = False
    if state == "running":
        if path.exists():
            if not artifacts.get("continue_after_package"):
                raise FileExistsError(f"refusing to replace the Debian admission run receipt: {path}")
            record = json.loads(path.read_text(encoding="utf-8"))
            if record.get("state") != "interrupted":
                raise ValueError("the Debian continuation requires an interrupted pre-prepare receipt")
            record["prior_interruption"] = {
                "sha256": file_sha256(path), "error": record.get("error"),
            }
            record.pop("error", None)
            record["state"] = state
            record["continued_after_package"] = True
            continuing = True
        else:
            stage = json.loads((artifacts["case"] / "admission-release-stage.json").read_text(
                encoding="utf-8"))
            record = {
                "version": 1, "state": state, "release": artifacts["release"],
                "original_stage_sha256": stage["original_stage_sha256"],
                "original_cancellation_sha256": stage["original_cancellation_sha256"],
                "cancelled_transaction": artifacts["previous_transaction"],
                "attempt": artifacts["run_id"],
                "retry_of_sha256": artifacts.get("retry_of_sha256"),
            }
    else:
        if not path.is_file():
            raise FileNotFoundError("the integrated Debian run receipt is unavailable")
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("state") != "running":
            raise ValueError("the integrated Debian run is not in a running state")
        if file_sha256(artifacts["case"] / "stage.json") != record.get("original_stage_sha256"):
            raise ValueError("the original Debian stage receipt changed during integrated qualification")
        record["state"] = state
    record.update(details)
    if state == "running" and not continuing:
        with path.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write("\n")
    elif state == "running":
        path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return record


def run_case(case_path, timeout, *, stage_only=False, run_staged=False,
             resume_before_prepare=False, resume_cleaned_case=False):
    if sum((stage_only, run_staged, resume_before_prepare, resume_cleaned_case)) > 1:
        raise ValueError("staging, staged runs, preparation retries, and cleaned-case runs are separate operations")
    if resume_cleaned_case:
        artifacts = load_cleaned_case(case_path)
    elif resume_before_prepare:
        artifacts = load_preparation_retry_case(case_path)
    elif run_staged:
        artifacts = load_staged_case(case_path)
    else:
        artifacts = create_case(case_path)
    case = artifacts["case"]
    if resume_cleaned_case:
        receipt = write_admission_run_state(artifacts, "running")
    else:
        receipt = write_stage_record(artifacts, "running" if resume_before_prepare else "staged")
    if stage_only:
        print(json.dumps(receipt, indent=2, sort_keys=True), flush=True)
        return receipt
    if not resume_before_prepare and not resume_cleaned_case:
        write_stage_record(artifacts, "running")
    image = json.loads((case / "source-image.json").read_text(encoding="utf-8"))
    release = artifacts.get("release", {
        "version": DEB_VERSION, "deb_filename": DEB_FILENAME,
        "deb_sha256": DEB_SHA256, "source_manifest_sha256": SOURCE_MANIFEST_SHA256,
        "ukify_sha256": UKIFY_SHA256, "ukify_source_revision": UKIFY_SOURCE_REVISION,
    })
    version = release["version"]
    run_id = artifacts.get("run_id", "01") if resume_cleaned_case else None
    continuing = bool(resume_cleaned_case and artifacts.get("continue_after_package"))
    evidence_prefix = (
        f"admission-{run_id}-continuation-" if continuing else
        ("admission-" if run_id == "01" else f"admission-{run_id}-") if resume_cleaned_case else ""
    )
    retry_attempt = len(tuple(case.glob("prepare-resume*.script.sh"))) + 1 if resume_before_prepare else 0
    retry_suffix = f"-{retry_attempt}" if retry_attempt > 1 else ""
    guest_name = (f"admission-{run_id}-continuation" if continuing else
                  f"admission-{run_id}" if resume_cleaned_case else
                  f"installed-deb-resume{retry_suffix}" if resume_before_prepare else "installed-deb")
    guest = DebianGuest(case, guest_name, media=True, seed=True)
    try:
        with guest:
            guest.ready()
            original_profile = capture_profile(guest)
            profile_name = (f"resume-source-guest-profile{retry_suffix}.log"
                            if resume_before_prepare else f"{evidence_prefix}source-guest-profile.log")
            (case / profile_name).write_text(original_profile, encoding="utf-8")
            if ("RELEASE debian 12" not in original_profile
                    or "EFI present" not in original_profile
                    or "APPARMOR Y" not in original_profile
                    or "APPARMOR_SERVICE active" not in original_profile):
                raise RuntimeError(f"the pinned source did not boot the expected Debian/AppArmor profile:\n{original_profile}")

            if resume_cleaned_case and artifacts["retry_interrupted_run"]:
                retry_guard = ssh_script(
                    case, guest, f"{evidence_prefix}prepackage-retry-guard",
                    cleaned_case_attempt_guard_script(
                        f"/root/repart-debian/prepared-admission-{run_id}",
                        artifacts["previous_transaction"],
                    ), timeout=120,
                )
                if "PREPACKAGE_RETRY_SAFE=yes" not in retry_guard.read_text(errors="replace"):
                    raise RuntimeError(f"the interrupted Debian case did not pass its read-only retry guard; see {retry_guard}")

            if not resume_cleaned_case:
                copy_to_guest(guest.port, case / "identity", artifacts["recipe"],
                              "/tmp/repart-debian-recipe.yaml")
            if resume_before_prepare:
                package_log = case / "package-install.log"
                package_output = (case / "package-receipt.txt").read_text(encoding="utf-8")
                retry_directory = ("/root/repart-debian/prepared-retry" if retry_attempt == 1
                                   else f"/root/repart-debian/prepared-retry-{retry_attempt}")
                retry_log = ssh_script(
                    case, guest, f"resume-preparation-guard{retry_suffix}",
                    preparation_retry_guard_script(retry_directory), timeout=120,
                )
                if "RETRY_SAFE=preparation-only" not in retry_log.read_text(errors="replace"):
                    raise RuntimeError(f"the Debian guest did not confirm a safe pre-prepare retry; see {retry_log}")
                efi_stub_log = ssh_script(
                    case, guest, f"install-efi-stub{retry_suffix}",
                    efi_stub_install_script(), timeout=timeout,
                )
                efi_stub_output = efi_stub_log.read_text(errors="replace")
                home_log = ssh_script(
                    case, guest, f"resume-home-mount{retry_suffix}",
                    preparation_retry_home_setup_script(), timeout=120,
                )
                if HOME_UUID not in home_log.read_text(errors="replace"):
                    raise RuntimeError(f"the Debian retry did not mount the planned /home filesystem; see {home_log}")
                workload_log = case / "workload-setup.log"
            elif resume_cleaned_case and continuing:
                prior_prefix = f"admission-{run_id}-"
                package_log = case / f"{prior_prefix}package-reinstall.log"
                package_receipt = case / f"{prior_prefix}package-receipt.txt"
                if not package_log.is_file() or not package_receipt.is_file():
                    raise FileNotFoundError("the integrated package receipt needed for continuation is unavailable")
                package_output = package_receipt.read_text(encoding="utf-8")
                efi_stub_output = package_output
                expected_efi = {}
                for field, key in (("EFI_BOOT_ENTRIES_AFTER_SHA256", "boot_entries"),
                                   ("EFI_ESP_FILES_AFTER_SHA256", "esp_files")):
                    values = [line.split("=", 1)[1] for line in package_output.splitlines()
                              if line.startswith(field + "=")]
                    if len(values) != 1:
                        raise ValueError(f"the prior Debian package receipt is missing {field}")
                    expected_efi[key] = values[0]
                package_guard = ssh_script(
                    case, guest, f"{evidence_prefix}installed-release-guard",
                    installed_release_guard_script(
                        release, expected_efi,
                        f"/root/repart-debian/prepared-admission-{run_id}",
                        artifacts["previous_transaction"],
                    ), timeout=120,
                )
                if "INSTALLED_RELEASE_CONTINUATION_SAFE=yes" not in package_guard.read_text(
                        errors="replace"):
                    raise RuntimeError(f"the installed Debian release did not pass its continuation guard; see {package_guard}")
            else:
                copy_to_guest(guest.port, case / "identity", artifacts["deb"],
                              f"/tmp/{release['deb_filename']}")
                copy_to_guest(guest.port, case / "identity", artifacts["source_manifest"],
                              "/tmp/SOURCE-MANIFEST.sha256")
                copy_to_guest(guest.port, case / "identity", artifacts["ukify"],
                              "/tmp/repart-debian-ukify")
                if resume_cleaned_case:
                    package_log = ssh_script(
                        case, guest, f"{evidence_prefix}package-reinstall",
                        package_reinstall_script(release), timeout=timeout,
                    )
                else:
                    package_log = ssh_script(case, guest, "package-install",
                                             package_install_script(version), timeout=timeout)
                package_output = package_log.read_text(errors="replace")
                efi_stub_output = package_output
            hash_match = re.search(r"^DEB_SHA256=([a-f0-9]{64})$", package_output, re.MULTILINE)
            filename_match = re.search(r"^DEB_PACKAGE=(\S+)$", package_output, re.MULTILINE)
            installed_match = re.search(r"^INSTALLED_PACKAGE=(.+)$", package_output, re.MULTILINE)
            kernel_match = re.search(r"^PRODUCTION_KERNEL=(\S+)$", package_output, re.MULTILINE)
            source_manifest_match = re.search(
                r"^SOURCE_MANIFEST_SHA256=([a-f0-9]{64})$", package_output, re.MULTILINE,
            )
            ukify_match = re.search(r"^UKIFY_SHA256=([a-f0-9]{64})$", package_output, re.MULTILINE)
            ukify_source_match = re.search(
                r"^UKIFY_SOURCE_REVISION=(\S+)$", package_output, re.MULTILINE,
            )
            efi_stub_package_match = re.search(
                r"^EFI_STUB_PACKAGE=(\S+)$", efi_stub_output, re.MULTILINE,
            )
            efi_stub_sha_match = re.search(
                r"^EFI_STUB_SHA256=([a-f0-9]{64})$", efi_stub_output, re.MULTILINE,
            )
            efi_boot_before_match = re.search(
                r"^EFI_BOOT_ENTRIES_BEFORE_SHA256=([a-f0-9]{64})$", efi_stub_output, re.MULTILINE,
            )
            efi_boot_after_match = re.search(
                r"^EFI_BOOT_ENTRIES_AFTER_SHA256=([a-f0-9]{64})$", efi_stub_output, re.MULTILINE,
            )
            efi_files_before_match = re.search(
                r"^EFI_ESP_FILES_BEFORE_SHA256=([a-f0-9]{64})$", efi_stub_output, re.MULTILINE,
            )
            efi_files_after_match = re.search(
                r"^EFI_ESP_FILES_AFTER_SHA256=([a-f0-9]{64})$", efi_stub_output, re.MULTILINE,
            )
            efi_boot_unchanged_match = re.search(
                r"^EFI_BOOT_ENTRIES_UNCHANGED=yes$", efi_stub_output, re.MULTILINE,
            )
            efi_files_unchanged_match = re.search(
                r"^EFI_ESP_FILES_UNCHANGED=yes$", efi_stub_output, re.MULTILINE,
            )
            if not all((hash_match, filename_match, installed_match, kernel_match,
                        source_manifest_match, ukify_match, ukify_source_match,
                        efi_stub_package_match, efi_stub_sha_match,
                        efi_boot_before_match, efi_boot_after_match,
                        efi_files_before_match, efi_files_after_match,
                        efi_boot_unchanged_match, efi_files_unchanged_match)):
                raise RuntimeError(f"the Debian package install omitted its artifact receipt; see {package_log}")
            if (filename_match[1] != release["deb_filename"]
                    or hash_match[1] != release["deb_sha256"]
                    or source_manifest_match[1] != release["source_manifest_sha256"]
                    or ukify_match[1] != release["ukify_sha256"]
                    or ukify_source_match[1] != release["ukify_source_revision"]
                    or efi_boot_unchanged_match[0] != "EFI_BOOT_ENTRIES_UNCHANGED=yes"
                    or efi_files_unchanged_match[0] != "EFI_ESP_FILES_UNCHANGED=yes"
                    or efi_boot_before_match[1] != efi_boot_after_match[1]
                    or efi_files_before_match[1] != efi_files_after_match[1]):
                raise RuntimeError("the Debian guest installed or used an unexpected release artifact")
            efi_stub = {
                "package_version": efi_stub_package_match[1],
                "sha256": efi_stub_sha_match[1],
                "boot_entries_sha256": efi_boot_after_match[1],
                "esp_files_sha256": efi_files_after_match[1],
                "boot_entries_unchanged": True,
                "esp_files_unchanged": True,
            }
            (case / f"{evidence_prefix}efi-stub-verification.json").write_text(
                json.dumps(efi_stub, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            package_metadata = debian_package_metadata(artifacts["deb"])
            if package_metadata != ("reparture", version, "amd64"):
                raise RuntimeError(f"the installed release DEB metadata is unexpected: {package_metadata}")
            if resume_cleaned_case:
                (case / f"{evidence_prefix}package-receipt.txt").write_text(package_output, encoding="utf-8")
                workload_log = case / "workload-setup.log"
                workload_guard_log = ssh_script(
                    case, guest, f"{evidence_prefix}workload-preservation",
                    workload_preservation_guard_script(), timeout=120,
                )
            elif not resume_before_prepare:
                (case / "package-receipt.txt").write_text(package_output, encoding="utf-8")
                workload_log = ssh_script(case, guest, "workload-setup", workload_setup_script(), timeout=120)
            if not workload_log.is_file():
                raise RuntimeError("the Debian production workload setup did not produce its log")
            if resume_cleaned_case:
                recipe_hash = guest.ssh(
                    "sudo sha256sum /root/repart-debian/recipe.yaml",
                    stdout=subprocess.PIPE, text=True, timeout=30,
                ).stdout.split()[0]
                if recipe_hash != file_sha256(artifacts["recipe"]):
                    raise RuntimeError("the safely cancelled Debian guest recipe differs from the approved fixture")
            else:
                guest.ssh("sudo install -m 0600 /tmp/repart-debian-recipe.yaml /root/repart-debian/recipe.yaml")
            if resume_before_prepare:
                prepared_dir = retry_directory
            elif resume_cleaned_case:
                prepared_dir = f"/root/repart-debian/prepared-admission-{run_id}"
            else:
                prepared_dir = "/root/repart-debian/prepared"
            prepare_start = guest.serial.stat().st_size if guest.serial.exists() else 0
            prepare_label = (f"prepare-resume{retry_suffix}" if resume_before_prepare else
                             f"{evidence_prefix}prepare" if resume_cleaned_case else "prepare")
            prepare_log = ssh_script(
                case, guest, prepare_label,
                "set -Eeuo pipefail\n"
                f"sudo test ! -e {shlex.quote(prepared_dir)}\n"
                f"sudo /usr/bin/reparture prepare /root/repart-debian/recipe.yaml {prepared_dir} "
                "--ukify /usr/local/bin/ukify\n",
                timeout=timeout,
            )
            prepare_output = prepare_log.read_text(errors="replace")
            activation_digest = parse_activation_digest(prepare_output, f"{prepared_dir}/activation")
            plan_json = guest.ssh(f"sudo cat {prepared_dir}/plan.json", stdout=subprocess.PIPE,
                                  text=True, timeout=30).stdout
            plan = json.loads(plan_json)
            preparation_json = guest.ssh(f"sudo cat {prepared_dir}/PREPARATION.json",
                                         stdout=subprocess.PIPE, text=True, timeout=30).stdout
            preparation = json.loads(preparation_json)
            activation_json = guest.ssh(f"sudo cat {prepared_dir}/activation/activation.json",
                                        stdout=subprocess.PIPE, text=True, timeout=30).stdout
            activation = json.loads(activation_json)
            image_json = guest.ssh(f"sudo cat {prepared_dir}/activation/image.json",
                                   stdout=subprocess.PIPE, text=True, timeout=30).stdout
            image_manifest = json.loads(image_json)
            if (preparation.get("state") != "ready"
                    or preparation.get("transaction") != plan.get("transaction")
                    or preparation.get("recipe_sha256") != file_sha256(artifacts["recipe"])
                    or preparation.get("plan_sha256") != hashlib.sha256(plan_json.encode()).hexdigest()
                    or preparation.get("activation_sha256") != activation_digest
                    or hashlib.sha256(activation_json.encode()).hexdigest() != activation_digest):
                raise RuntimeError("prepared Debian plan, recipe, receipt and activation digest disagree")
            image_record = activation.get("files", {}).get("image.json")
            if image_record != {
                    "bytes": len(image_json.encode()),
                    "sha256": hashlib.sha256(image_json.encode()).hexdigest(),
            }:
                raise RuntimeError("the activation manifest does not bind Debian native image provenance")
            native_distribution = image_manifest.get("native_distribution", {})
            kernel_packages = image_manifest.get("kernel_packages", {})
            if (native_distribution.get("id") != "debian"
                    or native_distribution.get("version_id") != "12"
                    or kernel_packages.get("source") != "installed"
                    or image_manifest.get("kernel_release") != kernel_match[1]):
                raise RuntimeError("the native base does not use the installed Debian 12 stock kernel packages")
            (case / f"{evidence_prefix}plan.json").write_text(plan_json, encoding="utf-8")
            (case / f"{evidence_prefix}prepared-receipt.json").write_text(preparation_json, encoding="utf-8")
            (case / f"{evidence_prefix}activation-manifest.json").write_text(activation_json, encoding="utf-8")
            (case / f"{evidence_prefix}native-image.json").write_text(image_json, encoding="utf-8")
            (case / f"{evidence_prefix}activation.sha256").write_text(activation_digest + "\n", encoding="ascii")
            if plan.get("production_distribution", {}).get("id") != "debian":
                raise RuntimeError("the reconstruction plan is not bound to Debian production")
            if plan.get("security", {}).get("root_growth_guard") is not None:
                raise RuntimeError("unchanged Debian production root unexpectedly requires a root growth guard")

            install_unit = (f"repart-debian-admission-{run_id}-install" if resume_cleaned_case
                            else "repart-debian-install")
            activation = guest.ssh(
                f"sudo systemd-run --quiet --no-block --unit={install_unit} "
                "--property=StandardOutput=journal+console --property=StandardError=journal+console "
                f"/usr/bin/reparture apply /root/repart-debian/recipe.yaml --prepared-dir {prepared_dir} "
                f"--ukify /usr/local/bin/ukify --approve {activation_digest} --reboot",
                check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=45,
            )
            (case / f"{evidence_prefix}install-activation.log").write_text(
                activation.stdout, encoding="utf-8",
            )
            if activation.returncode:
                raise RuntimeError("systemd did not accept Debian DEB reconstruction activation")
            wait_for_recovery_boot(guest, timeout)
            guest.wait_line("repart: restored (1/1 filesystems durable)", timeout=timeout)
            wait_for_returned_guest(guest, plan["transaction"], timeout)
            guest.ssh("sleep 30", timeout=45)
            production_log = verify_production(guest, plan["transaction"])
            (case / f"{evidence_prefix}production-verification.log").write_text(
                production_log, encoding="utf-8",
            )
            restored_profile = capture_profile(guest)
            (case / f"{evidence_prefix}restored-profile.log").write_text(
                restored_profile, encoding="utf-8",
            )
            if ("RELEASE debian 12" not in restored_profile
                    or "APPARMOR Y" not in restored_profile
                    or "APPARMOR_SERVICE active" not in restored_profile
                    or f"DEB {version} amd64" not in restored_profile):
                raise RuntimeError(f"restored Debian production profile is unexpected:\n{restored_profile}")
            status_output = guest.ssh(f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
                                      stdout=subprocess.PIPE, text=True, timeout=45).stdout
            status = parse_transaction_status(status_output)
            if status.get("phase") != "complete" or status.get("transaction") != plan["transaction"]:
                raise RuntimeError("the installed Debian DEB did not commit the production transaction")
            planned_reboots = sum(1 for _ in re.finditer(r"Linux version " +
                                        re.escape(kernel_match[1]),
                                        guest.serial.read_text(errors="replace"))) - 1
            if planned_reboots != 2:
                raise RuntimeError(f"expected two planned Debian reboots, observed {planned_reboots}")
            (case / f"{evidence_prefix}transaction-status.json").write_text(
                json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            boot_id_before = guest.ssh("cat /proc/sys/kernel/random/boot_id", stdout=subprocess.PIPE,
                                       text=True, timeout=30).stdout.strip()
            admitted_path = f"/etc/repart/{plan['transaction']}/admitted.json"
            admitted_before = guest.ssh(f"sudo cat {admitted_path}", stdout=subprocess.PIPE,
                                        text=True, timeout=30).stdout
            if not admitted_before.strip():
                raise RuntimeError("Debian production admission did not leave a terminal receipt")
            validation_reboot_unit = (f"repart-debian-admission-{run_id}-validation-reboot" if resume_cleaned_case
                                      else "repart-debian-validation-reboot")
            guest.ssh(f"sudo systemd-run --quiet --no-block --unit={validation_reboot_unit} "
                      "/usr/bin/systemctl reboot", check=False, timeout=45,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            guest.wait_line("Linux version " + kernel_match[1], timeout=timeout)
            guest.ready(timeout)
            guest.ssh("sleep 20", timeout=45)
            ordinary_profile = capture_profile(guest)
            if ("RELEASE debian 12" not in ordinary_profile
                    or "APPARMOR Y" not in ordinary_profile
                    or "APPARMOR_SERVICE active" not in ordinary_profile):
                raise RuntimeError(f"ordinary Debian reboot lost production security state:\n{ordinary_profile}")
            boot_id_after = guest.ssh("cat /proc/sys/kernel/random/boot_id", stdout=subprocess.PIPE,
                                      text=True, timeout=30).stdout.strip()
            uuid.UUID(boot_id_before)
            uuid.UUID(boot_id_after)
            if boot_id_before == boot_id_after:
                raise RuntimeError("ordinary Debian reboot did not start a new boot")
            admitted_after = guest.ssh(f"sudo cat {admitted_path}", stdout=subprocess.PIPE,
                                       text=True, timeout=30).stdout
            if admitted_after != admitted_before:
                raise RuntimeError("the Debian admission receipt changed across the ordinary reboot")
            ordinary_log = verify_production(guest, plan["transaction"])
            (case / f"{evidence_prefix}ordinary-reboot-profile.log").write_text(
                ordinary_profile, encoding="utf-8",
            )
            (case / f"{evidence_prefix}ordinary-reboot-verification.log").write_text(
                ordinary_log, encoding="utf-8",
            )
            verify_disk_geometry(case, guest, plan, 0, "/dev/vda",
                                 f"{evidence_prefix}ordinary-reboot".rstrip("-"))
            verify_disk_geometry(case, guest, plan, 1, "/dev/vdb",
                                 f"{evidence_prefix}ordinary-reboot".rstrip("-"))
            first_vm_reboots = sum(1 for _ in re.finditer(r"Linux version " +
                                           re.escape(kernel_match[1]),
                                           guest.serial.read_text(errors="replace"))) - 1
            if first_vm_reboots != planned_reboots + 1:
                raise RuntimeError("the ordinary pre-cleanup reboot count is not one beyond the two planned boots")
            ordinary_status = parse_transaction_status(guest.ssh(
                f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
                stdout=subprocess.PIPE, text=True, timeout=45).stdout)
            if ordinary_status.get("phase") != "complete":
                raise RuntimeError("ordinary Debian reboot changed the committed transaction state")
            (case / f"{evidence_prefix}ordinary-reboot-status.json").write_text(
                json.dumps(ordinary_status, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            guest.ssh(f"sudo /usr/bin/reparture cleanup {prepared_dir}/plan.json --confirm-healthy",
                      timeout=120)
            cleanup_json = guest.ssh(f"sudo cat {prepared_dir}/PREPARATION.json",
                                     stdout=subprocess.PIPE, text=True, timeout=30).stdout
            cleanup = json.loads(cleanup_json)
            if (cleanup.get("state") != "cleaned"
                    or cleanup.get("activation_sha256") != activation_digest):
                raise RuntimeError("the Debian cleanup receipt does not bind the approved generation")
            (case / f"{evidence_prefix}cleanup-receipt.json").write_text(cleanup_json, encoding="utf-8")
            guest.stop()

        detached_name = (f"admission-{run_id}-detached-production" if resume_cleaned_case
                         else "detached-production")
        detached = DebianGuest(case, detached_name, media=False, seed=False)
        with detached:
            detached.ready(timeout)
            detached_profile = capture_profile(detached)
            if ("RELEASE debian 12" not in detached_profile
                    or "APPARMOR Y" not in detached_profile
                    or "APPARMOR_SERVICE active" not in detached_profile
                    or f"DEB {version} amd64" not in detached_profile):
                raise RuntimeError(f"detached Debian production profile is unexpected:\n{detached_profile}")
            detached.ssh("sleep 20", timeout=45)
            detached_log = verify_production(detached, plan["transaction"])
            detached_checkpoint = f"{evidence_prefix}detached".rstrip("-")
            verify_disk_geometry(case, detached, plan, 0, "/dev/vda", detached_checkpoint)
            verify_disk_geometry(case, detached, plan, 1, "/dev/vdb", detached_checkpoint)
            detached_status = parse_transaction_status(detached.ssh(
                f"sudo /usr/bin/reparture status {prepared_dir}/plan.json",
                stdout=subprocess.PIPE, text=True, timeout=45).stdout)
            if detached_status.get("phase") != "complete":
                raise RuntimeError("detached Debian production boot lost transaction state")
            detached_cleanup_json = detached.ssh(f"sudo cat {prepared_dir}/PREPARATION.json",
                                                  stdout=subprocess.PIPE, text=True, timeout=30).stdout
            detached_cleanup = json.loads(detached_cleanup_json)
            if (detached_cleanup.get("state") != "cleaned"
                    or detached_cleanup.get("activation_sha256") != activation_digest):
                raise RuntimeError("detached Debian boot lost the cleanup receipt")
            (case / f"{evidence_prefix}detached-production-verification.log").write_text(
                detached_log, encoding="utf-8",
            )
            (case / f"{evidence_prefix}detached-profile.log").write_text(
                detached_profile, encoding="utf-8",
            )
            detached.stop()

        summary = {
            "distribution": "Debian 12 Bookworm",
            "source_image": image,
            "source_image_sha512": IMAGE_SHA512,
            "image_manifest_sha256": IMAGE_MANIFEST_SHA256,
            "source_image_profile": "pinned official Debian Cloud qcow2 verified against its retained HTTPS SHA512SUMS manifest",
            "debian_package": {
                "name": "reparture", "version": version, "architecture": "amd64",
                "sha256": hash_match[1], "file": filename_match[1],
                "source_manifest_sha256": source_manifest_match[1],
                "installed_receipt": installed_match[1],
            },
            "ukify": {"source_revision": ukify_source_match[1], "sha256": ukify_match[1],
                      "file": "ukify-v255.22"},
            "efi_stub": efi_stub,
            "production_kernel": kernel_match[1],
            "maintenance_kernel": image_manifest["kernel_release"],
            "native_kernel_packages": kernel_packages,
            "native_distribution": native_distribution,
            "transaction": plan["transaction"],
            "plan_sha256": preparation["plan_sha256"],
            "activation_sha256": activation_digest,
            "filesystem": plan["filesystems"]["1"],
            "planned_reboots": planned_reboots,
            "ordinary_boot_ids": [boot_id_before, boot_id_after],
            "ordinary_reboot_count_before_cleanup": first_vm_reboots - planned_reboots,
            "cleanup_state": cleanup["state"],
            "admission_attempt": run_id if resume_cleaned_case else None,
            "previous_cancelled_transaction": artifacts.get("previous_transaction"),
            "workload_preservation_guard": (workload_guard_log.read_text(errors="replace")
                                            if resume_cleaned_case else None),
            "production_verification": production_log,
            "ordinary_reboot_verification": ordinary_log,
            "detached_verification": detached_log,
            "transaction_status": status,
            "ordinary_transaction_status": ordinary_status,
            "detached_transaction_status": detached_status,
            "qemu_shared_helpers": "Ubuntu fixture UEFI and sparse-media helpers, Debian SSH identity",
            "result": "integrated Debian DEB reconstructed ext4 /home; ordinary reboot, cleanup, and detached boot passed",
        }
        result_name = ("admission-result.json" if run_id == "01" else f"admission-result-{run_id}.json")
        result_path = case / (result_name if resume_cleaned_case else "result.json")
        result_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if resume_cleaned_case:
            write_admission_run_state(
                artifacts, "complete", transaction=plan["transaction"],
                result_sha256=file_sha256(result_path), planned_reboots=planned_reboots,
                ordinary_boot_ids=[boot_id_before, boot_id_after],
            )
        else:
            write_stage_record(artifacts, "complete")
        print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
        return summary
    except BaseException as error:
        if resume_cleaned_case and artifacts["run_path"].is_file():
            try:
                write_admission_run_state(
                    artifacts, "interrupted", error=f"{type(error).__name__}: {error}",
                )
            except Exception:
                pass
        if getattr(guest, "process", None) is not None and guest.process.poll() is None:
            guest.process.terminate()
            try:
                guest.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                guest.process.kill()
                guest.process.wait()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path, help=f"new case directory below {LAB}")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--stage-only", action="store_true",
                        help="verify and stage sparse Debian case media without QEMU")
    parser.add_argument("--run-staged-case", action="store_true",
                        help="run an existing staged case after checking its receipts")
    parser.add_argument("--resume-before-prepare", action="store_true",
                        help="resume a stopped case after its verified pre-preparation receipt failure")
    parser.add_argument("--resume-cleaned-case", action="store_true",
                        help="reinstall the integrated DEB and run qualification on a safely cancelled case")
    arguments = parser.parse_args()
    if arguments.timeout <= 0:
        parser.error("timeout must be positive")
    if sum((arguments.stage_only, arguments.run_staged_case, arguments.resume_before_prepare,
            arguments.resume_cleaned_case)) > 1:
        parser.error("staging, staged runs, preparation retries, and cleaned-case runs are separate operations")
    run_case(arguments.case, arguments.timeout,
             stage_only=arguments.stage_only, run_staged=arguments.run_staged_case,
             resume_before_prepare=arguments.resume_before_prepare,
             resume_cleaned_case=arguments.resume_cleaned_case)


if __name__ == "__main__":
    main()
