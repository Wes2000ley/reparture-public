#!/usr/bin/env python3
"""Stage the selected distribution's userspace into the maintenance initramfs."""

from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
from collections import deque


COMMON_PROGRAMS = (
    "sh", "python3", "cat", "mkdir", "mount", "umount", "sync", "sleep", "sfdisk",
    "blkid", "blockdev", "lsblk", "findmnt", "losetup", "partx", "udevadm",
    "modprobe", "tar", "ip", "uname", "reboot", "halt",
)
FILESYSTEM_PROGRAMS = {
    "xfs": ("mkfs.xfs", "xfs_info", "xfs_db", "xfs_repair", "xfs_growfs", "xfsdump", "xfsrestore"),
    "ext4": ("mke2fs", "e2fsck", "tune2fs"),
    "vfat": ("mkfs.fat", "fsck.fat", "fatlabel"),
}
LVM_PROGRAMS = ("lvm", "pvs", "vgs", "lvs", "lvresize", "lvchange", "vgchange", "vgcfgbackup", "dmsetup")
S3_PYTHON_MODULES = (
    "boto3", "botocore", "s3transfer", "jmespath", "dateutil", "urllib3", "six", "certifi",
)
SYSTEMD_UDEV_PATHS = (
    "usr/lib/systemd/systemd-udevd",
    "lib/systemd/systemd-udevd",
    "usr/lib/udev/udevd",
    "lib/udev/udevd",
)
UDEV_RULES = (
    "50-udev-default.rules", "60-persistent-storage.rules", "80-drivers.rules",
)
OPTIONAL_UDEV_RULES = ("60-block.rules",)
LVM_UDEV_RULES = ("10-dm.rules", "11-dm-lvm.rules", "13-dm-disk.rules", "95-dm-notify.rules")
UNSUPPORTED_PYTHON = (3, 7)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _resolve_root_path(root, path, *, allow_missing=False, follow_final=True):
    root = Path(root).resolve(strict=True)
    path = Path(path)
    if path.is_absolute():
        try:
            pending = deque(path.relative_to(root).parts)
        except ValueError:
            pending = deque(path.parts[1:])
    else:
        pending = deque(path.parts)
    resolved = []
    followed = 0
    while pending:
        component = pending.popleft()
        if component in {"", "."}:
            continue
        if component == "..":
            if resolved:
                resolved.pop()
            continue
        candidate = root.joinpath(*resolved, component)
        final = not pending
        if candidate.is_symlink() and (follow_final or not final):
            followed += 1
            _require(followed <= 40, f"native source has a symlink loop: {path}")
            link = os.readlink(candidate)
            link_parts = Path(link).parts
            if Path(link).is_absolute():
                resolved = []
                link_parts = link_parts[1:]
            pending.extendleft(reversed(link_parts))
            continue
        exists = candidate.exists() or candidate.is_symlink()
        if not exists and allow_missing:
            resolved.append(component)
            continue
        if not exists:
            raise FileNotFoundError(str(candidate))
        if pending and not candidate.is_dir():
            raise NotADirectoryError(str(candidate))
        resolved.append(component)
    result = root.joinpath(*resolved)
    if not allow_missing and not result.exists() and not result.is_symlink():
        raise FileNotFoundError(str(result))
    return result


def _resolve_in_root(root, path):
    return _resolve_root_path(root, path)


def _rooted(root, path):
    root = Path(root).resolve(strict=True)
    resolved = _resolve_in_root(root, path)
    return resolved, resolved.relative_to(root)


def _destination_path(root, path, *, follow_final=False):
    """Resolve an initramfs path without following absolute links on the build host."""
    return _resolve_root_path(root, path, allow_missing=True, follow_final=follow_final)


def _is_file_in_root(root, path):
    try:
        resolved, _ = _rooted(root, path)
    except (OSError, ValueError):
        return False
    return resolved.is_file()


def _is_directory_in_root(root, path):
    try:
        resolved, _ = _rooted(root, path)
    except (OSError, ValueError):
        return False
    return resolved.is_dir()


def _find_program(root, name, search=()):
    for directory in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec",
                      "/usr/lib/udev", "/lib/udev", *search):
        candidate = root / directory.lstrip("/") / name
        if _is_file_in_root(root, candidate):
            return candidate
    return None


def _filesystem_types(plan):
    filesystems = plan.get("filesystems")
    _require(isinstance(filesystems, dict) and filesystems,
             "native maintenance build needs the compiled filesystem plan")
    result = set()
    for ident, filesystem in filesystems.items():
        _require(isinstance(filesystem, dict) and isinstance(filesystem.get("type"), str),
                 f"compiled filesystem {ident} has no filesystem type")
        kind = filesystem["type"]
        if kind == "crypto_LUKS":
            continue
        _require(kind in FILESYSTEM_PROGRAMS, f"native maintenance cannot restore filesystem type {kind!r}")
        result.add(kind)
    return result


def required_python_modules(plan):
    donor = plan.get("donor", {}).get("type")
    if donor == "s3":
        return list(S3_PYTHON_MODULES)
    return []


def required_program_names(plan):
    """Return native command names needed by this transaction's recovery path."""
    donor = plan.get("donor", {}).get("type")
    _require(donor in {"local", "usb", "nfs", "smb", "ssh", "s3"},
             f"native maintenance does not support donor type {donor!r}")
    names = list(COMMON_PROGRAMS) + ["systemd-udevd"]
    for filesystem in sorted(_filesystem_types(plan)):
        names.extend(FILESYSTEM_PROGRAMS[filesystem])
    if any(filesystem.get("archive_compression") == "zstd"
           for filesystem in plan["filesystems"].values()):
        names.append("zstd")
    if any(filesystem.get("type") == "crypto_LUKS"
           for filesystem in plan["filesystems"].values()):
        names.append("cryptsetup")
    if plan.get("boot", {}).get("mode") == "uefi":
        names.extend(("efibootmgr", "mkfs.fat", "fsck.fat", "fatlabel"))
    qualification = plan.get("boot", {}).get("write_qualification", {})
    profile = qualification.get("profile", {}) if isinstance(qualification, dict) else {}
    if (plan.get("boot", {}).get("mode") == "bios" and isinstance(profile, dict)
            and profile.get("scope") == "emulator"):
        names.append("systemd-detect-virt")
    if donor == "nfs" or plan.get("capacity_scratch") is not None:
        names.extend(("mount.nfs4",))
    if donor == "smb":
        names.extend(("mount.cifs",))
    if donor == "ssh":
        names.extend(("rclone",))
    if donor in {"nfs", "smb", "ssh", "s3"} or plan.get("capacity_scratch") is not None:
        network = plan.get("network", {})
        _require(isinstance(network, dict), "compiled network settings are invalid")
        if not network.get("address"):
            names.append("dhclient")
    if plan.get("lvm"):
        names.extend(LVM_PROGRAMS)
    if plan.get("maintenance", {}).get("crypto_policy") == "fips":
        names.append("openssl")
    return list(dict.fromkeys(names))


def required_programs(plan, sysroot):
    """Resolve required native executables without consulting the build host's PATH."""
    root = Path(sysroot).resolve(strict=True)
    _require(root.is_dir(), "native package root must be a directory")
    found = {}
    missing = []
    for name in required_program_names(plan):
        if name in {"systemd-udevd", "python3"}:
            continue
        if name == "dhclient":
            candidate = _find_program(root, "dhclient") or _find_program(root, "udhcpc")
            if candidate is None:
                missing.append("udhcpc or dhclient")
            else:
                found[candidate.name] = candidate
            continue
        candidate = _find_program(root, name)
        if candidate is None:
            missing.append(name)
        else:
            _rooted(root, candidate)
            found[name] = candidate
    for candidate in SYSTEMD_UDEV_PATHS:
        path = root / candidate
        if _is_file_in_root(root, path):
            _rooted(root, path)
            found["systemd-udevd"] = path
            break
    if "systemd-udevd" not in found:
        missing.append("systemd-udevd")
    if missing:
        raise ValueError("native userspace package root is missing required tools: " +
                         ", ".join(sorted(set(missing))))
    python = _find_python(root)
    _require(python is not None, "native userspace is missing Python 3.7 or newer")
    found["python3"] = python
    return found


def _find_python(root):
    candidates = []
    for directory in ("usr/bin", "usr/local/bin", "bin", "usr/libexec"):
        base = root / directory
        if _is_directory_in_root(root, base):
            candidates.extend(path for path in base.glob("python3.*") if _is_file_in_root(root, path))
    candidates.sort(key=lambda path: tuple(int(value) for value in re.findall(r"\d+", path.name)),
                    reverse=True)
    plain = _find_program(root, "python3")
    for candidate in (*candidates, *((plain,) if plain is not None else ())):
        try:
            _rooted(root, candidate)
            return candidate
        except ValueError:
            continue
    return None


def dracut_installer_path():
    candidates = (
        Path("/usr/lib/dracut/dracut-install"),
        Path("/usr/libexec/dracut/dracut-install"),
        Path("/usr/bin/dracut-install"),
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise ValueError("install the native dracut package providing dracut-install before building maintenance")


@lru_cache(maxsize=1)
def dracut_installer_help(installer):
    try:
        result = subprocess.run([str(installer), "--help"], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=10, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{installer} timed out while reporting its capabilities") from exc
    _require("--destrootdir" in result.stdout, f"cannot establish capabilities of {installer}")
    return result.stdout


def dracut_install_command(root, destination, installer=None):
    installer = installer or dracut_installer_path()
    command = [str(installer), "-D", str(destination)]
    if not Path(root).samefile("/"):
        _require("--sysroot" in dracut_installer_help(installer),
                 "this dracut-install cannot stage a different userspace root. "
                 "Build on the target or use a builder with dracut-install --sysroot.")
        command.extend(("-r", str(root)))
    return command


def _copy_entry(source, destination, root, destination_root, skip=()):
    skip = set(skip) | {"__pycache__"}
    source = Path(source)
    destination = Path(destination)
    resolved, _ = _rooted(root, source)
    source_entry = _resolve_root_path(root, source, follow_final=False)
    target = _destination_path(destination_root, destination)
    if source_entry.is_symlink():
        link = os.readlink(source_entry)
        if target.is_symlink():
            _require(os.readlink(target) == link, f"conflicting native symlink {destination}")
        elif target.exists():
            raise ValueError(f"native userspace conflicts with existing staged path {destination}")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link, target)
    elif resolved.is_dir():
        target = _destination_path(destination_root, destination, follow_final=True)
        target.mkdir(parents=True, exist_ok=True)
        shutil.copystat(resolved, target, follow_symlinks=False)
        for child in sorted(resolved.iterdir()):
            if child.name not in skip:
                _copy_entry(child, destination / child.name, root, destination_root)
    elif resolved.is_file():
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            raise ValueError(f"native userspace conflicts with existing staged symlink {destination}")
        if target.exists():
            _require(target.is_file() and resolved.read_bytes() == target.read_bytes(),
                     f"conflicting native file {destination}")
        else:
            shutil.copy2(resolved, target)


def _copy_resolved_file(root, source, destination, destination_root):
    resolved, _ = _rooted(root, source)
    _require(resolved.is_file(), f"native configuration file is not regular: {source}")
    destination = Path(destination)
    target = _destination_path(destination_root, destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise ValueError(f"native userspace conflicts with staged symlink {destination}")
    if target.exists():
        _require(target.is_file() and resolved.read_bytes() == target.read_bytes(),
                 f"conflicting native configuration file {destination}")
    else:
        shutil.copy2(resolved, target)


def _python_inventory(root, executable, modules):
    script = r"""
import importlib
import importlib.util
import json
import os
import sys
import sysconfig

if sys.version_info < (3, 7):
    raise SystemExit("Reparture maintenance requires native Python 3.7 or newer")

selected = {}
for name in sys.argv[1:]:
    module = importlib.import_module(name)
    spec = importlib.util.find_spec(name)
    locations = list(spec.submodule_search_locations or []) if spec else []
    selected[name] = {
        "origin": spec.origin if spec else None,
        "locations": locations,
    }
print(json.dumps({
    "version": list(sys.version_info[:3]),
    "stdlib": sysconfig.get_path("stdlib"),
    "extensions": sysconfig.get_config_var("DESTSHARED"),
    "modules": selected,
}, sort_keys=True))
"""
    chroot = shutil.which("chroot")
    _require(chroot, "install native coreutils providing chroot before staging Python")
    _, relative = _rooted(root, executable)
    executable_inside = "/" + relative.as_posix()
    try:
        completed = subprocess.run(
            [chroot, str(root), executable_inside, "-I", "-c", script, *modules],
            check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/",
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout).strip().splitlines()
        detail = detail[-1] if detail else f"exit status {exc.returncode}"
        raise ValueError(f"native Python runtime cannot import its planned modules: {detail}") from exc
    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("native Python returned invalid staging metadata") from exc
    _require(tuple(data["version"]) >= UNSUPPORTED_PYTHON,
             "native maintenance requires Python 3.7 or newer")
    return data


def _copy_python_runtime(root, destination, inventory):
    stdlib, stdlib_rel = _rooted(root, inventory["stdlib"])
    _require(stdlib.is_dir(), "native Python standard library is missing")
    _copy_entry(stdlib, destination / stdlib_rel, root, destination,
                skip={"test", "tests", "tkinter", "ensurepip", "site-packages"})
    extensions = inventory.get("extensions")
    if extensions:
        extension_path = Path(extensions)
        if not extension_path.is_absolute():
            extension_path = root / extension_path
        extension_root, _ = _rooted(root, extension_path)
        if extension_root.is_dir():
            files = sorted(path for path in extension_root.glob("*.so") if path.is_file())
            if files:
                sources = ["/" + path.relative_to(root).as_posix() for path in files]
                command = dracut_install_command(root, destination)
                subprocess.run([*command, "-a", *sources], check=True)
                # Older dracut -l skips dependency resolution for mode-0644 shared objects.
                subprocess.run([*command, "-R", *sources], check=True)
    for name, package in inventory["modules"].items():
        locations = package["locations"]
        if locations:
            for location in locations:
                source, relative = _rooted(root, location)
                _copy_entry(source, destination / relative, root, destination,
                            skip={"data"} if name == "botocore" else ())
        elif package["origin"] and package["origin"] not in {"built-in", "frozen"}:
            source, relative = _rooted(root, package["origin"])
            _copy_entry(source, destination / relative, root, destination)
        if name == "botocore" and package["locations"]:
            package_root, package_rel = _rooted(root, package["locations"][0])
            source_data = package_root / "data"
            selected_data = _destination_path(destination, destination / package_rel / "data",
                                             follow_final=True)
            _require((source_data / "s3").is_dir(), "native botocore package has no S3 service model")
            selected_data.mkdir(parents=True, exist_ok=True)
            for filename in ("endpoints.json", "partitions.json", "sdk-default-configuration.json"):
                source = source_data / filename
                if source.is_file():
                    _copy_entry(source, selected_data / filename, root, destination)
            _copy_entry(source_data / "s3", selected_data / "s3", root, destination)


def _copy_staged_library_links(root, destination):
    """Keep SONAME links for shared libraries already copied into the image."""
    locations = [Path(name) for name in ("usr/lib64", "usr/lib", "lib64", "lib")]
    for name in ("usr/lib", "lib"):
        try:
            parent, _ = _rooted(root, root / name)
        except (OSError, ValueError):
            continue
        if parent.is_dir():
            locations.extend(path.relative_to(root) for path in parent.glob("*-linux-gnu")
                             if path.is_dir())
    seen = set()
    for relative in locations:
        try:
            directory, _ = _rooted(root, root / relative)
        except (OSError, ValueError):
            continue
        if not directory.is_dir() or directory in seen:
            continue
        seen.add(directory)
        for source in sorted(directory.iterdir()):
            if not source.is_symlink() or ".so" not in source.name:
                continue
            resolved, library = _rooted(root, source)
            staged = _destination_path(destination, destination / library, follow_final=True)
            if resolved.is_file() and staged.is_file():
                link = destination / source.relative_to(root)
                if _destination_path(destination, link).is_symlink():
                    # dracut-install may use a relative link for an absolute native link.
                    _require(_destination_path(destination, link, follow_final=True) == staged,
                             f"conflicting native symlink {link}")
                else:
                    _copy_entry(source, link, root, destination)


def _copy_native_rules(root, destination, plan):
    required = set(UDEV_RULES)
    if plan.get("lvm"):
        required.update(LVM_UDEV_RULES)
    wanted = required | set(OPTIONAL_UDEV_RULES)
    source_dirs = (root / "usr/lib/udev/rules.d", root / "lib/udev/rules.d")
    sources = {}
    for directory in source_dirs:
        if not _is_directory_in_root(root, directory):
            continue
        for name in sorted(wanted):
            path = directory / name
            if _is_file_in_root(root, path) and name not in sources:
                _rooted(root, path)
                sources[name] = path
    missing = sorted(required - sources.keys())
    if missing:
        raise ValueError("native udev package is missing required storage rules: " + ", ".join(missing))
    rules = destination / "usr/lib/udev/rules.d"
    rules = _destination_path(destination, rules, follow_final=True)
    rules.mkdir(parents=True, exist_ok=True)
    for name, source in sources.items():
        _copy_entry(source, rules / name, root, destination)
    (rules / "99-repart-no-watch.rules").write_text(
        'SUBSYSTEM=="block", OPTIONS:="nowatch"\n', encoding="ascii",
    )
    referenced_helpers = set()
    for source in sources.values():
        resolved, _ = _rooted(root, source)
        text = resolved.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            for expression in re.findall(r'(?:IMPORT\{program\}|PROGRAM)="([^"]+)"', line):
                command = shlex.split(expression)
                if command:
                    referenced_helpers.add(command[0])
    missing_helpers = []
    for command in sorted(referenced_helpers):
        path = Path(command)
        source = (root / command.lstrip("/") if path.is_absolute()
                  else _find_program(root, command, search=("/usr/lib/udev", "/lib/udev")))
        if source is not None and not _is_file_in_root(root, source):
            source = None
        if source is None:
            missing_helpers.append(command)
        else:
            _rooted(root, source)
            subprocess.run(
                [*dracut_install_command(root, destination), "-l", "-a",
                 "/" + source.relative_to(root).as_posix()],
                check=True,
            )
    if missing_helpers:
        raise ValueError("native udev rules require missing helper tools: " + ", ".join(missing_helpers))
    return sorted(sources)


def _copy_root_layout(root, destination):
    for name in ("bin", "sbin", "lib", "lib64"):
        source = root / name
        if not source.exists() and not source.is_symlink():
            continue
        target = destination / name
        if source.is_symlink():
            _copy_entry(source, target, root, destination)
        else:
            _destination_path(destination, target, follow_final=True).mkdir(parents=True, exist_ok=True)


def _copy_runtime_configuration(root, destination, plan):
    etc = _destination_path(destination, destination / "etc", follow_final=True)
    repart_etc = _destination_path(destination, destination / "etc/repart", follow_final=True)
    repart_etc.mkdir(parents=True, exist_ok=True)
    _destination_path(destination, destination / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\n", encoding="ascii")
    _destination_path(destination, destination / "etc/group").write_text("root:x:0:\n", encoding="ascii")
    _destination_path(destination, destination / "etc/hosts").write_text(
        "127.0.0.1 localhost\n::1 localhost\n", encoding="ascii")
    mtab = _destination_path(destination, destination / "etc/mtab")
    try:
        mtab.unlink()
    except FileNotFoundError:
        pass
    mtab.symlink_to("/proc/self/mounts")
    for name in ("nsswitch.conf", "protocols", "services", "os-release"):
        source = root / "etc" / name
        if _is_file_in_root(root, source):
            _copy_resolved_file(root, source, etc / name, destination)
    if "ext4" in _filesystem_types(plan):
        source = root / "etc/mke2fs.conf"
        _require(_is_file_in_root(root, source), "native e2fsprogs package is missing /etc/mke2fs.conf")
        _copy_resolved_file(root, source, etc / "mke2fs.conf", destination)


CA_BUNDLE_PATHS = (
    "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "etc/pki/tls/certs/ca-bundle.crt",
    "etc/ssl/certs/ca-certificates.crt",
    "etc/ssl/cert.pem",
)


def _stage_ca_bundle(root, destination, *, required):
    source = next((root / name for name in CA_BUNDLE_PATHS
                   if _is_file_in_root(root, root / name)), None)
    if source is None:
        _require(not required, "native ca-certificates package is required for TLS-verified S3 access")
        return None
    resolved, _ = _rooted(root, source)
    target = _destination_path(destination, destination / "etc/repart/ca-bundle.pem")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(resolved, target)
    for alias in ("etc/pki/tls/certs/ca-bundle.crt", "etc/ssl/certs/ca-certificates.crt",
                  "etc/ssl/cert.pem"):
        link = _destination_path(destination, destination / alias)
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.is_symlink():
            _require(os.readlink(link) == "/etc/repart/ca-bundle.pem",
                     f"conflicting native CA symlink {link}")
        elif link.exists():
            _require(link.is_file() and link.read_bytes() == target.read_bytes(),
                     f"conflicting native CA bundle {link}")
        else:
            link.symlink_to("/etc/repart/ca-bundle.pem")
    return {"path": "/etc/repart/ca-bundle.pem", "sha256": _file_sha256(target)}


OPENSSL_CONFIG_PATHS = ("etc/pki/tls/openssl.cnf", "etc/ssl/openssl.cnf", "usr/lib/ssl/openssl.cnf")
FIPS_PROVIDER_PATHS = (
    "usr/lib64/ossl-modules/fips.so", "usr/lib/ossl-modules/fips.so",
    "usr/lib/x86_64-linux-gnu/ossl-modules/fips.so",
)


def _stage_fips_configuration(root, destination):
    provider = next((root / name for name in FIPS_PROVIDER_PATHS
                     if _is_file_in_root(root, root / name)), None)
    config = next((root / name for name in OPENSSL_CONFIG_PATHS
                   if _is_file_in_root(root, root / name)), None)
    _require(provider is not None and config is not None,
             "native FIPS maintenance requires the distribution's OpenSSL FIPS provider and openssl.cnf")
    provider_file, _ = _rooted(root, provider)
    _rooted(root, config)
    _copy_resolved_file(root, provider, destination / provider.relative_to(root), destination)
    _copy_resolved_file(root, config, destination / config.relative_to(root), destination)
    canonical = destination / "etc/repart/openssl.cnf"
    _copy_resolved_file(root, config, canonical, destination)
    support_files = _copy_openssl_includes(config, root, destination, set())
    for name in ("etc/pki/tls/fipsmodule.cnf", "etc/ssl/fipsmodule.cnf",
                 "etc/crypto-policies/back-ends/opensslcnf.config",
                 "etc/crypto-policies/back-ends/openssl_fips.cnf"):
        source = root / name
        if _is_file_in_root(root, source) and source not in support_files:
            _copy_resolved_file(root, source, destination / name, destination)
            support_files.append(source)
    hmac_file = next((path for path in (
        provider.with_name(provider.name + ".hmac"),
        provider_file.with_name(provider_file.name + ".hmac"),
    ) if _is_file_in_root(root, path)), None)
    if hmac_file is not None:
        _copy_resolved_file(root, hmac_file,
                            destination / provider.relative_to(root).with_name(provider.name + ".hmac"),
                            destination)
        support_files.append(hmac_file)
    return {
        "provider": "/" + provider.relative_to(root).as_posix(),
        "provider_sha256": _file_sha256(provider_file),
        "configuration": "/etc/repart/openssl.cnf",
        "support_files": sorted("/" + path.relative_to(root).as_posix() for path in support_files),
    }


def _copy_openssl_includes(config, root, destination, visited):
    resolved, _ = _rooted(root, config)
    if resolved in visited or not resolved.is_file():
        return []
    visited.add(resolved)
    copied = []
    for line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped.startswith(".include"):
            continue
        include_value = stripped[len(".include"):].strip()
        if include_value.startswith("="):
            include_value = include_value[1:].lstrip()
        fields = shlex.split(include_value, comments=True)
        _require(len(fields) == 1 and fields[0].startswith("/"),
                 f"unsupported OpenSSL include directive in {resolved}")
        expression = fields[0]
        pattern = root / expression.lstrip("/")
        parent, _ = _rooted(root, pattern.parent)
        if any(character in pattern.name for character in "*?["):
            physical_matches = sorted(parent.glob(pattern.name))
            includes = [pattern.parent / item.name for item in physical_matches]
        else:
            includes = [pattern]
        includes = [item for item in includes if _is_file_in_root(root, item)
                    or _is_directory_in_root(root, item)]
        _require(includes, f"OpenSSL FIPS configuration includes missing path {expression}")
        for included in includes:
            physical_included, _ = _rooted(root, included)
            if physical_included.is_dir():
                files = sorted(path for path in physical_included.rglob("*.cnf") if path.is_file())
                _require(files, f"OpenSSL included directory has no configuration files: {expression}")
                for physical_source in files:
                    source = included / physical_source.relative_to(physical_included)
                    _copy_resolved_file(root, source, destination / source.relative_to(root), destination)
                    copied.append(source)
                    copied.extend(_copy_openssl_includes(source, root, destination, visited))
            else:
                _copy_resolved_file(root, included, destination / included.relative_to(root), destination)
                copied.append(included)
                copied.extend(_copy_openssl_includes(included, root, destination, visited))
    return copied


def _file_sha256(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            checksum.update(chunk)
    return checksum.hexdigest()


def _os_release(root):
    path = root / "etc/os-release"
    if not _is_file_in_root(root, path):
        return {}
    result = {}
    resolved, _ = _rooted(root, path)
    for line in resolved.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"ID", "ID_LIKE", "VERSION_ID", "PRETTY_NAME"}:
            parsed = shlex.split(value, comments=False)
            result[key.lower()] = " ".join(parsed)
    return result


def _program_receipt(root, programs):
    result = {}
    for name, source in sorted(programs.items()):
        resolved, relative = _rooted(root, source)
        result[name] = {"path": "/" + relative.as_posix(), "sha256": _file_sha256(resolved)}
    return result


def _verify_elf_layout(destination):
    shell = _destination_path(destination, destination / "bin/sh", follow_final=True)
    _require(shell.is_file() and os.access(shell, os.X_OK),
             "native shell was not staged at /bin/sh for the maintenance init script")
    readelf = shutil.which("readelf")
    _require(readelf, "install native binutils providing readelf before staging ELF dependencies")
    completed = subprocess.run(
        [readelf, "-l", str(shell.resolve(strict=True))],
        check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    interpreter = re.search(r"Requesting program interpreter: ([^\]\s]+)", completed.stdout)
    _require(interpreter, "native /bin/sh has no dynamic ELF interpreter")
    loader = _destination_path(destination, destination / interpreter.group(1).lstrip("/"),
                               follow_final=True)
    _require(loader.is_file(), f"dynamic loader dependency was not staged: {interpreter.group(1)}")


def stage_userspace(sysroot, destination, plan):
    """Stage native commands, libraries, Python and udev for one approved plan."""
    root = Path(sysroot).resolve(strict=True)
    destination_path = Path(destination)
    _require(not destination_path.is_symlink(), "native initramfs destination must not be a symlink")
    target = destination_path.resolve(strict=True)
    _require(root.is_dir() and target.is_dir(), "native package root and staging root must be directories")
    target_stat = target.stat()
    _require(target_stat.st_uid == os.geteuid() and stat.S_IMODE(target_stat.st_mode) == 0o700,
             "native initramfs destination must be owned by root and have mode 0700")
    _require(next(target.iterdir(), None) is None,
             "native initramfs destination must be empty before staging")
    if root != Path("/"):
        _require(root != target and root not in target.parents and target not in root.parents,
                 "native package and initramfs roots must be separate trees")
    _require(os.geteuid() == 0, "native userspace staging requires root to preserve package ownership")
    programs = required_programs(plan, root)
    _copy_root_layout(root, target)
    program_paths = sorted(set(programs.values()))
    sources = ["/" + path.relative_to(root).as_posix() for path in program_paths]
    subprocess.run(
        [*dracut_install_command(root, target), "-l", "-a", *sources],
        check=True,
    )
    python_relative = programs["python3"].relative_to(root)
    python_alias = _destination_path(target, target / "usr/bin/python3")
    if python_relative.as_posix() != "usr/bin/python3":
        interpreter_target = _destination_path(target, target / python_relative, follow_final=True)
        alias_target = os.path.relpath(interpreter_target, python_alias.parent)
        if python_alias.is_symlink():
            _require(os.readlink(python_alias) == alias_target,
                     "staged /usr/bin/python3 conflicts with the selected native interpreter")
        elif python_alias.exists():
            raise ValueError("staged /usr/bin/python3 conflicts with the selected native interpreter")
        else:
            python_alias.parent.mkdir(parents=True, exist_ok=True)
            python_alias.symlink_to(alias_target)
    python_modules = required_python_modules(plan)
    python_executable = programs["python3"]
    inventory = _python_inventory(root, python_executable, python_modules)
    _copy_python_runtime(root, target, inventory)
    rules = _copy_native_rules(root, target, plan)
    _copy_runtime_configuration(root, target, plan)
    _copy_staged_library_links(root, target)
    ca_bundle = _stage_ca_bundle(
        root, target,
        required=(plan.get("donor", {}).get("type") == "s3"
                  and not plan.get("donor", {}).get("ca_bundle")),
    )
    fips = None
    if plan.get("maintenance", {}).get("crypto_policy") == "fips":
        fips = _stage_fips_configuration(root, target)
    _verify_elf_layout(target)
    chroot = shutil.which("chroot")
    verify_imports = "import importlib,sys; [importlib.import_module(name) for name in sys.argv[1:]]"
    subprocess.run(
        [chroot, str(target), "/usr/bin/python3", "-I", "-c", verify_imports, "ctypes", *python_modules],
        check=True, cwd="/",
    )
    return {
        "distribution": _os_release(root),
        "programs": _program_receipt(root, programs),
        "python": ".".join(map(str, inventory["version"])),
        "python_modules": python_modules,
        "udev_rules": {
            name: _file_sha256(_destination_path(
                target, target / "usr/lib/udev/rules.d" / name, follow_final=True,
            )) for name in rules
        },
        "ca_bundle": ca_bundle,
        "fips": fips,
    }


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sysroot", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("plan", type=Path)
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    print(json.dumps(stage_userspace(args.sysroot, args.destination, plan), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise SystemExit(f"repart: native userspace staging failed: {exc}") from exc
