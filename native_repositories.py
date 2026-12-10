#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stage authenticated native RPM and DEB packages without installing them."""

import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile


class RepositoryError(RuntimeError):
    """A configured native repository could not safely supply the requested files."""


RPM_IDS = {
    "almalinux", "amzn", "amazon", "centos", "fedora", "ol", "oraclelinux",
    "rocky", "rhel",
}
DEB_IDS = {"debian", "ubuntu"}
RELEASE_RE = re.compile(r"[A-Za-z0-9_.+~^-]+\Z")
PACKAGE_RE = re.compile(r"[A-Za-z0-9_.+~^-]+\Z")
COMMAND_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*\Z")
RPM_MODULE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*\Z")
PYTHON_MODULE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.]*\Z")
RPM_MODULE_PACKAGE_MAP_LIMIT = 16 * 1024 * 1024
RPM_QUERY_FORMAT = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\\n"
REPO_QUERY_FORMAT = "%{name}\t%{epoch}\t%{version}\t%{release}\t%{arch}\t%{repoid}\\n"
REPOQUERY_FILELIST_FORMAT = (
    "%{name}\t%{epoch}\t%{version}\t%{release}\t%{arch}\t%{repoid}\\n"
    "__REPARTURE_FILES_BEGIN__\\n%{files}\\n__REPARTURE_FILES_END__\\n"
)
RPM_PYTHON_PACKAGES = {
    "boto3": "python3-boto3", "botocore": "python3-botocore",
    "s3transfer": "python3-s3transfer", "jmespath": "python3-jmespath",
    "dateutil": "python3-dateutil", "urllib3": "python3-urllib3",
    "six": "python3-six", "certifi": "python3-certifi",
}
DEB_PROGRAM_PACKAGES = {
    "sh": "dash", "python3": "python3", "cat": "coreutils", "mkdir": "coreutils", "mount": "util-linux",
    "umount": "util-linux", "sync": "coreutils", "sleep": "coreutils",
    "sfdisk": "util-linux", "blkid": "util-linux", "blockdev": "util-linux",
    "lsblk": "util-linux", "findmnt": "util-linux", "losetup": "util-linux",
    "partx": "util-linux", "udevadm": "udev", "systemd-udevd": "udev",
    "modprobe": "kmod", "tar": "tar", "zstd": "zstd", "ip": "iproute2", "uname": "coreutils",
    "reboot": "systemd-sysv", "halt": "systemd-sysv", "systemd-detect-virt": "systemd",
    "mkfs.xfs": "xfsprogs",
    "xfs_info": "xfsprogs", "xfs_db": "xfsprogs", "xfs_repair": "xfsprogs",
    "xfs_growfs": "xfsprogs", "xfsdump": "xfsdump", "xfsrestore": "xfsdump",
    "mke2fs": "e2fsprogs", "e2fsck": "e2fsprogs", "tune2fs": "e2fsprogs",
    "mkfs.fat": "dosfstools", "fsck.fat": "dosfstools", "fatlabel": "dosfstools",
    "efibootmgr": "efibootmgr", "mount.nfs4": "nfs-common", "mount.cifs": "cifs-utils",
    "rclone": "rclone", "dhclient": "isc-dhcp-client", "lvm": "lvm2", "pvs": "lvm2",
    "vgs": "lvm2", "lvs": "lvm2", "lvresize": "lvm2", "lvchange": "lvm2",
    "vgchange": "lvm2", "vgcfgbackup": "lvm2", "dmsetup": "dmsetup", "openssl": "openssl",
    "cryptsetup": "cryptsetup-bin",
}
DEB_PYTHON_PACKAGES = {
    "boto3": "python3-boto3", "botocore": "python3-botocore",
    "s3transfer": "python3-s3transfer", "jmespath": "python3-jmespath",
    "dateutil": "python3-dateutil", "urllib3": "python3-urllib3",
    "six": "python3-six", "certifi": "python3-certifi",
}


def _mapping_value(mapping, key):
    return mapping.get(key.lower(), mapping.get(key, ""))


def _distribution_values(distribution):
    if not isinstance(distribution, dict):
        raise RepositoryError("distribution must be the parsed /etc/os-release mapping")
    if isinstance(distribution.get("value"), dict):
        distribution = distribution["value"]
    distro_id = str(_mapping_value(distribution, "ID")).strip().lower()
    id_like = str(_mapping_value(distribution, "ID_LIKE")).strip().lower().split()
    if not distro_id:
        raise RepositoryError("/etc/os-release does not identify this distribution")
    family = None
    if distro_id in RPM_IDS or RPM_IDS.intersection(id_like):
        family = "rpm"
    if distro_id in DEB_IDS or DEB_IDS.intersection(id_like):
        if family == "rpm":
            raise RepositoryError(f"ambiguous package family in /etc/os-release: {distro_id} {id_like}")
        family = "deb"
    if family is None:
        raise RepositoryError(f"native package acquisition is unsupported for distribution ID {distro_id!r}")
    return distro_id, family


def _verify_local_distribution(distribution, distro_id):
    if isinstance(distribution.get("value"), dict):
        distribution = distribution["value"]
    values = {}
    try:
        lines = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise RepositoryError(f"cannot read native /etc/os-release: {error}") from error
    for line in lines:
        key, separator, raw = line.partition("=")
        if separator and key in {"ID", "VERSION_ID"}:
            fields = shlex.split(raw)
            if len(fields) == 1:
                values[key.lower()] = fields[0]
    if values.get("id", "").lower() != distro_id:
        raise RepositoryError(
            f"repository host distribution {values.get('id', 'unknown')} does not match approved target {distro_id}"
        )
    target_version = str(_mapping_value(distribution, "VERSION_ID")).strip()
    if target_version and values.get("version_id") != target_version:
        raise RepositoryError(
            f"repository host version {values.get('version_id', 'unknown')} does not match approved target {target_version}"
        )


def _validate_release(release, label):
    if not isinstance(release, str) or not RELEASE_RE.fullmatch(release):
        raise RepositoryError(f"{label} must be a plain kernel release string")
    return release


def _validate_destination(destination):
    destination = Path(destination)
    if destination.is_symlink():
        raise RepositoryError(f"refusing symlink package destination {destination}")
    try:
        info = destination.lstat()
    except OSError as error:
        raise RepositoryError(f"package destination must already exist: {destination}: {error}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise RepositoryError(f"package destination is not a directory: {destination}")
    if info.st_uid != os.geteuid():
        raise RepositoryError("package destination must be owned by the caller")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise RepositoryError("package destination must not be accessible by group or other users")
    if any(destination.iterdir()):
        raise RepositoryError(f"package destination must be empty: {destination}")
    return destination.resolve(strict=True)


def _require_root():
    if os.geteuid() != 0:
        raise RepositoryError("native repository acquisition requires root to read package-manager trust and write the staged root")


def _command_environment(work):
    environment = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ.get("HOME", "/root"),
        "LC_ALL": "C",
        "SYSTEMD_PAGER": "cat",
        "TMPDIR": str(work),
        # Native repository commands must not discover Codex's ambient AWS credentials.
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_EC2_METADATA_DISABLED": "true",
    }
    for name in (
        "CURL_CA_BUNDLE", "DNF_VAR_RELEASEVER", "SSL_CERT_DIR", "SSL_CERT_FILE",
        "http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    ):
        if name in os.environ:
            environment[name] = os.environ[name]
    for name, value in os.environ.items():
        if name.startswith("DNF_VAR_") and name not in environment:
            environment[name] = value
    return environment


def _redact_diagnostic(value):
    value = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1<redacted>@", value)
    value = re.sub(
        r"(?i)([?&](?:token|password|secret|signature|x-amz-credential|x-amz-signature)=)[^&\s]+",
        r"\1<redacted>", value,
    )
    return value.strip()[-2000:]


def _run(arguments, *, work, cwd=None, timeout=900, check=True):
    executable = shutil.which(str(arguments[0]))
    if not executable:
        raise RepositoryError(f"required native package tool is unavailable: {arguments[0]}")
    command = [executable, *(str(argument) for argument in arguments[1:])]
    try:
        result = subprocess.run(
            command, cwd=cwd, env=_command_environment(work), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RepositoryError(f"{arguments[0]} timed out while accessing configured repositories") from error
    except OSError as error:
        raise RepositoryError(f"could not execute native package tool {arguments[0]}: {error}") from error
    if check and result.returncode:
        detail = _redact_diagnostic(result.stderr or result.stdout or "no diagnostic was returned")
        raise RepositoryError(
            f"{arguments[0]} failed with status {result.returncode}: {detail}"
        )
    return result


def _new_workdir(destination, kind="kernel"):
    path = Path(tempfile.mkdtemp(prefix=f".{destination.name}.native-{kind}-", dir=destination.parent))
    os.chmod(path, 0o700)
    return path


def _safe_archive_parts(name, label):
    if not isinstance(name, str) or not name or "\x00" in name or name.startswith("/"):
        raise RepositoryError(f"{label}: package archive contains an absolute or invalid path")
    parts = tuple(part for part in PurePosixPath(name).parts if part not in ("", "."))
    if any(part == ".." for part in parts):
        raise RepositoryError(f"{label}: package archive path escapes the staged root: {name!r}")
    return parts


def _safe_link_target(parent, target, label):
    if not isinstance(target, str) or not target or "\x00" in target:
        raise RepositoryError(f"{label}: package archive contains an invalid link target")
    absolute = target.startswith("/")
    parts = [] if absolute else list(parent)
    for part in PurePosixPath(target).parts:
        if part in ("", "/", "."):
            continue
        if part == "..":
            if not parts:
                raise RepositoryError(f"{label}: package archive link escapes the staged root")
            parts.pop()
        else:
            parts.append(part)
    return tuple(parts), absolute


def _staged_path(root, relative, label="package root path"):
    root = Path(root).resolve(strict=True)
    pending = list(PurePosixPath(str(relative)).parts)
    resolved = []
    seen = set()
    while pending:
        part = pending.pop(0)
        if part in ("", ".", "/"):
            continue
        if part == "..":
            if not resolved:
                raise RepositoryError(f"{label} escapes the package root: {relative}")
            resolved.pop()
            continue
        candidate = root.joinpath(*resolved, part)
        info = candidate.lstat()
        if stat.S_ISLNK(info.st_mode):
            key = (*resolved, part)
            if key in seen or len(seen) >= 40:
                raise RepositoryError(f"{label} contains a symbolic-link loop: {relative}")
            seen.add(key)
            target = os.readlink(candidate)
            target_parts, _ = _safe_link_target(resolved, target, label)
            resolved = []
            pending = list(target_parts) + pending
        else:
            resolved.append(part)
    return root.joinpath(*resolved)


def _open_directory(root_fd, parts, *, create):
    fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o755, dir_fd=fd)
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except Exception:
        os.close(fd)
        raise


def _resolved_parts(root_fd, parts, label, *, follow_final, create):
    pending = list(parts)
    resolved = []
    seen = set()
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise RepositoryError(f"{label}: package path escapes the staged root")
            resolved.pop()
            continue
        final = not pending
        parent_fd = _open_directory(root_fd, resolved, create=create)
        try:
            try:
                info = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                if create and not final:
                    os.mkdir(part, 0o755, dir_fd=parent_fd)
                    info = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
                else:
                    resolved.append(part)
                    continue
            if stat.S_ISLNK(info.st_mode) and (not final or follow_final):
                link = os.readlink(part, dir_fd=parent_fd)
                key = (*resolved, part)
                if key in seen or len(seen) >= 40:
                    raise RepositoryError(f"{label}: package archive contains a symbolic-link loop")
                seen.add(key)
                target_parts, _ = _safe_link_target(resolved, link, label)
                resolved = []
                pending = list(target_parts) + pending
                continue
            if not final and not stat.S_ISDIR(info.st_mode):
                raise RepositoryError(f"{label}: package path traverses a non-directory member")
            resolved.append(part)
        finally:
            os.close(parent_fd)
    return tuple(resolved)


def _parent_and_name(root_fd, parts, label, *, create=True):
    if not parts:
        raise RepositoryError(f"{label}: refusing to replace the staged root directory")
    parent = _resolved_parts(root_fd, parts[:-1], label, follow_final=True, create=create)
    return _open_directory(root_fd, parent, create=create), parts[-1], parent


def _remove_existing(parent_fd, name, label):
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    try:
        if stat.S_ISDIR(info.st_mode):
            os.rmdir(name, dir_fd=parent_fd)
        else:
            os.unlink(name, dir_fd=parent_fd)
    except OSError as error:
        raise RepositoryError(f"{label}: cannot replace staged path {name!r}: {error}") from error


def _apply_xattrs(fd, member, label):
    for name, value in member.pax_headers.items():
        prefix = "SCHILY.xattr."
        if name.startswith(prefix):
            try:
                os.setxattr(fd, name[len(prefix):], os.fsencode(value))
            except OSError as error:
                raise RepositoryError(f"{label}: cannot preserve package extended attribute {name}: {error}") from error


def _set_metadata(fd, member, label):
    try:
        os.fchown(fd, member.uid, member.gid)
        os.fchmod(fd, stat.S_IMODE(member.mode))
        _apply_xattrs(fd, member, label)
        timestamp = int(member.mtime * 1_000_000_000)
        os.utime(fd, ns=(timestamp, timestamp))
    except OSError as error:
        raise RepositoryError(f"{label}: cannot preserve package metadata for {member.name!r}: {error}") from error


def _extract_tar_stream(stream, label, root):
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    directories = {}
    hardlinks = []
    try:
        with tarfile.open(fileobj=stream, mode="r|*") as archive:
            for member in archive:
                parts = _safe_archive_parts(member.name, label)
                if not parts:
                    if not member.isdir():
                        raise RepositoryError(f"{label}: refusing a non-directory staged-root entry")
                    directories[()] = member
                    continue
                if member.isdir():
                    resolved = _resolved_parts(root_fd, parts, label, follow_final=True, create=True)
                    if not resolved:
                        continue
                    parent_fd = _open_directory(root_fd, resolved[:-1], create=True)
                    try:
                        name = resolved[-1]
                        try:
                            info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            os.mkdir(name, 0o755, dir_fd=parent_fd)
                        else:
                            if not stat.S_ISDIR(info.st_mode):
                                raise RepositoryError(f"{label}: directory conflicts with staged member {member.name!r}")
                    finally:
                        os.close(parent_fd)
                    directories[resolved] = member
                    continue
                parent_fd, name, parent_parts = _parent_and_name(root_fd, parts, label)
                try:
                    if member.issym():
                        _safe_link_target(parent_parts, member.linkname, label)
                        _remove_existing(parent_fd, name, label)
                        os.symlink(member.linkname, name, dir_fd=parent_fd)
                        os.chown(name, member.uid, member.gid, dir_fd=parent_fd, follow_symlinks=False)
                    elif member.islnk():
                        target = _safe_archive_parts(member.linkname, label)
                        hardlinks.append((parts, target, member))
                    elif member.isfile():
                        _remove_existing(parent_fd, name, label)
                        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=parent_fd)
                        try:
                            source = archive.extractfile(member)
                            if source is None:
                                raise RepositoryError(f"{label}: package member {member.name!r} has no data")
                            with source, os.fdopen(os.dup(fd), "wb") as output:
                                shutil.copyfileobj(source, output, 1024 * 1024)
                            _set_metadata(fd, member, label)
                        finally:
                            os.close(fd)
                    else:
                        raise RepositoryError(f"{label}: refusing unsupported package member {member.name!r}")
                finally:
                    os.close(parent_fd)
        for parts, target, member in hardlinks:
            target_parts = _resolved_parts(root_fd, target, label, follow_final=False, create=False)
            target_parent = _open_directory(root_fd, target_parts[:-1], create=False)
            destination_parent, destination_name, _ = _parent_and_name(root_fd, parts, label)
            try:
                info = os.stat(target_parts[-1], dir_fd=target_parent, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode):
                    raise RepositoryError(f"{label}: hard link target is not a regular file: {member.linkname!r}")
                _remove_existing(destination_parent, destination_name, label)
                os.link(target_parts[-1], destination_name, src_dir_fd=target_parent,
                        dst_dir_fd=destination_parent, follow_symlinks=False)
            finally:
                os.close(target_parent)
                os.close(destination_parent)
        for parts, member in sorted(directories.items(), key=lambda item: len(item[0]), reverse=True):
            fd = _open_directory(root_fd, parts, create=False)
            try:
                _set_metadata(fd, member, label)
            finally:
                os.close(fd)
    except (tarfile.TarError, OSError) as error:
        if isinstance(error, RepositoryError):
            raise
        raise RepositoryError(f"{label}: package archive extraction failed: {error}") from error
    finally:
        os.close(root_fd)


def _rpm_package_spec(identity):
    epoch = f"{identity['epoch']}:" if identity["epoch"] else ""
    return f"{identity['name']}-{epoch}{identity['version']}-{identity['release']}.{identity['architecture']}"


def _rpm_installed_owner(work, release):
    candidates = (
        f"/boot/vmlinuz-{release}",
        f"/usr/lib/modules/{release}/vmlinuz",
        f"/lib/modules/{release}/vmlinuz",
    )
    for path in candidates:
        result = _run(["rpm", "-qf", "--qf", RPM_QUERY_FORMAT, path], work=work, check=False)
        if result.returncode == 0:
            fields = result.stdout.strip().split("\t")
            if len(fields) == 5:
                name, epoch, version, package_release, arch = fields
                return {"name": name, "epoch": int(epoch or "0"), "version": version,
                        "release": package_release, "architecture": arch}
    return None


def _rpm_repoquery(work, manager, query_args):
    if isinstance(manager, dict):
        query = manager["query"]
        kind = manager["query_kind"]
    else:
        query = manager
        kind = "dnf5" if Path(manager).name == "dnf5" else "dnf"
    if kind in {"dnf", "dnf5"}:
        command = [query, *_dnf_options(work), "repoquery", "--available",
                   "--queryformat", REPO_QUERY_FORMAT, *query_args]
    else:
        command = [query, *_yum_options(work), "--available", "--queryformat",
                   REPO_QUERY_FORMAT, *query_args]
    result = _run(command, work=work)
    packages = []
    for line in result.stdout.splitlines():
        fields = line.strip().split("\t")
        if len(fields) != 6 or not fields[0]:
            continue
        name, epoch, version, release, arch, repoid = fields
        try:
            parsed_epoch = int(epoch or "0")
        except ValueError as error:
            raise RepositoryError(f"DNF returned an invalid package epoch for {name}") from error
        packages.append({"name": name, "epoch": parsed_epoch, "version": version,
                         "release": release, "architecture": arch, "repository": repoid})
    return packages


def _dnf_options(work):
    options = []
    for name, path in (
        ("cachedir", work / "dnf-cache"),
        ("persistdir", work / "dnf-persist"),
        ("logdir", work / "dnf-log"),
    ):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        options.append(f"--setopt={name}={path}")
    options.extend(("--setopt=gpgcheck=True", "--setopt=sslverify=True"))
    return options


def _yum_options(work):
    options = []
    for name, path in (("cachedir", work / "yum-cache"),
                       ("persistdir", work / "yum-persist"),
                       ("logfile", work / "yum.log")):
        if name != "logfile":
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        options.append(f"--setopt={name}={path}")
    options.extend(("--setopt=gpgcheck=True", "--setopt=sslverify=True"))
    return options


def _rpm_manager(work):
    manager = shutil.which("dnf5") or shutil.which("dnf")
    if manager:
        help_result = _run([manager, "download", "--help"], work=work, check=False, timeout=30)
        if help_result.returncode == 0:
            kind = "dnf5" if Path(manager).name == "dnf5" else "dnf"
            return {"download": manager, "download_kind": kind,
                    "query": manager, "query_kind": kind}
    yum = shutil.which("yum")
    repoquery = shutil.which("repoquery")
    if yum and repoquery:
        yumdownloader = shutil.which("yumdownloader")
        if yumdownloader:
            help_result = _run([yumdownloader, "--help"], work=work, check=False, timeout=30)
            if help_result.returncode == 0 and "--resolve" in help_result.stdout and "--alldeps" in help_result.stdout:
                return {"download": yumdownloader, "download_kind": "yumdownloader",
                        "query": repoquery, "query_kind": "yum"}
        if not yumdownloader:
            raise RepositoryError("Amazon Linux 2 native repository staging requires yum-utils yumdownloader")
        raise RepositoryError("Amazon Linux 2 yumdownloader must support --resolve and --alldeps for a complete isolated package root")
    raise RepositoryError(
        "native RPM acquisition requires DNF's download/repoquery commands, or Amazon Linux 2's "
        "configured yum-utils repoquery and yumdownloader. No host package will be installed to add a missing tool."
    )


def _rpm_vercmp(work, left, right):
    for value in (left, right):
        if not PACKAGE_RE.fullmatch(value):
            raise RepositoryError("rpm returned an unsafe EVR for downgrade comparison")
    expression = f'%{{lua:print(rpm.vercmp("{left}","{right}"))}}'
    output = _run(["rpm", "--eval", expression], work=work).stdout.strip()
    try:
        return int(output)
    except ValueError as error:
        raise RepositoryError("native rpm cannot compare package versions; refusing an unverified kernel downgrade") from error


def _compare_rpm_evr(work, candidate, installed):
    if candidate["epoch"] != installed["epoch"]:
        return (candidate["epoch"] > installed["epoch"]) - (candidate["epoch"] < installed["epoch"])
    version = _rpm_vercmp(work, candidate["version"], installed["version"])
    return version or _rpm_vercmp(work, candidate["release"], installed["release"])


def _rpm_select_identity(work, candidates, architecture, description):
    native = [item for item in candidates if item["architecture"] == architecture]
    available = native or [item for item in candidates if item["architecture"] == "noarch"]
    names = {item["name"] for item in available}
    if not available:
        raise RepositoryError(
            f"enabled RPM repositories do not provide {description}; verify repository access and entitlement"
        )
    if len(names) != 1:
        raise RepositoryError(f"RPM repositories provide {description} from multiple packages: {sorted(names)}")
    best = available[0]
    for candidate in available[1:]:
        if _compare_rpm_evr(work, candidate, best) > 0:
            best = candidate
    return {key: best[key] for key in ("name", "epoch", "version", "release", "architecture")}


def _rpm_best_identity(work, manager, query_args, architecture, description):
    return _rpm_select_identity(work, _rpm_repoquery(work, manager, query_args),
                                architecture, description)


def _rpm_command_paths(program):
    native = _native_program(Path("/"), program)
    if native is not None:
        paths = ["/" + native.relative_to("/").as_posix()]
    elif program == "systemd-udevd":
        paths = ["/usr/lib/systemd/systemd-udevd", "/lib/systemd/systemd-udevd",
                 "/usr/lib/udev/udevd", "/lib/udev/udevd"]
    else:
        paths = [f"/{directory}/{program}" for directory in PROGRAM_DIRECTORIES]
    return native, paths


def _rpm_repoquery_file_providers(work, manager, paths):
    paths = list(dict.fromkeys(paths))
    if not paths:
        return {}
    command = [manager["query"], *_dnf_options(work), "repoquery", "--available",
               "--queryformat", REPOQUERY_FILELIST_FORMAT,
               f"--whatprovides={','.join(paths)}"]
    result = _run(command, work=work)
    providers = {path: [] for path in paths}
    end_marker = "__REPARTURE_FILES_END__"
    for block in result.stdout.split(end_marker):
        block = block.strip("\n")
        if not block:
            continue
        header, separator, file_list = block.partition("\n__REPARTURE_FILES_BEGIN__\n")
        if not separator:
            raise RepositoryError("DNF returned malformed file-provider metadata")
        fields = header.split("\t")
        if len(fields) != 6 or not fields[0]:
            raise RepositoryError("DNF returned an invalid package identity for a command provider")
        name, epoch, version, release, architecture, repository = fields
        try:
            parsed_epoch = int(epoch or "0")
        except ValueError as error:
            raise RepositoryError(f"DNF returned an invalid package epoch for {name}") from error
        package = {"name": name, "epoch": parsed_epoch, "version": version,
                   "release": release, "architecture": architecture, "repository": repository}
        files = set(file_list.splitlines())
        for path in paths:
            if path in files:
                providers[path].append(package)
    return providers


def _rpm_command_path_candidates(work, manager, program_names):
    if manager.get("query_kind") != "dnf5":
        return None
    paths = []
    for program in program_names:
        if program == "python3":
            continue
        _, program_paths = _rpm_command_paths(program)
        paths.extend(program_paths)
    return _rpm_repoquery_file_providers(work, manager, paths)


def _rpm_command_identity(work, manager, program, architecture, path_candidates=None):
    native, paths = _rpm_command_paths(program)
    for path in paths:
        candidates = (_rpm_repoquery(work, manager, ["--whatprovides", path])
                      if path_candidates is None else path_candidates.get(path, []))
        if candidates:
            names = {item["name"] for item in candidates if item["architecture"] in {architecture, "noarch"}}
            if len(names) > 1 and native is not None:
                owner = _run(["rpm", "-qf", "--qf", "%{NAME}", native], work=work, check=False)
                if owner.returncode == 0 and owner.stdout.strip() in names:
                    candidates = [item for item in candidates if item["name"] == owner.stdout.strip()]
            return _rpm_select_identity(work, candidates, architecture, f"the command {program}")
    raise RepositoryError(f"enabled RPM repositories do not provide the command {program}")


def _rpm_installed_identity(work, name, architecture):
    result = _run(["rpm", "-q", "--qf", RPM_QUERY_FORMAT, f"{name}.{architecture}"],
                  work=work, check=False)
    if result.returncode:
        return None
    identities = []
    for line in result.stdout.splitlines():
        fields = line.strip().split("\t")
        if len(fields) != 5:
            raise RepositoryError(f"rpm returned an invalid installed identity for {name}.{architecture}")
        package, epoch, version, release, arch = fields
        identities.append({"name": package, "epoch": int(epoch or "0"), "version": version,
                           "release": release, "architecture": arch})
    best = identities[0]
    for candidate in identities[1:]:
        if _compare_rpm_evr(work, candidate, best) > 0:
            best = candidate
    return best


def _check_rpm_downgrades(work, identities):
    for identity in identities:
        installed = _rpm_installed_identity(work, identity["name"], identity["architecture"])
        if installed and _compare_rpm_evr(work, identity, installed) < 0:
            raise RepositoryError(f"refusing to stage RPM downgrade of {identity['name']}")


def _rpm_module_package_names(work, identity, running_release):
    result = _run(["rpm", "-qa", "--qf",
                   "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n"], work=work)
    base = identity["name"]
    prefix = base[:-4] if base.endswith("-core") else base + "-"
    names = []
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 5:
            continue
        name, epoch, version, release, arch = fields
        try:
            same_build = (int(epoch or "0") == identity["epoch"] and version == identity["version"]
                          and release == identity["release"] and arch == identity["architecture"])
        except ValueError:
            continue
        if not same_build or (name != base and not name.startswith(prefix)):
            continue
        spec = f"{name}-{epoch}:{version}-{release}.{arch}" if int(epoch or "0") else f"{name}-{version}-{release}.{arch}"
        files = _run(["rpm", "-ql", spec], work=work, check=False)
        if files.returncode:
            continue
        module_prefixes = (f"/usr/lib/modules/{running_release}/", f"/lib/modules/{running_release}/")
        if any(path.startswith(module_prefixes) for path in files.stdout.splitlines()):
            names.append(name)
    return sorted(set(names))


def _required_rpm_modules(required_modules):
    if not isinstance(required_modules, (list, tuple, set, frozenset)):
        raise RepositoryError("required kernel modules must be a collection of module names")
    modules = set()
    for name in required_modules:
        if not isinstance(name, str) or not RPM_MODULE_RE.fullmatch(name):
            raise RepositoryError(f"invalid required kernel module name: {name!r}")
        modules.add(name)
    return sorted(modules)


def _rpm_uek_module_package_map(work, root, release, identity, kernel_package):
    if identity["name"] != "kernel-uek-core":
        return None

    members = {
        f"/lib/modules/{release}/modules.packages",
        f"/usr/lib/modules/{release}/modules.packages",
    }
    package_files = _run(["rpm", "-qpl", kernel_package], work=work).stdout.splitlines()
    member = next((path for path in package_files if path in members), None)
    if member is None:
        return None
    if identity["epoch"] != 0:
        raise RepositoryError("UEK module package map cannot identify a nonzero package epoch")
    try:
        package_map = _staged_path(root, member.lstrip("/"), "UEK module package map")
    except FileNotFoundError as error:
        raise RepositoryError("verified kernel-uek-core package omitted its modules.packages file") from error
    if not stat.S_ISREG(package_map.lstat().st_mode):
        raise RepositoryError("UEK module package map is not a regular file")
    if package_map.stat().st_size > RPM_MODULE_PACKAGE_MAP_LIMIT:
        raise RepositoryError("UEK module package map exceeds the supported size limit")

    suffix = f"-{identity['version']}-{identity['release']}.{identity['architecture']}"
    package_prefix = identity["name"][:-5] + "-" if identity["name"].endswith("-core") else identity["name"] + "-"
    providers = {}
    try:
        with package_map.open("r", encoding="ascii") as stream:
            for line_number, line in enumerate(stream, 1):
                fields = line.split()
                if not fields:
                    continue
                if len(fields) != 2:
                    raise RepositoryError(
                        f"UEK module package map has an invalid row at line {line_number}"
                    )
                module, package_spec = fields
                if not RPM_MODULE_RE.fullmatch(module):
                    raise RepositoryError(
                        f"UEK module package map has an unsafe module name at line {line_number}"
                    )
                if not PACKAGE_RE.fullmatch(package_spec) or not package_spec.endswith(suffix):
                    raise RepositoryError(
                        f"UEK module package map contains a package for a different kernel build at line {line_number}"
                    )
                package_name = package_spec[:-len(suffix)]
                if (not PACKAGE_RE.fullmatch(package_name)
                        or (package_name != identity["name"] and not package_name.startswith(package_prefix))):
                    raise RepositoryError(
                        f"UEK module package map has an unsafe package name at line {line_number}"
                    )
                providers.setdefault(module.replace("-", "_"), set()).add(package_spec)
    except UnicodeError as error:
        raise RepositoryError("UEK module package map is not valid ASCII") from error
    except OSError as error:
        raise RepositoryError(f"could not read UEK module package map: {error}") from error

    return {
        "artifact_member": member,
        "path": package_map,
        "sha256": _sha256(package_map),
        "providers": providers,
    }


def _rpm_builtin_module_names(root, release):
    for relative in (f"lib/modules/{release}/modules.builtin",
                     f"usr/lib/modules/{release}/modules.builtin"):
        try:
            path = _staged_path(root, relative, "UEK builtin module index")
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(path.lstat().st_mode):
            raise RepositoryError("UEK builtin module index is not a regular file")
        try:
            return {
                Path(line).stem.replace("-", "_")
                for line in path.read_text(encoding="ascii").splitlines() if line
            }
        except (OSError, UnicodeError) as error:
            raise RepositoryError(f"could not read UEK builtin module index: {error}") from error
    return set()


def _rpm_module_component_specs(module_map, root, identity, release, required_modules, available_specs):
    builtin = _rpm_builtin_module_names(root, release)
    supplemental = set()
    selection = {}
    package_suffix = f"-{identity['version']}-{identity['release']}.{identity['architecture']}"
    for module in required_modules:
        providers = sorted(module_map["providers"].get(module.replace("-", "_"), set()))
        if not providers:
            if module.replace("-", "_") in builtin:
                selection[module] = {"providers": [], "already_available": ["builtin"]}
                continue
            raise RepositoryError(
                f"signed UEK module package map does not identify required module {module}"
            )
        for provider in providers:
            if identity["epoch"] != 0 or not provider.endswith(package_suffix):
                raise RepositoryError(
                    f"signed UEK module package map has a wrong-build provider for {module}: {provider}"
                )
        available = sorted(set(providers) & available_specs)
        if available:
            selection[module] = {"providers": providers, "already_available": available}
            continue
        if len(providers) != 1:
            raise RepositoryError(
                f"signed UEK module package map has conflicting providers for missing module {module}: "
                + ", ".join(providers)
            )
        provider = providers[0]
        selection[module] = {"providers": providers, "supplemental": provider}
        supplemental.add(provider)
    return sorted(supplemental), selection


def _verify_supplemental_module_closure(work, root, release, modules):
    root = Path(root).resolve(strict=True)
    module_root = _rpm_staged_module_root(root, release)
    builtin = _rpm_builtin_module_names(root, release)
    firmware_directories = (
        f"lib/firmware/updates/{release}", "lib/firmware/updates",
        f"lib/firmware/{release}", "lib/firmware",
    )
    verified = {}
    for requested in modules:
        probe = _run([
            "modprobe", "-C", "/dev/null", "-d", root, "-S", release,
            "--ignore-install", "--show-depends", requested,
        ], work=work, check=False)
        if probe.returncode or not probe.stdout.strip():
            detail = _redact_diagnostic(probe.stderr or probe.stdout or f"exit status {probe.returncode}")
            raise RepositoryError(
                f"supplemental UEK module {requested} cannot resolve its staged dependency closure: {detail}"
            )

        module_files = {}
        for line in probe.stdout.splitlines():
            fields = line.split(None, 1)
            if not fields:
                continue
            if fields[0] == "builtin":
                continue
            if len(fields) != 2 or fields[0] != "insmod" or not fields[1].startswith("/"):
                raise RepositoryError(f"unexpected modprobe dependency output for {requested}: {line}")
            output_path = Path("/" + fields[1].lstrip("/"))
            if root not in output_path.parents:
                raise RepositoryError(f"supplemental UEK module {requested} resolves outside the staged root")
            source = _staged_path(
                root, output_path.relative_to(root).as_posix(), "supplemental UEK module",
            )
            if (module_root not in source.parents or not stat.S_ISREG(source.lstat().st_mode)
                    or source.stat().st_size == 0):
                raise RepositoryError(
                    f"supplemental UEK module {requested} resolves outside the selected kernel tree"
                )
            name = _run(["modinfo", "-F", "name", source], work=work).stdout.strip()
            if not RPM_MODULE_RE.fullmatch(name):
                raise RepositoryError(f"modinfo returned an invalid module name for {source.name}")
            normalized = name.replace("-", "_")
            previous = module_files.get(normalized)
            if previous is not None and previous != source:
                raise RepositoryError(f"supplemental UEK module closure has conflicting files for {name}")
            module_files[normalized] = source

        requested_name = requested.replace("-", "_")
        if requested_name not in module_files and requested_name not in builtin:
            raise RepositoryError(
                f"supplemental UEK module {requested} did not resolve to its mapped module name"
            )

        unresolved = set()
        firmware_patterns = set()
        for name, source in module_files.items():
            dependencies = _run(["modinfo", "-F", "depends", source], work=work).stdout
            for dependency in re.split(r"[\s,]+", dependencies.strip()):
                if not dependency:
                    continue
                if not RPM_MODULE_RE.fullmatch(dependency):
                    raise RepositoryError(f"modinfo returned an invalid dependency for {source.name}")
                dependency = dependency.replace("-", "_")
                if dependency not in module_files and dependency not in builtin:
                    unresolved.add(dependency)
            firmware = _run(["modinfo", "-F", "firmware", source], work=work).stdout
            firmware_patterns.update(line for line in firmware.splitlines() if line)

        if unresolved:
            raise RepositoryError(
                f"supplemental UEK module {requested} has dependencies outside its authenticated package set: "
                + ", ".join(sorted(unresolved))
            )

        firmware_files = set()
        for pattern in sorted(firmware_patterns):
            firmware_path = PurePosixPath(pattern)
            if not pattern or "\x00" in pattern or firmware_path.is_absolute() or ".." in firmware_path.parts:
                raise RepositoryError(f"supplemental UEK module declares an unsafe firmware path: {pattern}")
            matches = set()
            for relative in firmware_directories:
                try:
                    directory = _staged_path(root, relative, "supplemental UEK firmware directory")
                except FileNotFoundError:
                    continue
                if not stat.S_ISDIR(directory.lstat().st_mode):
                    raise RepositoryError(f"supplemental UEK firmware path is not a directory: {relative}")
                for candidate in directory.glob(pattern):
                    source = _staged_path(root, candidate.relative_to(root).as_posix(),
                                          "supplemental UEK firmware file")
                    if stat.S_ISREG(source.lstat().st_mode):
                        matches.add(source.relative_to(root).as_posix())
            if not matches:
                raise RepositoryError(
                    f"supplemental UEK module {requested} requires firmware {pattern}, "
                    "which is not present in the verified kernel package set"
                )
            firmware_files.update(matches)

        verified[requested] = {
            "modules": sorted(module_files),
            "firmware": sorted(firmware_files),
        }
    return verified


def _rpm_module_component_identity(work, manager, package_spec):
    candidates = _rpm_repoquery(work, manager, [package_spec])
    matching = [item for item in candidates if _rpm_package_spec(item) == package_spec]
    if not matching:
        raise RepositoryError(
            f"enabled RPM repositories do not provide the exact module component {package_spec}"
        )
    matching.sort(key=lambda item: item["repository"])
    return {key: matching[0][key] for key in
            ("name", "epoch", "version", "release", "architecture")}


def _rpm_candidate_repositories(work, manager, identities):
    specs = [_rpm_package_spec(item) for item in identities]
    candidates = _rpm_repoquery(work, manager, specs) if specs else []
    repositories = {}
    for identity in identities:
        key = _rpm_package_spec(identity)
        repositories[key] = sorted({item["repository"] for item in candidates
                                    if _rpm_package_spec(item) == key and item["repository"]})
    return repositories


def _rpm_release_identity(work, manager, release, installed):
    candidates = _rpm_repoquery(work, manager, ["--whatprovides", f"kernel-uname-r = {release}"])
    if installed:
        candidates = [item for item in candidates if item["name"] == installed["name"]]
    identities = {}
    for item in candidates:
        key = (item["name"], item["epoch"], item["version"], item["release"], item["architecture"])
        identities.setdefault(key, set()).add(item["repository"])
    if not identities:
        raise RepositoryError(
            f"enabled RPM repositories do not provide kernel release {release}; "
            "verify the distribution repository configuration, network, and entitlement"
        )
    if len(identities) != 1:
        choices = ", ".join(sorted("-".join(str(value) for value in key[:1] + key[2:]) for key in identities))
        raise RepositoryError(f"kernel release {release} is ambiguous in enabled repositories: {choices}")
    name, epoch, version, package_release, architecture = next(iter(identities))
    return {"name": name, "epoch": epoch, "version": version,
            "release": package_release, "architecture": architecture}


def _download_rpm_packages(work, package_dir, manager, identities, *, resolve=True):
    specs = [_rpm_package_spec(item) for item in identities]
    download = manager["download"]
    kind = manager["download_kind"]
    if kind in {"dnf", "dnf5"}:
        command = [download, *_dnf_options(work), "download"]
        if resolve:
            command.extend(("--resolve", "--alldeps"))
        command.extend(("--refresh", f"--destdir={package_dir}", *specs))
    elif kind == "yumdownloader":
        command = [download]
        if resolve:
            command.extend(("--resolve", "--alldeps"))
        command.extend((*_yum_options(work), f"--destdir={package_dir}", *specs))
    else:
        raise RepositoryError(f"unsupported RPM download tool {Path(download).name}")
    _run(command, work=work, timeout=1800)
    packages = sorted(path for path in package_dir.rglob("*.rpm") if path.is_file())
    if not packages:
        raise RepositoryError("RPM download-only completed without producing package files")
    actual = {_rpm_package_spec(_package_identity_from_rpm(work, path)) for path in packages}
    requested = {_rpm_package_spec(item) for item in identities}
    missing = sorted(requested - actual)
    if missing:
        raise RepositoryError("RPM downloader omitted requested packages: " + ", ".join(missing))
    unexpected = sorted(actual - requested)
    if not resolve and unexpected:
        raise RepositoryError("RPM downloader returned unrequested packages: " + ", ".join(unexpected))
    return packages


def _package_identity_from_rpm(work, path):
    result = _run(["rpm", "-qp", "--qf", RPM_QUERY_FORMAT, path], work=work)
    fields = result.stdout.strip().split("\t")
    if len(fields) != 5:
        raise RepositoryError(f"rpm could not identify downloaded artifact {path.name}")
    name, epoch, version, release, arch = fields
    try:
        parsed_epoch = int(epoch or "0")
    except ValueError as error:
        raise RepositoryError(f"rpm returned an invalid epoch for {path.name}") from error
    return {"name": name, "epoch": parsed_epoch, "version": version,
            "release": release, "architecture": arch}


def _verify_rpm_signature(work, path):
    result = _run(["rpmkeys", "--checksig", "--verbose", path], work=work, check=False)
    text = result.stdout + result.stderr
    signature_ok = re.search(r"(?im)^\s*(?:Header|Payload).*signature.*:\s*OK\s*$", text)
    legacy_ok = re.search(r"(?i)\bdigests signatures OK\b", text)
    if result.returncode or not (signature_ok or legacy_ok) or re.search(r"(?i)\b(?:NOT OK|NOKEY)\b", text):
        detail = _redact_diagnostic(text or f"exit status {result.returncode}")
        raise RepositoryError(f"RPM signature verification failed for {path.name}: {detail}")
    key_match = re.search(r"key ID ([0-9A-Fa-f]+)", text)
    fingerprint_match = re.search(r"key fingerprint:\s*([0-9A-Fa-f:]+)", text, re.IGNORECASE)
    fingerprint = fingerprint_match.group(1).replace(":", "").lower() if fingerprint_match else None
    return {
        "verified": True,
        "method": "rpmkeys --checksig --verbose",
        "signing_key_id": key_match.group(1).lower() if key_match else None,
        "signing_key_fingerprint": fingerprint,
    }


def _debian_package_owner(work, release):
    paths = (
        f"/boot/vmlinuz-{release}",
        f"/lib/modules/{release}/vmlinuz",
    )
    for path in paths:
        result = _run(["dpkg-query", "-S", path], work=work, check=False)
        owners = set()
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if ": " in line:
                    owners.add(line.split(": ", 1)[0])
        if len(owners) == 1:
            owner = next(iter(owners))
            base, separator, architecture = owner.rpartition(":")
            if not separator or "/" in architecture or not architecture:
                base, architecture = owner, None
            return {"name": base, "architecture": architecture,
                    "spec": owner}
        if len(owners) > 1:
            raise RepositoryError(f"multiple Debian packages own the kernel image {path}: {sorted(owners)}")
    return None


def _debian_package_info(work, name):
    result = _run(["dpkg-query", "-W", "-f=${Version}\t${Architecture}\t${db:Status-Status}", name],
                  work=work, check=False)
    if result.returncode:
        return None
    fields = result.stdout.strip().split("\t")
    if len(fields) != 3 or fields[2] != "installed":
        return None
    return {"name": name, "version": fields[0], "architecture": fields[1]}


def _check_deb_downgrades(work, packages):
    for package in packages:
        installed = _run(
            ["dpkg-query", "-W", "-f=${Version}\t${db:Status-Status}",
             f"{package['name']}:{package['architecture']}"],
            work=work, check=False,
        )
        if installed.returncode:
            continue
        fields = installed.stdout.strip().split("\t")
        if len(fields) != 2 or fields[1] != "installed":
            continue
        comparison = _run(
            ["dpkg", "--compare-versions", package["version"], "ge", fields[0]],
            work=work, check=False,
        )
        if comparison.returncode:
            raise RepositoryError(f"refusing to stage Debian downgrade of {package['name']}")


def _debian_candidate_version(work, package):
    result = _run(["apt-cache", "policy", package], work=work, check=False)
    if result.returncode:
        raise RepositoryError(f"apt-cache could not query configured repositories for {package}")
    match = re.search(r"(?m)^\s*Candidate:\s*(\S+)\s*$", result.stdout)
    if not match or match.group(1) == "(none)":
        raise RepositoryError(
            f"configured APT repositories do not provide {package}; "
            "verify signed package indexes, repository access, and entitlement"
        )
    return match.group(1)


def _debian_module_packages(work, package, release):
    result = _run(["apt-cache", "depends", package], work=work, check=False)
    if result.returncode:
        return []
    wanted = []
    for line in result.stdout.splitlines():
        match = re.match(r"\s*(?:PreDepends|Depends|Recommends):\s*(\S+)", line)
        if not match:
            continue
        dependency = match.group(1).strip("<>")
        if (dependency.startswith(("linux-modules-", "linux-image-"))
                and release in dependency and dependency not in wanted):
            wanted.append(dependency)
    return wanted


def _debian_candidate_sources(work, package, version):
    result = _run(["apt-cache", "policy", package], work=work, check=False)
    if result.returncode:
        return []
    sources = []
    active_version = False
    for line in result.stdout.splitlines():
        stripped = line.strip()
        entry = re.match(r"^\s+(?:\*\*\*\s+)?(\S+)\s+\d+\s*$", line)
        if entry:
            active_version = entry.group(1) == version
        elif active_version and " release " in line:
            release = line.split(" release ", 1)[1].strip()
            if release and release not in sources:
                sources.append(release)
    return sources


def _apt_download(work, package_dir, package_versions, *, isolated_status=False):
    apt_temp = Path(tempfile.mkdtemp(prefix="repart-apt-", dir="/var/tmp"))
    os.chmod(apt_temp, 0o711)
    archive_dir = apt_temp / "archives"
    archive_dir.mkdir(mode=0o755)
    partial = archive_dir / "partial"
    partial.mkdir(mode=0o700)
    try:
        apt_user = pwd.getpwnam("_apt")
    except KeyError as error:
        shutil.rmtree(apt_temp, ignore_errors=True)
        raise RepositoryError("APT's unprivileged _apt download account is unavailable") from error
    os.chown(partial, apt_user.pw_uid, apt_user.pw_gid)
    status_copy = work / "dpkg-status"
    if isolated_status:
        status_copy.write_text("", encoding="ascii")
    else:
        status_file = Path("/var/lib/dpkg/status")
        if not status_file.is_file():
            shutil.rmtree(apt_temp, ignore_errors=True)
            raise RepositoryError("the native dpkg status database is unavailable")
        shutil.copyfile(status_file, status_copy)
    extended_states = work / "extended_states"
    extended_states.write_text("", encoding="ascii")
    options = [
        "-o", f"Dir::Cache::archives={archive_dir}",
        "-o", f"Dir::Cache::pkgcache={work / 'pkgcache.bin'}",
        "-o", f"Dir::Cache::srcpkgcache={work / 'srcpkgcache.bin'}",
        "-o", f"Dir::State::status={status_copy}",
        "-o", f"Dir::State::extended_states={extended_states}",
        "-o", f"Dir::Log::Terminal={work / 'apt-terminal.log'}",
        "-o", f"Dir::Log::History={work / 'apt-history.log'}",
        "-o", f"Dir::Log::Planner={work / 'apt-planner.log'}",
        "-o", "APT::Get::AllowUnauthenticated=false",
        "-o", "APT::Get::Allow-Downgrades=false",
        "-o", "Acquire::AllowInsecureRepositories=false",
        "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
        "-o", "Acquire::https::Verify-Peer=true",
        "-o", "Acquire::https::Verify-Host=true",
    ]
    specs = [f"{package}={version}" for package, version in package_versions]
    try:
        _run(["apt-get", *options, "--download-only", "--reinstall", "--no-install-recommends",
              "--yes", "install", *specs], work=work, timeout=1800)
        os.chmod(apt_temp, 0o700)
        packages = sorted(path for path in archive_dir.iterdir()
                          if path.is_file() and path.suffix == ".deb")
        if not packages:
            raise RepositoryError("APT download-only completed without producing package files")
        for path in packages:
            target = package_dir / path.name
            shutil.copyfile(path, target)
            os.chmod(target, 0o600)
    finally:
        os.chmod(apt_temp, 0o700)
        shutil.rmtree(apt_temp, ignore_errors=True)
    return sorted(path for path in package_dir.glob("*.deb") if path.is_file())


def _verify_apt_sources():
    source_files = [Path("/etc/apt/sources.list"), *Path("/etc/apt/sources.list.d").glob("*")]
    insecure = re.compile(r"(?i)(?:^|\s|\[)[^\]]*trusted\s*=\s*(?:yes|true|1)(?:\s|\]|$)")
    for path in source_files:
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            raise RepositoryError(f"cannot read configured APT source file {path}: {error}") from error
        for line in lines:
            if line.lstrip().startswith("#"):
                continue
            deb822_trusted = re.match(r"(?i)^\s*trusted\s*:\s*(?:yes|true|1)\s*$", line)
            if deb822_trusted or insecure.search(line):
                raise RepositoryError(
                    "configured APT sources include trusted=yes; refusing unauthenticated repository metadata"
                )


def _debian_archive_info(work, path):
    fields = {}
    for name in ("Package", "Version", "Architecture"):
        value = _run(["dpkg-deb", "--field", path, name], work=work).stdout.strip()
        if not value:
            raise RepositoryError(f"dpkg-deb did not report {name} for {path.name}")
        fields[name.lower()] = value
    return fields


def _debian_receipt(work, path):
    info = _debian_archive_info(work, path)
    return {
        "name": info["package"],
        "version": info["version"],
        "architecture": info["architecture"],
        "artifact": f"packages/{path.name}",
        "sha256": _sha256(path),
        "signature": {"verified": True, "method": "APT authenticated signed repository metadata and package checksum"},
        "candidate_repositories": _debian_candidate_sources(work, info["package"], info["version"]),
    }


def _extract_deb(work, path, root):
    command = shutil.which("dpkg-deb")
    if not command:
        raise RepositoryError("dpkg-deb is required to extract Debian data archives without package scripts")
    error_path = work / f"{path.name}.extract.stderr"
    try:
        with error_path.open("wb") as errors:
            process = subprocess.Popen(
                [command, "--fsys-tarfile", str(path)], cwd=work,
                env=_command_environment(work), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=errors,
            )
            try:
                _extract_tar_stream(process.stdout, path.name, root)
            except Exception:
                process.kill()
                process.wait()
                raise
            finally:
                process.stdout.close()
            status = process.wait(timeout=1800)
    except subprocess.TimeoutExpired as error:
        if process.poll() is None:
            process.kill()
            process.wait()
        raise RepositoryError(f"dpkg-deb extraction timed out for {path.name}") from error
    except OSError as error:
        raise RepositoryError(f"dpkg-deb extraction failed for {path.name}: {error}") from error
    if status:
        detail = _redact_diagnostic(error_path.read_text(encoding="utf-8", errors="replace"))
        raise RepositoryError(f"dpkg-deb could not safely extract {path.name}: {detail or f'exit status {status}'}")
    try:
        error_path.unlink()
    except FileNotFoundError:
        pass


def _extract_rpm(work, path, root):
    executable = shutil.which("rpm2archive")
    if not executable:
        raise RepositoryError("RPM package extraction requires the native rpm2archive tool")
    try:
        archive_file = tempfile.TemporaryFile(dir=work)
    except OSError as error:
        raise RepositoryError(f"could not create temporary archive for {path.name}: {error}") from error
    with archive_file as archive:
        try:
            with path.open("rb") as package:
                result = subprocess.run(
                    [executable, "-"], cwd=work,
                    env=_command_environment(work), stdin=package,
                    stdout=archive, stderr=subprocess.PIPE, text=True, timeout=1800, check=False,
                )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RepositoryError(f"rpm2archive failed for {path.name}: {error}") from error
        if result.returncode:
            detail = _redact_diagnostic(result.stderr or f"exit status {result.returncode}")
            raise RepositoryError(f"rpm2archive failed for {path.name}: {detail}")
        archive.seek(0)
        try:
            _extract_tar_stream(archive, path.name, root)
        except OSError as error:
            raise RepositoryError(f"tar extraction failed for {path.name}: {error}") from error


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _rpm_stage(work, distribution, running_release, release, *, required_modules=()):
    required_modules = _required_rpm_modules(required_modules)
    rpm = shutil.which("rpm")
    rpmkeys = shutil.which("rpmkeys")
    if not rpm or not rpmkeys:
        raise RepositoryError("RPM acquisition requires the native rpm and rpmkeys tools")
    manager = _rpm_manager(work)
    installed = _rpm_installed_owner(work, running_release)
    if not installed:
        raise RepositoryError(
            f"rpm does not own the running kernel image or module tree for {running_release}; "
            "cannot establish the installed package flavor/version needed to prevent a downgrade"
        )
    if release == running_release and installed:
        kernel_identity = installed
    else:
        kernel_identity = _rpm_release_identity(work, manager, release, installed)
    if installed and kernel_identity["name"] != installed["name"]:
        raise RepositoryError(
            f"requested kernel release {release} changes package flavor from {installed['name']} "
            f"to {kernel_identity['name']}"
        )
    if installed and _compare_rpm_evr(work, kernel_identity, installed) < 0:
        raise RepositoryError(f"refusing to stage RPM kernel downgrade to {release}")
    root_identities = [kernel_identity]
    if installed:
        names = _rpm_module_package_names(work, installed, running_release)
        for name in names:
            if name == installed["name"]:
                continue
            candidates = _rpm_repoquery(work, manager, [name])
            matching = [item for item in candidates
                        if (item["name"], item["epoch"], item["version"], item["release"], item["architecture"])
                        == (name, kernel_identity["epoch"], kernel_identity["version"],
                            kernel_identity["release"], kernel_identity["architecture"])]
            if len(matching) != 1:
                if not matching:
                    raise RepositoryError(
                        f"enabled RPM repositories do not provide matching module package {name} "
                        f"for kernel release {release}; verify repository entitlement"
                    )
                matching.sort(key=lambda item: item["repository"])
            root_identities.append({key: matching[0][key] for key in
                                    ("name", "epoch", "version", "release", "architecture")})
    package_dir = work / "packages"
    package_dir.mkdir(mode=0o700)
    package_paths = _download_rpm_packages(work, package_dir, manager, root_identities)
    downloaded_identities = [_package_identity_from_rpm(work, package) for package in package_paths]
    _check_rpm_downgrades(work, downloaded_identities)
    candidate_repositories = _rpm_candidate_repositories(work, manager, downloaded_identities)
    receipts = []
    kernel_spec = _rpm_package_spec(kernel_identity)
    kernel_packages = [path for path, identity in zip(package_paths, downloaded_identities)
                       if _rpm_package_spec(identity) == kernel_spec]
    if len(kernel_packages) != 1:
        raise RepositoryError(f"native RPM downloader did not stage exactly one kernel package {kernel_spec}")
    kernel_package = kernel_packages[0]
    for package, identity in zip(package_paths, downloaded_identities):
        signature = _verify_rpm_signature(work, package)
        receipts.append({
            **identity,
            "nevra": _rpm_package_spec(identity),
            "artifact": f"packages/{package.name}",
            "sha256": _sha256(package),
            "signature": signature,
            "candidate_repositories": candidate_repositories[_rpm_package_spec(identity)],
        })
        _extract_rpm(work, package, work / "root")

    module_map_receipt = None
    if (required_modules and release == running_release
            and kernel_identity["name"] == "kernel-uek-core"):
        module_map = _rpm_uek_module_package_map(
            work, work / "root", release, kernel_identity, kernel_package,
        )
        if module_map is not None:
            available_specs = {_rpm_package_spec(identity) for identity in downloaded_identities}
            supplemental_specs, module_providers = _rpm_module_component_specs(
                module_map, work / "root", kernel_identity, release,
                required_modules, available_specs,
            )
            supplemental_identities = [
                _rpm_module_component_identity(work, manager, spec)
                for spec in supplemental_specs
            ]
            if supplemental_identities:
                _check_rpm_downgrades(work, supplemental_identities)
                supplemental_dir = work / "module-packages"
                supplemental_dir.mkdir(mode=0o700)
                supplemental_paths = _download_rpm_packages(
                    work, supplemental_dir, manager, supplemental_identities, resolve=False,
                )
                supplemental_downloaded = [
                    _package_identity_from_rpm(work, package) for package in supplemental_paths
                ]
                _check_rpm_downgrades(work, supplemental_downloaded)
                supplemental_repositories = _rpm_candidate_repositories(
                    work, manager, supplemental_downloaded,
                )
                for package, identity in zip(supplemental_paths, supplemental_downloaded):
                    package_spec = _rpm_package_spec(identity)
                    if package_spec not in supplemental_specs:
                        raise RepositoryError(
                            f"RPM downloader returned an unapproved module component {package_spec}"
                        )
                    signature = _verify_rpm_signature(work, package)
                    target = package_dir / package.name
                    if target.exists():
                        raise RepositoryError(f"duplicate RPM artifact while staging module component {package_spec}")
                    _extract_rpm(work, package, work / "root")
                    os.replace(package, target)
                    receipts.append({
                        **identity,
                        "nevra": package_spec,
                        "artifact": f"packages/{target.name}",
                        "sha256": _sha256(target),
                        "signature": signature,
                        "candidate_repositories": supplemental_repositories[package_spec],
                    })
            module_root = _rpm_staged_module_root(work / "root", release)
            _generate_module_indexes(work, work / "root", release, module_root, force=True)
            supplemental_modules = sorted(
                module for module, provision in module_providers.items()
                if "supplemental" in provision
            )
            supplemental_verification = _verify_supplemental_module_closure(
                work, work / "root", release, supplemental_modules,
            )
            module_map_receipt = {
                "artifact": f"packages/{kernel_package.name}",
                "path": module_map["artifact_member"],
                "sha256": module_map["sha256"],
                "required_modules": required_modules,
                "providers": module_providers,
                "supplemental_verification": supplemental_verification,
            }
    source = {
        "distribution": distribution,
        "manager": Path(manager["download"]).name,
        "candidate_repositories": sorted({repo for item in receipts for repo in item["candidate_repositories"]}),
        "authentication": "native repository GPG verification; RPM payload signatures rechecked",
    }
    if module_map_receipt is not None:
        source["module_package_map"] = module_map_receipt
    return source, receipts


def _rpm_architecture(work):
    architecture = _run(["rpm", "--eval", "%{_arch}"], work=work).stdout.strip()
    if not PACKAGE_RE.fullmatch(architecture):
        raise RepositoryError("native RPM did not report a valid package architecture")
    return architecture


def _rpm_python_identity(work, manager, architecture):
    identity = _rpm_best_identity(work, manager, ["python3"], architecture,
                                  "a native python3 package")
    match = re.match(r"^(\d+)\.(\d+)", identity["version"])
    if match and (int(match.group(1)), int(match.group(2))) >= (3, 7):
        return identity

    candidates = []
    for pattern in ("/usr/bin/python3.?", "/usr/bin/python3.??"):
        candidates.extend(_rpm_repoquery(work, manager, ["--whatprovides", pattern]))
    versioned = []
    for candidate in candidates:
        if candidate["architecture"] != architecture:
            continue
        match = re.fullmatch(r"python3\.(\d+)|python3(\d{1,2})", candidate["name"])
        if match:
            minor = int(match.group(1) or match.group(2))
            if minor >= 7:
                versioned.append((minor, candidate["name"]))
    if not versioned:
        raise RepositoryError("native RPM repositories do not provide Python 3.7 or newer")
    highest_minor = max(minor for minor, _ in versioned)
    names = sorted({name for minor, name in versioned if minor == highest_minor})
    if len(names) != 1:
        raise RepositoryError(f"multiple native Python {highest_minor} packages provide an interpreter: {names}")
    return _rpm_best_identity(work, manager, [names[0]], architecture,
                              f"the native Python {highest_minor} interpreter package")


def _rpm_userspace_stage(work, distribution, program_names, python_modules):
    if not shutil.which("rpm") or not shutil.which("rpmkeys"):
        raise RepositoryError("RPM userspace acquisition requires native rpm and rpmkeys tools")
    manager = _rpm_manager(work)
    architecture = _rpm_architecture(work)
    identities = {}
    path_candidates = _rpm_command_path_candidates(work, manager, program_names)
    for program in program_names:
        if program == "python3":
            identity = _rpm_python_identity(work, manager, architecture)
        else:
            identity = _rpm_command_identity(work, manager, program, architecture, path_candidates)
        identities[(identity["name"], identity["epoch"], identity["version"],
                    identity["release"], identity["architecture"])] = identity
    for module in python_modules:
        package = RPM_PYTHON_PACKAGES.get(module)
        if package is None:
            raise RepositoryError(f"no native RPM package mapping is defined for Python module {module}")
        identity = _rpm_best_identity(work, manager, [package], architecture,
                                      f"Python module {module}")
        identities[(identity["name"], identity["epoch"], identity["version"],
                    identity["release"], identity["architecture"])] = identity
    if python_modules:
        identity = _rpm_best_identity(work, manager, ["ca-certificates"], architecture,
                                      "the native CA trust bundle")
        identities[(identity["name"], identity["epoch"], identity["version"],
                    identity["release"], identity["architecture"])] = identity
    requested = list(identities.values())
    package_dir = work / "packages"
    package_dir.mkdir(mode=0o700)
    package_paths = _download_rpm_packages(work, package_dir, manager, requested)
    packages = []
    downloaded_identities = [_package_identity_from_rpm(work, path) for path in package_paths]
    _check_rpm_downgrades(work, downloaded_identities)
    candidate_repositories = _rpm_candidate_repositories(work, manager, downloaded_identities)
    for path, identity in zip(package_paths, downloaded_identities):
        signature = _verify_rpm_signature(work, path)
        packages.append({
            **identity,
            "nevra": _rpm_package_spec(identity),
            "artifact": f"packages/{path.name}",
            "sha256": _sha256(path),
            "signature": signature,
            "candidate_repositories": candidate_repositories[_rpm_package_spec(identity)],
        })
        _extract_rpm(work, path, work / "root")
    source = {
        "distribution": distribution,
        "manager": Path(manager["download"]).name,
        "candidate_repositories": sorted({repo for item in packages for repo in item["candidate_repositories"]}),
        "authentication": "native repository GPG verification; RPM payload signatures rechecked",
    }
    return source, packages


def _debian_stage(work, distribution, running_release, release):
    if not shutil.which("apt-get") or not shutil.which("dpkg-query") or not shutil.which("dpkg-deb"):
        raise RepositoryError("Debian acquisition requires the native apt-get, dpkg-query, and dpkg-deb tools")
    installed = _debian_package_owner(work, running_release)
    if not installed:
        raise RepositoryError(
            f"dpkg does not own a kernel image for {running_release}; cannot infer the native kernel package flavor"
        )
    if release == running_release:
        package = installed["name"]
    else:
        if not installed["name"].endswith(running_release):
            raise RepositoryError(
                f"cannot derive requested kernel package flavor from {installed['name']} and {running_release}"
            )
        package = installed["name"][:-len(running_release)] + release
        if installed["architecture"]:
            package = f"{package}:{installed['architecture']}"
    candidate_version = _debian_candidate_version(work, package)
    current_info = _debian_package_info(work, installed["name"])
    if current_info:
        compare = _run(["dpkg", "--compare-versions", candidate_version, "ge", current_info["version"]],
                       work=work, check=False)
        if compare.returncode:
            raise RepositoryError(f"refusing to stage Debian kernel downgrade to {release}")
    _run(["dpkg-deb", "--version"], work=work, timeout=30)
    package_versions = [(package, candidate_version)]
    for module_package in _debian_module_packages(work, package, release):
        module_version = _debian_candidate_version(work, module_package)
        pair = (module_package, module_version)
        if pair not in package_versions:
            package_versions.append(pair)
    package_dir = work / "packages"
    package_dir.mkdir(mode=0o700)
    package_paths = _apt_download(work, package_dir, package_versions)
    receipts = []
    for path in package_paths:
        info = _debian_archive_info(work, path)
        receipts.append({
            **info,
            "artifact": f"packages/{path.name}",
            "sha256": _sha256(path),
            "signature": {"verified": True, "method": "APT signed Release metadata and Packages checksums"},
            "candidate_repositories": _debian_candidate_sources(work, info["package"], info["version"]),
        })
        _extract_deb(work, path, work / "root")
    _check_deb_downgrades(work, receipts)
    source = {
        "distribution": distribution,
        "manager": "apt-get",
        "candidate_repositories": sorted({repo for item in receipts for repo in item["candidate_repositories"]}),
        "authentication": "native APT signed repository metadata and package checksums",
    }
    return source, receipts


def _debian_userspace_stage(work, distribution, program_names, python_modules):
    if not shutil.which("apt-get") or not shutil.which("dpkg-query") or not shutil.which("dpkg-deb"):
        raise RepositoryError("Debian userspace acquisition requires apt-get, dpkg-query, and dpkg-deb")
    _verify_apt_sources()
    package_names = set()
    for program in program_names:
        package = DEB_PROGRAM_PACKAGES.get(program)
        if package is None:
            raise RepositoryError(f"no native Debian package mapping is defined for command {program}")
        package_names.add(package)
    for module in python_modules:
        package = DEB_PYTHON_PACKAGES.get(module)
        if package is None:
            raise RepositoryError(f"no native Debian package mapping is defined for Python module {module}")
        package_names.add(package)
    if python_modules:
        package_names.add("ca-certificates")

    package_versions = []
    for package in sorted(package_names):
        version = _debian_candidate_version(work, package)
        installed = _debian_package_info(work, package)
        if installed:
            comparison = _run(["dpkg", "--compare-versions", version, "ge", installed["version"]],
                              work=work, check=False)
            if comparison.returncode:
                raise RepositoryError(f"refusing to stage Debian downgrade of {package}")
        package_versions.append((package, version))

    _run(["dpkg-deb", "--version"], work=work, timeout=30)
    package_dir = work / "packages"
    package_dir.mkdir(mode=0o700)
    paths = _apt_download(work, package_dir, package_versions, isolated_status=True)
    packages = []
    for path in paths:
        receipt = _debian_receipt(work, path)
        packages.append(receipt)
    _check_deb_downgrades(work, packages)
    for path in paths:
        _extract_deb(work, path, work / "root")
    source = {
        "distribution": distribution,
        "manager": "apt-get",
        "candidate_repositories": sorted({repo for item in packages for repo in item["candidate_repositories"]}),
        "authentication": "native APT signed repository metadata and package checksums",
    }
    return source, packages


def _write_receipt(work, source, release, requested_release, packages, extracted):
    receipt = {
        "schema": "native-repository-stage/v1",
        "source": source,
        "release": release,
        "requested_release": requested_release,
        "packages": packages,
        "extracted": extracted,
    }
    path = work / "publish" / ".native-repository-receipt.json"
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return receipt


def _finish_tree(work, destination, source, release, requested_release, packages, extracted):
    root = work / "root"
    if not root.is_dir():
        raise RepositoryError("package extraction did not produce a staged root")
    publish = work / "publish"
    publish.mkdir(mode=0o700)
    for child in root.iterdir():
        os.replace(child, publish / child.name)
    os.replace(work / "packages", publish / "packages")
    receipt = _write_receipt(work, source, release, requested_release, packages, extracted)
    destination.rmdir()
    try:
        os.replace(publish, destination)
    except OSError:
        destination.mkdir(mode=0o700)
        raise
    return {"source": source, "release": release, "packages": packages,
            "extracted": extracted, "receipt": ".native-repository-receipt.json"}


PROGRAM_DIRECTORIES = ("usr/bin", "usr/sbin", "bin", "sbin", "usr/libexec", "usr/lib/udev", "lib/udev")
UDEV_PROGRAM_PATHS = ("usr/lib/systemd/systemd-udevd", "lib/systemd/systemd-udevd",
                      "usr/lib/udev/udevd", "lib/udev/udevd")
CA_BUNDLE_PATHS = ("etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                   "etc/pki/tls/certs/ca-bundle.crt", "etc/ssl/certs/ca-certificates.crt",
                   "etc/ssl/cert.pem")


def _validated_requests(program_names, python_modules):
    if isinstance(program_names, (str, bytes)) or not isinstance(program_names, (list, tuple, set)):
        raise RepositoryError("program_names must be a list of native executable names")
    if isinstance(python_modules, (str, bytes)) or not isinstance(python_modules, (list, tuple, set)):
        raise RepositoryError("python_modules must be a list of native Python import names")
    programs = sorted(set(program_names))
    modules = sorted(set(python_modules))
    if not programs or "python3" not in programs:
        raise RepositoryError("native userspace staging requires python3 in program_names")
    invalid_programs = [name for name in programs if not isinstance(name, str) or not COMMAND_RE.fullmatch(name)]
    invalid_modules = [name for name in modules if not isinstance(name, str) or not PYTHON_MODULE_RE.fullmatch(name)]
    if invalid_programs or invalid_modules:
        raise RepositoryError("program or Python module name contains unsupported characters")
    return programs, modules


def _native_program(root, name):
    paths = UDEV_PROGRAM_PATHS if name == "systemd-udevd" else tuple(f"{directory}/{name}" for directory in PROGRAM_DIRECTORIES)
    for relative in paths:
        try:
            path = _staged_path(root, relative)
            mode = path.stat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISREG(mode) and mode & 0o111:
            return path
    return None


def _native_python(root):
    versioned = []
    generic = []
    for directory in ("usr/bin", "usr/local/bin", "bin", "usr/libexec"):
        try:
            base = _staged_path(root, directory)
        except FileNotFoundError:
            continue
        if not base.is_dir():
            continue
        for entry in base.iterdir():
            match = re.fullmatch(r"python3\.(\d+)|python3(\d{1,2})", entry.name)
            is_generic = entry.name == "python3"
            if not match and not is_generic:
                continue
            try:
                candidate = _staged_path(root, f"{directory}/{entry.name}")
                mode = candidate.stat().st_mode
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(mode) or not mode & 0o111:
                continue
            if match:
                versioned.append(((3, int(match.group(1) or match.group(2))), candidate))
            else:
                generic.append(candidate)
    if versioned:
        return max(versioned, key=lambda item: item[0])[1]
    return generic[0] if generic else None


def _complete_root_symlink_targets(root):
    created = []
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in ("bin", "sbin", "lib", "lib64"):
            link = Path(root) / name
            if not link.is_symlink():
                continue
            try:
                resolved = _staged_path(root, name)
            except FileNotFoundError:
                target, _ = _safe_link_target((), os.readlink(link), f"/{name}")
                resolved = _resolved_parts(root_fd, target, f"/{name}", follow_final=True, create=True)
                target_fd = _open_directory(root_fd, resolved, create=True)
                os.close(target_fd)
                created.append("/" + "/".join(target))
                continue
            if not stat.S_ISDIR(resolved.lstat().st_mode):
                raise RepositoryError(f"root layout link /{name} does not target a directory")
    finally:
        os.close(root_fd)
    return created


def _python_version(root, python, work):
    chroot = shutil.which("chroot")
    if not chroot:
        raise RepositoryError("native userspace package staging requires host coreutils providing chroot")
    inside = "/" + python.relative_to(root).as_posix()
    result = subprocess.run(
        [chroot, str(root), inside, "-I", "-S", "-c",
         "import json,sys; print(json.dumps(list(sys.version_info[:3])))"],
        cwd="/", env=_command_environment(work), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
    )
    if result.returncode:
        detail = _redact_diagnostic(result.stderr or result.stdout or f"exit status {result.returncode}")
        raise RepositoryError(f"native Python cannot run in the extracted package root: {detail}")
    try:
        version = tuple(json.loads(result.stdout))
    except (ValueError, TypeError) as error:
        raise RepositoryError("native Python returned invalid version information") from error
    if version < (3, 7):
        raise RepositoryError(f"native Python {'.'.join(map(str, version))} is older than required Python 3.7")
    return version


def _python_module_present(root, module):
    relative_module = module.split(".", 1)[0]
    for directory in ("usr/lib", "usr/lib64", "lib", "usr/local/lib"):
        try:
            base = _staged_path(root, directory)
        except FileNotFoundError:
            continue
        if not base.is_dir():
            continue
        candidates = [base / "python3" / suffix for suffix in ("site-packages", "dist-packages")]
        candidates.extend(base / child.name / suffix for child in base.iterdir()
                          if re.fullmatch(r"python3\.\d+", child.name)
                          for suffix in ("site-packages", "dist-packages"))
        for packages in candidates:
            try:
                package_root = _staged_path(root, packages.relative_to(root).as_posix())
                package = _staged_path(root, (packages / relative_module).relative_to(root).as_posix())
            except FileNotFoundError:
                try:
                    source = _staged_path(root, (packages / f"{relative_module}.py").relative_to(root).as_posix())
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(source.stat().st_mode):
                    return True
                continue
            if not package_root.is_dir():
                continue
            try:
                init = _staged_path(root, (package / "__init__.py").relative_to(root).as_posix())
                if stat.S_ISREG(init.stat().st_mode):
                    return True
            except FileNotFoundError:
                continue
    return False


def _has_ca_bundle(root):
    for relative in CA_BUNDLE_PATHS:
        try:
            path = _staged_path(root, relative)
            if stat.S_ISREG(path.stat().st_mode) and path.stat().st_size:
                return True
        except FileNotFoundError:
            continue
    return False


def _ca_bundle_receipt(root):
    for relative in CA_BUNDLE_PATHS:
        try:
            path = _staged_path(root, relative)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(path.stat().st_mode) and path.stat().st_size:
            return {"path": "/" + path.relative_to(root).as_posix(), "sha256": _sha256(path)}
    raise RepositoryError("native userspace package root has no system CA trust bundle")


def _copy_native_ca_bundle(root):
    source_root = Path("/")
    for relative in CA_BUNDLE_PATHS:
        try:
            source = _staged_path(source_root, relative, "native CA source")
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(source.stat().st_mode) or source.stat().st_size == 0:
            continue
        payload = source.read_bytes()
        target_relative = source.relative_to(source_root).as_posix()
        stream = io.BytesIO()
        info = tarfile.TarInfo(target_relative)
        info.mode = 0o644
        info.uid = info.gid = 0
        info.size = len(payload)
        info.mtime = source.stat().st_mtime
        with tarfile.open(fileobj=stream, mode="w") as archive:
            archive.addfile(info, io.BytesIO(payload))
        stream.seek(0)
        _extract_tar_stream(stream, "native CA trust bundle", root)
        return _ca_bundle_receipt(root)
    raise RepositoryError("native repository host has no configured system CA trust bundle")


def missing_userspace_requirements(sysroot, program_names, python_modules):
    """Return only missing native files, imports, or trust data from a source root."""
    programs, modules = _validated_requests(program_names, python_modules)
    root = Path(sysroot).resolve(strict=True)
    if not root.is_dir():
        raise RepositoryError("native userspace source root is not a directory")
    missing = [name for name in programs if name != "python3" and _native_program(root, name) is None]
    python = _native_python(root)
    if python is None:
        missing.append("python3>=3.7")
    else:
        try:
            if _python_version(root, python, Path(tempfile.gettempdir())) < (3, 7):
                missing.append("python3>=3.7")
        except RepositoryError as error:
            if "older than required Python" in str(error):
                missing.append("python3>=3.7")
            else:
                raise
    missing.extend(f"python:{name}" for name in modules if not _python_module_present(root, name))
    if modules and not _has_ca_bundle(root):
        missing.append("ca-certificates")
    return sorted(set(missing))


def _ensure_python_alias(root, python):
    alias_parent = _staged_path(root, "usr/bin")
    alias = alias_parent / "python3"
    relative = os.path.relpath(python, alias_parent)
    if alias.is_symlink() and os.readlink(alias) == relative:
        return relative
    if alias.exists() or alias.is_symlink():
        if alias.is_dir() and not alias.is_symlink():
            raise RepositoryError("native /usr/bin/python3 conflicts with a directory in the package root")
        alias.unlink()
    os.symlink(relative, alias)
    return relative


def _validate_userspace_root(root, program_names, python_modules, work):
    layout_directories = _complete_root_symlink_targets(root)
    missing = [name for name in program_names if _native_program(root, name) is None]
    if missing:
        raise RepositoryError("native package closure is missing requested commands: " + ", ".join(missing))
    python = _native_python(root)
    if python is None:
        raise RepositoryError("native package closure has no Python 3.7 or newer interpreter")
    alias_target = _ensure_python_alias(root, python)
    version = _python_version(root, python, work)
    missing_modules = [name for name in python_modules if not _python_module_present(root, name)]
    if missing_modules:
        raise RepositoryError("native package closure is missing Python modules: " + ", ".join(missing_modules))
    ca_bundle = None
    if python_modules:
        ca_bundle = (_ca_bundle_receipt(root) if _has_ca_bundle(root) else _copy_native_ca_bundle(root))
    if python_modules:
        interpreter = "/usr/bin/python3"
        script = "import importlib,sys; [importlib.import_module(name) for name in sys.argv[1:]]"
        if {"botocore", "urllib3"}.issubset(python_modules):
            script += "; import botocore.httpsession,urllib3.util.ssl_; assert hasattr(urllib3.util.ssl_, 'ssl')"
        chroot = shutil.which("chroot")
        result = subprocess.run(
            [chroot, str(root), interpreter, "-I", "-c", script, *python_modules],
            cwd="/", env=_command_environment(work), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=False,
        )
        if result.returncode:
            detail = _redact_diagnostic(result.stderr or result.stdout or f"exit status {result.returncode}")
            raise RepositoryError(f"native Python cannot import requested modules: {detail}")
    return {"path": "/usr/bin/python3", "version": ".".join(map(str, version)),
            "alias_target": alias_target, "ca_bundle": ca_bundle,
            "layout_directories_created": layout_directories}


def _finish_userspace(work, destination, source, programs, modules, packages, python):
    root = work / "root"
    publish = work / "publish"
    publish.mkdir(mode=0o700)
    for child in root.iterdir():
        os.replace(child, publish / child.name)
    os.replace(work / "packages", publish / "packages")
    receipt = {
        "schema": "native-userspace-stage/v1",
        "source": source,
        "program_names": programs,
        "python_modules": modules,
        "python": python,
        "packages": packages,
    }
    receipt_path = publish / ".native-userspace-receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(receipt_path, 0o600)
    destination.rmdir()
    try:
        os.replace(publish, destination)
    except OSError:
        destination.mkdir(mode=0o700)
        raise
    return {"root": str(destination), "source": source, "program_names": programs,
            "python_modules": modules, "python": python, "packages": packages,
            "receipt": ".native-userspace-receipt.json"}


def _validate_kernel_tree(root, release):
    def staged_path(relative):
        return _staged_path(root, relative, "staged kernel path")

    def is_regular(path):
        try:
            return stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size > 0
        except FileNotFoundError:
            return False

    boot_image = None
    for relative in (f"boot/vmlinuz-{release}", f"lib/modules/{release}/vmlinuz",
                     f"usr/lib/modules/{release}/vmlinuz"):
        try:
            candidate = staged_path(relative)
        except FileNotFoundError:
            continue
        if is_regular(candidate):
            boot_image = candidate
            break
    if boot_image is None:
        raise RepositoryError(f"native packages did not provide a kernel image for release {release}")
    configs = []
    for relative in (f"boot/config-{release}", f"lib/modules/{release}/config",
                     f"usr/lib/modules/{release}/config"):
        try:
            configs.append(staged_path(relative))
        except FileNotFoundError:
            pass
    if not any(is_regular(path) for path in configs):
        raise RepositoryError(f"native packages did not provide a kernel configuration for release {release}")
    module_root = None
    for relative in (f"lib/modules/{release}", f"usr/lib/modules/{release}"):
        try:
            candidate = staged_path(relative)
        except FileNotFoundError:
            continue
        try:
            if stat.S_ISDIR(candidate.lstat().st_mode):
                module_root = candidate
                break
        except FileNotFoundError:
            continue
    if module_root is None:
        raise RepositoryError(f"native packages did not provide /lib/modules/{release} or /usr/lib/modules/{release}")
    kernel_dir = None
    try:
        kernel_dir = staged_path(f"{module_root.relative_to(root).as_posix()}/kernel")
    except FileNotFoundError:
        pass
    module_files = []
    if kernel_dir is not None and stat.S_ISDIR(kernel_dir.lstat().st_mode):
        for current, directories, files in os.walk(kernel_dir, followlinks=False):
            directories[:] = [name for name in directories
                              if not (Path(current) / name).is_symlink()]
            for name in files:
                if not name.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")):
                    continue
                path = Path(current) / name
                try:
                    if stat.S_ISREG(path.lstat().st_mode):
                        module_files.append(path)
                except FileNotFoundError:
                    continue
    if not module_files:
        raise RepositoryError(f"native packages did not provide loadable modules for release {release}")
    return boot_image, module_root


def _rpm_staged_module_root(root, release):
    for relative in (f"lib/modules/{release}", f"usr/lib/modules/{release}"):
        try:
            candidate = _staged_path(root, relative, "staged kernel module root")
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(candidate.lstat().st_mode):
            return candidate
    raise RepositoryError(f"native packages did not provide /lib/modules/{release} or /usr/lib/modules/{release}")


def _generate_module_indexes(work, root, release, module_root, *, force=False):
    indexes = ("modules.dep", "modules.alias", "modules.builtin")
    index_paths = [module_root / name for name in indexes]
    if not force and all(path.exists() and stat.S_ISREG(path.lstat().st_mode) for path in index_paths):
        return
    for path in index_paths:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            path.unlink()
        elif not stat.S_ISREG(mode):
            raise RepositoryError(f"refusing non-regular kernel module index {path.name}")
    created_lib = False
    lib = root / "lib"
    if not lib.exists() and not lib.is_symlink() and module_root == root / "usr/lib/modules" / release:
        os.symlink("usr/lib", lib)
        created_lib = True
    _run(["depmod", "-b", root, release], work=work, timeout=300)
    if created_lib:
        lib.unlink()
    missing = [name for name in indexes
               if not (module_root / name).exists() or not stat.S_ISREG((module_root / name).lstat().st_mode)]
    if missing:
        raise RepositoryError(f"depmod did not create required module indexes: {', '.join(missing)}")


def stage_kernel(destination, os_release, running_release, *, requested_release=None, required_modules=()):
    """Download and extract a native kernel package closure without installing it.

    ``destination`` must be an existing empty directory owned by the caller and
    inaccessible to group or other users. The returned tree preserves package
    paths and includes the downloaded package archives and a checksum receipt.
    ``required_modules`` identifies selected maintenance modules for RPMs that
    split module payloads into versioned component packages.
    """
    _require_root()
    required_modules = _required_rpm_modules(required_modules)
    destination = _validate_destination(destination)
    distro_id, family = _distribution_values(os_release)
    _verify_local_distribution(os_release, distro_id)
    if family == "deb":
        _verify_apt_sources()
    running_release = _validate_release(running_release, "running_release")
    release = _validate_release(requested_release or running_release, "requested_release")
    work = _new_workdir(destination)
    try:
        (work / "root").mkdir(mode=0o700)
        if family == "rpm":
            source, packages = _rpm_stage(
                work, distro_id, running_release, release, required_modules=required_modules,
            )
        else:
            source, packages = _debian_stage(work, distro_id, running_release, release)
        boot_image, module_root = _validate_kernel_tree(work / "root", release)
        _generate_module_indexes(work, work / "root", release, module_root)
        extracted = [
            boot_image.relative_to(work / "root").as_posix(),
            module_root.relative_to(work / "root").as_posix(),
            *(str(path.relative_to(work / "root")) for path in sorted(module_root.glob("modules.*"))),
        ]
        result = _finish_tree(work, destination, source, release, requested_release, packages, extracted)
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def stage_userspace_packages(destination, distribution, program_names, python_modules):
    """Download and safely extract a runnable native userspace package closure.

    The returned ``root`` is the supplied destination and can be passed directly
    to ``native_payload.stage_userspace``. Package archives and their receipt
    remain under ``root/packages``; neither the host nor a package manager's
    installation database is changed.
    """
    _require_root()
    destination = _validate_destination(destination)
    distro_id, family = _distribution_values(distribution)
    _verify_local_distribution(distribution, distro_id)
    programs, modules = _validated_requests(program_names, python_modules)
    work = _new_workdir(destination, "userspace")
    try:
        (work / "root").mkdir(mode=0o700)
        if family == "rpm":
            source, packages = _rpm_userspace_stage(work, distribution, programs, modules)
        else:
            source, packages = _debian_userspace_stage(work, distribution, programs, modules)
        python = _validate_userspace_root(work / "root", programs, modules, work)
        return _finish_userspace(work, destination, source, programs, modules, packages, python)
    finally:
        shutil.rmtree(work, ignore_errors=True)


__all__ = ["RepositoryError", "missing_userspace_requirements", "stage_kernel",
           "stage_userspace_packages"]

