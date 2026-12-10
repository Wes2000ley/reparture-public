#!/usr/bin/env python3
"""Build a maintenance base from the target distribution's native packages."""

import argparse
import ast
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

from donors import resolve_uuid
from native_repositories import (RepositoryError, missing_userspace_requirements,
                                 stage_kernel, stage_userspace_packages)
from native_payload import dracut_install_command, dracut_installer_help, dracut_installer_path
from repart import (LOCAL_IMAGE_LIMIT, block_sysfs_path, disk_path, load_plan, require,
                    resolved_members, signatures)


SOURCE = Path(__file__).resolve().parent
BOOT_SCRIPTS = (("maintenance-init", "init"), ("dhcp", "usr/lib/repart/dhcp"))
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
RELEASE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*\Z")
MODULE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*\Z")
RPM_DISTROS = {"almalinux", "amzn", "centos", "fedora", "ol", "rhel", "rocky"}
DEB_DISTROS = {"debian", "ubuntu"}
RUNTIME_FILES = ("bootstrap.py", "donors.py", "filesystems.py", "inventory.py", "prepare.py",
                 "lvm.py", "partition_table.py", "production.py", "repart.py", "s3_store.py")


def command_env():
    return {"PATH": SYSTEM_PATH, "LC_ALL": "C"}


def run(*arguments, env=None, check=True, **keywords):
    return subprocess.run([str(arg) for arg in arguments], env=command_env() if env is None else env,
                          check=check, **keywords)


def safe_path(root, relative):
    root = root.resolve(strict=True)
    path = Path(relative)
    require(not path.is_absolute() and ".." not in path.parts,
            f"invalid path within native package root: {relative}")
    candidate = root / path
    for _ in range(40):
        parts = candidate.relative_to(root).parts
        current = root
        for index, part in enumerate(parts):
            current /= part
            if current.is_symlink():
                link = Path(os.readlink(current))
                target = (root / link.relative_to("/") if link.is_absolute()
                          else current.parent / link)
                candidate = Path(os.path.normpath(target / Path(*parts[index + 1:])))
                require(candidate == root or root in candidate.parents,
                        f"{root / relative} resolves outside the native package root")
                break
        else:
            return candidate.resolve(strict=True)
    raise ValueError(f"{root / relative} has too many symbolic links")


def native_distribution(root):
    values = {}
    for line in safe_path(root, "etc/os-release").read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"ID", "VERSION_ID", "ID_LIKE", "PLATFORM_ID"}:
            decoded = shlex.split(value)
            require(len(decoded) == 1, f"invalid {key} in the target os-release")
            values[key.lower()] = decoded[0]
    require(values.get("id") in RPM_DISTROS | DEB_DISTROS and values.get("version_id"),
            "the native builder needs a recognized target distribution and version in /etc/os-release")
    return values


def first_file(root, paths, description):
    for path in paths:
        try:
            candidate = safe_path(root, path)
        except FileNotFoundError:
            continue
        if candidate.is_file():
            return candidate
    raise ValueError(f"{description} is unavailable under {root}")


def versions_key(release):
    return tuple(int(part) if part.isdecimal() else part
                 for part in re.split(r"([0-9]+)", release))


def kernel_family(release):
    if ".uek" in release:
        return "uek"
    if release.endswith((".x86_64", ".aarch64")):
        return release.rpartition(".")[0].rpartition(".")[2].split("_", 1)[0]
    return release.rpartition("-")[2]


def installed_candidates(root, running_release, requested_release=None):
    if requested_release is not None:
        return [requested_release]
    installed = set()
    for directory in ("lib/modules", "usr/lib/modules"):
        try:
            path = safe_path(root, directory)
        except FileNotFoundError:
            continue
        installed.update(item.name for item in path.iterdir()
                         if item.is_dir() and RELEASE_NAME.fullmatch(item.name))
    installed.discard(running_release)
    alternatives = sorted((release for release in installed
                           if kernel_family(release) == kernel_family(running_release)),
                          key=versions_key, reverse=True)
    return [running_release, *alternatives]


@dataclass(frozen=True)
class Kernel:
    root: Path
    release: str
    image: Path
    modules: Path
    config: Path


def discover_kernel(root, release, *, efi=False, fips=False):
    require(RELEASE_NAME.fullmatch(release), f"invalid native kernel release {release!r}")
    module_path = next((path for path in (f"lib/modules/{release}", f"usr/lib/modules/{release}")
                        if (root / path).is_dir()), None)
    require(module_path, f"kernel {release} has no matching module tree")
    modules = safe_path(root, module_path)
    image = first_file(root, (f"{module_path}/vmlinuz", f"boot/vmlinuz-{release}"),
                       f"kernel image for {release}")
    config = first_file(root, (f"{module_path}/config", f"boot/config-{release}"),
                        f"kernel configuration for {release}")
    with image.open("rb") as stream:
        stream.seek(0x202)
        require(stream.read(4) == b"HdrS", f"{image} is not an x86 Linux boot-protocol image")
    needed = {"CONFIG_BLK_DEV_INITRD=y", "CONFIG_DEVTMPFS=y", "CONFIG_RD_GZIP=y"}
    if efi:
        needed.add("CONFIG_EFI_STUB=y")
    if fips:
        needed.add("CONFIG_CRYPTO_FIPS=y")
    missing = sorted(needed - set(config.read_text(encoding="ascii").splitlines()))
    require(not missing, f"native kernel {release} lacks {', '.join(missing)}")
    require((modules / "modules.builtin").is_file(),
            f"native kernel {release} lacks the built-in module inventory")
    return Kernel(root, release, image, modules, config)


def package_owner(kernel, distribution):
    paths = ["/" + source.relative_to(kernel.root).as_posix()
             for source in (kernel.image, kernel.modules / "modules.builtin")]
    if distribution["id"] in RPM_DISTROS:
        receipt = []
        for path in paths:
            query = ("rpm", "--root", kernel.root, "-qf", "--qf",
                     "%{NAME} %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n", path)
            owners = run(*query, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.splitlines()
            require(owners and all(line.split()[0].startswith(("kernel", "linux-kernel"))
                                   for line in owners),
                    f"{path} is not owned by an installed native kernel RPM")
            receipt.extend(owners)
    else:
        names = []
        for path in paths:
            # dpkg records package paths as installed, even when /lib is a
            # symlink to /usr/lib and discovery has resolved the module path.
            candidates = [path]
            if path.startswith("/usr/lib/modules/"):
                alias = path[len("/usr"):]
                try:
                    if safe_path(kernel.root, alias[1:]) == kernel.root / path[1:]:
                        candidates.append(alias)
                except FileNotFoundError:
                    pass
            owners = []
            for candidate in candidates:
                query = ("dpkg-query", "--admindir", kernel.root / "var/lib/dpkg", "-S", candidate)
                try:
                    owners = run(*query, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True).stdout.splitlines()
                except subprocess.CalledProcessError as error:
                    if error.returncode != 1:
                        raise
                else:
                    break
            owners = [entry.partition(": ")[0] for entry in owners]
            require(owners and all(name.startswith(("linux-image-", "linux-modules-"))
                                   for name in owners),
                    f"{path} is not owned by an installed native kernel DEB")
            names.extend(owners)
        receipt = run("dpkg-query", "--admindir", kernel.root / "var/lib/dpkg", "-W",
                      "-f=${db:Status-Status} ${binary:Package}=${Version}\n", *sorted(set(names)),
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.splitlines()
        require(receipt and all(line.startswith("installed ") for line in receipt),
                "the selected native kernel DEB packages are not installed")
    return {"source": "installed", "kernel_release": kernel.release,
            "packages": sorted(set(receipt))}


def fat_nls_modules(codepage, iocharset):
    modules = set()
    if codepage is not None:
        require(re.fullmatch(r"[1-9][0-9]{0,4}", str(codepage)), f"invalid FAT code page: {codepage!r}")
        modules.add(f"nls_cp{codepage}")
    if iocharset is not None:
        require(isinstance(iocharset, str) and MODULE_NAME.fullmatch(iocharset),
                f"invalid FAT IO charset: {iocharset!r}")
        modules.add(f"nls_{iocharset}")
    return modules


def plan_modules(plan):
    filesystems = plan["filesystems"].values()
    types = {filesystem["type"] for filesystem in filesystems}
    guard = plan.get("security", {}).get("root_growth_guard")
    if guard:
        types.add(guard["type"])
    production_grub = plan["boot"].get("production_grub")
    if production_grub is not None:
        require(plan["boot"]["mode"] == "bios" and isinstance(production_grub, dict)
                and isinstance(production_grub.get("filesystem"), str)
                and production_grub["filesystem"] in {"xfs", "ext4"},
                "the approved BIOS production GRUB filesystem is invalid")
        types.add(production_grub["filesystem"])
    modules = (types & {"xfs", "ext4", "vfat"}) | {"loop"}
    donor = plan["donor"]
    if (plan["boot"]["mode"] == "uefi" or plan["recovery"]["source"] == "local"
            or donor.get("auth_source_uuid")):
        modules.add("vfat")
    for filesystem in filesystems:
        if filesystem["type"] == "vfat":
            options = filesystem.get("mount_options", {})
            modules.update(fat_nls_modules(options.get("codepage"), options.get("iocharset")))
    if plan["boot"]["mode"] == "uefi":
        modules.add("efivarfs")
    if plan.get("lvm"):
        modules.add("dm_mod")
    if donor["type"] == "nfs" or plan.get("capacity_scratch") is not None:
        modules.update(("nfs", "nfsv4"))
    if donor["type"] == "smb":
        modules.add("cifs")
    return modules


def host_requirements(plan):
    disks = [target for _, target in resolved_members(plan)]
    selector = plan["boot"].get("selector")
    if selector:
        disks.append(disk_path(selector["disk"]))
    donor = plan["donor"]
    devices = [block_sysfs_path(target) for target in disks]
    volumes = [(plan["recovery"].get("uuid"), "maintenance image"),
               (donor.get("auth_source_uuid"), "donor credentials")]
    if donor["type"] in {"local", "usb"}:
        volumes.append((donor["uuid"], "donor"))
    extra_filesystems = set()
    for identifier, role in volumes:
        if identifier:
            volume = resolve_uuid(identifier, role=role)
            devices.append(block_sysfs_path(volume))
            kind = signatures(volume).get("TYPE")
            if kind in {"ext4", "vfat", "xfs"}:
                extra_filesystems.add(kind)
    if donor["type"] not in {"local", "usb"} or plan.get("capacity_scratch") is not None:
        selected = []
        for interface in sorted(Path("/sys/class/net").iterdir()):
            if (interface / "device").exists():
                address = (interface / "address").read_text().strip()
                if plan["network"].get("mac", address) == address:
                    selected.append(interface / "device")
        require(len(selected) == 1, "select the maintenance Ethernet interface using network.mac")
        devices.extend(selected)
    drivers = set()
    for device in devices:
        drivers.update(active_drivers(device))
    return extra_filesystems, drivers


def active_drivers(device):
    root = Path("/sys/devices")
    path = device.resolve(strict=True)
    require(root in path.parents, f"cannot locate the hardware path of {device}")
    drivers = set()
    for parent in (path, *path.parents):
        if parent == root:
            break
        driver = parent / "driver"
        module = driver / "module"
        alias = parent / "modalias"
        if module.exists():
            drivers.add((module.resolve().name, None))
        elif driver.exists() and alias.is_file():
            # Built-in drivers need not appear under driver/module in sysfs.
            name = driver.resolve().name.replace("-", "_")
            if name not in {"pcieport", "bridge"}:
                drivers.add((name, alias.read_text().strip()))
    require(drivers, f"no storage or network driver could be identified for {device}")
    return drivers


def module_probe(kernel, *arguments):
    return subprocess.run(["modprobe", "-C", "/dev/null", "-d", str(kernel.root), "-S", kernel.release,
                           *arguments], env=command_env(), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def kernel_filesystem_modules(kernel, modules):
    required = set(modules)
    if "vfat" in required:
        # FAT requests these NLS tables at mount time, outside its module dependency list.
        config = kernel.config.read_text(encoding="ascii")
        codepage = re.search(r"^CONFIG_FAT_DEFAULT_CODEPAGE=([0-9]+)$", config, re.MULTILINE)
        iocharset = re.search(r'^CONFIG_FAT_DEFAULT_IOCHARSET="([^"]+)"$', config, re.MULTILINE)
        require(codepage and iocharset, f"native kernel {kernel.release} does not record its default FAT encodings")
        required.update(fat_nls_modules(codepage[1], iocharset[1]))
    return required


def kernel_dependencies(kernel, modules, drivers):
    require((kernel.modules / "modules.dep.bin").is_file(),
            f"kernel {kernel.release} is missing its dependency index; acquire complete matched modules")
    selected = kernel_filesystem_modules(kernel, modules)
    for name, alias in sorted(drivers, key=lambda driver: (driver[0], driver[1] or "")):
        probe = module_probe(kernel, "--ignore-install", "--show-depends", name)
        if probe.returncode == 0 and probe.stdout.strip():
            selected.add(name)
        elif alias:
            matches = module_probe(kernel, "--resolve-alias", alias)
            aliases = matches.stdout.splitlines()
            require(matches.returncode == 0 and aliases and all(MODULE_NAME.fullmatch(item) for item in aliases),
                    f"native kernel {kernel.release} cannot resolve the active driver {name} ({alias})")
            selected.update(aliases)
        else:
            raise ValueError(f"native kernel {kernel.release} lacks the active driver {name}")
    for module in sorted(selected):
        probe = module_probe(kernel, "--ignore-install", "--show-depends", module)
        require(probe.returncode == 0 and probe.stdout.strip(),
                f"native kernel {kernel.release} cannot load required module {module}")
    return selected


def _stage_legacy_modules(kernel, destination, modules, firmware_directories):
    paths = set()
    for module in modules:
        probe = module_probe(kernel, "--ignore-install", "--show-depends", module)
        require(probe.returncode == 0 and probe.stdout.strip(),
                f"native kernel {kernel.release} cannot resolve the module files for {module}")
        for line in probe.stdout.splitlines():
            action, _, filename = line.rstrip().partition(" ")
            if action == "builtin":
                continue
            path = Path("/" + filename.lstrip("/"))
            require(action == "insmod" and filename.startswith("/") and kernel.root in path.parents,
                    f"unexpected native modprobe output while resolving {module}: {line}")
            source = safe_path(kernel.root, path.relative_to(kernel.root))
            require(kernel.modules in source.parents and source.is_file(),
                    f"{module} resolves outside the selected kernel's module tree")
            paths.add(source)

    firmware = set()
    for source in sorted(paths):
        target = destination / source.relative_to(kernel.root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        output = run("modinfo", "-F", "firmware", source, text=True, stdout=subprocess.PIPE).stdout
        firmware.update(line for line in output.splitlines() if line)
    for pattern in firmware:
        require(not Path(pattern).is_absolute() and ".." not in Path(pattern).parts,
                f"kernel module declares an invalid firmware path: {pattern}")
    if not firmware:
        return
    for directory in firmware_directories:
        try:
            root = safe_path(kernel.root, directory.relative_to(kernel.root))
        except FileNotFoundError:
            continue
        for pattern in sorted(firmware):
            for path in sorted(root.glob(pattern)):
                source = safe_path(kernel.root, path.relative_to(kernel.root))
                if source.is_file():
                    target = destination / path.relative_to(kernel.root)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)


def stage_modules(kernel, destination, modules):
    builtin_modules = {
        Path(entry).stem.replace("-", "_")
        for entry in (kernel.modules / "modules.builtin").read_text(encoding="ascii").splitlines()
    }
    loadable_modules = sorted(name for name in modules if name.replace("-", "_") not in builtin_modules)
    if loadable_modules:
        firmware = kernel.root / "lib/firmware"
        firmware_directories = (
            firmware / "updates" / kernel.release, firmware / "updates",
            firmware / kernel.release, firmware,
        )
        installer = dracut_installer_path()
        if "--kerneldir" in dracut_installer_help(installer):
            environment = command_env()
            environment["DRACUT_FIRMWARE_PATH"] = ":".join(map(str, firmware_directories))
            command = dracut_install_command(kernel.root, destination, installer)
            run(*command, "--kerneldir", kernel.modules, "-m", *loadable_modules, env=environment)
        else:
            # Older native dracut can stage executables but delegates modules to kmod.
            _stage_legacy_modules(kernel, destination, loadable_modules, firmware_directories)
    target = destination / kernel.modules.relative_to(kernel.root)
    target.mkdir(parents=True, exist_ok=True)
    for name in ("modules.builtin", "modules.builtin.modinfo", "modules.order"):
        source = kernel.modules / name
        if source.is_file():
            shutil.copyfile(source, target / name)
    run("depmod", "-b", destination, kernel.release)
    for module in loadable_modules:
        probe = run("chroot", destination, "modprobe", "-S", kernel.release, "--show-depends", module,
                    check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        require(probe.returncode == 0 and any(line.startswith("insmod ") for line in probe.stdout.splitlines()),
                f"the staged native userspace cannot resolve loadable module {module}: {probe.stderr.strip()}")
    config = destination / "etc/repart/early-modules"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("".join(module + "\n" for module in loadable_modules), encoding="ascii")


def stage_boot_scripts(root):
    for name, relative in BOOT_SCRIPTS:
        target = root / relative
        shutil.copy2(SOURCE / name, target)
        target.chmod(0o755)


def stage_recovery_cli(root):
    packaging = SOURCE / "packaging"
    if packaging.is_dir():
        launcher, version = packaging / "reparture", packaging / "VERSION"
    else:
        prefix = SOURCE.parents[1]
        launcher = prefix / "bin/reparture"
        version = prefix / "share/reparture/VERSION"
    receipts = {}
    for source, relative, mode in (
        (launcher, "usr/bin/reparture", 0o755),
        (version, "usr/share/reparture/VERSION", 0o644),
    ):
        require(source.is_file(), f"the Reparture CLI or version metadata is missing at {source}")
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(mode)
        receipts[source.name] = measured(target)
        require(receipts[source.name] == measured(source), f"Reparture source changed while staging {source}")
    run("chroot", root, "/usr/bin/reparture", "version", stdout=subprocess.PIPE)
    run("chroot", root, "/usr/bin/reparture", "status", "--help", stdout=subprocess.PIPE)
    run("chroot", root, "/usr/bin/reparture", "resume", "--help", stdout=subprocess.PIPE)
    run("chroot", root, "/usr/bin/reparture", "cleanup", "--help", stdout=subprocess.PIPE)
    run("chroot", root, "/usr/bin/reparture", "apply", "--help", stdout=subprocess.PIPE)
    run("chroot", root, "/usr/bin/reparture", "bootstrap", "candidate", "--help", stdout=subprocess.PIPE)
    return receipts


def stage_reparture(root):
    app = root / "usr/lib/repart"
    app.mkdir(parents=True, exist_ok=True)
    stage_boot_scripts(root)
    for name in RUNTIME_FILES:
        shutil.copy2(SOURCE / name, app / name)
    for name in ("bios_platform.py", "recovery_artifacts.py"):
        source = SOURCE / name
        if source.is_file():
            shutil.copy2(source, app / name)
    return stage_recovery_cli(root)


def measured(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return {"bytes": path.stat().st_size, "sha256": checksum.hexdigest()}


def native_archive(root, output):
    listing = run("find", ".", "-print0", cwd=root, stdout=subprocess.PIPE).stdout
    names = b"\0".join(sorted(filter(None, listing.split(b"\0")))) + b"\0"
    with output.open("wb") as destination:
        archiver = subprocess.Popen(
            ["cpio", "--quiet", "--null", "--reproducible", "--owner=0:0", "-o", "-H", "newc"],
            cwd=root, env=command_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        compressor = subprocess.Popen(
            ["gzip", "-n", "-6"], env=command_env(), stdin=archiver.stdout,
            stdout=destination, stderr=subprocess.PIPE,
        )
        archiver.stdout.close()
        _, archive_error = archiver.communicate(input=names)
        _, compression_error = compressor.communicate()
    require(archiver.returncode == 0,
            f"native initramfs archiving failed: {archive_error.decode(errors='replace')[-1000:]}")
    require(compressor.returncode == 0,
            f"native initramfs compression failed: {compression_error.decode(errors='replace')[-1000:]}")
    run("gzip", "-t", output)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def executable_workspace(cleanup, publication, output_parent):
    if not os.statvfs(output_parent).f_flag & os.ST_NOEXEC:
        return publication

    unavailable = [f"{output_parent} is mounted noexec"]
    for parent in map(Path, ("/run", "/var/tmp", "/var/lib", "/tmp")):
        try:
            filesystem = os.statvfs(parent)
            if filesystem.f_flag & (os.ST_NOEXEC | os.ST_RDONLY):
                unavailable.append(f"{parent} is mounted noexec or read-only")
                continue
            if filesystem.f_bavail == 0:
                unavailable.append(f"{parent} has no available space")
                continue
            return Path(cleanup.enter_context(tempfile.TemporaryDirectory(
                prefix=".repart-native-", dir=parent)))
        except OSError as error:
            unavailable.append(f"{parent}: {error.strerror or error}")
    raise ValueError("native image staging needs writable executable space. "
                     + "; ".join(unavailable)
                     + ". Choose an output directory on a writable executable filesystem with room for staging.")


def write_base(generation, root, kernel, distribution, package_receipt, modules, userspace, plan, cli_sources):
    staged_modules = [*RUNTIME_FILES]
    staged_modules.extend(name for name in ("bios_platform.py", "recovery_artifacts.py")
                          if (SOURCE / name).is_file())
    for name in staged_modules:
        staged = root / "usr/lib/repart" / name
        require(measured(staged) == measured(SOURCE / name),
                f"Reparture source changed while staging {name}; restart the native build")
        ast.parse(staged.read_text(encoding="utf-8"), filename=name)
    for name, relative in BOOT_SCRIPTS:
        staged = root / relative
        require(measured(staged) == measured(SOURCE / name),
                f"Reparture source changed while staging {name}; restart the native build")
        require(stat.S_IMODE(staged.stat().st_mode) == 0o755,
                f"native initramfs boot script is not executable: {name}")
    shutil.copyfile(kernel.image, generation / "vmlinuz")
    native_archive(root, generation / "base.img")
    artifacts = {name: measured(generation / name) for name in ("vmlinuz", "base.img")}
    total = sum(artifact["bytes"] for artifact in artifacts.values())
    require(total <= LOCAL_IMAGE_LIMIT, f"native maintenance base exceeds 256 MiB ({total} bytes)")
    expanded = int(run("du", "-sb", root, stdout=subprocess.PIPE).stdout.split()[0])
    source_names = [*RUNTIME_FILES, "native_image.py", "native_payload.py", "make-image.sh",
                    "maintenance-init", "dhcp"]
    source_names.extend(name for name in ("bios_platform.py", "recovery_artifacts.py",
                                          "native_repositories.py")
                        if (SOURCE / name).is_file())
    source_names = sorted(set(source_names))
    manifest = {
        "version": 1, "native_distribution": distribution, "kernel_release": kernel.release,
        "crypto_profile": plan["maintenance"]["crypto_policy"],
        "kernel_packages": package_receipt, "kernel_config": measured(kernel.config),
        "userspace": userspace, "modules": sorted(modules), "compression": "gzip",
        "expanded_initramfs_bytes": expanded, "artifacts": artifacts,
        "sources": {**{name: measured(SOURCE / name) for name in source_names}, **cli_sources},
    }
    (generation / "image.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8")
    artifacts["image.json"] = measured(generation / "image.json")
    (generation / "SHA256SUMS").write_text(
        "".join(f"{value['sha256']}  {name}\n" for name, value in artifacts.items()), encoding="ascii")
    for path in generation.iterdir():
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    sync_directory(generation)
    print(f"repart: native maintenance kernel {kernel.release}; {total} base bytes", flush=True)


def build(plan_path, output, sysroot, running_release=None, requested_release=None, drivers=()):
    from native_payload import required_program_names, required_python_modules, stage_userspace

    require(platform.machine() == "x86_64", "the current BIOS and UEFI adapters target x86-64")
    sysroot = Path(sysroot).resolve(strict=True)
    plan = load_plan(plan_path)
    distribution = native_distribution(sysroot)
    approved = plan.get("production_distribution")
    require(isinstance(approved, dict) and
            approved.get("id") == distribution["id"] and
            approved.get("version_id") == distribution["version_id"] and
            RELEASE_NAME.fullmatch(approved.get("running_kernel", "")),
            "the approved production distribution or kernel is unavailable; compile a native plan on the target")
    crypto_profile = plan["maintenance"]["crypto_policy"]
    modules = plan_modules(plan)
    hardware_drivers = set()
    if sysroot == Path("/"):
        extra_filesystems, hardware_drivers = host_requirements(plan)
        modules.update(extra_filesystems)
    else:
        require(running_release and drivers,
                "an offline native package root needs the target's running release and observed hardware drivers")
    require(all(MODULE_NAME.fullmatch(module) for module in drivers),
            "the explicit hardware module list contains an invalid name")
    hardware_drivers.update((driver, None) for driver in drivers)
    running_release = running_release or platform.release()
    require(RELEASE_NAME.fullmatch(running_release), "invalid target running kernel release")
    require(running_release == approved["running_kernel"],
            "the native target kernel changed since plan approval; compile a new plan")

    output = Path(output).absolute()
    require(not os.path.lexists(output), f"the native generation already exists at {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as cleanup:
        publication = Path(cleanup.enter_context(tempfile.TemporaryDirectory(
            prefix=".repart-native-", dir=output.parent)))
        work = executable_workspace(cleanup, publication, output.parent)
        errors = []
        repository_modules = modules | {name for name, _ in hardware_drivers}
        for release in installed_candidates(sysroot, running_release, requested_release):
            try:
                kernel = discover_kernel(sysroot, release, efi=plan["boot"]["mode"] == "uefi",
                                         fips=crypto_profile == "fips")
                if release == running_release and distribution["id"] == "ol":
                    repository_modules.update(kernel_filesystem_modules(kernel, modules))
                receipt = package_owner(kernel, distribution)
                selected = kernel_dependencies(kernel, modules, hardware_drivers)
                break
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                errors.append(f"{release}: {exc}")
        else:
            require(sysroot == Path("/"),
                    "no qualified installed native kernel: " + "; ".join(errors))
            package_root = work / "kernel"
            package_root.mkdir(mode=0o700)
            print("repart: installed native kernels did not qualify: " + "; ".join(errors), flush=True)
            receipt = stage_kernel(package_root, distribution, running_release,
                                    requested_release=requested_release, required_modules=repository_modules)
            kernel = discover_kernel(package_root, receipt["release"],
                                     efi=plan["boot"]["mode"] == "uefi", fips=crypto_profile == "fips")
            selected = kernel_dependencies(kernel, modules, hardware_drivers)
            receipt["kernel_release"] = kernel.release

        root = work / "root"
        root.mkdir(mode=0o700)
        programs = required_program_names(plan)
        python_modules = required_python_modules(plan)
        missing = missing_userspace_requirements(sysroot, programs, python_modules)
        userspace_root = sysroot
        acquisition = {"source": "installed"}
        if missing:
            package_root = work / "userspace"
            package_root.mkdir(mode=0o700)
            print("repart: acquiring native userspace packages for missing "
                  + ", ".join(missing), flush=True)
            staged = stage_userspace_packages(package_root, distribution, programs, python_modules)
            userspace_root = Path(staged["root"])
            acquisition = {key: value for key, value in staged.items()
                           if key not in {"root", "receipt"}}
            acquisition["missing_installed_requirements"] = missing
        userspace = stage_userspace(userspace_root, root, plan)
        userspace["acquisition"] = acquisition
        stage_modules(kernel, root, selected)
        for directory in ("dev", "proc", "sys", "run", "tmp", "etc/repart"):
            (root / directory).mkdir(parents=True, exist_ok=True)
        (root / "tmp").chmod(0o1777)
        cli_sources = stage_reparture(root)
        generation = publication / "generation"
        generation.mkdir(mode=0o700)
        write_base(generation, root, kernel, distribution, receipt, selected, userspace, plan, cli_sources)
        require(not os.path.lexists(output), f"the native generation already exists at {output}")
        generation.rename(output)
        sync_directory(output.parent)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, help="compiled transaction plan")
    parser.add_argument("output", type=Path, help="new base generation directory")
    parser.add_argument("--kernel-release", help="require one exact native release")
    parser.add_argument("--driver", action="append", default=[], help="add an observed target hardware driver")
    parser.add_argument("--sysroot", type=Path, default=Path("/"),
                        help="trusted offline root of the production distribution")
    parser.add_argument("--running-release", help="target kernel release when using an offline root")
    arguments = parser.parse_args(argv)
    try:
        build(arguments.plan, arguments.output, arguments.sysroot, arguments.running_release,
              arguments.kernel_release, arguments.driver)
    except (OSError, ValueError, RepositoryError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"repart: {exc}\n")


if __name__ == "__main__":
    main()
