#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Collect a read-only Linux storage and recovery inventory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit


SCHEMA = "linux-storage-inventory/v1"
EFI_SYSTEM_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
BIOS_BOOT_GUID = "21686148-6449-6e6f-744e-656564454649"
EFI_SECURE_BOOT = Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_SETUP_MODE = Path("/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c")
COMMON_LSBLK_COLUMNS = "NAME,TYPE,PKNAME,SIZE,PARTTYPE,PARTUUID,FSTYPE,UUID,LABEL,MOUNTPOINT"


class Collector:
    """Run bounded, read-only probes and retain their outcome for each finding."""

    def __init__(self, runner=None, root=Path("/")):
        self.runner = runner or subprocess.run
        self.root = Path(root)
        self.commands = {}

    def command(self, name, arguments, *, timeout=15):
        key = name
        if key in self.commands:
            return self.commands[key]
        executable = shutil.which(arguments[0])
        if not executable:
            result = {"status": "prerequisite_missing", "error": f"{arguments[0]} is not installed"}
            self.commands[key] = result
            return result
        try:
            completed = self.runner(
                [executable, *arguments[1:]],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                env={
                    "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
                    "LC_ALL": "C",
                    "SYSTEMD_PAGER": "cat",
                },
            )
            result = {
                "status": "ok" if completed.returncode == 0 else "failed",
                "returncode": completed.returncode,
                "stdout": completed.stdout or "",
                "stderr": completed.stderr or "",
            }
        except (OSError, subprocess.TimeoutExpired) as error:
            result = {"status": "failed", "error": str(error)}
        self.commands[key] = result
        return result

    def field(self, name, value, *, status="supported", source=(), errors=()):
        return {
            "status": status,
            "value": value,
            "source": list(source),
            "errors": list(errors),
        }

    def probe(self, name, arguments, parse, *, timeout=15):
        result = self.command(name, arguments, timeout=timeout)
        if result["status"] == "prerequisite_missing":
            return self.field(name, None, status="prerequisite_missing",
                              errors=[result["error"]])
        if result["status"] == "failed":
            detail = result.get("error") or result.get("stderr") or f"exit status {result['returncode']}"
            return self.field(name, None, status="unknown", source=[name], errors=[detail.strip()])
        try:
            output = result["stdout"] if result["stdout"].strip() else result["stderr"]
            return self.field(name, parse(output), source=[name])
        except (ValueError, IndexError, KeyError, TypeError, json.JSONDecodeError) as error:
            return self.field(name, None, status="unknown", source=[name], errors=[str(error)])

    def file_field(self, path, parser):
        path = self.root / str(path).lstrip("/")
        name = f"file:{path}"
        try:
            return self.field(name, parser(path.read_text()), source=[str(path)])
        except (OSError, UnicodeError, ValueError) as error:
            status = "unknown" if path.exists() else "unsupported"
            return self.field(name, None, status=status, source=[str(path)], errors=[str(error)])

    def host(self):
        os_release = self.file_field("/etc/os-release", self.parse_os_release)
        virtualization = self.probe(
            "systemd-detect-virt", ["systemd-detect-virt"],
            lambda text: text.strip() or "none", timeout=8,
        )
        if virtualization["status"] == "unknown" and "microsoft-standard-wsl" in (
            self.read_text(self.root / "proc/sys/kernel/osrelease") or ""
        ).lower():
            virtualization = self.field(
                "systemd-detect-virt", "wsl", status="supported",
                source=["/proc/sys/kernel/osrelease"],
            )
        package_managers = {
            name: shutil.which(name)
            for name in ("rpm", "dpkg-query", "apk", "pacman")
            if shutil.which(name)
        }
        grub_tool = next((tool for tool in ("grub2-install", "grub-install", "grub2-mkimage", "grub-mkimage")
                          if shutil.which(tool)), "grub2-install")
        versions = {}
        for name, command in (
            ("kernel", ["uname", "-r"]),
            ("architecture", ["uname", "-m"]),
            ("grub", [grub_tool, "--version"]),
            ("efibootmgr", ["efibootmgr", "--version"]),
            ("dracut", ["dracut", "--version"]),
            ("sfdisk", ["sfdisk", "--version"]),
            ("xfsprogs", ["xfs_info", "-V"]),
            ("e2fsprogs", ["e2fsck", "-V"]),
            ("dosfstools", ["fsck.fat", "--version"]),
            ("lvm2", ["lvm", "version"]),
        ):
            versions[name] = self.probe(f"version:{name}", command, lambda text: text.splitlines()[0].strip())
        return {
            "distribution": os_release,
            "virtualization": virtualization,
            "machine": {
                key: self.read_text(self.root / "sys/class/dmi/id" / filename)
                for key, filename in (
                    ("vendor", "sys_vendor"), ("product", "product_name"),
                    ("product_version", "product_version"), ("board", "board_name"),
                )
            },
            "versions": versions,
            "package_managers": package_managers,
            "available_build_tools": {
                name: shutil.which(name)
                for name in (
                    "grub2-mkimage", "grub2-mkstandalone", "grub-mkimage", "grub-mkstandalone",
                    "ukify", "dracut", "mkinitcpio",
                    "mkfs.xfs", "xfsdump", "xfsrestore", "xfs_copy", "mke2fs", "e2fsck",
                    "mkfs.fat", "fsck.fat", "sfdisk", "sgdisk", "parted", "rsync", "tar",
                    "rclone", "curl", "efibootmgr", "sbsign", "btrfs", "cryptsetup",
                    "mdadm", "mokutil", "getenforce", "aa-status",
                )
            },
        }

    @staticmethod
    def parse_os_release(text):
        result = {}
        for line in text.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key in {"ID", "ID_LIKE", "NAME", "VERSION", "VERSION_ID", "PRETTY_NAME"}:
                parts = shlex.split(value, comments=False)
                result[key.lower()] = " ".join(parts) if parts else ""
        return result

    @staticmethod
    def recursive_nodes(nodes, parent=None):
        flattened = []
        for node in nodes:
            result = dict(node)
            result["_parent"] = parent
            flattened.append(result)
            flattened.extend(Collector.recursive_nodes(node.get("children") or [], node.get("path")))
        return flattened

    def secure_boot(self):
        efi_root = self.root / "sys/firmware/efi"
        if not efi_root.exists():
            osrelease = (self.read_text(self.root / "proc/sys/kernel/osrelease") or "").lower()
            virtualization = self.command("systemd-detect-virt", ["systemd-detect-virt"])
            kind = virtualization.get("stdout", "").strip().lower()
            if "microsoft-standard-wsl" in osrelease or kind in {
                "docker", "lxc", "openvz", "podman", "systemd-nspawn", "wsl"
            }:
                reason = ("WSL does not expose the host firmware mode or Secure Boot variables"
                          if kind == "wsl" or "microsoft-standard-wsl" in osrelease else
                          f"{kind} does not expose the host firmware mode or Secure Boot variables")
                return self.field(
                    "firmware", {"mode": "unknown", "secure_boot": "unknown"}, status="unknown",
                    source=["/sys/firmware/efi", "/proc/sys/kernel/osrelease"],
                    errors=[reason],
                )
            return self.field("firmware", {"mode": "bios", "secure_boot": "not_applicable"},
                              source=["/sys/firmware/efi"])
        values = {"mode": "uefi"}
        errors = []
        for key, path in (("secure_boot", EFI_SECURE_BOOT), ("setup_mode", EFI_SETUP_MODE)):
            try:
                raw = (self.root / path.relative_to("/")).read_bytes()
                if len(raw) < 5:
                    raise ValueError("EFI variable is shorter than its attributes and value")
                if raw[4] not in (0, 1):
                    raise ValueError("EFI variable value is not a boolean")
                values[key] = bool(raw[4])
            except OSError as error:
                values[key] = "unknown"
                errors.append(f"{path}: {error}")
            except ValueError as error:
                values[key] = "unknown"
                errors.append(f"{path}: {error}")
        return self.field("firmware", values, source=["/sys/firmware/efi", str(EFI_SECURE_BOOT),
                                                       str(EFI_SETUP_MODE)], errors=errors)

    def firmware(self):
        details = self.secure_boot()
        if details["value"]["mode"] == "bios":
            details["value"]["boot_entries"] = None
            details["value"]["boot_entries_status"] = "not_applicable"
            return details
        boot_entries = self.probe(
            "efibootmgr", ["efibootmgr", "-v"], lambda text: self.parse_boot_entries(text),
            timeout=12,
        )
        details["value"]["boot_entries"] = boot_entries["value"]
        details["errors"].extend(boot_entries["errors"])
        details["source"].extend(boot_entries["source"])
        details["value"]["boot_entries_status"] = boot_entries["status"]
        return details

    @staticmethod
    def parse_boot_entries(text):
        entries = []
        for line in text.splitlines():
            match = re.match(r"^(Boot[0-9A-Fa-f]{4})(\*)?\s+(.+)$", line)
            if match:
                entries.append({
                    "id": match[1][4:].upper(),
                    "active": bool(match[2]),
                    "description": match[3].split("\t", 1)[0],
                    "device_path": match[3].split("\t", 1)[1] if "\t" in match[3] else None,
                })
            elif line.startswith(("BootOrder:", "BootNext:", "BootCurrent:")):
                key, value = line.split(":", 1)
                entries.append({"setting": key, "value": value.strip()})
        return entries

    def device_tree(self):
        result = self.command("lsblk:extended", [
            "lsblk", "--json", "--bytes", "--paths", "--output",
            COMMON_LSBLK_COLUMNS.replace(",MOUNTPOINT", ",MOUNTPOINTS") + ",PATH,START,PTTYPE",
        ])
        if result["status"] != "ok" and "stdout" in result:
            result = self.command("lsblk:portable", [
                "lsblk", "--json", "--bytes", "--paths", "--output", COMMON_LSBLK_COLUMNS,
            ])
        if result["status"] != "ok":
            detail = result.get("error") or result.get("stderr") or f"exit status {result['returncode']}"
            return [], self.field("lsblk", [], status="unknown", source=["lsblk"], errors=[detail.strip()])
        try:
            tree = json.loads(result["stdout"]).get("blockdevices", [])
            self.normalize_device_paths(tree)
            return tree, self.field("lsblk", tree, source=["lsblk"])
        except (ValueError, TypeError) as error:
            return [], self.field("lsblk", [], status="unknown", source=["lsblk"], errors=[str(error)])

    def normalize_device_paths(self, nodes):
        for node in nodes:
            name = node.get("path") or node.get("name")
            if name:
                node["path"] = name if name.startswith("/") else "/dev/" + name
            parent = node.get("pkname")
            if parent and not parent.startswith("/"):
                node["pkname"] = "/dev/" + parent
            size = node.get("size")
            if isinstance(size, str) and size.isdigit():
                node["size"] = int(size)
            if node.get("type") == "part" and name and node.get("start") is None:
                start = self.read_text(self.root / "sys/class/block" / Path(name).name / "start")
                if start is not None:
                    node["start"] = int(start)
            self.normalize_device_paths(node.get("children") or [])

    def by_id(self, device):
        directory = self.root / "dev/disk/by-id"
        try:
            links = []
            for item in directory.iterdir():
                try:
                    if item.resolve(strict=True) == Path(device).resolve(strict=True):
                        links.append(item.name)
                except OSError:
                    continue
            return links
        except OSError:
            return []

    def udev_properties(self, device):
        result = self.command(
            f"udev:{device}", ["udevadm", "info", "--query=property", f"--name={device}"], timeout=8,
        )
        if result["status"] != "ok":
            return {}
        allowed = {"DEVPATH", "ID_BUS", "ID_MODEL", "ID_MODEL_ID", "ID_PATH", "ID_REVISION", "ID_SERIAL",
                   "ID_SERIAL_SHORT", "ID_TYPE", "ID_VENDOR", "ID_VENDOR_ID", "ID_WWN", "ID_WWN_WITH_EXTENSION"}
        return {key: value for line in result["stdout"].splitlines() if "=" in line
                for key, value in [line.split("=", 1)] if key in allowed}

    def disk_table(self, device, logical_sector=None):
        table_field = self.probe(
            f"sfdisk:{device}", ["sfdisk", "--json", device],
            lambda text: self.parse_sfdisk(text, device, logical_sector),
        )
        if table_field["status"] == "supported" and table_field["value"].get("label") == "gpt":
            verify = self.probe(
                f"sgdisk:{device}", ["sgdisk", "--verify", device],
                lambda text: text.strip() or "GPT verification completed without diagnostics",
                timeout=25,
            )
            table_field["value"]["gpt_verification"] = verify
            if verify["status"] != "supported":
                detail = "; ".join(verify["errors"]) or "primary and backup GPT copies could not be compared"
                table_field["errors"].append(f"primary and backup GPT verification is incomplete: {detail}")
        return table_field

    def partition_view(self, device, table_field, flattened):
        table = table_field["value"]
        if not table:
            return self.field("partition_view", None, status="unknown",
                              source=["sfdisk", "lsblk"], errors=["partition geometry is unavailable"])
        nodes = [
            node for node in flattened
            if node.get("_parent") == device and node.get("type") == "part"
        ]
        kernel_by_number = {}
        for node in nodes:
            match = re.search(r"(\d+)$", Path(node.get("path", "")).name)
            if not match or int(match[1]) in kernel_by_number:
                return self.field(
                    "partition_view", None, status="unknown", source=["sfdisk", "lsblk"],
                    errors=[f"kernel partition numbers are missing or duplicated on {device}"],
                )
            kernel_by_number[int(match[1])] = node
        partitions = []
        errors = []
        for part in table["partitions"]:
            node = kernel_by_number.get(part["number"])
            if not node:
                errors.append(f"partition {part['number']} is absent from the kernel device tree")
                continue
            start = node.get("start")
            size = node.get("size")
            if (not isinstance(start, int) or not isinstance(size, int)
                    or start * 512 != part["start_sector"] * table["logical_sector_size"]
                    or size != part["size_sectors"] * table["logical_sector_size"]):
                errors.append(f"partition {part['number']} kernel geometry disagrees with sfdisk")
            partuuid = node.get("partuuid")
            if part.get("partuuid") and partuuid and partuuid.lower() != part["partuuid"].lower():
                errors.append(f"partition {part['number']} kernel PARTUUID disagrees with sfdisk")
            partitions.append({"number": part["number"], "kernel_start_512_byte_sectors": start,
                               "kernel_size_bytes": size, "partuuid": partuuid})
        if len(kernel_by_number) != len(table["partitions"]):
            errors.append("sfdisk and lsblk report different partition counts")
        return self.field(
            "partition_view",
            {"status": "matched" if not errors else "mismatch", "partitions": partitions},
            status="supported" if not errors else "unknown",
            source=["sfdisk", "lsblk"], errors=errors,
        )

    def mbr_boot_record(self, device):
        try:
            fd = os.open(device, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                sector = os.pread(fd, 512, 0)
            finally:
                os.close(fd)
            if len(sector) != 512:
                raise ValueError("disk did not return a complete 512-byte MBR sector")
            signature = sector[510:512] == b"\x55\xaa"
            result = {
                "signature_valid": signature,
                "boot_code_sha256": hashlib.sha256(sector[:440]).hexdigest(),
                "grub_core_sector": None,
            }
            if signature and b"GRUB" in sector[:440]:
                result["grub_core_sector"] = int.from_bytes(sector[0x5C:0x64], "little")
            return self.field("mbr", result, source=[device, "sector 0"])
        except (OSError, ValueError) as error:
            return self.field("mbr", None, status="unknown", source=[device], errors=[str(error)])

    @staticmethod
    def parse_sfdisk(text, expected_device, logical_sector=None):
        partition_table = json.loads(text)["partitiontable"]
        if partition_table.get("label") not in {"gpt", "dos"}:
            raise ValueError(f"unsupported partition-table label {partition_table.get('label')!r}")
        sector = partition_table.get("sectorsize")
        if sector is None and partition_table.get("unit") == "sectors":
            sector = logical_sector
        if type(sector) is not int or sector not in (512, 4096):
            raise ValueError("logical sector size could not be established as 512 or 4096 bytes")
        first = partition_table.get("firstlba")
        last = partition_table.get("lastlba")
        if partition_table["label"] == "gpt" and (
            type(first) is not int or type(last) is not int or first < 2 or last < first
        ):
            raise ValueError("sfdisk reported invalid GPT usable-sector bounds")
        reported = os.path.realpath(partition_table.get("device", ""))
        expected = os.path.realpath(expected_device)
        if reported != expected:
            raise ValueError("sfdisk reported a different disk than the selected device")
        partitions = []
        for partition in partition_table.get("partitions", []):
            path = partition["node"]
            name = Path(path).name
            suffix = re.search(r"(\d+)$", name)
            number = int(suffix[1]) if suffix else None
            start = partition.get("start")
            size = partition.get("size")
            if (number is None or type(start) is not int or type(size) is not int
                    or start < 0 or size <= 0):
                raise ValueError(f"sfdisk reported invalid partition geometry for {path}")
            partitions.append({
                "path": path,
                "number": number,
                "start_sector": start,
                "size_sectors": size,
                "end_sector_exclusive": start + size if isinstance(start, int) and isinstance(size, int) else None,
                "type": partition.get("type", "").lower(),
                "partuuid": partition.get("uuid", "").lower() or None,
                "name": partition.get("name"),
                "attributes": partition.get("attrs"),
                "bootable": bool(partition.get("bootable", False)),
            })
        partitions.sort(key=lambda part: (part["start_sector"] is None, part["start_sector"] or 0))
        numbers = [part["number"] for part in partitions]
        if len(numbers) != len(set(numbers)):
            raise ValueError("sfdisk reported duplicate partition numbers")
        if partition_table["label"] == "gpt":
            identifiers = [part["partuuid"] for part in partitions if part["partuuid"]]
            if len(identifiers) != len(set(identifiers)):
                raise ValueError("sfdisk reported duplicate GPT partition GUIDs")
            for part in partitions:
                end = part["end_sector_exclusive"]
                if part["start_sector"] < first or end > last + 1:
                    raise ValueError(f"GPT partition {part['number']} exceeds the usable-sector bounds")
            ordered = sorted(partitions, key=lambda part: part["start_sector"])
            if any(left["end_sector_exclusive"] > right["start_sector"]
                   for left, right in zip(ordered, ordered[1:])):
                raise ValueError("GPT partitions overlap")
        return {
            "device": reported,
            "label": partition_table["label"],
            "disk_id": (partition_table.get("id") or "").lower() or None,
            "logical_sector_size": sector,
            "first_usable_sector": partition_table.get("firstlba"),
            "last_usable_sector": partition_table.get("lastlba"),
            "partitions": partitions,
        }

    @staticmethod
    def parse_block_geometry(text):
        values = [int(line) for line in text.splitlines()]
        if len(values) != 3:
            raise ValueError("blockdev returned an unexpected number of geometry values")
        logical, physical, size = values
        if (logical <= 0 or physical <= 0 or size <= 0 or size % logical
                or physical % logical):
            raise ValueError("blockdev reported inconsistent disk geometry")
        return {"logical_sector_bytes": logical, "physical_sector_bytes": physical, "size_bytes": size}

    def mounts(self):
        columns = ["--output", "SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,FSROOT"]
        def parse(text):
            return json.loads(text).get("filesystems", [])
        mounts = self.probe("findmnt", ["findmnt", "--json", "--real", *columns], parse)
        if any("--real" in error and "unrecognized option" in error for error in mounts["errors"]):
            mounts = self.probe("findmnt:portable", ["findmnt", "--json", *columns], parse)
        namespace = self.file_field(
            "/proc/self/mounts",
            lambda _: os.readlink(self.root / "proc/self/ns/mnt"),
        )
        namespaces = self.probe(
            "lsns", ["lsns", "--json", "--type", "mnt", "--output", "NS,TYPE,PATH,NPROCS"],
            lambda text: json.loads(text).get("namespaces", []),
        )
        return {
            "mounts": mounts,
            "current_mount_namespace": namespace,
            "mount_namespaces": namespaces,
        }

    def networks(self):
        link = self.probe("ip:link", ["ip", "-details", "-json", "link"],
                          lambda text: json.loads(text), timeout=10)
        addresses = self.probe("ip:address", ["ip", "-json", "address"],
                               lambda text: json.loads(text), timeout=10)
        routes = self.probe("ip:route", ["ip", "-json", "route", "show", "table", "all"],
                            lambda text: json.loads(text), timeout=10)
        interfaces = []
        link_values = link["value"] if isinstance(link["value"], list) else []
        address_values = addresses["value"] if isinstance(addresses["value"], list) else []
        address_map = {item.get("ifindex"): item.get("addr_info", []) for item in address_values}
        for item in link_values:
            name = item.get("ifname")
            if not name:
                continue
            base = self.root / "sys/class/net" / name
            device = (base / "device").resolve() if (base / "device").exists() else None
            interfaces.append({
                "ifindex": item.get("ifindex"),
                "name": name,
                "type": item.get("link_type"),
                "kind": (item.get("linkinfo") or {}).get("info_kind"),
                "flags": item.get("flags"),
                "state": item.get("operstate"),
                "mtu": item.get("mtu"),
                "mac_address": item.get("address"),
                "master": item.get("master"),
                "addresses": address_map.get(item.get("ifindex"), []),
                "pci_device": str(device) if device else None,
                "driver": self.read_link(base / "device/driver"),
                "modalias": self.read_text(base / "device/modalias"),
            })
        resolver = self.file_field("/etc/resolv.conf", self.parse_resolv_conf)
        network_manager = self.probe(
            "nmcli:devices", ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
            lambda text: [
                {"device": fields[0], "type": fields[1], "state": fields[2],
                 "connection": fields[3] if len(fields) > 3 else None}
                for line in text.splitlines() for fields in [line.split(":", 3)] if len(fields) >= 3
            ],
            timeout=10,
        )
        return {"interfaces": self.field("ip", interfaces,
                                         status="supported" if link["status"] == "supported" else link["status"],
                                         source=link["source"], errors=link["errors"]),
                "routes": routes,
                "resolver": resolver,
                "network_manager_devices": network_manager,
                "proxies": self.proxy_settings()}

    def proxy_settings(self):
        proxies = {}
        for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            value = os.environ.get(key)
            if not value:
                continue
            try:
                parsed = urlsplit(value if "://" in value else "http://" + value)
                proxies[key.lower()] = {
                    "scheme": parsed.scheme,
                    "host": parsed.hostname,
                    "port": parsed.port,
                    "credentials": "configured" if parsed.username or parsed.password else "none",
                }
            except ValueError:
                proxies[key.lower()] = {"status": "configured_but_unparseable"}
        bypass = os.environ.get("NO_PROXY") or os.environ.get("no_proxy")
        if bypass:
            proxies["no_proxy"] = [host.strip() for host in bypass.split(",") if host.strip()]
        return self.field(
            "proxy_environment", proxies,
            status="supported" if proxies else "unknown",
            source=["process proxy variables"],
            errors=[] if proxies else ["no process proxy variables are configured"],
        )

    @staticmethod
    def parse_resolv_conf(text):
        result = {"nameservers": [], "search": [], "options": []}
        for line in text.splitlines():
            fields = line.partition("#")[0].split()
            if not fields:
                continue
            if fields[0] == "nameserver" and len(fields) >= 2:
                result["nameservers"].append(fields[1])
            elif fields[0] in {"search", "domain"}:
                result["search"].extend(fields[1:])
            elif fields[0] == "options":
                result["options"].extend(fields[1:])
        return result

    def storage_stack(self, tree):
        lvm = self.probe(
            "lvm:pvs", ["pvs", "--readonly", "--reportformat", "json",
                        "-o", "pv_name,pv_uuid,pv_size,pv_free,vg_name"],
            lambda text: json.loads(text).get("report", []),
            timeout=20,
        )
        dm = self.probe("dmsetup", ["dmsetup", "ls", "--tree", "--noheadings"],
                        lambda text: [line.strip() for line in text.splitlines() if line.strip()])
        mdstat = self.file_field("/proc/mdstat", lambda text: text)
        flattened = self.recursive_nodes(tree)
        relationships = [
            {key: item.get(key) for key in ("path", "type", "pkname", "parttype", "partuuid", "fstype", "uuid")}
            for item in flattened if item.get("type") not in {"disk", "part", "loop"}
        ]
        return {"block_device_relationships": relationships, "lvm": lvm, "device_mapper": dm, "mdraid": mdstat}

    def filesystems(self, mounts):
        entries = []
        for mount in mounts:
            source = mount.get("source")
            kind = mount.get("fstype")
            path = mount.get("target")
            if kind not in {"xfs", "ext2", "ext3", "ext4", "vfat", "btrfs"}:
                continue
            features = {}
            if kind == "xfs" and path:
                features["native_geometry"] = self.probe(
                    f"xfs_info:{path}", ["xfs_info", path], lambda text: text.strip(), timeout=10,
                )
            elif kind in {"ext2", "ext3", "ext4"} and source and source.startswith("/dev/"):
                features["ext_features"] = self.probe(
                    f"tune2fs:{source}", ["tune2fs", "-l", source],
                    lambda text: {key.strip(): value.strip() for line in text.splitlines() if ":" in line
                                  for key, value in [line.split(":", 1)]
                                  if key.strip() in {"Filesystem features", "Filesystem UUID", "Filesystem volume name",
                                                     "Block count", "Block size", "Inode count", "Inode size",
                                                     "Reserved block count", "Default mount options"}},
                    timeout=15,
                )
            elif kind == "vfat" and source and source.startswith("/dev/"):
                features["fat_geometry"] = self.probe(
                    f"fsck.fat:{source}", ["fsck.fat", "-b", "-n", "-v", "--", source],
                    self.parse_fat_geometry, timeout=15,
                )
            elif kind == "btrfs" and path:
                features["devices"] = self.probe(
                    f"btrfs-show:{path}", ["btrfs", "filesystem", "show", "--raw", path],
                    lambda text: text.strip(), timeout=15,
                )
                features["usage"] = self.probe(
                    f"btrfs-usage:{path}", ["btrfs", "filesystem", "usage", "--raw", path],
                    lambda text: text.strip(), timeout=15,
                )
            entries.append({
                "source": source,
                "target": path,
                "type": kind,
                "options": mount.get("options"),
                "root": mount.get("fsroot"),
                "features": features,
            })
        return entries

    @staticmethod
    def parse_fat_geometry(output):
        geometry = {}
        fields = {
            "sector_size": r"^\s*(\d+) bytes per logical sector$",
            "cluster_size": r"^\s*(\d+) bytes per cluster$",
            "reserved_sectors": r"^\s*(\d+) reserved sectors$",
            "fat_count": r"^\s*(\d+) FATs?, \d+ bit entries$",
            "fat_type": r"^\s*\d+ FATs?, (\d+) bit entries$",
            "fat_size": r"^\s*\d+ bytes per FAT \(= (\d+) sectors\)$",
            "data_start": r"^Data area starts at byte \d+ \(sector (\d+)\)$",
            "total_sectors": r"^\s*(\d+) sectors total$",
        }
        for key, pattern in fields.items():
            match = re.search(pattern, output, re.MULTILINE)
            if not match or int(match[1]) == 0:
                raise ValueError(f"fsck.fat did not report a valid {key}")
            geometry[key] = int(match[1])
        geometry["sectors_per_cluster"] = geometry["cluster_size"] // geometry["sector_size"]
        return geometry

    def security_state(self):
        selinux = self.probe(
            "getenforce", ["getenforce"], lambda text: text.strip().lower(), timeout=8,
        )
        apparmor = self.file_field(
            "/sys/module/apparmor/parameters/enabled",
            lambda text: {"enabled": text.strip().upper() == "Y", "raw": text.strip()},
        )
        fips = self.file_field(
            "/proc/sys/crypto/fips_enabled",
            lambda text: {"enabled": text.strip() == "1", "raw": text.strip()},
        )
        lsm = self.file_field("/sys/kernel/security/lsm", lambda text: text.strip().split(","))
        lockdown = self.file_field("/sys/kernel/security/lockdown", self.lockdown_mode)
        ima = self.file_field("/sys/kernel/security/ima/policy", self.ima_policy)
        evm = self.file_field("/sys/kernel/security/evm", lambda text: int(text.strip(), 0))
        tpm = [device.name for device in sorted((self.root / "sys/class/tpm").glob("tpm[0-9]*"))]
        services = {}
        for unit in ("apparmor.service", "auditd.service", "fapolicyd.service", "usbguard.service"):
            services[unit] = self.probe(
                f"systemctl:{unit}",
                ["systemctl", "show", "--property=LoadState", "--property=ActiveState",
                 "--property=UnitFileState", unit],
                lambda text: dict(line.split("=", 1) for line in text.splitlines() if "=" in line),
                timeout=8,
            )
        audit = self.probe("auditctl:status", ["auditctl", "-s"],
                           lambda text: dict(fields for line in text.splitlines()
                                             for fields in [line.split(None, 1)] if len(fields) == 2),
                           timeout=8)
        return {"selinux": selinux, "apparmor": apparmor, "fips": fips,
                "active_lsms": lsm, "lockdown": lockdown, "ima_policy": ima, "evm_state": evm,
                "tpm_devices": self.field("tpm", tpm, source=["/sys/class/tpm"]),
                "audit": audit, "policy_services": services}

    @staticmethod
    def lockdown_mode(text):
        selected = re.search(r"\[(none|integrity|confidentiality)\]", text)
        if not selected:
            raise ValueError("kernel lockdown mode is unavailable")
        return selected[1]

    @staticmethod
    def ima_policy(text):
        rules = [line.split() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        return {"rules": len(rules), "measures": any(rule[0] == "measure" for rule in rules),
                "appraises": any(rule[0] == "appraise" for rule in rules)}

    def boot(self, disks=(), firmware=None):
        errors = []
        modules = {}
        for platform_dir in ("/usr/lib/grub", "/usr/lib64/grub", "/boot/grub2", "/boot/grub"):
            path = self.root / platform_dir.lstrip("/")
            if path.is_dir():
                try:
                    files = list(path.iterdir())
                    modules[platform_dir] = {
                        "files": sorted(item.name for item in files),
                        "bytes": sum(item.stat().st_size for item in files if item.is_file()),
                    }
                except OSError as error:
                    errors.append(f"{path}: {error}")
        boot_files = []
        for base in ("/boot", "/boot/efi/EFI", "/boot/EFI", "/efi/EFI"):
            directory = self.root / base.lstrip("/")
            if directory.is_dir():
                try:
                    for path in directory.rglob("*"):
                        try:
                            if path.is_file():
                                boot_files.append({
                                    "path": "/" + str(path.relative_to(self.root)),
                                    "bytes": path.stat().st_size,
                                })
                        except OSError as error:
                            errors.append(f"{path}: {error}")
                except OSError as error:
                    errors.append(f"{directory}: {error}")
        esp_partitions = []
        bios_boot_partitions = []
        mbr_embedding_regions = []
        for disk in disks:
            table = disk["partition_table"]["value"]
            if not table:
                continue
            children = {
                int(match[1]): node for node in disk["partitions"]
                for match in [re.search(r"(\d+)$", Path(node.get("path", "")).name)]
                if match
            }
            for part in table["partitions"]:
                node = children.get(part["number"], {})
                mountpoints = node.get("mountpoints", node.get("mountpoint"))
                if isinstance(mountpoints, str):
                    mountpoints = [mountpoints]
                if not isinstance(mountpoints, list):
                    mountpoints = []
                mountpoints = [path for path in mountpoints if isinstance(path, str) and path.startswith("/")]
                item = {
                    "disk": disk["path"],
                    "disk_guid": table.get("disk_id"),
                    "path": part["path"],
                    "partition_number": part["number"],
                    "partuuid": part.get("partuuid"),
                    "start_sector": part["start_sector"],
                    "size_sectors": part["size_sectors"],
                    "logical_sector_bytes": table["logical_sector_size"],
                    "filesystem_type": node.get("fstype"),
                    "filesystem_uuid": node.get("uuid"),
                    "label": node.get("label"),
                    "mountpoints": mountpoints,
                }
                if part.get("type", "").lower() == EFI_SYSTEM_GUID:
                    for mountpoint in mountpoints:
                        try:
                            item["free_bytes"] = shutil.disk_usage(
                                self.root / mountpoint.lstrip("/")
                            ).free
                            break
                        except OSError as error:
                            errors.append(f"ESP {part['path']} mount {mountpoint}: {error}")
                    esp_partitions.append(item)
                elif part.get("type", "").lower() == BIOS_BOOT_GUID:
                    bios_boot_partitions.append(item)
            if table["label"] == "dos":
                starts = [part["start_sector"] for part in table["partitions"]]
                if starts:
                    first = min(starts)
                    mbr_embedding_regions.append({
                        "disk": disk["path"],
                        "disk_id": table.get("disk_id"),
                        "start_sector": 1,
                        "end_sector_exclusive": first,
                        "logical_sector_bytes": table["logical_sector_size"],
                        "nominal_bytes": max(0, first - 1) * table["logical_sector_size"],
                        "reservation_status": "unreserved and requires bootloader-aware inspection",
                    })
        return {
            "grub_locations": modules,
            "boot_files": boot_files,
            "boot_files_status": "supported" if not errors else "unknown",
            "errors": errors,
            "efi_system_partitions": esp_partitions,
            "bios_boot_partitions": bios_boot_partitions,
            "mbr_embedding_regions": mbr_embedding_regions,
            "efi_boot_entries": firmware if firmware is not None else self.firmware(),
            "vfat_mounts": self.probe(
                "findmnt:vfat", ["findmnt", "--json", "--types", "vfat", "--output", "SOURCE,TARGET,FSTYPE,OPTIONS"],
                lambda text: json.loads(text).get("filesystems", []),
            ),
        }

    def docker_storage(self):
        socket = self.root / "run/docker.sock"
        if not socket.is_socket():
            return self.field("docker_storage", None, status="unsupported", source=[str(socket)],
                              errors=["no local Docker engine socket"])
        docker = ["docker", "--host", f"unix://{socket}"]
        engine = self.probe("docker:storage", [*docker, "info", "--format",
            '{"driver":{{json .Driver}},"root":{{json .DockerRootDir}},"driver_status":{{json .DriverStatus}}}'],
            json.loads)
        volumes = self.probe("docker:volumes", [*docker, "volume", "ls", "--format",
            '{"name":{{json .Name}},"driver":{{json .Driver}}}'],
            lambda output: [json.loads(line) for line in output.splitlines() if line])
        ids = self.probe("docker:containers", [*docker, "container", "ls", "-aq", "--no-trunc"],
                         lambda output: output.split())
        if ids["status"] != "supported":
            containers = ids
        elif not ids["value"]:
            containers = self.field("container_mounts", [], source=["docker:containers"])
        else:
            containers = self.probe("docker:mounts", [*docker, "container", "inspect", "--format",
                '{"id":{{json .Id}},"mounts":{{json .Mounts}}}', *ids["value"]],
                lambda output: [json.loads(line) for line in output.splitlines() if line])
        findings = {"engine": engine, "named_volumes": volumes, "container_mounts": containers}
        status = "supported" if all(value["status"] == "supported" for value in findings.values()) else "partial"
        return self.field("docker_storage", findings, status=status, source=[str(socket)])

    def workloads(self, mounts):
        services = self.probe(
            "systemd:services", ["systemctl", "list-units", "--type=service", "--state=running",
                                 "--no-legend", "--no-pager"],
            lambda text: [line.split()[0] for line in text.splitlines() if line.split()],
        )
        timers = self.probe(
            "systemd:timers", ["systemctl", "list-timers", "--all", "--no-legend", "--no-pager"],
            lambda text: [line.split()[-1] for line in text.splitlines() if line.split()],
        )
        services_found = services["value"] if isinstance(services["value"], list) else []
        hints = []
        patterns = {
            "database": r"postgres|mariadb|mysql|mongod|redis|cockroach|cassandra",
            "container": r"docker|containerd|podman|kubelet|crio",
            "audit": r"auditd",
        }
        for category, pattern in patterns.items():
            matched = sorted(name for name in services_found if re.search(pattern, name, re.IGNORECASE))
            hints.append({"category": category, "services": matched,
                          "status": "supported" if matched else "unknown"})
        persistent = [
            {"source": mount.get("source"), "target": mount.get("target"), "type": mount.get("fstype")}
            for mount in mounts if mount.get("target", "").startswith((
                "/var/lib/postgresql", "/var/lib/mysql", "/var/lib/mariadb", "/var/lib/docker",
                "/var/lib/containers", "/var/lib/kubelet", "/var/log/audit",
            ))
        ]
        return {
            "service_units": services,
            "scheduled_timers": timers,
            "service_hints": hints,
            "known_data_mounts": persistent,
            "docker_storage": self.docker_storage(),
            "coverage_note": "Confirm all application paths and the ownership of external volumes before planning.",
        }

    def collect(self):
        host = self.host()
        firmware = self.firmware()
        tree, tree_field = self.device_tree()
        disks, errors = self.disks_from_tree(tree)
        mounts = self.mounts()
        mount_list = mounts["mounts"]["value"] if isinstance(mounts["mounts"]["value"], list) else []
        collection_errors = (
            tree_field["errors"] + errors + mounts["mounts"]["errors"] + mounts["mount_namespaces"]["errors"]
        )
        return {
            "schema": SCHEMA,
            "observed_at_unix": int(time.time()),
            "host": host,
            "firmware": firmware,
            "disks": disks,
            "mount_topology": mounts,
            "filesystems": self.filesystems(self.recursive_mounts(mount_list)),
            "storage_stack": self.storage_stack(tree),
            "network": self.networks(),
            "security": self.security_state(),
            "boot": self.boot(disks, firmware),
            "workloads": self.workloads(self.recursive_mounts(mount_list)),
            "collection": {
                "status": "complete" if not collection_errors else "partial",
                "errors": collection_errors,
                "commands": {
                    name: {key: value for key, value in result.items() if key not in {"stdout", "stderr"}}
                    for name, result in sorted(self.commands.items())
                },
            },
        }

    def disks_from_tree(self, tree):
        flattened = self.recursive_nodes(tree)
        disks = []
        errors = []
        for node in flattened:
            if node.get("type") not in {"disk", "loop"} or not node.get("path"):
                continue
            device = node["path"]
            properties = self.udev_properties(device)
            geometry = self.probe(
                f"blockdev:{device}", ["blockdev", "--getss", "--getpbsz", "--getsize64", device],
                self.parse_block_geometry, timeout=8,
            )
            table = self.disk_table(device, (geometry["value"] or {}).get("logical_sector_bytes"))
            errors.extend(f"{device}: {error}" for error in table["errors"])
            geometry_errors = []
            if geometry["status"] == "supported":
                measured = geometry["value"]
                if node.get("size") != measured["size_bytes"]:
                    geometry_errors.append("lsblk and blockdev report different disk capacities")
                if table["value"] and measured["logical_sector_bytes"] != table["value"]["logical_sector_size"]:
                    geometry_errors.append("blockdev and sfdisk report different logical sector sizes")
                if table["value"] and measured["size_bytes"] % table["value"]["logical_sector_size"]:
                    geometry_errors.append("disk capacity is not aligned to the partition-table sector size")
                if table["value"]:
                    sector = table["value"]["logical_sector_size"]
                    disk_sectors = measured["size_bytes"] // sector
                    if table["value"]["label"] == "gpt" and table["value"]["last_usable_sector"] >= disk_sectors - 1:
                        geometry_errors.append("GPT last usable sector overlaps the backup GPT header")
                    if any(part["end_sector_exclusive"] > disk_sectors
                           for part in table["value"]["partitions"]):
                        geometry_errors.append("a partition exceeds the reported disk capacity")
            else:
                geometry_errors.extend(geometry["errors"])
            geometry_check = self.field(
                "disk_geometry",
                {"status": "matched" if not geometry_errors else "mismatch"},
                status="supported" if not geometry_errors else "unknown",
                source=["lsblk", "blockdev", "sfdisk"], errors=geometry_errors,
            )
            errors.extend(f"{device}: {error}" for error in geometry_errors)
            view = self.partition_view(device, table, flattened)
            errors.extend(f"{device}: {error}" for error in view["errors"])
            holders_path = self.root / "sys/class/block" / Path(device).name / "holders"
            try:
                holders = sorted(item.name for item in holders_path.iterdir()) if holders_path.is_dir() else []
                holders_status = "supported"
            except OSError as error:
                holders = []
                holders_status = "unknown"
                errors.append(f"{device}: could not read block holders: {error}")
            children = [self.public_node(item) for item in flattened if item.get("_parent") == device]
            disks.append({
                "path": device,
                "device_type": node.get("type"),
                "capacity_bytes": node.get("size"),
                "stable_ids": {
                    "by_id": self.by_id(device),
                    "udev": properties,
                    "gpt_disk_guid": (
                        table["value"].get("disk_id")
                        if table["value"] and table["value"].get("label") == "gpt" else None
                    ),
                    "mbr_disk_signature": (
                        table["value"].get("disk_id")
                        if table["value"] and table["value"].get("label") == "dos" else None
                    ),
                },
                "block_geometry": geometry,
                "geometry_check": geometry_check,
                "partition_table": table,
                "mbr_boot_record": self.mbr_boot_record(device),
                "partition_view": view,
                "holders": holders,
                "holders_status": holders_status,
                "partitions": children,
            })
        return disks, errors

    @staticmethod
    def public_node(node):
        return {key: value for key, value in node.items() if not key.startswith("_")}

    @staticmethod
    def recursive_mounts(nodes):
        result = []
        for node in nodes:
            entry = dict(node)
            children = entry.pop("children", [])
            result.append(entry)
            result.extend(Collector.recursive_mounts(children))
        return result

    @staticmethod
    def read_link(path):
        try:
            return os.readlink(path)
        except OSError:
            return None

    @staticmethod
    def read_text(path):
        try:
            return Path(path).read_text().strip()
        except OSError:
            return None


def collect_inventory(runner=None, root=Path("/")):
    """Public API for the CLI and planner."""
    return Collector(runner=runner, root=root).collect()


def human_report(inventory):
    host = inventory["host"]["distribution"]
    distribution = host["value"] if host["status"] == "supported" else {}
    firmware = inventory["firmware"]["value"]
    lines = [
        f"Storage inventory {inventory['schema']}",
        f"Host: {distribution.get('pretty_name', distribution.get('name', 'unknown Linux'))}",
        f"Kernel: {inventory['host']['versions']['kernel']['value'] or 'unknown'}",
        f"Firmware: {firmware.get('mode', 'unknown')}, Secure Boot: {firmware.get('secure_boot', 'unknown')}",
        f"Inventory status: {inventory['collection']['status']}",
    ]
    if not inventory["disks"]:
        lines.append("Disks: unknown, lsblk did not provide a readable device tree")
    for disk in inventory["disks"]:
        table = disk["partition_table"]["value"]
        guid = (disk["stable_ids"]["udev"].get("ID_WWN")
                or disk["stable_ids"]["udev"].get("ID_SERIAL")
                or disk["stable_ids"].get("gpt_disk_guid")
                or disk["stable_ids"].get("mbr_disk_signature")
                or "no stable identifier reported")
        if table:
            partitions = ", ".join(
                f"p{part['number']} {part['type']} {part['start_sector']}+{part['size_sectors']}"
                for part in table["partitions"]
            ) or "no partitions"
            layout = f"{table['label']} {table['logical_sector_size']}-byte sectors; {partitions}"
        else:
            layout = disk["partition_table"]["status"]
        lines.append(f"Disk: {disk['path']} ({guid}), {disk['capacity_bytes']} bytes, {layout}")
    lines.append(f"Filesystem details collected: {len(inventory['filesystems'])} supported mounts")
    lines.append(f"Network interfaces: {len(inventory['network']['interfaces']['value'] or [])}")
    for error in inventory["collection"]["errors"]:
        lines.append(f"Evidence gap: {error}")
    lines.append("This is a read-only inventory. It does not approve a destructive plan.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("human", "json"), default="human")
    parser.add_argument("--output", type=Path, help="write the inventory to this path")
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    args = parser.parse_args(argv)
    if not Path("/proc").is_dir() or platform.system() != "Linux":
        parser.error("inventory requires a running Linux system")
    try:
        inventory = collect_inventory()
    except (OSError, RuntimeError) as error:
        print(f"inventory: {error}", file=sys.stderr)
        return 1
    if args.output:
        try:
            args.output.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
        except OSError as error:
            print(f"inventory: cannot write {args.output}: {error}", file=sys.stderr)
            return 1
        print(human_report(inventory))
    elif args.format == "json":
        print(json.dumps(inventory, indent=2 if args.pretty else None, sort_keys=args.pretty))
    else:
        print(human_report(inventory))
    return 0


if __name__ == "__main__":
    sys.exit(main())
