#!/usr/bin/env python3
"""Make a disposable source copy that can pause at a selected QEMU power cut."""

import argparse
from pathlib import Path
import shutil


CONTROL = '''
import functools
import os
from pathlib import Path
import signal


@functools.lru_cache(maxsize=1)
def requested_point():
    return Path("/sys/class/dmi/id/product_serial").read_text().strip()


def boot_state():
    variables = Path("/sys/firmware/efi/efivars")
    guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

    def read(name):
        matches = list(variables.glob(name + "-" + guid))
        if len(matches) != 1:
            return None
        return matches[0].read_bytes()[4:]

    current = read("BootCurrent")
    next_entry = read("BootNext")
    order = read("BootOrder")
    current_text = f"{int.from_bytes(current, 'little'):04X}" if current else "unknown"
    next_text = f"{int.from_bytes(next_entry, 'little'):04X}" if next_entry else "none"
    order_text = ",".join(f"{int.from_bytes(order[i:i + 2], 'little'):04X}"
                          for i in range(0, len(order), 2)) if order else "unknown"
    return f"BootCurrent={current_text} BootNext={next_text} BootOrder={order_text}"


def pause(point, detail="", *, flush=False):
    if requested_point() != "repart-test-" + point:
        return
    if flush:
        os.sync()
    with open("/dev/ttyS0", "w", buffering=1) as serial:
        serial.write(f"REPART_POWERCUT {point} {detail} {boot_state()}\\n")
    os.kill(os.getpid(), signal.SIGSTOP)
    raise RuntimeError("fixture process resumed after the power-cut marker")
'''


def instrument(source, output, *, point=None):
    shutil.copytree(source, output, ignore=shutil.ignore_patterns("__pycache__"))

    def replace(file, old, new):
        path = output / file
        data = path.read_text()
        if data.count(old) != 1:
            raise ValueError(f"expected one instrumentation anchor in {file}: {old!r}")
        path.write_text(data.replace(old, new))

    (output / "fixture_cut.py").write_text(CONTROL)
    if point is not None:
        if point != "original-ready":
            raise ValueError(f"unsupported focused power-cut point: {point}")
        replace("bootstrap.py", '    verify_bios_write_qualification,\n)\n\n\nEFI_LIMIT = 2 * MIB\n',
                '    verify_bios_write_qualification,\n)\nfrom fixture_cut import pause\n\n\nEFI_LIMIT = 2 * MIB\n')
        replace("native_image.py",
                'RUNTIME_FILES = ("bootstrap.py", "donors.py", "filesystems.py", "inventory.py", "prepare.py",\n'
                '                 "lvm.py", "partition_table.py", "production.py", "repart.py", "s3_store.py")',
                'RUNTIME_FILES = ("bootstrap.py", "donors.py", "filesystems.py", "fixture_cut.py", "inventory.py", "prepare.py",\n'
                '                 "lvm.py", "partition_table.py", "production.py", "repart.py", "s3_store.py")')
        replace("bootstrap.py", '            install_data["handoff_stage"] = "original-ready"\n'
                '            install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("temporary")\n'
                '            durable_file(original_directory / "install.json", json_bytes(install_data))\n'
                '            _sync_filesystem(original_directory)\n',
                '            install_data["handoff_stage"] = "original-ready"\n'
                '            install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("temporary")\n'
                '            durable_file(original_directory / "install.json", json_bytes(install_data))\n'
                '            _sync_filesystem(original_directory)\n'
                '            pause("original-ready", "EFI original-ready record durable before final-path proof scheduling", flush=True)\n')
        return

    for module in ("repart", "bootstrap", "partition_table", "filesystems", "production"):
        anchor = "\nimport contextlib\n" if module in {"filesystems", "partition_table"} else "\nimport argparse\n"
        replace(f"{module}.py", anchor, "\nfrom fixture_cut import pause\n" + anchor)
    replace("make-image.sh", "production inventory lvm; do", "production inventory lvm fixture_cut; do")
    replace("bootstrap.py", '    install_data["entry"] = entry\n'
            '    durable_file(install_record, json_bytes(install_data))\n'
            '    _sync_filesystem(firmware)\n'
            '    fence_services(plan)',
            '    install_data["entry"] = entry\n'
            '    durable_file(install_record, json_bytes(install_data))\n'
            '    _sync_filesystem(firmware)\n'
            '    pause("before-arm", "EFI entry and scheduled journal durable")\n'
            '    fence_services(plan)')
    replace("filesystems.py", "def copy_and_hash(source, destination):",
            "def copy_and_hash(source, destination, point=None):")
    replace("filesystems.py", "        length += written\n    return checksum.hexdigest(), length",
            '        length += written\n        if point is not None and length >= 16 * 1024 * 1024:\n'
            '            pause(point, f"bytes={length}", flush=True)\n'
            '    return checksum.hexdigest(), length')
    replace("filesystems.py", 'copy_and_hash(stream, backup)',
            'copy_and_hash(stream, backup, "backup-stream")')
    replace("filesystems.py", 'copy_and_hash(saved, stream)',
            'copy_and_hash(saved, stream, "restore-stream")')
    replace("filesystems.py", "def hash_stream(stream):",
            "def hash_stream(stream, *, archive_number=None):")
    replace("filesystems.py", "        length += len(chunk)\n    return checksum.hexdigest(), length\n",
            "        length += len(chunk)\n"
            '        if archive_number is not None and length >= 16 * 1024 * 1024:\n'
            '            pause("donor-verify", f"filesystem={archive_number} bytes={length}")\n'
            "    return checksum.hexdigest(), length\n")
    replace("filesystems.py", "actual, length = hash_stream(saved)\n",
            "actual, length = hash_stream(saved, archive_number=number)\n")
    replace("repart.py", '                archive_hash = archive_and_check(plan, members, store)\n',
            '                archive_hash = archive_and_check(plan, members, store)\n'
            '                pause("backup-sealed", archive_hash)\n')
    replace("repart.py", '                self.write_record(path, offset, data)\n',
            '                self.write_record(path, offset, data)\n'
            '                if old and old["phase"] == "backed-up" and phase == "rebuilding" and (path, offset) == locations[0]:\n'
            '                    pause("journal-first-copy", f"sequence={record[\'sequence\']} slot=0")\n')
    replace("repart.py", '        journal.persist("rebuilding", archive_hash)\n',
            '        if phase == "backed-up":\n'
            '            pause("before-destructive-intent", "sealed archives and original geometry verified")\n'
            '        journal.persist("rebuilding", archive_hash)\n'
            '        pause("after-destructive-intent", "rebuilding journal durable before partition writes")\n')
    replace("partition_table.py", '        _write_exact(fd, array_lba * sector, array, f"{name} GPT entry array", disk)\n',
            '        _write_exact(fd, array_lba * sector, array, f"{name} GPT entry array", disk)\n'
            '        if name == "primary":\n'
            '            pause("gpt-primary-array", f"disk={disk} backup=validated primary_header=pending")\n')
    replace("filesystems.py", '    make_filesystem(node, filesystem, options)\n    verify_identity(node, filesystem)\n',
            '    make_filesystem(node, filesystem, options)\n    verify_identity(node, filesystem)\n'
            '    pause("filesystem-created", f"filesystem={number} device={node}", flush=True)\n')
    replace("repart.py", '            journal.persist("rebuilding", archive_hash, finished=finished)\n',
            '            journal.persist("rebuilding", archive_hash, finished=finished)\n'
            '            if len(finished) == 1:\n                pause("first-checkpoint", f"filesystem={number}")\n')
    replace("bootstrap.py", '        original, _ = resolve_efi_order(plan["boot"])\n'
            '        journal.persist("candidate", record["manifest"])\n',
            '        original, _ = resolve_efi_order(plan["boot"])\n'
            '        journal.persist("candidate", record["manifest"])\n'
            '        pause("candidate-record", "before setting EFI BootNext")\n')
    replace("bootstrap.py", '            install_data["handoff_stage"] = "original-ready"\n'
            '            install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("temporary")\n'
            '            durable_file(original_directory / "install.json", json_bytes(install_data))\n'
            '            _sync_filesystem(original_directory)\n',
            '            install_data["handoff_stage"] = "original-ready"\n'
            '            install_data["handoff_probe"] = install_data.get("handoff_proofs", {}).get("temporary")\n'
            '            durable_file(original_directory / "install.json", json_bytes(install_data))\n'
            '            _sync_filesystem(original_directory)\n'
            '            pause("original-ready", "EFI original-ready record durable before final-path proof scheduling", flush=True)\n')
    replace("production.py", '            journal.persist("complete", manifest_hash)\n',
            '            journal.persist("complete", manifest_hash)\n'
            '            pause("commit-record", "before service admission marker")\n')
    replace("bootstrap.py", '                        (directory / name).unlink()\n',
            '                        (directory / name).unlink()\n'
            '                    if name == "slot0.env":\n'
            '                        pause("cleanup-partial", "first journal slot removed", flush=True)\n')
    replace("bootstrap.py", '    receipt["donor_released"] = True\n',
            '    pause("donor-removed", "donor namespace removed before production receipt", flush=True)\n'
            '    receipt["donor_released"] = True\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--point", choices=("original-ready",),
                        help="instrument only the selected current-source handoff point")
    args = parser.parse_args()
    instrument(args.source, args.output, point=args.point)
