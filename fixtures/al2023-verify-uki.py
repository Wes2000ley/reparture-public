#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify AL2023 UKI payloads against the files used by ukify."""

import hashlib
import sys
from pathlib import Path

import pefile


def main() -> int:
    if len(sys.argv) != 5:
        raise SystemExit("usage: al2023-verify-uki.py KERNEL INITRD CMDLINE UKI")

    kernel, initrd, cmdline, image = map(Path, sys.argv[1:])
    image_bytes = image.read_bytes()
    pe = pefile.PE(str(image), fast_load=True)
    sections = {section.Name.rstrip(b"\0").decode("ascii"): section for section in pe.sections}

    for name, path in ((".linux", kernel), (".initrd", initrd), (".cmdline", cmdline)):
        section = sections.get(name)
        if section is None:
            raise SystemExit(f"missing PE section {name}")

        offset = section.PointerToRawData
        size = section.Misc_VirtualSize
        expected = path.read_bytes()
        if size != len(expected) or size > section.SizeOfRawData:
            raise SystemExit(f"{name} PE size differs from input: {size} versus {len(expected)}")

        actual = image_bytes[offset : offset + size]
        if actual != expected:
            raise SystemExit(f"{name} section bytes differ from input")

        print(f"SECTION={name} bytes={size} sha256={hashlib.sha256(actual).hexdigest()} exact=1")

    print(f"UKI_BYTES={image.stat().st_size}")
    print(f"UKI_SHA256={hashlib.sha256(image_bytes).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
