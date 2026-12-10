#!/usr/bin/env python3
"""Check that iPXE's embedded HTTPS URL cannot inject script commands."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


project = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(project))
spec = spec_from_file_location("build_net", project / "build-net.py")
build_net = module_from_spec(spec)
spec.loader.exec_module(build_net)

for value in ("https://10.0.2.2:8443", "https://recovery.example/images"):
    assert build_net.validate_url(value) == value

for value in (
    "https://10.0.2.2:8443\nreboot",
    "https://10.0.2.2:8443\t/boot",
    "https://10.0.2.2:8443/boot path",
    "http://recovery.example/images",
    "https://user@recovery.example/images",
    "https://recovery.example/images?next=reboot",
    "https://recovery.example/images#fragment",
    "https://recovery.example/../boot",
    "https://10.0.2.2:8443/\x01boot",
):
    try:
        build_net.validate_url(value)
    except ValueError:
        continue
    raise AssertionError(f"unsafe image URL was accepted: {value!r}")

print("fixture: iPXE HTTPS URL validation tests passed")
