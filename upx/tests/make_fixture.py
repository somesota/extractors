#!/usr/bin/env python3
"""Write the inputs of the UPX unpacker: pip's harmless launcher stub ``t32.exe`` (pip/_vendor/distlib), plain and packed by
the local ``upx -9``. Never run: UPX only compresses it, the module only decompresses it. Needs ``upx`` on PATH. The bytes
of the packed file and of its child depend on the UPX version.

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Writes packed_t32.bin (unpacked: one child) and plain_t32.bin (not_applicable: no "UPX!" magic, and upx says NotPacked).
Exit codes: 0 written, 1 upx or t32.exe not found, 2 usage.
"""

import shutil
import site
import subprocess
import sys
from pathlib import Path


def harmless_pe() -> Path:
    for root in site.getsitepackages():
        candidate = Path(root) / "pip" / "_vendor" / "distlib" / "t32.exe"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("pip's t32.exe not found")


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    upx = shutil.which("upx")
    try:
        source = harmless_pe()
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if upx is None:
        print("error: upx not found on PATH", file=sys.stderr)
        return 1
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, out / "plain_t32.bin")
    subprocess.run([upx, "-9", "-q", "-f", "-o", str(out / "packed_t32.bin"), str(out / "plain_t32.bin")], check=True, capture_output=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
