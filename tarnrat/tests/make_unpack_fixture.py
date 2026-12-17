#!/usr/bin/env python3
"""Build SYNTHETIC inputs for the TarnRat agent unpacker (no sample bytes, never run).

Writes into OUT_DIR:
- positive.bin: PE32+ EXE whose .text holds 21 inline string-decoder sequences (the yara_rule
  keys on them) and whose .rdata holds a small harmless x64 DLL stored as is (export directory
  `hvnc_abe.dll`, exports `abe_bootstrap` and `g_abe_scratch`). Expected: exit 0, one child equal
  to helper.dll (its SHA-256 is printed by this script).
- not_packed.bin: the DLL itself (a DLL, so the rule is silent and the core says not
  applicable): exit 11.
- damaged.bin: positive.bin cut in the middle of the embedded DLL: exit 13.
- helper.dll: the expected child, for comparison only.

Usage: python -I make_unpack_fixture.py OUT_DIR       Exit codes: 0 written, 2 usage.
"""

import hashlib
import struct
import sys
from pathlib import Path

IMAGE_BASE = 0x140000000
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
CODE, DATA_RW, DATA_RO = 0x60000020, 0xC0000040, 0x40000040
DECODER = bytes.fromhex(  # movabs rax, 0x9e3779b97f4a7c15; then the 13 / 7 / 17 shift step
    "48b8157c4a7fb979379e" "48c1e00d4831c24889d0" "48c1e8074831c24889d0" "48c1e0114831c2"
)


def build_pe(sections: list, is_dll: bool, export_directory: tuple = (0, 0)) -> bytes:
    """PE32+ headers (0x400 bytes) and raw sections; sections = (name, rva, bytes, flags)."""
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    characteristics = 0x2022 if is_dll else 0x0022
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, len(sections), 0, 0, 0, 0xF0,
                     characteristics)
    last_rva, last_raw = sections[-1][1], sections[-1][2]
    image_size = -(-(last_rva + len(last_raw)) // SECTION_ALIGNMENT) * SECTION_ALIGNMENT
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", headers, 0x98, 0x20B, 0, 0, 0x200, 0, 0,
                     0x1000, 0x1000, IMAGE_BASE, SECTION_ALIGNMENT, FILE_ALIGNMENT, 6, 0, 0, 0,
                     6, 0, 0, image_size, 0x400, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000,
                     0x1000, 0, 16)
    struct.pack_into("<II", headers, 0x108, *export_directory)
    body = bytearray()
    for index, (name, rva, raw, flags) in enumerate(sections):
        raw_size = -(-len(raw) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        struct.pack_into("<8sIIIIIIHHI", headers, 0x188 + 40 * index, name, len(raw), rva,
                         raw_size, 0x400 + len(body), 0, 0, 0, 0, flags)
        body += raw.ljust(raw_size, b"\0")
    return bytes(headers) + bytes(body)


def build_helper() -> bytes:
    """A harmless DLL: one ret, a data word and an export directory with two exports."""
    rdata_rva = 0x3000
    names = b"hvnc_abe.dll\0abe_bootstrap\0g_abe_scratch\0"
    functions = rdata_rva + 40
    name_pointers = functions + 8
    ordinals = name_pointers + 8
    name_base = ordinals + 4
    directory = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, name_base, 1, 2, 2, functions,
                            name_pointers, ordinals)
    tables = struct.pack("<IIIIHH", 0x1000, 0x2000, name_base + 13, name_base + 27, 0, 1)
    rdata = directory + tables + names
    sections = [(b".text", 0x1000, b"\xc3", CODE), (b".data", 0x2000, bytes(8), DATA_RW),
                (b".rdata", rdata_rva, rdata, DATA_RO)]
    return build_pe(sections, is_dll=True, export_directory=(rdata_rva, len(rdata)))


def build_agent(helper: bytes) -> bytes:
    text = DECODER * 21 + b"\xc3"
    rdata = bytes(0x40) + helper + b"0.1.0\0"
    sections = [(b".text", 0x1000, text, CODE), (b".rdata", 0x2000, rdata, DATA_RO)]
    return build_pe(sections, is_dll=False)


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    helper = build_helper()
    agent = build_agent(helper)
    helper_start = agent.index(helper)
    (out / "positive.bin").write_bytes(agent)
    (out / "not_packed.bin").write_bytes(helper)
    (out / "damaged.bin").write_bytes(agent[: helper_start + len(helper) // 2])
    (out / "helper.dll").write_bytes(helper)
    print(f"expected child sha256: {hashlib.sha256(helper).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
