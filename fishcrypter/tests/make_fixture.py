#!/usr/bin/env python3
"""Build a SYNTHETIC FishCrypter-shaped .NET stub (no sample bytes, never run).

A PE32 with a CLR header and a metadata root holding only a #US heap, plus the IL of two
decoder calls, one per form of the known stubs:
  ldstr blob; stloc.s; ldnull; stloc.s; ldstr password; stloc.s; ldloc.s; ldstr "Benchmark"; ...
  ldstr blob; stloc.s;                  ldstr password; stloc.s; ldloc.s; ldstr "Benchmark"; ...
(each ends with ldc.i4.s 24).
The heap carries placeholder blobs (600 and 700 characters, never decoded), the password, the
toolkit type names the yara_rule keys on, an injection target path and the marker pieces.
Expected: password `fixture-password-0123`, two payload_blobs (600, 700 chars), paths
`C:\\Fixture\\MSBuild.exe`, `%LOCALAPPDATA%\\Microsoft\\Windows\\Caches\\stub_exe.dat`,
`%TEMP%\\BrightInfo\\cache\\stub_exe.dat`; no embedded_files (no metadata tables).

Usage: python -I make_fixture.py OUT_FILE [--negative | --no-call]
  --negative  no toolkit type names: yara_rule silent, the CLI still extracts
  --no-call   "Benchmark" renamed: not this family, the CLI exits 10
Exit codes: 0 written, 2 usage.
"""

import struct
import sys

PASSWORD = "fixture-password-0123"
BLOBS = ("A" * 600, "B" * 700)  # long enough to be read as blobs (1024+ bytes in UTF-16LE)
TOOLKIT_TYPE_NAMES = ["IBar2Double.ADXPlot", "R4.Hollow"]
TARGET_AND_MARKER_PIECES = [
    "C:\\Fixture\\MSBuild.exe", "Microsoft", "Windows", "Caches", "BrightInfo", "cache",
    "stub_exe.dat",
]
SECTION_RVA = 0x1000
SECTION_RAW_OFFSET = 0x200
COR_HEADER_BYTES = 72


def user_string_entry(text: str) -> bytes:
    """One #US entry: compressed length, UTF-16LE text, flag byte (ECMA-335 II.24.2.4)."""
    body = text.encode("utf-16-le") + b"\x00"
    if len(body) < 0x80:
        return bytes([len(body)]) + body
    return struct.pack(">H", 0x8000 | len(body)) + body


def build_heap(texts: list) -> tuple:
    """The #US heap (leading empty entry) and the ldstr token of each text."""
    heap, tokens = b"\x00", []
    for text in texts:
        tokens.append(0x70000000 | len(heap))
        heap += user_string_entry(text)
    return heap, tokens


def ldstr(token: int) -> bytes:
    return b"\x72" + struct.pack("<I", token)


def decoder_call(blob: int, password: int, method: int, with_ldnull: bool) -> bytes:
    """IL of one decoder call; stloc.s/ldloc.s locals are arbitrary."""
    middle = b"\x14\x13\x0d" if with_ldnull else b""
    tail = ldstr(password) + b"\x13\x0e\x11\x0b" + ldstr(method) + b"\x1f\x18"
    return ldstr(blob) + b"\x13\x0c" + middle + tail


def build_metadata_root(heap: bytes) -> bytes:
    """Metadata root (BSJB) with a single #US stream."""
    version = b"v4.0.30319\x00\x00"
    header_bytes = 16 + len(version) + 4 + 8 + 4
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
    root += struct.pack("<HH", 0, 1) + struct.pack("<II", header_bytes, len(heap)) + b"#US\x00"
    return root + heap


def build_section(method_name: str, with_toolkit_names: bool) -> bytes:
    """COR20 header, the IL of both calls, then the metadata root."""
    texts = [*BLOBS, PASSWORD, method_name, *TARGET_AND_MARKER_PIECES]
    texts += TOOLKIT_TYPE_NAMES if with_toolkit_names else []
    heap, tokens = build_heap(texts)
    il = decoder_call(tokens[0], tokens[2], tokens[3], True)
    il += decoder_call(tokens[1], tokens[2], tokens[3], False)
    metadata = build_metadata_root(heap)
    metadata_rva = SECTION_RVA + COR_HEADER_BYTES + len(il)
    cor_header = struct.pack("<IHHII", COR_HEADER_BYTES, 2, 5, metadata_rva, len(metadata))
    return cor_header.ljust(COR_HEADER_BYTES, b"\x00") + il + metadata


def build_pe32(section: bytes) -> bytes:
    """DOS header, PE signature, COFF, PE32 optional header (CLR directory), one section."""
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    optional = bytearray(0xE0)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 92, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", optional, 96 + 14 * 8, SECTION_RVA, COR_HEADER_BYTES)
    section_header = b".text\x00\x00\x00" + struct.pack(
        "<IIIIIIHHI", len(section), SECTION_RVA, len(section), SECTION_RAW_OFFSET,
        0, 0, 0, 0, 0x60000020,
    )
    headers = dos + b"PE\x00\x00" + coff + bytes(optional) + section_header
    return headers.ljust(SECTION_RAW_OFFSET, b"\x00") + section


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    method_name = "Benchmarx" if "--no-call" in argv[2:] else "Benchmark"
    section = build_section(method_name, with_toolkit_names="--negative" not in argv[2:])
    with open(argv[1], "wb") as handle:
        handle.write(build_pe32(section))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
