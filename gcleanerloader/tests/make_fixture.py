#!/usr/bin/env python3
"""Build a SYNTHETIC GCleanerLoader-shaped input for gcleanerloader_maco_extractor.py (no sample bytes, never run).

A PE32-like file with one .text section holding 5 copies of anchor A1, 4 copies of
anchor A2 (so ``yara_rule`` matches) and 4 builder functions whose stack strings are XOR-encoded with key 0x2E; .rdata holds
a fake dead drop URL. Expected: fallback IP ``203.0.113.7`` (documentation range, usage other), XOR key ``0x2e``.

Usage: python3 -I make_fixture.py OUT_FILE [--negative | --plaintext]
  --negative writes the same file without anchor A2 (does not match yara_rule; the module CLI still decodes it).
  --plaintext writes a file with no XOR helper and no builder: a plaintext IPv4, a host/path and the Drive URL in .rdata
  (the plaintext path alone; expected: no encryption entry, no decoded_strings, fallback IP ``198.51.100.9`` as usage other, no ``/service`` entry).
Exit codes: 0 written, 2 usage.
"""

import struct
import sys

KEY = 0x2E
HELPER_A1 = bytes.fromhex("80790400740c33c08034082e4083f80372f68bc1c3")
INLINE_DECODER_A2 = bytes.fromhex("803d0000400000740f33c080b0000040002e4083f80372f3")
STRINGS = ("203.0.113.7", "/check", "tagone", "/info")
DEAD_DROP = b"drive.usercontent.google.com/download?id=SYNTHETICID&export=download\x00"
# The plaintext head of the body-decode table: its presence makes the extractor emit `table_anchor`.
DEAD_DROP_TABLE_ANCHOR = b"A1B2C3D4E5F6G7H8\x00"


def builder(text: str) -> bytes:
    """push ebp; mov ebp, esp; dword/byte stack stores of the XOR-encoded string plus the key terminator; leave; ret."""
    encoded = bytes(ord(character) ^ KEY for character in text) + bytes([KEY])
    code = b"\x55\x8b\xec"
    index = 0
    while index + 4 <= len(encoded):
        code += b"\xc7\x45" + struct.pack("<b", -0x40 + index) + encoded[index : index + 4]
        index += 4
    while index < len(encoded):
        code += b"\xc6\x45" + struct.pack("<b", -0x40 + index) + encoded[index : index + 1]
        index += 1
    return code + b"\xc9\xc3" + b"\x90" * 8


PLAINTEXT_RDATA = b"198.51.100.9\x00198.51.100.9/service\x00"


def build(with_anchor_a2: bool = True, plaintext_only: bool = False) -> bytes:
    """The whole synthetic file."""
    text = b"\xcc" * 16
    if not plaintext_only:
        text = b"".join(builder(item) for item in STRINGS) + HELPER_A1 * 5
    if with_anchor_a2 and not plaintext_only:
        text += INLINE_DECODER_A2 * 4
    text += b"\x90" * (-len(text) % 0x200)
    rdata = (PLAINTEXT_RDATA if plaintext_only else b"") + DEAD_DROP + DEAD_DROP_TABLE_ANCHOR
    rdata += b"\x00" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x14C, 2, 0, 0, 0, 0xE0, 0x102)
    struct.pack_into("<I", headers, 0x80 + 24 + 28, 0x400000)
    table = 0x80 + 24 + 0xE0
    struct.pack_into("<8sIIIIIIHHI", headers, table, b".text", len(text), 0x1000, len(text), 0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into(
        "<8sIIIIIIHHI", headers, table + 40, b".rdata", len(rdata), 0x2000, len(rdata), 0x400 + len(text), 0, 0, 0, 0, 0x40000040
    )
    return bytes(headers) + text + rdata


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "wb") as handle:
        handle.write(build(with_anchor_a2="--negative" not in argv[2:], plaintext_only="--plaintext" in argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
