#!/usr/bin/env python3
"""Build a SYNTHETIC StealcStealer-shaped PE (no sample bytes, never run).

A PE32+ AMD64 file. .text holds the CIS language exit switch (GetUserDefaultLangID call, the
sub/je chain over 0x419, 0x422, 0x423, 0x43F, 0x443, ExitProcess call): the yara_rule anchor and
what the core reads. .rdata holds a plaintext build id, a plaintext string key, then a table of
NUL-padded Base64(RC4(string key, text)) entries: traffic key, expiry parts, filler API names,
a C2 URL and its path. Every value is the fixture's own and differs from real builds.
Expected: C2 `https://c2.example.test/` (https, port 443, POST), campaign_id `fixture_build`,
string key `Fx7kq2Lm9PzT4wR8vY`, traffic key `Tk4mWq9ZrX2bLp7Nc5Vd`, expiry `01/02/2030`,
languages 0x419 0x422 0x423 0x43f 0x443, 36 decoded strings.

Usage: python -I make_fixture.py OUT_FILE [--negative]
  --negative: no language switch (yara_rule silent; the CLI answers "not this family", exit 10).
Exit codes: 0 written, 2 usage.
"""

import base64
import struct
import sys

from Cryptodome.Cipher import ARC4

IMAGE_BASE = 0x140000000
TEXT_RVA, RDATA_RVA = 0x1000, 0x2000
BUILD_ID = b"fixture_build  "  # trailing spaces, as the builder pads it
STRING_KEY = b"Fx7kq2Lm9PzT4wR8vY"
TABLE_TEXTS = [b"Tk4mWq9ZrX2bLp7Nc5Vd", b"01", b"02", b"20", b"30"]
TABLE_TEXTS += [b"kernel32.dll", b"advapi32.dll", b"GetProcAddress", b"LoadLibraryA"]
TABLE_TEXTS += [b"https://c2.example.test", b"/"]
TABLE_TEXTS += [b"FixtureFunction%02d" % index for index in range(25)]
LANGUAGE_SWITCH = bytes.fromhex(
    "ff1500000000 0fb7c8 81e919040000 7414 83e909 740f 83e901 740a 83e91c 7405 83f904 7508"
    " 33c9 ff1500000000 c3"
)


def padded(text: bytes) -> bytes:
    """NUL terminator plus padding to 8 bytes, as the table entries are laid out."""
    return text + b"\0" * (8 - len(text) % 8)


def build_rdata() -> bytes:
    rdata = padded(b"string too long") + padded(BUILD_ID) + padded(STRING_KEY)
    for text in TABLE_TEXTS:
        rdata += padded(base64.b64encode(ARC4.new(STRING_KEY).encrypt(text)))
    return rdata + b"\0" * 16


def build(with_language_switch: bool = True) -> bytes:
    text = b"\x48\x83\xec\x28" + (LANGUAGE_SWITCH if with_language_switch else b"\x90" * 8)
    return pe_file(text + b"\xc3", build_rdata())


def pe_file(text: bytes, rdata: bytes) -> bytes:
    text += b"\xcc" * (-len(text) % 0x200)
    rdata += b"\0" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", headers, 0x98, 0x20B)  # PE32+ optional header magic
    struct.pack_into("<Q", headers, 0x98 + 0x18, IMAGE_BASE)
    table = 0x80 + 24 + 0xF0
    struct.pack_into("<8sIIIIIIHHI", headers, table, b".text", len(text), TEXT_RVA, len(text),
                     0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40, b".rdata", len(rdata), RDATA_RVA,
                     len(rdata), 0x400 + len(text), 0, 0, 0, 0, 0x40000040)
    return bytes(headers) + text + rdata


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    data = build(with_language_switch="--negative" not in argv[2:])
    with open(argv[1], "wb") as handle:
        handle.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
