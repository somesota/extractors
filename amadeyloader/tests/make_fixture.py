#!/usr/bin/env python3
"""Build a SYNTHETIC AmadeyLoader-shaped input (no sample bytes, never run).

A PE32-like file with an empty .text and an .rdata holding the 63-character alphabet, a made-up
hex config block and literals encoded with the family's scheme (the encoder below is the inverse
of the extractor's decoder). Expected: two C2 slots 192.0.2.7 and 198.51.100.8 (documentation
ranges) with their screenshot and plugin URLs, version 9.99, build id abc123, install name
0123abcdef\\Fix.exe (the later 10-digit literal 0123456789 is not taken).

Usage: python3 -I make_fixture.py OUT_FILE [--negative]
  --negative writes the same file without the alphabet (does not match yara_rule; CLI exit 10).
Exit codes: 0 written, 2 usage.
"""

import base64
import struct
import sys

STRING_ALPHABET = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "
STRING_KEY = b"0123456789abcdef0123456789abcdef"
CONFIG_BLOCK = (STRING_KEY, b"fedcba9876543210fedcba9876543210", b"abc123", b"f" * 32)
LITERALS = (
    b"192.0.2.7", b"/fixture1/index.php", b"198.51.100.8", b"/fixture2/index.php", b"9.99",
    b"S-%lu-", b"0123abcdef", b"Fix.exe", b"/Plugins/", b"\r\n------", b"?scr=1", b"0123456789",
)


def encode_string(plaintext: bytes) -> bytes:
    """Inverse of the family's decoder: base64, then add the repeating key index (mod 63)."""
    encoded = bytearray()
    for position, char in enumerate(base64.b64encode(plaintext)):
        if char not in STRING_ALPHABET:
            encoded.append(char)
            continue
        key_index = STRING_ALPHABET.index(STRING_KEY[position % len(STRING_KEY)])
        encoded.append(STRING_ALPHABET[(STRING_ALPHABET.index(char) + key_index) % 63])
    return bytes(encoded)


def build_rdata(with_alphabet: bool) -> bytes:
    """Alphabet, config block, encoded literals, then plaintext that ends the literal run."""
    rdata = (STRING_ALPHABET + b"\0") if with_alphabet else b"\0" * 64
    rdata += b"\0" * 4 + b"\0".join(CONFIG_BLOCK) + b"\0"
    rdata += b"\0".join(encode_string(item) for item in LITERALS) + b"\0\0"
    rdata += b"net user \"\0"
    return rdata + b"\0" * (-len(rdata) % 0x200)


def build(with_alphabet: bool = True) -> bytes:
    """The whole synthetic file: headers, .text, .rdata."""
    text = b"\xcc" * 0x200
    rdata = build_rdata(with_alphabet)
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x14C, 2, 0, 0, 0, 0xE0, 0x102)
    struct.pack_into("<I", headers, 0x80 + 24 + 28, 0x400000)
    table = 0x80 + 24 + 0xE0
    section = "<8sIIIIIIHHI"  # name, virtual size and address, raw size and offset, ..., flags
    text_fields = (b".text", len(text), 0x1000, len(text), 0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into(section, headers, table, *text_fields)
    rdata_offset = 0x400 + len(text)
    rdata_fields = (b".rdata", len(rdata), 0x2000, len(rdata), rdata_offset, 0, 0, 0, 0, 0x40000040)
    struct.pack_into(section, headers, table + 40, *rdata_fields)
    return bytes(headers) + text + rdata


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "wb") as handle:
        handle.write(build(with_alphabet="--negative" not in argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
