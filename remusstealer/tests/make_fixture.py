#!/usr/bin/env python3
"""Build a SYNTHETIC RemusStealer-shaped PE (no sample bytes, never run).

A PE32+-like file with a .text section (the two yara_rule anchors A9 and A2) and a .rdata section holding:
- the C2 table `key(32) | nonce(8) | 8 filler | blob`, 16-aligned, three 64-byte slots of fake
  `.example.test` URLs encrypted with pycryptodome ChaCha20 (8-byte nonce, counter 0): the fixture
  does not borrow the extractor's cipher;
- a 32-hex campaign tag followed by NUL;
- the eth_call JSON body, 8-bit elements, `byte[i] ^= i * 0x5d` (i from 1);
- the RPC URL `https://rpc.example.test`, 16-bit elements, `word[i] ^= i * 0x1234`.
Expected: three c2 URLs, campaign_id, mutex `\\BaseNamedObjects\\` + tag, other.etherhiding
(contract 0xabab..., selector 0x01020304),
the RPC URL as dead_drop_resolver, XOR keys 0x5d and 0x1234.

Usage: python -I make_fixture.py OUT_FILE [--negative]
  --negative writes the same file without the anchors (yara_rule silent; the CLI still decodes it).
Exit codes: 0 written, 2 usage.
"""

import struct
import sys

from Crypto.Cipher import ChaCha20  # pycryptodome (Crypto namespace), not pycryptodomex

KEY = bytes(range(1, 33))
NONCE = bytes(range(0xA0, 0xA8))
URLS = (
    b"http://c2-one.example.test:1111/a",
    b"http://c2-two.example.test:2222/b",
    b"http://c2-three.example.test:3333/c",
)
TAG = b"00112233445566778899aabbccddeeff"
CONTRACT = "0x" + "ab" * 20
BODY = (
    '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"' + CONTRACT
    + '","data":"0x01020304"},"latest"]}'
).encode()
RPC_URL = b"https://rpc.example.test"
ANCHORS = bytes.fromhex(
    "424d535201000000"  # A9: SMBIOS 'RSMB' request header
    "841b1048d3faf7e2c3c83da225d61374d623e319690f33ea7a6bbe352bf2ecf8"  # A2: DLL hash table head
)


def encode_index_xor(text: bytes, multiplier: int, width: int) -> bytes:
    """`element[i] = char[i] ^ (i * K)`, i from 1, NUL included, little-endian elements."""
    element_format = "<" + {1: "B", 2: "H"}[width]
    mask = (1 << 8 * width) - 1
    elements = [char ^ (index * multiplier & mask) for index, char in enumerate(text + b"\0", 1)]
    return b"".join(struct.pack(element_format, element) for element in elements)


def c2_table() -> bytes:
    slots = b"".join((url + b"\0" + b"\x5a" * 64)[:64] for url in URLS)
    blob = ChaCha20.new(key=KEY, nonce=NONCE).encrypt(slots)
    return KEY + NONCE + b"\0" * 8 + blob


def build(with_anchors: bool = True) -> bytes:
    text = (ANCHORS if with_anchors else b"") + b"\xcc" * 16
    text += b"\x90" * (-len(text) % 0x200)
    rdata = b"\0" * 0x40 + c2_table() + b"\0" * 16 + TAG + b"\0" * 7
    rdata += encode_index_xor(BODY, 0x5D, 1) + b"\0" * 3 + encode_index_xor(RPC_URL, 0x1234, 2)
    rdata += b"\0" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", headers, 0x98, 0x20B)  # PE32+ optional header magic
    table = 0x80 + 24 + 0xF0
    struct.pack_into("<8sIIIIIIHHI", headers, table, b".text", len(text), 0x1000, len(text),
                     0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40, b".rdata", len(rdata), 0x2000,
                     len(rdata), 0x400 + len(text), 0, 0, 0, 0, 0x40000040)
    return bytes(headers) + text + rdata


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "wb") as handle:
        handle.write(build(with_anchors="--negative" not in argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
