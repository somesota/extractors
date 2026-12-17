#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the ArxCrypter unpacker: tiny PE32+ files, no sample bytes, never run.

Usage: python3 -I make_fixture.py OUT_DIR
Writes three files and exits 0 (2 on usage error):
- OUT_DIR/positive.bin: the decrypt-and-run call site, a cipher function loading two constant blocks, a key and
  the encrypted inner PE; unpacks to the one child of EXPECTED_CHILDREN (exit 0);
- OUT_DIR/not_packed.bin: a PE32+ AMD64 whose code has no call site: not applicable, nothing written (exit 11);
- OUT_DIR/damaged.bin: the same stub with noise instead of the ciphertext: no PE decrypted, failed (exit 13).

Key and constant blocks are random bytes from a fixed seed, not a real build's. The inner PE is encrypted with the
core's own cipher (a pure XOR stream: encrypting is decrypting), so the fixture proves the locating steps, the guards,
the statuses and the round trip, not the cipher constants of a real build (tests/check_dataset.py does that).
"""

import hashlib
import random
import struct
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import arxcrypter_unpacker as core  # noqa: E402  (the unpacker core, not sample code)

RANDOM = random.Random(20261202)
KEY = RANDOM.randbytes(0x80)
CONSTANT_BLOCKS = RANDOM.randbytes(2 * core.CONSTANT_BLOCK_BYTES)  # C0 then C1
IMAGE_BASE = 0x140000000
HEADERS_BYTES = 0x400
FILE_ALIGNMENT = 0x200
TEXT_RVA, RDATA_RVA, DATA_RVA = 0x1000, 0x2000, 0x3000
CALL_SITE_RVA, CIPHER_RVA, COPY_RVA = 0x1000, 0x1040, 0x1060
KEY_RVA, CIPHERTEXT_RVA = DATA_RVA, DATA_RVA + 0x100
C0_RVA, C1_RVA = RDATA_RVA, RDATA_RVA + core.CONSTANT_BLOCK_BYTES


# ---- a minimal PE32+ AMD64 ------------------------------------------------------------------------------------------
def build_pe64(sections: list) -> bytes:
    """DOS header, PE signature, AMD64 COFF, PE32+ optional header, then (name, rva, content) sections."""
    raw_offset = HEADERS_BYTES
    table, body = b"", b""
    for name, rva, content in sections:
        raw_size = -(-len(content) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        table += struct.pack("<8sIIIIIIHHI", name, raw_size, rva, raw_size, raw_offset, 0, 0, 0, 0, 0x60000020)
        body += content.ljust(raw_size, b"\x00")
        raw_offset += raw_size
    size_of_image = sections[-1][1] + 0x1000 * (-(-len(sections[-1][2]) // 0x1000))
    optional = bytearray(0xF0)
    struct.pack_into("<HBBIIIII", optional, 0, 0x20B, 14, 0, 0, 0, 0, sections[0][1], sections[0][1])
    struct.pack_into("<QII", optional, 24, IMAGE_BASE, 0x1000, FILE_ALIGNMENT)
    struct.pack_into("<II", optional, 56, size_of_image, HEADERS_BYTES)
    struct.pack_into("<H", optional, 68, 2)  # Windows GUI
    struct.pack_into("<I", optional, 108, 16)  # NumberOfRvaAndSizes
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, len(optional), 0x0022)
    headers = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\x00\x00" + coff + bytes(optional) + table
    return headers.ljust(HEADERS_BYTES, b"\x00") + body


def inner_payload() -> bytes:
    """The harmless PE32+ the stub carries: one data section ending exactly at the end of the buffer."""
    return build_pe64([(b".data", 0x1000, b"synthetic harmless arxcrypter fixture payload " * 60)])


# ---- the stub's code ------------------------------------------------------------------------------------------------
def rip_relative(opcode: bytes, at_rva: int, target_rva: int) -> bytes:
    """An instruction ending with a 4-byte RIP-relative displacement or call offset to ``target_rva``."""
    end = at_rva + len(opcode) + 4
    return opcode + struct.pack("<i", target_rva - end)


def stub_code(length_bytes: int) -> bytes:
    """.text: the call site at CALL_SITE_RVA, the cipher function's two lea at CIPHER_RVA, a ret as memcpy."""
    site = struct.pack("<BBI", 0x41, 0xB8, length_bytes)  # mov r8d, length
    site += rip_relative(b"\x48\x8d\x15", CALL_SITE_RVA + len(site), CIPHERTEXT_RVA)  # lea rdx, [ciphertext]
    site += b"\x48\x8b\xc8"  # mov rcx, rax
    site += rip_relative(b"\xe8", CALL_SITE_RVA + len(site), COPY_RVA)  # call memcpy
    site += struct.pack("<BBI", 0x41, 0xB9, len(KEY))  # mov r9d, key_length
    site += rip_relative(b"\x4c\x8d\x05", CALL_SITE_RVA + len(site), KEY_RVA)  # lea r8, [key]
    site += struct.pack("<BI", 0xBA, length_bytes) + b"\x48\x8b\xcb"  # mov edx, length; mov rcx, rbx
    site += rip_relative(b"\xe8", CALL_SITE_RVA + len(site), CIPHER_RVA) + b"\xc3"  # call decrypt; ret
    cipher = rip_relative(b"\x48\x8d\x1d", CIPHER_RVA, C1_RVA)  # lea rbx, [C1]
    cipher += rip_relative(b"\x48\x8d\x3d", CIPHER_RVA + len(cipher), C0_RVA) + b"\xc3"  # lea rdi, [C0]; ret
    code = bytearray(b"\xcc" * 0x200)
    code[0 : len(site)] = site
    code[CIPHER_RVA - TEXT_RVA : CIPHER_RVA - TEXT_RVA + len(cipher)] = cipher
    code[COPY_RVA - TEXT_RVA] = 0xC3
    return bytes(code)


def build_stub(ciphertext: bytes) -> bytes:
    """.text (code), .rdata (C0, C1), .data (key at its start, ciphertext at +0x100)."""
    data = KEY.ljust(CIPHERTEXT_RVA - DATA_RVA, b"\x00") + ciphertext
    text = (b".text", TEXT_RVA, stub_code(len(ciphertext)))
    return build_pe64([text, (b".rdata", RDATA_RVA, CONSTANT_BLOCKS), (b".data", DATA_RVA, data)])


def encrypt(plaintext: bytes) -> bytes:
    """The stub's cipher is a pure XOR stream, so running the core's decrypt on the plaintext encrypts it."""
    c0, c1 = CONSTANT_BLOCKS[: core.CONSTANT_BLOCK_BYTES], CONSTANT_BLOCKS[core.CONSTANT_BLOCK_BYTES :]
    return core.decrypt_payload(plaintext, KEY, c0, c1)


EXPECTED_CHILDREN = [hashlib.sha256(inner_payload()).hexdigest()]


def build_positive() -> bytes:
    return build_stub(encrypt(inner_payload()))


def build_not_packed() -> bytes:
    return build_pe64([(b".text", TEXT_RVA, b"\xcc" * 0x200), (b".data", DATA_RVA, b"plain data, no call site " * 40)])


def build_damaged() -> bytes:
    return build_stub(random.Random(7).randbytes(len(inner_payload())))


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, builder in (("positive", build_positive), ("not_packed", build_not_packed), ("damaged", build_damaged)):
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
