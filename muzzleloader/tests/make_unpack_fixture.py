#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the MuzzleLoader unpacker. Harmless data, no sample bytes, never run.

A PE32+ loader shape: .text holds the decryptor prologue (A1), the A2b hash loop and the two movabs that build the
GCM counter block (J0) from a made-up nonce; .rdata holds tag || nonce || key, the ciphertext in 3 contiguous chunks
and their {VA, length} table. The plaintext is a tiny PE32+ file with one empty section (CHILD), not a driver.

Usage: python3 -I make_unpack_fixture.py OUT_DIR
Writes OUT_DIR/positive.bin (unpacks to CHILD, sha256 printed), OUT_DIR/not_packed.bin (no J0 immediates: not
applicable, nothing written) and OUT_DIR/damaged.bin (one tag bit flipped: failed). Exit codes: 0 written, 2 usage.
"""

import hashlib
import struct
import sys
from pathlib import Path

from Cryptodome.Cipher import AES

IMAGE_BASE = 0x140000000
TEXT_RVA, RDATA_RVA = 0x1000, 0x2000
KEY = hashlib.sha256(b"synthetic driver key, not from any sample").digest()
NONCE = bytes(range(0xA0, 0xAC))
# A1 with zero displacements: mov edi, [r9]; movups xmm0, [rip]; lea rcx, [rbp+0x100]; movaps [rcx+0x10], xmm0; ...
A1 = bytes.fromhex("418b390f1005" "00000000" "488d8d00010000" "0f294110" "0f1005" "00000000" "0f29018979206a245a")
HASH_LOOP_A2B = bytes.fromhex("b8051500000fb61185d274006bc02101d048ffc1eb00")
CHUNKS = 3


def pe32_plus(sections: list, entry_rva: int = 0) -> bytes:
    """A minimal PE32+ AMD64 file: headers (0x200) then each (name, data, rva, flags), file-aligned to 0x200."""
    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    optional = 0x98
    struct.pack_into("<HBB", headers, optional, 0x20B, 14, 0)
    struct.pack_into("<I", headers, optional + 16, entry_rva)
    struct.pack_into("<QII", headers, optional + 24, IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<HH", headers, optional + 48, 6, 0)
    struct.pack_into("<II", headers, optional + 56, 0x1000 * (len(sections) + 1), 0x200)
    struct.pack_into("<H", headers, optional + 68, 3)
    struct.pack_into("<I", headers, optional + 108, 16)
    body, raw_offset = b"", 0x200
    for index, (name, data, rva, flags) in enumerate(sections):
        padded = data + b"\x00" * (-len(data) % 0x200)
        record = struct.pack("<8sIIIIIIHHI", name, len(data), rva, len(padded), raw_offset, 0, 0, 0, 0, flags)
        headers[optional + 0xF0 + index * 40 : optional + 0xF0 + (index + 1) * 40] = record
        body += padded
        raw_offset += len(padded)
    return bytes(headers) + body


CHILD = pe32_plus([(b".text", b"\xc3" + b"\x00" * 0x1FF, 0x1000, 0x60000020)], entry_rva=0x1000)


def build_loader(with_j0: bool = True, flip_tag: bool = False) -> bytes:
    """The synthetic loader: code anchors, then tag || nonce || key, chunks and chunk table in .rdata."""
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=NONCE)
    ciphertext, tag = cipher.encrypt_and_digest(CHILD)
    if flip_tag:
        tag = bytes([tag[0] ^ 1]) + tag[1:]
    text = A1 + HASH_LOOP_A2B
    if with_j0:
        # movabs rax, nonce[0:8]; mov [r8], rax; movabs rax, nonce[8:12] || 00 00 00 01
        text += b"\x48\xb8" + NONCE[:8] + b"\x49\x89\x00" + b"\x48\xb8" + NONCE[8:] + b"\x00\x00\x00\x01"
    text += b"\xc3"
    rdata = bytearray(tag + NONCE + KEY)
    rdata += b"\x00" * (-len(rdata) % 16)
    step = -(-len(ciphertext) // CHUNKS)
    table = b""
    for start in range(0, len(ciphertext), step):
        piece = ciphertext[start : start + step]
        table += struct.pack("<QQ", IMAGE_BASE + RDATA_RVA + len(rdata), len(piece))
        rdata += piece
    rdata += b"\x00" * (-len(rdata) % 8) + table
    return pe32_plus([(b".text", text, TEXT_RVA, 0x60000020), (b".rdata", bytes(rdata), RDATA_RVA, 0x40000040)])


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "positive.bin").write_bytes(build_loader())
    (out / "not_packed.bin").write_bytes(build_loader(with_j0=False))
    (out / "damaged.bin").write_bytes(build_loader(flip_tag=True))
    print(f"expected child sha256: {hashlib.sha256(CHILD).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
