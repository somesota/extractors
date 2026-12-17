#!/usr/bin/env python3
"""Build a SYNTHETIC MuzzleLoader-shaped input for the extractor (no sample bytes, never run).

A PE32+ file: .text holds one string decryptor (anchor A1, a .pdata function), the A2b hash loop
and call sites that pass ciphertext (rdx), length (r8d), salt (r9) and string id ([rsp+0x20]);
.rdata holds a made-up key base, the AES-256-CTR ciphertexts and a 4-entry driver table.
Expected config: download URL https://payload.example.test/files/stage.exe with header
X-Storage-Key: synthetic-gate, symbol URL https://symbols.example.test/download/symbols/ with
user agent Symbol-Client/1.0, device \\\\.\\SynthDrv, flag --no-load, 4 drivers.

Usage: python -I make_fixture.py OUT_FILE [--negative | --plaintext]
  --negative  same file without the decryptor anchor: the yara_rule is silent, the CLI says 10.
  --plaintext also stores http://203.0.113.5/plain/path as text in .rdata (URL without usage).
Exit codes: 0 written, 2 usage.
"""

import hashlib
import struct
import sys

from Cryptodome.Cipher import AES

IMAGE_BASE = 0x140000000
TEXT_RVA, RDATA_RVA, PDATA_RVA = 0x1000, 0x2000, 0x3000
KEY_BASE = hashlib.sha256(b"synthetic key base, not from any sample").digest()
CALL_SITE_STRINGS = [  # (text, string id, salt)
    ("https://payload.example.test/files/stage.exe", 0x7A, b"\x11\x22\x33\x44"),
    ("X-Storage-Key: synthetic-gate\r\n", 0x56, b"\x55\x66\x77\x88"),
    ("Symbol-Client/1.0", 0x54, b"\x01\x02\x03\x04"),
    ("symbols.example.test", 0x53, b"\x05\x06\x07\x08"),
    ("/download/symbols/", 0x55, b"\x09\x0a\x0b\x0c"),
    ("\\\\.\\SynthDrv", 0x00, b"\x0d\x0e\x0f\x10"),  # id 0: set by "and dword [rsp+0x20], 0"
    ("--no-load", 0x3A, b"\x21\x31\x41\x51"),
]
DRIVER_TABLE = [
    ("AlphaFlt.sys", 0x2F), ("BetaMon.sys", 0x30), ("GammaCb.sys", 0x31), ("DeltaEdr.sys", 0x32)
]
HASH_LOOP_A2B = bytes.fromhex("b8051500000fb61185d274006bc02101d048ffc1eb00")
PLAINTEXT_URL = b"http://203.0.113.5/plain/path\x00"


def encrypt(text: str, string_id: int, salt: bytes) -> bytes:
    """The sample's string scheme (AES-256-CTR, key and counter from SHA256), forward direction."""
    key = hashlib.sha256(KEY_BASE + salt).digest()
    counter = hashlib.sha256(salt + struct.pack("<I", string_id)).digest()[:16]
    return AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=counter).encrypt(text.encode())


def rip(instruction_rva: int, instruction_length: int, target_rva: int) -> bytes:
    return struct.pack("<i", target_rva - (instruction_rva + instruction_length))


def build_rdata(plaintext: bool) -> tuple:
    """.rdata bytes and the RVAs of the key base, each (ciphertext, salt) and the unwind info."""
    rdata = bytearray(b"\x01\x00\x00\x00" + b"\x00" * 12)  # UNWIND_INFO v1, no codes, at +0
    key_base_rva = RDATA_RVA + len(rdata)
    rdata += KEY_BASE
    sites = []
    for text, string_id, salt in CALL_SITE_STRINGS:
        ciphertext_rva = RDATA_RVA + len(rdata)
        sites.append((ciphertext_rva, len(text), ciphertext_rva + len(text), string_id))
        rdata += encrypt(text, string_id, salt) + salt
    table = b""
    for index, (name, string_id) in enumerate(DRIVER_TABLE):
        salt = bytes([0xA0 + index]) * 4
        ciphertext_va = IMAGE_BASE + RDATA_RVA + len(rdata)
        table += struct.pack("<QQI4s", ciphertext_va, len(name), string_id, salt)
        rdata += encrypt(name, string_id, salt)
    rdata += b"\x00" * (-len(rdata) % 8) + table + (PLAINTEXT_URL if plaintext else b"")
    return bytes(rdata), key_base_rva, sites


def build_text(key_base_rva: int, sites: list, with_anchor: bool) -> tuple:
    """.text bytes and the decryptor length: the decryptor at TEXT_RVA, then the call sites."""
    rva = TEXT_RVA + 1  # after push rbx
    decryptor = b"\x53" + b"\x41\x8b\x39\x0f\x10\x05" + rip(rva + 3, 7, key_base_rva + 16)
    decryptor += b"\x48\x8d\x8d\x00\x01\x00\x00\x0f\x29\x41\x10\x0f\x10\x05"
    decryptor += rip(TEXT_RVA + len(decryptor) - 3, 7, key_base_rva)
    decryptor += b"\x0f\x29\x01\x89\x79\x20\x6a\x24\x5a\x5b\xc3"
    if not with_anchor:
        decryptor = b"\x53" + b"\x90" * (len(decryptor) - 2) + b"\xc3"
    code = bytearray(decryptor + HASH_LOOP_A2B)
    for ciphertext_rva, length, salt_rva, string_id in sites:
        here = TEXT_RVA + len(code)
        code += b"\x48\x8d\x15" + rip(here, 7, ciphertext_rva)  # lea rdx, [rip+ciphertext]
        code += b"\x41\xb8" + struct.pack("<I", length)  # mov r8d, length
        code += b"\x4c\x8d\x0d" + rip(here + 13, 7, salt_rva)  # lea r9, [rip+salt]
        if string_id:
            code += b"\xc7\x44\x24\x20" + struct.pack("<I", string_id)  # mov dword [rsp+0x20], id
        else:
            code += b"\x83\x64\x24\x20\x00"  # and dword [rsp+0x20], 0
        code += b"\xe8" + rip(TEXT_RVA + len(code), 5, TEXT_RVA)  # call decryptor
    return bytes(code + b"\xc3"), len(decryptor)


def section_header(name: bytes, size: int, raw_size: int, rva: int, offset: int, flags: int):
    return struct.pack("<8sIIIIIIHHI", name, size, rva, raw_size, offset, 0, 0, 0, 0, flags)


def build(with_anchor: bool = True, plaintext: bool = False) -> bytes:
    """The whole synthetic PE32+ file (headers, .text, .rdata, .pdata), file-aligned to 0x200."""
    rdata, key_base_rva, sites = build_rdata(plaintext)
    text, decryptor_length = build_text(key_base_rva, sites, with_anchor)
    pdata = struct.pack("<III", TEXT_RVA, TEXT_RVA + decryptor_length, RDATA_RVA)
    sections = [(b".text", text, TEXT_RVA, 0x60000020), (b".rdata", rdata, RDATA_RVA, 0x40000040),
                (b".pdata", pdata, PDATA_RVA, 0x40000040)]
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    optional = 0x98
    struct.pack_into("<HBB", headers, optional, 0x20B, 14, 0)
    struct.pack_into("<I", headers, optional + 16, TEXT_RVA)  # AddressOfEntryPoint
    struct.pack_into("<QII", headers, optional + 24, IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<HH", headers, optional + 48, 6, 0)  # MajorSubsystemVersion
    struct.pack_into("<II", headers, optional + 56, 0x4000, 0x400)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", headers, optional + 68, 3)  # console subsystem
    struct.pack_into("<I", headers, optional + 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", headers, optional + 112 + 3 * 8, PDATA_RVA, len(pdata))  # exception
    body, raw_offset = b"", 0x400
    for index, (name, data, rva, flags) in enumerate(sections):
        table_offset = optional + 0xF0 + index * 40
        padded = data + b"\x00" * (-len(data) % 0x200)
        header = section_header(name, len(data), len(padded), rva, raw_offset, flags)
        headers[table_offset : table_offset + 40] = header
        body += padded
        raw_offset += len(padded)
    return bytes(headers) + body


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "wb") as handle:
        options = argv[2:]
        fixture = build(with_anchor="--negative" not in options, plaintext="--plaintext" in options)
        handle.write(fixture)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
