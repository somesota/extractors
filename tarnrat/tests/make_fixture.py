#!/usr/bin/env python3
"""Build SYNTHETIC TarnRat-shaped files (no sample bytes, never run).

Writes into OUT_DIR:
- agent.bin: PE32+ EXE. .text holds the defaults-routine port anchor (port 8443), 21 inline
  string-decoder sequences (the yara_rule keys on them) and a `lea r8, [rip+key]` to the signing
  key; .data holds encrypted string records; .rdata holds the Ed25519 public key and the helper
  DLL below; a stub section holds `PGD1`, a u32 and a 16-byte RC4 key; the last 64 bytes are an
  Ed25519 signature over everything before them (fixed fabricated private key).
- helper.bin: the PE32+ DLL alone: export directory `hvnc_abe.dll` (code export
  `abe_bootstrap`, data export `g_abe_scratch`) and the process-name block
  `alpha.exe\\0beta.exe\\0gamma.exe`.
- negative.bin: a plain PE32+ with none of the above (rule silent, CLI exit 10).

Expected from agent.bin: c2 `wss://c2.example.test/ws-fixture` port 8443; `192.0.2.10` and
`kernel32.dll` not reported; password `fixtoken7k2m9q4w`; identifier `FixTag-0001`; TLS pin =
SHA-256 of b"fixture spki"; Ed25519 public key and RC4 key printed by this script; the helper
facts above plus the helper's SHA-256 (printed). Expected from helper.bin: the helper facts only.

Usage: python -I make_fixture.py OUT_DIR       Exit codes: 0 written, 2 usage.
"""

import hashlib
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

IMAGE_BASE = 0x140000000
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
CODE, DATA_RW, DATA_RO = 0x60000020, 0xC0000040, 0x40000040
SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))  # fabricated
RC4_KEY = bytes(range(0xA0, 0xB0))  # fabricated
DECODER = bytes.fromhex(  # movabs rax, 0x9e3779b97f4a7c15; then the 13 / 7 / 17 shift step
    "48b8157c4a7fb979379e" "48c1e00d4831c24889d0" "48c1e8074831c24889d0" "48c1e0114831c2"
)
UINT64_MASK = (1 << 64) - 1


def encrypt_record(seed: int, text: str, wide: bool) -> bytes:
    """{u32 seed; ct; u8 done = 0} padded to 16 bytes, the agent's xorshift64 keystream."""
    plain = text.encode("utf-16-le") + b"\0\0" if wide else text.encode() + b"\0"
    state = (seed ^ 0x9E3779B97F4A7C15) & UINT64_MASK
    cipher = bytearray()
    for byte in plain:
        state ^= (state << 13) & UINT64_MASK
        state ^= state >> 7
        state ^= (state << 17) & UINT64_MASK
        cipher.append(byte ^ (state >> 24) & 0xFF)
    record = struct.pack("<I", seed) + bytes(cipher) + b"\0"
    return record + bytes(-len(record) % 16)


def string_records() -> bytes:
    pin = hashlib.sha256(b"fixture spki").hexdigest()
    values = [("c2.example.test", False), ("fixtoken7k2m9q4w", False), (pin, False),
              ("/ws-fixture", True), ("%LOCALAPPDATA%\\FixTag-0001", True),
              ("192.0.2.10", False), ("kernel32.dll", False)]
    return bytes(16) + b"".join(
        encrypt_record(0x1000 + 77 * index, text, wide) for index, (text, wide) in enumerate(values)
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
    """A harmless DLL: one ret, a data word, an export directory and a process-name block."""
    rdata_rva = 0x3000
    names = b"hvnc_abe.dll\0abe_bootstrap\0g_abe_scratch\0"
    directory_size = 40
    functions = rdata_rva + directory_size
    name_pointers = functions + 8
    ordinals = name_pointers + 8
    name_base = ordinals + 4
    directory = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, name_base, 1, 2, 2, functions,
                            name_pointers, ordinals)
    tables = struct.pack("<IIIIHH", 0x1000, 0x2000, name_base + 13, name_base + 27, 0, 1)
    block = b"alpha.exe\0beta.exe\0gamma.exe\0"
    rdata = directory + tables + names + bytes(8) + block
    sections = [(b".text", 0x1000, b"\xc3", CODE), (b".data", 0x2000, bytes(8), DATA_RW),
                (b".rdata", rdata_rva, rdata, DATA_RO)]
    return build_pe(sections, is_dll=True, export_directory=(rdata_rva, len(rdata)))


def build_agent(helper: bytes) -> bytes:
    public_key = SIGNING_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    port_anchor = bytes.fromhex("b8fb2000004c8d0d0000000066894320")
    lea_offset = len(port_anchor) + 21 * len(DECODER)
    key_rva = 0x3000 + 0x10
    lea_key = b"\x4c\x8d\x05" + struct.pack("<i", key_rva - (0x1000 + lea_offset + 7))
    text = port_anchor + DECODER * 21 + lea_key + b"\xe8\0\0\0\0\xc3"
    rdata = bytes(0x10) + public_key + bytes(0x10) + helper
    stub = b"PGD1" + bytes(4) + RC4_KEY + b"\0"
    rdata_end = 0x3000 + len(rdata)
    stub_rva = -(-rdata_end // SECTION_ALIGNMENT) * SECTION_ALIGNMENT
    sections = [(b".text", 0x1000, text, CODE), (b".data", 0x2000, string_records(), DATA_RW),
                (b".rdata", 0x3000, rdata, DATA_RO), (b".stub", stub_rva, stub, CODE | DATA_RW)]
    image = build_pe(sections, is_dll=False)
    return image + SIGNING_KEY.sign(image)


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    helper = build_helper()
    (out / "agent.bin").write_bytes(build_agent(helper))
    (out / "helper.bin").write_bytes(helper)
    (out / "negative.bin").write_bytes(build_pe([(b".text", 0x1000, b"\xc3", CODE)], False))
    public_key = SIGNING_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    print(f"expected Ed25519 public key: {public_key.hex()}")
    print(f"expected RC4 key: {RC4_KEY.hex()}")
    print(f"expected helper sha256: {hashlib.sha256(helper).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
