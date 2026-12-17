#!/usr/bin/env python3
"""Build SYNTHETIC LodgerStealer-shaped inputs (no sample bytes, never run).

Writes three small PE32+ files into OUT_DIR:
- stealer.bin: DLL whose .text holds the three yara_rule anchors, cryptify call sites
  (lea rdx; mov r8d, len) for a fake dead drop, a fake fallback C2 and a 32-digit secret, and an
  export `SyntheticLoader` whose code holds the ROR13 kernel32 hash.
- injector.bin: EXE with the same anchors, a cryptify site (lea rdx; push len; pop r8) for
  `SyntheticLoader`, and stealer.bin XORed with a 256-byte key, the key stored right after it.
- negative.bin: a PE without the anchors and without the key immediates (yara silent, exit 10).

Expected (stealer.bin): dead drop `https://t.me/synthetic_channel` (dead_drop_resolver), fallback
`https://c2.example.test:443/` (c2), secret `01234567890123456789012345678901`, loader export
`SyntheticLoader`; injector.bin: payload SHA-256 = SHA-256 of stealer.bin, key head
`0d1e2f405162738495a6b7c8d9eafb0c`, loader export `SyntheticLoader`.

Usage: python3 -I make_fixture.py OUT_DIR       Exit codes: 0 written, 2 usage.
"""

import struct
import sys
from pathlib import Path

CRYPTIFY_KEY = b"xnasff3wcedj"
INVOKER = bytes.fromhex(  # the toolkit's indirect-syscall invoker, as published
    "55 48 8b ec 53 57 56 48 81 ec 80 00 00 00 48 8b d9 4c 8b d2 49 8b d0 4d 8b c1 4c 8b 4d 30"
    "48 8d 75 38 48 8d 7c 24 20 48 c7 c1 08 00 00 00 f3 48 a5 0f b7 43 0c 4c 8b 1b 41 ff d3 48"
    "81 c4 80 00 00 00 5e 5f 5b 5d c3"
)
KEY_LOAD = bytes.fromhex("48b8786e617366663377488903c743086365646a")
BLOCK = bytes.fromhex(
    "16 1a 05 1f 0a 48 57 1b 0f 65 3e 0f 08 1f 03 02"
    "13 03 0c 45 02 03 16 0a 41 01 03 17 46 1e 11 00"
)
ROR13_COMPARE = bytes.fromhex("4181fa5bbc4a6a")  # cmp r10d, 0x6A4ABC5B (kernel32.dll)
STEALER_STRINGS = (
    "https://t.me/synthetic_channel",
    "https://c2.example.test:443",
    "01234567890123456789012345678901",
)
LOADER_EXPORT = b"SyntheticLoader"
PAYLOAD_KEY = bytes((13 + 17 * i) % 256 for i in range(256))
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
LOADER_FUNCTION_OFFSET = 0x100


def cryptify(text: bytes) -> bytes:
    return bytes(byte ^ CRYPTIFY_KEY[i % len(CRYPTIFY_KEY)] for i, byte in enumerate(text))


def call_site(at: int, target_rva: int, length: int, push_pop: bool) -> bytes:
    """lea rdx, [rip+target]; length into r8; call."""
    displacement = target_rva - (TEXT_RVA + at + 7)
    length_code = b"\x6a" + bytes([length]) + b"\x41\x58" if push_pop else b"\x41\xb8"
    if not push_pop:
        length_code += struct.pack("<I", length)
    return b"\x48\x8d\x15" + struct.pack("<i", displacement) + length_code + b"\xe8\0\0\0\0"


def export_directory(rva: int) -> bytes:
    """Two exports, names sorted: a decoy at the start of .text, the loader at +0x100.

    Layout: 40-byte directory, functions[2], names[2], ordinals[2], DLL name (12 B), the names.
    """
    functions_rva = rva + 40
    names_rva = functions_rva + 8
    ordinals_rva = names_rva + 8
    dll_name_rva = ordinals_rva + 4
    decoy_name = b"SyntheticDecoy\0"
    first_name_rva = dll_name_rva + 12
    second_name_rva = first_name_rva + len(decoy_name)
    head = struct.pack("<IIHHII", 0, 0, 0, 0, dll_name_rva, 1)
    head += struct.pack("<5I", 2, 2, functions_rva, names_rva, ordinals_rva)
    tables = struct.pack("<2I", TEXT_RVA, TEXT_RVA + LOADER_FUNCTION_OFFSET)
    tables += struct.pack("<2I", first_name_rva, second_name_rva) + struct.pack("<2H", 0, 1)
    return head + tables + b"synthetic\0\0\0" + decoy_name + LOADER_EXPORT + b"\0"


def build_pe(text: bytes, rdata: bytes, is_dll: bool, export: bool) -> bytes:
    """Headers (standard DOS header head), .text at 0x1000, .rdata at 0x2000 (raw padded)."""
    text = text.ljust(0x800, b"\0")  # zero padding: also reveals the key once XORed
    rdata = rdata + b"\0" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:16] = bytes.fromhex("4d5a90000300000004000000ffff0000")
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    characteristics = 0x2022 if is_dll else 0x0022
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, characteristics)
    optional = 0x98
    sizes = (len(text), len(rdata), 0, TEXT_RVA, TEXT_RVA)  # code, data, bss, entry, code base
    struct.pack_into("<HBBIIIII", headers, optional, 0x20B, 14, 0, *sizes)
    struct.pack_into("<QII", headers, optional + 24, 0x180000000, 0x1000, 0x200)
    struct.pack_into("<HH", headers, optional + 40, 6, 0)
    struct.pack_into("<HH", headers, optional + 48, 6, 0)
    size_of_image = RDATA_RVA + ((len(rdata) + 0xFFF) & ~0xFFF)
    struct.pack_into("<III", headers, optional + 56, size_of_image, 0x400, 0)
    struct.pack_into("<HH", headers, optional + 68, 2, 0x160)
    struct.pack_into("<I", headers, optional + 108, 16)
    if export:
        struct.pack_into("<II", headers, optional + 112, RDATA_RVA, 0x100)
    table = optional + 0xF0
    text_row = (b".text", len(text), TEXT_RVA, len(text), 0x400, 0, 0, 0, 0, 0x60000020)
    rdata_raw = 0x400 + len(text)
    rdata_row = (b".rdata", len(rdata), RDATA_RVA, len(rdata), rdata_raw, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", headers, table, *text_row)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40, *rdata_row)
    return bytes(headers) + text + rdata


def build_stealer() -> bytes:
    rdata = export_directory(RDATA_RVA).ljust(0x100, b"\0")
    text = bytearray(INVOKER + KEY_LOAD)
    for plain in STEALER_STRINGS:
        text += call_site(len(text), RDATA_RVA + len(rdata), len(plain), push_pop=False)
        rdata += cryptify(plain.encode("ascii"))
    text = text.ljust(LOADER_FUNCTION_OFFSET, b"\xcc") + ROR13_COMPARE + b"\xc3"
    return build_pe(bytes(text), rdata + BLOCK, is_dll=True, export=True)


def build_injector(payload: bytes) -> bytes:
    rdata = cryptify(LOADER_EXPORT) + BLOCK
    text = INVOKER + KEY_LOAD
    text += call_site(len(text), RDATA_RVA, len(LOADER_EXPORT), push_pop=True)
    encrypted = bytes(byte ^ PAYLOAD_KEY[i % 256] for i, byte in enumerate(payload))
    return build_pe(text, rdata + encrypted + PAYLOAD_KEY, is_dll=False, export=False)


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    stealer = build_stealer()
    (out / "stealer.bin").write_bytes(stealer)
    (out / "injector.bin").write_bytes(build_injector(stealer))
    (out / "negative.bin").write_bytes(build_pe(b"\xc3", b"synthetic", is_dll=False, export=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
