#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the StealcStealer helper unpacker (no sample bytes, never run).

Each input is a PE32+ AMD64 file. .text holds the CIS language exit switch (yara_rule anchor) and an injector-shaped
function (`mov esi, size; mov r9, rsi; lea r8, [rip + helper]; call`), described by one .pdata entry. .data holds
a fake helper: a tiny AMD64 PE whose first bytes are replaced by the public pe_to_shellcode stub (`add rax, 0x400`),
followed by 0x100 bytes standing in for the reflective loader.

Usage: python3 -I make_unpack_fixture.py OUT_DIR
Writes OUT_DIR/positive.bin (one child: the 0x500-byte helper, sha256 printed by the module),
OUT_DIR/not_packed.bin (no helper stub: not applicable, nothing written, yara_rule silent) and
OUT_DIR/damaged.bin (stub and injector present, r9 not loaded from an immediate: failed). Exit codes: 0 written, 2 usage.
"""

import struct
import sys
from pathlib import Path

IMAGE_BASE = 0x140000000
TEXT_RVA, RDATA_RVA, DATA_RVA, PDATA_RVA = 0x1000, 0x2000, 0x3000, 0x4000
SECTION_RAW_BYTES = 0x800
LANGUAGE_SWITCH = bytes.fromhex(
    "ff1500000000 0fb7c8 81e919040000 7414 83e909 740f 83e901 740a 83e91c 7405 83f904 7508"
    " 33c9 ff1500000000 c3"
)
HELPER_STUB = bytes.fromhex("4d5a4552e800000000594883e909488bc14805")
INNER_PE_BYTES = 0x400
LOADER_BYTES = 0x100
INJECTOR_OFFSET = 0x40  # of the injector function in .text
HELPER_OFFSET = 0x10  # of the helper in .data


def pe_headers(machine: int, sections: list, exception_directory: tuple = (0, 0)) -> bytearray:
    """MZ, PE, PE32+ optional header with 16 data directories, then the section table."""
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, machine, len(sections), 0, 0, 0, 0xF0, 0x22)
    optional = 0x98
    struct.pack_into("<H", headers, optional, 0x20B)
    struct.pack_into("<Q", headers, optional + 0x18, IMAGE_BASE)
    struct.pack_into("<II", headers, optional + 0x20, 0x1000, 0x200)  # section, file alignment
    struct.pack_into("<I", headers, optional + 0x6C, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", headers, optional + 0x70 + 3 * 8, *exception_directory)
    table = optional + 0xF0
    for index, (name, rva, raw_offset, size, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", headers, table + 40 * index, name, size, rva, size,
                         raw_offset, 0, 0, 0, 0, flags)
    return headers


def build_helper() -> bytes:
    """A tiny AMD64 PE (headers + one section), stub over its start, then the loader stand-in."""
    inner = pe_headers(0x8664, [(b".text", 0x1000, 0x200, 0x200, 0x60000020)])[:0x200]
    inner += b"\xc3" * (INNER_PE_BYTES - len(inner))
    head = HELPER_STUB + struct.pack("<I", INNER_PE_BYTES) + b"\xff\xd0\xc3"
    return head + bytes(inner[len(head) :]) + b"\x90" * LOADER_BYTES


def build(with_stub: bool = True, size_register: str = "rsi") -> bytes:
    helper = build_helper() if with_stub else b"\0" * (INNER_PE_BYTES + LOADER_BYTES)
    data = (b"\0" * HELPER_OFFSET + helper).ljust(SECTION_RAW_BYTES, b"\0")
    injector = bytearray(bytes.fromhex("be") + struct.pack("<I", len(helper)))  # mov esi, size
    copy_to_r9 = {"rsi": "4989f1", "rbx": "4989d9"}[size_register]  # mov r9, rsi | mov r9, rbx
    injector += bytes.fromhex("4889d9") + bytes.fromhex(copy_to_r9)  # mov rcx, rbx; then the copy
    lea_end = TEXT_RVA + INJECTOR_OFFSET + len(injector) + 7
    target = DATA_RVA + HELPER_OFFSET
    injector += b"\x4c\x8d\x05" + struct.pack("<i", target - lea_end) + bytes.fromhex("ffd7 c3")
    text = (LANGUAGE_SWITCH.ljust(INJECTOR_OFFSET, b"\xcc") + injector).ljust(SECTION_RAW_BYTES, b"\xcc")
    rdata = b"\x01\x00\x00\x00".ljust(SECTION_RAW_BYTES, b"\0")  # unwind info: version 1, no codes
    begin = TEXT_RVA + INJECTOR_OFFSET
    pdata = struct.pack("<III", begin, begin + len(injector), RDATA_RVA).ljust(SECTION_RAW_BYTES, b"\0")
    sections = [
        (b".text", TEXT_RVA, 0x400, SECTION_RAW_BYTES, 0x60000020),
        (b".rdata", RDATA_RVA, 0x400 + SECTION_RAW_BYTES, SECTION_RAW_BYTES, 0x40000040),
        (b".data", DATA_RVA, 0x400 + 2 * SECTION_RAW_BYTES, SECTION_RAW_BYTES, 0xC0000040),
        (b".pdata", PDATA_RVA, 0x400 + 3 * SECTION_RAW_BYTES, SECTION_RAW_BYTES, 0x40000040),
    ]
    headers = pe_headers(0x8664, sections, (PDATA_RVA, 12))
    return bytes(headers) + text + rdata + data + pdata


def build_positive() -> bytes:
    return build()


def build_not_packed() -> bytes:
    return build(with_stub=False)


def build_damaged() -> bytes:
    return build(size_register="rbx")


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, builder in (("positive", build_positive), ("not_packed", build_not_packed),
                          ("damaged", build_damaged)):
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
