"""Builds harmless SYNTHETIC PE files that carry (or not) the Inno Setup offset-table resource. Not real installers.

They contain only the resource RT_RCDATA/11111 with Inno's magic and a version number, so the detection and dispatch
can be tested. They hold no installer data: extraction of real files is NOT exercised by these fixtures. Never run.
"""

import struct

SETUPLDR_MAGIC = bytes([ord("r"), ord("D"), ord("l"), ord("P"), ord("t"), ord("S"), 0xCD, 0xE6, 0xD7, ord("{"), 0x0B, ord("*")])
IMAGE_BASE, SECTION_RVA, HEADERS_SIZE, RSRC_RAW_SIZE = 0x400000, 0x1000, 0x200, 0x200
DATA_OFFSET_IN_RSRC = 0x60


def build_resource_section(table: bytes) -> bytes:
    """Resource tree RT_RCDATA(10) -> id 11111 -> language 0x409 -> data entry -> ``table`` bytes."""
    directory = lambda entry_id, target: struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", entry_id, target)  # noqa: E731
    data = directory(10, 0x80000000 | 0x18) + directory(11111, 0x80000000 | 0x30) + directory(0x409, 0x48)
    data += struct.pack("<IIII", SECTION_RVA + DATA_OFFSET_IN_RSRC, len(table), 0, 0)
    return data.ljust(DATA_OFFSET_IN_RSRC, b"\x00") + table


def build_synthetic_pe(table_version, total_size: int = 0x10100) -> bytes:
    """A tiny valid-looking PE32 with one .rsrc section. ``table_version`` None: no resource at all."""
    section = build_resource_section(SETUPLDR_MAGIC + struct.pack("<I", table_version) + bytes(48)) if table_version else bytes(16)
    section = section.ljust(RSRC_RAW_SIZE, b"\x00")
    dos_header = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    optional = struct.pack("<HBB", 0x10B, 1, 0) + struct.pack("<IIIIII", 0, RSRC_RAW_SIZE, 0, 0, 0, SECTION_RVA)
    optional += struct.pack("<III", IMAGE_BASE, 0x1000, 0x200) + struct.pack("<HHHHHH", 4, 0, 0, 0, 4, 0)
    optional += struct.pack("<IIII", 0, SECTION_RVA + 0x1000, HEADERS_SIZE, 0) + struct.pack("<HH", 2, 0)
    optional += struct.pack("<IIIIII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    directories = [(0, 0)] * 16
    directories[2] = (SECTION_RVA, RSRC_RAW_SIZE) if table_version else (0, 0)
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in directories)
    section_header = struct.pack("<8sIIIIIIHHI", b".rsrc", RSRC_RAW_SIZE, SECTION_RVA, RSRC_RAW_SIZE, HEADERS_SIZE, 0, 0, 0, 0, 0x40000040)
    header = (dos_header + b"PE\x00\x00" + coff + optional + section_header).ljust(HEADERS_SIZE, b"\x00")
    return (header + section).ljust(total_size, b"\xaa")  # overlay filler, enough to pass the 64 KB minimum
