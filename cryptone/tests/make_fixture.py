#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the CryptOne unpacker. Harmless generated data, never run, no sample bytes.

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Writes into OUT_DIR:
  positive.bin     PE32 stub: .text holds the four decoder-loop byte shapes of the family rule (bytes only, not real code),
                   .rsrc holds one named resource (FIXTURETYPE/FIXTURENAME, not the reference build's names) of 4654 bytes:
                   <size dword> + stage-2 ciphered with the forward transform and interleaved with junk blocks. Stage-2 =
                   known-plaintext case 0 of the core's table (API import names) + <size dword><minimal PE32> + random padding.
                   Expected: unpacked, one child equal to build_child_pe() (1024 bytes).
  not_packed.bin   the same stub shape without the decoder bytes, and a resource whose plaintext is in no known case:
                   not_applicable (no key recovered), nothing written.
  no_resource.bin  a PE32 with no decoder bytes and no resource directory: not_applicable, nothing written.
  damaged.bin      positive.bin with the embedded PE's "PE\\0\\0" signature broken before ciphering: the key is recovered
                   but no parameter pair yields a valid PE, so the core reports not_applicable (see README).
Exit codes: 0 written, 2 usage.
"""

import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # the core, for its known-plaintext table only (data)

from cryptone_unpacker import KNOWN_PLAINTEXTS  # noqa: E402

# Synthetic parameters, unlike the reference build (0xDC / 0x15 / 0x92F98).
DATA_BLOCK_SIZE = 0x50
JUNK_BLOCK_SIZE = 0x0D
ADD_XORKEY = 0x1A2B3C
KNOWN_CASE = 0
STAGE2_BYTES = 4000  # padded plaintext length: the ciphered resource then exceeds MIN_CANDIDATE_SIZE (4096)
RESOURCE_TYPE_NAME = "FIXTURETYPE"
RESOURCE_NAME = "FIXTURENAME"
DWORD_MASK = 0xFFFFFFFF
FILE_ALIGN = 0x200
TEXT_RVA, RSRC_RVA = 0x1000, 0x2000
# The family rule's decoder shapes with their wildcards filled by fixed bytes (data for the YARA gate only).
DECODER_SHAPES = b"".join(
    bytes.fromhex(shape)
    for shape in (
        "8b45f8 0145f4 8b45f0 01c7 8b45ec 01c7 eb",  # $dechunk
        "8b16 8916 011e 8b7dfc 81c711111111 03fb 03f8 81ef22222222",  # $decrypt_core
        "313e 83c304 83c604 3b5dfc 72",  # $decrypt_tail
        "ff7508 ff750c ff7510 ff7514 ff7518 ff3500104000 6a00 31d2 0355f8 52 c3 ffe2",  # $handover
    )
)


def build_child_pe() -> bytes:
    """A minimal valid PE32 (one .text section of filler text, 1024 bytes); harmless, never run."""
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x40)
    image[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x44, 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    optional = 0x58
    struct.pack_into("<HBBIIIIII", image, optional, 0x10B, 1, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x1000)
    struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", image, optional + 28, 0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0,
                     0x2000, 0x200, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    section = optional + 0xE0
    image[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", image, section + 36, 0x60000020)
    image[0x200:0x400] = (b"synthetic cryptone fixture child " * 16)[:0x200]  # 16 repeats fill the 0x200 bytes
    return bytes(image)


def build_stage2(child: bytes, head: bytes) -> bytes:
    """Plaintext stage-2: known head, <size dword><PE>, then seeded random padding to STAGE2_BYTES (a multiple of 4).

    Random, not zero, padding: a zero dword ciphers to the key itself and decrypts to zero under ANY candidate block pair, so
    zero padding would make the structural search confirm thousands of false candidates (106 s instead of seconds).
    """
    plain = head + struct.pack("<I", len(child)) + child
    return plain + random.Random(4000).randbytes(STAGE2_BYTES - len(plain))


def cipher_stage2(plain: bytes, key: int = ADD_XORKEY) -> bytes:
    """Forward transform of the README: ciphered = (plain XOR (i + key)) - i per dword, i = plaintext-space offset."""
    out = bytearray(len(plain))
    for i in range(0, len(plain), 4):
        (plain_dword,) = struct.unpack_from("<I", plain, i)
        struct.pack_into("<I", out, i, ((plain_dword ^ ((i + key) & DWORD_MASK)) - i) & DWORD_MASK)
    return bytes(out)


def interleave(ciphered: bytes) -> bytes:
    """<size dword>, then DATA_BLOCK_SIZE ciphered bytes followed by JUNK_BLOCK_SIZE junk bytes, repeated."""
    junk_source = random.Random(20261127)
    out = bytearray(struct.pack("<I", len(ciphered)))
    for offset in range(0, len(ciphered), DATA_BLOCK_SIZE):
        out += ciphered[offset : offset + DATA_BLOCK_SIZE] + junk_source.randbytes(JUNK_BLOCK_SIZE)
    return bytes(out)


def directory(named_entries: int, id_entries: int) -> bytes:
    """IMAGE_RESOURCE_DIRECTORY header (16 bytes) with its two entry counts."""
    return struct.pack("<IIHHHH", 0, 0, 0, 0, named_entries, id_entries)


def resource_string(name: str) -> bytes:
    return struct.pack("<H", len(name)) + name.encode("utf-16-le")


def build_resource_section(data: bytes, type_name: str, name: str) -> bytes:
    """.rsrc tree: root -> named type -> named entry -> language 0x409 -> data entry, then the strings and the data."""
    type_dir, name_dir, lang_dir, data_entry = 0x18, 0x30, 0x48, 0x60
    strings = 0x70
    type_string, name_string = strings, strings + len(resource_string(type_name))
    data_offset = (name_string + len(resource_string(name)) + 15) // 16 * 16
    section = bytearray()
    section += directory(1, 0) + struct.pack("<II", 0x80000000 | type_string, 0x80000000 | type_dir)
    section += directory(1, 0) + struct.pack("<II", 0x80000000 | name_string, 0x80000000 | name_dir)
    section += directory(0, 1) + struct.pack("<II", 0x409, data_entry)
    section = section.ljust(data_entry, b"\0") + struct.pack("<IIII", RSRC_RVA + data_offset, len(data), 0, 0)
    section = section.ljust(strings, b"\0") + resource_string(type_name) + resource_string(name)
    return bytes(section.ljust(data_offset, b"\0") + data)


def align(data: bytes) -> bytes:
    return data.ljust((len(data) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN, b"\0")


def build_stub(text: bytes, rsrc: bytes = b"") -> bytes:
    """PE32 stub: headers, .text at RVA 0x1000, optional .rsrc at RVA 0x2000 (data directory 2)."""
    sections = [(b".text", TEXT_RVA, align(text), 0x60000020)]
    if rsrc:
        sections.append((b".rsrc", RSRC_RVA, align(rsrc), 0x40000040))
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, 0x14C, len(sections), 0, 0, 0, 0xE0, 0x0102)
    optional = 0x98
    size_of_image = RSRC_RVA + (len(sections[-1][2]) + 0xFFF) // 0x1000 * 0x1000
    struct.pack_into("<HBBIIIIII", image, optional, 0x10B, 7, 0, 0x200, 0, 0, TEXT_RVA, TEXT_RVA, RSRC_RVA)
    struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", image, optional + 28, 0x400000, 0x1000, FILE_ALIGN, 4, 0, 0, 0, 4, 0, 0,
                     size_of_image, 0x400, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    if rsrc:
        struct.pack_into("<II", image, optional + 96 + 2 * 8, RSRC_RVA, len(rsrc))
    raw_pointer = 0x400
    for index, (name, rva, body, flags) in enumerate(sections):
        entry = optional + 0xE0 + index * 40
        image[entry : entry + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", image, entry + 8, len(body), rva, len(body), raw_pointer)
        struct.pack_into("<I", image, entry + 36, flags)
        raw_pointer += len(body)
    return bytes(image) + b"".join(body for _, _, body, _ in sections)


def build_positive(child: bytes = b"") -> bytes:
    stage2 = build_stage2(child or build_child_pe(), KNOWN_PLAINTEXTS[KNOWN_CASE])
    resource = interleave(cipher_stage2(stage2))
    return build_stub(DECODER_SHAPES, build_resource_section(resource, RESOURCE_TYPE_NAME, RESOURCE_NAME))


def build_not_packed() -> bytes:
    stage2 = build_stage2(build_child_pe(), b"synthetic plaintext in no known case ".ljust(416, b"."))
    resource = interleave(cipher_stage2(stage2))
    return build_stub(b"\x90" * 64, build_resource_section(resource, RESOURCE_TYPE_NAME, RESOURCE_NAME))


def build_no_resource() -> bytes:
    return build_stub(b"\x90" * 64)


def build_damaged() -> bytes:
    return build_positive(build_child_pe().replace(b"PE\0\0", b"XX\0\0", 1))


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    builders = (("positive", build_positive), ("not_packed", build_not_packed), ("no_resource", build_no_resource),
                ("damaged", build_damaged))
    for name, builder in builders:
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
