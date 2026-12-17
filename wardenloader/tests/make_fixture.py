#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the WardenLoader unpacker: tiny PE32+ files, no sample bytes, never run.

Usage: python3 -I make_fixture.py OUT_DIR
Writes seven files and exits 0 (2 on usage error):
- OUT_DIR/positive.bin: a keystream-codec injector whose chunk tables hold a small DLL; unpacks to EXPECTED_CHILD
  (exit 0);
- OUT_DIR/positive_rotated.bin: a rotated-alphabet injector whose encoded cells hold the same DLL; unpacks to
  EXPECTED_CHILD (exit 0);
- OUT_DIR/damaged_rotated.bin: positive_rotated.bin without its section table: the header cell decodes, no shipped
  section is found: failed, no child (exit 13);
- OUT_DIR/positive_splitmix.bin: a splitmix-codec injector whose one chunk table holds the header blob then the section
  blob of the same DLL, the section seed split between an immediate and a TLS template qword; unpacks to
  EXPECTED_CHILD (exit 0);
- OUT_DIR/damaged_splitmix.bin: positive_splitmix.bin whose section-blob state immediate is changed: the header
  decodes, the section blob does not: failed, no child (exit 13);
- OUT_DIR/not_packed.bin: a PE32+ AMD64 with no chunk table and no decoder bytes: not applicable, nothing written
  (exit 11); the yara rule does not fire;
- OUT_DIR/damaged.bin: the positive file whose section-blob state immediate is changed: the header decodes, the
  section blob does not: failed, no child (exit 13).

The keystream blobs are encoded with the inverse of the core's decoder (raw stream for the header, LZ literals for
the sections, then the same keystream and shuffled base64) under a synthetic seed and states. The rotated-alphabet
cells are byte-LZ literal streams in rotated base64 under a synthetic alphabet and keys. The splitmix blobs are an
LSB-first raw stream (header) and LZ literals (sections) under the splitmix keystream and the alphabet shuffled from
the reversed base order, with a TLS directory whose template holds the qword that completes the section seed. The
decoder byte patterns the service rules key on are placed in .text as data, not as a working program. The fixture proves the locating steps, the
seed and state search (TLS-split seed included), the cell scan and key probe, the section table lookups, the statuses
and the round trips; it does not prove a real build's constants, the Huffman path or LZ match words (the real builds
exercise them).
"""

import base64
import hashlib
import struct
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import wardenloader_unpacker as core  # noqa: E402  (the unpacker core, not sample code)

SEED = 0x1122334455667788  # synthetic alphabet seed, unrelated to any real build
HEADER_STATE = 0x0123456789ABCDEF  # synthetic keystream states
SECTIONS_STATE = 0x0FEDCBA987654321
WRONG_SECTIONS_STATE = 0x0FEDCBA987654320
IMAGE_BASE = 0x140000000
HEADERS_BYTES = 0x400
FILE_ALIGNMENT = 0x200
CODE, READ_ONLY, READ_WRITE = 0x60000020, 0x40000040, 0xC0000040
RELOCATIONS = 0x42000040
EXE_CHARACTERISTICS, DLL_CHARACTERISTICS = 0x0022, 0x2022
# Decoder byte patterns the service rule wants (key derivation, keystream step, skip-57 counter), wildcards filled;
# the core also wants the toolkit immediates as movabs operands (placed by build_injector).
DECODER_PATTERNS = bytes.fromhex(
    "48BA3245E9B6044606A6" "4833CA48C1C11948B80D1548ED2DD6102F4803C8" "4885C9" "48BAB936A6075866EB8A480F45D1"
    "48C1C2194801C2488BC249C1E8184C33C04D0FAFC14D8BC849C1E9204D31C8"
    "49FFC0BA000000004983FE38740549FFC6410FB650FF"
)


# ---- a minimal PE32+ AMD64 ------------------------------------------------------------------------------------------
def build_pe64(sections: list, characteristics: int, entry_rva: int) -> bytes:
    """DOS header, PE signature, AMD64 COFF, PE32+ optional header, then (name, rva, content, flags) sections."""
    raw_offset = HEADERS_BYTES
    table, body = b"", b""
    for name, rva, content, flags in sections:
        raw_size = -(-len(content) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        table += struct.pack("<8sIIIIIIHHI", name, raw_size, rva, raw_size, raw_offset, 0, 0, 0, 0, flags)
        body += content.ljust(raw_size, b"\x00")
        raw_offset += raw_size
    size_of_image = sections[-1][1] + 0x1000 * (-(-len(sections[-1][2]) // 0x1000))
    optional = bytearray(0xF0)
    struct.pack_into("<HBBIIIII", optional, 0, 0x20B, 14, 0, 0, 0, 0, entry_rva, sections[0][1])
    struct.pack_into("<QII", optional, 24, IMAGE_BASE, 0x1000, FILE_ALIGNMENT)
    struct.pack_into("<II", optional, 56, size_of_image, HEADERS_BYTES)
    struct.pack_into("<H", optional, 68, 2)  # Windows GUI
    struct.pack_into("<I", optional, 108, 16)  # NumberOfRvaAndSizes
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, len(optional), characteristics)
    headers = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\x00\x00" + coff + bytes(optional) + table
    return headers.ljust(HEADERS_BYTES, b"\x00") + body


# ---- the payload the injector carries -------------------------------------------------------------------------------
PAYLOAD_SECTIONS = [
    (b".text", 0x1000, b"\xb8\x01\x00\x00\x00\xc3".ljust(FILE_ALIGNMENT, b"\xcc"), CODE),  # mov eax, 1; ret
    (b".rdata", 0x2000, (b"wardenloader fixture payload data " * 15).ljust(FILE_ALIGNMENT, b"\x00"), READ_ONLY),
    (b".reloc", 0x3000, bytes(FILE_ALIGNMENT), RELOCATIONS),  # not shipped: rebuilt as zeros
]
PAYLOAD = build_pe64(PAYLOAD_SECTIONS, DLL_CHARACTERISTICS, 0x1000)
EXPECTED_CHILD = {hashlib.sha256(PAYLOAD).hexdigest(): len(PAYLOAD)}
SHIPPED = PAYLOAD_SECTIONS[:2]


# ---- the inverse of the core's decoder ------------------------------------------------------------------------------
def bits_to_bytes(bits: str) -> bytes:
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def encode_raw_stream(data: bytes) -> bytes:
    """Flag 0 (raw), width selector 0 (24-bit length), then every byte on 8 bits."""
    return bits_to_bytes("0" + "00" + format(len(data), "024b") + "".join(format(value, "08b") for value in data))


def encode_lz_literal_stream(data: bytes) -> bytes:
    """Flag 1 (compressed), width selector 0, length, mode bit 0 (LZ), then one literal token per byte."""
    tokens = "".join("1" + format(value, "08b") for value in data)
    return bits_to_bytes("1" + "00" + format(len(data), "024b") + "0" + tokens)


def encode_text(stream: bytes, state: int) -> bytes:
    """Keystream, standard base64 mapped to the shuffled alphabet, one filler character after every 56."""
    alphabet = core.shuffle_alphabet(SEED)
    standard = base64.b64encode(core.apply_keystream(stream, state)).rstrip(b"=")
    mapped = standard.translate(bytes.maketrans(core.STANDARD_BASE64_ALPHABET, alphabet))
    lines = [mapped[start : start + 56] for start in range(0, len(mapped), 56)]
    return b"".join(line + alphabet[:1] if len(line) == 56 else line for line in lines)


def split_in_chunks(text: bytes, count: int) -> list:
    size = -(-len(text) // count)
    return [text[start : start + size] for start in range(0, len(text), size)]


# ---- the injector ---------------------------------------------------------------------------------------------------
class SectionImage:
    """A section body built by appending 16-byte aligned items; ``place`` returns the item's VA."""

    def __init__(self, rva: int) -> None:
        self.rva = rva
        self.body = bytearray()

    def place(self, item: bytes) -> int:
        self.body += bytes(-len(self.body) % 16)
        virtual_address = IMAGE_BASE + self.rva + len(self.body)
        self.body += item
        return virtual_address


def chunk_table(image: SectionImage, chunks: list) -> bytes:
    """Place each chunk, return the {pointer, length} entries pointing to them."""
    return b"".join(core.CHUNK_ENTRY.pack(image.place(chunk), len(chunk)) for chunk in chunks)


def unsigned_payload_header() -> bytes:
    """The payload's header with MZ and PE zeroed, as every injector ships it."""
    unsigned_header = bytearray(PAYLOAD[:HEADERS_BYTES])
    unsigned_header[0:2] = bytes(2)
    unsigned_header[0x40:0x44] = bytes(4)
    return bytes(unsigned_header)


def build_injector(sections_state: int) -> bytes:
    header_text = encode_text(encode_raw_stream(unsigned_payload_header()), HEADER_STATE)
    sections_text = encode_text(encode_lz_literal_stream(b"".join(item[2] for item in SHIPPED)), SECTIONS_STATE)
    rdata, data = SectionImage(0x2000), SectionImage(0x4000)
    rdata.place(chunk_table(rdata, split_in_chunks(header_text, 2)))
    for blob_offset, (_, rva, content, flags) in zip((0, FILE_ALIGNMENT), SHIPPED):
        # raw size, virtual size, RVA, characteristics, offset in the section blob
        rdata.place(struct.pack("<5I", len(content), len(content), rva, flags, blob_offset))
    data.place(chunk_table(rdata, split_in_chunks(sections_text, 3)))
    immediates = (*core.TOOLKIT_CODE_IMMEDIATES, SEED, HEADER_STATE, sections_state)
    code = b"".join(b"\x48\xb8" + value.to_bytes(8, "little") for value in immediates)  # movabs rax, imm64
    text = code + DECODER_PATTERNS + b"\xc3"
    sections = [(b".text", 0x1000, text, CODE), (b".rdata", 0x2000, bytes(rdata.body), READ_ONLY),
                (b".data", 0x4000, bytes(data.body), READ_WRITE)]
    return build_pe64(sections, EXE_CHARACTERISTICS, 0x1000)


# ---- the rotated-alphabet injector ----------------------------------------------------------------------------------
ROTATED_ALPHABET = core.STANDARD_BASE64_ALPHABET[::-1]  # synthetic permutation, unrelated to any real build
# Decoder byte patterns of the rotated-alphabet rule (reverse-table loop, LZ match-word load), wildcard filled.
ROTATED_DECODER_PATTERNS = bytes.fromhex("4400E280E23F88540410" "49FFC4" "420FB63429420FB6442901")


def encode_cell(plaintext: bytes, key: int) -> bytes:
    """Byte-LZ literal stream (u32 length, 0xff flag before every 8 literals), then base64 rotated by ``key``."""
    stream = bytearray(struct.pack("<I", len(plaintext)))
    for start in range(0, len(plaintext), 8):
        stream += b"\xff" + plaintext[start : start + 8]
    standard = base64.b64encode(bytes(stream))
    rotated = bytes(ROTATED_ALPHABET[(index + key) % 64] for index in range(64))
    return standard.translate(bytes.maketrans(core.STANDARD_BASE64_ALPHABET + b"=", rotated + b"="))


def build_rotated_injector(with_section_table: bool) -> bytes:
    rdata = SectionImage(0x2000)
    rdata.place(ROTATED_ALPHABET)
    rdata.place(encode_cell(b"kernel32.dll\0", 0x11))  # a string cell, ignored by the core
    rdata.place(encode_cell(unsigned_payload_header(), 0x22))
    rdata.place(encode_cell(PAYLOAD[HEADERS_BYTES:], 0x05))
    raw_offset = HEADERS_BYTES
    for _, rva, content, flags in PAYLOAD_SECTIONS if with_section_table else []:
        # VirtualSize, Characteristics, SizeOfRawData, VA, offset in the section blob
        rdata.place(struct.pack("<5I", len(content), flags, len(content), rva, raw_offset - HEADERS_BYTES))
        raw_offset += len(content)
    text = ROTATED_DECODER_PATTERNS + b"\xc3"
    sections = [(b".text", 0x1000, text, CODE), (b".rdata", 0x2000, bytes(rdata.body), READ_ONLY)]
    return build_pe64(sections, EXE_CHARACTERISTICS, 0x1000)


# ---- the splitmix-codec injector ------------------------------------------------------------------------------------
SPLITMIX_HEADER_SEED = 0x2233445566778899  # synthetic seeds and states, unrelated to any real build
SPLITMIX_HEADER_STATE = 0x13579BDF02468ACE
SPLITMIX_SECTIONS_SEED_IMMEDIATE = 0x0102030405060708  # the code XORs it with the TLS template qword below
SPLITMIX_TLS_TEMPLATE_QWORD = 0x5A5A5A5AA5A5A5A5
SPLITMIX_SECTIONS_STATE = 0x2468ACE013579BDF
WRONG_SPLITMIX_SECTIONS_STATE = 0x2468ACE013579BDE
TLS_DIRECTORY_ENTRY_OFFSET = 0x110  # data directory 9 (TLS) in build_pe64's optional header (0x58 + 112 + 9 * 8)
TLS_DIRECTORY_BYTES = 40  # IMAGE_TLS_DIRECTORY64


def lsb_first_bytes(bits: str) -> bytes:
    """Pack bits given in reading order, each byte filled from its least significant bit."""
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[start : start + 8][::-1], 2) for start in range(0, len(bits), 8))


def encode_splitmix_raw_stream(data: bytes) -> bytes:
    """Raw flag 1, width selector 0 (24-bit length), length, the unused bit, then every byte on 8 bits."""
    body = "".join(format(value, "08b") for value in data)
    return lsb_first_bytes("1" + "00" + format(len(data), "024b") + "0" + body)


def encode_splitmix_lz_literal_stream(data: bytes) -> bytes:
    """Raw flag 0 (LZ), width selector 0, length, the unused bit, then one literal token per byte."""
    tokens = "".join("1" + format(value, "08b") for value in data)
    return lsb_first_bytes("0" + "00" + format(len(data), "024b") + "0" + tokens)


def encode_splitmix_text(stream: bytes, seed: int, state: int) -> bytes:
    """Splitmix keystream, then standard base64 (unpadded) mapped to the alphabet shuffled from the reversed order."""
    alphabet = core.shuffle_alphabet(seed, core.SPLITMIX_BASE_ALPHABET)
    standard = base64.b64encode(core.apply_splitmix_keystream(stream, state)).rstrip(b"=")
    return standard.translate(bytes.maketrans(core.STANDARD_BASE64_ALPHABET, alphabet))


def build_splitmix_injector(sections_state: int) -> bytes:
    header_text = encode_splitmix_text(
        encode_splitmix_raw_stream(unsigned_payload_header()), SPLITMIX_HEADER_SEED, SPLITMIX_HEADER_STATE)
    sections_seed = SPLITMIX_SECTIONS_SEED_IMMEDIATE ^ SPLITMIX_TLS_TEMPLATE_QWORD
    sections_stream = encode_splitmix_lz_literal_stream(b"".join(item[2] for item in SHIPPED))
    sections_text = encode_splitmix_text(sections_stream, sections_seed, SPLITMIX_SECTIONS_STATE)
    rdata, data = SectionImage(0x2000), SectionImage(0x4000)
    data.place(chunk_table(rdata, split_in_chunks(header_text, 2) + split_in_chunks(sections_text, 3)))
    for blob_offset, (_, rva, content, flags) in zip((0, FILE_ALIGNMENT), SHIPPED):
        # raw size, virtual size, RVA, characteristics, offset in the section blob
        rdata.place(struct.pack("<5I", len(content), len(content), rva, flags, blob_offset))
    template_va = data.place(struct.pack("<QQ", 0, SPLITMIX_TLS_TEMPLATE_QWORD))
    tls_directory_va = data.place(struct.pack("<QQQQII", template_va, template_va + 16, 0, 0, 0, 0))
    keystream_immediates = core.SPLITMIX_CODE_IMMEDIATES[:3]  # loaded at two decoder sites, as the rule wants
    immediates = (*core.SPLITMIX_CODE_IMMEDIATES, *keystream_immediates, SPLITMIX_HEADER_SEED, SPLITMIX_HEADER_STATE,
                  SPLITMIX_SECTIONS_SEED_IMMEDIATE, sections_state)
    code = b"".join(b"\x48\xb8" + value.to_bytes(8, "little") for value in immediates)  # movabs rax, imm64
    sections = [(b".text", 0x1000, code + b"\xc3", CODE), (b".rdata", 0x2000, bytes(rdata.body), READ_ONLY),
                (b".data", 0x4000, bytes(data.body), READ_WRITE)]
    injector = bytearray(build_pe64(sections, EXE_CHARACTERISTICS, 0x1000))
    struct.pack_into("<II", injector, TLS_DIRECTORY_ENTRY_OFFSET, tls_directory_va - IMAGE_BASE, TLS_DIRECTORY_BYTES)
    return bytes(injector)


def build_not_packed() -> bytes:
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", CODE), (b".rdata", 0x2000, b"plain data " * 40, READ_ONLY)]
    return build_pe64(sections, EXE_CHARACTERISTICS, 0x1000).ljust(0x1000, b"\x00")


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "positive.bin").write_bytes(build_injector(SECTIONS_STATE))
    (out / "not_packed.bin").write_bytes(build_not_packed())
    (out / "damaged.bin").write_bytes(build_injector(WRONG_SECTIONS_STATE))
    (out / "positive_rotated.bin").write_bytes(build_rotated_injector(with_section_table=True))
    (out / "damaged_rotated.bin").write_bytes(build_rotated_injector(with_section_table=False))
    (out / "positive_splitmix.bin").write_bytes(build_splitmix_injector(SPLITMIX_SECTIONS_STATE))
    (out / "damaged_splitmix.bin").write_bytes(build_splitmix_injector(WRONG_SPLITMIX_SECTIONS_STATE))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
