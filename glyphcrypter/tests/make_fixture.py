#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the GlyphCrypter unpacker: PE32+ files, no sample bytes, never run.

Usage: python3 -I make_fixture.py OUT_DIR
Writes four files and exits 0 (2 on usage error):
- OUT_DIR/positive.bin: a crypter laid out like the known build (same resources, blob RVAs and
  permutation constants) whose text holds a synthetic PE; unpacks to EXPECTED_CHILD (exit 0);
- OUT_DIR/unknown_build.bin: the same file without the key permutation constants in its code:
  toolkit code recognised, build unknown: identified, no child (exit 10);
- OUT_DIR/damaged.bin: the positive file with one container symbol replaced by a byte outside the
  alphabet: failed, no child (exit 13);
- OUT_DIR/not_packed.bin: a PE32+ AMD64 with no decoder code: not applicable, nothing written
  (exit 11); no yara rule fires.

The text is encoded with the inverse of the core's steps (LZ literals and distance-1 matches, the
keystream subtracted, symbol pairs, records, segment permutations) under synthetic seeds and a
synthetic key table. The decoder byte patterns the service rules and the core key on are placed in
.text as data, not as a working program; the three seeds sit in an order other than the core's, to
prove the order search. The fixture proves the locating steps, the seed order search, every decoding
step and the statuses; it does not prove that a real build uses these seeds or the same layout.
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import glyphcrypter_unpacker as core  # noqa: E402  (the unpacker core, not sample code)

BUILD = core.KNOWN_BUILDS[0]
SEEDS = core.KeystreamSeeds(symbol_xor=0x5EED1111, row=0x5EED2222, column=0x5EED3333)  # synthetic
IMAGE_BASE = 0x140000000
HEADERS_BYTES = 0x400
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
CODE, READ_ONLY = 0x60000020, 0x40000040
EXE_CHARACTERISTICS = 0x0022
RESOURCE_DIRECTORY_SLOT = 2
ENGLISH_US = 1033
FIRST_RECORD_OUT_BYTES = 0x40000  # where the record stream is split into two records
DAMAGED_CONTAINER_OFFSET = 0x100  # inside the first record's symbol pairs
LZ_MAX_LITERAL_RUN = 0x7F
LZ_MAX_MATCH = 0x7F + core.LZ_MIN_MATCH
# Decoder shapes: the codec block (symbol seed, the shape of the service rule), a seeded fmix32
# block (row and column seeds), the LZ magic compares; jump displacements zero.
CODEC_BLOCK_HEAD = bytes.fromhex("418D400135")
FMIX32_HEAD = bytes.fromhex("69C8CFE988DB")
CODEC_BLOCK_TAIL = bytes.fromhex("8BC1C1E81133C169C8F39B11088BC1C1E80D33C169C82D313FE28BC1C1E80F33C132D0")
LZ_MAGIC_COMPARES = bytes.fromhex(
    "83FB080F8200000000803F560F8500000000807F01710F8500000000807F02020F8500000000807F0305"
)


# ---- the payload the crypter carries --------------------------------------------------------------------------------
def build_pe64(sections: list, entry_rva: int, resource_directory: tuple = (0, 0)) -> bytes:
    """DOS header, PE signature, AMD64 COFF, PE32+ optional header, then (name, rva, content, flags) sections."""
    raw_offset = HEADERS_BYTES
    table, body = b"", b""
    for name, rva, content, flags in sections:
        raw_size = -(-len(content) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        table += struct.pack("<8sIIIIIIHHI", name, raw_size, rva, raw_size, raw_offset, 0, 0, 0, 0, flags)
        body += content.ljust(raw_size, b"\x00")
        raw_offset += raw_size
    last_rva, last_content = sections[-1][1], sections[-1][2]
    size_of_image = last_rva + SECTION_ALIGNMENT * (-(-len(last_content) // SECTION_ALIGNMENT))
    optional = bytearray(0xF0)
    struct.pack_into("<HBBIIIII", optional, 0, 0x20B, 14, 0, 0, 0, 0, entry_rva, sections[0][1])
    struct.pack_into("<QII", optional, 24, IMAGE_BASE, SECTION_ALIGNMENT, FILE_ALIGNMENT)
    struct.pack_into("<II", optional, 56, size_of_image, HEADERS_BYTES)
    struct.pack_into("<H", optional, 68, 2)  # Windows GUI
    struct.pack_into("<I", optional, 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", optional, 112 + 8 * RESOURCE_DIRECTORY_SLOT, *resource_directory)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, len(optional), EXE_CHARACTERISTICS)
    headers = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\x00\x00" + coff + bytes(optional) + table
    return headers.ljust(HEADERS_BYTES, b"\x00") + body


def build_payload(filler_bytes: int) -> bytes:
    """A PE32+ of exactly the build's buffer size: `ret`, pseudo-random filler, then zeros."""
    text_bytes = BUILD.buffer_bytes - HEADERS_BYTES
    filler = hashlib.shake_256(b"glyphcrypter fixture payload").digest(filler_bytes)
    text = (b"\xc3" + filler + b"\x00").ljust(text_bytes, b"\x00")
    return build_pe64([(b".text", 0x1000, text, CODE)], 0x1000)


def literal_bytes(payload: bytes) -> int:
    """Length of the head encoded as literals: everything up to the trailing zeros, plus one zero."""
    return len(payload.rstrip(b"\x00")) + 1


def encode_lz(payload: bytes, extra_runs: int) -> bytes:
    """Literal runs for the head (``extra_runs`` runs split once more), distance-1 matches for the zeros."""
    head_bytes = literal_bytes(payload)
    runs = [payload[start : start + LZ_MAX_LITERAL_RUN] for start in range(0, head_bytes, LZ_MAX_LITERAL_RUN)]
    for i in range(extra_runs):
        runs[i : i + 1] = [runs[i][:1], runs[i][1:]]  # each split costs one more token byte
    tokens = b"".join(bytes([len(run)]) + run for run in runs)
    zeros = len(payload) - head_bytes
    while zeros:
        match = min(zeros, LZ_MAX_MATCH)
        if 0 < zeros - match < core.LZ_MIN_MATCH:
            match -= core.LZ_MIN_MATCH  # leave a last match of at least the minimum length
        tokens += bytes([core.LZ_MATCH_FLAG | (match - core.LZ_MIN_MATCH)]) + struct.pack("<H", 1)
        zeros -= match
    return core.LZ_HEADER.pack(core.LZ_MAGIC, len(payload)) + tokens


def build_keyed_stream(stream_bytes: int) -> tuple:
    """The payload and its LZ stream of exactly ``stream_bytes``: the largest filler that fits, then splits."""
    low, high = 0, BUILD.buffer_bytes - HEADERS_BYTES - 2
    while low < high:  # bisect the filler size: the stream grows with it
        middle = (low + high + 1) // 2
        if len(encode_lz(build_payload(middle), 0)) <= stream_bytes:
            low = middle
        else:
            high = middle - 1
    payload = build_payload(low)
    keyed_stream = encode_lz(payload, stream_bytes - len(encode_lz(payload, 0)))
    assert len(keyed_stream) == stream_bytes and core.decompress_lz(keyed_stream) == payload
    return payload, keyed_stream


# ---- the inverse of the core's steps -------------------------------------------------------------------------------
LOW_SYMBOL_OF = {value: symbol for symbol, value in core.LOW_NIBBLE_SYMBOLS.items()}
HIGH_SYMBOL_OF = {value: symbol for symbol, value in core.HIGH_NIBBLE_SYMBOLS.items()}


def encode_symbol_text(data: bytes) -> bytes:
    """Mode 8: XOR with the symbol keystream, then each byte as (low nibble, high nibble) symbols."""
    text = bytearray([core.SYMBOL_MODE_PAIRS_XOR])
    for i, value in enumerate(data):
        value ^= core.fmix32((i + 1) ^ SEEDS.symbol_xor) & 0xFF
        text += bytes([LOW_SYMBOL_OF[value & 0x0F], HIGH_SYMBOL_OF[value & 0xF0]])
    return bytes(text)


def subtract_keystream(keyed_stream: bytes, key_table: bytes) -> bytes:
    """Inverse of the keystream add: the same key table bytes, subtracted."""
    added = core.add_keystream(bytes(len(keyed_stream)), key_table, SEEDS)
    return bytes((value - key) & 0xFF for value, key in zip(keyed_stream, added))


def build_container(record_stream: bytes) -> bytes:
    """Two symbol-text records back to back."""
    container = b""
    for chunk in (record_stream[:FIRST_RECORD_OUT_BYTES], record_stream[FIRST_RECORD_OUT_BYTES:]):
        body = encode_symbol_text(chunk)
        container += core.RECORD_HEADER.pack(len(chunk), len(body), core.RECORD_TYPE_SYMBOL_TEXT) + body
    return container


def scatter_text(text: bytes, segment: core.Segment) -> bytes:
    """Inverse permutation, behind a filler wrapper header of the segment's size."""
    source = bytearray(segment.length_bytes)
    for j, value in enumerate(text):
        source[((j + segment.index_offset) * segment.index_multiplier) % segment.length_bytes] = value
    return b"W" * segment.header_bytes + bytes(source)


def build_sources(container: bytes, key_text: bytes) -> dict:
    """Every segment source keyed by its resource (type, id) or blob RVA, the key resource included."""
    sources = {BUILD.key.source: scatter_text(key_text, BUILD.key)}
    offset = 0
    for segment in BUILD.segments:
        sources[segment.source] = scatter_text(container[offset : offset + segment.length_bytes], segment)
        offset += segment.length_bytes
    assert offset == len(container)
    return sources


# ---- the crypter file ----------------------------------------------------------------------------------------------
def build_resource_section(resources: dict, section_rva: int) -> bytes:
    """Resource tree: named types, then integer ids, then one English (US) language entry each."""
    types = sorted({type_name for type_name, _ in resources})
    ids = {name: sorted(i for other, i in resources if other == name) for name in types}
    type_dirs_at = 16 + 8 * len(types)
    language_dirs_at = type_dirs_at + sum(16 + 8 * len(ids[name]) for name in types)
    data_entries_at = language_dirs_at + 24 * len(resources)
    strings_at = data_entries_at + 16 * len(resources)
    strings = [struct.pack("<H", len(name)) + name.encode("utf-16-le") for name in types]
    data_at = -(-(strings_at + sum(map(len, strings))) // 8) * 8
    root, type_dirs, language_dirs, data_entries, data = b"", b"", b"", b"", b""
    string_offset = strings_at
    for name, string in zip(types, strings):
        root += struct.pack("<II", 0x80000000 | string_offset, 0x80000000 | (type_dirs_at + len(type_dirs)))
        string_offset += len(string)
        type_dirs += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(ids[name]))
        for resource_id in ids[name]:
            type_dirs += struct.pack("<II", resource_id, 0x80000000 | (language_dirs_at + len(language_dirs)))
            language_dirs += struct.pack("<IIHHHHII", 0, 0, 0, 0, 0, 1, ENGLISH_US, data_entries_at + len(data_entries))
            content = resources[(name, resource_id)]
            data_entries += struct.pack("<IIII", section_rva + data_at + len(data), len(content), 0, 0)
            data += content.ljust(-(-len(content) // 8) * 8, b"\x00")
    tree = struct.pack("<IIHHHH", 0, 0, 0, 0, len(types), 0) + root + type_dirs + language_dirs + data_entries
    return (tree + b"".join(strings)).ljust(data_at, b"\x00") + data


def build_code(with_build_anchor: bool) -> bytes:
    """Decoder shapes as data: column seed block, codec block (symbol seed), row seed block, LZ compares."""
    code = b"\x35" + struct.pack("<I", SEEDS.column) + FMIX32_HEAD
    code += CODEC_BLOCK_HEAD + struct.pack("<I", SEEDS.symbol_xor) + FMIX32_HEAD + CODEC_BLOCK_TAIL
    code += b"\x35" + struct.pack("<I", SEEDS.row) + FMIX32_HEAD + LZ_MAGIC_COMPARES
    if with_build_anchor:  # lea rax, [r11 + key offset]; imul r9, rax, key multiplier
        code += b"\x49\x8d\x83" + struct.pack("<I", BUILD.key.index_offset)
        code += b"\x4c\x69\xc8" + struct.pack("<I", BUILD.key.index_multiplier)
    return code + b"\xc3"


def build_crypter(sources: dict, with_build_anchor: bool = True) -> bytes:
    """.text (decoder shapes), .rdata (the blobs at the build's RVAs), .rsrc (the resources)."""
    blobs = {rva: source for rva, source in sources.items() if isinstance(rva, int)}
    rdata_rva = min(blobs) & ~(SECTION_ALIGNMENT - 1)
    rdata = bytearray(max(rva + len(source) for rva, source in blobs.items()) - rdata_rva)
    for rva, source in blobs.items():
        rdata[rva - rdata_rva : rva - rdata_rva + len(source)] = source
    rsrc_rva = rdata_rva + SECTION_ALIGNMENT * (-(-len(rdata) // SECTION_ALIGNMENT))
    resources = {key: source for key, source in sources.items() if not isinstance(key, int)}
    rsrc = build_resource_section(resources, rsrc_rva)
    sections = [
        (b".text", 0x1000, build_code(with_build_anchor), CODE),
        (b".rdata", rdata_rva, bytes(rdata), READ_ONLY),
        (b".rsrc", rsrc_rva, rsrc, READ_ONLY),
    ]
    return build_pe64(sections, 0x1000, (rsrc_rva, len(rsrc)))


def build_not_packed() -> bytes:
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", CODE), (b".rdata", 0x2000, b"plain data " * 40, READ_ONLY)]
    return build_pe64(sections, 0x1000).ljust(0x1000, b"\x00")


# ---- the files ------------------------------------------------------------------------------------------------------
CONTAINER_BYTES = sum(segment.length_bytes for segment in BUILD.segments)
RECORD_STREAM_BYTES = (CONTAINER_BYTES - 2 * (core.RECORD_HEADER.size + 1)) // 2  # two mode-8 records
KEY_TABLE = hashlib.shake_256(b"glyphcrypter fixture key table").digest(core.KEY_TABLE_BYTES)
PAYLOAD, KEYED_STREAM = build_keyed_stream(RECORD_STREAM_BYTES)
EXPECTED_CHILD = {hashlib.sha256(PAYLOAD).hexdigest(): len(PAYLOAD)}


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    key_text = encode_symbol_text(KEY_TABLE)
    container = build_container(subtract_keystream(KEYED_STREAM, KEY_TABLE))
    damaged = bytearray(container)
    damaged[DAMAGED_CONTAINER_OFFSET] = 0x00  # outside the 32-symbol alphabet
    sources = build_sources(container, key_text)
    (out / "positive.bin").write_bytes(build_crypter(sources))
    (out / "unknown_build.bin").write_bytes(build_crypter(sources, with_build_anchor=False))
    (out / "damaged.bin").write_bytes(build_crypter(build_sources(bytes(damaged), key_text)))
    (out / "not_packed.bin").write_bytes(build_not_packed())
    print(json.dumps({"expected_child": EXPECTED_CHILD}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
