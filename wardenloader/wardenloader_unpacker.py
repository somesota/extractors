#!/usr/bin/env python3
"""WardenLoader unpacker: rebuilds the 64-bit DLL a Rust WardenLoader injector carries as encoded base64 text.

Standalone core: class ``WardenLoader`` (the injector read as data), the three codec recipes, ``extract()`` and the
generic ``unpack()`` entry with its command line. The MACO wrapper beside it (``wardenloader_maco_unpacker.py``)
exposes it to the unpacker service. Static only: the injector and the child are read and written as data, never run
or loaded.

    python3 -I wardenloader_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the child is written to DIR/<sha256>. How the injector hides its payload
is explained once in README.md.

Every injector carries the same three things: a PE32+ AMD64 header with ``MZ`` and ``PE`` zeroed, a blob of the
shipped sections' raw data, and its own section table (one record per shipped section, followed by the section's
offset in the blob). Three string codecs are known; ``extract()`` tries each recipe and keeps the first that applies.
Shape first: no address, seed, key, table size or blob length is hardcoded.

Keystream recipe (``unpack_keystream_build``):
1. candidate seeds and states: every ``movabs`` 64-bit immediate of the code, which must include the decoder's own
   keystream and shuffle constants;
2. chunk tables: runs of 16-byte ``{pointer, length}`` entries in the data sections pointing to base64url text;
3. header blob: the (seed, state) pair that decodes one small table into a PE32+ AMD64 header;
4. section blob: another table, same alphabet, the state whose declared length is the section blob size.
Each blob: drop every 57th character, map the seed-shuffled alphabet to standard base64, decode, XOR with the
rotate-and-multiply keystream started from the state, then the bit-stream decompressor (raw, LZ or Huffman).

Rotated-alphabet recipe (``unpack_rotated_alphabet_build``):
1. alphabet: the first 64-character permutation of the base64 set in the data sections (stored in clear);
2. cells: every base64 run is scanned for encoded cells; a cell's key is the alphabet index of its character 4
   (the top of a length header that is always zero), kept when the byte LZ consumes it cleanly;
3. of the cells that are not text: the one shaped like a PE32+ header, and the largest other one (section blob).
Each cell: alphabet index minus the key mod 64, standard base64, then the byte LZ (u32 length, MSB-first flag bytes).

Splitmix recipe (``unpack_splitmix_build``):
1. candidate states: every ``movabs`` immediate, which must include the codec's keystream and shuffle constants;
   candidate seeds: the same immediates, and each one XORed with each qword of the TLS template;
2. chunk tables as in the keystream recipe; one table may hold the header blob and then the section blob;
3. header blob: a (seed, state) pair whose decoded stream header declares a header-sized length, kept when the
   decode is a PE32+ AMD64 header; section blob: a pair whose declared length is the section blob size, tried at
   each chunk boundary after the header and at the start of every other table.
Each blob: map the alphabet shuffled from the reversed base64url order to standard base64, decode (no filler),
XOR with the additive splitmix-style keystream, then the LSB-first bit-stream decompressor (raw or LZ).

Then, for all three: signatures restored, shipped sections found by the header's own records in the injector's table,
each copied to its PointerToRawData (unshipped raw areas zero), the result checked as a PE32+ AMD64 before it is kept.
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import struct
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "wardenloader"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.2.0"
CHILD_TAGS = ["unpacker:wardenloader"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:wardenloader"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the decoded, decompressed and rebuilt DLL
MAGIC_PREFIX = b"MZ"  # the injector is a PE executable
MIN_INPUT_BYTES = 0x1000
DEFAULT_MAX_CHILDREN = 1  # one payload per injector
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

STANDARD_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
UINT64_MASK = (1 << 64) - 1
PE32_PLUS_MAGIC = 0x20B
AMD64_MACHINE = 0x8664
E_LFANEW_OFFSET = 0x3C
CHILD_NAME = "wardenloader-payload.bin"  # a label, not a path

# Keystream codec. The decoder loads these as movabs immediates; a build with other constants is never decoded here.
BASE64URL_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"  # shuffled per build seed
BASE64URL_TEXT = re.compile(rb"[A-Za-z0-9_-]+")
ALPHABET_SEED_XOR = 0xE7037ED1A0B428DB  # shuffle state = seed ^ this (immediate in the shuffle function)
SPLITMIX64_GAMMA = 0x9E3779B97F4A7C15  # standard splitmix64 constants, used by the shuffle
SPLITMIX64_MULTIPLIER_1 = 0xBF58476D1CE4E5B9
SPLITMIX64_MULTIPLIER_2 = 0x94D049BB133111EB
BASE64_LINE_CHARS = 56  # 56 characters, then one filler character the decoder skips
KEYSTREAM_ROTATE_BITS = 25
KEYSTREAM_ADDER = 0x2F10D62DED48150D
KEYSTREAM_MULTIPLIER = 0xDCCA84C84EBCB4B5
# Required before the seed and state search, which is quadratic in the number of immediates.
TOOLKIT_CODE_IMMEDIATES = (KEYSTREAM_ADDER, KEYSTREAM_MULTIPLIER, ALPHABET_SEED_XOR)
# Bit-stream decompressor: DEFLATE length and distance tables (the injector holds the same four tables).
LENGTH_BASES = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163,
                195, 227, 258]
LENGTH_EXTRA_BITS = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4 + [0]
DISTANCE_BASES = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
                  3073, 4097, 6145, 8193, 12289, 16385, 24577]
DISTANCE_EXTRA_BITS = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
LITERAL_LENGTH_CODE_COUNT = 286  # 286 + 30 code lengths of 4 bits open a Huffman stream
DISTANCE_CODE_COUNT = 30
END_OF_BLOCK_SYMBOL = 256
LZ_LENGTH_BITS = 4  # 4-bit LZ length + 4, a field of 15 extended by 8-bit additions while they are 0xff
LZ_MIN_MATCH = 4
MOVABS_IMMEDIATE = re.compile(rb"[\x48\x49][\xb8-\xbf](.{8})", re.DOTALL)  # movabs r64, imm64 (REX.W B8+r)
CHUNK_ENTRY = struct.Struct("<QQ")  # Rust &str: pointer, length in characters
MIN_CHUNK_CHARS = 16
MAX_CHUNK_CHARS = 16 * 1024 * 1024
PREFIX_CHARS = 16  # 12 bytes, more than the longest decompressor header (35 bits)
HEADER_TEXT_MAX_CHARS = 8192  # a PE header blob of at most 0x1000 bytes, even stored raw
HEADER_MIN_BYTES, HEADER_MAX_BYTES = 0x200, 0x1000

# Rotated-alphabet codec.
STANDARD_BASE64_RUN = re.compile(rb"[A-Za-z0-9+/]{8,}={0,2}")
ALPHABET_LENGTH = 64
CELL_KEY_MASK = 0x3F  # the decoder keeps 6 bits of the key byte
CELL_PADDING = b"="  # the decoder stops at the first '='
CELL_HEADER_CHARS = 8  # 6 bytes: enough for the u32 length header
CELL_KEY_PROBE_INDEX = 4  # character 4 = bits 24-29 = top of the length's high byte: zero, so it spells the key
CELL_LZ_LENGTH_BYTES = 4  # u32 LE output length
CELL_LZ_DISTANCE_SHIFT = 5  # match word w: distance (w >> 5) + 1
CELL_LZ_LENGTH_MASK = 0x1F  # match word w: length (w & 0x1f) + 4
CELL_LZ_MIN_MATCH = 4
CELL_LZ_MAX_EXPANSION = 18  # a flag byte and 8 words (17 bytes) give at most 280 bytes

# Splitmix codec. Same shuffle as the keystream codec over another base order; its own keystream and LZ.
SPLITMIX_BASE_ALPHABET = BASE64URL_ALPHABET[::-1]  # "_-98..0z..aZ..A": built by the shuffle code, not stored
SPLITMIX_KEYSTREAM_INCREMENT = 0x8A622C6CF9E5EFDF  # state += this before each 8-byte word
SPLITMIX_KEYSTREAM_MULTIPLIER_1 = 0x5425AD8391E4EDC1
SPLITMIX_KEYSTREAM_MULTIPLIER_2 = 0x1599504ED8D9F4D1
SPLITMIX_KEYSTREAM_SHIFTS = (25, 23, 25)  # word = (s ^ s>>25) * m1; (w ^ w>>23) * m2; w ^ w>>25
# Required before the seed and state search; each decoder site loads them as movabs immediates.
SPLITMIX_CODE_IMMEDIATES = (
    SPLITMIX_KEYSTREAM_INCREMENT, SPLITMIX_KEYSTREAM_MULTIPLIER_1, SPLITMIX_KEYSTREAM_MULTIPLIER_2, ALPHABET_SEED_XOR,
)
SPLITMIX_PREFIX_BITS = 40  # more than the longest stream header (1 + 2 + 32 bits)
SPLITMIX_HEADER_LENGTHS = range(0x200, 0x1001, 0x100)  # a PE header blob: SizeOfHeaders, 0x100-aligned
SPLITMIX_LZ_MAX_WINDOW_BITS = 15
SPLITMIX_LZ_LENGTH_BITS = 5  # 5-bit length + 2, a field of 31 extended by 8-bit additions while they are 0xff
SPLITMIX_LZ_MIN_MATCH = 2
MAX_TLS_TEMPLATE_BYTES = 0x400  # bounds the seed candidates (immediates x template qwords)

# The injector's section table: one record per shipped section, then its u32 offset in the section blob.
SECTION_BLOB_OFFSET = struct.Struct("<I")
KEYSTREAM_BUILD_RECORD_FIELDS = ("SizeOfRawData", "Misc_VirtualSize", "VirtualAddress", "Characteristics")
ROTATED_BUILD_RECORD_FIELDS = ("Misc_VirtualSize", "Characteristics", "SizeOfRawData", "VirtualAddress")


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


# ---- Keystream codec: shuffled base64url, keystream, bit-stream decompressor ----------------------------------------
def shuffle_alphabet(seed: int, base_alphabet: bytes = BASE64URL_ALPHABET) -> bytes:
    """Fisher-Yates shuffle of a base64url order driven by splitmix64 from ``seed ^ ALPHABET_SEED_XOR``."""
    letters = list(base_alphabet)
    state = seed ^ ALPHABET_SEED_XOR
    for size in range(len(letters), 1, -1):
        state = (state + SPLITMIX64_GAMMA) & UINT64_MASK
        mixed = ((state ^ (state >> 30)) * SPLITMIX64_MULTIPLIER_1) & UINT64_MASK
        mixed = ((mixed ^ (mixed >> 27)) * SPLITMIX64_MULTIPLIER_2) & UINT64_MASK
        mixed ^= mixed >> 31
        swap_index = mixed % size
        letters[size - 1], letters[swap_index] = letters[swap_index], letters[size - 1]
    return bytes(letters)


def decode_shuffled_base64(text: bytes, alphabet: bytes) -> bytes:
    """Map the shuffled alphabet to standard base64 and decode (no padding in the text)."""
    if len(text) % 4 == 1:
        text = text[:-1]  # a lone trailing character carries no full byte
    standard = text.translate(bytes.maketrans(alphabet, STANDARD_BASE64_ALPHABET))
    return base64.b64decode(standard + b"=" * (-len(standard) % 4))


def decode_custom_base64(text: bytes, alphabet: bytes) -> bytes:
    """Keystream codec: drop every 57th character (line filler), then the shuffled base64."""
    stride = BASE64_LINE_CHARS + 1
    kept = bytes(char for index, char in enumerate(text) if index % stride != stride - 1)
    return decode_shuffled_base64(kept, alphabet)


def rotate_left_64(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (64 - bits))) & UINT64_MASK


def apply_keystream(data: bytes, state: int) -> bytes:
    """XOR with the keystream: per 8 bytes, state = rol(state, 25) + adder, word = mix(state), bytes big-endian."""
    output = bytearray(data)
    word = 0
    for index in range(len(output)):
        if index % 8 == 0:
            state = (rotate_left_64(state, KEYSTREAM_ROTATE_BITS) + KEYSTREAM_ADDER) & UINT64_MASK
            word = ((state ^ (state >> 24)) * KEYSTREAM_MULTIPLIER) & UINT64_MASK
            word ^= word >> 32
        output[index] ^= (word >> (56 - 8 * (index & 7))) & 0xFF
    return bytes(output)


class BitReader:
    """Reads a byte's bits most-significant first (keystream codec) or least-significant first (splitmix codec);
    a field is always assembled most-significant bit first, as the injector's decompressors do."""

    def __init__(self, data: bytes, least_significant_first: bool = False) -> None:
        self.data = data
        self.position_bits = 0
        self.least_significant_first = least_significant_first

    def read_bits(self, count: int) -> int:
        value = 0
        for _ in range(count):
            if self.position_bits >= len(self.data) * 8:
                raise ValueError("bit stream truncated")
            byte = self.data[self.position_bits >> 3]
            bit_index = self.position_bits & 7
            if not self.least_significant_first:
                bit_index = 7 - bit_index
            value = (value << 1) | ((byte >> bit_index) & 1)
            self.position_bits += 1
        return value


def length_field_bits(width_selector: int) -> int:
    """Width of the stream's output length field for a 2-bit selector n: ((n << 3) ^ 0x10) + 8 (24, 32, 8, 16)."""
    return ((width_selector << 3) ^ 0x10) + 8


def read_stream_header(reader: BitReader) -> tuple:
    """1-bit compressed flag, 2-bit width selector, then the output length."""
    is_compressed = reader.read_bits(1)
    width_selector = reader.read_bits(2)
    return is_compressed, reader.read_bits(length_field_bits(width_selector))


def read_match_length(reader: BitReader, field_bits: int, minimum: int) -> int:
    """LZ match length: a field plus ``minimum``; a field of all ones adds 8-bit values while they are 0xff."""
    field_value = reader.read_bits(field_bits)
    length = field_value + minimum
    addition = 0xFF if field_value == (1 << field_bits) - 1 else 0
    while addition == 0xFF:
        addition = reader.read_bits(8)
        length += addition
    return length


def decompress_blob(stream: bytes, max_output_bytes: int) -> bytes:
    """Header, then raw bytes, or a window size and a mode bit: 0 = LZ tokens, 1 = canonical Huffman."""
    reader = BitReader(stream)
    is_compressed, declared_length = read_stream_header(reader)
    if declared_length > max_output_bytes:
        raise ValueError(f"declared length {declared_length} over the cap {max_output_bytes}")
    if not is_compressed:
        output = bytearray(reader.read_bits(8) for _ in range(declared_length))
    elif reader.read_bits(1) == 0:
        window_bits = min(max((declared_length - 1).bit_length(), 4), 14)
        output = inflate_lz_tokens(reader, declared_length, window_bits)
    else:
        output = inflate_huffman(reader, declared_length)
    if len(output) != declared_length:
        raise ValueError(f"output {len(output)} bytes, header declares {declared_length}")
    return bytes(output)


def inflate_lz_tokens(reader: BitReader, declared_length: int, window_bits: int) -> bytearray:
    """Flag 1: 8-bit literal. Flag 0: offset (window bits), 4-bit length + 4, copied from output[-offset - 1]."""
    output = bytearray()
    while len(output) < declared_length:
        if reader.read_bits(1):
            output.append(reader.read_bits(8))
            continue
        offset = reader.read_bits(window_bits)
        length = read_match_length(reader, LZ_LENGTH_BITS, LZ_MIN_MATCH)
        if offset + 1 > len(output):
            raise ValueError("LZ offset before the start of the output")
        for _ in range(length):
            output.append(output[-offset - 1])
    return output[:declared_length]


def build_canonical_code(code_lengths: list) -> dict:
    """Canonical Huffman code as {(length, code): symbol} (DEFLATE construction)."""
    longest = max(code_lengths)
    count_per_length = [0] * (longest + 1)
    for length in code_lengths:
        if length:
            count_per_length[length] += 1
    next_code = [0] * (longest + 1)
    code = 0
    for length in range(1, longest + 1):
        code = (code + count_per_length[length - 1]) << 1
        next_code[length] = code
    table = {}
    for symbol, length in enumerate(code_lengths):
        if length:
            table[(length, next_code[length])] = symbol
            next_code[length] += 1
    return table


def read_huffman_symbol(reader: BitReader, table: dict) -> int:
    code = 0
    for length in range(1, 16):
        code = (code << 1) | reader.read_bits(1)
        if (length, code) in table:
            return table[(length, code)]
    raise ValueError("invalid Huffman code")


def inflate_huffman(reader: BitReader, declared_length: int) -> bytearray:
    """4-bit code lengths, then DEFLATE-style literal, length and distance symbols until the length or end of block."""
    code_lengths = [reader.read_bits(4) for _ in range(LITERAL_LENGTH_CODE_COUNT + DISTANCE_CODE_COUNT)]
    literal_table = build_canonical_code(code_lengths[:LITERAL_LENGTH_CODE_COUNT])
    distance_table = build_canonical_code(code_lengths[LITERAL_LENGTH_CODE_COUNT:])
    output = bytearray()
    while len(output) < declared_length:
        symbol = read_huffman_symbol(reader, literal_table)
        if symbol == END_OF_BLOCK_SYMBOL:
            break
        if symbol < END_OF_BLOCK_SYMBOL:
            output.append(symbol)
            continue
        length_index = symbol - END_OF_BLOCK_SYMBOL - 1
        length = LENGTH_BASES[length_index] + reader.read_bits(LENGTH_EXTRA_BITS[length_index])
        distance_index = read_huffman_symbol(reader, distance_table)
        distance = DISTANCE_BASES[distance_index] + reader.read_bits(DISTANCE_EXTRA_BITS[distance_index])
        if distance > len(output):
            raise ValueError("Huffman distance before the start of the output")
        for _ in range(length):
            output.append(output[-distance])
    return output


def decode_blob(text: bytes, alphabet: bytes, state: int, max_output_bytes: int) -> bytes:
    """One blob: shuffled base64, keystream from the raw state (no key derivation), decompressor."""
    return decompress_blob(apply_keystream(decode_custom_base64(text, alphabet), state), max_output_bytes)


def declared_length_of(text: bytes, alphabet: bytes, state: int) -> tuple:
    """(compressed flag, declared length) from the first characters only: the cheap test of a (seed, state) pair."""
    prefix = apply_keystream(decode_custom_base64(text[:PREFIX_CHARS], alphabet), state)
    return read_stream_header(BitReader(prefix))


# ---- Rotated-alphabet codec: plaintext alphabet, per-cell key, byte LZ ----------------------------------------------
def find_permuted_alphabet(data: bytes) -> Optional[bytes]:
    """First 64-character window of a base64 run holding each base64 character once (sliding count, linear)."""
    for match in STANDARD_BASE64_RUN.finditer(data):
        run = match.group().rstrip(CELL_PADDING)
        counts = {}
        for index, char in enumerate(run):
            counts[char] = counts.get(char, 0) + 1
            if index >= ALPHABET_LENGTH:
                leaving = run[index - ALPHABET_LENGTH]
                counts[leaving] -= 1
                if counts[leaving] == 0:
                    del counts[leaving]
            if len(counts) == ALPHABET_LENGTH:
                return run[index + 1 - ALPHABET_LENGTH : index + 1]
    return None


def decode_rotated_base64(text: bytes, alphabet: bytes, key: int) -> bytes:
    """Base64 in which each character's alphabet index is the 6-bit value plus the key, mod 64; stops at '='."""
    rotated = bytes(STANDARD_BASE64_ALPHABET[(index - key) & CELL_KEY_MASK] for index in range(ALPHABET_LENGTH))
    standard = text.split(CELL_PADDING, 1)[0].translate(bytes.maketrans(alphabet, rotated))
    if len(standard) % 4 == 1:
        standard = standard[:-1]  # a lone trailing character carries no whole byte
    return base64.b64decode(standard + CELL_PADDING * (-len(standard) % 4))


def decompress_cell_lz(stream: bytes, max_output_bytes: int) -> Tuple[bytes, int]:
    """u32 LE length, then flag bytes MSB first: 1 = literal byte, 0 = u16 match word. Returns (output, consumed)."""
    output_length = struct.unpack_from("<I", stream)[0]
    if output_length > min(len(stream) * CELL_LZ_MAX_EXPANSION, max_output_bytes):
        raise ValueError("declared length impossible for the input size or over the cap")
    output = bytearray()
    position = CELL_LZ_LENGTH_BYTES
    while len(output) < output_length:
        flags = stream[position]
        position += 1
        for bit in range(7, -1, -1):
            if len(output) >= output_length:
                break
            if flags >> bit & 1:
                output.append(stream[position])
                position += 1
                continue
            word = struct.unpack_from("<H", stream, position)[0]
            position += 2
            distance = (word >> CELL_LZ_DISTANCE_SHIFT) + 1
            if distance > len(output):
                raise ValueError("match distance before the start of the output")
            for _ in range((word & CELL_LZ_LENGTH_MASK) + CELL_LZ_MIN_MATCH):
                output.append(output[-distance])
    return bytes(output), position


def decode_cell_at(run: bytes, start: int, alphabet: bytes, max_output_bytes: int) -> Optional[Tuple[bytes, int]]:
    """(plaintext, characters used) of a cell starting at ``run[start]``, or None. The key is read from character 4."""
    head = run[start : start + CELL_HEADER_CHARS]
    if len(head) < CELL_HEADER_CHARS or CELL_PADDING in head:
        return None
    key = alphabet.index(head[CELL_KEY_PROBE_INDEX])
    declared_length = struct.unpack_from("<I", decode_rotated_base64(head, alphabet, key))[0]
    if declared_length > max_output_bytes:
        return None
    stream_bytes_max = CELL_LZ_LENGTH_BYTES + declared_length + declared_length // 8 + 1  # all literals
    stream = decode_rotated_base64(run[start : start + stream_bytes_max * 4 // 3 + 4], alphabet, key)
    try:
        plaintext, consumed = decompress_cell_lz(stream, max_output_bytes)
    except (ValueError, IndexError, struct.error):
        return None
    return plaintext, -(-consumed * 8 // 6)


def find_cells_in_run(run: bytes, alphabet: bytes, max_output_bytes: int) -> List[bytes]:
    """Scan one base64 run left to right; a decoded cell is skipped over, otherwise move one character."""
    cells = []
    start = 0
    while start < len(run):
        found = decode_cell_at(run, start, alphabet, max_output_bytes)
        if found is None:
            start += 1
            continue
        cells.append(found[0])
        start += found[1]
    return cells


def is_text_cell(plaintext: bytes) -> bool:
    """A string cell: printable ASCII with an optional NUL terminator (API, module and path names)."""
    body = plaintext[:-1] if plaintext.endswith(b"\0") else plaintext
    return bool(body) and all(0x20 <= byte < 0x7F for byte in body)


# ---- Splitmix codec: reversed base order, additive keystream, LSB-first LZ -----------------------------------------
def apply_splitmix_keystream(data: bytes, state: int) -> bytes:
    """XOR with the keystream: per 8 bytes, state += increment, word = mix(state), bytes big-endian."""
    first_shift, second_shift, third_shift = SPLITMIX_KEYSTREAM_SHIFTS
    keystream = bytearray()
    while len(keystream) < len(data):
        state = (state + SPLITMIX_KEYSTREAM_INCREMENT) & UINT64_MASK
        word = ((state ^ (state >> first_shift)) * SPLITMIX_KEYSTREAM_MULTIPLIER_1) & UINT64_MASK
        word = ((word ^ (word >> second_shift)) * SPLITMIX_KEYSTREAM_MULTIPLIER_2) & UINT64_MASK
        keystream += (word ^ (word >> third_shift)).to_bytes(8, "big")
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(keystream[: len(data)], "big")
    return mixed.to_bytes(len(data), "big")


def decompress_splitmix_blob(stream: bytes, max_output_bytes: int) -> Tuple[bytes, int]:
    """Bits LSB first: raw flag, width selector, length, one unused bit; then raw bytes or LZ tokens
    (1 + literal byte, or 0 + distance - 1 on the window width + match length). Returns (output, bits read)."""
    reader = BitReader(stream, least_significant_first=True)
    is_raw = reader.read_bits(1)
    declared_length = reader.read_bits(length_field_bits(reader.read_bits(2)))
    reader.read_bits(1)  # read and ignored by the injector
    if declared_length > max_output_bytes:
        raise ValueError(f"declared length {declared_length} over the cap {max_output_bytes}")
    if is_raw:
        return bytes(reader.read_bits(8) for _ in range(declared_length)), reader.position_bits
    window_bits = min(max((declared_length - 1).bit_length(), 4), SPLITMIX_LZ_MAX_WINDOW_BITS)
    output = bytearray()
    while len(output) < declared_length:
        if reader.read_bits(1):
            output.append(reader.read_bits(8))
            continue
        distance = reader.read_bits(window_bits) + 1
        length = read_match_length(reader, SPLITMIX_LZ_LENGTH_BITS, SPLITMIX_LZ_MIN_MATCH)
        if distance > len(output):
            raise ValueError("LZ distance before the start of the output")
        for _ in range(min(length, declared_length - len(output))):
            output.append(output[-distance])
    return bytes(output), reader.position_bits


def decode_splitmix_blob(text: bytes, alphabet: bytes, state: int, max_output_bytes: int) -> Tuple[bytes, bool]:
    """One blob: shuffled base64, keystream from the raw state, decompressor. Also tells whether the stream was
    consumed to its last byte (true for a whole blob text, the test that rejects a key matching by chance)."""
    stream = apply_splitmix_keystream(decode_shuffled_base64(text, alphabet), state)
    output, consumed_bits = decompress_splitmix_blob(stream, max_output_bytes)
    return output, -(-consumed_bits // 8) == len(stream)


def stream_prefix_bits(stream: bytes) -> int:
    """The first SPLITMIX_PREFIX_BITS bits of a stream in the decompressor's reading order, as one integer."""
    return BitReader(stream, least_significant_first=True).read_bits(SPLITMIX_PREFIX_BITS)


def find_splitmix_keys(text: bytes, alphabets: List[bytes], states: List[int],
                       lengths: Sequence[int]) -> List[Tuple[bytes, int]]:
    """(alphabet, state) pairs under which ``text`` starts with a stream header declaring one of ``lengths``.

    The header bits are the decoded text bits XOR the keystream bits, so each side is computed once: the alphabets
    are indexed by the prefix they decode, and each state and header gives the one prefix an alphabet must decode.
    """
    prefix_chars = -(-SPLITMIX_PREFIX_BITS // 6) + 4
    decoded = [(alphabet, stream_prefix_bits(decode_shuffled_base64(text[:prefix_chars], alphabet)))
               for alphabet in alphabets]
    keystream_prefixes = [(state, stream_prefix_bits(apply_splitmix_keystream(bytes(8), state))) for state in states]
    pairs = []
    for width_selector in range(4):
        width = length_field_bits(width_selector)
        shift = SPLITMIX_PREFIX_BITS - 3 - width  # keep raw flag, selector and length
        alphabets_by_prefix = {}
        for alphabet, prefix in decoded:
            alphabets_by_prefix.setdefault(prefix >> shift, []).append(alphabet)
        headers = [(is_raw << (width + 2)) | (width_selector << width) | length
                   for is_raw in (0, 1) for length in lengths if length < 1 << width]
        for state, keystream_prefix in keystream_prefixes:
            for header in headers:
                matches = alphabets_by_prefix.get(header ^ (keystream_prefix >> shift), [])
                pairs.extend((alphabet, state) for alphabet in matches)
    return pairs


# ---- Payload header -------------------------------------------------------------------------------------------------
def looks_like_unsigned_pe_header(header: bytes) -> bool:
    """PE32+ AMD64 header shape, ignoring the two signatures (the injector ships them zeroed)."""
    if len(header) < E_LFANEW_OFFSET + 4:
        return False
    nt_offset = struct.unpack_from("<I", header, E_LFANEW_OFFSET)[0]
    if nt_offset + 0x108 > len(header):
        return False
    machine = struct.unpack_from("<H", header, nt_offset + 4)[0]
    magic = struct.unpack_from("<H", header, nt_offset + 24)[0]
    return machine == AMD64_MACHINE and magic == PE32_PLUS_MAGIC


def restore_signatures(header: bytes) -> bytes:
    """Put back ``MZ`` at 0 and ``PE\\0\\0`` at e_lfanew: the injector ships both zeroed and never writes them."""
    restored = bytearray(header)
    nt_offset = struct.unpack_from("<I", header, E_LFANEW_OFFSET)[0]
    restored[0:2] = b"MZ"
    restored[nt_offset : nt_offset + 4] = b"PE\0\0"
    return bytes(restored)


# ---- The injector ---------------------------------------------------------------------------------------------------
@dataclass
class ShippedSection:
    """A payload section the injector carries: where it goes in the file and where it sits in the section blob."""

    pointer_to_raw_data: int
    raw_size: int
    blob_offset: int


@dataclass
class CarriedPayload:
    """What a recipe recovers: the restored header, the section blob and the shipped sections."""

    header: bytes
    sections_blob: bytes
    shipped: List[ShippedSection]


class WardenLoader:
    """One WardenLoader injector, read as data: its code immediates, encoded text and section table."""

    def __init__(self, data: bytes) -> None:
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        if self.pe.FILE_HEADER.Machine != AMD64_MACHINE:
            raise NotApplicable("not an AMD64 PE")
        self.data = data
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase

    def sections_by_execute_flag(self, executable: bool) -> List[bytes]:
        """Raw data of the code sections (True) or of the data sections (False)."""
        execute_flag = pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]
        sections = self.pe.sections
        return [section.get_data() for section in sections if bool(section.Characteristics & execute_flag) == executable]

    def read_va(self, virtual_address: int, length: int) -> bytes:
        """Bytes at a VA, or b"" when the range is not wholly backed by the file."""
        relative = virtual_address - self.image_base
        if relative < 0 or relative > self.pe.OPTIONAL_HEADER.SizeOfImage:
            return b""
        try:
            chunk = self.pe.get_data(relative, length)
        except pefile.PEFormatError:
            return b""
        return chunk if len(chunk) == length else b""

    # ---- Keystream builds: code immediates and chunk tables -------------------------------------------------------
    def movabs_immediates(self) -> List[int]:
        """Distinct 64-bit immediates of ``movabs`` in the executable sections, in file order."""
        immediates = {}
        for body in self.sections_by_execute_flag(True):
            for match in MOVABS_IMMEDIATE.finditer(body):
                immediates.setdefault(int.from_bytes(match.group(1), "little"), None)
        return list(immediates)

    def tls_template_qwords(self) -> List[int]:
        """Qwords of the TLS template (initial data of each thread's TLS block); empty when there is none."""
        self.pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]])
        tls = getattr(self.pe, "DIRECTORY_ENTRY_TLS", None)
        if tls is None:
            return []
        size = tls.struct.EndAddressOfRawData - tls.struct.StartAddressOfRawData
        if not 0 < size <= MAX_TLS_TEMPLATE_BYTES:
            return []
        template = self.read_va(tls.struct.StartAddressOfRawData, size // 8 * 8)
        return [value for (value,) in struct.iter_unpack("<Q", template)]

    def read_text_chunk(self, pointer: int, length: int) -> bytes:
        if not MIN_CHUNK_CHARS <= length <= MAX_CHUNK_CHARS:
            return b""
        text = self.read_va(pointer, length)
        return text if text and BASE64URL_TEXT.fullmatch(text) else b""

    def find_chunk_runs(self) -> List[List[bytes]]:
        """Chunk texts of every run of consecutive chunk entries, in the non-executable sections."""
        tables = []
        for body in self.sections_by_execute_flag(False):
            offset = 0
            while offset + CHUNK_ENTRY.size <= len(body):
                chunks = []
                while offset + CHUNK_ENTRY.size <= len(body):
                    chunk = self.read_text_chunk(*CHUNK_ENTRY.unpack_from(body, offset))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    offset += CHUNK_ENTRY.size
                if chunks:
                    tables.append(chunks)
                offset += 8  # entries are 8-byte aligned
        return tables

    def find_header_blob(self, tables: List[bytes], immediates: List[int]) -> Optional[tuple]:
        """(alphabet, header, table index) or None; the full decode runs only on a plausible declared length."""
        small_tables = [index for index, text in enumerate(tables) if len(text) <= HEADER_TEXT_MAX_CHARS]
        for seed in immediates:
            alphabet = shuffle_alphabet(seed)
            for index in small_tables:
                for state in immediates:
                    _, length = declared_length_of(tables[index], alphabet, state)
                    if not HEADER_MIN_BYTES <= length <= HEADER_MAX_BYTES:
                        continue
                    try:
                        header = decode_blob(tables[index], alphabet, state, HEADER_MAX_BYTES)
                    except (ValueError, IndexError):
                        continue
                    if looks_like_unsigned_pe_header(header):
                        return alphabet, header, index
        return None

    def find_section_blob(self, tables: List[bytes], alphabet: bytes, immediates: List[int],
                          blob_length: int) -> Optional[bytes]:
        """The table and state whose declared length is the section blob size, decoded."""
        for text in tables:
            for state in immediates:
                if declared_length_of(text, alphabet, state)[1] != blob_length:
                    continue
                try:
                    return decode_blob(text, alphabet, state, blob_length)
                except (ValueError, IndexError):
                    continue
        return None

    # ---- Rotated-alphabet builds: encoded cells ---------------------------------------------------------------------
    def find_binary_cells(self, max_output_bytes: int) -> List[bytes]:
        """Decoded cells of the data sections that are not text: header, section blob, call stub."""
        data_sections = self.sections_by_execute_flag(False)
        for body in data_sections:
            alphabet = find_permuted_alphabet(body)
            if alphabet:
                break
        else:
            raise NotApplicable("no permuted base64 alphabet in the data sections")
        cells = []
        for body in data_sections:
            for match in STANDARD_BASE64_RUN.finditer(body):
                cells.extend(find_cells_in_run(match.group(), alphabet, max_output_bytes))
        return [cell for cell in cells if not is_text_cell(cell)]

    # ---- All codecs: the injector's section table, keyed by the header's own section records ----------------------
    def find_shipped_sections(self, header: bytes, record_fields: tuple) -> List[ShippedSection]:
        """Header sections whose record (fields in ``record_fields`` order) is in the injector, with its blob offset."""
        try:
            header_pe = pefile.PE(data=header, fast_load=True)
        except pefile.PEFormatError as error:
            raise ExtractionFailed(f"payload header does not parse: {error}") from error
        shipped = []
        for section in header_pe.sections:
            record = struct.pack("<4I", *(getattr(section, name) for name in record_fields))
            position = self.data.find(record)
            if position < 0:
                continue  # not shipped (relocation and exception data in a keystream build): left zero
            blob_offset = SECTION_BLOB_OFFSET.unpack_from(self.data, position + len(record))[0]
            shipped.append(ShippedSection(section.PointerToRawData, section.SizeOfRawData, blob_offset))
        if not shipped:
            raise ExtractionFailed("payload header found, but no section record of it in the injector")
        return shipped


def section_blob_length(shipped: List[ShippedSection]) -> int:
    return max(section.blob_offset + section.raw_size for section in shipped)


# ---- The three recipes ----------------------------------------------------------------------------------------------
def unpack_keystream_build(injector: WardenLoader, limits: "Limits") -> CarriedPayload:
    """Chunk tables decoded with a movabs seed (alphabet shuffle) and movabs states (keystream)."""
    immediates = injector.movabs_immediates()
    if not set(TOOLKIT_CODE_IMMEDIATES) <= set(immediates):
        raise NotApplicable("keystream codec: its keystream and shuffle immediates are not in the code")
    tables = [b"".join(run) for run in injector.find_chunk_runs()]
    if not tables:
        raise NotApplicable("keystream codec: no table of base64url text chunks")
    found = injector.find_header_blob(tables, immediates)
    if found is None:
        raise NotApplicable("keystream codec: no movabs seed and state decode a chunk table into a PE32+ header")
    alphabet, unsigned_header, header_index = found
    header = restore_signatures(unsigned_header)
    shipped = injector.find_shipped_sections(header, KEYSTREAM_BUILD_RECORD_FIELDS)
    blob_length = section_blob_length(shipped)
    if blob_length > limits.max_child_bytes:
        raise ExtractionFailed(f"section blob of {blob_length} bytes is over the child cap")
    other_tables = [text for index, text in enumerate(tables) if index != header_index]
    sections_blob = injector.find_section_blob(other_tables, alphabet, immediates, blob_length)
    if sections_blob is None:
        raise ExtractionFailed(f"no chunk table decodes into the {blob_length}-byte section blob")
    return CarriedPayload(header, sections_blob, shipped)


def unpack_rotated_alphabet_build(injector: WardenLoader, limits: "Limits") -> CarriedPayload:
    """Cells decoded with the plaintext alphabet: the header-shaped one and the largest other one."""
    cells = injector.find_binary_cells(limits.max_child_bytes)
    headers = [cell for cell in cells if looks_like_unsigned_pe_header(cell)]
    if len(headers) != 1:
        raise NotApplicable(f"rotated-alphabet codec: {len(headers)} decoded cells shaped like a PE32+ header")
    header = restore_signatures(headers[0])
    shipped = injector.find_shipped_sections(header, ROTATED_BUILD_RECORD_FIELDS)
    sections_blob = max((cell for cell in cells if cell is not headers[0]), key=len, default=b"")
    if len(sections_blob) < section_blob_length(shipped):
        raise ExtractionFailed(f"no decoded cell holds the {section_blob_length(shipped)}-byte section blob")
    return CarriedPayload(header, sections_blob, shipped)


def candidate_seeds(immediates: List[int], tls_qwords: List[int]) -> List[int]:
    """The immediates, then each immediate XOR each TLS template qword (a seed may be split between the two)."""
    seeds = dict.fromkeys(immediates)
    for immediate in immediates:
        for qword in tls_qwords:
            seeds.setdefault(immediate ^ qword)
    return list(seeds)


def find_splitmix_header(runs: List[List[bytes]], alphabets: List[bytes], states: List[int]) -> Optional[tuple]:
    """(table index, unsigned header) of the first table whose start decodes into a PE32+ AMD64 header."""
    for index, run in enumerate(runs):
        text = b"".join(run)[:HEADER_TEXT_MAX_CHARS]
        for alphabet, state in find_splitmix_keys(text, alphabets, states, SPLITMIX_HEADER_LENGTHS):
            try:
                header = decode_splitmix_blob(text, alphabet, state, HEADER_MAX_BYTES)[0]
            except (ValueError, IndexError):
                continue
            if looks_like_unsigned_pe_header(header):
                return index, header
    return None


def splitmix_section_blob_texts(runs: List[List[bytes]], header_index: int) -> List[bytes]:
    """Where the section blob may start: each chunk boundary of the header's table within a header text size,
    then the start of every other table."""
    header_run = runs[header_index]
    texts = []
    chars_before = 0
    for start in range(1, len(header_run)):
        chars_before += len(header_run[start - 1])
        if chars_before > HEADER_TEXT_MAX_CHARS:
            break
        texts.append(b"".join(header_run[start:]))
    texts.extend(b"".join(run) for index, run in enumerate(runs) if index != header_index)
    return texts


def find_splitmix_section_blob(texts: List[bytes], alphabets: List[bytes], states: List[int],
                               blob_length: int) -> Optional[bytes]:
    """The first text and key whose stream declares the section blob size and decodes to its last byte."""
    for text in texts:
        for alphabet, state in find_splitmix_keys(text, alphabets, states, [blob_length]):
            try:
                blob, stream_consumed = decode_splitmix_blob(text, alphabet, state, blob_length)
            except (ValueError, IndexError):
                continue
            if stream_consumed:
                return blob
    return None


def unpack_splitmix_build(injector: WardenLoader, limits: "Limits") -> CarriedPayload:
    """Chunk tables decoded with alphabets shuffled from the reversed base order and movabs keystream states."""
    immediates = injector.movabs_immediates()
    if not set(SPLITMIX_CODE_IMMEDIATES) <= set(immediates):
        raise NotApplicable("splitmix codec: its keystream and shuffle immediates are not in the code")
    runs = injector.find_chunk_runs()
    if not runs:
        raise NotApplicable("splitmix codec: no table of base64url text chunks")
    seeds = candidate_seeds(immediates, injector.tls_template_qwords())
    alphabets = [shuffle_alphabet(seed, SPLITMIX_BASE_ALPHABET) for seed in seeds]
    found = find_splitmix_header(runs, alphabets, immediates)
    if found is None:
        raise NotApplicable("splitmix codec: no seed and state decode a chunk table into a PE32+ header")
    header_index, unsigned_header = found
    header = restore_signatures(unsigned_header)
    shipped = injector.find_shipped_sections(header, KEYSTREAM_BUILD_RECORD_FIELDS)
    blob_length = section_blob_length(shipped)
    if blob_length > limits.max_child_bytes:
        raise ExtractionFailed(f"section blob of {blob_length} bytes is over the child cap")
    texts = splitmix_section_blob_texts(runs, header_index)
    sections_blob = find_splitmix_section_blob(texts, alphabets, immediates, blob_length)
    if sections_blob is None:
        raise ExtractionFailed(f"no chunk text decodes into the {blob_length}-byte section blob")
    return CarriedPayload(header, sections_blob, shipped)


# ---- Rebuild and check the payload ----------------------------------------------------------------------------------
def rebuild_payload(carried: CarriedPayload, limits: "Limits") -> bytes:
    """The header, then each shipped section at its PointerToRawData; unshipped raw areas stay zero."""
    header_pe = pefile.PE(data=carried.header, fast_load=True)
    raw_ends = [section.PointerToRawData + section.SizeOfRawData for section in header_pe.sections]
    file_size = max(raw_ends + [len(carried.header)])
    if file_size > limits.max_child_bytes:
        raise ExtractionFailed(f"payload of {file_size} bytes is over the child cap")
    payload = bytearray(file_size)
    payload[: len(carried.header)] = carried.header
    for section in carried.shipped:
        content = carried.sections_blob[section.blob_offset : section.blob_offset + section.raw_size]
        payload[section.pointer_to_raw_data : section.pointer_to_raw_data + len(content)] = content
    return bytes(payload)


def check_payload(payload: bytes) -> None:
    """PE32+ AMD64 whose sections end inside the file and whose entry point lies in a section, else failed."""
    try:
        pe = pefile.PE(data=payload, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"rebuilt payload is not a PE: {error}") from error
    if pe.FILE_HEADER.Machine != AMD64_MACHINE or pe.OPTIONAL_HEADER.Magic != PE32_PLUS_MAGIC:
        raise ExtractionFailed("rebuilt payload is not PE32+ AMD64")
    if any(section.PointerToRawData + section.SizeOfRawData > len(payload) for section in pe.sections):
        raise ExtractionFailed("a payload section ends past the rebuilt file")
    entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if entry_point and pe.get_section_by_rva(entry_point) is None:
        raise ExtractionFailed(f"payload entry point {entry_point:#x} is outside its sections")


RECIPES = (unpack_keystream_build, unpack_rotated_alphabet_build, unpack_splitmix_build)


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Try each codec recipe; the first that finds a header is kept. A later failure means ours but broken."""
    injector = WardenLoader(input_path.read_bytes())
    reasons = []
    for recipe in RECIPES:
        try:
            carried = recipe(injector, limits)
        except NotApplicable as error:
            reasons.append(str(error))
            continue
        payload = rebuild_payload(carried, limits)
        check_payload(payload)
        LOG.info("%s: %d shipped sections, payload %d bytes", recipe.__name__, len(carried.shipped), len(payload))
        collector.add(CHILD_NAME, payload)
        return [f"packer:{UNPACKER_NAME}"]
    raise NotApplicable("; ".join(reasons))


def describe_tool(limits: "Limits") -> str:
    """One line for logs (tool name and version)."""
    return f"{UNPACKER_NAME} {UNPACKER_VERSION} (keystream, rotated-alphabet and splitmix codecs; pefile)"


# ----------------------------------------------------------------------------------------------------------------------
# Generic part (identical in every unpacker): limits, result contract, guards, core function, command line.
# Template version 2 (2026-11-26, MACO). Do not edit it in an unpacker: the services and the library rely on it.
# ----------------------------------------------------------------------------------------------------------------------
STATUS_UNPACKED = "unpacked"
STATUS_IDENTIFIED = "identified"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_REFUSED = "refused"
STATUS_FAILED = "failed"
EXIT_CODES = {STATUS_UNPACKED: 0, STATUS_IDENTIFIED: 10, STATUS_NOT_APPLICABLE: 11, STATUS_REFUSED: 12, STATUS_FAILED: 13}
EXIT_USAGE = 2

MEGABYTE = 1024 * 1024
MAX_NAME_LENGTH = 120
LOG = logging.getLogger(f"unpacker.{UNPACKER_NAME}")


def read_env_int(name: str, default: int) -> int:
    """Strictly positive integer from the environment, or ``default`` when unset."""
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw, 0)
    except ValueError as error:
        raise SystemExit(f"{name} must be an integer, got {raw!r}") from error
    if value <= 0:
        raise SystemExit(f"{name} must be greater than zero")
    return value


def read_limit(limit_name: str, default: int) -> int:
    """``UNPACKER_<NAME>_<LIMIT>`` (this unpacker only), else ``UNPACKER_<LIMIT>`` (every unpacker), else ``default``.

    One service hosts every unpacker, so a per-tool value needs the name prefix, e.g. ``UNPACKER_ARXCRYPTER_TIMEOUT_SECONDS``.
    """
    prefix = re.sub(r"[^A-Z0-9]", "_", UNPACKER_NAME.upper())
    return read_env_int(f"UNPACKER_{prefix}_{limit_name}", read_env_int(f"UNPACKER_{limit_name}", default))


@dataclass(frozen=True)
class Limits:
    """Caps, all overridable by ``UNPACKER_<NAME>_*`` then ``UNPACKER_*`` environment variables (see README)."""

    max_input_bytes: int = 50 * MEGABYTE  # MWDB upload limit: larger inputs cannot come from MWDB
    max_children: int = DEFAULT_MAX_CHILDREN
    max_child_bytes: int = 50 * MEGABYTE  # a child above the MWDB limit is lost by the reporter anyway
    max_total_bytes: int = 256 * MEGABYTE  # all children together, bounds the tmpfs use
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> "Limits":
        d = cls()
        return cls(
            max_input_bytes=read_limit("MAX_INPUT_BYTES", d.max_input_bytes),
            max_children=read_limit("MAX_CHILDREN", d.max_children),
            max_child_bytes=read_limit("MAX_CHILD_BYTES", d.max_child_bytes),
            max_total_bytes=read_limit("MAX_TOTAL_BYTES", d.max_total_bytes),
            timeout_seconds=read_limit("TIMEOUT_SECONDS", d.timeout_seconds),
        )


@dataclass
class UnpackedFile:
    """One recovered child, already written to ``path``."""

    name: str  # display name (sample-derived when the tool gives one: data, never a path)
    path: str
    sha256: str
    size: int


@dataclass
class UnpackResult:
    """The result contract of ``unpack()``: the command line prints it as JSON, the wrapper maps it to the model."""

    unpacker: str
    status: str
    message: str = ""
    input_sha256: str = ""
    files: List[UnpackedFile] = field(default_factory=list)
    parent_tags: List[str] = field(default_factory=list)  # tags for the input (the packed file)
    child_tags: List[str] = field(default_factory=list)  # tags for every child
    notes: List[str] = field(default_factory=list)  # guard decisions, one line each

    def to_dict(self) -> dict:
        return asdict(self)


def clean_name(name: str) -> str:
    """Last path component, printable ASCII only, bounded: a sample-derived name is data, never a path."""
    base = name.replace("\\", "/").split("/")[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "unnamed"
    return base[:MAX_NAME_LENGTH]


class ChildCollector:
    """Guards for the children and writes them to ``output_dir/<sha256>``. Every refusal is recorded in ``notes``."""

    def __init__(self, output_dir: Path, input_sha256: str, limits: Limits) -> None:
        self.output_dir = output_dir
        self.input_sha256 = input_sha256
        self.limits = limits
        self.files: List[UnpackedFile] = []
        self.notes: List[str] = []
        self.total_bytes = 0

    def add(self, name: str, data: bytes) -> bool:
        """Accept a child or refuse it (empty, too big, duplicate, equal to the input, over a cap). True if written."""
        digest = hashlib.sha256(data).hexdigest()
        reason = self._refusal_reason(digest, len(data))
        if reason:
            self.notes.append(f"{clean_name(name)} ({digest[:12]}): {reason}")
            return False
        path = self.output_dir / digest
        path.write_bytes(data)
        self.files.append(UnpackedFile(clean_name(name), str(path), digest, len(data)))
        self.total_bytes += len(data)
        return True

    def _refusal_reason(self, digest: str, size: int) -> Optional[str]:
        if size == 0:
            return "empty"
        if digest == self.input_sha256:
            return "identical to the input (no progress, loop guard)"
        if any(known.sha256 == digest for known in self.files):
            return "duplicate of a child already kept"
        if len(self.files) >= self.limits.max_children:
            return f"child cap reached ({self.limits.max_children})"
        if size > self.limits.max_child_bytes:
            return f"larger than the child cap ({size} > {self.limits.max_child_bytes} bytes)"
        if self.total_bytes + size > self.limits.max_total_bytes:
            return f"total output cap reached ({self.limits.max_total_bytes} bytes)"
        return None


def pre_gate(input_path: Path, limits: Limits) -> Optional[UnpackResult]:
    """Cheap checks before any tool runs: size cap, minimum size, magic. Returns a result to stop, or None."""
    size = input_path.stat().st_size
    if size > limits.max_input_bytes:
        return UnpackResult(UNPACKER_NAME, STATUS_REFUSED, f"input too large ({size} > {limits.max_input_bytes} bytes)")
    if size < MIN_INPUT_BYTES:
        return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, f"too small ({size} bytes)")
    with input_path.open("rb") as handle:
        if MAGIC_PREFIX and handle.read(len(MAGIC_PREFIX)) != MAGIC_PREFIX:
            return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, "magic does not match")
    return None


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(MEGABYTE), b""):
            digest.update(block)
    return digest.hexdigest()


def unpack(input_path: Path, output_dir: Path, limits: Optional[Limits] = None) -> UnpackResult:
    """Detect and unpack ``input_path``; write children into ``output_dir``; never raise for an expected failure.

    The input is read as data only. No child is produced when detection fails (no empty child).
    """
    limits = limits or Limits.from_env()
    stopped = pre_gate(input_path, limits)
    if stopped is not None:
        return stopped
    output_dir.mkdir(parents=True, exist_ok=True)
    input_sha256 = hash_file(input_path)
    collector = ChildCollector(output_dir, input_sha256, limits)
    parent_tags: List[str] = []
    status, message = STATUS_NOT_APPLICABLE, ""
    with tempfile.TemporaryDirectory(prefix=f"unpack-{UNPACKER_NAME}-") as scratch:
        try:
            parent_tags = extract(input_path, collector, Path(scratch), limits)
        except NotApplicable as error:
            message = str(error) or "not applicable"
        except ExtractionFailed as error:
            status, message = STATUS_FAILED, str(error)
        except Exception as error:  # the tool is untrusted-input code: one bad file must not stop the service
            LOG.exception("unexpected error in extract()")
            status, message = STATUS_FAILED, f"unexpected {type(error).__name__}: {error}"
    if status != STATUS_FAILED:
        status = STATUS_UNPACKED if collector.files else (STATUS_IDENTIFIED if parent_tags else STATUS_NOT_APPLICABLE)
        if status == STATUS_NOT_APPLICABLE and collector.notes:
            status = STATUS_REFUSED
    return UnpackResult(
        UNPACKER_NAME, status, message, input_sha256, collector.files, parent_tags,
        CHILD_TAGS if collector.files else [], collector.notes,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"Detect and unpack {UNPACKER_NAME} files (static only, never runs the input).",
        epilog="Exit codes: 0 unpacked, 10 identified only, 11 not applicable, 12 refused, 13 failed, 2 usage.\n"
        "Limits come from UNPACKER_* environment variables (see README); flags below override them.\n"
        "Example: python wardenloader_unpacker.py injector.exe --output-dir out/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", type=Path, help="file to unpack (read as data)")
    parser.add_argument("--output-dir", required=True, type=Path, help="folder for the children (created if missing)")
    parser.add_argument("--max-children", type=int, help="override UNPACKER_MAX_CHILDREN")
    parser.add_argument("--timeout-seconds", type=int, help="override UNPACKER_TIMEOUT_SECONDS")
    parser.add_argument("--verbose", action="store_true", help="debug logging on stderr")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if arguments.verbose else logging.WARNING, stream=sys.stderr)
    if not arguments.input.is_file():
        print(f"error: input is not a readable file: {arguments.input}", file=sys.stderr)
        return EXIT_USAGE
    limits = Limits.from_env()
    overrides = {"max_children": arguments.max_children, "timeout_seconds": arguments.timeout_seconds}
    limits = Limits(**{**asdict(limits), **{key: value for key, value in overrides.items() if value}})
    result = unpack(arguments.input, arguments.output_dir, limits)
    print(json.dumps(result.to_dict(), indent=2))
    return EXIT_CODES[result.status]


if __name__ == "__main__":
    sys.exit(main())
