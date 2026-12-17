#!/usr/bin/env python3
"""GlyphCrypter unpacker: rebuilds the program a GlyphCrypter x64 crypter hides as symbol text.

Standalone core: class ``GlyphCrypter`` (the crypter read as data), the decoding steps, ``extract()``
and the generic ``unpack()`` entry with its command line. The MACO wrapper beside it
(``glyphcrypter_maco_unpacker.py``) exposes it to the unpacker service. Static only: the crypter
and the child are read and written as data, never run or loaded.

    python3 -I glyphcrypter_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the child is written to DIR/<sha256>.

The crypter spreads its payload over permuted segments of text in a 32-symbol alphabet: decoy-wrapped
resources and blobs in read-only data, plus a key resource. Flow (the crypter's own order):
1. recognise the toolkit: three ``xor eax, seed`` blocks feeding the fmix32 mixer (the seeds);
2. recognise the build: its key permutation constants in the code select a row of KNOWN_BUILDS;
3. read the key text and the container: each segment ``out[j] = src[h + ((j + a) * m) mod n]``;
4. assign the three seeds (symbol XOR, keystream row, keystream column): the one order that makes the
   keyed stream start with the LZ magic;
5. decode the key text into the key table (9 rows of 0x200 bytes) with the symbol codec;
6. decode the container records (symbol text) into the record stream;
7. add the keystream: ``q[i] = p[i] + table[row(i)][column(i)]``, row and column from fmix32 of i;
8. unwrap the LZ stream (one or two passes) into the buffer the crypter allocates;
9. keep it when the crypter's own acceptance test passes (header magic or trailer marker), and a PE
   header, if any, parses.
Exit codes: 0 unpacked, 10 identified (toolkit code, unknown build), 11 not applicable (nothing
written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import struct
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from itertools import permutations
from pathlib import Path
from typing import List, NamedTuple, Optional, Tuple, Union

import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "glyphcrypter"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:glyphcrypter"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:glyphcrypter"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the decoded and decompressed buffer the crypter hands over
MAGIC_PREFIX = b"MZ"  # the crypter is a PE executable
MIN_INPUT_BYTES = 0x1000
DEFAULT_MAX_CHILDREN = 1  # one payload per crypter
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

CHILD_NAME = "glyphcrypter-payload.bin"  # a label, not a path
AMD64_MACHINE = 0x8664
IMAGE_SCN_MEM_EXECUTE = 0x20000000
RESOURCE_DIRECTORY_INDEX = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
MASK32 = 0xFFFFFFFF

# fmix32: the murmur3 finaliser shape with the toolkit's multipliers; every keystream uses it.
FMIX32_STEPS = ((0xDB88E9CF, 17), (0x08119BF3, 13), (0xE23F312D, 15))  # (multiplier, right shift)
# A keystream seed is `xor eax, imm32` (35 imm32) a few bytes before the mixer's first multiply.
SEEDED_FMIX32 = re.compile(rb"\x35(.{4}).{0,12}?\x69.\xcf\xe9\x88\xdb", re.DOTALL)
SEED_COUNT = 3  # symbol XOR, keystream row, keystream column
MAX_SEED_CANDIDATES = 8  # bounds the order search (8 * 7 * 6 trials at most)

# Symbol codec: byte 0 is the mode; mode 8 = one byte per (low, high) symbol pair, then an XOR
# with the low byte of fmix32((i + 1) ^ symbol seed). The 32 symbols are the toolkit's alphabet.
SYMBOL_MODE_PAIRS_XOR = 8
LOW_NIBBLE_SYMBOLS = {
    0x18: 0x6, 0x19: 0xE, 0x1A: 0xB, 0x1B: 0xD, 0x1C: 0x8, 0x1D: 0x3, 0x1E: 0x1, 0x1F: 0xC,
    0x20: 0x2, 0x21: 0x4, 0x22: 0x5, 0x23: 0x7, 0x24: 0x0, 0x25: 0xA, 0x26: 0xF, 0x27: 0x9,
}
HIGH_NIBBLE_SYMBOLS = {
    0x60: 0x00, 0x61: 0xE0, 0x62: 0x70, 0x63: 0xF0, 0x64: 0x90, 0x65: 0xA0, 0x66: 0x20, 0x67: 0x30,
    0x68: 0xC0, 0x69: 0x40, 0x6A: 0x80, 0x6B: 0x10, 0x6C: 0x60, 0x6D: 0x50, 0x6E: 0xB0, 0x6F: 0xD0,
}

KEY_TABLE_ROWS = 9
KEY_TABLE_ROW_BYTES = 0x200  # the column index is masked with 0x1FF
KEY_TABLE_BYTES = KEY_TABLE_ROWS * KEY_TABLE_ROW_BYTES
RECORD_HEADER = struct.Struct("<IIB3x")  # out length, in length, type, 3 bytes the code never reads
RECORD_TYPE_SYMBOL_TEXT = 3  # the only record type seen in a known build

LZ_HEADER = struct.Struct("<4sI")  # magic, output size
LZ_MAGIC = b"Vq\x02\x05"
LZ_MAX_OUTPUT_BYTES = 0x4000000  # the crypter refuses a larger declared size
LZ_MATCH_FLAG = 0x80  # token 0x80|n: copy n + 4 bytes from a u16 distance back; else n literals
LZ_MIN_MATCH = 4
LZ_DISTANCE = struct.Struct("<H")
UNWRAP_MAX_PASSES = 2  # the crypter unwraps at most twice

# The crypter's acceptance test before the handover: one of these headers, or the marker near the end.
ACCEPTED_HEADERS = (b"MZ", bytes.fromhex("d0cf11e0a1b11ae1"), b"MSCF", b"PK\x03\x04", b"7z\xbc\xaf", b"Rar!")
TRAILER_MARKER = b"XHOMEM01"
TRAILER_DISTANCES_FROM_END = (0x18, 0x14)


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


# ---- Build table ----------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Segment:
    """One permuted run of text.

    ``out[j] = source[header_bytes + ((j + index_offset) * index_multiplier) mod length_bytes]``.
    """

    source: Union[Tuple[str, int], int]  # resource (type name, id), or the RVA of a blob in read-only data
    header_bytes: int  # decoy wrapper header skipped before the text (0 for a blob)
    index_offset: int
    index_multiplier: int
    length_bytes: int


@dataclass(frozen=True)
class Build:
    """The per-build layout the builder draws: key segment, container segments in order, buffer size."""

    key: Segment
    segments: Tuple[Segment, ...]
    buffer_bytes: int  # size the crypter allocates; the unwrapped payload must fill it exactly


# One row per known build, recognised by its key permutation constants in the code. A new build
# is a new row: its resources, blobs and permutation constants, read from its copier functions.
KNOWN_BUILDS = (
    Build(  # x64 "scrapbook" decoy build: 15 resources and 2 read-only data blobs, 0xC7B42 bytes of text
        key=Segment(("WAVE", 4016), 0x2C, 0x1204, 0x525, 0x2401),  # RIFF header skipped
        segments=(
            Segment(("HOTKEY", 15001), 0x08, 0x0AF5, 0x38BB, 0xBE13),
            Segment(("FORM", 15002), 0x4E, 0x2B92, 0x6B2A, 0xBE13),
            Segment(("PAGE", 15003), 0x43, 0x4ECB, 0x04B7, 0xBE13),
            Segment(("INI", 15004), 0x22, 0x7624, 0x0A48, 0xBE13),
            Segment(("WAVE", 15005), 0x2C, 0xA061, 0x06E5, 0xBE13),
            Segment(("HOTKEY", 15006), 0x08, 0xAD48, 0x182B, 0xBE13),
            Segment(("FORM", 15007), 0x4A, 0x826D, 0x7635, 0xBE13),
            Segment(0x6DE90, 0x00, 0x12EF, 0x64F6, 0xBE13),
            Segment(("INI", 15009), 0x22, 0x3074, 0x3052, 0xBE13),
            Segment(("WAVE", 15010), 0x2C, 0x49F9, 0x017F, 0xBE13),
            Segment(("HOTKEY", 15011), 0x08, 0xB3D8, 0x0C1A, 0xBE13),
            Segment(("FORM", 15012), 0x4A, 0x149C, 0x7C90, 0xBE13),
            Segment(("PAGE", 15013), 0x43, 0x80FD, 0x61C8, 0xBE13),
            Segment(("INI", 15014), 0x22, 0x8A27, 0x21BD, 0xBE13),
            Segment(("WAVE", 15015), 0x2C, 0xAA58, 0x282C, 0xBE13),
            Segment(("HOTKEY", 15016), 0x08, 0x4AE1, 0x79BC, 0xBE13),
            Segment(0x64470, 0x00, 0x48C6, 0x5817, 0x9A12),
        ),
        buffer_bytes=0xA0C00,
    ),
)


def has_build_anchor(code: bytes, build: Build) -> bool:
    """The key copier loads ``j + index_offset`` then multiplies by ``index_multiplier``: both immediates."""
    offset = re.escape(struct.pack("<I", build.key.index_offset))
    multiplier = re.escape(struct.pack("<I", build.key.index_multiplier))
    return re.search(offset + rb".{0,12}" + multiplier, code, re.DOTALL) is not None


# ---- Decoding steps (pure functions, in the crypter's order) -------------------------------------------------------
class KeystreamSeeds(NamedTuple):
    symbol_xor: int  # symbol codec XOR
    row: int  # key table row of the keystream add
    column: int  # key table column of the keystream add


def fmix32(value: int) -> int:
    """32-bit mixer of every keystream of the crypter."""
    for multiplier, shift in FMIX32_STEPS:
        value = (value * multiplier) & MASK32
        value ^= value >> shift
    return value


def permute_text(source: bytes, segment: Segment) -> bytes:
    """Undo one segment's permutation (the copier functions of the crypter)."""
    text = source[segment.header_bytes : segment.header_bytes + segment.length_bytes]
    if len(text) != segment.length_bytes:
        raise ValueError(f"segment source {segment.source!r} is shorter than its text")
    length = segment.length_bytes
    return bytes(text[((j + segment.index_offset) * segment.index_multiplier) % length] for j in range(length))


def decode_symbol_text(encoded: bytes, out_length: int, symbol_seed: int) -> bytes:
    """Symbol codec, mode 8: (low, high) symbol pairs, then the fmix32 XOR keyed by the symbol seed."""
    if encoded[:1] != bytes([SYMBOL_MODE_PAIRS_XOR]):
        raise ValueError(f"symbol text mode {encoded[:1].hex()} is not the pairs-and-XOR mode")
    if len(encoded) < 1 + 2 * out_length:
        raise ValueError("symbol text shorter than its output")
    output = bytearray(out_length)
    for i in range(out_length):
        low = LOW_NIBBLE_SYMBOLS.get(encoded[1 + 2 * i])
        high = HIGH_NIBBLE_SYMBOLS.get(encoded[2 + 2 * i])
        if low is None or high is None:
            raise ValueError(f"symbol pair {i:#x} is outside the alphabet")
        output[i] = (low + high) ^ (fmix32(((i + 1) ^ symbol_seed) & MASK32) & 0xFF)
    return bytes(output)


def add_keystream(stream: bytes, key_table: bytes, seeds: KeystreamSeeds) -> bytes:
    """``q[i] = p[i] + table[row * 0x200 + column]`` with row and column from fmix32 of the index."""
    output = bytearray(len(stream))
    for i, value in enumerate(stream):
        row = fmix32(((i + 1) ^ seeds.row) & MASK32) % KEY_TABLE_ROWS
        column = fmix32(i ^ seeds.column) & (KEY_TABLE_ROW_BYTES - 1)
        output[i] = (value + key_table[row * KEY_TABLE_ROW_BYTES + column]) & 0xFF
    return bytes(output)


def assign_seeds(candidates: List[int], key_text: bytes, container: bytes) -> KeystreamSeeds:
    """The seed order whose first four keyed bytes spell the LZ magic (the stream must start with it)."""
    first_text = container[RECORD_HEADER.size : RECORD_HEADER.size + 1 + 2 * len(LZ_MAGIC)]
    for order in permutations(candidates, SEED_COUNT):
        seeds = KeystreamSeeds(*order)
        key_table = decode_symbol_text(key_text, KEY_TABLE_BYTES, seeds.symbol_xor)
        head = decode_symbol_text(first_text, len(LZ_MAGIC), seeds.symbol_xor)
        if add_keystream(head, key_table, seeds) == LZ_MAGIC:
            return seeds
    raise ValueError("no order of the code's seeds makes the payload stream start with the LZ magic")


def parse_container_records(container: bytes, symbol_seed: int) -> bytes:
    """Records ``out_len | in_len | type | 3 bytes | body`` decoded back to back; they fill the container."""
    stream = bytearray()
    offset = 0
    while offset < len(container):
        out_length, in_length, record_type = RECORD_HEADER.unpack_from(container, offset)
        body_start = offset + RECORD_HEADER.size
        body = container[body_start : body_start + in_length]
        if record_type != RECORD_TYPE_SYMBOL_TEXT:
            raise ValueError(f"record type {record_type} at {offset:#x} is not supported")
        if len(body) != in_length:
            raise ValueError(f"record at {offset:#x} runs past the container")
        stream += decode_symbol_text(body, out_length, symbol_seed)
        offset = body_start + in_length
    return bytes(stream)


def decompress_lz(data: bytes) -> bytes:
    """LZ pass: ``Vq 02 05``, u32 size, then literal runs and (u16 distance, length) matches."""
    _, out_size = LZ_HEADER.unpack_from(data, 0)
    if out_size > LZ_MAX_OUTPUT_BYTES:
        raise ValueError("LZ output size above the crypter's limit")
    output = bytearray()
    position = LZ_HEADER.size
    while position < len(data):
        token = data[position]
        position += 1
        if token & LZ_MATCH_FLAG:
            (distance,) = LZ_DISTANCE.unpack_from(data, position)
            position += LZ_DISTANCE.size
            if not 1 <= distance <= len(output):
                raise ValueError(f"LZ match distance {distance} out of range")
            for _ in range((token & ~LZ_MATCH_FLAG) + LZ_MIN_MATCH):
                output.append(output[-distance])
            continue
        if token == 0:
            raise ValueError("LZ literal run of length 0")
        output += data[position : position + token]
        position += token
    if position != len(data) or len(output) != out_size:
        raise ValueError("LZ stream does not end at the input end and its declared size")
    return bytes(output)


def unwrap_buffer(keyed_stream: bytes, buffer_bytes: int) -> bytes:
    """One mandatory LZ pass, a second one if its output is LZ again; the result fills the buffer."""
    if not keyed_stream.startswith(LZ_MAGIC):
        raise ValueError("keyed stream does not start with the LZ magic")
    data = keyed_stream
    for _ in range(UNWRAP_MAX_PASSES):
        if not data.startswith(LZ_MAGIC):
            break
        data = decompress_lz(data)
    if len(data) != buffer_bytes:
        raise ValueError(f"unwrapped payload is {len(data):#x} bytes, the buffer {buffer_bytes:#x}")
    return data


def check_accepted_buffer(buffer: bytes) -> None:
    """The crypter's acceptance test (header magic or trailer marker); an MZ child must parse as a PE."""
    trailer_found = any(
        buffer[len(buffer) - distance :].startswith(TRAILER_MARKER) for distance in TRAILER_DISTANCES_FROM_END
    )
    if not buffer.startswith(ACCEPTED_HEADERS) and not trailer_found:
        raise ValueError("the buffer fails the crypter's acceptance test")
    if buffer.startswith(b"MZ"):
        pefile.PE(data=buffer, fast_load=True)  # raises PEFormatError on a broken header


# ---- The crypter read as data ---------------------------------------------------------------------------------------
class GlyphCrypter:
    """A GlyphCrypter x64 crypter read as data: its code, resources and read-only blobs."""

    def __init__(self, data: bytes) -> None:
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        if self.pe.FILE_HEADER.Machine != AMD64_MACHINE:
            raise NotApplicable("not an AMD64 PE")
        executable = [s for s in self.pe.sections if s.Characteristics & IMAGE_SCN_MEM_EXECUTE]
        self.code = b"".join(section.get_data() for section in executable)

    def find_seed_candidates(self) -> List[int]:
        """Seeds xored into the fmix32 mixer in the code, in code order, without repeats."""
        seeds = []
        for match in SEEDED_FMIX32.finditer(self.code):
            (seed,) = struct.unpack("<I", match.group(1))
            if seed not in seeds:
                seeds.append(seed)
        return seeds

    def find_known_build(self) -> Optional[Build]:
        """The KNOWN_BUILDS row whose key permutation constants are in the code."""
        for build in KNOWN_BUILDS:
            if has_build_anchor(self.code, build):
                return build
        return None

    def read_resource(self, type_name: str, resource_id: int) -> bytes:
        """The first language entry of a named-type resource, as the crypter reads it by RVA."""
        self.pe.parse_data_directories(directories=[RESOURCE_DIRECTORY_INDEX])
        resources = getattr(self.pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if resources is None:
            raise ValueError("no resource directory")
        for type_entry in resources.entries:
            if type_entry.name is None or str(type_entry.name) != type_name:
                continue
            for name_entry in type_entry.directory.entries:
                if name_entry.id == resource_id:
                    data_entry = name_entry.directory.entries[0].data.struct
                    return self.pe.get_data(data_entry.OffsetToData, data_entry.Size)
        raise ValueError(f"resource {type_name} {resource_id} not found")

    def read_segment(self, segment: Segment) -> bytes:
        """A segment's text in container order, from its resource or its read-only data blob."""
        if isinstance(segment.source, int):
            source = self.pe.get_data(segment.source, segment.length_bytes)
        else:
            source = self.read_resource(*segment.source)
        return permute_text(source, segment)

    def rebuild_payload(self, build: Build) -> bytes:
        """Steps 3 to 9 of the module flow: the buffer the crypter hands over."""
        key_text = self.read_segment(build.key)
        container = b"".join(self.read_segment(segment) for segment in build.segments)
        seeds = assign_seeds(self.find_seed_candidates()[:MAX_SEED_CANDIDATES], key_text, container)
        key_table = decode_symbol_text(key_text, KEY_TABLE_BYTES, seeds.symbol_xor)
        record_stream = parse_container_records(container, seeds.symbol_xor)
        buffer = unwrap_buffer(add_keystream(record_stream, key_table, seeds), build.buffer_bytes)
        check_accepted_buffer(buffer)
        return buffer


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Recognise the toolkit and the build, rebuild the payload, hand it to the collector."""
    crypter = GlyphCrypter(input_path.read_bytes())
    if len(crypter.find_seed_candidates()) < SEED_COUNT:
        raise NotApplicable("no GlyphCrypter keystream code (three seeded fmix32 blocks)")
    build = crypter.find_known_build()
    if build is None:
        LOG.info("GlyphCrypter code found, build layout unknown: identified only")
        return [f"packer:{UNPACKER_NAME}"]
    try:
        payload = crypter.rebuild_payload(build)
    except (ValueError, struct.error, pefile.PEFormatError) as error:
        raise ExtractionFailed(f"known build layout, decoding failed: {error}") from error
    collector.add(CHILD_NAME, payload)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs."""
    return f"GlyphCrypter symbol-text decoder ({len(KNOWN_BUILDS)} known build layout), pefile {pefile.__version__}"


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
        "Example: python glyphcrypter_unpacker.py packed.bin --output-dir out/",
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
