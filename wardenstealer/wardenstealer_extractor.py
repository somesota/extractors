#!/usr/bin/env python3
"""WardenStealer config extractor: string cells, C2 hosts, port, User-Agent, message key.

Covers both string codec generations of the family: keystream cells (first generation) and
rotated-base64 LZ77 cells with an XOR-encoded host table (second generation). Reads the file as
data (pefile, capstone); nothing is executed or fetched. How each generation hides its config is
explained once in README.md.

    python -I wardenstealer_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import base64
import json
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional

import capstone
import pefile

FAMILY = "WardenStealer"  # family name reported in every config
MAX_FILE_BYTES = 2 << 20  # the yara_rule bounds a build below 2 MB
UINT64_MASK = (1 << 64) - 1
# Toolkit constants of the string codec; the yara_rule requires them in the decoder code.
KEYSTREAM_ADDER = 0x2F10D62DED48150D
KEYSTREAM_MULTIPLIER = 0xDCCA84C84EBCB4B5
KEYSTREAM_ROTATE_BITS = 25
ZERO_KEY_STATE = 0x8AEB665807A636B9  # keystream state when the cell key equals the key mask
ALPHABET_SEED_XOR = 0xE7037ED1A0B428DB  # shuffle state = seed ^ this
SPLITMIX64_GAMMA = 0x9E3779B97F4A7C15
SPLITMIX64_MULTIPLIERS = (0xBF58476D1CE4E5B9, 0x94D049BB133111EB)
BASE64URL_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
STANDARD_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_LINE_CHARS = 56  # then one filler character the decoder skips
# Cell sites: the key is a movabs a few instructions before the ciphertext lea.
KEY_WINDOW_BEFORE = 24
KEY_WINDOW_AFTER = 4
MIN_CIPHERTEXT_CHARS = 6  # a 3-byte cell takes 6 characters
MAX_CIPHERTEXT_CHARS = 8192  # the longest cell of the known build is about 5,600 characters
MAX_CELL_BYTES = 0x10000  # a larger declared length is a wrong key
LENGTH_SLACK_CHARS = 2  # a stored cell length counts up to 2 characters the decoder leaves unread
MIN_TEXT_BYTES = 3  # shorter printable output from a wrong key is too frequent to trust
MIN_NON_ASCII_CHARS = 16  # non-ASCII text is real only in long cells (song lyrics)
RIP_OPERAND = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
IMMEDIATE_SOURCE = re.compile(r", (-?0x[0-9a-f]+|-?\d+)$")
# Call shapes of the WinHTTP and desktop APIs, which the build resolves by name at run time.
WINHTTP_OPEN_NULL_ARGUMENTS = {"xor edx, edx", "xor r8d, r8d", "xor r9d, r9d"}
WINHTTP_FLAG_SECURE_STORE = "mov dword ptr [rsp + 0x30], 0x800000"  # WinHttpOpenRequest dwFlags
DESKTOP_GENERIC_ALL_STORE = "mov dword ptr [rsp + 0x20], 0x10000000"  # CreateDesktopA access
DESKTOP_STORE_WINDOW = 20  # instructions from the name build to the CreateDesktopA arguments
INLINE_TAIL_STORE = re.compile(r"^mov (byte|word|dword) ptr \[[^\]]+ \+ 8\], ")
STORE_SIZES = {"byte": 1, "word": 2, "dword": 4}
TIMEOUT_DESTINATIONS = {  # WinHttpSetTimeouts(session, resolve, connect, send, receive)
    "edx": "resolve", "r8d": "connect", "r9d": "send", "dword ptr [rsp + 0x20]": "receive"
}
HOST_SHAPE = re.compile(r"^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/\S*)?$")
NON_HOST_SUFFIXES = (".dll", ".exe", ".json", ".db", ".dat", ".txt", ".sqlite", ".log", ".ldb",
                     ".vdf", ".msi", ".bat", ".cmd", ".ps1", ".old", ".js", ".uuids")
ROLE_ONLY_HOST = "C2: the only host among the decoded strings, the WinHttpConnect target"
ROLE_UNKNOWN = "unclassified: several hosts decoded, no role established for each"
# Second generation: cells are base64 whose alphabet index is lowered by a 6-bit key, then LZ77.
BASE64_RUN = re.compile(rb"[A-Za-z0-9+/]{8,}={0,2}")
ROTATED_KEY_MASK = 0x3F  # the decoder keeps 6 bits of the stored key byte
KEY_PROBE_CHAR = 3  # character 3 encodes header byte 2, which is 0, so its index is the key
LZ_HEADER_BYTES = 4  # u32 little-endian output length
LZ_HEADER_CHARS = 8  # base64 characters that carry the length header
MAX_LZ_CELL_BYTES = 0x10000  # the key probe holds below 64 KiB; also bounds each attempt
LZ_MAX_EXPANSION = 18  # one flag byte and 8 match words give at most 8 * 35 output bytes
XOR_RECORD = struct.Struct("<QQQ")  # {pointer, length, key}: host table entry and build-ID string
XOR_RECORD_LENGTHS = range(3, 201)
DOMAIN_SHAPE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
UUID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
BYTE_REGISTER_XOR = re.compile(r"^xor (?:[a-d]l|[sd]il|[sb]pl|r\d+b), (0x[0-9a-f]+)$")
TRAILER_WINDOW = 6  # instructions from the build UUID copy to the XOR of the length byte
REQUEST_VERB = "POST"  # decoded cell passed to WinHttpOpenRequest
REQUEST_PATH = "/"  # decoded cell passed to WinHttpOpenRequest
ROLE_HOST_TABLE = "C2: entry {} of the XOR-encoded host table the beacon loop walks"


# ---- First-generation codec: shuffled base64, keystream, bit-stream decompressor --------------
def shuffle_alphabet(seed: int) -> bytes:
    """Fisher-Yates shuffle of the base64url alphabet driven by splitmix64 from seed ^ XOR."""
    letters = list(BASE64URL_ALPHABET)
    state = seed ^ ALPHABET_SEED_XOR
    for size in range(len(letters), 1, -1):
        state = (state + SPLITMIX64_GAMMA) & UINT64_MASK
        mixed = ((state ^ (state >> 30)) * SPLITMIX64_MULTIPLIERS[0]) & UINT64_MASK
        mixed = ((mixed ^ (mixed >> 27)) * SPLITMIX64_MULTIPLIERS[1]) & UINT64_MASK
        swap_index = (mixed ^ (mixed >> 31)) % size
        letters[size - 1], letters[swap_index] = letters[swap_index], letters[size - 1]
    return bytes(letters)


def rotate_left_64(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (64 - bits))) & UINT64_MASK


def next_state(state: int) -> int:
    return (rotate_left_64(state, KEYSTREAM_ROTATE_BITS) + KEYSTREAM_ADDER) & UINT64_MASK


def apply_keystream(data: bytes, key: int, key_mask: int) -> bytes:
    """XOR with the cell keystream: state from key ^ mask, one mixed word per 8 bytes."""
    state = next_state(key ^ key_mask) if key != key_mask else ZERO_KEY_STATE
    output = bytearray(data)
    word = 0
    for index in range(len(output)):
        if index % 8 == 0:
            state = next_state(state)
            word = ((state ^ (state >> 24)) * KEYSTREAM_MULTIPLIER) & UINT64_MASK
            word ^= word >> 32
        output[index] ^= (word >> (56 - 8 * (index & 7))) & 0xFF  # bytes taken big-endian
    return bytes(output)


class BitReader:
    """Reads bits most-significant first, as the cell decompressor does."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position_bits = 0

    def read_bits(self, count: int) -> int:
        value = 0
        for _ in range(count):
            if self.position_bits >= len(self.data) * 8:
                raise ValueError("bit stream truncated")
            byte = self.data[self.position_bits >> 3]
            value = (value << 1) | ((byte >> (7 - (self.position_bits & 7))) & 1)
            self.position_bits += 1
        return value


def decompress_cell(reader: BitReader) -> bytes:
    """1-bit compressed flag, 2-bit n, length on ((n << 3) ^ 0x10) + 8 bits, then raw or LZ."""
    is_compressed = reader.read_bits(1)
    width_selector = reader.read_bits(2)
    length = reader.read_bits(((width_selector << 3) ^ 0x10) + 8)
    if length > MAX_CELL_BYTES:
        raise ValueError("declared length over the cap")
    if not is_compressed:
        return bytes(reader.read_bits(8) for _ in range(length))
    if reader.read_bits(1):
        raise ValueError("Huffman mode is not decoded")
    window_bits = min(max((length - 1).bit_length(), 4), 14)
    output = bytearray()
    while len(output) < length:  # flag 1: literal; flag 0: offset, 4-bit length + 4
        if reader.read_bits(1):
            output.append(reader.read_bits(8))
            continue
        offset = reader.read_bits(window_bits)
        match_length = reader.read_bits(4) + 4
        addition = 0xFF if match_length == 19 else 0  # length 15 is extended by 8-bit additions
        while addition == 0xFF:
            addition = reader.read_bits(8)
            match_length += addition
        if offset >= len(output):
            raise ValueError("LZ offset before the start of the output")
        for _ in range(match_length):
            output.append(output[-offset - 1])
    return bytes(output[:length])


def decrypt_cell(ciphertext: bytes, key: int, alphabet: bytes, key_mask: int) -> tuple:
    """(plaintext, characters read): drop every 57th character, base64, keystream, decompress."""
    stride = BASE64_LINE_CHARS + 1
    kept = bytes(char for index, char in enumerate(ciphertext) if index % stride != stride - 1)
    if len(kept) % 4 == 1:
        kept = kept[:-1]  # a lone trailing character carries no full byte
    standard = kept.translate(bytes.maketrans(alphabet, STANDARD_BASE64_ALPHABET))
    raw = base64.b64decode(standard + b"=" * (-len(standard) % 4))
    reader = BitReader(apply_keystream(raw, key, key_mask))
    plaintext = decompress_cell(reader)
    data_chars = -(-reader.position_bits // 6)
    return plaintext, data_chars + (data_chars - 1) // BASE64_LINE_CHARS


def printable_text(plaintext: bytes, min_bytes: int = MIN_TEXT_BYTES) -> Optional[str]:
    """The text without trailing NUL padding, if it is printable UTF-8 and long enough."""
    body = plaintext.rstrip(b"\0")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(body) < min_bytes or not body:
        return None
    if not all(char.isprintable() or char in "\t\r\n" for char in text):
        return None
    if not text.isascii() and len(text) < MIN_NON_ASCII_CHARS:
        return None
    return text


# ---- Second-generation codec: rotated base64, then an LZ77 word stream ---------------------
def find_rotated_alphabet(section: bytes) -> Optional[bytes]:
    """The first 64-character window that holds every base64 character exactly once."""
    for match in BASE64_RUN.finditer(section):
        run = match.group()
        for start in range(len(run) - 63):
            if len(set(run[start : start + 64])) == 64:
                return run[start : start + 64]
    return None


def decode_rotated_base64(text: bytes, alphabet: bytes, key: int) -> bytes:
    """Base64 in which each character's alphabet index is lowered by the key, mod 64."""
    rotated = bytes(STANDARD_BASE64_ALPHABET[(i - key) & ROTATED_KEY_MASK] for i in range(64))
    standard = text.split(b"=", 1)[0].translate(bytes.maketrans(alphabet, rotated))
    if len(standard) % 4 == 1:
        standard = standard[:-1]  # a lone trailing character carries no full byte
    return base64.b64decode(standard + b"=" * (-len(standard) % 4), validate=True)


def decompress_lz77(stream: bytes) -> tuple:
    """(output, bytes consumed): u32 length, flag bytes MSB first, 1 = literal, 0 = u16 match
    word (distance (w >> 5) + 1, length (w & 0x1f) + 4). IndexError when truncated."""
    output_length = struct.unpack_from("<I", stream)[0]
    if output_length > len(stream) * LZ_MAX_EXPANSION:
        raise ValueError("declared length impossible for the input size")
    output = bytearray()
    position = LZ_HEADER_BYTES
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
            distance = (word >> 5) + 1
            if distance > len(output):
                raise ValueError("match distance before the start of the output")
            for _ in range((word & 0x1F) + 4):
                output.append(output[-distance])
    return bytes(output), position


def decode_lz_cell_at(run: bytes, start: int, alphabet: bytes) -> Optional[tuple]:
    """(characters used, plaintext) of a cell starting at run[start], when the LZ stream
    consumes exactly the bytes its characters carry; None otherwise."""
    header_text = run[start : start + LZ_HEADER_CHARS]
    if len(header_text) < LZ_HEADER_CHARS or b"=" in header_text:
        return None
    key = alphabet.index(run[start + KEY_PROBE_CHAR])
    declared = struct.unpack_from("<I", decode_rotated_base64(header_text, alphabet, key))[0]
    if declared >= MAX_LZ_CELL_BYTES:
        return None
    max_chars = (LZ_HEADER_BYTES + declared + declared // 8 + 1) * 4 // 3 + 4
    try:
        stream = decode_rotated_base64(run[start : start + max_chars], alphabet, key)
        plaintext, consumed = decompress_lz77(stream)
    except (ValueError, IndexError, struct.error):
        return None
    used_chars = -(-consumed * 8 // 6)
    if decode_rotated_base64(run[start : start + used_chars], alphabet, key) != stream[:consumed]:
        return None
    return used_chars + (-used_chars % 4), plaintext


def find_lz_cells(run: bytes, alphabet: bytes) -> List[bytes]:
    """Plaintexts of the cells packed in one base64 run, scanned left to right."""
    plaintexts = []
    start = 0
    while start < len(run):
        found = decode_lz_cell_at(run, start, alphabet)
        if found is None:
            start += 1
            continue
        plaintexts.append(found[1])
        start += found[0]
    return plaintexts


class WardenStealer:
    def __init__(self, data: bytes):
        self.pe = pefile.PE(data=data, fast_load=True)
        if self.pe.FILE_HEADER.Machine != 0x8664:  # IMAGE_FILE_MACHINE_AMD64
            raise pefile.PEFormatError("not an AMD64 PE")
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        rdata = [s for s in self.pe.sections if s.Name.rstrip(b"\0") == b".rdata"]
        if not rdata:
            raise pefile.PEFormatError("no .rdata section")
        self.rdata = rdata[0].get_data()
        self.rdata_start = self.image_base + rdata[0].VirtualAddress
        self.data_sections = [  # (start address, bytes): where the second generation keeps data
            (self.image_base + section.VirtualAddress, section.get_data())
            for section in self.pe.sections
            if section.Name.rstrip(b"\0") in (b".rdata", b".data")
        ]
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        disassembler.skipdata = True  # keep going over data bytes inside the code
        self.code = []  # (address, size, mnemonic, op_str) of every executable section
        for section in self.pe.sections:
            if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                address = self.image_base + section.VirtualAddress
                self.code += disassembler.disasm_lite(section.get_data(), address)

    def extract(self) -> Optional[dict]:
        """First codec generation if its keystream values are in the code, else the second."""
        seed = self.movabs_before_anchor(self.is_seed_xor_load)
        key_mask = self.movabs_before_anchor(self.is_keystream_init)
        if seed is None or key_mask is None:
            return self.extract_second_generation()
        strings = self.decode_string_cells(seed, key_mask)
        hosts = [text for text in strings if self.is_host(text)]
        return self.build_config(seed, key_mask, strings, hosts)

    def extract_second_generation(self) -> Optional[dict]:
        """Rotated alphabet, XOR host table and build-ID record all present, or not this family
        (the loader of the same toolkit shares the alphabet but has no host table)."""
        alphabet = find_rotated_alphabet(self.rdata)
        records = self.find_xor_records()
        hosts = [(text, key) for text, key in records if DOMAIN_SHAPE.match(text.lower())]
        build_ids = [text for text, _ in records if UUID_SHAPE.match(text.lower())]
        if alphabet is None or not hosts or not build_ids:
            return None
        strings = []
        for _, section in self.data_sections:
            for match in BASE64_RUN.finditer(section):
                for plaintext in find_lz_cells(match.group(), alphabet):
                    text = printable_text(plaintext, min_bytes=1)
                    if text and text not in strings:
                        strings.append(text)
        return self.build_second_generation_config(alphabet, strings, hosts, build_ids[0])

    # ---- instruction helpers -----------------------------------------------------------------
    def text(self, index: int) -> str:
        """Instruction text ('mnemonic operands'), '' outside the code."""
        if not 0 <= index < len(self.code):
            return ""
        return f"{self.code[index][2]} {self.code[index][3]}"

    def immediate(self, index: int) -> Optional[int]:
        """The immediate source operand of an instruction, or None."""
        match = IMMEDIATE_SOURCE.search(self.text(index))
        return int(match.group(1), 0) if match else None

    def rip_target(self, index: int) -> Optional[int]:
        """Address a `lea reg, [rip +/- disp]` points to, or None."""
        address, size, mnemonic, operands = self.code[index]
        match = RIP_OPERAND.search(operands)
        if mnemonic != "lea" or not match:
            return None
        displacement = int(match.group(2), 0)
        return address + size + (displacement if match.group(1) == "+" else -displacement)

    def is_call(self, index: int) -> bool:
        return self.text(index).startswith("call ")

    # ---- 1. Codec values: the movabs loaded just before a toolkit constant -------------------
    def is_seed_xor_load(self, index: int) -> bool:
        return self.immediate(index) == ALPHABET_SEED_XOR

    def is_keystream_init(self, index: int) -> bool:
        """`rol rcx, 0x19; movabs rax, ADDER`: the mask is the movabs before the rol."""
        return self.immediate(index) == KEYSTREAM_ADDER and self.text(index - 1).endswith(", 0x19")

    def movabs_before_anchor(self, is_anchor) -> Optional[int]:
        """Immediate of the nearest movabs in the 4 instructions before the first anchor movabs."""
        for index in range(len(self.code)):
            if self.code[index][2] != "movabs" or not is_anchor(index):
                continue
            for previous in range(index - 1, max(index - 5, -1), -1):
                if self.code[previous][2] == "movabs":
                    return self.immediate(previous) & UINT64_MASK
        return None

    # ---- 2. String cells: a lea to .rdata ciphertext, the movabs key nearby ------------------
    def decode_string_cells(self, seed: int, key_mask: int) -> List[str]:
        """Every cell a nearby plain movabs key decodes, in code order, once each."""
        sites = []
        for index in range(len(self.code)):
            target = self.rip_target(index)
            if target is not None and 0 <= target - self.rdata_start < len(self.rdata):
                sites.append((index, target - self.rdata_start))
        starts = sorted({offset for _, offset in sites})
        next_start = dict(zip(starts, starts[1:] + [len(self.rdata)]))  # ciphertexts are packed
        alphabet = shuffle_alphabet(seed)
        found = []
        for index, offset in sites:
            end = offset
            limit = min(next_start[offset], offset + MAX_CIPHERTEXT_CHARS)
            while end < limit and self.rdata[end] in alphabet:
                end += 1
            if end - offset < MIN_CIPHERTEXT_CHARS:
                continue
            text = self.decode_cell_at(index, self.rdata[offset:end], alphabet, key_mask)
            if text and text not in found:
                found.append(text)
        return found

    def stored_cell_length(self, index: int) -> Optional[int]:
        """The cell length when the site stores it (`mov qword ptr [..], imm`) after the lea."""
        for after in range(index + 1, index + 5):
            value = self.immediate(after)
            if self.text(after).startswith("mov qword ptr [") and 0 < (value or 0) < MAX_CELL_BYTES:
                return value
        return None

    def decode_cell_at(self, index: int, ciphertext: bytes, alphabet: bytes, key_mask: int):
        """First movabs key near the lea (before it, nearest first, then after it) whose output
        is printable and reads the stored cell length when the site stores one."""
        stored_length = self.stored_cell_length(index)
        if stored_length:
            ciphertext = ciphertext[:stored_length]
        before = range(index - 1, max(index - KEY_WINDOW_BEFORE, 0) - 1, -1)
        after = range(index + 1, min(index + 1 + KEY_WINDOW_AFTER, len(self.code)))
        for key_index in [*before, *after]:
            if self.code[key_index][2] != "movabs":
                continue
            key = self.immediate(key_index) & UINT64_MASK
            try:
                plaintext, chars_read = decrypt_cell(ciphertext, key, alphabet, key_mask)
            except ValueError:  # wrong key: bad base64, truncated stream, bad offset
                continue
            text = printable_text(plaintext)
            if stored_length and chars_read < stored_length - LENGTH_SLACK_CHARS:
                continue
            if text:
                return text
        return None

    @staticmethod
    def is_host(text: str) -> bool:
        lowered = text.lower()
        return bool(HOST_SHAPE.match(lowered)) and not lowered.endswith(NON_HOST_SUFFIXES)

    # ---- 3. Call shapes: port, scheme, User-Agent, timeouts, hidden desktop ------------------
    def find_port(self) -> Optional[int]:
        """WinHttpConnect(session, host, port, 0): `mov r8w, port; xor r9d, r9d; call`."""
        for index in range(len(self.code)):
            if not self.text(index).startswith("mov r8w, "):
                continue
            if self.text(index + 1) == "xor r9d, r9d" and self.is_call(index + 2):
                return self.immediate(index)
        return None

    def uses_https(self) -> bool:
        """WINHTTP_FLAG_SECURE stored as the WinHttpOpenRequest dwFlags just before a call."""
        for index in range(len(self.code)):
            if self.text(index) != WINHTTP_FLAG_SECURE_STORE:
                continue
            if any(self.is_call(after) for after in range(index + 1, index + 4)):
                return True
        return False

    def arguments_before_call(self, start: int, limit: int = 8) -> set:
        """Instruction texts from `start` up to the next call."""
        arguments = set()
        for index in range(start, start + limit):
            if self.is_call(index) or not self.text(index):
                break
            arguments.add(self.text(index))
        return arguments

    def find_user_agent(self) -> Optional[str]:
        """`lea rdx, [rip + text]` with `mov r8d, length` just before or after it, `call copy`,
        then WinHttpOpen(agent, 0, NULL, NULL, 0): the agent is a plaintext string."""
        for index in range(3, len(self.code)):
            target = self.rip_target(index)
            if target is None or not self.text(index).startswith("lea rdx, "):
                continue
            copy_call = index + 1 if self.is_call(index + 1) else index + 2
            if not self.is_call(copy_call):
                continue
            lengths = []
            for previous in range(index - 3, copy_call):
                if self.text(previous).startswith("mov r8d, "):
                    lengths.append(self.immediate(previous))
            open_arguments = self.arguments_before_call(copy_call + 1)
            if not lengths or not WINHTTP_OPEN_NULL_ARGUMENTS <= open_arguments:
                continue
            agent = self.pe.get_data(target - self.image_base, min(lengths[-1], 256))
            if all(0x20 <= byte < 0x7F for byte in agent):
                return agent.decode("ascii")
        return None

    def find_timeouts(self) -> Optional[dict]:
        """WinHttpSetTimeouts: four whole-second immediates (ms) loaded just before a call."""
        for index in range(len(self.code)):
            if not self.is_call(index):
                continue
            timeouts = {}
            for previous in range(max(index - 6, 0), index):
                mnemonic, operands = self.code[previous][2:]
                destination = operands.rsplit(", ", 1)[0]
                value = self.immediate(previous)
                if mnemonic == "mov" and destination in TIMEOUT_DESTINATIONS and value:
                    timeouts[TIMEOUT_DESTINATIONS[destination]] = value
            if len(timeouts) == 4 and all(value % 1000 == 0 for value in timeouts.values()):
                return {name: timeouts[name] for name in TIMEOUT_DESTINATIONS.values()}
        return None

    def find_hidden_desktop_name(self) -> Optional[str]:
        """Name built inline (movabs 8 characters, then the tail stored at +8), passed to
        CreateDesktopA with GENERIC_ALL a few instructions later."""
        for index in range(len(self.code)):
            if self.code[index][2] != "movabs":
                continue
            window = range(index + 1, index + DESKTOP_STORE_WINDOW)
            if not any(self.text(i) == DESKTOP_GENERIC_ALL_STORE for i in window):
                continue
            name = (self.immediate(index) & UINT64_MASK).to_bytes(8, "little")
            for tail in range(index + 1, index + 4):
                store = INLINE_TAIL_STORE.match(self.text(tail))
                if store:
                    size = STORE_SIZES[store.group(1)]
                    name += (self.immediate(tail) % (1 << 8 * size)).to_bytes(size, "little")
                    break
            if all(0x20 < byte < 0x7F for byte in name):
                return name.decode("ascii")
        return None

    # ---- 4. First generation: MACO config ----------------------------------------------------
    def build_config(self, seed: int, key_mask: int, strings: List[str], hosts: List[str]) -> dict:
        """The MACO dict; `other` holds only what has no model field."""
        config = {"family": FAMILY, "http": [], "other": {"url_roles": {}}}
        port, agent, https = self.find_port(), self.find_user_agent(), self.uses_https()
        for host in hosts:
            usage, role = ("c2", ROLE_ONLY_HOST) if len(hosts) == 1 else ("other", ROLE_UNKNOWN)
            entry = {"uri": host, "hostname": host, "protocol": "https" if https else "http"}
            if port:
                entry["port"] = port
            if agent:
                entry["user_agent"] = agent
            entry["usage"] = usage
            config["http"].append(entry)
            config["other"]["url_roles"][host] = role
        config["encryption"] = [{
            "algorithm": "shuffled base64, rotate-multiply keystream, bit-stream decompression",
            "seed": hex(seed),  # alphabet shuffle seed
            "key": hex(key_mask),  # XORed with each cell's own movabs key
            "usage": "config",
        }]
        config["decoded_strings"] = strings
        config["other"]["string_alphabet"] = shuffle_alphabet(seed).decode("ascii")
        timeouts, desktop = self.find_timeouts(), self.find_hidden_desktop_name()
        if timeouts:
            config["other"]["winhttp_timeouts_ms"] = timeouts
        if desktop:
            config["other"]["hidden_desktop_name"] = desktop
        return config


    # ---- 5. Second generation: XOR records, build UUID, message key, MACO config --------------
    def find_xor_records(self) -> List[tuple]:
        """(text, key) of every 8-aligned {pointer, length, key < 256} record of .rdata and
        .data whose XOR-decoded bytes are printable: the host table and the build-ID string."""
        records = []
        for _, section in self.data_sections:
            for offset in range(0, len(section) - XOR_RECORD.size + 1, 8):
                pointer, length, key = XOR_RECORD.unpack_from(section, offset)
                rva = pointer - self.image_base
                if key > 0xFF or length not in XOR_RECORD_LENGTHS:
                    continue
                if not 0 < rva < self.pe.OPTIONAL_HEADER.SizeOfImage - length:
                    continue
                try:
                    plaintext = bytes(byte ^ key for byte in self.pe.get_data(rva, length))
                except pefile.PEFormatError:
                    continue
                if len(plaintext) == length and all(0x20 <= byte < 0x7F for byte in plaintext):
                    records.append((plaintext.decode("ascii"), key))
        return records

    def find_message_xor_key(self, build_id: str) -> Optional[int]:
        """The envelope copies the 16 binary bytes of the build UUID (`lea` of their address),
        then XORs the optional-field length byte: `xor <byte register>, key`."""
        uuid_bytes = bytes.fromhex(build_id.replace("-", ""))
        addresses = [start + data.find(uuid_bytes) for start, data in self.data_sections
                     if uuid_bytes in data]
        if not addresses:
            return None
        for index in range(len(self.code)):
            if self.rip_target(index) != addresses[0]:
                continue
            for following in range(index + 1, index + 1 + TRAILER_WINDOW):
                match = BYTE_REGISTER_XOR.match(self.text(following))
                if match:
                    return int(match.group(1), 16)
        return None

    def host_table_entry(self, host: str, strings: List[str]) -> dict:
        """MACO http entry of one host-table record; fields whose shape is absent are left out."""
        port, agent = self.find_port(), self.find_user_agent()
        scheme = "https" if self.uses_https() else "http"
        entry = {"uri": f"{scheme}://{host}", "hostname": host, "protocol": scheme}
        if port:
            entry["uri"] += f":{port}"
            entry["port"] = port
        if REQUEST_VERB in strings and REQUEST_PATH in strings:
            entry["uri"] += REQUEST_PATH
            entry["path"] = REQUEST_PATH
            entry["method"] = REQUEST_VERB
        if agent:
            entry["user_agent"] = agent
        entry["usage"] = "c2"
        return entry

    def build_second_generation_config(self, alphabet, strings, hosts, build_id) -> dict:
        """The MACO dict: one c2 entry per host-table record in table order, the codecs, the
        build ID; `other` holds only what has no model field."""
        config = {"family": FAMILY, "http": [], "other": {"url_roles": {}}}
        for number, (host, _) in enumerate(hosts, start=1):
            config["http"].append(self.host_table_entry(host, strings))
            config["other"]["url_roles"][host] = ROLE_HOST_TABLE.format(number)
        config["encryption"] = [
            {"algorithm": "rotated base64 (alphabet index minus a 6-bit key), LZ77 word stream",
             "usage": "config"},
            {"algorithm": "single-byte XOR, one key per host-table record",
             "constants": [hex(key) for _, key in hosts], "usage": "config"},
        ]
        message_key = self.find_message_xor_key(build_id)
        if message_key is not None:
            config["encryption"].append({
                "algorithm": "single-byte XOR then LZNT1; envelope = u32 plaintext length, build "
                "UUID, optional-field length XOR key, optional field, compressed body",
                "key": hex(message_key), "usage": "communication"})
        config["identifier"] = [build_id]
        config["decoded_strings"] = strings
        config["other"]["string_alphabet"] = alphabet.decode("ascii")
        timeouts = self.find_timeouts()
        if timeouts:
            config["other"]["winhttp_timeouts_ms"] = timeouts
        return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return WardenStealer(data).extract() if len(data) <= MAX_FILE_BYTES else None
    except pefile.PEFormatError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("file", type=Path, help="file to read as data")
    arguments = parser.parse_args()
    if not arguments.file.is_file():
        parser.error(f"not a readable file: {arguments.file}")
    config = extract(arguments.file.read_bytes())
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
