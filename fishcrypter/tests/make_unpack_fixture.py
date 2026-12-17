#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the FishCrypter unpacker: tiny .NET-shaped PE files, no sample bytes, never run.

Usage: python3 -I make_unpack_fixture.py OUT_DIR
Writes three files and exits 0 (2 on usage error):
- OUT_DIR/positive.bin: two decoder calls, one per IL form of the known stubs, each with its own
  encrypted blob; unpacks to the two payloads of EXPECTED_CHILDREN (exit 0);
- OUT_DIR/not_packed.bin: a PE without a CLR header: not applicable, nothing written (exit 11);
- OUT_DIR/damaged.bin: the decoder call with a wrong password: no PE decrypted, failed (exit 13).

The heap carries the two toolkit type names the yara_rule keys on (positive and damaged). The blobs are
encrypted here with the forward direction of the core's own cipher (encrypt_block below, test-only), so
the fixture proves the guards, statuses and the round trip, not the constants of a real build. The PE has
a #US-only metadata root: no ManifestResource table, so no resource child (the real builds cover that).
"""

import hashlib
import struct
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import fishcrypter_unpacker as core  # noqa: E402  (the unpacker core, not sample code)

PASSWORD = "fixture-password-0123"
PAYLOADS = (
    b"MZ" + b"synthetic harmless payload one for the fishcrypter fixture " * 20,
    b"MZ" + b"synthetic harmless payload two for the fishcrypter fixture " * 30,
)
TOOLKIT_TYPE_NAMES = ["IBar2Double.ADXPlot", "R4.Hollow"]
SALT = bytes(range(16))
IV = bytes(range(100, 132))
SECTION_RVA = 0x1000
SECTION_RAW_OFFSET = 0x200
COR_HEADER_BYTES = 72
EXPECTED_CHILDREN = sorted(hashlib.sha256(payload).hexdigest() for payload in PAYLOADS)


# ---- test-only encryption: the inverse of core.decode_blob ------------------------------------
def encode_base91(data: bytes) -> str:
    """Standard basE91 encoder (the reverse of core.decode_base91)."""
    alphabet = core.BASE91_ALPHABET
    output = []
    bit_buffer = 0
    bit_count = 0
    for byte in data:
        bit_buffer |= byte << bit_count
        bit_count += 8
        if bit_count <= 13:
            continue
        value = bit_buffer & 8191
        width = 13 if value > 88 else 14
        value = bit_buffer & ((1 << width) - 1)
        bit_buffer >>= width
        bit_count -= width
        output.append(alphabet[value % 91] + alphabet[value // 91])
    if bit_count:
        output.append(alphabet[bit_buffer % 91])
        if bit_count > 7 or bit_buffer > 90:
            output.append(alphabet[bit_buffer // 91])
    return "".join(output)


def encrypt_block(block: bytes, subkeys: list) -> bytes:
    """Threefish-256 forward direction (72 rounds), the inverse of core.decrypt_block."""
    state = list(struct.unpack("<4Q", block))
    for round_index in range(core.THREEFISH_ROUNDS):
        if round_index % 4 == 0:
            subkey = subkeys[round_index // 4]
            state = [(state[word] + subkey[word]) & core.WORD_MASK for word in range(4)]
        for pair in range(2):
            rotation = core.THREEFISH_ROTATIONS[(round_index % 8) * 2 + pair]
            first = (state[2 * pair] + state[2 * pair + 1]) & core.WORD_MASK
            state[2 * pair + 1] = core.rotate_left(state[2 * pair + 1], rotation) ^ first
            state[2 * pair] = first
        state = [state[position] for position in core.THREEFISH_PERMUTATION]
    last = subkeys[core.THREEFISH_ROUNDS // 4]
    state = [(state[word] + last[word]) & core.WORD_MASK for word in range(4)]
    return struct.pack("<4Q", *state)


def encrypt_blob(plain: bytes, password: str) -> str:
    """basE91 text that ``core.decode_blob(text, password)`` turns back into ``plain``."""
    pad_length = core.BLOCK_BYTES - len(plain) % core.BLOCK_BYTES
    padded = plain + bytes([pad_length]) * pad_length
    subkeys = core.build_subkeys(core.derive_threefish_key(password, SALT))
    previous = IV
    ciphertext = b""
    for offset in range(0, len(padded), core.BLOCK_BYTES):
        block = padded[offset : offset + core.BLOCK_BYTES]
        previous = encrypt_block(bytes(left ^ right for left, right in zip(block, previous)), subkeys)
        ciphertext += previous
    return encode_base91(SALT + IV + ciphertext)


# ---- a tiny .NET-shaped PE32 -------------------------------------------------------------------
def user_string_entry(text: str) -> bytes:
    """One #US entry: compressed length, UTF-16LE text, flag byte (ECMA-335 II.24.2.4)."""
    body = text.encode("utf-16-le") + b"\x00"
    if len(body) < 0x80:
        return bytes([len(body)]) + body
    if len(body) < 0x4000:
        return struct.pack(">H", 0x8000 | len(body)) + body
    return struct.pack(">I", 0xC0000000 | len(body)) + body


def build_heap(texts: list) -> tuple:
    """The #US heap (leading empty entry) and the ldstr token of each text."""
    heap, tokens = b"\x00", []
    for text in texts:
        tokens.append(0x70000000 | len(heap))
        heap += user_string_entry(text)
    return heap, tokens


def ldstr(token: int) -> bytes:
    return b"\x72" + struct.pack("<I", token)


def decoder_call(blob: int, password: int, method: int, with_ldnull: bool) -> bytes:
    """IL of one decoder call (stloc.s/ldloc.s locals are arbitrary), ending with ldc.i4.s 24."""
    middle = b"\x14\x13\x0d" if with_ldnull else b""
    tail = ldstr(password) + b"\x13\x0e\x11\x0b" + ldstr(method) + b"\x1f\x18"
    return ldstr(blob) + b"\x13\x0c" + middle + tail


def build_metadata_root(heap: bytes) -> bytes:
    """Metadata root (BSJB) with a single #US stream."""
    version = b"v4.0.30319\x00\x00"
    header_bytes = 16 + len(version) + 4 + 8 + 4
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
    root += struct.pack("<HH", 0, 1) + struct.pack("<II", header_bytes, len(heap)) + b"#US\x00"
    return root + heap


def build_stub(password: str) -> bytes:
    """COR20 header, the IL of both call forms, the metadata root, wrapped in a PE32."""
    blobs = [encrypt_blob(payload, PASSWORD) for payload in PAYLOADS]
    heap, tokens = build_heap([*blobs, password, "Benchmark", *TOOLKIT_TYPE_NAMES])
    il = decoder_call(tokens[0], tokens[2], tokens[3], True)
    il += decoder_call(tokens[1], tokens[2], tokens[3], False)
    metadata = build_metadata_root(heap)
    metadata_rva = SECTION_RVA + COR_HEADER_BYTES + len(il)
    cor_header = struct.pack("<IHHII", COR_HEADER_BYTES, 2, 5, metadata_rva, len(metadata))
    return build_pe32(cor_header.ljust(COR_HEADER_BYTES, b"\x00") + il + metadata, with_clr=True)


def build_pe32(section: bytes, with_clr: bool) -> bytes:
    """DOS header, PE signature, COFF, PE32 optional header (CLR directory if asked), one section."""
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    optional = bytearray(0xE0)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 92, 16)  # NumberOfRvaAndSizes
    if with_clr:
        struct.pack_into("<II", optional, 96 + 14 * 8, SECTION_RVA, COR_HEADER_BYTES)
    section_header = b".text\x00\x00\x00" + struct.pack(
        "<IIIIIIHHI", len(section), SECTION_RVA, len(section), SECTION_RAW_OFFSET,
        0, 0, 0, 0, 0x60000020,
    )
    headers = dos + b"PE\x00\x00" + coff + bytes(optional) + section_header
    return headers.ljust(SECTION_RAW_OFFSET, b"\x00") + section


def build_positive() -> bytes:
    return build_stub(PASSWORD)


def build_not_packed() -> bytes:
    return build_pe32(b"\xc3" + b"plain native section, no CLR header " * 40, with_clr=False)


def build_damaged() -> bytes:
    return build_stub("a-wrong-password-0000")


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, builder in (("positive", build_positive), ("not_packed", build_not_packed), ("damaged", build_damaged)):
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
