#!/usr/bin/env python3
"""Build a SYNTHETIC WardenStealer-shaped PE (no sample bytes, never run).

Default: first string codec generation. A PE32+ AMD64 file. .text holds the codec code shapes
(alphabet seed load, keystream init with the key mask, mixer loop: yara anchors A1 and A2), 21
cell hot-path stubs (anchor A5), two cell sites (movabs key, lea to the ciphertext, stored
length) and the call shapes of WinHttpConnect,
WinHttpOpenRequest, WinHttpOpen, WinHttpSetTimeouts and CreateDesktopA. .rdata holds the two
ciphertexts and the plaintext User-Agent. The fixture encodes the cells with its own copy of the
codec (raw bit stream), with a seed and key mask that differ from the real builds.
Expected: c2 host `c2.example.test` (https, port 8443, User-Agent `fixture-agent`), decoded
strings `c2.example.test` and `cookies.sqlite` (not a host), seed 0x123456789abcdef, key mask
0x1122334455667788, timeouts 1000/2000/3000/4000 ms, hidden desktop `fixturedsk`.

--second-generation: a PE32+ with the second codec generation. .rdata holds a rotated alphabet
(the standard one rotated by 17), three rotated-base64 LZ77 cells (`POST`, `/`, `cookies.sqlite`),
two XOR host-table records and a build-ID record with their ciphertexts, and the 16 binary bytes
of the build UUID. .text holds the envelope UUID copy then `xor dl, 0x5a`, the WinHTTP call shapes
and the two decoder-loop byte shapes of the yara_rule (reverse table, LZ word decode).
Expected: c2 `https://c2-one.example.test:8443/` and `https://c2-two.example.test:8443/` (POST,
User-Agent `fixture-agent-2`), host XOR keys 0x41 and 0x77, message key 0x5a, identifier
`00112233-4455-6677-8899-aabbccddeeff`, timeouts 1000/2000/3000/4000 ms, the three strings.

Usage: python -I make_fixture.py OUT_FILE [--second-generation] [--negative | --foreign]
  --negative: no A5 stubs, or no decoder-loop shapes with --second-generation (yara_rule
    silent; the CLI still extracts).
  --foreign: no codec shapes (the CLI answers "not this family", exit 10).
Exit codes: 0 written, 2 usage.
"""

import base64
import struct
import sys

IMAGE_BASE = 0x180000000
TEXT_RVA, RDATA_RVA = 0x1000, 0x2000
SEED, KEY_MASK = 0x0123456789ABCDEF, 0x1122334455667788
SEED_XOR, ADDER = 0xE7037ED1A0B428DB, 0x2F10D62DED48150D
ZERO_STATE, MULTIPLIER = 0x8AEB665807A636B9, 0xDCCA84C84EBCB4B5
CELLS = ((b"c2.example.test", 0x5555AAAA12345678), (b"cookies.sqlite", 0x0F0E0D0C0B0A0908))
USER_AGENT = b"fixture-agent"
DESKTOP = b"fixturedsk"
MASK64 = (1 << 64) - 1
STANDARD_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ROTATED_ALPHABET = STANDARD_ALPHABET[17:] + STANDARD_ALPHABET[:17]
LZ_CELLS = ((b"POST", 0x24), (b"/", 0x08), (b"cookies.sqlite", 0x13))
HOST_RECORDS = ((b"c2-one.example.test", 0x41), (b"c2-two.example.test", 0x77))
BUILD_ID = b"00112233-4455-6677-8899-aabbccddeeff"
BUILD_ID_KEY = 0x5C
MESSAGE_KEY = 0x5A
USER_AGENT_2 = b"fixture-agent-2"
# Byte shapes of the two decoder loops the yara_rule keys on, wildcard bytes set to zero.
REVERSE_TABLE_LOOP = bytes.fromhex("28 00 00 89 00 34 3f 00 80 00 3f 00 30 00 00 88")
LZ_WORD_DECODE = bytes.fromhex(
    "0f b6 00 00 01 00 c1 00 08 00 09 00 00 0f b7 00"
    "83 00 1f 00 83 00 02 00 83 00 fc 00 c1 00 05 00 f7"
)


def q(value: int) -> bytes:
    return struct.pack("<Q", value & MASK64)


def shuffled_alphabet() -> bytes:
    letters = list(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    state = SEED ^ SEED_XOR
    for size in range(len(letters), 1, -1):
        state = (state + 0x9E3779B97F4A7C15) & MASK64
        mixed = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        mixed = ((mixed ^ (mixed >> 27)) * 0x94D049BB133111EB) & MASK64
        index = (mixed ^ (mixed >> 31)) % size
        letters[size - 1], letters[index] = letters[index], letters[size - 1]
    return bytes(letters)


def rotate(value: int) -> int:
    return ((value << 25) | (value >> 39)) & MASK64


def encode_cell(text: bytes, key: int) -> bytes:
    """Raw bit stream (flag 0, n = 2: 8-bit length), keystream, shuffled base64 (no filler)."""
    bits = "0" + "10" + format(len(text), "08b") + "".join(format(byte, "08b") for byte in text)
    bits += "0" * (-len(bits) % 8)
    stream = bytearray(int(bits, 2).to_bytes(len(bits) // 8, "big"))
    state = (rotate(key ^ KEY_MASK) + ADDER) & MASK64 if key != KEY_MASK else ZERO_STATE
    for index in range(len(stream)):
        if index % 8 == 0:
            state = (rotate(state) + ADDER) & MASK64
            word = ((state ^ (state >> 24)) * MULTIPLIER) & MASK64
            word ^= word >> 32
        stream[index] ^= (word >> (56 - 8 * (index % 8))) & 0xFF
    standard = base64.b64encode(bytes(stream)).rstrip(b"=")
    return standard.translate(bytes.maketrans(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", shuffled_alphabet()))


def rip(code: bytearray, opcode: bytes, target_rva: int) -> None:
    """Append a rip-relative instruction (opcode bytes then disp32) pointing to target_rva."""
    end_rva = TEXT_RVA + len(code) + len(opcode) + 4
    code += opcode + struct.pack("<i", target_rva - end_rva)


def build(with_hot_path: bool = True, with_codec: bool = True) -> bytes:
    rdata = bytearray(b"\0" * 0x10)
    cell_rvas = []
    for text, key in CELLS:
        cell_rvas.append((RDATA_RVA + len(rdata), len(encode_cell(text, key)), key))
        rdata += encode_cell(text, key) + b"\0" * 8
    agent_rva = RDATA_RVA + len(rdata)
    rdata += USER_AGENT + b"\0" * 8
    code = bytearray()
    if with_codec:
        code += b"\x48\xb8" + q(SEED) + bytes.fromhex("488d942460010000 488902")
        code += b"\x49\xba" + q(SEED_XOR) + bytes.fromhex("4c3312")
        code += b"\x48\xba" + q(KEY_MASK) + bytes.fromhex("488bcf 4833ca 48c1c119")
        code += b"\x48\xb8" + q(ADDER) + bytes.fromhex("4803c8 4831d7")
        code += b"\x48\xba" + q(ZERO_STATE)
        code += bytes.fromhex("480f45d1 4531c9 4531db") + b"\x49\xba" + q(MULTIPLIER)
        code += bytes.fromhex("4c89d9 4883e107751f 48c1c219 4801c2 4c8bc2 49c1e818 4c33c2")
        code += bytes.fromhex("4d0fafc2 c3")
    for _ in range(21 if with_hot_path else 0):
        code += bytes.fromhex("8b0500000000 85c0 0f8500000000 488b1500000000 4c8b0500000000 c3")
    for cell_rva, length_chars, key in cell_rvas:
        code += b"\x48\xb8" + q(key) + bytes.fromhex("4889442458")
        rip(code, b"\x48\x8d\x05", cell_rva)  # lea rax, [rip + ciphertext]
        code += bytes.fromhex("48c7442440") + struct.pack("<I", length_chars)
    code += bytes.fromhex("6641b8fb20 4531c9 ffd7")  # WinHttpConnect, port 8443
    code += bytes.fromhex("c744243000008000 4531c9 ffd7")  # WinHttpOpenRequest, secure flag
    code += bytes.fromhex("41b8") + struct.pack("<I", len(USER_AGENT)) + bytes.fromhex("4889d9")
    rip(code, b"\x48\x8d\x15", agent_rva)  # lea rdx, [rip + agent]
    code += bytes.fromhex("e800000000 c744242000000000 31d2 4531c0 4c89f1 4531c9 ffd6")
    code += bytes.fromhex("c7442420a00f0000 41b8d0070000 41b9b80b0000 bae8030000 4889f1 ffd7")
    code += b"\x48\xb9" + DESKTOP[:8] + bytes.fromhex("48890c10 66c7441008") + DESKTOP[8:]
    code += bytes.fromhex("4883c20a c744242000000010 31d2 ffd6 cc")
    return pe_file(bytes(code), bytes(rdata))


def encode_lz_cell(text: bytes, key: int) -> bytes:
    """Literal-only LZ77 stream (u32 length, flag 0xFF per 8 bytes), rotated base64 with '='."""
    stream = bytearray(struct.pack("<I", len(text)))
    for start in range(0, len(text), 8):
        stream += b"\xff" + text[start : start + 8]
    standard = base64.b64encode(bytes(stream))
    rotated = bytes(ROTATED_ALPHABET[(i + key) % 64] for i in range(64))
    return standard.translate(bytes.maketrans(STANDARD_ALPHABET, rotated))


def build_second_generation(with_codec_loops: bool = True) -> bytes:
    rdata = bytearray(b"\0" * 0x10) + ROTATED_ALPHABET + b"\0" * 8
    for text, key in LZ_CELLS:
        rdata += encode_lz_cell(text, key) + b"\0" * 4
    records = []
    for text, key in (*HOST_RECORDS, (BUILD_ID, BUILD_ID_KEY)):
        records.append((IMAGE_BASE + RDATA_RVA + len(rdata), len(text), key))
        rdata += bytes(byte ^ key for byte in text) + b"\0" * 3
    rdata += b"\0" * (-len(rdata) % 8)
    for record in records:
        rdata += struct.pack("<QQQ", *record)
    uuid_rva = RDATA_RVA + len(rdata)
    rdata += bytes.fromhex(BUILD_ID.decode().replace("-", "")) + b"\0" * 8
    agent_rva = RDATA_RVA + len(rdata)
    rdata += USER_AGENT_2 + b"\0" * 8
    code = bytearray()
    rip(code, b"\x48\x8d\x15", uuid_rva)  # lea rdx, [rip + build UUID]
    rip(code, b"\x4c\x8d\x05", uuid_rva + 16)  # lea r8, [rip + end of build UUID]
    code += bytes.fromhex("4889f9 41ffd1 4489fa 80f2") + bytes([MESSAGE_KEY])
    code += bytes.fromhex("6641b8fb20 4531c9 ffd7")  # WinHttpConnect, port 8443
    code += bytes.fromhex("c744243000008000 4531c9 ffd7")  # WinHttpOpenRequest, secure flag
    rip(code, b"\x48\x8d\x15", agent_rva)  # lea rdx, [rip + agent], length loaded after it
    code += bytes.fromhex("41b8") + struct.pack("<I", len(USER_AGENT_2)) + bytes.fromhex("41ffd3")
    code += bytes.fromhex("4d8b7e10 836424200031db 4c89f9 31d2 4531c0 4531c9 ffd6")
    code += bytes.fromhex("c7442420a00f0000 41b8d0070000 41b9b80b0000 bae8030000 4889f1 ffd7 cc")
    if with_codec_loops:
        code += REVERSE_TABLE_LOOP + b"\xcc" * 4 + LZ_WORD_DECODE + b"\xcc"
    return pe_file(bytes(code), bytes(rdata))


def pe_file(text: bytes, rdata: bytes) -> bytes:
    text += b"\xcc" * (-len(text) % 0x200)
    rdata += b"\0" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
    struct.pack_into("<H", headers, 0x98, 0x20B)  # PE32+ optional header magic
    struct.pack_into("<Q", headers, 0x98 + 0x18, IMAGE_BASE)
    struct.pack_into("<I", headers, 0x98 + 0x38, RDATA_RVA + 0x2000)  # SizeOfImage
    table = 0x80 + 24 + 0xF0
    struct.pack_into("<8sIIIIIIHHI", headers, table, b".text", len(text), TEXT_RVA, len(text),
                     0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40, b".rdata", len(rdata), RDATA_RVA,
                     len(rdata), 0x400 + len(text), 0, 0, 0, 0, 0x40000040)
    return bytes(headers) + text + rdata


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    options = argv[2:]
    if "--second-generation" in options and "--foreign" not in options:
        data = build_second_generation(with_codec_loops="--negative" not in options)
    else:
        with_hot_path = "--negative" not in options
        data = build(with_hot_path=with_hot_path, with_codec="--foreign" not in options)
    with open(argv[1], "wb") as handle:
        handle.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
