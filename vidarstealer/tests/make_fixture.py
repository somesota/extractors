#!/usr/bin/env python3
"""Build a SYNTHETIC VidarStealer-shaped PE64 for the extractor (no sample bytes, never run).

The core finds the marker and ENC seed by ROLE (call groups): the marker is the shortest bare
token in the group of the function that calls the build-id getter (the config parser); the seed
is the one word in the group that also holds "SHA256" and a ".dll" name (the key derivation); a
URL read only by another routine is a stealer target. So the fixture builds those call groups.

Layout: PE32+ AMD64, ImageBase 0x360000000, larger than 500 KB (``yara_rule``), S-box head
``81 6a af 91`` at RVA 0x118430, one ``.pdata`` RUNTIME_FUNCTION per function, and:
  * byte-VM getters (opcode 0xF2 only, so the text is chosen here): dead-drop URL, 32-hex build
    id, version, Mozilla user agent, marker, a second URL, a target URL and key, ENC seed,
    ``SHA256``, ``bcrypt.dll``, 64-hex AES log key; each ends with a call to the copy function;
  * a config-parser caller, a collector caller and an ENC key-derivation caller.
From the core's build table: the S-box head, the VM and copy function RVAs, the low byte of K.

Usage: python -I make_fixture.py OUT_FILE [--plain]   (--plain: plaintext-strings fixture)
Exit codes: 0 written, 2 usage.
"""

import struct
import sys

IMAGE_BASE = 0x360000000
VM_FUNCTION_VA = 0x3600337CC
COPY_FUNCTION_VA = 0x360033F70  # the getter hands its string to this function; the decoder reads it there
STRING_KEY_LOW_BYTE = 0xF3  # low byte of the extractor's STRING_KEY_K (initial accumulator)
SBOX_RVA = 0x118430
SBOX_HEAD = bytes.fromhex("816aaf91")
OPCODE_EMIT = 0xF2

# (name, decoded text). The decoded text is what the extractor classifies by shape.
GETTERS = [
    ("url", "https://www.pinterest.com/synthetic_profile"),  # an allowlisted host: the dead drop (never fetched)
    ("build_id", "00112233445566778899aabbccddeeff"),
    ("version", "9.9"),
    ("user_agent", "Mozilla/5.0 (Windows NT 10.0; synthetic fixture)"),
    ("marker", "mk01"),
    ("other_url", "https://t.me/synthetic_channel"),  # a second URL, called by neither anchor: must be listed, not resolved
    ("target_url", "https://synthetic-target.example.test"),  # read only by a collector routine: a stealer target
    ("target_key", "synthetic_token_key"),
    ("seed", "SynthSeedWord"),
    ("sha256", "SHA256"),
    ("dll", "bcrypt.dll"),
    ("aes", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
]
# Plaintext path (an older build keeps the config readable): NUL-separated strings, one ASCII and one UTF-16LE.
PLAIN_STRINGS = [
    "version beside the id:",
    "9.1",
    "ffeeddccbbaa99887766554433221100",
    "https://www.pinterest.com/synthetic_profile",
    "https://t.me/synthetic_channel",
    "Mozilla/5.0 (Windows NT 10.0; plain fixture)",
]
PLAIN_BLOB = b"\x00".join(text.encode("ascii") for text in PLAIN_STRINGS[:-1]) + b"\x00"
PLAIN_BLOB += b"\x00" + PLAIN_STRINGS[-1].encode("utf-16-le") + b"\x00\x00"
CONFIG_PARSER_CALLS = ["url", "build_id", "version", "user_agent", "marker"]
COLLECTOR_CALLS = ["target_url", "target_key"]
ENC_DERIVATION_CALLS = ["seed", "sha256", "dll"]

TEXT_RVA, TEXT_RAW, TEXT_SIZE = 0x1000, 0x400, 0x80000
RDATA_RVA, RDATA_SIZE = 0x118000, 0x1000
PDATA_RVA, PDATA_SIZE = 0x119000, 0x400
UNWIND_OFFSET_IN_RDATA = 0x800


def vm_program(text: str) -> bytes:
    """Opcode 0xF2 per output byte: emitted = acc ^ operand, then acc = operand."""
    accumulator = STRING_KEY_LOW_BYTE
    program = bytearray()
    for byte in text.encode("ascii"):
        operand = accumulator ^ byte
        program += bytes([OPCODE_EMIT, operand])
        accumulator = operand
    return bytes(program)


def getter_body(text: str, start_rva: int) -> bytes:
    """One byte-VM getter function body (stack program + call to the VM function)."""
    program = vm_program(text)
    code = bytearray()
    for index, value in enumerate(program):
        code += b"\xb8\x01\x00\x00\x00"  # mov eax, 1
        code += b"\x48\x69\xc0" + struct.pack("<I", index)  # imul rax, rax, index (rax = index)
        code += b"\xc6\x44\x04\x40" + bytes([value])  # mov byte ptr [rsp + rax + 0x40], value
    code += b"\x41\xb9" + struct.pack("<I", len(text))  # mov r9d, output length
    code += b"\xba" + struct.pack("<I", len(program))  # mov edx, program length
    code += b"\x48\x8d\x4c\x24\x40"  # lea rcx, [rsp + 0x40]
    call_end = IMAGE_BASE + start_rva + len(code) + 5
    code += b"\xe8" + struct.pack("<i", VM_FUNCTION_VA - call_end)  # call VM_FUNCTION_VA
    copy_end = IMAGE_BASE + start_rva + len(code) + 5
    code += b"\xe8" + struct.pack("<i", COPY_FUNCTION_VA - copy_end)  # call the copy function
    return bytes(code + b"\xc3")


def caller_body(target_vas, start_rva: int) -> bytes:
    """A function that calls each target getter in turn (the config parser / ENC key derivation anchor)."""
    code = bytearray()
    for target_va in target_vas:
        call_end = IMAGE_BASE + start_rva + len(code) + 5
        code += b"\xe8" + struct.pack("<i", target_va - call_end)  # call target_va
    return bytes(code + b"\xc3")


def build(plain: bool = False) -> bytes:
    """The VM fixture, or with plain=True the plaintext fixture (same PE, strings in .rdata, no S-box, no getters)."""
    text = bytearray()
    runtime_functions = bytearray()
    getter_va = {}

    def place(body: bytes, start_rva: int) -> None:
        nonlocal text, runtime_functions
        text += body + b"\xcc" * (-len(body) % 16)
        runtime_functions += struct.pack("<III", start_rva, start_rva + len(body), RDATA_RVA + UNWIND_OFFSET_IN_RDATA)

    for name, value in ([] if plain else GETTERS):
        start = TEXT_RVA + len(text)
        getter_va[name] = IMAGE_BASE + start
        place(getter_body(value, start), start)

    for calls in ([] if plain else (CONFIG_PARSER_CALLS, COLLECTOR_CALLS, ENC_DERIVATION_CALLS)):
        start = TEXT_RVA + len(text)
        place(caller_body([getter_va[name] for name in calls], start), start)

    text = bytes(text).ljust(TEXT_SIZE, b"\xcc")
    rdata = bytearray(RDATA_SIZE)
    if plain:
        rdata[0x100 : 0x100 + len(PLAIN_BLOB)] = PLAIN_BLOB
    else:
        rdata[SBOX_RVA - RDATA_RVA : SBOX_RVA - RDATA_RVA + 4] = SBOX_HEAD
    rdata[UNWIND_OFFSET_IN_RDATA : UNWIND_OFFSET_IN_RDATA + 4] = b"\x01\x00\x00\x00"  # UNWIND_INFO v1, no codes
    pdata = bytes(runtime_functions).ljust(PDATA_SIZE, b"\x00")
    return headers(len(runtime_functions)) + text + bytes(rdata) + pdata


def headers(pdata_bytes: int) -> bytes:
    """DOS header, PE signature, AMD64 file header, PE32+ optional header and three section headers, in 0x400 bytes."""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 3, 0, 0, 0, 0xF0, 0x22)
    optional = 0x98
    struct.pack_into("<HBBIIIII", data, optional, 0x20B, 14, 0, TEXT_SIZE, RDATA_SIZE + PDATA_SIZE, 0, TEXT_RVA, TEXT_RVA)
    struct.pack_into("<QII", data, optional + 24, IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", data, optional + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", data, optional + 52, 0, PDATA_RVA + 0x1000, 0x400, 0)
    struct.pack_into("<HH", data, optional + 68, 3, 0x8160)
    struct.pack_into("<QQQQII", data, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", data, optional + 112 + 3 * 8, PDATA_RVA, pdata_bytes)  # data directory 3: exception
    table = optional + 0xF0
    rdata_raw = TEXT_RAW + TEXT_SIZE
    for index, (name, rva, size, raw, flags) in enumerate((
        (b".text", TEXT_RVA, TEXT_SIZE, TEXT_RAW, 0x60000020),
        (b".rdata", RDATA_RVA, RDATA_SIZE, rdata_raw, 0x40000040),
        (b".pdata", PDATA_RVA, PDATA_SIZE, rdata_raw + RDATA_SIZE, 0x40000040),
    )):
        struct.pack_into("<8sIIIIIIHHI", data, table + index * 40, name, size, rva, size, raw, 0, 0, 0, 0, flags)
    return bytes(data)


def main(argv: list) -> int:
    if len(argv) not in (2, 3) or argv[1].startswith("-") or (len(argv) == 3 and argv[2] != "--plain"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "wb") as handle:
        handle.write(build(plain=len(argv) == 3))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
