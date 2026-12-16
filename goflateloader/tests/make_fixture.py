#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the GoFlateLoader extractor. Harmless generated data, never run.

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Exit codes: 0 written, 2 usage.

A fixture is a PE file with the shapes the extractor reads: the copy and call of the decoder, a function table, string
constants sorted by length, API records, build data and a test certificate. Its functions do no work, and the "payload" is
an empty PE file made here.

    v0, v1, v2a, v2b, v2c, v2d, v2e    one loader per known variant, x64, signed; a key byte of 1 is an `inc` or `dec`
    v0_number            v0 whose stack holds the key itself, with 512 letters that its decoder cuts
    v0_no_names          v0 with hashes in place of all the names, and an instruction before the key is used
    v0_key_before_call   v0 in the Factory-v3 form: the key itself on the stack, loaded last before the call, words after
                         the payload
    v0_key_before_call_without_divisions   negative for that form: the called function does not divide by 53 and 97
    v1_rip_length        v1 whose junk code holds `[rip + length + 1]` after the copy
    v1_number_length     v1 whose junk code holds the number length + 1 after the copy
    v0_x86               v0 in x86: copy to the heap, the key itself in the code, a decoder that cuts 512 bytes
    x86_not_read         the same loader with the passes of V1, which V1 does not read in this code
    x86_without_habits   negative: x86_not_read without the mapping code
    v2c_zero_byte        v2c with a zero byte in the key: the third pass subtracts nothing but the index
    v2c_multipliers      v2c with another multiplier in the third pass: a new decoder
    v2d_whole_copy       v2d whose copy to the heap has no head
    v2d_late_destination v2d whose copy loads its destination after the first bytes
    v2d_second_pe        v2d with another PE, not encoded, copied to the heap
    v2d_from_stack       v2d whose copy goes to the stack
    v2e_generators       v2e with other numbers in both generators: a new decoder
    v2e_unrelated_seeds  v2e whose first seed does not come from the key: a new decoder
    v2e_unreadable       v2e with the mapping code, and a first generator of another kind
    new_passes           a sequence of passes that no known variant has
    chained              a decoder where each byte depends on the one before, with the mapping code
    nine_fields          decoder_not_read whose header record has a ninth field
    decoder_not_read     v2d with the code that maps a PE file, without the loops of the decoder
    x86_bare             x86, unsigned, without function table or build data: only the payload can be read
    changed_constants    v2b with other divisors in the decoder, and the mapping code
    plain_pe             negative: an ordinary PE
    go_without_decoder   negative: v1 without the decoder and its call
    go_without_names     negative: v0_no_names without the steps of the decoder
    v2c_copy_only        negative: v2c with the copy to the heap, without the loops of the decoder
    two_habits           negative: decoder_not_read without one of the three habits of the mapping code
    loops_without_pe     negative: v2d whose data is not a PE file
    shuffle_without_pe   negative: v2e whose data is not a PE file
    truncated            negative: v1 cut before the payload
    v2f, v2g...          described in make_digit_fixture.py
"""

import datetime
import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.oid import NameOID

IMAGE_BASE = 0x400000
CODE_RVA = 0x1000
DATA_RVA = 0x10000
FUNCTION_BYTES = 0x600  # every function has a slot of this size
KEY = 0x12345
ZERO_BYTE_KEY = 0x10045
SERIAL = 0x0ABCDE  # its first digit is a zero, and it is shorter than the usual 16 bytes
JUNK = ["junk one", "junk two"]
DECOY = ["decoy report", "decoy total %d"]
FILLER = [f"{'filler':{6 + size}}{size:02}" for size in range(60)]  # the rest of the program's string constants
V2_APIS = ["ActivateActCtx", "CreateActCtxW", "NtQueryInformationThread", "RtlAddFunctionTable"]
APIS = [*V2_APIS, "AddVectoredExceptionHandler", "Sleep", "VirtualAlloc"]
FUNCTIONS = [
    "runtime.printstring", "runtime.strings", "syscall.(*LazyProc).Call", "syscall.Syscall", "syscall.SyscallN",
    "syscall.LoadLibrary", "syscall.GetProcAddress", "runtime.makeslice",
    "main.main", "main.decode", "main.steps", "main.report", "main.headers", "main.relocate", "main.imports",
]  # fmt: skip
X86_FUNCTIONS = [
    "main.main", "main.decode", "main.headers", "main.relocate", "main.imports",
    "syscall.Syscall", "syscall.LoadLibrary", "syscall.GetProcAddress",
]  # fmt: skip
MAPPING_FUNCTIONS = ("main.headers", "main.relocate", "main.imports")  # one habit of the mapping code in each
DEFAULT_CONSTANTS = {
    "V0": (53, 97),
    "V1": (53, 97),
    "V2a": (53, 97),
    "V2b": (53, 97),
    "V2c": (31, 13, 7),
    "V2d": (29, 17),
    "V2e": (0x41C64E6D, 0x3039, 24, 0x19660D, 0x3C6EF35F, 16),  # multiplier, increment and shift, twice
    "new": (),
    "chained": (),
}
STACK_BUFFER = 0x2BA8  # offset of the payload on the stack


@dataclass
class Recipe:
    """What a loader is made of. The constants: two divisors, or the multipliers of the adding passes."""

    variant: str
    constants: tuple = ()
    key: int = KEY
    with_decoder: bool = True
    copy: str = "head first"  # or "late destination", "whole", "stack"
    mapping: tuple = ()  # functions of MAPPING_FUNCTIONS that hold their code
    second_pe: bool = False
    payload: bytes = b""
    stream_seed: int = 0  # V2e: the one that comes from the key, when it is 0
    squares: bool = False  # V2e: the first generator squares its state
    number_key: bool = False  # V0: the key itself on the stack, and a decoder that cuts 512 letters
    with_names: bool = True  # of the functions
    record_bytes: int = 0xB8  # of the header record
    length_decoy: str = ""  # "rip" or "number": junk code after the copy holds the length + 1 as well
    key_before_call: bool = False  # V0, Factory-v3 form: the key itself, loaded after the slice, just before the call
    decoder_divisions: bool = True  # the decoder multiplies by the reciprocals of its divisors

    def __post_init__(self) -> None:
        self.constants = self.constants or DEFAULT_CONSTANTS[self.variant]
        if self.variant == "V2e":
            self.stream_seed = self.stream_seed or (self.key * 0x9E37 + 7) % 2**32
            self.payload = (self.payload or build_plain_pe()) + b"abcdefghijklmnop"[: self.key % 16 + 1]
        self.payload = self.payload or build_payload(0x8664, self.key)

    @property
    def makes_the_copy(self) -> bool:
        return self.variant in ("V2c", "V2d", "V2e", "new", "chained")

    @property
    def shuffle_seed(self) -> int:
        return (self.key * 0x9E3779B1 + 1) % 2**32

    def encode(self) -> bytes:
        if self.variant == "V2e":
            return encode_for_v2e(self.payload, self.stream_seed, self.shuffle_seed, self.constants)
        if self.variant == "new":
            return bytes(byte ^ (3 * i & 0xFF) ^ 0x5A for i, byte in enumerate(reversed(self.payload)))
        if self.variant == "chained":
            return bytes(byte ^ before for byte, before in zip(self.payload, b"\0" + self.payload))
        encoders = {"V0": encode_for_v0, "V2c": encode_for_v2c, "V2d": encode_for_v2d}
        return encoders.get(self.variant, encode_payload)(self.payload, self.key, self.constants)


def build_pe(sections: list, machine: int = 0x8664, certificate: bytes = b"") -> bytes:
    """A PE file from (name, address, content, characteristics) sections, entry point at the first one."""
    wide = machine == 0x8664
    raw = 0x400
    headers = contents = b""
    for name, address, content, flags in sections:
        padded = content + bytes(-len(content) % 0x200)
        headers += struct.pack("<8s6I2HI", name, len(content), address, len(padded), raw, 0, 0, 0, 0, flags)
        contents += padded
        raw += len(padded)
    image_bytes = (sections[-1][1] + len(sections[-1][2]) + 0xFFF) & ~0xFFF
    optional = struct.pack("<HBB5I", 0x20B if wide else 0x10B, 14, 0, 0x200, 0, 0, sections[0][1], sections[0][1])
    optional += struct.pack("<Q", IMAGE_BASE) if wide else struct.pack("<II", 0, IMAGE_BASE)
    optional += struct.pack("<II6H4I2H", 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, image_bytes, 0x400, 0, 3, 0)
    optional += struct.pack("<4Q" if wide else "<4I", 0x100000, 0x1000, 0x100000, 0x1000) + struct.pack("<II", 0, 16)
    directories = bytearray(128)
    if certificate:
        struct.pack_into("<II", directories, 32, raw, len(certificate))
    optional += directories
    file_header = struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, len(optional), 0x22 if wide else 0x102)
    dos_header = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    return (dos_header + b"PE\0\0" + file_header + optional + headers).ljust(0x400, b"\0") + contents + certificate


def encode_payload(payload: bytes, key: int, divisors: tuple = (53, 97)) -> bytes:
    """The reverse of the five passes of the decoder, written apart from the extractor."""
    data = bytearray((((byte ^ key ^ 5 * i) & 0xFF) + (key >> 8) + 3 * i) & 0xFF for i, byte in enumerate(payload))
    for i in range(0, len(data) - 1, 2):
        data[i], data[i + 1] = data[i + 1], data[i]
    data.reverse()
    for i, byte in enumerate(data):
        if i % 2 == 0:
            data[i] = (byte + key % divisors[0] + 17 * i) & 0xFF
        else:
            data[i] = (byte ^ key % divisors[1] ^ 31 * i) & 0xFF
    return bytes(data)


def encode_for_v0(payload: bytes, key: int, divisors: tuple) -> bytes:
    """The reverse of the V0 decoder: V1 with other multiples of the index in its last two passes."""
    data = [byte ^ (key & 0xFF) ^ (i & 0xFF) for i, byte in enumerate(payload)]
    data = [(byte + (key >> 8)) & 0xFF for byte in data]
    for i in range(0, len(data) - 1, 2):
        data[i], data[i + 1] = data[i + 1], data[i]
    data.reverse()
    even, odd = key % divisors[0], key % divisors[1]
    return bytes(byte ^ odd ^ (31 * i & 0xFF) if i % 2 else (byte + even + 17 * i) & 0xFF for i, byte in enumerate(data))


def encode_for_v2c(payload: bytes, key: int, multipliers: tuple) -> bytes:
    """The reverse of the five passes of the V2c decoder, written apart from the extractor."""
    first, second, third = multipliers
    data = bytearray((byte + key + third * i) & 0xFF for i, byte in enumerate(payload))
    for i in range(0, len(data) - 1, 2):
        data[i], data[i + 1] = data[i + 1], data[i]
    data = bytearray((byte + (key >> 8) + second * i) & 0xFF for i, byte in enumerate(data))
    data.reverse()
    return bytes((byte + (key >> 16) + first * i) & 0xFF for i, byte in enumerate(data))


def rotate_left(data: bytes, bits: int) -> bytearray:
    return bytearray((byte << bits | byte >> (8 - bits)) & 0xFF for byte in data)


def v2d_rotation(key: int) -> int:
    """Any number from 1 to 7 does for a fixture."""
    return (key & 0xFF) % 7 + 1


def encode_for_v2d(payload: bytes, key: int, multipliers: tuple) -> bytes:
    """The reverse of the six passes of the V2d decoder, written apart from the extractor."""
    first, second = multipliers
    half = len(payload) // 2
    data = rotate_left(payload, 8 - v2d_rotation(key))
    data = bytearray((byte + second * i + (key >> 8)) & 0xFF for i, byte in enumerate(data))
    data[:half], data[half : 2 * half] = data[half : 2 * half], data[:half]
    data = bytearray((byte - first * i - (key >> 16)) & 0xFF for i, byte in enumerate(data))
    data.reverse()
    return bytes(rotate_left(data, v2d_rotation(key)))


def encode_for_v2e(payload: bytes, stream_seed: int, shuffle_seed: int, constants: tuple) -> bytes:
    """The reverse of the V2e decoder, written apart from the extractor."""
    multiplier, increment, shift, shuffle_multiplier, shuffle_increment, shuffle_shift = constants
    places = list(range(len(payload)))
    state = shuffle_seed
    for i in range(len(payload) - 1, 0, -1):
        state = (state * shuffle_multiplier + shuffle_increment) % 2**32
        j = (state >> shuffle_shift) % (i + 1)
        places[i], places[j] = places[j], places[i]
    encoded = bytearray()
    state = stream_seed
    for place in places:
        state = (state * multiplier + increment) % 2**32
        encoded.append((payload[place] + (state >> shift)) & 0xFF)
    return bytes(encoded)


def build_plain_pe() -> bytes:
    return build_pe([(b".text", 0x1000, b"\xc3" * 0x1000, 0x60000020)])


def build_payload(machine: int, key: int = KEY) -> bytes:
    """An empty PE file, then key // 10 letters as the builder adds them. The last bytes of the PE are zeros."""
    letters = key // 10
    return build_pe([(b".text", 0x1000, b"\xc3", 0x60000020)], machine) + (b"abcXYZ" * letters)[:letters]


def build_payload_with_fixed_letters() -> bytes:
    """512 letters whatever the key, after a PE file that makes the copy large enough to be found."""
    return build_pe([(b".text", 0x1000, b"\xc3" * 0x1000, 0x60000020)]) + (b"abcXYZ" * 512)[:512]


WORDS = "intersexconduplicated".encode() + "阳台区域".encode()  # Factory-v3: English, then Chinese words


def build_payload_with_words() -> bytes:
    """Words after a PE file large enough for its copy to be found, as in the Factory-v3 form (no letters)."""
    return build_pe([(b".text", 0x1000, b"\xc3" * 0x1000, 0x60000020)]) + WORDS


def build_payload_with_record() -> bytes:
    """The same, with the 37 bytes that many payloads have before the random letters. Their last two are letters."""
    record = b"\x01\x02\x03\x04\x20" + bytes(range(0x80, 0x9E)) + b"kF"
    without_letters = build_payload(0x8664, key=0)
    return without_letters + record + build_payload(0x8664)[len(without_letters) :]


def build_certificate() -> bytes:
    """A certificate that names itself as issuer but is signed by another key, in a PE certificate table."""
    own_key, other_key = (Ed25519PrivateKey.from_private_bytes(bytes([value]) * 32) for value in (1, 2))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fixture Publisher")])
    start = datetime.datetime(2026, 1, 1)
    builder = x509.CertificateBuilder(name, name, own_key.public_key(), SERIAL, start, start + datetime.timedelta(372))
    builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(own_key.public_key()), critical=False)
    content = pkcs7.serialize_certificates([builder.sign(other_key, None)], Encoding.DER)
    content += bytes(-len(content) % 8)
    return struct.pack("<IHH", len(content) + 8, 0x200, 2) + content


class Data:
    """The read-only data: strings sorted by length, encoded payload, API records, build data."""

    def __init__(self, encoded_payload: bytes, record_bytes: int = 0xB8) -> None:
        self.content = b""
        self.strings: dict[str, int] = {}
        for text in sorted([*JUNK, *DECOY, *FILLER, *APIS], key=len):
            self.strings[text] = self.add(text.encode(), 1)
        self.add(bytes(32), 1)
        self.apis: dict[str, int] = {}  # name: variable that points to the record
        for name in APIS:
            record = self.add(struct.pack("<QQQQ", 0, self.strings[name], len(name), 0), 16)
            self.apis[name] = self.add(struct.pack("<Q", record), 16)
        self.payload = encoded_payload
        self.payload_address = self.add(self.payload, 16)
        self.header_record = self.add(struct.pack("<Q", record_bytes), 8)  # a Go type starts with its size
        self.key_address = self.add(struct.pack("<Q", KEY), 8)  # V0 keeps a pointer to it
        self.byte_type = self.add(struct.pack("<Q", 1), 8)
        self.second_pe = build_pe([(b".text", 0x1000, b"\xc3" * 0x600, 0x60000020)])
        self.second_pe_address = self.add(self.second_pe, 16)

    def add(self, content: bytes, alignment: int) -> int:
        self.content += bytes(-len(self.content) % alignment)
        address = IMAGE_BASE + DATA_RVA + len(self.content)
        self.content += content
        return address


class Code:
    """One function: x64 instructions at a known address."""

    def __init__(self, name: str) -> None:
        self.start = function_address(name)
        self.content = b""

    def raw(self, instructions: str) -> None:
        self.content += bytes.fromhex(instructions)

    def relative(self, opcode: str, target: int) -> None:
        self.raw(opcode)
        self.content += struct.pack("<i", target - (self.start + len(self.content) + 4))

    def call(self, name: str) -> None:
        self.relative("e8", function_address(name))

    def print(self, text: str, data: Data) -> None:
        self.relative("488d05", data.strings[text])  # lea rax, [text]
        self.content += b"\xbb" + struct.pack("<I", len(text))  # mov ebx, length
        self.call("runtime.printstring")

    def call_api(self, name: str, data: Data) -> None:
        self.relative("488b05", data.apis[name])  # mov rax, [record pointer]
        self.call("syscall.(*LazyProc).Call")


def little_endian_hex(number: int) -> str:
    return struct.pack("<I", number).hex()


def function_address(name: str) -> int:
    return IMAGE_BASE + CODE_RVA + FUNCTIONS.index(name) * FUNCTION_BYTES


def call_decoder(code: Code, data: Data) -> None:
    code.raw("488dbc2408010000")  # lea rdi, [rsp + 0x108]
    code.relative("488d35", data.payload_address + 8)  # lea rsi, [payload + 8]
    code.content += b"\xb9" + struct.pack("<I", (len(data.payload) - 8) // 8)  # mov ecx, count
    code.raw("f348a5 488d842400010000")  # rep movsq; lea rax, [rsp + 0x100]
    code.content += b"\xbb" + struct.pack("<I", len(data.payload))  # mov ebx, length
    code.content += b"\x48\x89\xd9\xbf" + struct.pack("<I", KEY)  # mov rcx, rbx; mov edi, key
    code.raw("31f6")  # xor esi, esi
    code.call("main.decode")


def call_v0_decoder(code: Code, data: Data, recipe: Recipe) -> None:
    """The key is reached through a pointer, kept at rsp + 0x90, or is there itself."""
    code.raw("4881ec00100000")  # sub rsp, 0x1000
    if recipe.key_before_call:
        call_v0_decoder_with_key_last(code, data)
        return
    if recipe.number_key:
        code.raw("48c7842490000000" + little_endian_hex(KEY))  # mov qword ptr [rsp + 0x90], key
    else:
        code.relative("488d15", data.key_address)  # lea rdx, [key]
        code.raw("4889942490000000")  # mov [rsp + 0x90], rdx
    copy_to_stack(code, data)
    code.raw("488d8424" + little_endian_hex(STACK_BUFFER))  # lea rax, [payload]
    if recipe.number_key:
        code.raw("488bbc2490000000")  # mov rdi, [rsp + 0x90]
    else:
        code.raw("4c8b842490000000")  # mov r8, [rsp + 0x90]
        code.raw("" if recipe.with_names else "f20f11442440")  # movsd [rsp + 0x40], xmm0
        code.raw("498b38")  # mov rdi, [r8]
    code.raw("bb" + little_endian_hex(len(data.payload)) + "4889d9")  # mov ebx, length; mov rcx, rbx
    code.call("main.decode")


def call_v0_decoder_with_key_last(code: Code, data: Data) -> None:
    """Factory-v3: key stored before the copy; data, length and capacity loaded, then the key, then the call."""
    code.raw("48c7842490000000" + little_endian_hex(KEY))  # mov qword ptr [rsp + 0x90], key
    copy_to_stack(code, data)
    code.raw("48c7842408010000" + little_endian_hex(len(data.payload)))  # mov qword ptr [rsp + 0x108], length
    code.raw("48c7842410010000" + little_endian_hex(len(data.payload)))  # mov qword ptr [rsp + 0x110], length
    code.raw("488b842400010000")  # mov rax, qword ptr [rsp + 0x100]
    code.raw("488b9c2408010000")  # mov rbx, qword ptr [rsp + 0x108]
    code.raw("488b8c2410010000")  # mov rcx, qword ptr [rsp + 0x110]
    code.raw("488bbc2490000000")  # mov rdi, qword ptr [rsp + 0x90]
    code.call("main.decode")


def copy_rest(code: Code, source: int, length: int) -> None:
    code.relative("488d35", source)  # lea rsi, [source]
    code.content += b"\xb9" + struct.pack("<I", length // 8)  # mov ecx, count
    code.raw("f348a5")  # rep movsq


def copy_to_heap(code: Code, data: Data, form: str) -> None:
    """The first bytes from two constants, the others from the read-only data; or everything from there."""
    if form == "whole":
        code.raw("4889c7")  # mov rdi, rax
        copy_rest(code, data.payload_address, len(data.payload))
        return
    head_bytes = 8 + (len(data.payload) % 8 or 8)
    destination = f"488d78{head_bytes:02x}"  # lea rdi, [rax + head_bytes]
    code.raw(destination if form == "head first" else "")
    code.content += b"\x48\xb9" + data.payload[:8] + b"\x48\x89\x08"  # movabs rcx, constant; mov [rax], rcx
    code.content += b"\x48\xb9" + data.payload[8:16] + b"\x48\x89\x48\x08"  # the same at [rax + 8]
    code.raw(destination if form == "late destination" else "")
    copy_rest(code, data.payload_address + head_bytes, len(data.payload) - head_bytes)


def copy_to_stack(code: Code, data: Data) -> None:
    """One constant for the first bytes, the others from the read-only data."""
    head_bytes = len(data.payload) % 8 or 8
    code.content += b"\x48\xba" + data.payload[:8]  # movabs rdx, constant
    code.raw("48899424" + struct.pack("<I", STACK_BUFFER).hex())  # mov [rsp + STACK_BUFFER], rdx
    code.raw("488dbc24" + struct.pack("<I", STACK_BUFFER + head_bytes).hex())  # lea rdi, [rsp + ... + head_bytes]
    copy_rest(code, data.payload_address + head_bytes, len(data.payload) - head_bytes)


def add_loop(code: Code, body: str, bound: int) -> None:
    """A loop over the buffer at rax, with its index in rcx, while the index is below the bound."""
    code.raw("31c9")  # xor ecx, ecx
    instructions = bytes.fromhex(body) + b"\x48\x81\xf9" + struct.pack("<I", bound)  # cmp rcx, bound
    code.content += instructions + b"\x7c" + struct.pack("<b", -len(instructions) - 2)  # jl to the first instruction


def add_reversal(code: Code, length: int) -> None:
    code.content += b"\xbe" + struct.pack("<I", length - 1)  # mov esi, length - 1
    add_loop(code, SWAP_ENDS, length // 2)


SWAP_ENDS = "0fb61408 0fb63c30 40883c08 881430 48ffc1 48ffce"  # swap [rax + rcx] and [rax + rsi]; inc rcx; dec rsi


def subtract_pass(multiply: str, key_byte: int) -> str:
    """Byte minus rsi (set by `multiply` to a multiple of the index) minus the key byte, as the compiler writes it."""
    subtract_key = f"83c2{-key_byte & 0xFF:02x}" if key_byte else ""  # add edx, -key byte; nothing for a zero byte
    if key_byte == 1:
        subtract_key = "ffca"  # dec edx
    # movzx edx, [rax + rcx]; ...; sub edx, esi; add edx, -key byte; mov [rax + rcx], dl; inc rcx
    return f"0fb61408 {multiply} 29f2 {subtract_key} 881408 48ffc1"


def write_v2c_loops(code: Code, length: int, key: int, multipliers: tuple) -> None:
    """The five passes. The three products are written as the compiler does, without a multiplication."""
    first, second, third = key.to_bytes(3, "big")
    add_loop(code, subtract_pass("4889ce 48c1e605 4829ce", first), length)  # rsi = rcx * 32 - rcx
    add_reversal(code, length)
    times_13 = "488d3449 488d34b1"  # rsi = rcx + rcx * 2; rsi = rcx + rsi * 4
    other = f"486bf1{multipliers[1]:02x}"  # imul rsi, rcx, multiplier
    add_loop(code, subtract_pass(times_13 if multipliers[1] == 13 else other, second), length)
    # swap [rax + rcx] and [rax + rcx + 1]; add rcx, 2
    add_loop(code, "0fb61408 0fb67c0801 40883c08 88540801 4883c102", length - 1)
    add_loop(code, subtract_pass("488d3449 488d3471", third), length)  # rsi = rcx + rcx * 2; rsi = rcx + rsi * 2


def write_v2d_loops(code: Code, length: int, key: int, multipliers: tuple, from_stack: bool) -> None:
    """The six passes. The first byte of KEY is 1, so the first addition is an `inc`."""
    first, second, _ = key.to_bytes(3, "big")
    rotation = v2d_rotation(key)
    half = length // 2
    # movzx edx, [rax + rcx] or [rsp + rcx + STACK_BUFFER]; rol dl, bits; mov [rax + rcx], dl; inc rcx
    read_byte = "0fb6940c" + struct.pack("<I", STACK_BUFFER).hex() if from_stack else "0fb61408"
    add_loop(code, f"{read_byte} c0c2{8 - rotation:02x} 881408 48ffc1", length)
    add_reversal(code, length)
    add_key = "ffc2" if first == 1 else f"8d52{first:02x}"  # inc edx; or lea edx, [rdx + key byte]
    # movzx edx, [rax + rcx]; imul rsi, rcx, 29; lea edx, [rdx + rsi]; ...
    add_loop(code, f"0fb61408 486bf1{multipliers[0]:02x} 8d1432 {add_key} 881408 48ffc1", length)
    # lea rsi, [rcx + half]; swap [rax + rcx] and [rax + rsi]; inc rcx
    add_loop(code, f"488db1{half.to_bytes(4, 'little').hex()} 0fb61408 0fb63c30 40883c08 881430 48ffc1", half)
    add_loop(code, subtract_pass("4889ce 48c1e604 4801ce", second), length)  # rsi = rcx * 16 + rcx
    add_loop(code, f"0fb61408 c0c2{rotation:02x} 881408 48ffc1", length)


def write_v2e_steps(code: Code, recipe: Recipe, length: int) -> None:
    """Key stream from the stack to rax, index table at rbx, its shuffle, scatter from rax to rdi, shorter length."""
    multiplier, increment, shift, shuffle_multiplier, shuffle_increment, shuffle_shift = recipe.constants
    code.raw("ba" + little_endian_hex(recipe.stream_seed))  # mov edx, seed
    if recipe.squares:
        change = "0fafd2"  # imul edx, edx
    else:
        change = f"69d2{little_endian_hex(multiplier)}"  # imul edx, edx, multiplier
    change += f"81c2{little_endian_hex(increment)}"  # add edx, increment
    read_byte = f"440fb6840c{little_endian_hex(STACK_BUFFER)}"  # movzx r8d, [rsp + rcx + STACK_BUFFER]
    subtract = f"4189d1 41c1e9{shift:02x} 4529c8"  # mov r9d, edx; shr r9d, shift; sub r8d, r9d
    add_loop(code, f"{change} {read_byte} {subtract} 44880408 48ffc1", length)  # mov [rax + rcx], r8b; inc rcx
    add_loop(code, "48890ccb 48ffc1", length)  # mov [rbx + rcx * 8], rcx; inc rcx
    code.raw(f"41b8{little_endian_hex(recipe.shuffle_seed)}")  # mov r8d, seed
    code.raw(f"b9{little_endian_hex(length - 1)}")  # mov ecx, length - 1
    pick = f"4569c0{little_endian_hex(shuffle_multiplier)}"  # imul r8d, r8d, multiplier
    pick += f"4181c0{little_endian_hex(shuffle_increment)}"  # add r8d, increment
    pick += f"4489c0 c1e8{shuffle_shift:02x} 4c8d4901 4899 49f7f9"  # eax = r8d >> shift; r9 = rcx + 1; cqo; idiv r9
    # exchange [rbx + rcx * 8] and [rbx + rdx * 8]; dec rcx; test rcx, rcx; jg to the first instruction
    shuffle = bytes.fromhex(pick + "4c8b14cb 4c8b1cd3 4c891ccb 4c8914d3 48ffc9 4885c9")
    code.content += shuffle + b"\x7f" + struct.pack("<b", -len(shuffle) - 2)
    # mov r8, [rbx + rcx * 8]; movzx r9d, [rax + rcx]; mov [rdi + r8], r9b; inc rcx
    add_loop(code, "4c8b04cb 440fb60c08 46880c07 48ffc1", length)
    code.raw("bb" + little_endian_hex(length - recipe.key % 16 - 1))  # mov ebx, returned length


# What the extractor must say of a loop: (code before it, its body). rax holds the bytes, rbx a table, rdi the output.
OTHER_LOOPS = {
    # mov edx, 7 | change edx; movzx r8d, [rax + rcx]; mov r9d, edx; shr r9d, 16; xor r8d, r9d; store; inc rcx
    "generator xor 214013 2531011 16 seed 7": (
        "ba07000000",
        "69d2fd430300 81c2c39e2600 440fb60408 4189d1 41c1e910 4531c8 44880408 48ffc1",
    ),
    # the same with add r8d, r9d and a shift of 24, and edx changes only after its use
    "generator add 214013 2531011 24 seed 7": (
        "ba07000000",
        "440fb60408 4189d1 41c1e918 4501c8 44880408 69d2fd430300 81c2c39e2600 48ffc1",
    ),
    # movabs rdx, seed; movabs r11, multiplier | imul rdx, r11; add rdx, 1; ...; shr r9, 33; sub r8d, r9d; ...
    "generator sub 6364136223846793005 1 33 seed 123456789abcdef": (
        "48baefcdab8967452301 49bb2d7f954c2df45158",
        "490fafd3 4883c201 440fb60408 4989d1 49c1e921 4529c8 44880408 48ffc1",
    ),
    # mov r8, [rbx + rcx * 8]; movzx r9d, [rax + r8]; mov [rdi + rcx], r9b; inc rcx
    "gather": ("", "4c8b04cb 460fb60c00 44880c0f 48ffc1"),
    # xor edx, edx | movzx r8d, [rax + rcx]; xor edx, r8d; mov [rax + rcx], dl; inc rcx
    "rdx takes the bytes of one turn to the next": ("31d2", "440fb60408 4431c2 881408 48ffc1"),
}


def write_new_loops(code: Code, length: int) -> None:
    """Byte ^ 3 * index ^ 0x5a, then a reversal."""
    # movzx edx, [rax + rcx]; imul rsi, rcx, 3; xor edx, esi; xor edx, 0x5a; mov [rax + rcx], dl; inc rcx
    add_loop(code, "0fb61408 486bf103 31f2 83f25a 881408 48ffc1", length)
    add_reversal(code, length)


def write_chained_loop(code: Code, length: int) -> None:
    """Each byte is combined by XOR with the result before it."""
    code.raw("31d2")  # xor edx, edx
    add_loop(code, "440fb60408 4431c2 881408 48ffc1", length)  # xor edx, [rax + rcx]; mov [rax + rcx], dl; inc rcx
    code.raw("bb" + little_endian_hex(length))  # mov ebx, returned length


def write_main(recipe: Recipe, data: Data) -> bytes:
    variant = recipe.variant
    code = Code("main.main")
    for text in JUNK:
        code.print(text, data)
    if recipe.makes_the_copy:
        code.call("main.decode")  # no argument
        code.raw("4889442420")  # mov [rsp + 0x20], rax
    elif recipe.with_decoder:
        call_v0_decoder(code, data, recipe) if variant == "V0" else call_decoder(code, data)
        code.raw("4889442420")  # mov [rsp + 0x20], rax
    if recipe.length_decoy == "rip":  # lea rcx, [rip + length + 1]: an address, not a number
        code.raw("488d0d" + little_endian_hex(len(data.payload) + 1))
    if recipe.length_decoy == "number":  # mov ecx, length + 1: a number, with which no valid PE file is decoded
        code.raw("b9" + little_endian_hex(len(data.payload) + 1))
    code.call("main.steps")
    if recipe.mapping:
        code.raw("488b442420")  # mov rax, [rsp + 0x20]
        code.call("main.headers")  # the parser of the PE file
    if variant == "V2b":
        code.call_api("AddVectoredExceptionHandler", data)
    if variant in ("V0", "V1"):
        code.raw("bb01000000 b902000000 bf03000000 be04000000")  # the arguments 1, 2, 3, 4
        code.call("syscall.Syscall")
    else:
        code.raw("31db 31c9 4889cf")  # no argument
        code.call("syscall.SyscallN")
    if variant == "V2b":
        code.raw("baffffffff")  # mov edx, 0xffffffff
        code.call_api("Sleep", data)
    code.print(DECOY[0], data)
    code.call("main.report")
    code.raw("c3")
    return code.content


def divide(code: Code, divisor: int) -> None:
    """The division of a compiler: a multiplication by the reciprocal, then the quotient times the divisor."""
    reciprocal = (1 << (68 if divisor < 64 else 70)) // divisor + 1
    code.content += b"\x48\xb8" + struct.pack("<Q", reciprocal)  # movabs rax, reciprocal
    code.raw(f"48f7ee 486bd2{divisor:02x}")  # imul rsi; imul rdx, rdx, divisor


def write_decoder(code: Code, recipe: Recipe, data: Data) -> None:
    if recipe.makes_the_copy:
        if recipe.variant == "V2e" or recipe.copy == "stack":
            copy_to_stack(code, data)
        else:
            code.relative("488d05", data.byte_type)  # lea rax, [type of a byte]
            code.raw(f"bb{little_endian_hex(len(data.payload))} 4889d9")  # mov ebx, length; mov rcx, rbx
            code.call("runtime.makeslice")
            copy_to_heap(code, data, recipe.copy)
    if not recipe.with_decoder:
        return
    if recipe.variant == "V2c":
        write_v2c_loops(code, len(data.payload), recipe.key, recipe.constants)
    elif recipe.variant == "V2d":
        write_v2d_loops(code, len(data.payload), recipe.key, recipe.constants, recipe.copy == "stack")
    elif recipe.variant == "V2e":
        write_v2e_steps(code, recipe, len(data.payload))
    elif recipe.variant == "new":
        write_new_loops(code, len(data.payload))
    elif recipe.variant == "chained":
        write_chained_loop(code, len(data.payload))
    else:
        for divisor in recipe.constants if recipe.decoder_divisions else ():
            divide(code, divisor)
        if recipe.number_key:  # the length that is returned: lea rcx, [rdx - 0x200]; nop; cmp rdx, rcx; jb
            code.raw("488d8a00feffff 90 4839ca 7200")


def write_mapping_code(code: Code, name: str, data: Data) -> None:
    """One habit of the code that maps a PE file."""
    if name == "main.headers":
        code.raw("6681384d5a")  # cmp word ptr [rax], "MZ"
        code.relative("488d05", data.header_record)  # lea rax, [record type]
        code.raw("8b88f4000000 8b8804010000")  # mov ecx, [rax + 0xf4]; mov ecx, [rax + 0x104]
    elif name == "main.relocate":
        code.raw("8b5c3004 85db 7405 83fb08 7200")  # mov ebx, [rax + rsi + 4]; test ebx, ebx; je; cmp ebx, 8; jb
    else:
        code.call("syscall.LoadLibrary")
        code.call("syscall.GetProcAddress")
        code.raw("4883c003")  # add rax, 3


def write_functions(recipe: Recipe, data: Data) -> bytes:
    """All the functions, each in its slot."""
    variant = recipe.variant
    contents = {name: b"\xc3" for name in FUNCTIONS}
    contents["main.main"] = write_main(recipe, data)
    texts_used = {
        "runtime.strings": [*FILLER, *APIS],
        "main.decode": JUNK,
        "main.steps": JUNK,
        "main.report": [*JUNK, DECOY[1]],
        **{name: [] for name in recipe.mapping},
    }
    for name, texts in texts_used.items():
        code = Code(name)
        for text in texts:
            code.print(text, data)
        if name == "main.decode":
            write_decoder(code, recipe, data)
        if name in recipe.mapping:
            write_mapping_code(code, name, data)
        if name == "main.report" and recipe.second_pe:
            code.raw("4889c7")  # mov rdi, rax
            copy_rest(code, data.second_pe_address, len(data.second_pe))
        if name == "main.steps" and variant in ("V2a", "V2b"):
            code.raw("48b8bebafecaefbeadde")  # movabs rax, 0xdeadbeefcafebabe
        if name == "main.steps":
            code.call_api("VirtualAlloc", data)
        if name == "main.steps" and variant not in ("V0", "V1"):
            for api in V2_APIS:
                code.call_api(api, data)
        contents[name] = code.content + b"\xc3"
    if any(len(content) > FUNCTION_BYTES for content in contents.values()):
        raise ValueError("a function does not fit its slot")
    return b"".join(contents[name].ljust(FUNCTION_BYTES, b"\xcc") for name in FUNCTIONS)


def build_function_table(functions: list, word: int = 8, hashed: bool = False) -> bytes:
    """The Go function table (pclntab), with only the fields that the extractor reads. Each function has a slot."""
    packages = [name.partition(".")[0] for name in functions]
    if hashed:
        functions = [hashlib.sha256(name.encode()).hexdigest()[:8] for name in functions]
    names = b"\0".join(name.encode() for name in functions) + b"\0"
    entries_bytes = 8 * len(functions) + 4
    entries = records = b""
    for index, name in enumerate(functions):
        entries += struct.pack("<II", index * FUNCTION_BYTES, entries_bytes + len(records))
        unit = packages.index(packages[index])  # the compilation unit: one number for each package
        records += struct.pack("<Ii24xI", index * FUNCTION_BYTES, names.index(name.encode() + b"\0"), unit)
    entries += struct.pack("<I", len(functions) * FUNCTION_BYTES)
    header_bytes = 8 + 8 * word
    fields = (len(functions), 1, IMAGE_BASE + CODE_RVA, header_bytes, 0, 0, 0, header_bytes + len(names))
    header = struct.pack("<IHBB8Q" if word == 8 else "<IHBB8I", 0xFFFFFFF1, 0, 1, word, *fields)
    return header + names + entries + records


def build_go_data() -> bytes:
    version = b"go1.99.1"
    module = b"#" * 16 + b"path\tfixturemodule\nmod\tfixturemodule\t(devel)\t\nbuild\tGOARCH=amd64\nbuild\t-buildmode=exe\n" + b"#" * 16
    return b"\xff Go buildinf:\x08\x02" + bytes(16) + bytes([len(version)]) + version + bytes([len(module)]) + module


def build_loader(recipe: Recipe) -> bytes:
    """A whole loader."""
    data = Data(recipe.encode(), recipe.record_bytes)
    code = b'\xff Go build ID: "fixture/build/id"\n \xff'  # the linker puts it at the start of the code
    host = "main.host" if recipe.variant == "V0" else "main.main"  # the loader code can have any name
    names = [host if name == "main.main" else name for name in FUNCTIONS]
    data.add(build_function_table(names, hashed=not recipe.with_names), 32)
    data.add(build_go_data(), 16)
    functions = write_functions(recipe, data)
    sections = [(b".text", CODE_RVA, functions + code, 0x60000020), (b".rdata", DATA_RVA, data.content, 0x40000040)]
    return build_pe(sections, certificate=build_certificate())


def build_x86_loader(encoded: bytes, with_mapping: bool = True) -> bytes:
    """A V0 loader in x86: the key itself is stored at esp + 0x9c, and the payload goes to the heap."""
    data = encoded.ljust(len(encoded) + 16)
    record, table = IMAGE_BASE + DATA_RVA + len(data), X86_FUNCTIONS
    data += struct.pack("<II", 0xA4, 0) + build_function_table(table, word=4).ljust(0x400, b"\0") + build_go_data()
    head_bytes, length = len(encoded) % 4, little_endian_hex(len(encoded))
    source, count = IMAGE_BASE + DATA_RVA + head_bytes, len(encoded) // 4

    def call(slot: int, position: int, name: str) -> str:
        """A call at a position of the function in a slot."""
        return "e8" + struct.pack("<i", (table.index(name) - slot) * FUNCTION_BYTES - position - 5).hex()

    main = "81ec00020000"  # sub esp, 0x200
    main += "c784249c000000" + little_endian_hex(KEY)  # mov [esp + 0x9c], key
    main += "89c7 8d35" + little_endian_hex(source) + "b9" + little_endian_hex(count) + "f3a5"  # the copy
    main += "c78424a4000000" + length  # mov [esp + 0xa4], length
    main += "8b8424a0000000 8b8c24a4000000 8b9424a8000000 8b9c249c000000"  # the four arguments, from their places
    main += "890424 894c2404 89542408 895c240c"  # to the places of the arguments
    main += call(0, len(bytes.fromhex(main)), "main.decode")
    main += "c744240401000000 c744240802000000 c744240c03000000 c744241004000000"  # the arguments 1, 2, 3, 4
    main += call(0, len(bytes.fromhex(main)), "syscall.Syscall")
    codes = {"main.main": main, "main.decode": "8d9800feffff 39d8 7200"}  # lea ebx, [eax - 0x200]; cmp eax, ebx; jb
    if with_mapping:
        slot = table.index("main.imports")
        # cmp word ptr [eax], "MZ"; lea ecx, [record type]; mov ecx, [eax + 0xf4]; mov ecx, [eax + 0x104]
        codes["main.headers"] = "6681384d5a 8d0d" + little_endian_hex(record) + "8b88f4000000 8b8804010000"
        codes["main.relocate"] = "8b5c3004 85db 7405 83fb08 7200"  # as on x64
        codes["main.imports"] = call(slot, 0, "syscall.LoadLibrary") + call(slot, 5, "syscall.GetProcAddress")
        codes["main.imports"] += "8d5e03 8b4c2420 39d9"  # lea ebx, [esi + 3]; mov ecx, [esp + 0x20]; cmp ecx, ebx
    code = b"".join((bytes.fromhex(codes.get(n, "")) + b"\xc3").ljust(FUNCTION_BYTES, b"\xcc") for n in table)
    return build_pe([(b".text", CODE_RVA, code, 0x60000020), (b".rdata", DATA_RVA, data, 0x40000040)], 0x14C)


def build_x86_bare() -> bytes:
    """The copy and the call of the decoder in x86, and nothing else."""
    encoded = encode_payload(build_payload(0x14C), KEY)
    code = bytes.fromhex("8dbc2404010000 8d35") + struct.pack("<I", IMAGE_BASE + DATA_RVA + 4)
    code += b"\xb9" + struct.pack("<I", (len(encoded) - 4) // 4) + bytes.fromhex("f3a5 8d8c2400010000 890c24")
    for slot, value in ((4, len(encoded)), (8, len(encoded)), (12, KEY)):
        code += b"\xc7\x44\x24" + bytes([slot]) + struct.pack("<I", value)
    code += b"\xe8" + struct.pack("<i", 0x100) + b"\xc3"
    return build_pe([(b".text", CODE_RVA, code, 0x60000020), (b".rdata", DATA_RVA, encoded, 0x40000040)], 0x14C)


def build_all() -> dict[str, bytes]:
    recipes = {
        "v0": Recipe("V0"),
        "v0_number": Recipe("V0", number_key=True, payload=build_payload_with_fixed_letters()),
        "v0_no_names": Recipe("V0", with_names=False),
        "v0_key_before_call": Recipe("V0", key_before_call=True, payload=build_payload_with_words()),
        "v0_key_before_call_without_divisions": Recipe(
            "V0", key_before_call=True, payload=build_payload_with_words(), decoder_divisions=False
        ),
        "v1": Recipe("V1"),
        "v1_rip_length": Recipe("V1", length_decoy="rip"),
        "v1_number_length": Recipe("V1", length_decoy="number"),
        "v2a": Recipe("V2a"),
        "v2b": Recipe("V2b"),
        "v2c": Recipe("V2c"),
        "v2d": Recipe("V2d"),
        "v2e": Recipe("V2e"),
        "v2d_from_stack": Recipe("V2d", copy="stack"),
        "v2e_generators": Recipe("V2e", constants=(0x343FD, 0x269EC3, 16, 0x5D588B65, 1, 8)),
        "v2e_unrelated_seeds": Recipe("V2e", stream_seed=0x12345678),
        "v2e_unreadable": Recipe("V2e", squares=True, stream_seed=0x12345678, mapping=MAPPING_FUNCTIONS),
        "v2c_zero_byte": Recipe("V2c", key=ZERO_BYTE_KEY),
        "v2c_multipliers": Recipe("V2c", constants=(31, 15, 7)),
        "v2d_whole_copy": Recipe("V2d", copy="whole"),
        "v2d_late_destination": Recipe("V2d", copy="late destination"),
        "v2d_record": Recipe("V2d", payload=build_payload_with_record()),
        "v2d_second_pe": Recipe("V2d", second_pe=True),
        "new_passes": Recipe("new"),
        "chained": Recipe("chained", mapping=MAPPING_FUNCTIONS),
        "decoder_not_read": Recipe("V2d", with_decoder=False, mapping=MAPPING_FUNCTIONS),
        "nine_fields": Recipe("V2d", with_decoder=False, mapping=MAPPING_FUNCTIONS, record_bytes=0xC0),
        "changed_constants": Recipe("V2b", constants=(59, 101), mapping=MAPPING_FUNCTIONS),
        "go_without_decoder": Recipe("V1", with_decoder=False),
        "go_without_names": Recipe("V0", with_decoder=False, with_names=False),
        "v2c_copy_only": Recipe("V2c", with_decoder=False),
        "two_habits": Recipe("V2d", with_decoder=False, mapping=MAPPING_FUNCTIONS[:2]),
        "loops_without_pe": Recipe("V2d", payload=b"not a PE file..." * 500),
        "shuffle_without_pe": Recipe("V2e", payload=b"not a PE file..." * 500),
    }
    fixtures = {name: build_loader(recipe) for name, recipe in recipes.items()}
    others = {"x86_bare": build_x86_bare(), "plain_pe": build_payload(0x8664), "truncated": fixtures["v1"][:0x3000]}
    x86_payload = build_payload(0x14C)
    others["v0_x86"] = build_x86_loader(encode_for_v0(x86_payload, KEY, (53, 97)))
    others["x86_not_read"] = build_x86_loader(encode_payload(x86_payload, KEY))
    others["x86_without_habits"] = build_x86_loader(encode_payload(x86_payload, KEY), with_mapping=False)
    return {**fixtures, **others}


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Path(__file__).resolve().parent))  # `python -I` does not add it
    from make_digit_fixture import build_digit_fixtures  # it uses this file

    for name, content in {**build_all(), **build_digit_fixtures()}.items():
        (out / f"{name}.bin").write_bytes(content)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
