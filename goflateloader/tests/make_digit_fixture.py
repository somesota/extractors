"""SYNTHETIC inputs for V2f and V2g, whose payload is a text of digits. Harmless generated data, never run.

make_fixture.py writes them with its own fixtures, and says what a fixture is.

    v2f                  one string of digits, copied to the heap; the names of the Windows functions are nowhere
    v2f_three_strings    the hundreds, the tens and the units in three strings
    v2f_other_letters    v2f whose payload ends in three letters: they do not fit the key
    v2f_without_pe       negative: v2f whose data is not a PE file
    v2g                  a list of strings of digits, and the four Windows functions of the extra steps
    v2g_x86              the same in x86, without the function that needs an exception table
    v2g_other_letters    v2g whose payload ends in three letters
    v2g_without_pe       negative: v2g whose data is not a PE file
"""

import struct

from make_fixture import CODE_RVA
from make_fixture import DATA_RVA
from make_fixture import FUNCTION_BYTES
from make_fixture import FUNCTIONS
from make_fixture import IMAGE_BASE
from make_fixture import KEY
from make_fixture import V2_APIS
from make_fixture import Code
from make_fixture import Data
from make_fixture import build_certificate
from make_fixture import build_function_table
from make_fixture import build_go_data
from make_fixture import build_payload
from make_fixture import build_pe
from make_fixture import copy_rest
from make_fixture import little_endian_hex

STEP = 0x9E3779B97F4A7C15
STRING_BYTES = 512  # the length of the strings of V2g
NOT_A_PE = b"not a PE file..." * 500
X86_APIS = ["VirtualAlloc", *V2_APIS[:3]]
X86_FUNCTIONS = ["main.main", "main.decode", "main.steps", "syscall.SyscallN", "syscall.(*LazyProc).Call"]


def write_digits(payload: bytes, key: int) -> bytes:
    """Each byte, masked by splitmix64, as three digits."""
    state, text = key ^ STEP, ""
    for start in range(0, len(payload), 8):
        state = (state + STEP) & 0xFFFFFFFFFFFFFFFF
        value = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        mask = struct.pack("<Q", value ^ (value >> 31))
        text += "".join(f"{byte ^ other:03}" for byte, other in zip(payload[start : start + 8], mask))
    return text.encode()


def build_x64(data: Data, codes: list[Code]) -> bytes:
    """A signed loader from its functions. The others return at once."""
    contents = {code.start: code.content for code in codes}
    data.add(build_function_table(FUNCTIONS), 32)
    data.add(build_go_data(), 16)
    starts = [IMAGE_BASE + CODE_RVA + slot * FUNCTION_BYTES for slot in range(len(FUNCTIONS))]
    text = b"".join((contents.get(start, b"") + b"\xc3").ljust(FUNCTION_BYTES, b"\xcc") for start in starts)
    sections = [(b".text", CODE_RVA, text, 0x60000020), (b".rdata", DATA_RVA, data.content, 0x40000040)]
    return build_pe(sections, certificate=build_certificate())


def build_v2f(strings: list[bytes]) -> bytes:
    data = Data(strings[0])
    addresses = [data.payload_address, *(data.add(text, 16) for text in strings[1:])]
    main, steps, decode = Code("main.main"), Code("main.steps"), Code("main.decode")
    main.call("main.steps")
    main.raw(f"4889d9 bf{little_endian_hex(KEY)} 31f6")  # mov rcx, rbx; mov edi, key; xor esi, esi
    main.call("main.decode")
    main.raw("31db 31c9")  # no argument
    main.call("syscall.SyscallN")
    for address, text in zip(addresses, strings):
        steps.raw("4889c7")  # mov rdi, rax
        copy_rest(steps, address + len(text) % 8, len(text))  # the first bytes are copied apart
        steps.raw("bb" + little_endian_hex(len(text)))  # mov ebx, length
    steps.raw("48b8bebafecaefbeadde")  # movabs rax, 0xdeadbeefcafebabe
    decode.content += b"\x49\xb8" + struct.pack("<Q", STEP)  # movabs r8, step
    return build_x64(data, [main, steps, decode])


def build_v2g(digits: bytes) -> bytes:
    data = Data(b"")
    texts = [digits[start : start + STRING_BYTES] for start in range(0, len(digits), STRING_BYTES)]
    slices = b"".join(struct.pack("<QQQ", data.add(text, 1), len(text), len(text)) for text in texts)
    digit_list = data.add(struct.pack("<QQQ", data.add(slices, 8), len(texts), len(texts)), 8)
    main, steps, decode = Code("main.main"), Code("main.steps"), Code("main.decode")
    main.call("main.steps")
    main.call("main.decode")
    main.raw("31db 31c9")  # no argument
    main.call("syscall.SyscallN")
    main.raw("bb00100000 b902000000")  # the system call that protects the headers: mov ebx, 0x1000; mov ecx, 2
    main.call("syscall.SyscallN")
    for api in ["VirtualAlloc", *V2_APIS]:
        steps.call_api(api, data)
    decode.relative("488b05", digit_list)  # mov rax, [list]
    decode.content += b"\x48\xb9" + struct.pack("<Q", KEY ^ STEP)  # movabs rcx, first state
    decode.content += b"\x49\xb8" + struct.pack("<Q", STEP)  # movabs r8, step
    return build_x64(data, [main, steps, decode])


def build_v2g_x86(digits: bytes) -> bytes:
    start, content = IMAGE_BASE + DATA_RVA, digits
    texts = [(i, len(digits[i : i + STRING_BYTES])) for i in range(0, len(digits), STRING_BYTES)]
    content += bytes(-len(content) % 4)
    slices_at = start + len(content)
    content += b"".join(struct.pack("<III", start + offset, length, length) for offset, length in texts)
    list_at = start + len(content)
    content += struct.pack("<III", slices_at, len(texts), len(texts))
    api_variables = []
    for api in X86_APIS:
        name_at = start + len(content)
        content += api.encode().ljust(32, b"\0") + struct.pack("<QII", 0, name_at, len(api))  # the LazyProc record
        api_variables.append(start + len(content))
        content += struct.pack("<I", name_at + 32)
    content += build_function_table(X86_FUNCTIONS, word=4).ljust(0x400, b"\0") + build_go_data()

    state, step = struct.pack("<Q", KEY ^ STEP).hex(), struct.pack("<Q", STEP).hex()
    decode = "8b05" + little_endian_hex(list_at)  # mov eax, [list]
    decode += f"b9{state[8:]} bb{state[:8]} 81c3{step[:8]} 81d1{step[8:]}"  # ecx, ebx = first state; add step; adc step
    codes = {"main.main": "", "main.decode": decode, "main.steps": ""}
    for name in ("main.steps", "main.decode", "syscall.SyscallN"):
        codes["main.main"] += call_x86("main.main", codes["main.main"], name)
    for variable in api_variables:
        codes["main.steps"] += "8b05" + little_endian_hex(variable)  # mov eax, [record pointer]
        codes["main.steps"] += call_x86("main.steps", codes["main.steps"], "syscall.(*LazyProc).Call")
    functions = [(bytes.fromhex(codes.get(name, "")) + b"\xc3").ljust(FUNCTION_BYTES, b"\xcc") for name in X86_FUNCTIONS]
    sections = [(b".text", CODE_RVA, b"".join(functions), 0x60000020), (b".rdata", DATA_RVA, content, 0x40000040)]
    return build_pe(sections, 0x14C)


def call_x86(caller: str, code_before: str, name: str) -> str:
    distance = (X86_FUNCTIONS.index(name) - X86_FUNCTIONS.index(caller)) * FUNCTION_BYTES
    return "e8" + struct.pack("<i", distance - len(bytes.fromhex(code_before)) - 5).hex()


def build_digit_fixtures() -> dict[str, bytes]:
    digits = write_digits(build_payload(0x8664), KEY)
    other_letters = write_digits(build_payload(0x8664, key=0) + b"abc", KEY)
    return {
        "v2f": build_v2f([digits]),
        "v2f_three_strings": build_v2f([digits[position::3] for position in range(3)]),
        "v2f_other_letters": build_v2f([other_letters]),
        "v2f_without_pe": build_v2f([write_digits(NOT_A_PE, KEY)]),
        "v2g": build_v2g(digits),
        "v2g_x86": build_v2g_x86(write_digits(build_payload(0x14C), KEY)),
        "v2g_other_letters": build_v2g(other_letters),
        "v2g_without_pe": build_v2g(write_digits(NOT_A_PE, KEY)),
    }
