"""V0: the decoder of V1 with two simpler passes. The function that calls it keeps the key in a place on its stack.

That place holds the key itself, or a pointer to it (the code keeps it as a Go interface: a type and a pointer):
    mov [rsp + 0x3c0], key ; ... ; mov rdi, [rsp + 0x3c0] ; ... ; call decoder
    lea edx, [key] ; mov [esp + 0x9c], edx ; ... ; mov eax, [esp + 0x9c] ; mov eax, [eax] ; ... ; call decoder
The payload is copied to the stack or to the heap. Some decoders return the payload without its last bytes.
The random letters after the payload are key // 10, or 512 whatever the key.

A third form (module path "Factory-v3"): the key is a number stored on the stack before the copy, and it is loaded last,
just before the call, after the slice of the payload (Go's registers: rax data, rbx length, rcx capacity, rdi key):
    mov [rsp + 0x6310], key ; ... copy ... ; mov rax, [..] ; mov rbx, [..] ; mov rcx, [..] ; mov rdi, [rsp + 0x6310] ; call
The decoder is then a function of its own, among junk code. It is taken only if it holds both divisions of the decoder.
After the payload come words, not letters: no rule links them to the key.
"""

import re
from typing import NamedTuple
from typing import Optional

from ..shared.byte_passes import change_bytes
from ..shared.byte_passes import reverse
from ..shared.byte_passes import swap_pairs
from ..shared.go_program import read_functions
from ..shared.go_program import referenced_address
from ..shared.payload import letters_match_key
from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import disassemble_function

NAME = "V0"  # provisional; the result takes the name from here
BUILDS = (NAME,)
ALGORITHM = "five byte passes"
CONSTANTS = [53, 97]
# The last argument of the decoder, loaded from the place of the key: through a pointer, or directly.
# Up to four instructions can stand before the pointer is used, if they leave it alone
KEY_BEHIND_POINTER = re.compile(
    r"mov (?P<register>\w+), [dq]word ptr (?P<place>\[[er]sp \+ \w+\])\n"
    r"(?:(?!call |mov (?P=register),).*\n){0,4}?"
    r"mov (?:rdi|(?P=register)), [dq]word ptr \[(?P=register)\]\n(?:mov .*\n){2,4}call (?P<decoder>0x\w+)\n"
)
KEY_ITSELF_X64 = re.compile(
    r"mov rdi, qword ptr (?P<place>\[rsp \+ \w+\])\n(?:mov .*\n){2,4}call (?P<decoder>0x\w+)\n"
)
KEY_ITSELF_X86 = re.compile(
    r"mov (?P<register>\w+), dword ptr (?P<place>\[esp \+ \w+\])\n(?:mov dword ptr \[esp(?: \+ [48])?\], \w+\n){3}"
    r"mov dword ptr \[esp \+ 0xc\], (?P=register)\ncall (?P<decoder>0x\w+)\n"
)
KEY_LOADED_LAST_X64 = re.compile(
    r"(?:mov r[abc]x, qword ptr \[rsp \+ \w+\]\n){3}mov rdi, qword ptr (?P<place>\[rsp \+ \w+\])\ncall (?P<decoder>0x\w+)\n"
)
# The divisions by 53 and 97 as multiplications by the reciprocal (reverse-trace Turn 11, Q1): both in the decoder
DIVISION_RECIPROCALS_X64 = (0x4D4873ECADE304D5, 0xA8E83F5717C0A8E9)
MAX_DECODER_FUNCTION_BYTES = 1024 * 1024  # the decoder with its junk: 0x7000 bytes in the known files
CUT = re.compile(r"lea (\w+), \[\w+ - (0x\w+)\]\ncmp \w+, \1\njb ")  # the decoder returns length - this number
MAX_DECODER_BYTES = 4096
FIXED_LETTERS = 512  # seen in four files, where the code holds the key itself


class KeyAndCut(NamedTuple):
    key: int
    cut_bytes: int
    loaded_before_call: bool = False  # the third form: key loaded just before the call of a decoder function


def read_key(copy: PayloadCopy) -> Optional[KeyAndCut]:
    """The call after the copy tells the place of the key; the code before the copy tells what is stored there."""
    behind_pointer = KEY_BEHIND_POINTER.search(copy.listing)
    itself = KEY_ITSELF_X64 if copy.file.word == 8 else KEY_ITSELF_X86
    argument = behind_pointer or itself.search(copy.listing)
    if not argument and copy.file.word == 8:
        return read_key_loaded_before_call(copy)
    if not argument:
        return None
    key = read_stored_key(copy, argument["place"], bool(behind_pointer))
    return None if key is None else KeyAndCut(key, read_cut(copy, int(argument["decoder"], 16)))


def read_key_loaded_before_call(copy: PayloadCopy) -> Optional[KeyAndCut]:
    """The third form: the call loads the key last, and the function it calls holds both divisions of the decoder."""
    argument = KEY_LOADED_LAST_X64.search(copy.listing)
    if not argument:
        return None
    decoder = int(argument["decoder"], 16)
    if not holds_the_divisions(copy, decoder):
        return None
    key = read_stored_key(copy, argument["place"], behind_pointer=False)
    return None if key is None else KeyAndCut(key, read_cut(copy, decoder), loaded_before_call=True)


def holds_the_divisions(copy: PayloadCopy, decoder: int) -> bool:
    """Whether the function that starts at this address multiplies by both reciprocals."""
    function = next((f for f in read_functions(copy.file) if f.start == decoder), None)
    if not function:
        return False
    code = copy.file.read(function.start, min(function.end - function.start, MAX_DECODER_FUNCTION_BYTES))
    return all(reciprocal.to_bytes(8, "little") in code for reciprocal in DIVISION_RECIPROCALS_X64)


def read_stored_key(copy: PayloadCopy, place: str, behind_pointer: bool) -> Optional[int]:
    """What the function stores at a place of its stack before it copies the payload."""
    function = next((f for f in read_functions(copy.file) if f.start <= copy.address < f.end), None)
    if not function:
        return None
    code = copy.file.read(function.start, copy.address - function.start)
    instructions = [i for i in disassemble_function(code, function.start, copy.file.word) if i[2] != "nop"]
    for position in range(len(instructions) - 1, 0, -1):  # never the first one: it makes room on the stack
        target, _, source = instructions[position][3].partition(", ")
        if instructions[position][2] != "mov" or not target.endswith(place):
            continue
        if not behind_pointer:
            return int(source, 0) if source[0].isdigit() else None
        address = referenced_address(instructions[position - 1], copy.file.word)
        return copy.file.pointer(address) if address else None
    return None


def read_cut(copy: PayloadCopy, decoder: int) -> int:
    """How many bytes the decoder removes at the end of the payload: 0 for most."""
    instructions = disassemble_function(copy.file.read(decoder, MAX_DECODER_BYTES), decoder, copy.file.word)
    cut = CUT.search("".join(f"{i[2]} {i[3]}\n" for i in instructions if i[2] != "nop"))
    return int(cut[2], 16) if cut else 0


def decode_bytes(data: bytes, key_and_cut: KeyAndCut) -> bytes:
    """All the bytes, with those that the decoder removes."""
    key = key_and_cut.key
    data = change_bytes(data, lambda byte, i: byte ^ key % 97 ^ 31 * i if i % 2 else byte - key % 53 - 17 * i)
    data = reverse(data)
    data = swap_pairs(data)
    data = change_bytes(data, lambda byte, i: byte - (key >> 8))
    return change_bytes(data, lambda byte, i: byte ^ key ^ i)


def describe_key(key_and_cut: KeyAndCut, trailing_letters: int) -> dict:
    """Letters that do not come from the key are said in the result. The valid PE file proves the decoder and the key.

    The third form ends the payload with words, not letters: the letter rule is not applied, and nothing is demoted.
    """
    key, cut_bytes, loaded_before_call = key_and_cut
    matches = letters_match_key(trailing_letters, key)
    details = {"cut_bytes": cut_bytes}
    if loaded_before_call:
        details["key_loaded_before_call"] = True
    if not matches and loaded_before_call:
        details["padding_rule"] = "no letter rule: this form ends the payload with words (payload.trailing_words)"
        return {"key": key, "padding_matches_key": None, "details": details}
    if not matches and trailing_letters == FIXED_LETTERS:
        details["padding_rule"] = f"fixed number of letters ({FIXED_LETTERS}), not key // 10"
    return {"key": key, "padding_matches_key": matches, "details": details}
