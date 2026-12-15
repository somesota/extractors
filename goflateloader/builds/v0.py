"""V0: the decoder of V1 with two simpler passes. The function that calls it keeps the key in a place on its stack.

That place holds the key itself, or a pointer to it (the code keeps it as a Go interface: a type and a pointer):
    mov [rsp + 0x3c0], key ; ... ; mov rdi, [rsp + 0x3c0] ; ... ; call decoder
    lea edx, [key] ; mov [esp + 0x9c], edx ; ... ; mov eax, [esp + 0x9c] ; mov eax, [eax] ; ... ; call decoder
The payload is copied to the stack or to the heap. Some decoders return the payload without its last bytes.
The random letters after the payload are key // 10, or 512 whatever the key.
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
CUT = re.compile(r"lea (\w+), \[\w+ - (0x\w+)\]\ncmp \w+, \1\njb ")  # the decoder returns length - this number
MAX_DECODER_BYTES = 4096
FIXED_LETTERS = 512  # seen in four files, where the code holds the key itself


class KeyAndCut(NamedTuple):
    key: int
    cut_bytes: int


def read_key(copy: PayloadCopy) -> Optional[KeyAndCut]:
    """The call after the copy tells the place of the key; the code before the copy tells what is stored there."""
    behind_pointer = KEY_BEHIND_POINTER.search(copy.listing)
    itself = KEY_ITSELF_X64 if copy.file.word == 8 else KEY_ITSELF_X86
    argument = behind_pointer or itself.search(copy.listing)
    if not argument:
        return None
    key = read_stored_key(copy, argument["place"], bool(behind_pointer))
    return None if key is None else KeyAndCut(key, read_cut(copy, int(argument["decoder"], 16)))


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
    """Letters that do not come from the key are said in the result. The valid PE file proves the decoder and the key."""
    key, cut_bytes = key_and_cut
    matches = letters_match_key(trailing_letters, key)
    details = {"cut_bytes": cut_bytes}
    if not matches and trailing_letters == FIXED_LETTERS:
        details["padding_rule"] = f"fixed number of letters ({FIXED_LETTERS}), not key // 10"
    return {"key": key, "padding_matches_key": matches, "details": details}
