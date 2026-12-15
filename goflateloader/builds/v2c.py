"""V2c: the decoder copies the payload to the heap itself, and the key is inside its code.

Each of the three subtractions takes one byte of the key. The compiler puts that byte in one `add`, after the multiple
of the index:
    movzx edx, [rcx + rax] ; rbx = 31 * rcx ; sub edx, ebx ; add edx, -5 ; mov [rax + rcx], dl
"""

import re
from typing import Optional

from ..shared.byte_passes import change_bytes
from ..shared.byte_passes import reverse
from ..shared.byte_passes import swap_pairs
from ..shared.key_in_code import ADDED_BYTE
from ..shared.key_in_code import read_added_byte
from ..shared.payload import letters_match_key
from ..shared.payload_copy import PayloadCopy

BUILDS = ("V2c",)
ALGORITHM = "five byte passes"
CONSTANTS = [31, 13, 7]
# The end of each subtraction: its multiple of the index, then the byte of the key
MINUS_31_I = re.compile(r"shl \w+, 5\nsub \w+, \w+\nsub \w+, \w+\n" + ADDED_BYTE)  # 32i - i
MINUS_13_I = re.compile(r"lea \w+, \[\w+ \+ \w+\*4\]\nsub \w+, \w+\n" + ADDED_BYTE)  # i + 4 * 3i
MINUS_7_I = re.compile(r"lea \w+, \[\w+ \+ \w+\*2\]\nsub \w+, \w+\n" + ADDED_BYTE)  # i + 2 * 3i


def read_key(copy: PayloadCopy) -> Optional[int]:
    passes = [pattern.search(copy.listing) for pattern in (MINUS_31_I, MINUS_13_I, MINUS_7_I)]
    if not all(passes):
        return None
    high, middle, low = (-read_added_byte(found) & 0xFF for found in passes)  # the key is subtracted
    return high << 16 | middle << 8 | low


def decode_bytes(data: bytes, key: int) -> bytes:
    data = change_bytes(data, lambda byte, i: byte - (key >> 16) - 31 * i)
    data = reverse(data)
    data = change_bytes(data, lambda byte, i: byte - (key >> 8) - 13 * i)
    data = swap_pairs(data)
    return change_bytes(data, lambda byte, i: byte - key - 7 * i)


def describe_key(key: int, trailing_letters: int) -> dict:
    return {"key": key, "padding_matches_key": letters_match_key(trailing_letters, key)}
