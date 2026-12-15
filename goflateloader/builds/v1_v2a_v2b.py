"""V1, V2a and V2b: one decoder, which receives its key as an argument.

main.main copies the encoded payload to the stack and calls the decoder with (payload, length, key).
The three builds differ only by the code around the decoder: see the markers in detect.py.
"""

import re
from typing import Optional

from ..shared.byte_passes import change_bytes
from ..shared.byte_passes import reverse
from ..shared.byte_passes import swap_pairs
from ..shared.payload import letters_match_key
from ..shared.payload_copy import PayloadCopy

BUILDS = ("V1", "V2a", "V2b")
ALGORITHM = "five byte passes"
CONSTANTS = [53, 97]
KEY_ARGUMENT = re.compile(r"mov (?:edi|dword ptr \[esp \+ 0xc\]), (\d\w*)\n")  # x64, or x86


def read_key(copy: PayloadCopy) -> Optional[int]:
    argument = KEY_ARGUMENT.search(copy.listing)
    return int(argument[1], 0) if argument else None


def decode_bytes(data: bytes, key: int) -> bytes:
    data = change_bytes(data, lambda byte, i: byte ^ key % 97 ^ 31 * i if i % 2 else byte - key % 53 - 17 * i)
    data = reverse(data)
    data = swap_pairs(data)
    data = change_bytes(data, lambda byte, i: byte - (key >> 8) - 3 * i)
    return change_bytes(data, lambda byte, i: byte ^ key ^ 5 * i)


def describe_key(key: int, trailing_letters: int) -> dict:
    return {"key": key, "padding_matches_key": letters_match_key(trailing_letters, key)}
