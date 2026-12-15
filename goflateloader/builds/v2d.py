"""V2d: as V2c, with other passes. The code holds only a part of the key.

Two passes take the high and the middle byte of the key. Two others rotate the bits by a number from 1 to 7 that comes
from the key in an unknown way. The low byte is nowhere, so the key is given as a range of ten values, from the
number of random letters after the payload. It assumes key // 10 letters, as in the other builds: this code cannot show it.
"""

import re
from typing import NamedTuple
from typing import Optional

from ..shared.byte_passes import change_bytes
from ..shared.byte_passes import reverse
from ..shared.byte_passes import rotate_left
from ..shared.byte_passes import swap_halves
from ..shared.key_in_code import ADDED_BYTE
from ..shared.key_in_code import read_added_byte
from ..shared.payload_copy import PayloadCopy

BUILDS = ("V2d",)
ALGORITHM = "six byte passes"
CONSTANTS = [29, 17]
PLUS_29_I = re.compile(r"imul \w+, \w+, 0x1d\nlea \w+, \[\w+ \+ \w+\]\n" + ADDED_BYTE)
MINUS_17_I = re.compile(r"shl \w+, 4\nadd \w+, \w+\nsub \w+, \w+\n" + ADDED_BYTE)  # 16i + i
ROTATION = re.compile(r"rol \w+, (\d)\nmov byte ptr")


class PartOfKey(NamedTuple):
    high: int
    middle: int
    rotation: int


def read_key(copy: PayloadCopy) -> Optional[PartOfKey]:
    plus, minus = PLUS_29_I.search(copy.listing), MINUS_17_I.search(copy.listing)
    rotations = ROTATION.findall(copy.listing)
    if not plus or not minus or not rotations:
        return None
    high, middle = read_added_byte(plus) & 0xFF, -read_added_byte(minus) & 0xFF
    return PartOfKey(high, middle, int(rotations[-1]))  # of the last pass; the first one rotates by 8 - rotation


def decode_bytes(data: bytes, key: PartOfKey) -> bytes:
    data = rotate_left(data, 8 - key.rotation)
    data = reverse(data)
    data = change_bytes(data, lambda byte, i: byte + key.high + 29 * i)
    data = swap_halves(data)
    data = change_bytes(data, lambda byte, i: byte - key.middle - 17 * i)
    return rotate_left(data, key.rotation)


def describe_key(key: PartOfKey, trailing_letters: int) -> dict:
    possible_keys = range(10 * trailing_letters, 10 * trailing_letters + 10)
    key_range = {
        "high_and_middle_bytes": f"{key.high:02x}{key.middle:02x}",
        "rotation": key.rotation,
        "lowest": f"{possible_keys[0]:x}",
        "highest": f"{possible_keys[-1]:x}",
    }
    matches = any(possible >> 8 == key.high << 8 | key.middle for possible in possible_keys)
    return {"padding_matches_key": matches, "details": {"key_range": key_range}}
