"""V2c and V2d: a byte of the key as the compiler writes it, just before the result is stored.

    add edx, -5  |  lea edx, [rdx + 5]  |  inc edx  |  dec edx  |  nothing at all, for a zero byte
"""

import re

ADDED_BYTE = (
    r"(?:add \w+, (?P<added>-?\w+)\n|lea \w+, \[\w+ (?P<sign>[+-]) (?P<displaced>\w+)\]\n|(?P<by_one>inc|dec) \w+\n)?"
    r"mov byte ptr"
)


def read_added_byte(found: re.Match) -> int:
    if found["added"]:
        return int(found["added"], 0)
    if found["displaced"]:
        return int(found["sign"] + found["displaced"], 0)
    return {"inc": 1, "dec": -1, None: 0}[found["by_one"]]
