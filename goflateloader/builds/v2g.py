"""V2g: the digits are cut in many short strings, and the code holds a list of them. There is no large copy.

This loader does not read the headers of the payload: their values were put in its code when it was built. The decoder
holds the first state of the stream as a constant, beside the step of the generator. The key is one XOR the other.
The text and its formula are in shared/digits.py, with those of V2f.
"""

from typing import Iterator
from typing import Optional

from ..shared.digits import KEY_LIMIT
from ..shared.digits import ONE_AFTER_THE_OTHER
from ..shared.digits import STEP
from ..shared.digits import DigitText
from ..shared.digits import decode_text
from ..shared.digits import functions_with_step
from ..shared.digits import is_digits
from ..shared.go_program import referenced_address
from ..shared.payload import DecodedPayload
from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import disassemble_function
from ..shared.payload_copy import numbers_in
from ..shared.pe_file import PeFile

BUILDS = ("V2g",)
MAX_STRINGS = 1 << 20  # about 9,000 in the files seen, of 512 digits each


def read_payload(file: PeFile, copies: list[PayloadCopy]) -> Optional[tuple[DigitText, DecodedPayload]]:
    for function in functions_with_step(file):
        code = file.read(function.start, function.end - function.start)
        instructions = disassemble_function(code, function.start, file.word)
        keys = read_keys(instructions, file.word)
        for text in find_texts(file, instructions) if keys else []:
            for key in keys:
                payload = decode_text(text, key)
                if payload:
                    return text, payload
    return None


def read_keys(instructions: list, word: int) -> list[int]:
    """Constants that differ from the step in their low bits only. x86 code holds the two halves of each apart."""
    numbers = numbers_in("".join(f"{i[2]} {i[3]}\n" for i in instructions))
    step = STEP if word == 8 else STEP % (1 << 32)
    if word == 4 and STEP >> 32 not in numbers:
        return []
    return sorted(number ^ step for number in numbers if 0 < number ^ step < KEY_LIMIT)


def find_texts(file: PeFile, instructions: list) -> Iterator[DigitText]:
    """The lists of strings of digits that the code refers to."""
    addresses = {referenced_address(instruction, file.word) for instruction in instructions}
    for address in sorted(addresses - {None}):
        strings = read_list(file, address)
        if strings:
            data = b"".join(text for _, text in strings)
            yield DigitText(instructions[0][0], strings[0][0], data, len(strings), ONE_AFTER_THE_OTHER)


def read_list(file: PeFile, address: int) -> list[tuple[int, bytes]]:
    """(address, digits) of each string, or nothing. The list and each string are Go slices: pointer, length, capacity."""
    first, count, capacity = read_slice(file, address)
    if not 2 <= count <= min(capacity, MAX_STRINGS):
        return []
    strings = []
    total = 0
    for i in range(count):
        pointer, length, _ = read_slice(file, first + i * 3 * file.word)
        text = file.read(pointer, length)
        total += len(text)
        if not is_digits(text) or total > len(file.data):
            return []
        strings.append((pointer, text))
    return strings


def read_slice(file: PeFile, address: int) -> tuple[int, int, int]:
    return tuple(file.pointer(address + i * file.word) for i in range(3))
