"""V2f and V2g: the payload is written as a text of decimal digits, three for each byte, masked by a random stream.

    "205152..."  ->  205, 152...  ->  each one XOR the next byte of the stream  ->  the payload

The stream is the public generator splitmix64. Its first state is the key XOR the step of the generator.
"""

from dataclasses import dataclass
from typing import Iterator
from typing import Optional

from .go_program import Function
from .go_program import read_functions
from .payload import DecodedPayload
from .payload import describe_pe
from .payload import letters_match_key
from .payload_copy import EncodedData
from .pe_file import PeFile

ALGORITHM = "decimal digits, XOR with a splitmix64 stream"
STEP = 0x9E3779B97F4A7C15
MULTIPLIERS = (0xBF58476D1CE4E5B9, 0x94D049BB133111EB)
CONSTANTS = [STEP, *MULTIPLIERS]
MODULUS = 1 << 64
KEY_LIMIT = 1 << 24  # the keys seen are below 1,000,000
ONE_AFTER_THE_OTHER = "one after the other"
BY_POSITION = "hundreds, tens, units"
ZEROS = ord("0") * 111  # what the codes of three characters add to the number that they write


@dataclass
class DigitText(EncodedData):
    """The digits as the code takes them: `data` is all the strings joined."""

    strings: int
    order: str  # how the strings make the numbers: one of the two orders above


def is_digits(text: bytes) -> bool:
    return bool(text) and not text.translate(None, b"0123456789")


def functions_with_step(file: PeFile) -> Iterator[Function]:
    """The program's own functions that hold the step of the generator. On x86 it is in two halves: the low one."""
    step = STEP.to_bytes(8, "little")[: file.word]
    if not any(step in code for _, code in file.code_sections):
        return
    for function in read_functions(file):
        if function.name.startswith("main.") and step in file.read(function.start, function.end - function.start):
            yield function


def decode_text(text: DigitText, key: int) -> Optional[DecodedPayload]:
    """The payload, if the result is a valid PE file."""
    masked = read_numbers(text)
    if masked is None:
        return None
    data = exclusive_or(masked, make_stream(key ^ STEP, len(masked)))
    pe = describe_pe(data)
    if not pe:
        return None
    matches = letters_match_key(pe["trailing_letters"], key)
    details = {"digits": {"strings": text.strings, "order": text.order}}
    return DecodedPayload(data, pe, ALGORITHM, CONSTANTS, key, matches, details)


def read_numbers(text: DigitText) -> Optional[bytes]:
    """Three digits make a byte. They are side by side, or in three strings: all the hundreds, the tens, the units."""
    count = len(text.data) // 3
    if text.order == BY_POSITION:
        digits = [text.data[i * count : (i + 1) * count] for i in range(3)]
    else:
        digits = [text.data[i : 3 * count : 3] for i in range(3)]
    numbers = [100 * hundreds + 10 * tens + units - ZEROS for hundreds, tens, units in zip(*digits)]
    return bytes(numbers) if numbers and max(numbers) < 256 else None


def make_stream(state: int, length: int) -> bytes:
    """splitmix64: add the step to the state, then mix a copy of it. Each value gives 8 bytes, the lowest first."""
    stream = bytearray()
    while len(stream) < length:
        state = (state + STEP) % MODULUS
        mixed = (state ^ state >> 30) * MULTIPLIERS[0] % MODULUS
        mixed = (mixed ^ mixed >> 27) * MULTIPLIERS[1] % MODULUS
        stream += (mixed ^ mixed >> 31).to_bytes(8, "little")
    return bytes(stream[:length])


def exclusive_or(left: bytes, right: bytes) -> bytes:
    return (int.from_bytes(left, "little") ^ int.from_bytes(right, "little")).to_bytes(len(left), "little")
