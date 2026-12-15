"""V2f: the digits are one constant string, copied to the heap, or three: the hundreds, the tens and the units.

main.main gives the key to the decoder as a number, and the decoder makes the first state of the stream from it:

    mov edi, key ; ... ; call decoder

Only x64 files are known. The text and its formula are in shared/digits.py, with those of V2g.
"""

import re
from typing import Iterator
from typing import Optional

from ..shared.digits import BY_POSITION
from ..shared.digits import KEY_LIMIT
from ..shared.digits import ONE_AFTER_THE_OTHER
from ..shared.digits import DigitText
from ..shared.digits import decode_text
from ..shared.digits import functions_with_step
from ..shared.digits import is_digits
from ..shared.go_program import read_functions
from ..shared.length_hints import NUMBER
from ..shared.payload import DecodedPayload
from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import disassemble_function
from ..shared.pe_file import PeFile

BUILDS = ("V2f",)
# The last number put in edi, the fourth argument, before the call. At most 12 instructions and no jump between them
KEY_ARGUMENT = rf"mov edi, {NUMBER}\n(?:(?!call |j|mov edi,)[^\n]*\n){{0,12}}call "


def read_payload(file: PeFile, copies: list[PayloadCopy]) -> Optional[tuple[DigitText, DecodedPayload]]:
    digit_copies = [copy for copy in copies if is_digits(copy.data)]
    if not digit_copies or file.word != 8:
        return None
    for key in read_keys(file):
        for text in possible_texts(digit_copies):
            payload = decode_text(text, key)
            if payload:
                return text, payload
    return None


def read_keys(file: PeFile) -> list[int]:
    """The fourth argument of the calls from main.main to the decoder."""
    decoders = [function.start for function in functions_with_step(file)]
    main = next((function for function in read_functions(file) if function.name == "main.main"), None)
    if not decoders or not main:
        return []
    instructions = disassemble_function(file.read(main.start, main.end - main.start), main.start, file.word)
    listing = "".join(f"{i[2]} {i[3]}\n" for i in instructions if i[2] != "nop")
    keys = [int(found[1], 0) for start in decoders for found in re.finditer(f"{KEY_ARGUMENT}{start:#x}\n", listing)]
    return [key for key in keys if key < KEY_LIMIT]


def possible_texts(copies: list[PayloadCopy]) -> Iterator[DigitText]:
    """The order of the strings is not read from the code: the valid PE file tells which one is right."""
    data = b"".join(copy.data for copy in copies)
    first = copies[0]
    yield DigitText(first.address, first.data_address, data, len(copies), ONE_AFTER_THE_OTHER)
    if len(copies) == 3 and len({len(copy.data) for copy in copies}) == 1:
        yield DigitText(first.address, first.data_address, data, len(copies), BY_POSITION)
