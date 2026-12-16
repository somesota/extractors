"""Where every build starts: the code that copies the encoded payload out of the read-only data.

    lea rsi, [payload + head] ; mov ecx, count ; rep movsq

The first bytes (the head, 0 to 16) are stored apart, so the copy starts after them. The length of the whole payload is
a number in the code that follows: it tells how long the head is. Junk code can hold a number that looks like it, as the
displacement of a `[rip + ...]` operand: those are not lengths. When several numbers remain, the largest is tried first
and the others are kept: the decoders try them when the first gives no valid payload (builds/detect.py).
"""

import dataclasses
import hashlib
import re
from dataclasses import dataclass
from itertools import islice
from typing import Iterator
from typing import Optional

import capstone

from .payload import describe_pe
from .pe_file import MAX_INPUT_BYTES
from .pe_file import PeFile

# lea rsi, [source] ; mov ecx, count ; rep movsq (x64) or movsd (x86)
# The count is 0x100 or more: smaller copies are common in Go code
LARGE_COPY = {
    8: re.compile(rb"\x48\x8d\x35(?P<source>.{4})\xb9(?P<count>.(?:[^\x00].|\x00[^\x00])\x00)\xf3\x48\xa5", re.DOTALL),
    4: re.compile(rb"\x8d\x35(?P<source>.{4})\xb9(?P<count>.(?:[^\x00].|\x00[^\x00])\x00)\xf3\xa5", re.DOTALL),
}
MAX_COPIES = 16  # the known builds have one or two
MAX_FUNCTION_BYTES = 128 * 1024  # code read after a copy: the rest of its function
MAX_PAYLOAD_BYTES = MAX_INPUT_BYTES  # the copy comes from the bytes read, so it cannot be longer; a 42.5 MB one is known
RIP_DISPLACEMENT = re.compile(r"\[rip [+-] 0x[0-9a-f]+\]")  # an address in the code, not a number it uses
MAX_HEAD_BYTES = 16


@dataclass
class EncodedData:
    """The encoded payload in the file, and the code that uses it."""

    address: int  # of the code
    data_address: int
    data: bytes


@dataclass
class PayloadCopy(EncodedData):
    """One large copy, and the code from there to the end of its function. The data has its head if its length is known."""

    copied_from: int  # address of the data, without its head
    copied_bytes: int
    instructions: list  # (address, size, mnemonic, operands)
    listing: str  # the same as text, one instruction per line, without the `nop`
    file: PeFile
    other_lengths: tuple = ()  # other numbers in the code that could be the length, largest first


def find_payload_copies(file: PeFile) -> list[PayloadCopy]:
    """The large copies whose data is in the file."""
    return list(islice(read_copies(file), MAX_COPIES))


def read_copies(file: PeFile) -> Iterator[PayloadCopy]:
    for start, code in file.code_sections:
        for match in LARGE_COPY[file.word].finditer(code):
            copied_from = int.from_bytes(match["source"], "little", signed=True)
            if file.word == 8:
                copied_from += start + match.end("source")  # relative to the next instruction
            copied_bytes = file.word * int.from_bytes(match["count"], "little")
            after_copy = code[match.end() : match.end() + MAX_FUNCTION_BYTES]
            instructions = disassemble_function(after_copy, start + match.end(), file.word)
            listing = "".join(f"{i[2]} {i[3]}\n" for i in instructions if i[2] != "nop")
            length, *other_lengths = read_payload_lengths(listing, copied_bytes) or [copied_bytes]
            data_address = copied_from - (length - copied_bytes)
            data = file.read(data_address, length) if length <= MAX_PAYLOAD_BYTES else b""
            if data:
                address = start + match.start()
                yield PayloadCopy(
                    address, data_address, data, copied_from, copied_bytes, instructions, listing, file, tuple(other_lengths)
                )


def disassemble_function(code: bytes, address: int, word: int) -> list:
    """The instructions up to the filler between two functions."""
    instructions = []
    mode = capstone.CS_MODE_64 if word == 8 else capstone.CS_MODE_32
    for instruction in capstone.Cs(capstone.CS_ARCH_X86, mode).disasm_lite(code, address):
        if instruction[2] == "int3":
            break
        instructions.append(instruction)
    return instructions


def numbers_in(listing: str) -> set[int]:
    return {int(text, 16) for text in re.findall(r"\b0x[0-9a-f]+\b", listing)}


def read_payload_lengths(listing: str, copied_bytes: int) -> list[int]:
    """The numbers in the code that are the copied length plus a head, largest first. Length - 1 is often there too."""
    numbers = numbers_in(RIP_DISPLACEMENT.sub("", listing))
    return sorted((n for n in numbers if 0 <= n - copied_bytes <= MAX_HEAD_BYTES), reverse=True)


def with_other_lengths(copy: PayloadCopy) -> Iterator[PayloadCopy]:
    """The same copy with each other possible length: the head before the copied bytes is then shorter or longer."""
    for length in copy.other_lengths:
        data_address = copy.copied_from - (length - copy.copied_bytes)
        data = copy.file.read(data_address, length)
        if len(data) == length:
            yield dataclasses.replace(copy, data_address=data_address, data=data, other_lengths=())


def find_plain_pe_files(file: PeFile, copies: list[PayloadCopy]) -> list[dict]:
    """PE files that are copied as they are. They are not the payload."""
    found = {}
    for copy in copies:
        for head in range(MAX_HEAD_BYTES + 1):
            content = file.read(copy.copied_from - head, copy.copied_bytes + head)
            if content.startswith(b"MZ") and describe_pe(content):
                offset = file.offset(copy.copied_from - head)
                sha256 = hashlib.sha256(content).hexdigest()
                found[offset] = {"file_offset": offset, "length": len(content), "sha256": sha256}
    return [found[offset] for offset in sorted(found)]
