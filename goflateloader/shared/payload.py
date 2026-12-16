"""The decoded payload, and the proof that it is right: a valid PE file."""

import string
from dataclasses import dataclass
from dataclasses import field
from typing import Optional

import pefile

ARCHITECTURES = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64"}
# Many payloads have 37 bytes of their own after their sections: 4 bytes, the byte 0x20, 32 bytes. The last ones can be
# letters. The random letters come after them, and 0x20 is not a letter: letters alone never look like this record
RECORD_BYTES = 37
RECORD_MARK = b"\x20"  # its fifth byte
MAX_EXTRA_LETTERS = 16  # letters of the payload itself that may come just before its random letters


@dataclass
class DecodedPayload:
    """What a decoder gives: the payload, and how it was decoded."""

    data: bytes
    pe: dict  # architecture and trailing letters
    algorithm: str
    constants: list  # the numbers of the decoder that are the same in every file of a build
    key: Optional[int] = None  # None when the code does not hold all of it
    padding_matches_key: "bool | str | None" = None
    details: dict = field(default_factory=dict)  # what only this decoder has


def describe_pe(payload: bytes) -> Optional[dict]:
    """Architecture and trailing letters, or None when the payload is not a valid PE file."""
    try:
        pe = pefile.PE(data=payload, fast_load=True)
    except pefile.PEFormatError:
        return None
    sections = pe.sections
    if not sections or len(sections) != pe.FILE_HEADER.NumberOfSections:
        return None
    end_of_sections = max(s.PointerToRawData + s.SizeOfRawData for s in sections)
    if end_of_sections > len(payload) or not entry_point_is_in_a_section(pe):
        return None
    description = {
        "architecture": ARCHITECTURES.get(pe.FILE_HEADER.Machine, f"{pe.FILE_HEADER.Machine:x}"),
        "trailing_letters": count_trailing_letters(payload[end_of_sections:]),
    }
    trailing_words = count_trailing_words(payload[end_of_sections:])
    if trailing_words:  # only the Factory-v3 form has them: the other results keep their fields
        description["trailing_words"] = trailing_words
    return description


def count_trailing_letters(after_sections: bytes) -> int:
    """The letters at the end, without those of the record that the payload itself can have there."""
    if len(after_sections) >= RECORD_BYTES and after_sections[4:5] == RECORD_MARK:
        after_sections = after_sections[RECORD_BYTES:]
    return len(after_sections) - len(after_sections.rstrip(string.ascii_letters.encode()))


def count_trailing_words(after_sections: bytes) -> int:
    """Bytes after the sections when they are only words in UTF-8 with some that are not ASCII, else 0.

    The Factory-v3 form ends the payload with English words, then Chinese words (reverse-trace Turn 11, Q6). Random
    letters are ASCII only, so they are never counted here.
    """
    try:
        text = after_sections.decode("utf-8")
    except UnicodeDecodeError:
        return 0
    if not text or text.isascii() or not text.isalpha():
        return 0
    return len(after_sections)


def entry_point_is_in_a_section(pe: pefile.PE) -> bool:
    """No entry point at all is valid too."""
    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sizes = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
    return not entry or any(start <= entry < start + size for start, size in sizes)


def letters_match_key(letters: int, key: int) -> bool:
    """Up to V2d, the builder ends the payload with key // 10 random letters."""
    return 0 <= letters - key // 10 <= MAX_EXTRA_LETTERS
