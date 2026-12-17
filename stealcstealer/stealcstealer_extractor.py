#!/usr/bin/env python3
"""StealcStealer config extractor: C2 URL, string and traffic RC4 keys, build id, expiry date,
excluded user languages, decoded string table.

Reads the file as data (pefile, capstone, Cryptodome); nothing is executed or fetched. How the
build stores its config is explained once in README.md.

    python -I stealcstealer_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import base64
import binascii
import datetime
import json
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

import capstone
import pefile
from Cryptodome.Cipher import ARC4

FAMILY = "StealcStealer"  # family name reported in every config
MAX_FILE_BYTES = 5 << 20  # the yara_rule bounds a build below 5 MB
# String table: NUL-padded Base64 tokens back to back in .rdata, 32 or more of them. A run starts
# only at a token start and the quantifiers are possessive: long text blobs scan in linear time.
TABLE_RUN_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{2,}+={0,2}+\x00{1,16}+){32,}+"
)
TABLE_TOKEN_PATTERN = re.compile(rb"[^\x00]+")
# The string key and the build id are plaintext strings in the 256 bytes before the table.
KEY_SEARCH_WINDOW_BYTES = 0x100
PLAINTEXT_STRING_PATTERN = re.compile(rb"[\x20-\x7e]{8,64}")
PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
URL_PATTERN = re.compile(r"^https?://\S+$")
# Traffic key: 16-32 alphanumerics mixing upper case, lower case and digits (20 in the known build).
TRAFFIC_KEY_PATTERN = re.compile(r"^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9]{16,32}$")
TWO_DIGITS_PATTERN = re.compile(r"^[0-9]{2}$")
EXPIRY_FORMAT = "%d/%m/%Y"  # the build parses its joined expiry parts with this format
# `movzx ecx, ax; sub ecx, imm32`: start of the language switch after GetUserDefaultLangID.
LANGUAGE_SWITCH_PATTERN = re.compile(rb"\x0f\xb7\xc8\x81\xe9")
LANGUAGE_SWITCH_MAX_BYTES = 0x40
# C2 request, fixed in the code of every build: WinINet POST, one JSON header, port by scheme.
C2_METHOD = "POST"
C2_HEADERS = {"Content-Type": "application/json"}
DEFAULT_PORTS = {"https": 443, "http": 80}


def decrypt_string_entry(token: bytes, key: bytes) -> bytes:
    """One table entry: standard Base64, then standard RC4 under the string key."""
    return ARC4.new(key).decrypt(base64.b64decode(token, validate=True))


def is_base64_token(token: bytes) -> bool:
    if len(token) % 4 != 0:
        return False
    try:
        base64.b64decode(token, validate=True)
    except binascii.Error:
        return False
    return True


def is_printable(text: bytes) -> bool:
    return len(text) > 0 and all(byte in PRINTABLE_BYTES for byte in text)


class StealcStealer:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        if self.pe.FILE_HEADER.Machine != 0x8664:  # IMAGE_FILE_MACHINE_AMD64
            raise pefile.PEFormatError("not an AMD64 PE")

    def extract(self) -> Optional[dict]:
        """Language switch first (it identifies the family), then the string table."""
        language_ids = self.read_excluded_language_ids()
        if language_ids is None:
            return None
        entries = self.read_string_table()
        if not entries:
            return None
        tokens = [token for _, token in entries if is_base64_token(token)]
        candidates = self.plaintext_strings_before(entries[0][0])
        # The key itself is alphanumeric, so it can open the run as a non-Base64 token.
        candidates += [(offset, token.decode()) for offset, token in entries
                       if PLAINTEXT_STRING_PATTERN.fullmatch(token) and not is_base64_token(token)]
        found = self.find_string_key(candidates, tokens)
        if found is None:
            return None
        key_offset, string_key = found
        strings = [decrypt_string_entry(token, string_key.encode()).decode("latin-1")
                   for token in tokens]
        before_key = [text for offset, text in candidates if offset < key_offset]
        build_id = before_key[-1].rstrip(" ") if before_key else None
        return build_config(strings, string_key, build_id, language_ids)

    def section_range(self, name: bytes) -> Optional[Tuple[int, int]]:
        """(start, end) file offsets of a section, or None."""
        for section in self.pe.sections:
            if section.Name.rstrip(b"\0") == name:
                return section.PointerToRawData, section.PointerToRawData + section.SizeOfRawData
        return None

    # ---- 1. Excluded languages: the sub/je chain after GetUserDefaultLangID ------------------
    def read_excluded_language_ids(self) -> Optional[List[str]]:
        """`sub ecx, imm; je` steps add up to each LangID; a final `cmp ecx, imm; jne` ends it."""
        text = self.section_range(b".text")
        if text is None:
            return None
        hit = LANGUAGE_SWITCH_PATTERN.search(self.data, *text)
        if hit is None:
            return None
        code = self.data[hit.start() : hit.start() + LANGUAGE_SWITCH_MAX_BYTES]
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        running_value, language_ids = 0, []
        for _, _, mnemonic, operands in disassembler.disasm_lite(code, 0):
            if mnemonic in ("sub", "cmp") and operands.startswith("ecx, "):
                value = int(operands.split(", ")[1], 0)
                language_ids.append(hex(running_value + value))
                if mnemonic == "cmp":
                    return language_ids
                running_value += value
            elif mnemonic not in ("movzx", "je"):
                break
        return None

    # ---- 2. String table: the longest Base64 run in .rdata, key in clear just before ----------
    def read_string_table(self) -> List[Tuple[int, bytes]]:
        """(file offset, token) of every NUL-terminated token of the longest run."""
        rdata = self.section_range(b".rdata")
        if rdata is None:
            return []
        runs = [match.span() for match in TABLE_RUN_PATTERN.finditer(self.data, *rdata)]
        if not runs:
            return []
        start, end = max(runs, key=lambda span: span[1] - span[0])
        return [(start + match.start(), match.group())
                for match in TABLE_TOKEN_PATTERN.finditer(self.data[start:end])]

    def plaintext_strings_before(self, table_offset: int) -> List[Tuple[int, str]]:
        window_start = max(table_offset - KEY_SEARCH_WINDOW_BYTES, 0)
        window = self.data[window_start:table_offset]
        return [(window_start + match.start(), match.group().decode("ascii"))
                for match in PLAINTEXT_STRING_PATTERN.finditer(window)]

    @staticmethod
    def find_string_key(candidates, tokens: List[bytes]) -> Optional[Tuple[int, str]]:
        """The only candidate under which every table entry decodes to printable text."""
        matching = []
        for offset, candidate in candidates:
            key = candidate.encode("ascii")
            if all(is_printable(decrypt_string_entry(token, key)) for token in tokens):
                matching.append((offset, candidate))
        return matching[0] if len(matching) == 1 else None


# ---- 3. Config values picked from the decoded strings by shape --------------------------------
def find_expiry_parts(strings: List[str]) -> Optional[int]:
    """Index of four consecutive two-digit entries: day, month, century, year."""
    for index in range(len(strings) - 3):
        if all(TWO_DIGITS_PATTERN.match(part) for part in strings[index : index + 4]):
            return index
    return None


def pick_expiry_and_traffic_key(strings: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """The build decodes the traffic key first, then the four expiry parts."""
    index = find_expiry_parts(strings)
    if index is None:
        return None, None
    expiry = f"{strings[index]}/{strings[index + 1]}/{strings[index + 2]}{strings[index + 3]}"
    try:
        datetime.datetime.strptime(expiry, EXPIRY_FORMAT)
    except ValueError:
        expiry = None
    previous = strings[index - 1] if index > 0 else ""
    return expiry, previous if TRAFFIC_KEY_PATTERN.match(previous) else None


def pick_c2_entries(strings: List[str]) -> List[dict]:
    """Every URL entry; a following entry starting with '/' is the path it is joined with."""
    entries = []
    for index, text in enumerate(strings):
        if not URL_PATTERN.match(text):
            continue
        following = strings[index + 1] if index + 1 < len(strings) else ""
        path = following if following.startswith("/") else ""
        parts = urlsplit(text + path)
        entry = {"uri": text + path, "protocol": parts.scheme, "hostname": parts.hostname,
                 "path": parts.path or "/", "method": C2_METHOD, "headers": dict(C2_HEADERS),
                 "usage": "c2"}
        try:
            entry["port"] = parts.port or DEFAULT_PORTS[parts.scheme]
        except ValueError:  # a malformed port stays in the uri only
            pass
        entries.append(entry)
    return entries


def build_config(strings: List[str], string_key: str, build_id: Optional[str],
                 language_ids: List[str]) -> dict:
    """The MACO dict; `other` holds only what has no model field."""
    expiry, traffic_key = pick_expiry_and_traffic_key(strings)
    config = {"family": FAMILY, "http": pick_c2_entries(strings)}
    if build_id:
        config["campaign_id"] = [build_id]
    config["encryption"] = [{"algorithm": "RC4", "key": string_key, "usage": "config"}]
    if traffic_key:
        config["encryption"].append(
            {"algorithm": "RC4", "key": traffic_key, "usage": "communication"})
    config["decoded_strings"] = strings
    config["other"] = {"excluded_language_ids": language_ids}
    if expiry:
        config["other"]["expiry_date"] = expiry
        config["other"]["expiry_date_format"] = EXPIRY_FORMAT
    return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return StealcStealer(data).extract() if len(data) <= MAX_FILE_BYTES else None
    except pefile.PEFormatError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("file", type=Path, help="file to read as data")
    arguments = parser.parse_args()
    if not arguments.file.is_file():
        parser.error(f"not a readable file: {arguments.file}")
    config = extract(arguments.file.read_bytes())
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
