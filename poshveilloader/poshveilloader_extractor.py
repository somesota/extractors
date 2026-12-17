#!/usr/bin/env python3
"""PoshVeilLoader config extractor: next-stage script URL and the hidden PowerShell command line.

Reads the file as data (pefile); nothing is executed and nothing is fetched. The values are
plaintext Rust format literals in a 64-bit PE; how they are laid out is explained in README.md.

    python -I poshveilloader_extractor.py FILE

Prints the config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit

import pefile

FAMILY = "PoshVeilLoader"  # family name reported in every config
MAX_FILE_BYTES = 2 << 20  # the yara_rule bounds a build below 2 MB
# rustc format template pieces: 0x01-0x7F = literal of that many bytes; 0xC0 N = one argument
# slot then a literal of N bytes; 0x00 = end. Any other tag means "not a template here".
PIECE_END = 0x00
PIECE_MAX_LITERAL_LENGTH = 0x7F
PIECE_ARGUMENT_THEN_LITERAL = 0xC0
MAX_TEMPLATE_BYTES = 512  # the known command template is 84 bytes
MAX_ANCHOR_HITS = 64
COMMAND_LINE_ANCHOR = b"| iex"  # tail of "iwr '<url>' -UseBasicParsing | iex"
POWERSHELL_PATH_ANCHOR = b"powershell.exe"
# What the sample puts in each slot: the PowerShell path built from GetSystemDirectoryW, then
# the script URL; the path template's single slot is the system directory.
COMMAND_LINE_SLOT_ROLES = ["powershell_path", "url"]
POWERSHELL_PATH_SLOT_ROLES = ["system_directory"]
URL_START = re.compile(rb"https?://")
URL_CHARACTERS = re.compile(rb"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
MAX_URLS = 32
MAX_URL_LENGTH = 2048
STR_SLICE = struct.Struct("<QQ")  # a Rust &str in the image: {u64 pointer, u64 length}
ROLE_SCRIPT_URL = (
    "next-stage script: the hidden powershell.exe child downloads it with Invoke-WebRequest "
    "over HTTPS and runs the body with Invoke-Expression; the program itself has no network code"
)
ROLE_UNREFERENCED_URL = "unclassified: no Rust string slice points at this URL"


class PoshVeilLoader:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase

    def extract(self) -> Optional[dict]:
        """Command line template first (the family gate), then every URL; None if absent."""
        amd64 = pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]
        if self.pe.FILE_HEADER.Machine != amd64:
            return None
        command_line = self.find_template(COMMAND_LINE_ANCHOR, COMMAND_LINE_SLOT_ROLES)
        if command_line is None:
            return None
        config = {
            "family": FAMILY,
            "category": ["downloader"],
            "http": [],
            "other": {"command_line_template": command_line, "url_roles": {}},
        }
        path = self.find_template(POWERSHELL_PATH_ANCHOR, POWERSHELL_PATH_SLOT_ROLES)
        if path is not None:
            config["other"]["powershell_path_template"] = path
        for url, referenced in self.find_urls():
            self.add_url(config, url, referenced)
        return config

    # ---- format templates ----------------------------------------------------------------------
    @staticmethod
    def parse_template(data: bytes, start: int) -> Optional[list]:
        """Template pieces from `start` (a literal, or None for a slot), up to the end tag."""
        pieces = []
        position = start
        while position < len(data) and position - start < MAX_TEMPLATE_BYTES:
            tag = data[position]
            if tag == PIECE_END:
                return pieces
            if tag == PIECE_ARGUMENT_THEN_LITERAL and position + 1 < len(data):
                pieces.append(None)
                length = data[position + 1]
                position += 2
            elif tag <= PIECE_MAX_LITERAL_LENGTH:
                length = tag
                position += 1
            else:
                return None
            literal = data[position : position + length]
            if len(literal) != length or not all(0x20 <= byte < 0x7F for byte in literal):
                return None
            pieces.append(literal.decode("ascii"))
            position += length
        return None

    def find_template(self, anchor: bytes, slot_roles: List[str]) -> Optional[str]:
        """First template with a slot whose text holds `anchor`, rendered with {role} slots."""
        for section in self.pe.sections:
            data = section.get_data()
            anchors = [hit.start() for hit in re.finditer(re.escape(anchor), data)]
            for anchor_offset in anchors[:MAX_ANCHOR_HITS]:
                pieces = self.template_before(data, anchor_offset, anchor)
                if pieces:
                    return self.render_template(pieces, slot_roles)
        return None

    def template_before(self, data: bytes, anchor_offset: int, anchor: bytes) -> Optional[list]:
        """Pieces of the first template starting before the anchor that holds it and a slot."""
        for start in range(max(0, anchor_offset - MAX_TEMPLATE_BYTES), anchor_offset):
            pieces = self.parse_template(data, start)
            text = "".join(piece for piece in pieces or [] if piece)
            if pieces and None in pieces and anchor.decode() in text:
                return pieces
        return None

    @staticmethod
    def render_template(pieces: list, slot_roles: List[str]) -> str:
        """Join the pieces, each slot written {role} (or {index} if the slot count differs)."""
        slot_count = pieces.count(None)
        roles = slot_roles if len(slot_roles) == slot_count else [str(i) for i in range(slot_count)]
        text = []
        slot_index = 0
        for piece in pieces:
            if piece is None:
                text.append("{" + roles[slot_index] + "}")
                slot_index += 1
            else:
                text.append(piece)
        return "".join(text)

    # ---- URLs ------------------------------------------------------------------------------------
    def find_urls(self) -> List[tuple]:
        """(url, referenced) for each http(s) URL in a section; exact end from its &str slice."""
        found = []
        for section in self.pe.sections:
            data = section.get_data()
            section_va = self.image_base + section.VirtualAddress
            for match in list(URL_START.finditer(data))[:MAX_URLS]:
                length = self.str_slice_length(section_va + match.start())
                referenced = length is not None
                if not referenced:
                    length = URL_CHARACTERS.match(data, match.start()).end() - match.start()
                raw = data[match.start() : match.start() + length]
                if all(0x21 <= byte < 0x7F for byte in raw):
                    found.append((raw.decode("ascii"), referenced))
        return list(dict.fromkeys(found))

    def str_slice_length(self, url_va: int) -> Optional[int]:
        """Length of a Rust &str {pointer, length} that points at `url_va`, or None."""
        pointer = struct.pack("<Q", url_va)
        for hit in list(re.finditer(re.escape(pointer), self.data))[:MAX_URLS]:
            raw = self.data[hit.start() : hit.start() + STR_SLICE.size]
            if len(raw) == STR_SLICE.size:
                _, length = STR_SLICE.unpack(raw)
                if len("http://x") <= length <= MAX_URL_LENGTH:
                    return length
        return None

    @staticmethod
    def add_url(config: dict, url: str, referenced: bool) -> None:
        """One http entry; the URL a Rust slice feeds to the command line is the script download."""
        parts = urlsplit(url)
        entry = {"uri": url, "protocol": parts.scheme, "hostname": parts.hostname}
        if parts.path:
            entry["path"] = parts.path
        if referenced:
            entry["method"] = "GET"
        entry["usage"] = "download" if referenced else "other"
        config["http"].append(entry)
        config["other"]["url_roles"][url] = ROLE_SCRIPT_URL if referenced else ROLE_UNREFERENCED_URL


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return PoshVeilLoader(data).extract() if len(data) <= MAX_FILE_BYTES else None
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
    config = extract(arguments.file.read_bytes()[: MAX_FILE_BYTES + 1])
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
