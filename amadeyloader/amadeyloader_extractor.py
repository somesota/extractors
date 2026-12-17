#!/usr/bin/env python3
"""AmadeyLoader config extractor: plaintext hex config block, shift-and-base64 string literals.

Reads the file as data (pefile); nothing is executed. How the sample stores and uses its
config is explained once in README.md.

    python -I amadeyloader_extractor.py FILE

Prints the full config as JSON on stdout. The family uses no dead drop, so there is no --resolve.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import base64
import json
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

import pefile

FAMILY = "AmadeyLoader"  # family name reported in every config
MAX_FILE_BYTES = 8 << 20  # the yara_rule bounds a build below 8 MB
# The 63-character alphabet of the string scheme (letters, digits, a trailing space), stored
# NUL-terminated in .rdata: the cross-build anchor of the family.
STRING_ALPHABET = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "
BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
# The config block: four lowercase-hex literals in a row (string key, mutex, build id, unused).
CONFIG_BLOCK = re.compile(rb"([0-9a-f]{32})\0+([0-9a-f]{32})\0+([0-9a-f]{6})\0+([0-9a-f]{32})\0+")
LITERAL_WINDOW_BYTES = 0x2000  # the encoded literals follow the block (about 3 KB in a known build)
MAX_LITERAL_BYTES = 200
# Shapes of the decoded literals the config is made of.
IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
DOMAIN = r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?!exe$|dll$|php$)[a-z]{2,}"  # not a file name
HOST = re.compile(IPV4 + "|" + DOMAIN)
GATE_PATH = re.compile(r"/[\w/.-]+\.php")
VERSION = re.compile(r"\d+\.\d+")
INSTALL_FOLDER = re.compile(r"[0-9a-f]{10}")
INSTALL_FILE = re.compile(r"[\w-]+\.exe")
PLUGINS_FOLDER_LITERAL = "/Plugins/"  # appended to the gate folder for the plugin downloads
SCREENSHOT_QUERY_LITERAL = "?scr=1"  # appended to the gate URL for the screenshot upload
# The bot speaks plain HTTP through WinINet: InternetConnectA on port 80, POST to the gate,
# GET for plugin downloads.
C2_PROTOCOL = "http"
C2_PORT = 80
PLUGIN_FOLDER_CHARS = 14  # the first 14 characters of the mutex name the %APPDATA% plugin folder
# Install base: %TEMP%, or %USERPROFILE% when the OS code is a server build.
INSTALL_BASES = ("%TEMP%", "%USERPROFILE%")
STRING_SCHEME = "alphabet shift (63 characters, repeating key) then base64"


class AmadeyLoader:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)

    def extract(self) -> Optional[dict]:
        """Config block, then its literals, then shapes; None when not this family."""
        if STRING_ALPHABET + b"\0" not in self.data:
            return None
        found = self.find_config_block()
        if found is None:
            return None
        block, following_bytes = found
        literals = self.read_literals(following_bytes, block[0])
        slots = self.find_c2_slots(literals)
        if not slots:
            return None
        return self.build_config(block, literals, slots)

    def find_config_block(self) -> Optional[Tuple[Tuple[str, ...], bytes]]:
        """The four hex literals of a non-executable section, and the bytes that follow them."""
        for section in self.pe.sections:
            if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                continue
            section_bytes = section.get_data()
            match = CONFIG_BLOCK.search(section_bytes)
            if match:
                block = tuple(value.decode("ascii") for value in match.groups())
                return block, section_bytes[match.end() : match.end() + LITERAL_WINDOW_BYTES]
        return None

    @staticmethod
    def decode_string(encoded: bytes, key: str) -> bytes:
        """Undo the key shift over the 63-character alphabet, then base64 up to the first '='."""
        shifted = bytearray()
        for position, char in enumerate(encoded):
            if char not in STRING_ALPHABET:
                shifted.append(char)  # '=', '+' and '/' are not shifted
                continue
            key_index = STRING_ALPHABET.index(key[position % len(key)].encode())
            shifted.append(STRING_ALPHABET[(STRING_ALPHABET.index(char) - key_index) % 63])
        body = bytes(char for char in shifted.split(b"=")[0] if char in BASE64_ALPHABET)
        if len(body) % 4 == 1:  # six spare bits make no byte; the sample drops them too
            body = body[:-1]
        return base64.b64decode(body + b"=" * (-len(body) % 4))

    def read_literals(self, following_bytes: bytes, key: str) -> List[str]:
        """Decode the NUL-separated literals after the block, up to the first non-text one."""
        literals = []
        for token in following_bytes.split(b"\0"):
            if not token:
                continue
            plaintext = self.decode_string(token, key)
            if not plaintext or len(plaintext) > MAX_LITERAL_BYTES:
                break
            if not all(0x20 <= byte < 0x7F or byte in b"\t\r\n" for byte in plaintext):
                break  # HTTP header literals carry CR LF
            literals.append(plaintext.decode("ascii"))
        return literals

    @staticmethod
    def find_c2_slots(literals: List[str]) -> List[Tuple[str, str]]:
        """(host, gate path) of each C2 slot: the build stores a slot as a host then its path."""
        slots = []
        for host, path in zip(literals, literals[1:]):
            if HOST.fullmatch(host) and GATE_PATH.fullmatch(path) and (host, path) not in slots:
                slots.append((host, path))
        return slots

    @staticmethod
    def first_match(literals: List[str], shape: "re.Pattern") -> Optional[str]:
        """The first literal of that shape (the version precedes any other N.N literal)."""
        return next((text for text in literals if shape.fullmatch(text)), None)

    @staticmethod
    def find_install_name(literals: List[str]) -> Optional[Tuple[str, str]]:
        """(folder, file name) of the install copy: a 10-hex literal followed by an .exe literal."""
        for folder, file_name in zip(literals, literals[1:]):
            if INSTALL_FOLDER.fullmatch(folder) and INSTALL_FILE.fullmatch(file_name):
                return folder, file_name
        return None

    def build_config(self, block, literals: List[str], slots) -> dict:
        """The MACO dict; `other` holds only what has no model field."""
        string_key, mutex, build_id, unused_value = block
        config = {
            "family": FAMILY,
            "identifier": [build_id],
            "mutex": [mutex],
            "encryption": [
                {"algorithm": STRING_SCHEME, "key": string_key, "usage": "config"},
                {"algorithm": "RC4", "key": mutex, "usage": "communication"},
            ],
            "http": [],
            "paths": [{"path": f"%APPDATA%\\{mutex[:PLUGIN_FOLDER_CHARS]}\\", "usage": "plugins"}],
            "decoded_strings": list(dict.fromkeys(literals)),
            "other": {"unused_config_value": unused_value},
        }
        version = self.first_match(literals, VERSION)
        if version:
            config["version"] = version
        for host, path in slots:
            self.add_slot_urls(config["http"], host, path, literals)
        install_name = self.find_install_name(literals)
        if install_name:
            for base in INSTALL_BASES:
                install_path = "\\".join((base,) + install_name)
                config["paths"].append({"path": install_path, "usage": "install"})
        return config

    @staticmethod
    def add_slot_urls(http: list, host: str, path: str, literals: List[str]) -> None:
        """The gate URL of one slot, and the screenshot and plugin URLs the code derives from it."""
        gate = {"protocol": C2_PROTOCOL, "hostname": host, "port": C2_PORT, "path": path}
        http.append({"uri": f"http://{host}{path}", **gate, "method": "POST", "usage": "c2"})
        if SCREENSHOT_QUERY_LITERAL in literals:
            uri = f"http://{host}{path}{SCREENSHOT_QUERY_LITERAL}"
            upload = {**gate, "query": SCREENSHOT_QUERY_LITERAL[1:], "method": "POST"}
            http.append({"uri": uri, **upload, "usage": "upload"})
        if PLUGINS_FOLDER_LITERAL in literals:
            plugins_path = path.rsplit("/", 1)[0] + PLUGINS_FOLDER_LITERAL  # gate file name removed
            plugins = {**gate, "path": plugins_path, "method": "GET"}
            http.append({"uri": f"http://{host}{plugins_path}", **plugins, "usage": "download"})


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return AmadeyLoader(data).extract() if len(data) <= MAX_FILE_BYTES else None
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
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
