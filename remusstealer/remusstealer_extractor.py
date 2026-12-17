#!/usr/bin/env python3
"""RemusStealer config extractor: ChaCha20 C2 table, campaign tag and semaphore, EtherHiding.

Reads the file as data (pefile, pycryptodome); nothing is executed or fetched. How the sample
hides and uses its config is explained once in README.md.

    python -I remusstealer_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

import pefile
from Crypto.Cipher import ChaCha20  # pycryptodome (Crypto namespace), not pycryptodomex

FAMILY = "RemusStealer"  # family name reported in every config
MAX_FILE_BYTES = 2 << 20  # the yara_rule bounds a build below 2 MB
# C2 table: key(32) | nonce(8) | 8 filler | blob of 64-byte slots, key 16-aligned.
TABLE_ALIGNMENT_BYTES = 16
KEY_BYTES = 32
NONCE_OFFSET = 0x20
NONCE_BYTES = 8  # 8-byte nonce: original DJB ChaCha20, 64-bit counter from 0
BLOB_OFFSET = 0x30
SLOT_BYTES = 64  # one URL per slot, NUL then random filler; slot N = keystream block N
MAX_SLOTS = 8  # the known builds hold 3; the first slot that is not a URL ends the table
MIN_DISTINCT_KEY_BYTES = 20  # a random 32-byte key has about 30 distinct bytes: cheap filter
CAMPAIGN_TAG = re.compile(rb"(?<![0-9a-f])[0-9a-f]{32}(?=\x00)")  # semaphore name, `tag=` field
# Single instance: NtCreateSemaphore on this prefix + the tag; a second copy waits up to 600 s.
SEMAPHORE_PREFIX = "\\BaseNamedObjects\\"
# Strings decoded per use by `element[i] ^= (i * K)`, i from 1, K per build.
# Found by a known plaintext prefix: K = first element ^ first crib byte.
ETH_CALL_CRIB = b'{"jsonrpc"'  # 8-bit elements, K 0x5d, 0x34, 0x24 in the known builds
RPC_URL_CRIB = b"https://"  # 16-bit elements, K 0xf1d0, 0x6331, 0x3bb3 in the known builds
MAX_ENCODED_ELEMENTS = 256
CONTRACT = re.compile(r'"to":"(0x[0-9a-fA-F]{40})"')
SELECTOR = re.compile(r'"data":"(0x[0-9a-fA-F]{8})"')
# Roles in other.url_roles, worded as in the family's indicator schema.
ROLE_C2_SLOT = "live C2, slot{} of {}, slots tried in order"
ROLE_RPC = "dead drop resolver, legitimate public Ethereum RPC"
ROLE_UNKNOWN = "unclassified: no known code path gives this URL a role"


class RemusStealer:
    def __init__(self, data: bytes):
        self.data = data
        pe = pefile.PE(data=data, fast_load=True)
        # .rdata holds the table, the tag and the encoded strings: every non-executable section.
        self.data_sections = [
            (section.PointerToRawData, section.get_data())
            for section in pe.sections
            if not section.Characteristics & 0x20000000  # IMAGE_SCN_MEM_EXECUTE
        ]

    def extract(self) -> Optional[dict]:
        """C2 table first (it identifies the family), then tag and EtherHiding; None if absent."""
        table_offset = self.find_c2_table()
        if table_offset is None:
            return None
        key, nonce, urls = self.decrypt_c2_urls(table_offset)
        if not urls:
            return None
        config = self.build_config(urls, key, nonce, self.find_campaign_tag())
        self.add_etherhiding(config, self.find_index_xor_strings(ETH_CALL_CRIB, 1))
        self.add_https_strings(config, self.find_index_xor_strings(RPC_URL_CRIB, 2))
        return config

    # ---- 1. C2 table: found by shape, decrypted with ChaCha20 ----------------------------------
    def find_c2_table(self) -> Optional[int]:
        """File offset of the first key whose slot 0 decrypts to `http` (2**-32 by chance)."""
        for section_offset, section_data in self.data_sections:
            last_start = len(section_data) - BLOB_OFFSET - SLOT_BYTES
            for start in range(0, last_start + 1, TABLE_ALIGNMENT_BYTES):
                key = section_data[start : start + KEY_BYTES]
                if len(set(key)) < MIN_DISTINCT_KEY_BYTES:
                    continue
                nonce = section_data[start + NONCE_OFFSET : start + NONCE_OFFSET + NONCE_BYTES]
                first_slot = section_data[start + BLOB_OFFSET : start + BLOB_OFFSET + SLOT_BYTES]
                if ChaCha20.new(key=key, nonce=nonce).decrypt(first_slot).startswith(b"http"):
                    return section_offset + start
        return None

    def decrypt_c2_urls(self, table_offset: int) -> Tuple[bytes, bytes, List[str]]:
        """Key, nonce and the URL of each slot, up to the first slot that is not a URL."""
        key = self.data[table_offset : table_offset + KEY_BYTES]
        nonce_start = table_offset + NONCE_OFFSET
        nonce = self.data[nonce_start : nonce_start + NONCE_BYTES]
        blob_start = table_offset + BLOB_OFFSET
        blob = self.data[blob_start : blob_start + MAX_SLOTS * SLOT_BYTES]
        plain = ChaCha20.new(key=key, nonce=nonce).decrypt(blob)  # one stream: slot N = block N
        urls = []
        for slot_start in range(0, len(plain) - SLOT_BYTES + 1, SLOT_BYTES):
            text = plain[slot_start : slot_start + SLOT_BYTES].split(b"\x00")[0]
            if not text.startswith(b"http") or not all(0x20 <= byte < 0x7F for byte in text):
                break
            urls.append(text.decode("ascii"))
        return key, nonce, urls

    # ---- 2. Campaign tag and per-use encoded strings -------------------------------------------
    def find_campaign_tag(self) -> Optional[str]:
        """The first NUL-terminated 32-lowercase-hex string of the data sections."""
        for _, section_data in self.data_sections:
            match = CAMPAIGN_TAG.search(section_data)
            if match:
                return match.group().decode("ascii")
        return None

    def find_index_xor_strings(self, crib: bytes, width: int) -> List[Tuple[str, int]]:
        """(text, K) of every string encoded `element[i] ^= i * K` that starts with the crib."""
        found = []
        for _, section_data in self.data_sections:
            for phase in range(width):  # a string may start at any byte offset
                elements = read_elements(section_data[phase:], width)
                for start in range(len(elements) - len(crib)):
                    multiplier = elements[start] ^ crib[0]
                    if multiplier == 0:
                        continue
                    window = elements[start : start + MAX_ENCODED_ELEMENTS]
                    if decode_index_xor(window[: len(crib)], multiplier, width) != crib:
                        continue
                    text = decode_index_xor(window, multiplier, width).split(b"\x00")[0]
                    found.append((text.decode("latin-1"), multiplier))
        return found

    # ---- 3. MACO config ------------------------------------------------------------------------
    @staticmethod
    def build_config(urls: List[str], key: bytes, nonce: bytes, tag: Optional[str]) -> dict:
        """The MACO dict of the C2 table and tag; `other` holds only what has no model field."""
        config = {"family": FAMILY, "http": [], "other": {"url_roles": {}}}
        config["encryption"] = [
            {"algorithm": "ChaCha20", "key": key.hex(), "nonce": nonce.hex(), "usage": "config"}
        ]
        for slot_index, url in enumerate(urls):
            add_http(config, url, "c2", ROLE_C2_SLOT.format(slot_index, len(urls)))
        if tag:
            config["campaign_id"] = [tag]
            config["mutex"] = [SEMAPHORE_PREFIX + tag]  # a semaphore: MACO has no closer field
        return config

    @staticmethod
    def add_etherhiding(config: dict, bodies: List[Tuple[str, int]]) -> None:
        """Contract and selector of the eth_call body, and its XOR key."""
        for text, multiplier in bodies:
            contract, selector = CONTRACT.search(text), SELECTOR.search(text)
            if contract and selector:
                selector_hex = selector.group(1).lower()
                etherhiding = {"contract": contract.group(1), "selector": selector_hex}
                config["other"]["etherhiding"] = etherhiding
                add_index_xor_key(config, multiplier, 8, "string XOR key, eth_call body")

    @staticmethod
    def add_https_strings(config: dict, https_strings: List[Tuple[str, int]]) -> None:
        """The encoded https URL: the EtherHiding RPC host when it is the only one."""
        is_rpc_host = len(https_strings) == 1 and "etherhiding" in config["other"]
        for text, multiplier in https_strings:
            usage = "dead_drop_resolver" if is_rpc_host else "other"
            add_http(config, text, usage, ROLE_RPC if is_rpc_host else ROLE_UNKNOWN)
            add_index_xor_key(config, multiplier, 16, "string XOR key, RPC URL")


def read_elements(raw: bytes, width: int) -> List[int]:
    """Little-endian elements of `width` bytes (trailing partial element dropped)."""
    element_format = "<" + {1: "B", 2: "H"}[width]
    usable = raw[: len(raw) - len(raw) % width]
    return [value for (value,) in struct.iter_unpack(element_format, usable)]


def decode_index_xor(elements: List[int], multiplier: int, width: int) -> bytes:
    """`element[i] ^ (i * K)`, i from 1, as bytes (an element above 0xff decodes to '?')."""
    mask = (1 << 8 * width) - 1
    decoded = [element ^ (index * multiplier & mask) for index, element in enumerate(elements, 1)]
    return bytes(value if value < 0x100 else 0x3F for value in decoded)


def add_index_xor_key(config: dict, multiplier: int, element_bits: int, what: str) -> None:
    mode = f"element[i] ^= i * key, {element_bits}-bit elements, i from 1 ({what})"
    entry = {"algorithm": "xor", "key": hex(multiplier), "mode": mode, "usage": "config"}
    config["encryption"].append(entry)


def add_http(config: dict, url: str, usage: str, role: str) -> None:
    """One http entry and the reason for its usage in other.url_roles."""
    parts = urlsplit(url)
    entry = {"uri": url, "protocol": parts.scheme, "hostname": parts.hostname, "usage": usage}
    port = parts.netloc.rpartition(":")[2]
    if port.isdigit() and int(port) < 0x10000:  # urlsplit raises on a hostile port: read it here
        entry["port"] = int(port)
    if parts.path:
        entry["path"] = parts.path
    config["http"].append(entry)
    config["other"]["url_roles"][url] = role


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return RemusStealer(data).extract() if len(data) <= MAX_FILE_BYTES else None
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
