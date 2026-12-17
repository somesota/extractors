#!/usr/bin/env python3
"""TarnRat config extractor: HVNC WebSocket agent and its browser-key helper DLL. Static only.

Reads the file as data (pefile, cryptography); nothing is executed or fetched. The agent keeps its
configuration in small encrypted string records, each decoded with its own xorshift64 keystream;
the port is an immediate of the defaults routine; the operator's Ed25519 signing key is the 32
bytes under which the file's own trailing signature verifies; the appended stub carries a `PGD1`
header and an RC4 key; the helper DLL sits in the agent image as a plain PE. Given the helper DLL
alone, the extractor reports its export names and browser process-name block. README.md explains
each mechanism once.

    python -I tarnrat_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import hashlib
import ipaddress
import json
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional

import pefile
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FAMILY = "TarnRat"
MAX_FILE_BYTES = 8 << 20  # the yara_rule bounds a build below 8 MB (known agent: 1.9 MB)
UINT64_MASK = (1 << 64) - 1
# String record {u32 seed; ct[n]; u8 done}: state = seed ^ mixer; per byte s ^= s<<13,
# s ^= s>>7, s ^= s<<17, key byte = bits 24-31. Records sit in 16-byte slots of a writable
# section (decoded in place at run time), zero padded after the done flag.
STRING_SEED_MIXER = 0x9E3779B97F4A7C15
RECORD_ALIGNMENT_BYTES = 16
MAX_RECORD_BYTES = 512  # longest record of the known build: 0x80 bytes
ASCII_RECORD = re.compile(rb"([\x20-\x7e]+)\x00")
WIDE_RECORD = re.compile(rb"((?:[\x20-\x7e]\x00)+)\x00\x00")
WRITABLE_SECTION = 0x80000000
EXECUTABLE_SECTION = 0x20000000
# Defaults routine: mov eax, <port>; lea r9, [rip+host record]; mov [rbx+0x20], ax.
PORT_ANCHOR = re.compile(rb"\xb8(....)\x4c\x8d\x0d....\x66\x89\x43\x20", re.DOTALL)
# The verify routine takes the key by address as third or fourth argument: lea r8|r9, [rip+key].
KEY_ARGUMENT_LEA = re.compile(rb"\x4c\x8d[\x05\x0d](....)", re.DOTALL)
MAX_KEY_CANDIDATES = 8192
ED25519_KEY_BYTES = 32
SIGNATURE_BYTES = 64  # pure Ed25519 over the whole file before its last 64 bytes
STUB_HEADER_MAGIC = b"PGD1"  # then an unread u32, then the 16-byte RC4 key
STUB_KEY_OFFSET = 8
STUB_RC4_KEY_BYTES = 16
INSTALL_FOLDER_PREFIX = "%LOCALAPPDATA%\\"  # the install folder is named after the build tag
TOKEN_SHAPE = re.compile(r"(?=.*\d)(?=.*[g-z])[a-z0-9]{12,32}")  # neither hex nor a plain word
HOST_SHAPE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.(?!dll$|exe$)[a-z]{2,}")  # not a module
IPV4_SHAPE = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
PIN_SHAPE = re.compile(r"[0-9a-f]{64}")
PROCESS_NAME_BLOCK = re.compile(rb"(?:[a-z0-9_-]{2,32}\.exe\x00){2,}")  # NUL-separated names
IMAGE_FILE_DLL = 0x2000
# Role of each value whose MACO field has no room for one, worded as in the indicator schema.
ROLES = {
    "http": "live C2 on the port given in the entry; path = WebSocket upgrade path",
    "password": "build token, body of the first type 2 message after the upgrade",
    "identifier": "build tag, also version-info name",
}


class TarnRat:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)

    def extract(self) -> Optional[dict]:
        """Agent: strings, port, keys, carried helper. Helper DLL alone: its own facts."""
        config = agent_fields(self.string_records(), self.default_port())
        if "http" not in config:
            helper = helper_facts(self.data)
            return {"family": FAMILY, "other": helper} if helper else None
        encryption = config.setdefault("encryption", [])
        encryption += [entry for entry in (self.signing_key(), self.stub_rc4_key()) if entry]
        other = {}
        helper_dll = self.embedded_dll()
        if helper_dll:
            other = helper_facts(helper_dll)
            other["helper_dll_sha256"] = hashlib.sha256(helper_dll).hexdigest()
        other["roles"] = {field: ROLES[field] for field in ROLES if field in config}
        return {"family": FAMILY, "category": ["rat"], **config, "other": other}

    # ---- 1. Agent strings and port -------------------------------------------------------------
    def string_records(self) -> List[tuple]:
        """(encoding, text) of every slot of a writable section that decodes as a record."""
        records = []
        for section in self.pe.sections:
            if not section.Characteristics & WRITABLE_SECTION:
                continue
            raw = section.get_data()
            for offset in range(0, len(raw) - 8, RECORD_ALIGNMENT_BYTES):
                record = decode_record(raw[offset : offset + MAX_RECORD_BYTES])
                if record:
                    records.append(record)
        return records

    def default_port(self) -> Optional[int]:
        matches = PORT_ANCHOR.findall(self.data)
        if len(matches) != 1:
            return None
        return struct.unpack("<I", matches[0])[0]

    # ---- 2. Keys: operator signing key, stub RC4 key ------------------------------------------
    def signing_key(self) -> Optional[dict]:
        """The lea r8|r9 target under which the trailing 64 bytes verify the rest of the file."""
        message, signature = self.data[:-SIGNATURE_BYTES], self.data[-SIGNATURE_BYTES:]
        for target in sorted(self.key_argument_targets())[:MAX_KEY_CANDIDATES]:
            try:
                candidate = self.pe.get_data(target, ED25519_KEY_BYTES)
            except pefile.PEFormatError:  # a target outside every section
                continue
            if len(candidate) == ED25519_KEY_BYTES and verifies(candidate, signature, message):
                return {
                    "algorithm": "Ed25519",
                    "public_key": candidate.hex(),
                    "mode": "Ed25519 key verifying `--load` containers and updates",
                    "usage": "binary",
                }
        return None

    def key_argument_targets(self) -> set:
        """RVAs loaded by lea r8|r9, [rip+disp32] in the executable sections."""
        image_size = self.pe.OPTIONAL_HEADER.SizeOfImage
        targets = set()
        for section in self.pe.sections:
            if not section.Characteristics & EXECUTABLE_SECTION:
                continue
            for match in KEY_ARGUMENT_LEA.finditer(section.get_data()):
                target = section.VirtualAddress + match.end() + struct.unpack("<i", match[1])[0]
                if 0 < target < image_size - ED25519_KEY_BYTES:
                    targets.add(target)
        return targets

    def stub_rc4_key(self) -> Optional[dict]:
        start = self.data.rfind(STUB_HEADER_MAGIC)
        key = self.data[start + STUB_KEY_OFFSET : start + STUB_KEY_OFFSET + STUB_RC4_KEY_BYTES]
        if start <= 0 or len(key) != STUB_RC4_KEY_BYTES:
            return None
        return {"algorithm": "RC4", "key": key.hex(), "mode": "stub RC4 key, per build",
                "usage": "binary"}

    # ---- 3. Helper DLL carried in the agent image ----------------------------------------------
    def embedded_dll(self) -> Optional[bytes]:
        """The first DLL after the agent's own header whose last section ends inside the file."""
        for match in re.finditer(rb"MZ", self.data[1:]):
            start = match.start() + 1
            header = self.data[start + 0x3C : start + 0x40]
            if len(header) < 4:
                continue
            pe_offset = start + struct.unpack("<I", header)[0]
            if self.data[pe_offset : pe_offset + 4] != b"PE\0\0":
                continue
            try:
                inner = pefile.PE(data=self.data[start:], fast_load=True)
            except pefile.PEFormatError:
                continue
            end = start + max(s.PointerToRawData + s.SizeOfRawData for s in inner.sections)
            if inner.FILE_HEADER.Characteristics & IMAGE_FILE_DLL and end <= len(self.data):
                return self.data[start:end]
        return None


def decrypt_record(slot: bytes) -> bytes:
    """Xor the bytes after the u32 seed with the record's xorshift64 keystream."""
    state = (struct.unpack_from("<I", slot)[0] ^ STRING_SEED_MIXER) & UINT64_MASK
    plain = bytearray()
    for cipher_byte in slot[4:]:
        state ^= (state << 13) & UINT64_MASK
        state ^= state >> 7
        state ^= (state << 17) & UINT64_MASK
        plain.append(cipher_byte ^ (state >> 24) & 0xFF)
    return bytes(plain)


def decode_record(slot: bytes) -> Optional[tuple]:
    """(encoding, text) when the slot decodes to printable ASCII or UTF-16LE ended by its NUL,
    followed by the zero done flag and zero padding up to the next slot; else None."""
    plain = decrypt_record(slot)
    wide = WIDE_RECORD.match(plain)
    narrow = ASCII_RECORD.match(plain)
    if wide:
        encoding, text, ciphertext_length = "utf-16le", wide[1].decode("utf-16-le"), wide.end()
    elif narrow:
        encoding, text, ciphertext_length = "ascii", narrow[1].decode("ascii"), narrow.end()
    else:
        return None
    done_flag = 4 + ciphertext_length
    slot_end = -(-(done_flag + 1) // RECORD_ALIGNMENT_BYTES) * RECORD_ALIGNMENT_BYTES
    if slot_end > len(slot) or any(slot[done_flag:slot_end]):
        return None
    return encoding, text


def verifies(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def helper_facts(helper: bytes) -> dict:
    """Export names by role (code export = thread routine, data export = mailbox) and the
    browser process-name block, names in order with `\\0` written between them."""
    pe = pefile.PE(data=helper, fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    blocks = PROCESS_NAME_BLOCK.findall(helper)
    if exports is None or exports.name is None or len(blocks) != 1:
        return {}
    facts = {"helper_dll_name": exports.name.decode("ascii", "replace")}
    for symbol in exports.symbols:
        section = pe.get_section_by_rva(symbol.address)
        if symbol.name is None or section is None:
            continue
        is_code = section.Characteristics & EXECUTABLE_SECTION
        role = "helper_bootstrap_export" if is_code else "helper_mailbox_export"
        facts[role] = symbol.name.decode("ascii", "replace")
    facts["browser_process_name_block"] = blocks[0].rstrip(b"\0").decode().replace("\0", "\\0")
    return facts


# ---- 4. MACO fields from the decoded records ---------------------------------------------------
def agent_fields(records: List[tuple], port: Optional[int]) -> dict:
    """Every value of a known shape is kept. An IPv4 record that is not globally routable is
    the builder's documentation-range placeholder, not infrastructure."""
    values = sorted({text for _encoding, text in records})
    ascii_values = sorted({text for encoding, text in records if encoding == "ascii"})
    path = next((value for value in values if value.startswith("/")), "")
    http = []
    for host in filter(HOST_SHAPE.fullmatch, ascii_values):
        entry = {"uri": f"wss://{host}{path}", "protocol": "wss", "hostname": host}
        if port:
            entry["port"] = port
        http.append({**entry, "path": path, "usage": "c2"})
    for address in filter(IPV4_SHAPE.fullmatch, ascii_values):
        if ipaddress.ip_address(address).is_global:
            http.append({"hostname": address, "usage": "other"})
    pins = list(filter(PIN_SHAPE.fullmatch, values))
    fields = {
        "http": http,
        "password": list(filter(TOKEN_SHAPE.fullmatch, values)),
        "identifier": [build_tag(value) for value in values if build_tag(value)],
        "encryption": [
            {"algorithm": "TLS", "constants": pins, "usage": "communication",
             "mode": "pinned SHA-256 of the C2 SubjectPublicKeyInfo"}
        ] if pins else [],
    }
    return {field: value for field, value in fields.items() if value}


def build_tag(value: str) -> str:
    """`%LOCALAPPDATA%\\<tag>` (the install folder record) gives the tag, anything else ''."""
    tag = value[len(INSTALL_FOLDER_PREFIX) :] if value.startswith(INSTALL_FOLDER_PREFIX) else ""
    return "" if "\\" in tag else tag


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES or data[:2] != b"MZ":
        return None
    try:
        return TarnRat(data).extract()
    except (pefile.PEFormatError, struct.error, ValueError):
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
