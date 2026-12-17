#!/usr/bin/env python3
"""MuzzleLoader config extractor: AES-256-CTR protected strings of a Zig x64 BYOVD loader.

Reads the file as data (pefile, capstone, pycryptodomex); nothing is executed. How the sample
protects and uses its strings is explained once in README.md.

    python -I muzzleloader_extractor.py FILE

Prints the full config as JSON on stdout. The family uses no dead drop, so there is no --resolve.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

import capstone
import pefile
from capstone import x86
from Cryptodome.Cipher import AES

FAMILY = "MuzzleLoader"  # family name reported in every config
AMD64_MACHINE = 0x8664
EXECUTE_FLAG = pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]
MAX_FILE_BYTES = 2 << 20  # the yara_rule bounds a build below 2 MB
# Decryptor prologue: mov edi, [r9] (the 4-byte salt); movups xmm0, [rip+disp] (upper half of
# the 32-byte key base). Every copy of the decryptor starts its body with it.
DECRYPTOR_ANCHOR = re.compile(rb"\x41\x8b\x39\x0f\x10\x05(.{4})", re.DOTALL)
ANCHOR_END_OF_MOVUPS = 10  # the rip-relative displacement counts from here
KEY_BASE_BYTES = 32
SALT_BYTES = 4
STRING_ID_STACK_OFFSET = 0x20  # fifth argument of the decryptor, [rsp+0x20] at the call
CALL_SITE_WINDOW = 40  # instructions read back from a call; the argument setup is shorter
MAX_STRING_BYTES = 0x200
# Security-driver table: entries {u64 ciphertext VA, u64 length, u32 string id, 4-byte salt}
# with consecutive ids, decrypted by a loop instead of literal call sites.
TABLE_ENTRY = struct.Struct("<QQI4s")
MIN_TABLE_ENTRIES = 4
MAX_TABLE_ENTRIES = 256
PLAINTEXT_URL = re.compile(rb"https?://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{1,5})?/[\x21-\x7e]*", re.I)
# Shapes of the decrypted strings the config is made of.
URL = re.compile(r"https?://[^\s/]+(/\S*)?")
HEADER = re.compile(r"([A-Za-z][A-Za-z0-9-]+): (.+)\r\n")
USER_AGENT = re.compile(r"[A-Za-z][A-Za-z-]+/[0-9.]+")
HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}")
SYMBOL_PATH = re.compile(r"/\S*symbols/")
DEVICE = re.compile(r"\\\\\.\\\S+")
FLAG = re.compile(r"--?[a-z][a-z-]*")
MONIKER = re.compile(r"Elevation:\S+")
ROLE_DOWNLOAD = (
    "next-stage download: WinHTTP GET with the decrypted header and an empty User-Agent; the body"
    " runs as an EXE, an MSI, a footer-tagged container or shellcode"
)
ROLE_SYMBOL_SERVER = (
    "legitimate Microsoft symbol server: kernel PDB download to resolve kernel offsets, not"
    " operator infrastructure"
)
ROLE_PLAINTEXT = "plaintext URL in a section: no known code path gives it a role"
STRING_SCHEME = (
    "AES-256-CTR per string: key = SHA256(key base || 4-byte salt), counter block ="
    " SHA256(salt || string id u32le)[:16], 128-bit big-endian increment"
)


def decrypt_string(key_base: bytes, ciphertext: bytes, salt: bytes, string_id: int) -> str:
    """One protected string, as the sample's decryptor does it; '' when not text."""
    key = hashlib.sha256(key_base + salt).digest()
    counter = hashlib.sha256(salt + struct.pack("<I", string_id)).digest()[:16]
    plain = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=counter).decrypt(ciphertext)
    text = plain.decode("ascii", "replace")
    return text if text.rstrip("\r\n").isprintable() else ""


def read_call_arguments(window: list) -> Optional[tuple]:
    """(rdx ciphertext, r8 length, r9 salt, [rsp+0x20] id) as the compiler sets them before a call.

    Forms seen: lea reg, [rip+x]; mov reg, imm; push imm / pop reg; mov reg, reg;
    mov dword [rsp+0x20], imm; and dword [rsp+0x20], 0 (id 0).
    """
    registers: Dict[int, Optional[int]] = {}
    pushed: List[int] = []
    string_id = None
    for instruction in window:
        operands = instruction.operands
        if instruction.id == x86.X86_INS_PUSH and operands[0].type == x86.X86_OP_IMM:
            pushed.append(operands[0].imm)
        elif instruction.id == x86.X86_INS_POP and pushed:
            registers[operands[0].reg] = pushed.pop()
        elif is_string_id_store(instruction):
            string_id = operands[1].imm
        else:
            track_register_write(instruction, registers)
    length = registers.get(x86.X86_REG_R8, registers.get(x86.X86_REG_R8D))
    arguments = (registers.get(x86.X86_REG_RDX), length, registers.get(x86.X86_REG_R9), string_id)
    return None if None in arguments else arguments


def is_string_id_store(instruction) -> bool:
    """mov dword [rsp+0x20], imm, or and dword [rsp+0x20], 0 (the compiler's way to store id 0)."""
    if instruction.id not in (x86.X86_INS_MOV, x86.X86_INS_AND) or len(instruction.operands) != 2:
        return False
    target, source = instruction.operands
    if target.type != x86.X86_OP_MEM or source.type != x86.X86_OP_IMM:
        return False
    if instruction.id == x86.X86_INS_AND and source.imm != 0:
        return False
    return target.mem.base == x86.X86_REG_RSP and target.mem.disp == STRING_ID_STACK_OFFSET


def track_register_write(instruction, registers: Dict[int, Optional[int]]) -> None:
    """Value a mov or lea writes to a register: a rip-relative address, an immediate, a copy."""
    if instruction.id not in (x86.X86_INS_MOV, x86.X86_INS_LEA) or len(instruction.operands) != 2:
        return
    target, source = instruction.operands
    if target.type != x86.X86_OP_REG:
        return
    value = None
    if instruction.id == x86.X86_INS_LEA and source.mem.base == x86.X86_REG_RIP:
        value = instruction.address + instruction.size + source.mem.disp
    elif source.type == x86.X86_OP_IMM:
        value = source.imm
    elif source.type == x86.X86_OP_REG:
        value = registers.get(source.reg)
    registers[target.reg] = value


class MuzzleLoader:
    def __init__(self, data: bytes):
        self.pe = pefile.PE(data=data, fast_load=True)
        exception = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]
        self.pe.parse_data_directories(directories=[exception])
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.code = [s for s in self.pe.sections if s.Characteristics & EXECUTE_FLAG]
        self.data_sections = [s for s in self.pe.sections if not s.Characteristics & EXECUTE_FLAG]

    def extract(self) -> Optional[dict]:
        """Decryptors, call sites, driver table, then shapes; None when not this family."""
        if self.pe.FILE_HEADER.Machine != AMD64_MACHINE:
            return None
        decryptors = self.find_decryptors()
        if not decryptors:
            return None
        strings = self.decrypt_call_sites(decryptors)
        key_base = Counter(decryptors.values()).most_common(1)[0][0]
        drivers = self.decrypt_driver_table(key_base)
        if not strings and not drivers:
            return None
        return self.build_config(strings, drivers, key_base, self.read_plaintext_urls())

    def read(self, va: int, length: int) -> bytes:
        """Bytes at a virtual address; ValueError when they are not all in the file."""
        try:
            data = self.pe.get_data(va - self.image_base, length)
        except pefile.PEFormatError as error:
            raise ValueError(f"no data at {va:#x}") from error
        if len(data) != length:
            raise ValueError(f"short read at {va:#x}")
        return data

    def find_decryptors(self) -> Dict[int, bytes]:
        """Start VA of each decryptor copy (its .pdata function) -> the key base it loads."""
        functions = getattr(self.pe, "DIRECTORY_ENTRY_EXCEPTION", [])
        decryptors = {}
        for section in self.code:
            for match in DECRYPTOR_ANCHOR.finditer(section.get_data()):
                rva = section.VirtualAddress + match.start()
                upper_half_va = (
                    self.image_base + rva + ANCHOR_END_OF_MOVUPS + struct.unpack("<i", match[1])[0]
                )
                starts = [
                    entry.struct.BeginAddress
                    for entry in functions
                    if entry.struct.BeginAddress <= rva < entry.struct.EndAddress
                ]
                if starts:
                    key_base = self.read(upper_half_va - 16, KEY_BASE_BYTES)
                    decryptors[self.image_base + starts[0]] = key_base
        return decryptors

    def decryptor_calls(self, decryptors: Dict[int, bytes]) -> List[tuple]:
        """(decryptor VA, the instructions before the call) for each direct call to a decryptor."""
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        disassembler.detail = True
        calls = []
        for section in self.code:
            code = section.get_data()[: section.Misc_VirtualSize]
            instructions = list(disassembler.disasm(code, self.image_base + section.VirtualAddress))
            previous_call = 0
            for index, instruction in enumerate(instructions):
                target = instruction.operands[0] if instruction.id == x86.X86_INS_CALL else None
                if target is None or target.type != x86.X86_OP_IMM or target.imm not in decryptors:
                    continue
                window = instructions[max(previous_call, index - CALL_SITE_WINDOW) : index]
                calls.append((target.imm, window))
                previous_call = index
        return calls

    def decrypt_call_sites(self, decryptors: Dict[int, bytes]) -> List[str]:
        """Each call with literal arguments, decrypted with its decryptor's key base."""
        strings = []
        for decryptor_va, window in self.decryptor_calls(decryptors):
            arguments = read_call_arguments(window)
            if arguments is None:
                continue  # the driver-table loop passes registers: read by shape instead
            ciphertext_va, length, salt_va, string_id = arguments
            if not 0 < length <= MAX_STRING_BYTES:
                continue
            ciphertext = self.read(ciphertext_va, length)
            salt = self.read(salt_va, SALT_BYTES)
            strings.append(decrypt_string(decryptors[decryptor_va], ciphertext, salt, string_id))
        return [text for text in strings if text]

    def decrypt_driver_table(self, key_base: bytes) -> List[str]:
        """The longest run of table entries with consecutive ids that all decrypt to text."""
        best: List[str] = []
        for section in self.data_sections:
            raw = section.get_data()
            offset = 0
            while offset + TABLE_ENTRY.size <= len(raw):
                names = self.read_table_run(raw, offset, key_base)
                if len(names) >= MIN_TABLE_ENTRIES and len(names) > len(best):
                    best = names
                offset += max(len(names), 1) * TABLE_ENTRY.size if names else 8
        return best

    def read_table_run(self, raw: bytes, offset: int, key_base: bytes) -> List[str]:
        """Decrypted names of the entries from `offset` while ids follow each other."""
        names, previous_id = [], None
        while offset + TABLE_ENTRY.size <= len(raw) and len(names) < MAX_TABLE_ENTRIES:
            ciphertext_va, length, string_id, salt = TABLE_ENTRY.unpack_from(raw, offset)
            if previous_id is not None and string_id != previous_id + 1:
                break
            if not 0 < length <= MAX_STRING_BYTES or not self.image_base < ciphertext_va:
                break
            try:
                text = decrypt_string(key_base, self.read(ciphertext_va, length), salt, string_id)
            except ValueError:
                break
            if not text:
                break
            names.append(text)
            previous_id = string_id
            offset += TABLE_ENTRY.size
        return names

    def read_plaintext_urls(self) -> List[str]:
        """URLs stored as plain text in a section (none in the known build)."""
        found = []
        for section in self.pe.sections:
            found += [match.decode("ascii") for match in PLAINTEXT_URL.findall(section.get_data())]
        return list(dict.fromkeys(found))

    @staticmethod
    def build_config(strings, drivers, key_base, plaintext_urls) -> dict:
        """The MACO dict; `other` holds only what has no model field."""
        unique = list(dict.fromkeys(strings))
        headers = dict(match.groups() for match in map(HEADER.fullmatch, unique) if match)
        agents = [text for text in unique if USER_AGENT.fullmatch(text)]
        hosts = [text for text in unique if HOST.fullmatch(text)]
        symbol_paths = [text for text in unique if SYMBOL_PATH.fullmatch(text)]
        config = {"family": FAMILY, "category": ["loader"], "http": [], "other": {"url_roles": {}}}
        for url in [text for text in unique if URL.fullmatch(text)]:
            entry = MuzzleLoader.http_entry(url, "download", ROLE_DOWNLOAD, config)
            entry["method"] = "GET"
            if headers:
                entry["headers"] = headers
        if hosts and symbol_paths:
            url = "https://" + hosts[0] + symbol_paths[0]
            entry = MuzzleLoader.http_entry(url, "other", ROLE_SYMBOL_SERVER, config)
            entry["method"] = "GET"
            if agents:
                entry["user_agent"] = agents[0]
        for url in plaintext_urls:
            MuzzleLoader.http_entry(url, None, ROLE_PLAINTEXT, config)
        config["encryption"] = [
            {"algorithm": "AES-256", "mode": "CTR", "key": key_base.hex(), "usage": "config"}
        ]
        config["decoded_strings"] = unique + drivers
        config["other"]["string_encryption"] = STRING_SCHEME
        lists = {
            "targeted_security_drivers": drivers,
            "vulnerable_driver_device": [text for text in unique if DEVICE.fullmatch(text)],
            "command_line_flags": [text for text in unique if FLAG.fullmatch(text)],
            "elevation_moniker": [text for text in unique if MONIKER.fullmatch(text)],
        }
        config["other"].update({name: values for name, values in lists.items() if values})
        return config

    @staticmethod
    def http_entry(url: str, usage: Optional[str], role: str, config: dict) -> dict:
        """Append one http entry (scheme, host, port, path from the URL) and its role."""
        scheme, _, rest = url.partition("://")
        authority, slash, path = rest.partition("/")
        host, _, port = authority.partition(":")
        default_port = 443 if scheme.lower() == "https" else 80
        entry = {"uri": url, "protocol": scheme.lower(), "hostname": host,
                 "port": int(port) if port.isdigit() else default_port, "path": slash + path}
        if usage:
            entry["usage"] = usage
        config["http"].append(entry)
        config["other"]["url_roles"][url] = role
        return entry


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES or data[:2] != b"MZ":
        return None
    try:
        return MuzzleLoader(data).extract()
    except (pefile.PEFormatError, ValueError):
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
