#!/usr/bin/env python3
"""NiceSmtpBotnet config extractor: hardcoded settings of the Go (GOARCH=386) SMTP-checker bot.

Reads the file as data (pefile, capstone); nothing is executed, decrypted or fetched. The bot has
no config blob: its settings are Go globals and literals in clear, found by shape and by the code
that uses them, never by a build address:
  - C2 table: the longest run of Go string headers (4-byte pointer, 4-byte length) whose strings
    are all "http(s)://host/" URLs; the bot probes them in order and keeps the first that answers.
  - Dormant debug C2: the other URL the table-walking function returns when its argument is
    true; the bot always passes false, so this URL is never contacted.
  - RC4 key: the printable []byte global whose three header words are loaded together before a
    call to the same function at two sites or more (request encoder, reply decoder, update).
  - Version and mutex: the bot stores the version string into a global, then builds the mutex
    name as a literal prefix followed by that version.

    python -I nicesmtpbotnet_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional

import capstone
import pefile

FAMILY = "NiceSmtpBotnet"  # family name reported in every config
MAX_FILE_BYTES = 16 << 20  # the yara_rule bounds a build below 16 MB (known build: 6.6 MB)
GO_STRING_HEADER_BYTES = 8  # Go string on 386: data pointer (4) + length (4)
GO_SLICE_HEADER_BYTES = 12  # Go []byte on 386: data pointer, length, capacity
C2_TABLE_MIN_ENTRIES = 10  # shape threshold; the known table has 50 entries
MAX_URL_LENGTH_BYTES = 512  # bounds junk headers; the longest known table URL is 40 bytes
MAX_KEY_LENGTH_BYTES = 64  # bounds the []byte scan; the known key is 14 bytes
MAX_VERSION_LENGTH_BYTES = 32  # bounds the version store scan; the known version is "6"
CODE_WINDOW_BYTES = 64  # instructions read after a code anchor; each anchored block is shorter
URL_PATTERN = re.compile(rb"https?://[a-z0-9.-]+(:\d+)?/[\x21-\x7e]*")
VERSION_PATTERN = re.compile(r"\d+(\.\d+)*")  # the bot version is a decimal string
# mov dword [G+4], len ; lea eax, [version] ; mov [G], eax  (version store before the mutex)
VERSION_STORE_PATTERN = re.compile(rb"\xc7\x05(.{4})(.{4})\x8d\x05(.{4})\x89\x05(.{4})", re.S)
# runtime.concatstring2 stack arguments: [esp+8] = prefix length, [esp+0x10] = version length
CONCAT_PREFIX_LENGTH_SLOT = "dword ptr [esp + 8]"
CONCAT_VERSION_LENGTH_SLOT = "dword ptr [esp + 0x10]"
ROLE_C2 = "live C2, entry {} of {}"  # entries are probed in table order
ROLE_DEBUG = "dormant debug C2, never reached, generic shared host, do not block"


class NiceSmtpBotnet:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.disassembler.detail = True

    def extract(self) -> Optional[dict]:
        """Locate each setting by shape, then build the MACO config."""
        if self.pe.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
            return None
        table_va, c2_urls = self.find_c2_table()
        if not c2_urls:
            return None
        key = self.find_rc4_key()
        version, mutex_prefix = self.find_version_and_mutex_prefix()
        if key is None or version is None:
            return None
        debug_url = self.find_debug_url(table_va, c2_urls)
        return build_config(c2_urls, debug_url, key, version, mutex_prefix + version)

    # ---- image reads ---------------------------------------------------------------------------
    def section(self, name: bytes) -> tuple:
        """(start VA, raw bytes) of a section, or (0, b"") when absent."""
        for section in self.pe.sections:
            if section.Name.rstrip(b"\x00") == name:
                return self.image_base + section.VirtualAddress, section.get_data()
        return 0, b""

    def read(self, va: int, length: int) -> bytes:
        """Bytes at a VA when they lie inside one section's file data, else b""."""
        rva = va - self.image_base
        for section in self.pe.sections:
            if section.VirtualAddress <= rva and rva + length <= (
                section.VirtualAddress + section.SizeOfRawData
            ):
                start = section.PointerToRawData + rva - section.VirtualAddress
                return self.data[start : start + length]
        return b""

    def read_url(self, pointer: int, length: int) -> Optional[str]:
        """The string a Go string header points to, when it is a whole http(s) URL."""
        if not 0 < length <= MAX_URL_LENGTH_BYTES:
            return None
        raw = self.read(pointer, length)
        return raw.decode("ascii") if URL_PATTERN.fullmatch(raw) else None

    def code_after(self, va: int) -> list:
        """The 32-bit instructions of a short window starting at va."""
        return list(self.disassembler.disasm(self.read(va, CODE_WINDOW_BYTES), va))

    def code_references(self, target_va: int) -> List[int]:
        """VA of each 6-byte "op r32, [disp32]" whose disp32 is target_va (disp at +2)."""
        text_va, text = self.section(b".text")
        needle = re.escape(struct.pack("<I", target_va))
        return [text_va + match.start() - 2 for match in re.finditer(needle, text)]

    # ---- 1. C2 table: runs of string headers pointing to URLs ----------------------------------
    def find_c2_table(self) -> tuple:
        """(table VA, URLs) of the longest URL run in .rdata or .data; (0, []) below the minimum."""
        runs = []
        for name in (b".rdata", b".data"):
            start_va, raw = self.section(name)
            for phase in (0, 4):  # headers are 4-aligned; an 8-byte stride has two phases
                runs.extend(self.url_runs(start_va, raw, phase))
        table_va, urls = max(runs, key=lambda run: len(run[1]), default=(0, []))
        return (table_va, urls) if len(urls) >= C2_TABLE_MIN_ENTRIES else (0, [])

    def url_runs(self, start_va: int, raw: bytes, phase: int) -> list:
        """Every (VA, URLs) run of consecutive string headers that all point to URLs."""
        runs = [(0, [])]
        for offset in range(phase, len(raw) - GO_STRING_HEADER_BYTES + 1, GO_STRING_HEADER_BYTES):
            url = self.read_url(*struct.unpack_from("<II", raw, offset))
            if url is None:
                runs.append((0, []))
                continue
            if not runs[-1][1]:
                runs[-1] = (start_va + offset, [])
            runs[-1][1].append(url)
        return [run for run in runs if run[1]]

    # ---- 2. dormant debug URL: the other URL returned beside the table -------------------------
    def find_debug_url(self, table_va: int, c2_urls: List[str]) -> Optional[str]:
        """After "lea esi, [table]": a "lea r, [string]" then "mov [..], length" giving a URL."""
        for site in self.code_references(table_va):
            instructions = self.code_after(site)
            for index, instruction in enumerate(instructions):
                pointer = absolute_operand(instruction)
                if instruction.mnemonic != "lea" or pointer is None:
                    continue
                for following in instructions[index + 1 : index + 4]:
                    url = self.read_url(pointer, immediate_operand(following) or 0)
                    if following.mnemonic == "mov" and url and url not in c2_urls:
                        return url
        return None

    # ---- 3. RC4 key: the []byte loaded whole for one callee at two sites or more ---------------
    def find_rc4_key(self) -> Optional[str]:
        """The only printable []byte global in .data (length == capacity) loaded as a key."""
        start_va, raw = self.section(b".data")
        keys = []
        for offset in range(0, len(raw) - GO_SLICE_HEADER_BYTES + 1, 4):
            pointer, length, capacity = struct.unpack_from("<III", raw, offset)
            if length != capacity or not 0 < length <= MAX_KEY_LENGTH_BYTES:
                continue
            value = self.read(pointer, length)
            if not re.fullmatch(rb"[\x21-\x7e]+", value):
                continue
            callees = self.whole_load_callees(start_va + offset)
            if len(callees) >= 2 and len(set(callees)) == 1:
                keys.append(value.decode("ascii"))
        return keys[0] if len(keys) == 1 else None

    def whole_load_callees(self, header_va: int) -> list:
        """Callee of the first call after each "mov [G]; mov [G+4]; mov [G+8]" sequence."""
        callees = []
        for site in self.code_references(header_va):
            instructions = self.code_after(site)
            loaded = [absolute_operand(instruction) for instruction in instructions[:3]]
            if loaded != [header_va, header_va + 4, header_va + 8]:
                continue
            calls = [instruction for instruction in instructions if instruction.mnemonic == "call"]
            if calls:
                callees.append(immediate_operand(calls[0]))
        return callees

    # ---- 4. version and mutex prefix: version store, then prefix + version concatenation -------
    def find_version_and_mutex_prefix(self) -> tuple:
        """(version, mutex prefix) of the only version store followed by the mutex concatenation."""
        text_va, text = self.section(b".text")
        found = []
        for match in VERSION_STORE_PATTERN.finditer(text):
            store_operands = b"".join(match.groups())
            length_slot, length, pointer, global_va = struct.unpack("<IIII", store_operands)
            if length_slot != global_va + 4 or not 0 < length <= MAX_VERSION_LENGTH_BYTES:
                continue
            version = self.read(pointer, length).decode("ascii", "replace")
            prefix = self.mutex_prefix_after(text_va + match.end(), length)
            if prefix and VERSION_PATTERN.fullmatch(version):
                found.append((version, prefix))
        return found[0] if len(found) == 1 else (None, None)

    def mutex_prefix_after(self, va: int, version_length: int) -> Optional[str]:
        """lea prefix; mov [esp+8], prefix length; mov [esp+0x10], version length; then a call."""
        prefix_pointer, prefix_length = None, None
        for instruction in self.code_after(va):
            if instruction.mnemonic == "call":
                return None
            if instruction.mnemonic == "lea" and absolute_operand(instruction) is not None:
                prefix_pointer = absolute_operand(instruction)
            if instruction.mnemonic != "mov":
                continue
            if instruction.op_str.startswith(CONCAT_PREFIX_LENGTH_SLOT):
                prefix_length = immediate_operand(instruction)
            if instruction.op_str.startswith(CONCAT_VERSION_LENGTH_SLOT):
                if prefix_pointer is None or not prefix_length:
                    return None
                if immediate_operand(instruction) != version_length:
                    return None
                prefix = self.read(prefix_pointer, prefix_length)
                return prefix.decode("ascii") if re.fullmatch(rb"[\x21-\x7e]+", prefix) else None
        return None


def absolute_operand(instruction) -> Optional[int]:
    """Displacement of a [disp32] operand with no base or index register."""
    for operand in instruction.operands:
        if operand.type == capstone.x86.X86_OP_MEM and operand.mem.base == 0:
            if operand.mem.index == 0:
                return operand.mem.disp & 0xFFFFFFFF
    return None


def immediate_operand(instruction) -> Optional[int]:
    for operand in instruction.operands:
        if operand.type == capstone.x86.X86_OP_IMM:
            return operand.imm & 0xFFFFFFFF
    return None


# ---- 5. MACO config ---------------------------------------------------------------------------
def http_entry(url: str, usage: str) -> dict:
    scheme, rest = url.split("://", 1)
    return {"uri": url, "protocol": scheme, "hostname": rest.split("/")[0].split(":")[0],
            "usage": usage}


def build_config(c2_urls: list, debug_url: Optional[str], key: str, version: str,
                 mutex: str) -> dict:
    """The MACO dict; every URL in `http`, its role in other.url_roles."""
    http = [http_entry(url, "c2") for url in c2_urls]
    url_roles = {url: ROLE_C2.format(i + 1, len(c2_urls)) for i, url in enumerate(c2_urls)}
    if debug_url:
        http.append(http_entry(debug_url, "other"))  # dead code: never contacted
        url_roles[debug_url] = ROLE_DEBUG
    return {
        "family": FAMILY,
        "category": ["bot"],
        "version": version,
        "mutex": [mutex],
        "encryption": [{"algorithm": "RC4", "key": key, "usage": "communication"}],
        "http": http,
        "other": {"url_roles": url_roles},
    }


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES or data[:2] != b"MZ":
        return None
    try:
        return NiceSmtpBotnet(data).extract()
    except (pefile.PEFormatError, capstone.CsError, struct.error):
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
