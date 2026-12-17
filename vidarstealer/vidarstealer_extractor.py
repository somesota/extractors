#!/usr/bin/env python3
"""VidarStealer config extractor: section strings, hidden-string getters, Pinterest dead drop.

Reads the file as data (pefile, capstone); nothing is executed. How the sample hides
and uses its strings is explained once in README.md.

    python -I vidarstealer_extractor.py FILE [--resolve]

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 13 resolve failed, 2 usage.
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

import capstone
import pefile
from capstone import x86

FAMILY = "VidarStealer"  # family name reported in every config
MAX_INPUT_BYTES = 8 << 20
ASCII_RUN = re.compile(rb"[\x20-\x7e]{3,}")  # 3 = shortest config string, the version "2.8"
UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")
BUILD_ID = re.compile(r"[0-9a-f]{32}")
HEX_ALPHABET_DECOY = "0123456789abcdef" * 2  # the sample's hex alphabet doubled: not a build id
VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?")
URL = re.compile(r"https?://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?(?:/\S*)?", re.I)
AES_KEY = re.compile(r"[0-9a-f]{64}")
BARE_TOKEN = re.compile(r"[\x21-\x7e]{1,32}")
WORD = re.compile(r"[A-Za-z][A-Za-z0-9]{3,31}")
DLL_NAME = re.compile(r"\w+\.dll", re.I)
HASH_NAMES = {"MD5", "SHA1", "SHA256", "SHA384", "SHA512"}
NEIGHBOURHOOD_STRINGS = 6  # plaintext path: strings each side of the build id that are beside it


def rotate_left(value: int, count: int, bits: int) -> int:
    """Rotate the low ``bits`` bits of ``value`` left by ``count``."""
    mask = (1 << bits) - 1
    value &= mask
    return ((value << count) | (value >> (bits - count))) & mask


def rotate_right(value: int, count: int, bits: int) -> int:
    """Rotate the low ``bits`` bits of ``value`` right by ``count``."""
    return rotate_left(value, bits - count, bits)


def xor_repeating(key: bytes, data: bytes) -> bytes:
    """XOR ``data`` with ``key`` repeated to its length."""
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


class StringBuild(NamedTuple):
    """Decoder constants of one build, keyed by its S-box head."""

    sbox_rva: int  # 256-byte S-box of the byte-VM, opcode 0xB1
    key: int  # K, returned by the key function, initial VM accumulator and opcode 0x17
    vm_function_rva: int  # FUN_3600337CC
    key_function_rva: int  # FUN_3600339F4
    copy_function_rva: int  # FUN_360033F70 (rcx dst, rdx src, r8d length): the getter's output


# Known builds, keyed by the first 4 bytes of their S-box: a new build is one more entry.
BUILDS = {bytes.fromhex("816aaf91"): StringBuild(0x118430, 0x6B519DF3, 0x337CC, 0x339F4, 0x33F70)}
MAX_FUNCTION_BYTES = 0x10000  # largest known getter 0x415A, bounded by .pdata
MAX_EVALUATION_STEPS = 200_000
MAX_COPY_BYTES = 0x1000
FAKE_STACK_POINTER = 0x100000  # only stack-relative arithmetic matters
FAKE_HEAP_POINTER = 0x7000000  # any other call (the allocator): non-null, "alloc failed" not taken
VM_OPERAND_OPCODES = (0x28, 0x39, 0xD6, 0xF2)  # followed by one operand byte; 0xF2 emits a byte

# Dead drop: how the sample reads the C2 from the profile page.
PAGE_DECODE_RULE = (
    "value after the marker on the page (one of '| \\t:' skipped, copy stops at | TAB LF CR "
    "space \" < or 255 chars); 'ENC:<hex>' is XOR-ed with SHA256(seed); 'https://' added when "
    "it has no scheme; no marker on the page: the sample uses the dead-drop URL itself"
)
PAGE_MIN_BYTES = 10
MARKER_VALUE = re.compile(rb"[|\t :]?([^\x00|\t\n\r \"<]{1,255})")
ROLE_DEAD_DROP = "dead drop resolver: allowlisted host, the C2 is on the page it names"
ROLE_TARGET = (
    "stealer target: only a collector routine uses it (call group, after it: {}); not contacted"
)
ROLE_UNKNOWN = "unclassified: no collector call group found for this URL"
# The only hosts the resolver may reach: the Pinterest profile this family uses as a dead drop.
LEGIT_DEAD_DROP_HOSTS = ("pinterest.com",)
FETCH_TIMEOUT_SECONDS = 15  # within the 30 s parser budget of the service
FETCH_MAX_BYTES = 2 << 20


def is_legit_dead_drop_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == legit or host.endswith("." + legit) for legit in LEGIT_DEAD_DROP_HOSTS)


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that leaves https or the Pinterest hosts , checked on every hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https" or not is_legit_dead_drop_host(target.hostname or ""):
            raise urllib.error.HTTPError(newurl, code, "refused redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class Findings:
    """The config values found by shape and role, before the MACO mapping."""

    build_id: str
    urls: List[str]
    version: Optional[str] = None
    user_agent: Optional[str] = None
    marker: Optional[str] = None
    enc_seed: Optional[str] = None
    aes_key: Optional[str] = None
    dead_drop_url: Optional[str] = None
    url_roles: Dict[str, str] = field(default_factory=dict)


class VidarStealer:
    """The PE as data and the extraction steps, in the order the sample's data is read."""

    def __init__(self, data: bytes):
        self.pe = pefile.PE(data=data, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.mapped = self.pe.get_memory_mapped_image()

    def extract(self) -> Optional[dict]:
        """Plaintext strings, then the hidden strings when the S-box anchor matches, then shapes."""
        strings, callers = self.read_plaintext_strings(), []
        build = self.find_string_build()
        if build:
            decoded, callers = self.decode_hidden_strings(build)
            strings += decoded
        findings = self.find_config(strings, callers)
        return self.build_config(findings) if findings else None

    def read_plaintext_strings(self) -> List[str]:
        """ASCII then UTF-16LE printable runs of every section, in file order."""
        found = []
        for section in self.pe.sections:
            content = section.get_data()
            found += [run.decode("ascii") for run in ASCII_RUN.findall(content)]
            found += [run.decode("utf-16-le") for run in UTF16_RUN.findall(content)]
        return found

    # ---- hidden strings: one getter function per string ----------------------------------------
    def find_string_build(self) -> Optional[StringBuild]:
        """The known build whose S-box head sits at its RVA, or None (plaintext path only)."""
        for head, build in BUILDS.items():
            if self.mapped[build.sbox_rva : build.sbox_rva + len(head)] == head:
                return build
        return None

    def decode_hidden_strings(self, build: StringBuild) -> Tuple[List[str], List[List[str]]]:
        """Every getter's string (address order); per function, the strings of its getters."""
        exception_directory = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]
        self.pe.parse_data_directories([exception_directory])
        helpers = {build.vm_function_rva, build.key_function_rva}
        text_by_getter, targets_by_function = {}, []
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_EXCEPTION", []):
            start, end = entry.struct.BeginAddress, entry.struct.EndAddress
            if not 0 < end - start <= MAX_FUNCTION_BYTES:
                continue
            code = self.mapped[start:end]
            # overlapping `E8 rel32` scan: a stray E8 inside an instruction must not hide a call
            targets = [
                start + match.start() + 5 + int.from_bytes(match.group(1), "little", signed=True)
                for match in re.finditer(rb"(?=\xe8(....))", code, re.DOTALL)
            ]
            targets_by_function.append(targets)
            if helpers & set(targets):
                text = GetterMachine(self, build).run(code, start)
                if text is not None:
                    text_by_getter[start] = text
        callers = []
        for targets in targets_by_function:
            callers.append([text_by_getter[rva] for rva in targets if rva in text_by_getter])
        return [text_by_getter[rva] for rva in sorted(text_by_getter)], callers

    # ---- config by shape and role ------------------------------------------------------------
    def find_config(self, strings: List[str], callers: List[List[str]]) -> Optional[Findings]:
        """Build id and URLs by shape; marker and ENC seed by the decoder's call groups."""
        build_ids = [s for s in strings if BUILD_ID.fullmatch(s) and s != HEX_ALPHABET_DECOY]
        build_id = build_ids[0] if build_ids else None
        urls = list(dict.fromkeys(s for s in strings if URL.fullmatch(s)))
        if build_id is None or not urls:
            return None
        found = Findings(build_id, urls)
        beside = next((group for group in callers if build_id in group), None)
        if beside is None:
            position = strings.index(build_id)
            first = max(0, position - NEIGHBOURHOOD_STRINGS)
            beside = strings[first : position + NEIGHBOURHOOD_STRINGS + 1]
        found.version = next((s for s in beside if VERSION.fullmatch(s)), None)
        agents = [s for s in beside if s.startswith("Mozilla/") and "\n" not in s]
        found.user_agent = max(agents, key=len) if agents else None
        found.aes_key = next((s for s in sorted(set(strings)) if AES_KEY.fullmatch(s)), None)
        hosts = {url: urllib.parse.urlsplit(url).hostname or "" for url in urls}
        drops = [url for url in urls if is_legit_dead_drop_host(hosts[url])]
        found.dead_drop_url = drops[0] if drops else None
        if callers:
            found.marker = self.pick_marker(beside, found)
            found.enc_seed = self.find_enc_seed(callers)
        found.url_roles = {url: self.url_role(url, found, callers) for url in urls}
        return found

    @staticmethod
    def pick_marker(group: List[str], found: Findings) -> Optional[str]:
        """The shortest bare token of the config function's group that is no other field."""
        known = (found.build_id, found.version, found.user_agent)
        tokens = [s for s in group if BARE_TOKEN.fullmatch(s) and s not in known]
        tokens = [s for s in tokens if not URL.fullmatch(s) and not VERSION.fullmatch(s)]
        return min(tokens, key=len) if tokens else None

    @staticmethod
    def find_enc_seed(callers: List[List[str]]) -> Optional[str]:
        """The one bare word beside a hash name and a `.dll` name (the key-derivation function)."""
        for group in callers:
            if not HASH_NAMES & set(group) or not any(DLL_NAME.fullmatch(s) for s in group):
                continue
            words = [s for s in group if WORD.fullmatch(s) and s not in HASH_NAMES]
            words = [s for s in words if not DLL_NAME.fullmatch(s)]
            if len(words) == 1:
                return words[0]
        return None

    @staticmethod
    def url_role(url: str, found: Findings, callers: List[List[str]]) -> str:
        """A URL read only by a routine that is not the config group is a stealer target."""
        if url == found.dead_drop_url:
            return ROLE_DEAD_DROP
        group = next((names for names in callers if url in names), [])
        after = [s for s in group[group.index(url) :] if s not in found.urls][:3] if group else []
        if group and found.build_id not in group and after:
            return ROLE_TARGET.format(after)
        return ROLE_UNKNOWN

    def build_config(self, found: Findings) -> dict:
        """The MACO dict; `other` holds only what has no model field."""
        config = {"family": FAMILY, "campaign_id": [found.build_id], "http": []}
        dead_drop_first = sorted(found.urls, key=lambda uri: uri != found.dead_drop_url)
        for url in dead_drop_first:
            usage = "dead_drop_resolver" if url == found.dead_drop_url else "other"
            config["http"].append(self.http_entry(url, usage))
        other = {"url_roles": found.url_roles}
        if found.dead_drop_url:
            resolver = {"marker": found.marker, "page_decode": PAGE_DECODE_RULE}
            other["dead_drop_resolver"] = {name: value for name, value in resolver.items() if value}
            if found.user_agent:
                config["http"][0]["user_agent"] = found.user_agent  # the dead-drop GET sends it
        elif found.user_agent:
            other["user_agent"] = found.user_agent
        if found.version:
            config["version"] = found.version
        config["encryption"] = []
        if found.enc_seed:
            key = hashlib.sha256(found.enc_seed.encode()).hexdigest()
            entry = {"algorithm": "SHA256-XOR", "seed": found.enc_seed, "key": key}
            config["encryption"].append({**entry, "usage": "communication"})
        if found.aes_key:
            entry = {"algorithm": "AES-256-GCM", "key": found.aes_key, "usage": "communication"}
            config["encryption"].append(entry)
        values = [found.dead_drop_url] + [u for u in found.urls if u != found.dead_drop_url]
        values += [found.marker, found.build_id, found.version, found.user_agent, found.enc_seed]
        config["decoded_strings"] = [value for value in values if value]
        config["other"] = other
        return {name: value for name, value in config.items() if value}

    @staticmethod
    def http_entry(url: str, usage: str) -> dict:
        """uri, protocol, hostname, port and path of a URL as found; nothing invented."""
        parts = urllib.parse.urlsplit(url)
        entry = {"uri": url, "protocol": parts.scheme, "hostname": parts.hostname}
        if parts.port:
            entry["port"] = parts.port
        if parts.path:
            entry["path"] = parts.path
        entry["usage"] = usage
        return entry

    # ---- dead drop: offline page decode, opt-in fetch ----------------------------------------
    @staticmethod
    def decode_dead_drop_page(page: bytes, marker: str, enc_seed: Optional[str]) -> Optional[str]:
        """C2 URL on a profile page (FUN_360100800, FUN_360101F40); None without the marker."""
        position = page.find(marker.encode("latin-1"))
        if len(page) < PAGE_MIN_BYTES or position < 0:
            return None
        match = MARKER_VALUE.match(page, position + len(marker))
        if not match:
            return None
        value = match.group(1).decode("latin-1")
        if enc_seed and len(value) >= 5 and value.startswith("ENC:"):
            try:  # a failed decode keeps the raw value, as the sample does ("using raw")
                cipher = bytes.fromhex(value[4:])[:255]
                plain = xor_repeating(hashlib.sha256(enc_seed.encode()).digest(), cipher)
                value = plain.partition(b"\0")[0].decode("utf-8")
            except ValueError:
                pass
        return value if value.startswith(("http://", "https://")) else "https://" + value

    @staticmethod
    def resolve_dead_drop(config: dict) -> dict:
        """Opt-in, best effort: fetch the profile page over HTTPS, add the C2 it names as `c2`."""
        http = config["http"]
        drops = [entry for entry in http if entry["usage"] == "dead_drop_resolver"]
        resolver = config["other"].get("dead_drop_resolver")
        if not drops or not resolver.get("marker"):
            if resolver is not None:
                resolver["resolve_error"] = "no dead-drop marker in the config (plaintext build)"
            return config
        # the uri was classified on its host, so it is a pinterest.com host by construction
        url = urllib.parse.urlsplit(drops[0]["uri"])._replace(scheme="https").geturl()
        try:
            user_agent = drops[0].get("user_agent", "")  # the sample's own User-Agent
            request = urllib.request.Request(url, headers={"User-Agent": user_agent})
            opener = urllib.request.build_opener(GuardedRedirect())
            with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
                page = response.read(FETCH_MAX_BYTES)
        except Exception as error:  # untrusted host: a failure never changes the extraction
            resolver["resolve_error"] = f"{type(error).__name__}: {error}".splitlines()[0]
            return config
        seed = next((e["seed"] for e in config.get("encryption", []) if "seed" in e), None)
        c2_url = VidarStealer.decode_dead_drop_page(page, resolver["marker"], seed)
        if c2_url is None:
            resolver["resolve_error"] = "marker not on the page: the sample uses the dead-drop URL"
            return config
        resolver["resolved_value"] = c2_url
        if c2_url not in [entry["uri"] for entry in http]:
            http.append(VidarStealer.http_entry(c2_url, "c2"))
        return config


class GetterMachine:
    """Constant propagation over one getter: registers and stack bytes; unknown values are absent.

    Calls: the key function returns K, the VM call runs the byte-VM on the stack program, the copy
    call hands over the string; any other call (the allocator) returns a fake heap pointer.
    """

    def __init__(self, image: VidarStealer, build: StringBuild):
        self.image, self.build = image, build
        self.sbox = image.mapped[build.sbox_rva : build.sbox_rva + 256]
        self.registers: Dict[str, int] = {"rsp": FAKE_STACK_POINTER}
        self.stack: Dict[int, Optional[int]] = {}
        self.flags: Optional[tuple] = None  # (cmp or test, left, right, bits) of the last compare
        self.vm_output: Optional[bytes] = None
        self.captured: Optional[bytes] = None

    def run(self, code: bytes, start_rva: int) -> Optional[str]:
        """The getter's string, or None when its code leaves the model (it is then no getter)."""
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        disassembler.detail = True
        instructions = list(disassembler.disasm(code, self.image.image_base + start_rva))
        position_by_address = {item.address: index for index, item in enumerate(instructions)}
        position = 0
        try:
            for _ in range(MAX_EVALUATION_STEPS):
                instruction = instructions[position]
                if instruction.mnemonic == "ret" or self.captured is not None:
                    break
                if instruction.mnemonic in ("jmp", "je", "jne", "jae"):
                    taken = self.jump_taken(instruction)
                    target = instruction.operands[0].imm
                    position = position_by_address[target] if taken else position + 1
                    continue
                self.execute(instruction)
                position += 1
        except (ValueError, KeyError, IndexError, TypeError):
            return None
        return render_string(self.captured) if self.captured else None

    def jump_taken(self, instruction) -> bool:
        """jmp always; je, jne, jae from the last cmp or test; unknown flags raise, no guess."""
        if instruction.mnemonic == "jmp":
            return True
        kind, left, right, bits = self.flags  # TypeError when unknown
        mask = (1 << bits) - 1
        result = (left - right) & mask if kind == "cmp" else left & right & mask
        if instruction.mnemonic == "jae":
            return kind == "test" or (left & mask) >= (right & mask)
        return (result == 0) == (instruction.mnemonic == "je")

    def execute(self, instruction) -> None:
        """One instruction of the 24 mnemonics the getters use."""
        name, operands = instruction.mnemonic, instruction.operands
        if name == "call":
            self.call(operands[0].imm - self.image.image_base)
        elif name in ("cmp", "test"):
            left, right = (self.read(instruction, operand) for operand in operands)
            known = left is not None and right is not None
            self.flags = (name, left, right, operands[0].size * 8) if known else None
        elif name in ("mov", "movzx"):
            self.write(instruction, operands[0], self.read(instruction, operands[1]))
        elif name == "lea":
            self.write(instruction, operands[0], self.address(instruction, operands[1]))
        elif name == "imul" and len(operands) == 3:
            value = self.read(instruction, operands[1])
            self.write(instruction, operands[0], None if value is None else value * operands[2].imm)
        elif name in ("inc", "not"):
            value = self.read(instruction, operands[0])
            changed = None if value is None else (~value if name == "not" else value + 1)
            self.write(instruction, operands[0], changed)
        elif name in ("add", "sub", "xor", "and", "or", "imul", "shl", "shr", "sar", "btc"):
            self.write(instruction, operands[0], self.binary(instruction))
        elif name != "nop":
            raise ValueError(f"unsupported instruction {name}")

    def binary(self, instruction) -> Optional[int]:
        """Result of a two-operand arithmetic, logic, shift or bit-complement instruction."""
        destination, source = instruction.operands
        name, bits = instruction.mnemonic, destination.size * 8
        both_registers = destination.type == source.type == x86.X86_OP_REG
        if name in ("xor", "sub") and both_registers and destination.reg == source.reg:
            return 0
        left, right = self.read(instruction, destination), self.read(instruction, source)
        if left is None or right is None:
            return None
        count = right & (63 if bits == 64 else 31)
        results = {
            "add": left + right, "sub": left - right, "xor": left ^ right, "and": left & right,
            "or": left | right, "imul": left * right, "btc": left ^ (1 << (right % bits)),
            "shl": left << count, "shr": left >> count,
        }  # fmt: skip
        if name == "sar":
            return (left - (1 << bits) if left >> (bits - 1) else left) >> count
        return results[name]

    def call(self, target_rva: int) -> None:
        """The three helpers a getter calls; any other call returns a fake heap pointer."""
        if target_rva == self.build.key_function_rva:
            self.registers["rax"] = self.build.key
            return
        if target_rva == self.build.vm_function_rva:
            program = self.stack_bytes(self.register("rcx"), self.register("edx"))
            self.vm_output = run_string_vm(program, self.register("r9d"), self.build.key, self.sbox)
        if target_rva == self.build.copy_function_rva:
            self.captured = self.copied_string()
        self.registers["rax"] = FAKE_HEAP_POINTER

    def copied_string(self) -> bytes:
        """Stack bytes (key-derived getter); else the VM output, or the 12-byte keystream key of the
        array passed as 5th/6th argument ([rsp+0x20] pointer, [rsp+0x28] length)."""
        if self.vm_output is None:
            return self.stack_bytes(self.register("rdx"), self.register("r8d"))
        rsp = self.registers["rsp"]
        try:
            array = self.stack_bytes(self.memory(rsp + 0x20, 8), self.memory(rsp + 0x28, 4))
        except ValueError:
            return self.vm_output
        return decrypt_with_keystream(self.vm_output, array)

    # ---- operands: registers by alias, image bytes, stack bytes ----
    def register(self, name: str) -> Optional[int]:
        full, bits = REGISTER_ALIASES[name]
        value = self.registers.get(full)
        return None if value is None else value & ((1 << bits) - 1)

    def address(self, instruction, operand) -> Optional[int]:
        memory = operand.mem
        if memory.base == x86.X86_REG_RIP:
            return instruction.address + instruction.size + memory.disp
        address = memory.disp
        for register_id, scale in ((memory.base, 1), (memory.index, memory.scale)):
            if register_id:
                value = self.register(instruction.reg_name(register_id))
                if value is None:
                    return None
                address += value * scale
        return address & ((1 << 64) - 1)

    def memory(self, address: Optional[int], size: int) -> Optional[int]:
        if address is None:
            return None
        offset = address - self.image.image_base
        if 0 <= offset < len(self.image.mapped):  # rip-relative reads: the S-boxes
            return int.from_bytes(self.image.mapped[offset : offset + size], "little")
        values = [self.stack.get(address + index) for index in range(size)]
        return None if None in values else int.from_bytes(bytes(values), "little")

    def stack_bytes(self, address: Optional[int], length: Optional[int]) -> bytes:
        if not address or not length or length > MAX_COPY_BYTES:
            raise ValueError("stack array missing or oversized")
        values = [self.stack.get(address + index) for index in range(length)]
        if None in values:
            raise ValueError("stack array incomplete")
        return bytes(values)

    def read(self, instruction, operand) -> Optional[int]:
        if operand.type == x86.X86_OP_IMM:
            return operand.imm & ((1 << (operand.size * 8)) - 1)
        if operand.type == x86.X86_OP_REG:
            return self.register(instruction.reg_name(operand.reg))
        return self.memory(self.address(instruction, operand), operand.size)

    def write(self, instruction, operand, value: Optional[int]) -> None:
        bits = operand.size * 8
        value = None if value is None else value & ((1 << bits) - 1)
        if operand.type != x86.X86_OP_REG:
            address = self.address(instruction, operand)
            for index in range(operand.size if address is not None else 0):
                self.stack[address + index] = None if value is None else (value >> 8 * index) & 0xFF
            return
        full, _ = REGISTER_ALIASES[instruction.reg_name(operand.reg)]
        old = self.registers.pop(full, None)
        if value is not None and bits >= 32:  # 32-bit writes zero-extend
            self.registers[full] = value
        elif value is not None and old is not None:  # 8 and 16-bit writes keep the upper bits
            self.registers[full] = (old & ~((1 << bits) - 1)) | value


def build_register_aliases() -> Dict[str, Tuple[str, int]]:
    """Name -> (64-bit register, width) for rax..rsp, eax.., ax.., al.. and r8..r15 (d, w, b)."""
    aliases = {}
    for word in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        low_byte = word[0] + "l" if word[1] == "x" else word + "l"
        full = "r" + word
        aliases.update({full: (full, 64), "e" + word: (full, 32), word: (full, 16)})
        aliases[low_byte] = (full, 8)
    for number in range(8, 16):
        full = f"r{number}"
        aliases.update({full: (full, 64), full + "d": (full, 32), full + "w": (full, 16)})
        aliases[full + "b"] = (full, 8)
    return aliases


REGISTER_ALIASES = build_register_aliases()


def run_string_vm(program: bytes, output_length: int, key: int, sbox: bytes) -> bytes:
    """FUN_3600337CC: the byte-VM, run until output_length bytes are emitted."""
    accumulator, previous, position, output = key & 0xFF, 0, 0, bytearray()
    while position < len(program) and len(output) < output_length:
        opcode = program[position]
        has_operand = opcode in VM_OPERAND_OPCODES and position + 1 < len(program)
        operand = program[position + 1] if has_operand else 0
        position += 2 if opcode in VM_OPERAND_OPCODES else 1
        emitted = len(output)
        table = {  # new accumulator per opcode
            0x06: accumulator * 0xCB, 0x17: accumulator ^ (key >> (emitted & 3) * 8),
            0x28: accumulator - operand, 0x30: accumulator ^ 0xD9, 0x39: accumulator ^ operand,
            0x49: rotate_left(accumulator, 5, 8), 0x89: rotate_left(accumulator, 1, 8),
            0x94: ~accumulator, 0x96: accumulator ^ emitted, 0xA1: accumulator ^ previous,
            0xB1: sbox[accumulator], 0xD6: accumulator + operand, 0xEA: accumulator + 0x0D,
        }  # fmt: skip
        if opcode == 0xF2:  # emit acc ^ operand, then acc ^= emitted (= operand)
            previous = accumulator ^ operand
            output.append(previous)
            accumulator = operand
        elif opcode in table:
            accumulator = table[opcode] & 0xFF
        else:
            raise ValueError(f"unknown VM opcode {opcode:#x}")
    if len(output) != output_length:
        raise ValueError("VM output length mismatch")
    return bytes(output)


def decrypt_with_keystream(key_material: bytes, ciphertext: bytes) -> bytes:
    """FUN_36003389C: FNV-style seed from the 12 VM bytes, one keystream byte per cipher byte."""
    if len(key_material) != 12:
        raise ValueError("keystream key material must be 12 bytes")
    state = 0xCD45D37B
    for byte in key_material[:8]:
        state = ((state ^ byte) * 0x01000193) & 0xFFFFFFFF
    for byte in key_material[8:]:
        state = ((state ^ (byte << 8)) + 0x9E3779B9) & 0xFFFFFFFF
    plain = bytearray()
    for cipher_byte in ciphertext:
        rotated = rotate_right((state + 0x9F78CC83) & 0xFFFFFFFF, 3, 32)
        mixed = ((rotated + 0xDC32B6A1) & 0xFFFFFFFF) ^ 0x514239B7
        state = ((mixed ^ (mixed >> 16)) + 0x8369D1D2) & 0xFFFFFFFF
        plain.append(cipher_byte ^ (state ^ state >> 8 ^ state >> 16 ^ state >> 24) & 0xFF)
    return bytes(plain)


def render_string(raw: bytes) -> str:
    """UTF-16LE when every odd byte is NUL, else UTF-8; trailing NUL and spaces trimmed."""
    is_utf16 = len(raw) >= 2 and len(raw) % 2 == 0 and not any(raw[1::2])
    text = raw.decode("utf-16-le" if is_utf16 else "utf-8", errors="replace")
    return text.rstrip("\x00").rstrip()


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return VidarStealer(data).extract() if len(data) <= MAX_INPUT_BYTES else None
    except pefile.PEFormatError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("file", type=Path, help="file to read as data")
    parser.add_argument("--resolve", action="store_true", help="fetch the dead drop (network)")
    arguments = parser.parse_args()
    if not arguments.file.is_file():
        parser.error(f"not a readable file: {arguments.file}")
    config = extract(arguments.file.read_bytes())
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    if arguments.resolve:
        config = VidarStealer.resolve_dead_drop(config)
    resolver = config["other"].get("dead_drop_resolver", {})
    resolve_failed = arguments.resolve and ("resolve_error" in resolver or not resolver)
    print(json.dumps(config, indent=2))
    return 13 if resolve_failed else 0


if __name__ == "__main__":
    sys.exit(main())
