#!/usr/bin/env python3
"""GCleanerLoader config extractor: XOR stack strings, network strings, Google Drive dead drop.

Reads the file as data (pefile, capstone); nothing is executed. How the sample hides and uses its
strings is explained once in README.md.

    python -I gcleanerloader_extractor.py FILE [--resolve]

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 13 resolve failed, 2 usage.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import capstone
import pefile
from capstone import x86

FAMILY = "GCleanerLoader"  # family name reported in every config
MAX_FILE_BYTES = 1 << 20  # the yara_rule bounds a build below 1 MB
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{7,}")  # 7 = shortest network string, 1.1.1.1
# Anchor A1 of the yara_rule: the XOR helper (a known build holds 11 copies).
XOR_HELPER = re.compile(
    rb"\x80\x79.\x00\x74\x0c\x33\xc0\x80\x34\x08.\x40\x83\xf8.\x72\xf6\x8b\xc1\xc3", re.DOTALL
)
MIN_XOR_HELPERS = 5
PROLOGUE = b"\x55\x8b\xec"  # push ebp; mov ebp, esp: every string builder starts with it
BUILDER_WINDOW_BYTES = 0x200  # the longest builder (the 95-character beacon URL) fits
MAX_BUILDERS = 4000
MIN_KEY_VOTES = 3  # a key is trusted when at least three strings end with it
DRIVE_URL = re.compile(r"drive\.usercontent\.google\.com/download\?id=[\x21-\x7e]{1,200}")
BARE_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?")
HOST_PATH = re.compile(r"[\w.-]+\.[a-z]{2,}(?::\d+)?/\S+|" + BARE_IPV4.pattern + r"/\S*", re.I)
LEADING_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)")
BEACON_PATH = re.compile(r"/api/\S*\.php")
TABLE_ANCHOR = "A1B2C3D4E5F6G7H8"  # plaintext head of the table the body decoder uses
# Why each string has its usage: the sample takes its live C2 from the dead drop, so only the
# decoded dead-drop host is c2; the hardcoded network strings are kept as usage other.
HARDCODED = "hardcoded fallback C2 or dead code; the live C2 is the dead-drop result"
ROLE_BARE_IP = HARDCODED + " (bare IP, base of /check, /info, /update, /ycl)"
ROLE_BEACON = HARDCODED + " (beacon URL, sent only for tags 'uniqinte*', reply discarded)"
ROLE_UNKNOWN = "unclassified: no known code path gives this string a role"
ROLE_DEAD_DROP = "dead drop resolver: Google Drive file whose body names the live C2"
BODY_DECODE_RULE = (
    "Drive body -> C2 host: fold a-z to A-Z, then A-I to 1-9, J to 0, K to '.', drop any other "
    "byte; an http:// prefix is stripped; an empty or markerless body keeps the hardcoded default "
    "C2"
)
# The sample fetches the Drive file over HTTPS and sends every C2 request in plain HTTP.
DEAD_DROP_PROTOCOL = "https"
C2_PROTOCOL = "http"
# The only hosts the resolver may reach: the Google Drive hosts this family uses as a dead drop.
LEGIT_DEAD_DROP_HOSTS = (
    "drive.google.com", "drive.usercontent.google.com", "docs.google.com", "googleusercontent.com"
)
FETCH_TIMEOUT_SECONDS = 15  # within the 30 s parser budget of the service
FETCH_MAX_BYTES = 1 << 20
BODY_TEXT_MAX_BYTES = 512  # a longer or non-printable body is reported as hex


def is_printable(raw: bytes) -> bool:
    return all(0x20 <= byte < 0x7F for byte in raw)


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that leaves https or the Google hosts, checked on every hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        host = (target.hostname or "").rstrip(".")
        google = any(host == legit or host.endswith("." + legit) for legit in LEGIT_DEAD_DROP_HOSTS)
        if target.scheme != "https" or not google:
            raise urllib.error.HTTPError(newurl, code, "refused redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GCleanerLoader:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase

    def extract(self) -> Optional[dict]:
        """Plaintext strings, then stack strings, then shapes; None when not this family."""
        plaintext = self.read_plaintext_strings()
        xor_key, decoded = self.decode_stack_strings()
        strings = plaintext + decoded
        drive_urls = [match.group() for match in map(DRIVE_URL.search, strings) if match]
        if not drive_urls and xor_key is None:
            return None
        drive_url = drive_urls[0] if drive_urls else None
        return self.build_config(drive_url, self.find_network_strings(strings), xor_key, decoded)

    def read_plaintext_strings(self) -> List[str]:
        """Printable ASCII runs of every section, in file order."""
        found = []
        for section in self.pe.sections:
            found += [run.decode("ascii") for run in PRINTABLE_RUN.findall(section.get_data())]
        return found

    def decode_stack_strings(self) -> Tuple[Optional[int], List[str]]:
        """Replay every builder, decode its stack runs, keep the strings of the voted key."""
        if len(XOR_HELPER.findall(self.data)) < MIN_XOR_HELPERS:
            return None, []
        candidates = []
        for section in self.pe.sections:
            if not section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                continue
            code = section.get_data()
            starts = [match.start() for match in re.finditer(PROLOGUE, code)][:MAX_BUILDERS]
            for start, next_start in zip(starts, starts[1:] + [len(code)]):
                window = code[start : min(next_start, start + BUILDER_WINDOW_BYTES)]
                address = self.image_base + section.VirtualAddress + start
                candidates += self.decode_runs(self.replay_builder(window, address))
        votes = Counter(key for key, _ in candidates).most_common(1)
        if not votes or votes[0][1] < MIN_KEY_VOTES:
            return None, []
        key = votes[0][0]
        return key, list(dict.fromkeys(text for run_key, text in candidates if run_key == key))

    def replay_builder(self, code: bytes, address: int) -> Dict[int, int]:
        """Stack bytes a builder writes, by ebp displacement: immediates, xmm chunks, terminator."""
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        disassembler.detail = True
        stack, xmm, previous_store_end = {}, {}, None
        for instruction in disassembler.disasm(code, address):
            store_end, previous_store_end = previous_store_end, None
            if len(instruction.operands) != 2:
                continue
            target, source = instruction.operands
            on_stack = target.type == x86.X86_OP_MEM and target.mem.base == x86.X86_REG_EBP
            if instruction.id == x86.X86_INS_MOV and source.type == x86.X86_OP_IMM:
                if on_stack:  # mov [ebp+disp], imm
                    value = (source.imm % (1 << 8 * target.size)).to_bytes(target.size, "little")
                    stack.update(zip(range(target.mem.disp, target.mem.disp + target.size), value))
                    previous_store_end = target.mem.disp + target.size
                elif store_end is not None and target.size == 1:  # mov bl, key right after
                    stack[store_end] = source.imm & 0xFF
            elif instruction.id in (x86.X86_INS_MOVAPS, x86.X86_INS_MOVUPS):
                if source.type == x86.X86_OP_MEM and source.mem.base == source.mem.index == 0:
                    xmm[target.reg] = self.pe.get_data(source.mem.disp - self.image_base, 16)
                elif on_stack and source.reg in xmm:  # movups [ebp+disp], xmm0
                    stack.update(zip(range(target.mem.disp, target.mem.disp + 16), xmm[source.reg]))
        return stack

    @staticmethod
    def decode_runs(stack: Dict[int, int]) -> List[Tuple[int, str]]:
        """(key, text) for each contiguous run that XORs with its own last byte to text + NUL."""
        runs = []
        for displacement in sorted(stack):
            if not runs or displacement != runs[-1][0] + len(runs[-1][1]):
                runs.append((displacement, bytearray()))
            runs[-1][1].append(stack[displacement])
        found = []
        for _, run in runs:
            key = run[-1]
            plain = bytes(byte ^ key for byte in run)
            if len(run) > 2 and key != 0 and plain[-1] == 0 and is_printable(plain[:-1]):
                found.append((key, plain[:-1].decode("ascii")))
        return found

    @staticmethod
    def find_network_strings(strings: List[str]) -> List[str]:
        """Bare IPv4 and host/path strings, once each; not the Drive URL, not `<bare ip>/path`."""
        found = []
        for text in dict.fromkeys(strings):
            leading_ip = LEADING_IPV4.match(text)
            shaped = BARE_IPV4.fullmatch(text) or HOST_PATH.fullmatch(text)
            octets_ok = not leading_ip or max(map(int, leading_ip.groups())) <= 255
            if shaped and octets_ok and not DRIVE_URL.search(text):
                found.append(text)
        bare_ips = [text for text in found if BARE_IPV4.fullmatch(text)]
        return [text for text in found if "/" not in text or text.split("/")[0] not in bare_ips]

    def build_config(self, drive_url, networks, xor_key, decoded) -> dict:
        """The MACO dict; `other` holds only what has no model field."""
        config = {"family": FAMILY, "http": [], "other": {"url_roles": {}}}
        for text in networks:
            role = ROLE_BARE_IP if BARE_IPV4.fullmatch(text) else ROLE_UNKNOWN
            role = ROLE_BEACON if BEACON_PATH.search(text) else role
            self.add_http(config, text, C2_PROTOCOL, "other", role)
        if xor_key is not None:
            config["encryption"] = [{"algorithm": "xor", "key": hex(xor_key), "usage": "config"}]
            config["decoded_strings"] = decoded
        if drive_url:
            usage = "dead_drop_resolver"
            self.add_http(config, drive_url, DEAD_DROP_PROTOCOL, usage, ROLE_DEAD_DROP)
            resolver = {"body_decode": BODY_DECODE_RULE}
            if TABLE_ANCHOR.encode() in self.data:
                resolver["table_anchor"] = TABLE_ANCHOR
            config["other"]["dead_drop_resolver"] = resolver
        return config

    @staticmethod
    def add_http(config: dict, uri: str, protocol: str, usage: str, role: str) -> None:
        """One http entry (the uri as found, no scheme added) and its role reason."""
        host, _, port = uri.split("/", 1)[0].split("?", 1)[0].partition(":")
        entry = {"uri": uri, "hostname": host, "protocol": protocol, "usage": usage}
        if port.isdigit():
            entry["port"] = int(port)
        config["http"].append(entry)
        config["other"]["url_roles"][uri] = role

    # ---- dead drop: offline body decode, opt-in fetch ------------------------------------------
    @staticmethod
    def decode_dead_drop_body(body: bytes) -> str:
        """C2 host of a Drive body, as the sample decodes it: A-I -> 1-9, J -> 0, K -> '.'."""
        table = dict(zip("ABCDEFGHIJK", "1234567890."))
        host = "".join(table.get(chr(byte).upper(), "") for byte in body if byte < 0x80)
        return host[:255]

    @staticmethod
    def resolve_dead_drop(config: dict) -> dict:
        """Opt-in, best effort: fetch the Drive body over HTTPS, add the decoded host as `c2`."""
        http = config["http"]
        drops = [entry["uri"] for entry in http if entry["usage"] == "dead_drop_resolver"]
        if not drops:
            return config
        # the uri is a DRIVE_URL match, so its host is drive.usercontent.google.com by construction
        url = "https://" + drops[0]
        resolver = config["other"]["dead_drop_resolver"]
        try:
            request = urllib.request.Request(url, headers={"User-Agent": ""})  # sample's empty UA
            opener = urllib.request.build_opener(GuardedRedirect())
            with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
                body = response.read(FETCH_MAX_BYTES)
        except Exception as error:  # untrusted host: a failure never changes the extraction
            resolver["resolve_error"] = f"{type(error).__name__}: {error}".splitlines()[0]
            return config
        host = GCleanerLoader.decode_dead_drop_body(body)
        if host:
            as_text = is_printable(body) and len(body) <= BODY_TEXT_MAX_BYTES
            resolver["resolved_body"] = body.decode("ascii") if as_text else body.hex()
            if host not in [entry["uri"] for entry in http]:
                http.append({"uri": host, "hostname": host, "protocol": C2_PROTOCOL, "usage": "c2"})
        return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    try:
        return GCleanerLoader(data).extract() if len(data) <= MAX_FILE_BYTES else None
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
        config = GCleanerLoader.resolve_dead_drop(config)
    resolver = config["other"].get("dead_drop_resolver", {})
    resolve_failed = arguments.resolve and ("resolve_error" in resolver or not resolver)
    print(json.dumps(config, indent=2))
    return 13 if resolve_failed else 0


if __name__ == "__main__":
    sys.exit(main())
