#!/usr/bin/env python3
"""LodgerStealer config extractor: the stealer DLL's C2 config and the injector's payload facts.

Reads the file as data (pefile); nothing is executed. Both stages of the toolkit hide their
strings with the public cryptify crate (default key) and are recognised by it. How each value is
found is explained once in README.md.

    python -I lodgerstealer_extractor.py FILE [--resolve]

Prints the config as JSON on stdout. `--resolve` fetches the Telegram dead drop (network, opt-in).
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
from pathlib import Path
from typing import List, Optional, Tuple

import pefile

FAMILY = "LodgerStealer"
MAX_FILE_BYTES = 8 << 20  # the yara_rule bounds a build below 8 MB
# cryptify crate default key: both stages load it as two immediates and XOR each literal with it,
# the key index restarting at 0 for every literal.
CRYPTIFY_KEY = b"xnasff3wcedj"
# A cryptify call site: lea rdx, [rip+ciphertext], then the length in r8 (mov r8d, imm32 in the
# stealer, push imm8; pop r8 in the injector) a few bytes later.
CRYPTIFY_SITE = re.compile(rb"\x48\x8d\x15(.{4}).{0,16}?(?:\x41\xb8(.{4})|\x6a(.)\x41\x58)", re.S)
MAX_STRING_BYTES = 512
SECRET_SHAPE = re.compile(r"[0-9]{32}")  # the C2 secret is 32 decimal digits
DEAD_DROP_SHAPE = re.compile(r"https://t\.me/[A-Za-z0-9_]{1,64}")
URL_SHAPE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::([0-9]{1,5}))?(/\S*)?")
# Injector payload: one 256-byte repeating XOR over the whole DLL, the key stored right after it.
PAYLOAD_KEY_BYTES = 256
PAYLOAD_KEY_HEAD_BYTES = 16  # the indicator form keeps the first 16 bytes of the key
DOS_HEADER_HEAD = bytes.fromhex("4d5a90000300000004000000ffff0000")  # standard linker DOS header
MAX_KEY_CANDIDATES = 64
# The stealer's loader export walks the PEB with ROR13 hashes; kernel32.dll hashes to 0x6A4ABC5B.
ROR13_KERNEL32 = (0x6A4ABC5B).to_bytes(4, "little")
ROLE_DEAD_DROP = "dead drop, channel description names the C2"
ROLE_FALLBACK = "fallback C2"
ROLE_RESOLVED = "C2 named by the dead-drop channel description"
ROLE_UNKNOWN = "unclassified: no known code path gives this URL a role"
# Telegram page: description div, tags dropped, Rust trim, then https://<text>:443.
DESCRIPTION_MARKER = '<div class="tgme_page_description"'
DESCRIPTION_END = "</div>"
RUST_WHITESPACE = "\t\n\x0b\x0c\r \x85\xa0 " + "".join(map(chr, range(0x2000, 0x200B)))
RUST_WHITESPACE += "    　"  # Unicode White_Space, as core::str::trim
LEGIT_DEAD_DROP_HOSTS = ("t.me",)  # the only dead-drop host this family uses
FETCH_TIMEOUT_SECONDS = 15  # within the 30 s parser budget of the service
FETCH_MAX_BYTES = 1 << 20

def xor_repeating(key: bytes, data: bytes) -> bytes:
    """XOR ``data`` with ``key`` repeated to its length."""
    stream = (key * (len(data) // len(key) + 1))[: len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


def is_legit_dead_drop(url: str) -> bool:
    """HTTPS on an allowlisted host (or a subdomain of one)."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").rstrip(".")
    allowed = any(host == legit or host.endswith("." + legit) for legit in LEGIT_DEAD_DROP_HOSTS)
    return parts.scheme == "https" and allowed


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that leaves https or the allowlist, checked on every hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_legit_dead_drop(newurl):
            raise urllib.error.HTTPError(newurl, code, "refused redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class LodgerStealer:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)

    def extract(self) -> Optional[dict]:
        """Decode the cryptify strings, then the stealer config and the injector payload."""
        if CRYPTIFY_KEY[:8] not in self.data:
            return None
        strings = self.decode_cryptify_strings()
        secrets = sorted({text for text in strings if SECRET_SHAPE.fullmatch(text)})
        urls = list(dict.fromkeys(text for text in strings if URL_SHAPE.fullmatch(text)))
        payload = self.find_payload()
        if not secrets and not urls and payload is None:
            return None
        strings_key = {"algorithm": "xor", "key": CRYPTIFY_KEY.decode(), "usage": "config"}
        config = {"family": FAMILY, "http": [], "encryption": [strings_key], "other": {}}
        config["other"]["url_roles"] = {}
        self.add_stealer_config(config, urls, secrets)
        if payload is not None:
            self.add_payload(config, strings, *payload)
        return config

    # ---- cryptify strings ----------------------------------------------------------------------
    def decode_cryptify_strings(self) -> List[str]:
        """Every call site's literal, XORed with the key; non-printable results are not literals."""
        sections = self.pe.sections
        executable = [section for section in sections if section.Characteristics & 0x20000000]
        text = executable[0]  # IMAGE_SCN_MEM_EXECUTE: the one code section of both stages
        code = text.get_data()
        found = []
        for site in CRYPTIFY_SITE.finditer(code):
            next_instruction = text.VirtualAddress + site.start() + 7
            rva = next_instruction + int.from_bytes(site.group(1), "little", signed=True)
            length = int.from_bytes(site.group(2), "little") if site.group(2) else site.group(3)[0]
            if not 0 < length <= MAX_STRING_BYTES:
                continue
            ciphertext = self.pe.get_data(rva, length) if self.pe.get_section_by_rva(rva) else b""
            plain = xor_repeating(CRYPTIFY_KEY, ciphertext)
            if len(plain) == length and all(0x20 <= byte < 0x7F for byte in plain.rstrip(b"\0")):
                found.append(plain.rstrip(b"\0").decode("ascii"))
        return found

    # ---- stealer: dead drop, fallback C2, secret -------------------------------------------------
    def add_stealer_config(self, config: dict, urls: List[str], secrets: List[str]) -> None:
        """URLs with their roles, the AES key and tag derived from the secret, the loader export."""
        for url in urls:
            if DEAD_DROP_SHAPE.fullmatch(url):
                add_http(config, url, "GET", "dead_drop_resolver", ROLE_DEAD_DROP)
            elif secrets:  # a network config: the other full URL is the hardcoded fallback C2
                add_http(config, url.rstrip("/") + "/", "POST", "c2", ROLE_FALLBACK)  # POST /
            else:
                add_http(config, url, None, "other", ROLE_UNKNOWN)
        if len(secrets) != 1:
            return
        secret = secrets[0].encode("ascii")
        aes = {"algorithm": "AES-256-CBC", "key": hashlib.sha256(secret).hexdigest()}
        aes.update({"seed": secrets[0], "usage": "communication"})
        config["encryption"].append(aes)
        config["other"]["c2_envelope_tag"] = hashlib.sha256(secret * 2).digest()[:12].hex(" ")
        export = loader_export(self.pe, self.data)
        if export:
            config["other"]["loader_export"] = export

    # ---- injector: the embedded stealer DLL ------------------------------------------------------
    def find_payload(self) -> Optional[Tuple[int, bytes, int]]:
        """(start, key, size) of the XORed DLL; its own zero padding reveals the key."""
        for block_start, block in self.periodic_blocks():
            for rotation in range(PAYLOAD_KEY_BYTES):
                key = block[rotation:] + block[:rotation]
                start = self.data.find(xor_repeating(key[:16], DOS_HEADER_HEAD))
                if start < 0 or (start - block_start) % PAYLOAD_KEY_BYTES != rotation:
                    continue
                size = raw_size(xor_repeating(key, self.data[start : start + 0x1000]))
                stored_key = self.data[start + size : start + size + PAYLOAD_KEY_BYTES]
                if size and stored_key == key:  # the injector stores the key right after the blob
                    return start, key, size
        return None

    def periodic_blocks(self):
        """256-byte blocks repeated at once: XORed zeros, i.e. the key, rotated by the position."""
        data = self.data
        span = len(data) - PAYLOAD_KEY_BYTES
        if span <= 0:
            return
        shifted = int.from_bytes(data[:span], "little") ^ int.from_bytes(data[-span:], "little")
        difference = shifted.to_bytes(span, "little")
        zero = bytes(PAYLOAD_KEY_BYTES)
        seen = set()
        index = difference.find(zero)
        while index >= 0 and len(seen) < MAX_KEY_CANDIDATES:
            block = data[index : index + PAYLOAD_KEY_BYTES]
            if len(set(block)) > 16 and block not in seen:  # not plain padding
                seen.add(block)
                yield index, block
            while difference[index : index + PAYLOAD_KEY_BYTES] == zero:
                index += PAYLOAD_KEY_BYTES
            index = difference.find(zero, index)

    def add_payload(self, config: dict, strings: List[str], start: int, key: bytes, size: int):
        """Payload hash and key head; the loader export it names, when the injector holds it."""
        payload = xor_repeating(key, self.data[start : start + size])
        xor = {"algorithm": "xor", "key": key[:PAYLOAD_KEY_HEAD_BYTES].hex(), "usage": "binary"}
        config["encryption"].append(xor)
        config["other"]["payload_sha256"] = hashlib.sha256(payload).hexdigest()
        export = loader_export(pefile.PE(data=payload, fast_load=True), payload)
        if export and export in strings:
            config["other"]["loader_export"] = export


def raw_size(header: bytes) -> int:
    """End of the last section's raw data in a decoded PE header, 0 if not a PE."""
    try:
        pe = pefile.PE(data=header, fast_load=True)
    except pefile.PEFormatError:
        return 0
    ends = [section.PointerToRawData + section.SizeOfRawData for section in pe.sections]
    return max(ends, default=0)


def loader_export(pe: pefile.PE, data: bytes) -> Optional[str]:
    """Name of the export whose code holds the ROR13 kernel32 hash (the reflective loader)."""
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    offset = data.find(ROR13_KERNEL32)
    if exports is None or offset < 0:
        return None
    rva = pe.get_rva_from_offset(offset) or 0
    before = [symbol for symbol in exports.symbols if symbol.name and symbol.address <= rva]
    if not before:
        return None
    return max(before, key=lambda symbol: symbol.address).name.decode("ascii", "replace")


def add_http(config: dict, uri: str, method: Optional[str], usage: str, role: str) -> None:
    """One http entry, its host and port, and the reason for its usage."""
    match = URL_SHAPE.fullmatch(uri)
    entry = {"uri": uri, "protocol": uri.split(":", 1)[0], "hostname": match.group(1).lower()}
    if match.group(2):
        entry["port"] = int(match.group(2))
    if method:
        entry["method"] = method
    entry["usage"] = usage
    config["http"].append(entry)
    config["other"]["url_roles"][uri] = role


# ---- dead drop: offline page parse, opt-in fetch ---------------------------------------------
def parse_dead_drop_page(page: bytes) -> str:
    """C2 host text as the stealer cuts it from its channel page; ValueError where it gives up."""
    text = page.decode("utf-8")  # the stealer refuses a page that is not UTF-8
    marker = text.find(DESCRIPTION_MARKER)
    open_end = text.find(">", marker) if marker >= 0 else -1
    close = text.find(DESCRIPTION_END, open_end + 1) if open_end >= 0 else -1
    if close < 0:
        raise ValueError("no channel description")
    kept = []
    inside_tag = False
    for character in text[open_end + 1 : close]:  # inline tags dropped; nothing replaces them
        if character in "<>":
            inside_tag = character == "<"
        elif not inside_tag:
            kept.append(character)
    host = "".join(kept).strip(RUST_WHITESPACE)  # no entity decoding, no lowercasing
    if not host:
        raise ValueError("empty channel description")
    return host


def resolve_dead_drop(config: dict) -> dict:
    """Opt-in, best effort: fetch the channel page, add `https://<description>:443/` as `c2`."""
    drops = [entry["uri"] for entry in config["http"] if entry["usage"] == "dead_drop_resolver"]
    if not drops:
        return config
    resolver = config["other"].setdefault("dead_drop_resolver", {})
    try:
        if not is_legit_dead_drop(drops[0]):
            raise ValueError("dead drop host not on the allowlist")
        # The stealer sends no User-Agent; an empty one stands closest.
        request = urllib.request.Request(drops[0], headers={"User-Agent": ""})
        with urllib.request.build_opener(GuardedRedirect()).open(
            request, timeout=FETCH_TIMEOUT_SECONDS
        ) as response:
            host = parse_dead_drop_page(response.read(FETCH_MAX_BYTES))
    except Exception as error:  # untrusted host: a failure never changes the extraction
        resolver["resolve_error"] = f"{type(error).__name__}: {error}".splitlines()[0]
        return config
    resolver["resolved_description"] = host
    url = f"https://{host}:443/"
    if url not in config["other"]["url_roles"]:
        entry = {"uri": url, "protocol": "https", "hostname": host, "port": 443}
        config["http"].append({**entry, "method": "POST", "usage": "c2"})
        config["other"]["url_roles"][url] = ROLE_RESOLVED
    return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES or data[:2] != b"MZ":
        return None
    try:
        return LodgerStealer(data).extract()
    except (pefile.PEFormatError, IndexError):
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
        config = resolve_dead_drop(config)
    resolver = config["other"].get("dead_drop_resolver", {})
    print(json.dumps(config, indent=2))
    return 13 if arguments.resolve and "resolve_error" in resolver else 0


if __name__ == "__main__":
    sys.exit(main())
