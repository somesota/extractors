#!/usr/bin/env python3
"""OverlordRat config extractor: baked default configuration of the Go (garble) RAT agent.

Reads the file as data (pefile); nothing is executed, decrypted or fetched. The agent keeps its
defaults in plaintext: 13 consecutive Go string headers (8-byte pointer, 8-byte length) in .data
pointing to text in .rdata. Each default is replaced at run time by an OVERLORD_* environment
variable when one is set; the extractor reports the baked values. How a build carries its config
is explained once in README.md.

    python -I overlordrat_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import base64
import datetime
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import List, Optional

import pefile

FAMILY = "OverlordRat"  # family name reported in every config
MAX_FILE_BYTES = 80 << 20  # the yara_rule bounds a build below 80 MB (known build: 28 MB)
GO_STRING_HEADER_BYTES = 16  # Go string on amd64: 8-byte data pointer, 8-byte length
MAX_FIELD_LENGTH_BYTES = 4096  # longest default is the 564-char RSA key; bounds junk headers
SHA256_DIGEST_BYTES = 32
# The 13 defaults in the order the agent lays them out, each with the shape that guards it.
# Booleans are the words the agent's flag parser reads, plus their negatives.
BOOLEAN = r"(?i)true|false|1|0|yes|no"
CONFIG_FIELDS = (
    ("version", r"\d+\.\d+\.\d+"),
    ("enable_persistence", BOOLEAN),  # OVERLORD_ENABLE_PERSISTENCE
    ("server", r"[\x20-\x7e]*[\x21-\x7e][\x20-\x7e]*"),  # OVERLORD_SERVER: comma list, spaces trimmed
    ("server_raw_list_mode", BOOLEAN),  # OVERLORD_SERVER_RAW: server = URL of a downloaded list
    ("server_solana_memo_mode", BOOLEAN),  # OVERLORD_SERVER_SOL: servers read from Solana memos
    ("mutex", r"[\x21-\x7e]*"),  # OVERLORD_MUTEX
    ("agent_token", r"[\x21-\x7e]{16,}"),  # OVERLORD_AGENT_TOKEN, sent as x-agent-token
    ("build_token", r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),  # base64url payload.signature
    ("startup_delay_seconds", r"-?\d+"),  # digits only, clamped to 3600 by the agent
    ("critical_process", BOOLEAN),  # marks itself a critical process; no variable
    ("fetch_public_ip", BOOLEAN),  # OVERLORD_FETCH_PUBLIC_IP
    ("secure_log_public_key", r"MII[A-Za-z0-9+/]+=*"),  # base64 RSA SubjectPublicKeyInfo
    ("tls_spki_pins", r"[A-Za-z0-9+/]{43}=(,[A-Za-z0-9+/]{43}=)*"),  # OVERLORD_TLS_SPKI_PINS
)
FIELD_SHAPES = [re.compile(shape) for _name, shape in CONFIG_FIELDS]
# URL normaliser of the agent: no "://" gets the wss:// prefix, the scheme is compared lowercased.
DEFAULT_SCHEME = "wss://"
SCHEME_REWRITES = {"ws": "ws", "wss": "wss", "http": "ws", "https": "wss"}
SERVER_LIST_SEPARATOR = ","
ENABLED_WORDS = ("true", "1", "yes")  # what the agent's flag parser reads as on


class OverlordRat:
    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        self.rdata = self.section(b".rdata")  # where the default strings live

    def extract(self) -> Optional[dict]:
        """Find the default block by shape, name its fields, build the MACO config."""
        data_section = self.section(b".data")  # where the string headers live
        if data_section is None or self.rdata is None:
            return None
        block = self.find_config_block(data_section)
        if block is None:
            return None
        fields = {name: value for (name, _shape), value in zip(CONFIG_FIELDS, block)}
        return build_config(fields)

    # ---- 1. Locate: the run of Go string headers whose values fit the 13 shapes -------------------
    def section(self, name: bytes) -> Optional[pefile.SectionStructure]:
        for section in self.pe.sections:
            if section.Name.rstrip(b"\x00") == name:
                return section
        return None

    def read_go_string(self, header: bytes) -> Optional[str]:
        """Text of one header; None unless it points to printable ASCII inside .rdata."""
        pointer = int.from_bytes(header[:8], "little")
        length = int.from_bytes(header[8:], "little")
        if length == 0:
            return ""
        if length > MAX_FIELD_LENGTH_BYTES:
            return None
        rva = pointer - self.pe.OPTIONAL_HEADER.ImageBase - self.rdata.VirtualAddress
        if rva < 0 or rva + length > self.rdata.SizeOfRawData:
            return None
        start = self.rdata.PointerToRawData + rva
        raw = self.data[start : start + length]
        if len(raw) != length or not all(0x20 <= byte < 0x7F for byte in raw):
            return None
        return raw.decode("ascii")

    def find_config_block(self, data_section: pefile.SectionStructure) -> Optional[List[str]]:
        """Walk .data header by header; exactly one 13-value window must fit the shapes."""
        section_bytes = data_section.get_data()
        run: List[str] = []
        matches = []
        last_offset = len(section_bytes) - GO_STRING_HEADER_BYTES
        for offset in range(0, last_offset + 1, GO_STRING_HEADER_BYTES):
            value = self.read_go_string(section_bytes[offset : offset + GO_STRING_HEADER_BYTES])
            if value is None:
                run = []
                continue
            run.append(value)
            window = run[-len(CONFIG_FIELDS) :]
            if len(window) == len(CONFIG_FIELDS) and fits_shapes(window):
                matches.append(window)
        return matches[0] if len(matches) == 1 else None


def fits_shapes(window: List[str]) -> bool:
    return all(shape.fullmatch(value) for shape, value in zip(FIELD_SHAPES, window))


def is_enabled(value: str) -> bool:
    return value.strip().lower() in ENABLED_WORDS


# ---- 2. Decode: server list, build token, key digests ----------------------------------------------
def normalise_server_url(server: str) -> str:
    """The agent's normaliser: trim, wss:// when no '://', scheme map, host required, path
    trailing '/' trimmed, port and query kept. Raises ValueError for a part it rejects."""
    server = server.strip()
    if not server:
        return ""
    if "://" not in server:
        server = DEFAULT_SCHEME + server
    parts = urllib.parse.urlsplit(server)  # string parsing only, nothing is resolved
    scheme = parts.scheme.lower()
    if scheme not in SCHEME_REWRITES:
        raise ValueError(f"unsupported scheme: {scheme}")
    if not parts.netloc:
        raise ValueError("missing host")
    path = parts.path.rstrip("/")
    return urllib.parse.urlunsplit((SCHEME_REWRITES[scheme], parts.netloc, path, parts.query, ""))


def build_server_list(server_value: str) -> tuple:
    """(C2 URLs, rejected parts): split on ',', normalise each part, skip empty and invalid
    parts, keep order; no valid part leaves the raw value as the only entry."""
    urls = []
    rejected = []
    for part in server_value.split(SERVER_LIST_SEPARATOR):
        try:
            url = normalise_server_url(part)
        except ValueError as error:
            rejected.append(f"{part.strip()}: {error}")
            continue
        if url:
            urls.append(url)
    return (urls or [server_value]), rejected


def http_entry(url: str, usage: str) -> dict:
    parts = urllib.parse.urlsplit(url)
    entry = {"uri": url, "protocol": parts.scheme, "hostname": parts.hostname, "usage": usage}
    if parts.port:
        entry["port"] = parts.port
    return entry


def decode_build_token(token: str) -> dict:
    """Payload of 'payload.signature' (base64url, no padding, no JOSE header): v, bid, uid, iat."""
    payload_part = token.split(".")[0]
    payload = json.loads(base64.urlsafe_b64decode(payload_part + "=" * (-len(payload_part) % 4)))
    if not isinstance(payload, dict):
        raise ValueError("build token payload is not a JSON object")
    return payload


def spki_pins(pin_list: str) -> List[str]:
    """Each comma-separated pin must decode to a 32-byte SHA-256; kept in its base64 form."""
    pins = pin_list.split(",")
    for pin in pins:
        if len(base64.b64decode(pin, validate=True)) != SHA256_DIGEST_BYTES:
            raise ValueError("SPKI pin is not a SHA-256 digest")
    return pins


# ---- 3. MACO config -------------------------------------------------------------------------------
# Config switches reported as MACO capabilities: (capability name, config field).
CAPABILITY_SWITCHES = (
    ("persistence", "enable_persistence"),
    ("critical_process", "critical_process"),
    ("public_ip_lookup", "fetch_public_ip"),
    ("solana_memo_resolver", "server_solana_memo_mode"),
)


def server_entries(fields: dict) -> tuple:
    """(http entries, rejected server parts) for the server value."""
    if is_enabled(fields["server_raw_list_mode"]):
        # The server value is the URL of a server list the agent downloads: not itself a C2.
        return [http_entry(fields["server"], "download")], []
    urls, rejected = build_server_list(fields["server"])
    return [http_entry(url, "c2") for url in urls], rejected


def key_entries(fields: dict) -> List[dict]:
    """The C2 server key pin and the digest of the secure-log key (the key itself is not kept)."""
    pin_entry = {
        "algorithm": "TLS",
        "mode": "SPKI SHA-256 pin of the C2 server key",
        "constants": spki_pins(fields["tls_spki_pins"]),
        "usage": "communication",
    }
    key_der = base64.b64decode(fields["secure_log_public_key"], validate=True)
    digest_entry = {
        "algorithm": "RSA",
        "mode": "SHA-256 of the secure-log RSA public key, DER",
        "constants": [hashlib.sha256(key_der).hexdigest()],
        "usage": "other",
    }
    return [pin_entry, digest_entry]


def build_config(fields: dict) -> dict:
    """The MACO dict; `other` holds only what has no model field."""
    http, rejected = server_entries(fields)
    config = {"family": FAMILY, "category": ["rat"], "version": fields["version"], "http": http}
    other = {"startup_delay_seconds": int(fields["startup_delay_seconds"])}
    if rejected:
        other["rejected_servers"] = rejected
    if fields["mutex"]:
        config["mutex"] = [fields["mutex"]]
    config["password"] = [fields["agent_token"]]  # sent as the x-agent-token header
    token = decode_build_token(fields["build_token"])
    if isinstance(token.get("bid"), str):
        config["identifier"] = [token["bid"]]
    if isinstance(token.get("iat"), int):
        issued = datetime.datetime.fromtimestamp(token["iat"], datetime.timezone.utc)
        other["build_time"] = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    config["encryption"] = key_entries(fields)
    for capability, field in CAPABILITY_SWITCHES:
        state = "capability_enabled" if is_enabled(fields[field]) else "capability_disabled"
        config.setdefault(state, []).append(capability)
    config["other"] = other
    return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES or data[:2] != b"MZ":
        return None
    try:
        return OverlordRat(data).extract()
    except (pefile.PEFormatError, ValueError, OverflowError):  # base64, JSON, int errors are ValueError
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
