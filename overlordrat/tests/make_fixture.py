#!/usr/bin/env python3
"""Build a SYNTHETIC OverlordRat-shaped file (no sample bytes, never run).

A minimal PE32+ (x64) with three sections:
- .rdata: the 13 default strings (fake `.example.test` servers, fake token, fake build token,
  fake RSA key and pin) and the six operator command names the yara_rule keys on;
- .data: two unrelated headers, then 13 consecutive Go string headers (8-byte VA, 8-byte length)
  pointing to those strings, in the agent's order;
- .text: filler.

Expected (default): c2 `wss://c2-one.example.test:8443` and `wss://c2-two.example.test/ws`,
`ftp://bad.example.test` in other.rejected_servers, version `9.9.9`, mutex `FixtureMutex0001`,
password = the fake token, identifier `00000000-1111-2222-3333-444444444444`, build_time
`2023-11-14T22:13:20Z`, startup delay 5, pin `ERER...ERE=`, key digest = SHA-256 of the fake DER,
persistence and public_ip_lookup enabled, critical_process and solana_memo_resolver disabled.

Usage: python -I make_fixture.py OUT_FILE [--raw-list] [--negative]
  --raw-list  raw-list mode on: the server value is a list URL (http usage `download`)
  --negative  no command names and a version that is not dotted: rule silent, CLI exits 10
Exit codes: 0 written, 2 usage.
"""

import base64
import json
import struct
import sys

IMAGE_BASE = 0x140000000
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
COMMAND_NAMES = (b"winre_install", b"winre_uninstall", b"plugin_load_http", b"agent_update",
                 b"backstage_start_browser_injected", b"desktop_encoder_capabilities")


def base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def default_values(raw_list: bool, negative: bool) -> list:
    """The 13 defaults in the agent's order, all fabricated."""
    payload = {"v": 1, "bid": "00000000-1111-2222-3333-444444444444", "uid": 1, "iat": 1700000000}
    build_token = base64url(json.dumps(payload).encode()) + "." + base64url(bytes(64))
    fake_der = b"\x30\x82\x01\x0a" + bytes(range(64))
    server = "https://list.example.test/servers.txt" if raw_list else (
        "c2-one.example.test:8443, https://c2-two.example.test/ws/ ,ftp://bad.example.test")
    return [
        "nine" if negative else "9.9.9",
        "true", server, "true" if raw_list else "false", "false", "FixtureMutex0001",
        "fixture-agent-token-0123456789abcdef", build_token, "5", "false", "true",
        base64.b64encode(fake_der).decode(), base64.b64encode(b"\x11" * 32).decode(),
    ]


def build_sections(values: list, negative: bool, rdata_va: int) -> tuple:
    """(.data bytes, .rdata bytes): headers in .data, strings and command names in .rdata."""
    rdata = bytearray(b"\0" * 16)
    if not negative:
        rdata += b"".join(COMMAND_NAMES)
    headers = bytearray(16)  # an empty Go string before the block
    headers += struct.pack("<QQ", 0xDEADBEEF, 3)  # a header pointing outside .rdata
    for value in values:
        headers += struct.pack("<QQ", IMAGE_BASE + rdata_va + len(rdata), len(value))
        rdata += value.encode()
    return bytes(headers), bytes(rdata)


def aligned(size: int, alignment: int) -> int:
    return -(-size // alignment) * alignment


def build_pe(sections: list) -> bytes:
    """PE32+ headers (0x400 bytes) followed by the raw sections; sections = (name, va, bytes)."""
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    image_size = aligned(sections[-1][1] + len(sections[-1][2]), SECTION_ALIGNMENT)
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", headers, 0x98, 0x20B, 0, 0, 0x200, 0, 0,
                     0x1000, 0x1000, IMAGE_BASE, SECTION_ALIGNMENT, FILE_ALIGNMENT, 6, 0, 0, 0,
                     6, 0, 0, image_size, 0x400, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000,
                     0x1000, 0, 16)
    body = bytearray()
    for index, (name, va, raw) in enumerate(sections):
        raw_size = aligned(len(raw), FILE_ALIGNMENT)
        struct.pack_into("<8sIIIIIIHHI", headers, 0x188 + 40 * index, name, len(raw), va,
                         raw_size, 0x400 + len(body), 0, 0, 0, 0, 0x40000040)
        body += raw.ljust(raw_size, b"\0")
    return bytes(headers) + bytes(body)


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    negative = "--negative" in argv[2:]
    values = default_values("--raw-list" in argv[2:], negative)
    data, rdata = build_sections(values, negative, rdata_va=0x3000)
    text = b"\xcc" * 0x100
    output = build_pe([(b".text", 0x1000, text), (b".data", 0x2000, data), (b".rdata", 0x3000, rdata)])
    with open(argv[1], "wb") as handle:
        handle.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
