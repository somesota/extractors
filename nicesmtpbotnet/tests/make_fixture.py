#!/usr/bin/env python3
"""Build a SYNTHETIC NiceSmtpBotnet-shaped file (no sample bytes, never run).

A minimal PE32 (i386) with three sections, laid out like the Go bot's settings:
- .rdata: the yara_rule anchors (package paths, JSON field names, log strings), twelve fake
  `https://c2-NN.example.test/` URLs, `http://debug.example.test/`, the version `7`, the mutex
  prefix `fixture_bot_`, then a table of twelve Go string headers (4-byte VA, 4-byte length);
- .data: the fake key `FIXTURE_RC4_KEY` and a decoy `Password:`, each behind a []byte header
  (pointer, length, capacity), and the 8-byte version global;
- .text: "lea esi, [table]" followed by the debug URL return; the key header loaded whole before a
  call to the same function at two sites (the decoy once); the version store followed by the
  mutex concatenation (prefix length at [esp+8], version length at [esp+0x10]).

Expected (default): twelve `c2` URLs with roles `live C2, entry n of 12`, the debug URL with usage
`other`, key `FIXTURE_RC4_KEY`, version `7`, mutex `fixture_bot_7`.

Usage: python -I make_fixture.py OUT_FILE [--negative]
  --negative  no yara anchors and no URL table: rule silent, CLI exits 10
Exit codes: 0 written, 2 usage.
"""

import struct
import sys

IMAGE_BASE = 0x400000
TEXT_VA, RDATA_VA, DATA_VA = IMAGE_BASE + 0x1000, IMAGE_BASE + 0x2000, IMAGE_BASE + 0x3000
FILE_ALIGNMENT = 0x200
YARA_ANCHORS = (b"application/tasks/check", b"application/tasks/find", b"application/nameserver",
                b"nsRoute", b"fromNames", b"xmailer", b"fileUrl", b"Finding site...",
                b"Task mode is wait", b"CHECK: %d  result: %v duration: %s err: %v")
C2_URLS = [f"https://c2-{index:02d}.example.test/".encode() for index in range(1, 13)]
DEBUG_URL, VERSION, MUTEX_PREFIX = b"http://debug.example.test/", b"7", b"fixture_bot_"
KEY, DECOY = b"FIXTURE_RC4_KEY", b"Password:"


class Blob:
    """A section being filled: append bytes, get their VA back."""

    def __init__(self, va: int):
        self.va, self.raw = va, bytearray()

    def add(self, data: bytes, align: int = 1) -> int:
        self.raw += b"\0" * (-len(self.raw) % align)
        self.raw += data
        return self.va + len(self.raw) - len(data)


def build_rdata(negative: bool) -> tuple:
    """(.rdata blob, VAs): strings, then the table of Go string headers."""
    rdata = Blob(RDATA_VA)
    if not negative:
        for anchor in YARA_ANCHORS:
            rdata.add(anchor)
    vas = {name: rdata.add(value) for name, value in
           (("debug", DEBUG_URL), ("version", VERSION), ("prefix", MUTEX_PREFIX))}
    url_vas = [rdata.add(url) for url in C2_URLS]
    vas["table"] = rdata.add(bytes(8), align=8) + 8  # one empty header, then the table
    for url_va, url in zip(url_vas, C2_URLS):
        rdata.add(struct.pack("<II", url_va, len(url)) if not negative else bytes(8))
    return rdata, vas


def build_data(vas: dict) -> Blob:
    data = Blob(DATA_VA)
    key_va, decoy_va = data.add(KEY), data.add(DECOY)
    vas["key_header"] = data.add(struct.pack("<III", key_va, len(KEY), len(KEY)), align=4)
    vas["decoy_header"] = data.add(struct.pack("<III", decoy_va, len(DECOY), len(DECOY)))
    vas["version_global"] = data.add(bytes(8))
    return data


def build_text(vas: dict) -> Blob:
    text = Blob(TEXT_VA)
    rc4_va = text.add(b"\xc3")  # stands for crypto.rc4

    def call(target: int) -> bytes:
        return b"\xe8" + struct.pack("<i", target - (text.va + len(text.raw) + 5))

    text.add(b"\x8d\x35" + struct.pack("<I", vas["table"]) + b"\x31\xc0\xeb\x00")
    text.add(b"\x8d\x05" + struct.pack("<I", vas["debug"]) + b"\x89\x84\x24\xc8\x01\x00\x00")
    text.add(b"\xc7\x84\x24\xcc\x01\x00\x00" + struct.pack("<I", len(DEBUG_URL)) + b"\xc3")
    for header, sites in ((vas["key_header"], 2), (vas["decoy_header"], 1)):
        for _ in range(sites):  # mov eax,[G]; mov ecx,[G+4]; mov edx,[G+8]; call rc4
            text.add(b"".join(opcode + struct.pack("<I", header + 4 * i)
                              for i, opcode in enumerate((b"\x8b\x05", b"\x8b\x0d", b"\x8b\x15"))))
            text.add(call(rc4_va))
    version_global = vas["version_global"]
    text.add(b"\xc7\x05" + struct.pack("<II", version_global + 4, len(VERSION))
             + b"\x8d\x05" + struct.pack("<I", vas["version"])
             + b"\x89\x05" + struct.pack("<I", version_global)
             + b"\x8d\x0d" + struct.pack("<I", vas["prefix"])
             + b"\xc7\x44\x24\x08" + struct.pack("<I", len(MUTEX_PREFIX))
             + b"\xc7\x44\x24\x10" + struct.pack("<I", len(VERSION)))
    text.add(call(rc4_va) + b"\xc3")  # stands for runtime.concatstring2
    return text


def build_pe(sections: list) -> bytes:
    """PE32 headers (0x400 bytes) then the raw sections; sections = (name, Blob)."""
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x14C, len(sections), 0, 0, 0, 0xE0, 0x102)
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", headers, 0x98, 0x10B, 0, 0, 0x200, 0,
                     0, 0x1000, 0x1000, 0x2000, IMAGE_BASE, 0x1000, FILE_ALIGNMENT, 6, 0, 0, 0,
                     6, 0, 0, 0x4000 + 0x1000, 0x400, 0, 2, 0x8140, 0x100000, 0x1000, 0x100000,
                     0x1000, 0, 16)
    body = bytearray()
    for index, (name, blob) in enumerate(sections):
        raw_size = -(-len(blob.raw) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        struct.pack_into("<8sIIIIIIHHI", headers, 0x178 + 40 * index, name, len(blob.raw),
                         blob.va - IMAGE_BASE, raw_size, 0x400 + len(body), 0, 0, 0, 0, 0x40000040)
        body += bytes(blob.raw).ljust(raw_size, b"\0")
    return bytes(headers) + bytes(body)


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    rdata, vas = build_rdata("--negative" in argv[2:])
    data = build_data(vas)
    text = build_text(vas)
    with open(argv[1], "wb") as handle:
        handle.write(build_pe([(b".text", text), (b".rdata", rdata), (b".data", data)]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
