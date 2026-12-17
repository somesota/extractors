#!/usr/bin/env python3
"""Build SYNTHETIC inputs for the LodgerStealer injector unpacker (no sample bytes, never run).

Writes into OUT_DIR:
- positive.bin: PE32+ EXE whose .text holds the three yara_rule anchors and whose .rdata holds a
  small synthetic x64 DLL XORed with a 256-byte key, the key stored right after it. Expected:
  exit 0, one child equal to payload.dll (its SHA-256 is printed by this script).
- not_packed.bin: the synthetic DLL itself (anchors, no blob; a DLL, so the rule is silent):
  exit 11.
- damaged.bin: positive.bin cut in the middle of the blob (the key after it is gone): exit 13.
- payload.dll: the expected child, for comparison only.

Usage: python3 -I make_unpack_fixture.py OUT_DIR       Exit codes: 0 written, 2 usage.
"""

import hashlib
import struct
import sys
from pathlib import Path

INVOKER = bytes.fromhex(  # the toolkit's indirect-syscall invoker, as published
    "55 48 8b ec 53 57 56 48 81 ec 80 00 00 00 48 8b d9 4c 8b d2 49 8b d0 4d 8b c1 4c 8b 4d 30"
    "48 8d 75 38 48 8d 7c 24 20 48 c7 c1 08 00 00 00 f3 48 a5 0f b7 43 0c 4c 8b 1b 41 ff d3 48"
    "81 c4 80 00 00 00 5e 5f 5b 5d c3"
)
KEY_LOAD = bytes.fromhex("48b8786e617366663377488903c743086365646a")
BLOCK = bytes.fromhex(
    "16 1a 05 1f 0a 48 57 1b 0f 65 3e 0f 08 1f 03 02"
    "13 03 0c 45 02 03 16 0a 41 01 03 17 46 1e 11 00"
)
PAYLOAD_KEY = bytes((13 + 17 * i) % 256 for i in range(256))
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000


def build_pe(text: bytes, rdata: bytes, is_dll: bool) -> bytes:
    """PE32+ headers (standard DOS header head), .text at 0x1000, .rdata at 0x2000."""
    text = text.ljust(0x800, b"\0")  # zero padding: also reveals the key once XORed
    rdata = rdata + b"\0" * (-len(rdata) % 0x200)
    headers = bytearray(0x400)
    headers[0:16] = bytes.fromhex("4d5a90000300000004000000ffff0000")
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    characteristics = 0x2022 if is_dll else 0x0022
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, characteristics)
    optional = 0x98
    sizes = (len(text), len(rdata), 0, TEXT_RVA, TEXT_RVA)  # code, data, bss, entry, code base
    struct.pack_into("<HBBIIIII", headers, optional, 0x20B, 14, 0, *sizes)
    struct.pack_into("<QII", headers, optional + 24, 0x180000000, 0x1000, 0x200)
    struct.pack_into("<HHHH", headers, optional + 40, 6, 0, 0, 0)
    struct.pack_into("<HH", headers, optional + 48, 6, 0)
    size_of_image = RDATA_RVA + ((len(rdata) + 0xFFF) & ~0xFFF)
    struct.pack_into("<III", headers, optional + 56, size_of_image, 0x400, 0)
    struct.pack_into("<HH", headers, optional + 68, 2, 0x160)
    struct.pack_into("<I", headers, optional + 108, 16)
    table = optional + 0xF0
    text_row = (b".text", len(text), TEXT_RVA, len(text), 0x400, 0, 0, 0, 0, 0x60000020)
    rdata_raw = 0x400 + len(text)
    rdata_row = (b".rdata", len(rdata), RDATA_RVA, len(rdata), rdata_raw, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", headers, table, *text_row)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40, *rdata_row)
    return bytes(headers) + text + rdata


def build_payload() -> bytes:
    """A harmless DLL-shaped file: the toolkit anchors and a synthetic marker, code is one ret."""
    return build_pe(INVOKER + KEY_LOAD + b"\xc3", BLOCK + b"synthetic payload\0", is_dll=True)


def build_injector(payload: bytes) -> bytes:
    encrypted = bytes(byte ^ PAYLOAD_KEY[i % 256] for i, byte in enumerate(payload))
    return build_pe(INVOKER + KEY_LOAD + b"\xc3", BLOCK + encrypted + PAYLOAD_KEY, is_dll=False)


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    payload = build_payload()
    injector = build_injector(payload)
    (out / "positive.bin").write_bytes(injector)
    (out / "not_packed.bin").write_bytes(payload)
    (out / "damaged.bin").write_bytes(injector[: 0x400 + 0x800 + len(BLOCK) + len(payload) // 2])
    (out / "payload.dll").write_bytes(payload)
    print(f"expected child sha256: {hashlib.sha256(payload).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
