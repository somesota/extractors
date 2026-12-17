#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the IpBoundCrypter unpacker: tiny PowerShell-shaped texts, no sample bytes, never run.

Usage: python3 -I make_fixture.py OUT_DIR
Writes four files and exits 0 (2 on usage error):
- OUT_DIR/positive.bin: UTF-16LE (BOM) script whose PSP3 container is keyed to FIXTURE_IP; with --ip FIXTURE_IP it
  unpacks to EXPECTED_CHILD (exit 0), with another IP it fails (exit 13), through maco without the IP variable it is
  identified (no child);
- OUT_DIR/positive_utf8.bin: the same script as UTF-8 text; same child (exit 0);
- OUT_DIR/not_packed.bin: a UTF-16LE script with no byte-array container: not applicable, nothing written (exit 11);
- OUT_DIR/damaged.bin: the positive script with one byte of the stored SHA-256 changed: failed (exit 13).

The container is built with the inverse of the core's recipe (GZip, then the same XOR keystream) and a documentation
address as key source, so the fixture proves the locating steps, the byte-array parsing, the statuses and the round
trip, not a real build's salt, nonce or victim IP. The script lines are inert text shaped like the real generator's
output (random-looking names, filler statements between the container lines, items in decimal, hex and (a+b) form).
"""

import gzip
import hashlib
import struct
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import ipboundcrypter_unpacker as core  # noqa: E402  (the unpacker core, not sample code)

FIXTURE_IP = "192.0.2.1"  # TEST-NET-1 documentation address, unrelated to any real victim
OTHER_IP = "198.51.100.7"  # TEST-NET-2: a wrong key source for the negative CLI run
SALT = bytes(range(16))
NONCE = bytes(range(16, 32))
ITERATIONS = 1
PAYLOAD = b"# synthetic fixture payload\r\nWrite-Output 'ipboundcrypter fixture'\r\n" * 4
EXPECTED_CHILD = {hashlib.sha256(PAYLOAD).hexdigest(): len(PAYLOAD)}
BYTES_PER_LINE = 16
CONTAINER_VARIABLE = "inspectLayerFixture"
DIGEST_OFFSET = 40  # magic 4 + iterations 4 + salt 16 + nonce 16


# ---- the PSP3 container, encrypted with the inverse of the core's recipe --------------------------------------------
def build_container(payload: bytes, victim_ip: str) -> bytes:
    """Header (magic, iterations, salt, nonce, SHA-256 of the payload) then GZip(payload) XOR keystream."""
    container = core.Container(ITERATIONS, SALT, NONCE, hashlib.sha256(payload).digest(), b"")
    key = core.derive_key(victim_ip, container)
    ciphertext = core.xor_keystream(gzip.compress(payload, mtime=0), key, NONCE)  # XOR is its own inverse
    header = core.CONTAINER_MAGIC + struct.pack("<I", ITERATIONS) + SALT + NONCE + container.plaintext_sha256
    return header + ciphertext


# ---- the script text around it --------------------------------------------------------------------------------------
def format_item(value: int, position: int) -> str:
    """Rotate the three item forms the generator uses: decimal, hex, two-term sum."""
    if position % 3 == 1:
        return f"0x{value:02X}"
    if position % 3 == 2 and value > 1:
        return f"({value // 2}+{value - value // 2})"
    return str(value)


def build_script(container: bytes) -> str:
    """Helper lines, the container as $var += @(...) lines with filler in between, then the handover."""
    lines = [
        "function fixtureDecoder([byte[]]$b){$i=$b.Length;while($i -gt 0){$i--;$b[$i]=$b[$i] -bxor 17};"
        "[Text.Encoding]::UTF8.GetString($b)}",
        f"${CONTAINER_VARIABLE} = @()",
        "$otherList += @(1,2,3)",
    ]
    for start in range(0, len(container), BYTES_PER_LINE):
        chunk = container[start : start + BYTES_PER_LINE]
        items = ",".join(format_item(value, start + index) for index, value in enumerate(chunk))
        lines.append(f"${CONTAINER_VARIABLE} += @({items}); # part {start // BYTES_PER_LINE}")
        if start % (4 * BYTES_PER_LINE) == 0:
            lines.append(f"$fillerValue{start} = {start} -bxor 0x5A")
    lines.append("& ([scriptblock]::Create($args[0])) @args")
    return "\r\n".join(lines) + "\r\n"


def encode_utf16le(text: str) -> bytes:
    return core.UTF16LE_BOM + text.encode("utf-16-le")


# ---- the four cases -------------------------------------------------------------------------------------------------
def build_positive() -> bytes:
    return encode_utf16le(build_script(build_container(PAYLOAD, FIXTURE_IP)))


def build_positive_utf8() -> bytes:
    return build_script(build_container(PAYLOAD, FIXTURE_IP)).encode("utf-8")


def build_not_packed() -> bytes:
    text = "$message = 'hello'\r\nWrite-Output $message\r\n" * 20
    return encode_utf16le(text)


def build_damaged() -> bytes:
    """Right key, but the stored digest no longer matches the payload (the script would refuse to run it)."""
    container = bytearray(build_container(PAYLOAD, FIXTURE_IP))
    container[DIGEST_OFFSET] ^= 0x01
    return encode_utf16le(build_script(bytes(container)))


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    builders = {
        "positive": build_positive,
        "positive_utf8": build_positive_utf8,
        "not_packed": build_not_packed,
        "damaged": build_damaged,
    }
    for name, builder in builders.items():
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
