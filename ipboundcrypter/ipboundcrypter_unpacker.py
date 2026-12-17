#!/usr/bin/env python3
"""IpBoundCrypter unpacker: decrypts the PowerShell payload a crypter script keys to the victim's public IPv4.

Standalone core: class ``IpBoundCrypter`` (the recipe), ``extract()`` and the generic ``unpack()`` entry with its
command line. The MACO wrapper beside it (``ipboundcrypter_maco_unpacker.py``) exposes it to the unpacker service.
Static only: the script and the child are read and written as data, never run or evaluated.

    python3 -I ipboundcrypter_unpacker.py FILE --ip IPV4 --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the child is written to DIR/<sha256>. The key is derived from the public
IPv4 the script would read on the victim host, so it cannot come from the file: the caller supplies it (``--ip``, or
the ``UNPACKER_IPBOUNDCRYPTER_VICTIM_IP`` environment variable for the MACO wrapper). Without it the script is only
identified. How the script hides its payload is explained once in README.md.

Recipe (shape first: no variable name, salt, nonce or digest is hardcoded):
1. read the script as text (UTF-16LE with BOM, or UTF-8);
2. the container variable is the one appended to by the most ``$name += @(byte, ...)`` lines; join their bytes in
   file order (items are decimal, hex or two-term sums such as ``(80+47)``);
3. split the "PSP3" container: iterations, salt, nonce, SHA-256 of the plaintext, ciphertext;
4. key = PBKDF2-HMAC-SHA1(IPv4 text, salt, iterations, 32 bytes);
5. ciphertext XOR keystream, block n = SHA256(key || nonce || n as 8 bytes little endian), gives a GZip stream;
6. decompress it (one member, bounded) and keep the result only if its SHA-256 equals the stored digest and it is
   UTF-8 text (the script hands it to ``[scriptblock]::Create``).
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import collections
import hashlib
import ipaddress
import json
import logging
import os
import re
import struct
import sys
import tempfile
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "ipboundcrypter"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:ipboundcrypter"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:ipboundcrypter"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the decrypted, decompressed container
MAGIC_PREFIX = b""  # a text script (UTF-16LE with BOM, or UTF-8): no fixed magic, the real gate is the container
MIN_INPUT_BYTES = 256  # the 72-byte container header alone takes more as byte-array text
DEFAULT_MAX_CHILDREN = 1  # one payload per script
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

VICTIM_IP_VARIABLE = "UNPACKER_IPBOUNDCRYPTER_VICTIM_IP"  # how the caller hands over the key source (CLI --ip sets it)
UTF16LE_BOM = b"\xff\xfe"  # the known build is UTF-16LE text with this BOM
UTF8_BOM = b"\xef\xbb\xbf"
# One container line: "$name += @(item, item, ...)"; an item is decimal, hex or a two-term sum "(a+b)".
CONTAINER_APPEND_LINE = re.compile(r"^\$(\w+) \+= @\(((?:[^()\r\n]|\(\d+\+\d+\))*)\)", re.MULTILINE)
DECIMAL_ITEM = re.compile(r"\d+")
HEX_ITEM = re.compile(r"0x[0-9A-Fa-f]+")
SUM_ITEM = re.compile(r"\((\d+)\+(\d+)\)")

CONTAINER_MAGIC = b"PSP3"  # container offset 0; the script never checks it, this unpacker uses it as its gate
CONTAINER_HEADER = struct.Struct("<4sI16s16s32s")  # magic, iterations (LE uint32), salt, nonce, plaintext SHA-256
DERIVED_KEY_BYTES = 32  # Rfc2898DeriveBytes(...).GetBytes(32)
COUNTER_BYTES = 8  # keystream block counter, little endian
GZIP_HEAD = b"\x1f\x8b\x08"  # GZip member, deflate: what a right key gives
CHILD_NAME = "ipboundcrypter-payload.bin"  # a label, not a path


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


@dataclass
class Container:
    """The "PSP3" container the script rebuilds from its byte-array lines."""

    iterations: int
    salt: bytes
    nonce: bytes
    plaintext_sha256: bytes
    ciphertext: bytes


class IpBoundCrypter:
    """One IpBoundCrypter script, read as text: its container lines, joined and split into the container fields."""

    def __init__(self, data: bytes) -> None:
        try:
            if data.startswith(UTF16LE_BOM):
                self.text = data[len(UTF16LE_BOM) :].decode("utf-16-le")
            else:
                self.text = data.removeprefix(UTF8_BOM).decode("utf-8")
        except UnicodeDecodeError as error:
            raise NotApplicable(f"not a UTF-16LE or UTF-8 text: {error}") from error

    # ---- 1. Container variable: the one with the most append lines -----------------------------
    def find_container_variable(self) -> str:
        """Name of the variable appended to by the most ``$name += @(...)`` lines."""
        counts = collections.Counter(match.group(1) for match in CONTAINER_APPEND_LINE.finditer(self.text))
        if not counts:
            raise NotApplicable("no '$name += @(...)' byte-array lines")
        return counts.most_common(1)[0][0]

    # ---- 2. Container bytes: the append lines of that variable in file order -------------------
    def assemble_container(self, variable: str) -> bytes:
        """Join the byte arrays of every ``$variable += @(...)`` line (other lines are the generator's filler)."""
        parts = []
        for match in CONTAINER_APPEND_LINE.finditer(self.text):
            if match.group(1) == variable:
                parts.append(parse_byte_array(match.group(2)))
        return b"".join(parts)

    # ---- 3. Container fields ---------------------------------------------------------------------
    def read_container(self) -> Container:
        """Locate, join and split the container; NotApplicable when it does not start with the "PSP3" header."""
        blob = self.assemble_container(self.find_container_variable())
        if len(blob) <= CONTAINER_HEADER.size or not blob.startswith(CONTAINER_MAGIC):
            raise NotApplicable("the largest byte-array variable is not a PSP3 container")
        _, iterations, salt, nonce, digest = CONTAINER_HEADER.unpack_from(blob)
        return Container(iterations, salt, nonce, digest, blob[CONTAINER_HEADER.size :])


def parse_byte_array(array_text: str) -> bytes:
    """``4,0x7F,(80+47)`` -> bytes; an item of another form or out of 0..255 means not this generator."""
    values = []
    for item in array_text.split(","):
        item = item.strip()
        sum_match = SUM_ITEM.fullmatch(item)
        if sum_match:
            values.append(int(sum_match.group(1)) + int(sum_match.group(2)))
        elif HEX_ITEM.fullmatch(item):
            values.append(int(item, 16))
        elif DECIMAL_ITEM.fullmatch(item):
            values.append(int(item))
        else:
            raise NotApplicable(f"byte-array item {item[:20]!r} is not decimal, hex or (a+b)")
    if any(value > 0xFF for value in values):
        raise NotApplicable("byte-array item above 255")
    return bytes(values)


# ---- 4. Key source: the victim's public IPv4, supplied by the caller -------------------------------------------------
def read_victim_ip() -> Optional[str]:
    """The IPv4 text from ``UNPACKER_IPBOUNDCRYPTER_VICTIM_IP`` (dotted decimal), None when unset."""
    raw = os.environ.get(VICTIM_IP_VARIABLE, "").strip()
    if not raw:
        return None
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError as error:
        raise ExtractionFailed(f"{VICTIM_IP_VARIABLE} is not a dotted IPv4 address") from error


def derive_key(victim_ip: str, container: Container) -> bytes:
    """Rfc2898DeriveBytes(UTF-8 bytes of the IP text, salt, iterations).GetBytes(32) = PBKDF2-HMAC-SHA1."""
    password = victim_ip.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha1", password, container.salt, container.iterations, DERIVED_KEY_BYTES)


# ---- 5. Keystream: SHA-256 over key, nonce and a block counter -------------------------------------------------------
def xor_keystream(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """XOR with SHA256(key || nonce || LE64(0)) || SHA256(key || nonce || LE64(1)) || ..."""
    keystream = bytearray()
    block_number = 0
    while len(keystream) < len(ciphertext):
        keystream += hashlib.sha256(key + nonce + block_number.to_bytes(COUNTER_BYTES, "little")).digest()
        block_number += 1
    return bytes(cipher_byte ^ key_byte for cipher_byte, key_byte in zip(ciphertext, keystream))


# ---- 6. GZip and the script's own integrity check --------------------------------------------------------------------
def decompress_gzip(gzip_stream: bytes, max_output_bytes: int) -> bytes:
    """One GZip member, output bounded, no byte after it; a missing GZip head means the IP is not the key."""
    if not gzip_stream.startswith(GZIP_HEAD):
        raise ExtractionFailed("the victim IP does not decrypt the container (no GZip stream): wrong IP")
    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        payload = decompressor.decompress(gzip_stream, max_output_bytes)
    except zlib.error as error:
        raise ExtractionFailed(f"GZip stream is corrupt: {error}") from error
    if decompressor.unconsumed_tail:
        raise ExtractionFailed(f"decompressed payload exceeds the child cap ({max_output_bytes} bytes)")
    if not decompressor.eof or decompressor.unused_data:
        raise ExtractionFailed("GZip stream is truncated or followed by extra bytes")
    return payload


def decrypt_container(container: Container, victim_ip: str, max_output_bytes: int) -> bytes:
    """Key, keystream, GZip, then the checks the script makes before its handover: SHA-256, UTF-8 text."""
    key = derive_key(victim_ip, container)
    payload = decompress_gzip(xor_keystream(container.ciphertext, key, container.nonce), max_output_bytes)
    if hashlib.sha256(payload).digest() != container.plaintext_sha256:
        raise ExtractionFailed("payload SHA-256 differs from the digest stored in the container")
    try:
        payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ExtractionFailed(f"payload is not UTF-8 text: {error}") from error
    return payload


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Run the recipe; return the parent tags. Identified only when no victim IP is supplied."""
    container = IpBoundCrypter(input_path.read_bytes()).read_container()
    LOG.info("PSP3 container: %d iterations, %d ciphertext bytes", container.iterations, len(container.ciphertext))
    victim_ip = read_victim_ip()
    if victim_ip is None:
        collector.notes.append(f"PSP3 container found, not decrypted: no victim IP ({VICTIM_IP_VARIABLE} or --ip)")
    else:
        collector.add(CHILD_NAME, decrypt_container(container, victim_ip, limits.max_child_bytes))
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs (tool name and version)."""
    return f"{UNPACKER_NAME} {UNPACKER_VERSION} (PBKDF2-HMAC-SHA1, SHA-256 counter keystream, zlib; stdlib only)"


# ----------------------------------------------------------------------------------------------------------------------
# Generic part (identical in every unpacker): limits, result contract, guards, core function, command line.
# Template version 2 (2026-11-26, MACO). Do not edit it in an unpacker: the services and the library rely on it.
# ----------------------------------------------------------------------------------------------------------------------
STATUS_UNPACKED = "unpacked"
STATUS_IDENTIFIED = "identified"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_REFUSED = "refused"
STATUS_FAILED = "failed"
EXIT_CODES = {STATUS_UNPACKED: 0, STATUS_IDENTIFIED: 10, STATUS_NOT_APPLICABLE: 11, STATUS_REFUSED: 12, STATUS_FAILED: 13}
EXIT_USAGE = 2

MEGABYTE = 1024 * 1024
MAX_NAME_LENGTH = 120
LOG = logging.getLogger(f"unpacker.{UNPACKER_NAME}")


def read_env_int(name: str, default: int) -> int:
    """Strictly positive integer from the environment, or ``default`` when unset."""
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw, 0)
    except ValueError as error:
        raise SystemExit(f"{name} must be an integer, got {raw!r}") from error
    if value <= 0:
        raise SystemExit(f"{name} must be greater than zero")
    return value


def read_limit(limit_name: str, default: int) -> int:
    """``UNPACKER_<NAME>_<LIMIT>`` (this unpacker only), else ``UNPACKER_<LIMIT>`` (every unpacker), else ``default``.

    One service hosts every unpacker, so a per-tool value needs the name prefix, e.g. ``UNPACKER_ARXCRYPTER_TIMEOUT_SECONDS``.
    """
    prefix = re.sub(r"[^A-Z0-9]", "_", UNPACKER_NAME.upper())
    return read_env_int(f"UNPACKER_{prefix}_{limit_name}", read_env_int(f"UNPACKER_{limit_name}", default))


@dataclass(frozen=True)
class Limits:
    """Caps, all overridable by ``UNPACKER_<NAME>_*`` then ``UNPACKER_*`` environment variables (see README)."""

    max_input_bytes: int = 50 * MEGABYTE  # MWDB upload limit: larger inputs cannot come from MWDB
    max_children: int = DEFAULT_MAX_CHILDREN
    max_child_bytes: int = 50 * MEGABYTE  # a child above the MWDB limit is lost by the reporter anyway
    max_total_bytes: int = 256 * MEGABYTE  # all children together, bounds the tmpfs use
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> "Limits":
        d = cls()
        return cls(
            max_input_bytes=read_limit("MAX_INPUT_BYTES", d.max_input_bytes),
            max_children=read_limit("MAX_CHILDREN", d.max_children),
            max_child_bytes=read_limit("MAX_CHILD_BYTES", d.max_child_bytes),
            max_total_bytes=read_limit("MAX_TOTAL_BYTES", d.max_total_bytes),
            timeout_seconds=read_limit("TIMEOUT_SECONDS", d.timeout_seconds),
        )


@dataclass
class UnpackedFile:
    """One recovered child, already written to ``path``."""

    name: str  # display name (sample-derived when the tool gives one: data, never a path)
    path: str
    sha256: str
    size: int


@dataclass
class UnpackResult:
    """The result contract of ``unpack()``: the command line prints it as JSON, the wrapper maps it to the model."""

    unpacker: str
    status: str
    message: str = ""
    input_sha256: str = ""
    files: List[UnpackedFile] = field(default_factory=list)
    parent_tags: List[str] = field(default_factory=list)  # tags for the input (the packed file)
    child_tags: List[str] = field(default_factory=list)  # tags for every child
    notes: List[str] = field(default_factory=list)  # guard decisions, one line each

    def to_dict(self) -> dict:
        return asdict(self)


def clean_name(name: str) -> str:
    """Last path component, printable ASCII only, bounded: a sample-derived name is data, never a path."""
    base = name.replace("\\", "/").split("/")[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "unnamed"
    return base[:MAX_NAME_LENGTH]


class ChildCollector:
    """Guards for the children and writes them to ``output_dir/<sha256>``. Every refusal is recorded in ``notes``."""

    def __init__(self, output_dir: Path, input_sha256: str, limits: Limits) -> None:
        self.output_dir = output_dir
        self.input_sha256 = input_sha256
        self.limits = limits
        self.files: List[UnpackedFile] = []
        self.notes: List[str] = []
        self.total_bytes = 0

    def add(self, name: str, data: bytes) -> bool:
        """Accept a child or refuse it (empty, too big, duplicate, equal to the input, over a cap). True if written."""
        digest = hashlib.sha256(data).hexdigest()
        reason = self._refusal_reason(digest, len(data))
        if reason:
            self.notes.append(f"{clean_name(name)} ({digest[:12]}): {reason}")
            return False
        path = self.output_dir / digest
        path.write_bytes(data)
        self.files.append(UnpackedFile(clean_name(name), str(path), digest, len(data)))
        self.total_bytes += len(data)
        return True

    def _refusal_reason(self, digest: str, size: int) -> Optional[str]:
        if size == 0:
            return "empty"
        if digest == self.input_sha256:
            return "identical to the input (no progress, loop guard)"
        if any(known.sha256 == digest for known in self.files):
            return "duplicate of a child already kept"
        if len(self.files) >= self.limits.max_children:
            return f"child cap reached ({self.limits.max_children})"
        if size > self.limits.max_child_bytes:
            return f"larger than the child cap ({size} > {self.limits.max_child_bytes} bytes)"
        if self.total_bytes + size > self.limits.max_total_bytes:
            return f"total output cap reached ({self.limits.max_total_bytes} bytes)"
        return None


def pre_gate(input_path: Path, limits: Limits) -> Optional[UnpackResult]:
    """Cheap checks before any tool runs: size cap, minimum size, magic. Returns a result to stop, or None."""
    size = input_path.stat().st_size
    if size > limits.max_input_bytes:
        return UnpackResult(UNPACKER_NAME, STATUS_REFUSED, f"input too large ({size} > {limits.max_input_bytes} bytes)")
    if size < MIN_INPUT_BYTES:
        return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, f"too small ({size} bytes)")
    with input_path.open("rb") as handle:
        if MAGIC_PREFIX and handle.read(len(MAGIC_PREFIX)) != MAGIC_PREFIX:
            return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, "magic does not match")
    return None


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(MEGABYTE), b""):
            digest.update(block)
    return digest.hexdigest()


def unpack(input_path: Path, output_dir: Path, limits: Optional[Limits] = None) -> UnpackResult:
    """Detect and unpack ``input_path``; write children into ``output_dir``; never raise for an expected failure.

    The input is read as data only. No child is produced when detection fails (no empty child).
    """
    limits = limits or Limits.from_env()
    stopped = pre_gate(input_path, limits)
    if stopped is not None:
        return stopped
    output_dir.mkdir(parents=True, exist_ok=True)
    input_sha256 = hash_file(input_path)
    collector = ChildCollector(output_dir, input_sha256, limits)
    parent_tags: List[str] = []
    status, message = STATUS_NOT_APPLICABLE, ""
    with tempfile.TemporaryDirectory(prefix=f"unpack-{UNPACKER_NAME}-") as scratch:
        try:
            parent_tags = extract(input_path, collector, Path(scratch), limits)
        except NotApplicable as error:
            message = str(error) or "not applicable"
        except ExtractionFailed as error:
            status, message = STATUS_FAILED, str(error)
        except Exception as error:  # the tool is untrusted-input code: one bad file must not stop the service
            LOG.exception("unexpected error in extract()")
            status, message = STATUS_FAILED, f"unexpected {type(error).__name__}: {error}"
    if status != STATUS_FAILED:
        status = STATUS_UNPACKED if collector.files else (STATUS_IDENTIFIED if parent_tags else STATUS_NOT_APPLICABLE)
        if status == STATUS_NOT_APPLICABLE and collector.notes:
            status = STATUS_REFUSED
    return UnpackResult(
        UNPACKER_NAME, status, message, input_sha256, collector.files, parent_tags,
        CHILD_TAGS if collector.files else [], collector.notes,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"Detect and unpack {UNPACKER_NAME} files (static only, never runs the input).",
        epilog="Exit codes: 0 unpacked, 10 identified only, 11 not applicable, 12 refused, 13 failed, 2 usage.\n"
        "Limits come from UNPACKER_* environment variables (see README); flags below override them.\n"
        "Example: python ipboundcrypter_unpacker.py script.ps1 --ip 192.0.2.1 --output-dir out/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", type=Path, help="file to unpack (read as data)")
    parser.add_argument("--ip", required=True, help=f"victim public IPv4, the key source (sets {VICTIM_IP_VARIABLE})")
    parser.add_argument("--output-dir", required=True, type=Path, help="folder for the children (created if missing)")
    parser.add_argument("--max-children", type=int, help="override UNPACKER_MAX_CHILDREN")
    parser.add_argument("--timeout-seconds", type=int, help="override UNPACKER_TIMEOUT_SECONDS")
    parser.add_argument("--verbose", action="store_true", help="debug logging on stderr")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if arguments.verbose else logging.WARNING, stream=sys.stderr)
    if not arguments.input.is_file():
        print(f"error: input is not a readable file: {arguments.input}", file=sys.stderr)
        return EXIT_USAGE
    limits = Limits.from_env()
    overrides = {"max_children": arguments.max_children, "timeout_seconds": arguments.timeout_seconds}
    limits = Limits(**{**asdict(limits), **{key: value for key, value in overrides.items() if value}})
    os.environ[VICTIM_IP_VARIABLE] = arguments.ip  # the key source, read by extract() as the MACO path does
    result = unpack(arguments.input, arguments.output_dir, limits)
    print(json.dumps(result.to_dict(), indent=2))
    return EXIT_CODES[result.status]


if __name__ == "__main__":
    sys.exit(main())
