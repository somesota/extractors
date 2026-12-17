#!/usr/bin/env python3
"""LodgerStealer injector unpacker: recovers the stealer DLL the injector carries. Static only.

The injector (x64 EXE) holds its payload, a whole DLL, XORed with a 256-byte repeating key; the key
is stored right after the encrypted blob. This module finds the blob by its shape, decodes it and
checks the result is the complete PE before handing it to the collector. Nothing is ever run.

    cti-team sandbox run <folder>/lodgerstealer_unpacker.py <file> --output-dir <dir> [--verbose]      (in the lab; plain `python -I` elsewhere)

The public entry is ``unpack(input_path, output_dir, limits) -> UnpackResult`` (the command line and the
wrapper both call it); the per-family hook is ``extract()``.

Inputs : one positional argument, the file, ``--output-dir`` an existing or new folder (children are written there, named by SHA-256).
Outputs: the ``UnpackResult`` as one JSON object on stdout. Errors on stderr.
Exit codes: 0 unpacked (the DLL written), 10 identified (parent tags only, no child), 11 not applicable
(not this injector, nothing written), 12 refused (a guard stopped it: size, caps), 13 failed (blob found but
truncated, key missing or not a valid DLL), 2 usage or unreadable input.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "lodgerstealer"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:lodgerstealer"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:lodgerstealer"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the DLL the injector decodes and injects
MAGIC_PREFIX = b"MZ"  # the injector is a PE executable
MIN_INPUT_BYTES = 0x400  # a PE header block at least
DEFAULT_MAX_CHILDREN = 1  # one payload per injector
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

CHILD_NAME = "lodgerstealer-payload.dll"  # a label, not a path
# cryptify crate default key, loaded by the toolkit as two immediates: the cheap family gate.
CRYPTIFY_KEY_IMMEDIATE = b"xnasff3w"
PAYLOAD_KEY_BYTES = 256  # out[i] = blob[i] ^ key[i & 0xFF]
DOS_HEADER_HEAD = bytes.fromhex("4d5a90000300000004000000ffff0000")  # standard linker DOS header
HEADER_WINDOW_BYTES = 0x1000  # enough to hold the payload's headers and section table
MAX_KEY_CANDIDATES = 64
AMD64_MACHINE = 0x8664  # the DLL is injected into an x64 browser process
IMAGE_FILE_DLL = 0x2000

def xor_repeating(key: bytes, data: bytes) -> bytes:
    """XOR ``data`` with ``key`` repeated to its length."""
    stream = (key * (len(data) // len(key) + 1))[: len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


class LodgerStealer:
    """The injector read as data: locate the XORed DLL, decode it, check it."""

    def __init__(self, data: bytes):
        self.data = data

    def periodic_blocks(self) -> Iterator[Tuple[int, bytes]]:
        """256-byte blocks repeated at once: XORed zeros of the payload, i.e. the key, rotated.

        A run of 512 zero bytes in the plaintext DLL (section padding) encrypts to two equal blocks.
        """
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
            if len(set(block)) > 16 and block not in seen:  # not plain padding of the injector
                seen.add(block)
                yield index, block
            while difference[index : index + PAYLOAD_KEY_BYTES] == zero:
                index += PAYLOAD_KEY_BYTES
            index = difference.find(zero, index)

    def find_encrypted_payload(self) -> Optional[Tuple[int, bytes]]:
        """(blob start, key): the rotation of a periodic block that turns a blob head into a DOS header."""
        for block_start, block in self.periodic_blocks():
            for rotation in range(PAYLOAD_KEY_BYTES):
                key = block[rotation:] + block[:rotation]
                start = self.data.find(xor_repeating(key[:16], DOS_HEADER_HEAD))
                if start >= 0 and (start - block_start) % PAYLOAD_KEY_BYTES == rotation:
                    return start, key
        return None

    def decode_payload(self, start: int, key: bytes) -> bytes:
        """Exactly the DLL's raw size, decoded; the key must be stored right after the blob."""
        data = self.data
        size = raw_size(xor_repeating(key, data[start : start + HEADER_WINDOW_BYTES]))
        if start + size + PAYLOAD_KEY_BYTES > len(data):
            raise ExtractionFailed(f"blob truncated: needs {size:#x} bytes and the key after it")
        if data[start + size : start + size + PAYLOAD_KEY_BYTES] != key:
            raise ExtractionFailed("the 256-byte key is not stored right after the blob")
        return xor_repeating(key, data[start : start + size])


def raw_size(header: bytes) -> int:
    """End of the last section's raw data, read from the decoded headers."""
    try:
        pe = pefile.PE(data=header, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"decoded blob head is not a PE: {error}") from error
    return max((section.PointerToRawData + section.SizeOfRawData for section in pe.sections), default=0)


def check_payload(payload: bytes) -> None:
    """The structure the injector relies on: an x64 DLL with its entry point inside a section."""
    try:
        pe = pefile.PE(data=payload, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"decoded payload is not a PE: {error}") from error
    if pe.FILE_HEADER.Machine != AMD64_MACHINE or not pe.FILE_HEADER.Characteristics & IMAGE_FILE_DLL:
        raise ExtractionFailed("decoded payload is not an x64 DLL")
    if not pe.get_section_by_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint):
        raise ExtractionFailed("payload entry point outside its sections")


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Locate the XORed DLL, decode exactly its raw size, check it, hand it to the collector."""
    injector = LodgerStealer(input_path.read_bytes())
    if CRYPTIFY_KEY_IMMEDIATE not in injector.data:
        raise NotApplicable("no cryptify key immediate")
    found = injector.find_encrypted_payload()
    if found is None:
        raise NotApplicable("no XORed PE blob (the stealer DLL itself carries none)")
    payload = injector.decode_payload(*found)
    check_payload(payload)
    collector.add(CHILD_NAME, payload)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs. No external tool."""
    return "built-in: 256-byte repeating XOR, PE checks (pefile)"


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
        "Example: python lodgerstealer_unpacker.py packed.bin --output-dir out/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", type=Path, help="file to unpack (read as data)")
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
    result = unpack(arguments.input, arguments.output_dir, limits)
    print(json.dumps(result.to_dict(), indent=2))
    return EXIT_CODES[result.status]


if __name__ == "__main__":
    sys.exit(main())
