#!/usr/bin/env python3
"""MuzzleLoader unpacker: decrypts the kernel driver a MuzzleLoader build carries in AES-256-GCM chunks.

Standalone core: class ``MuzzleLoader`` (the loader read as data), ``extract()`` and the generic ``unpack()`` entry
with its command line. The MACO wrapper beside it (``muzzleloader_maco_unpacker.py``) exposes it to the unpacker
service. Static only: the loader and the driver are read and written as data, never run or loaded.

    python3 -I muzzleloader_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the driver is written to DIR/<sha256>. How the loader stores the driver
is explained once in README.md. Shape first: no address, key, nonce, table size or driver length is hardcoded.

Recipe:
1. nonce: the two ``movabs`` immediates that build the GCM counter block J0 in the code (8 nonce bytes, then 4 nonce
   bytes followed by the big-endian counter 00 00 00 01);
2. key and tag: the same 12 nonce bytes stored in a data section, the 16-byte tag right before them and the 32-byte
   AES-256 key right after them;
3. chunk tables: runs of 16-byte ``{u64 VA, u64 length}`` records in the data sections whose chunks follow each
   other in memory;
4. the table whose concatenated chunks authenticate under AES-256-GCM (no additional data) is the driver; it must
   parse as a PE before it is kept.
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import struct
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

import pefile
from Cryptodome.Cipher import AES


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "muzzleloader"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:muzzleloader"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:muzzleloader"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the AES-256-GCM plaintext the loader writes as a .sys file
MAGIC_PREFIX = b"MZ"  # the loader is a PE executable
MIN_INPUT_BYTES = 0x400
DEFAULT_MAX_CHILDREN = 1  # one driver per loader
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

AMD64_MACHINE = 0x8664
EXECUTE_FLAG = pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]
# J0 = nonce || 00000001 built by two movabs (REX.W B8+r): 8 nonce bytes, a store, 4 nonce bytes + counter 1.
J0_IMMEDIATES = re.compile(rb"[\x48\x49][\xb8-\xbf](.{8}).{0,24}?[\x48\x49][\xb8-\xbf](.{4})\x00\x00\x00\x01", re.DOTALL)
NONCE_BYTES, TAG_BYTES, KEY_BYTES = 12, 16, 32
CHUNK_RECORD = struct.Struct("<QQ")  # u64 chunk VA, u64 chunk length
MIN_CHUNKS = 2
MAX_CHUNKS = 4096
MIN_DRIVER_BYTES = 0x400  # smaller than a PE with one section
CHILD_NAME = "muzzleloader-driver.bin"  # a label, not a path


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


class MuzzleLoader:
    """One MuzzleLoader build, read as data: its J0 immediates, key material and chunk tables."""

    def __init__(self, data: bytes) -> None:
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        if self.pe.FILE_HEADER.Machine != AMD64_MACHINE:
            raise NotApplicable("not an AMD64 PE")
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.code = [s for s in self.pe.sections if s.Characteristics & EXECUTE_FLAG]
        self.data_sections = [s for s in self.pe.sections if not s.Characteristics & EXECUTE_FLAG]

    def find_nonces(self) -> List[bytes]:
        """Distinct 12-byte nonces of the J0 immediates in the code, in file order."""
        nonces = {}
        for section in self.code:
            for match in J0_IMMEDIATES.finditer(section.get_data()):
                nonces.setdefault(match[1] + match[2], None)
        return list(nonces)

    def find_key_material(self, nonce: bytes) -> List[tuple]:
        """(key, tag) for each copy of the nonce in a data section: tag before it, key after it."""
        found = []
        for section in self.data_sections:
            raw = section.get_data()
            start = raw.find(nonce)
            while start >= TAG_BYTES and start + NONCE_BYTES + KEY_BYTES <= len(raw):
                key = raw[start + NONCE_BYTES : start + NONCE_BYTES + KEY_BYTES]
                found.append((key, raw[start - TAG_BYTES : start]))
                start = raw.find(nonce, start + 1)
        return found

    def chunk_in_file(self, virtual_address: int, length: int) -> bool:
        """True when the chunk lies wholly inside one section's file data."""
        relative = virtual_address - self.image_base
        for section in self.pe.sections:
            start = section.VirtualAddress
            if start <= relative and relative + length <= start + section.SizeOfRawData and length > 0:
                return True
        return False

    def read_chunk_run(self, raw: bytes, offset: int) -> List[tuple]:
        """Records from ``offset`` while each chunk starts where the previous one ended."""
        records = []
        while offset + CHUNK_RECORD.size <= len(raw) and len(records) < MAX_CHUNKS:
            virtual_address, length = CHUNK_RECORD.unpack_from(raw, offset)
            if records and virtual_address != records[-1][0] + records[-1][1]:
                break
            if not self.chunk_in_file(virtual_address, length):
                break
            records.append((virtual_address, length))
            offset += CHUNK_RECORD.size
        return records

    def find_chunk_tables(self) -> List[List[tuple]]:
        """Every maximal run of at least MIN_CHUNKS contiguous chunk records (8-byte aligned)."""
        tables = []
        for section in self.data_sections:
            raw = section.get_data()
            offset = 0
            while offset + CHUNK_RECORD.size <= len(raw):
                records = self.read_chunk_run(raw, offset)
                total = sum(length for _, length in records)
                if len(records) >= MIN_CHUNKS and total >= MIN_DRIVER_BYTES:
                    tables.append(records)
                offset += len(records) * CHUNK_RECORD.size if len(records) >= MIN_CHUNKS else 8
        return tables

    def decrypt_driver(self, max_bytes: int) -> Optional[bytes]:
        """The first chunk table that authenticates under one of the key, nonce and tag triples."""
        materials = [(key, nonce, tag) for nonce in self.find_nonces() for key, tag in self.find_key_material(nonce)]
        if not materials:
            return None
        for records in self.find_chunk_tables():
            if sum(length for _, length in records) > max_bytes:
                continue
            ciphertext = b"".join(self.pe.get_data(va - self.image_base, length) for va, length in records)
            for key, nonce, tag in materials:
                try:
                    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
                except ValueError:
                    continue  # wrong table or material: the tag does not verify
        raise ExtractionFailed(f"{len(materials)} GCM key material candidate(s), no chunk table authenticates")


def check_driver(driver: bytes) -> None:
    """The plaintext must be a PE (the loader writes it as a .sys file and starts it as a service)."""
    try:
        pefile.PE(data=driver, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"authenticated plaintext is not a PE: {error}") from error


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Decrypt the embedded driver and hand it to the collector; return the parent tag."""
    loader = MuzzleLoader(input_path.read_bytes())
    driver = loader.decrypt_driver(limits.max_child_bytes)
    if driver is None:
        raise NotApplicable("no GCM nonce immediates with stored key material")
    check_driver(driver)
    collector.add(CHILD_NAME, driver)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs. No external tool."""
    return "MuzzleLoader driver decryption (pefile, AES-256-GCM, pycryptodomex)"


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
        "Example: python unpacker.py packed.bin --output-dir out/",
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
