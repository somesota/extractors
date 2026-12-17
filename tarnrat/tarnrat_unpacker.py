#!/usr/bin/env python3
"""TarnRat agent unpacker: carves the browser-key helper DLL the agent carries. Static only.

The TarnRat agent (x64 EXE) stores its helper, a complete x64 DLL, as plain bytes in its read-only
data; at run time it maps that DLL into browser processes. This module finds the embedded PE by its
headers, cuts it at the end of its last section and checks it is the complete DLL before handing it
to the collector. Nothing is decoded and nothing is ever run.

    cti-team sandbox run <folder>/tarnrat_unpacker.py <file> --output-dir <dir> [--verbose]      (in the lab; plain `python -I` elsewhere)

The public entry is ``unpack(input_path, output_dir, limits) -> UnpackResult`` (the command line and the
wrapper both call it); the per-family hook is ``extract()``.

Inputs : one positional argument, the file, ``--output-dir`` an existing or new folder (children are written there, named by SHA-256).
Outputs: the ``UnpackResult`` as one JSON object on stdout. Errors on stderr.
Exit codes: 0 unpacked (the DLL written), 10 identified (parent tags only, no child), 11 not applicable
(not the agent: a DLL, or no embedded PE, nothing written), 12 refused (a guard stopped it: size, caps), 13 failed
(embedded PE found but truncated or not a valid x64 DLL), 2 usage or unreadable input.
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
from typing import Iterator, List, Optional

import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "tarnrat"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:tarnrat"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:tarnrat"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "carved"  # the child is stored as is in the agent image
MAGIC_PREFIX = b"MZ"  # the agent is a PE executable
MIN_INPUT_BYTES = 0x400  # a PE header block at least
DEFAULT_MAX_CHILDREN = 1  # one helper DLL per agent
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

DEFAULT_CHILD_NAME = "tarnrat-helper.dll"  # a label when the DLL has no export name
AMD64_MACHINE = 0x8664  # the helper is mapped into x64 browser processes
IMAGE_FILE_DLL = 0x2000
PE_SIGNATURE = b"PE\0\0"
E_LFANEW_OFFSET = 0x3C  # DOS header field holding the offset of the PE signature


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


class TarnRat:
    """The agent read as data: locate the embedded DLL, cut it at its section-table end, check it."""

    def __init__(self, data: bytes):
        self.data = data

    def embedded_pe_offsets(self) -> Iterator[int]:
        """Offsets after the agent's own header where `MZ` is followed by a valid e_lfanew -> `PE\\0\\0`."""
        for match in re.finditer(rb"MZ", self.data[1:]):
            start = match.start() + 1
            field_bytes = self.data[start + E_LFANEW_OFFSET : start + E_LFANEW_OFFSET + 4]
            if len(field_bytes) < 4:
                continue
            signature_offset = start + struct.unpack("<I", field_bytes)[0]
            if self.data[signature_offset : signature_offset + 4] == PE_SIGNATURE:
                yield start

    def carve_helper(self, start: int) -> bytes:
        """The embedded PE from its `MZ` to the end of its last section's raw data."""
        try:
            pe = pefile.PE(data=self.data[start:], fast_load=True)
        except pefile.PEFormatError as error:
            raise ExtractionFailed(f"embedded PE at {start:#x} does not parse: {error}") from error
        end = start + max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=0)
        if end > len(self.data):
            raise ExtractionFailed(f"embedded PE at {start:#x} truncated: ends at {end:#x}, file {len(self.data):#x}")
        return self.data[start:end]


def check_helper(helper: bytes) -> str:
    """The structure the agent relies on: an x64 DLL whose entry point and exports lie in its sections.

    Returns the export DLL name (the child's label)."""
    pe = pefile.PE(data=helper, fast_load=True)
    if pe.FILE_HEADER.Machine != AMD64_MACHINE or not pe.FILE_HEADER.Characteristics & IMAGE_FILE_DLL:
        raise ExtractionFailed("embedded PE is not an x64 DLL")
    if not pe.get_section_by_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint):
        raise ExtractionFailed("embedded DLL entry point outside its sections")
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exports is None or not exports.symbols:
        raise ExtractionFailed("embedded DLL has no exports (the agent starts the helper at an export)")
    if any(pe.get_section_by_rva(symbol.address) is None for symbol in exports.symbols):
        raise ExtractionFailed("embedded DLL export outside its sections")
    return exports.name.decode("ascii", "replace") if exports.name else DEFAULT_CHILD_NAME


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Locate the embedded DLL, carve exactly its raw size, check it, hand it to the collector."""
    agent = TarnRat(input_path.read_bytes())
    try:
        outer = pefile.PE(data=agent.data, fast_load=True)
    except pefile.PEFormatError as error:
        raise NotApplicable(f"not a PE: {error}") from error
    if outer.FILE_HEADER.Characteristics & IMAGE_FILE_DLL:
        raise NotApplicable("the input is a DLL (the helper itself carries no payload)")
    start = next(agent.embedded_pe_offsets(), None)
    if start is None:
        raise NotApplicable("no embedded PE")
    helper = agent.carve_helper(start)
    collector.add(check_helper(helper), helper)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs. No external tool."""
    return "built-in: embedded PE carve at its section-table end (pefile)"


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
        "Example: python tarnrat_unpacker.py packed.bin --output-dir out/",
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
