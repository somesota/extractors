#!/usr/bin/env python3
"""Inno Setup unpacker: extract the files of an installer (static: parse and decompress, never run).

Standalone core: class ``InnoSetup`` plus the ``unpack()`` entry and the command line. The MACO wrapper beside it
(``innosetup_maco_unpacker.py``) exposes the class to a MACO service. The input is only read as data: nothing
here runs it or what it recovers.

    cti-team sandbox run <folder>/innosetup_unpacker.py <file> --output-dir <dir> [--verbose]      (in the lab; plain `python -I` elsewhere)

The result is always printed as one JSON object.
7.x layout: pure Python (src/innosetup7_format.py); legacy layout: the innoextract program (never a password).
Detection: src/innosetup_detect.py (needs pefile). An encrypted installer is only tagged.
Exit codes: 0 unpacked, 10 identified (parent tags only), 11 not applicable (nothing written), 12 refused (a guard
stopped it), 13 failed, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, List, Optional


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "innosetup"
UNPACKER_VERSION = "2.0.0"
CHILD_TAGS = ["unpacker:innosetup"]  # on every recovered file
TAG_INNOSETUP = "innosetup"
TAG_7X = "innosetup:7x"
TAG_LEGACY = "innosetup:legacy"
TAG_LOCKED = "innosetup:password-protected"
PARENT_TAGS_ALLOWED = ["innosetup", "innosetup:7x", "innosetup:legacy", "innosetup:password-protected"]
CHILD_RELATION = "extracted"
MAGIC_PREFIX = b"MZ"
MIN_INPUT_BYTES = 0x10000  # 64 KB: smaller than any installer
DEFAULT_MAX_CHILDREN = 16  # files taken from one installer
DEFAULT_TIMEOUT_SECONDS = 300  # budget of one innoextract run
SOURCE_DIRECTORY = Path(__file__).resolve().parent / "src"
FILE_TYPE_USER_FILE = 0  # ftUserFile; other types (the uninstaller stub) are not payload


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


def load_inno_modules() -> tuple:
    """Import the ``src/`` modules (they import each other by plain name). Returns ``(detect, fmt)``."""
    if str(SOURCE_DIRECTORY) not in sys.path:
        sys.path.insert(0, str(SOURCE_DIRECTORY))
    import innosetup7_format as fmt  # type: ignore[import-not-found]
    import innosetup_detect as detect  # type: ignore[import-not-found]

    return detect, fmt


def inno_generation(sample_path: Path, detect: Any) -> Optional[str]:
    """None when the file has no offset table with Inno's magic, else detect.LEGACY or detect.NATIVE_7X."""
    raw = detect.find_offset_table_resource(sample_path)
    if raw is None or len(raw) < 16 or raw[0:12] != detect.SETUPLDR_OFFSET_TABLE_MAGIC:
        return None
    version = struct.unpack_from("<I", raw, 12)[0]
    return detect.NATIVE_7X if version >= 2 else detect.LEGACY


class InnoSetup:
    """Inno Setup installer: detect the generation, extract with the 7.x parser or innoextract."""

    @staticmethod
    def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
        """Detection, then the 7.x parser or innoextract. Returns the parent tags."""
        detect, fmt = load_inno_modules()
        try:
            generation = inno_generation(input_path, detect)
        except detect.DetectError as error:
            raise NotApplicable(str(error)) from error
        if generation is None:
            raise NotApplicable("no Inno Setup offset table")
        if generation == detect.LEGACY:
            return InnoSetup.extract_legacy(input_path, collector, scratch_dir / "innoextract", limits)
        return InnoSetup.extract_7x(input_path, collector, fmt, limits)

    @staticmethod
    def extract_legacy(input_path: Path, collector: "ChildCollector", out_dir: Path, limits: "Limits") -> List[str]:
        """Legacy layout: ``innoextract --extract`` (no password), then every file it wrote goes to the collector."""
        tags = [TAG_INNOSETUP, TAG_LEGACY]
        binary = shutil.which("innoextract")
        if binary is None:
            LOG.error("innoextract is not installed: legacy installer tagged only")
            return tags
        out_dir.mkdir(parents=True, exist_ok=True)
        command = [binary, "--extract", "--output-dir", str(out_dir), str(input_path)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=limits.timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            LOG.warning("innoextract timed out after %d s", limits.timeout_seconds)
            return tags
        locked = "password" in ((completed.stdout or "") + "\n" + (completed.stderr or "")).lower()
        if completed.returncode != 0 and not locked:
            LOG.warning("innoextract failed (rc=%d): %s", completed.returncode, (completed.stderr or completed.stdout).strip()[:500])
        for path in sorted(item for item in out_dir.rglob("*") if item.is_file()):
            if len(collector.files) >= limits.max_children:
                LOG.warning("child limit (%d) reached, remaining files not taken", limits.max_children)
                break
            collector.add(path.name, path.read_bytes())
        return tags + ([TAG_LOCKED] if locked else [])

    @staticmethod
    def extract_7x(input_path: Path, collector: "ChildCollector", fmt: Any, limits: "Limits") -> List[str]:
        """Inno Setup 7.x layout, pure Python; encrypted files are skipped and tagged."""
        tags = [TAG_INNOSETUP, TAG_7X]
        try:
            offsets = fmt.get_loader_offsets(input_path)
            encrypted_header, header_result = fmt.read_first_header_block(input_path, offsets)
        except fmt.FormatError as error:
            if "euFull" in str(error):  # the header itself is password-encrypted: not even the file list is readable
                return tags + [TAG_LOCKED]
            LOG.warning("Inno 7.x header unreadable: %s", error)
            return tags
        try:
            info, file_entries = fmt.parse_full_header(header_result.plaintext)
            location_plaintext = fmt.read_second_header_block(input_path, offsets)
            locations = fmt.read_file_location_entries(fmt.Cursor(location_plaintext), info.counts["NumFileLocationEntries"])
        except fmt.FormatError as error:
            LOG.warning("Inno 7.x entry lists unreadable: %s", error)
            return tags
        locked = InnoSetup.take_7x_files(input_path, collector, fmt, limits, (offsets, info, encrypted_header, file_entries, locations))
        return tags + ([TAG_LOCKED] if locked else [])

    @staticmethod
    def take_7x_files(input_path: Path, collector: "ChildCollector", fmt: Any, limits: "Limits", parsed: tuple) -> int:
        """Extract each user file to the collector; return how many were skipped because their chunk is encrypted."""
        offsets, info, encrypted_header, file_entries, locations = parsed
        locked = 0
        for entry in file_entries:
            if entry.file_type != FILE_TYPE_USER_FILE or not 0 <= entry.location_entry < len(locations):
                continue
            location = locations[entry.location_entry]
            name = (entry.dest_name or entry.source_filename or "_unnamed").replace("\\", "/").split("/")[-1] or "_unnamed"
            if location.chunk_encrypted:
                locked += 1
                continue
            if len(collector.files) >= limits.max_children:
                LOG.warning("child limit (%d) reached, remaining files not taken", limits.max_children)
                break
            try:
                data = fmt.extract_file(input_path, offsets.offset1, info.compress_method, location, base_nonce=encrypted_header.base_nonce, crypt_key=None)
            except fmt.FormatError as error:
                LOG.warning("could not extract %s: %s", clean_name(name), error)
                continue
            collector.add(name, data)
        return locked

    @staticmethod
    def describe_tool(limits: "Limits") -> str:
        """Versions line. Raises RuntimeError when pefile is missing (every file would be rejected) or innoextract is absent."""
        detect, _ = load_inno_modules()
        if detect.pefile is None:
            raise RuntimeError("pefile is not installed: detection would reject every file")
        binary = shutil.which("innoextract")
        if binary is None:
            raise RuntimeError("innoextract not found: legacy installers could not be extracted")
        completed = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10, check=False)
        first_line = (completed.stdout.splitlines() or ["innoextract ?"])[0].strip()
        return f"{first_line}; pefile {detect.pefile.__version__}"


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Hook called by ``unpack()``."""
    return InnoSetup.extract(input_path, collector, scratch_dir, limits)


def describe_tool(limits: "Limits") -> str:
    """Tool line for logs."""
    return InnoSetup.describe_tool(limits)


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
        "Example: python innosetup_unpacker.py packed.bin --output-dir out/",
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
