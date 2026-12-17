#!/usr/bin/env python3
"""StealcStealer unpacker: carves the App-Bound Encryption helper a StealcStealer build injects into browsers.

Standalone core: class ``StealcStealer`` (the stealer read as data), ``extract()`` and the generic ``unpack()`` entry
with its command line. The MACO wrapper beside it (``stealcstealer_maco_unpacker.py``) exposes it to the unpacker
service. Static only: the stealer and the helper are read and written as data, never run or loaded.

    python3 -I stealcstealer_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the helper is written to DIR/<sha256>. How the stealer stores the helper
is explained once in README.md. Shape first: no address or size is hardcoded.

Recipe:
1. the helper starts with a pe_to_shellcode stub written over its "MZ" header, found once in the file; the stub's
   ``add rax, imm32`` gives the offset of the reflective loader that follows the helper's inner PE;
2. the injector function takes the helper address in ``r8`` (``lea r8, [rip + disp32]``, lpBuffer of
   WriteProcessMemory): exactly one such ``lea`` targets the stub (none: not a StealcStealer build);
3. in that function (its ``.pdata`` entry), the register copied into ``r9`` (nSize) holds an immediate: the number of
   bytes the stealer writes into the browser, i.e. the helper's size;
4. the helper is that many bytes from the stub; it must parse as an AMD64 PE and hold the loader inside it.
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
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
from typing import List, Optional

import capstone
import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "stealcstealer"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "1.0.0"
CHILD_TAGS = ["unpacker:stealcstealer"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:stealcstealer"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "carved"  # the helper is stored in plaintext; the stealer writes exactly these bytes into a browser
MAGIC_PREFIX = b"MZ"  # the stealer is a PE executable
MIN_INPUT_BYTES = 0x400
DEFAULT_MAX_CHILDREN = 1  # one helper per build
DEFAULT_TIMEOUT_SECONDS = 120  # unused by this module (no external tool); kept for the generic Limits

AMD64_MACHINE = 0x8664
EXECUTE_FLAG = pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]
EXCEPTION_DIRECTORY = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]
# Public pe_to_shellcode stub over "MZ": pop r10; push r10; call $+5; pop rcx; sub rcx, 9; mov rax, rcx;
# add rax, imm32 (the imm32 follows: offset of the reflective loader); then call rax; ret.
HELPER_STUB = bytes.fromhex("4d5a4552e800000000594883e909488bc14805")
LEA_R8_RIP = b"\x4c\x8d\x05"  # lea r8, [rip + disp32]
LEA_RIP_LENGTH = 7
MAX_HELPER_BYTES = 0x100000  # sanity bound on the size read from code (0x6600 in the known build)
CHILD_NAME = "stealcstealer-abe-helper.bin"  # a label, not a path


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


def register_family(register: str) -> str:
    """Name shared by a register's widths: esi/rsi -> si, r12d/r12 -> r12."""
    if register.startswith("r") and register[1:2].isdigit():
        return register.rstrip("dwb")
    return register[1:]


class StealcStealer:
    def __init__(self, data: bytes) -> None:
        self.data = data
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        if self.pe.FILE_HEADER.Machine != AMD64_MACHINE:
            raise NotApplicable("not an AMD64 PE")

    def locate_helper_stub(self) -> tuple:
        """(file offset of the stub, loader offset from its add rax, imm32); the stub occurs once."""
        first = self.data.find(HELPER_STUB)
        if first < 0:
            raise NotApplicable("no pe_to_shellcode helper stub")
        if self.data.find(HELPER_STUB, first + 1) >= 0:
            raise ExtractionFailed("the helper stub occurs more than once")
        immediate = first + len(HELPER_STUB)
        return first, int.from_bytes(self.data[immediate : immediate + 4], "little")

    def find_blob_reference(self, blob_rva: int) -> int:
        """RVA of the only `lea r8, [rip + disp32]` in the code whose target is the helper."""
        hits = []
        for section in self.pe.sections:
            if not section.Characteristics & EXECUTE_FLAG:
                continue
            code = section.get_data()
            position = code.find(LEA_R8_RIP)
            while position >= 0:
                displacement = int.from_bytes(code[position + 3 : position + 7], "little", signed=True)
                lea_rva = section.VirtualAddress + position
                if lea_rva + LEA_RIP_LENGTH + displacement == blob_rva:
                    hits.append(lea_rva)
                position = code.find(LEA_R8_RIP, position + 1)
        if not hits:  # a pe_to_shellcode file with no injector, e.g. the helper itself
            raise NotApplicable("no injector references the helper stub")
        if len(hits) > 1:
            raise ExtractionFailed(f"expected one lea r8 to the helper, found {len(hits)}")
        return hits[0]

    def find_function_start(self, rva: int) -> int:
        """Begin RVA of the .pdata RUNTIME_FUNCTION holding this RVA."""
        self.pe.parse_data_directories(directories=[EXCEPTION_DIRECTORY])
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_EXCEPTION", []):
            if entry.struct.BeginAddress <= rva < entry.struct.EndAddress:
                return entry.struct.BeginAddress
        raise ExtractionFailed(f"no .pdata function holds RVA {rva:#x}")

    def find_injected_size(self, lea_rva: int) -> int:
        """Immediate of the register copied into r9 (nSize) before the helper lea, same function."""
        begin_rva = self.find_function_start(lea_rva)
        code = self.pe.get_data(begin_rva, lea_rva - begin_rva)
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        immediates, size_register = {}, None
        for _, _, mnemonic, operands in disassembler.disasm_lite(code, begin_rva):
            destination, _, source = operands.partition(", ")
            if mnemonic == "mov" and re.fullmatch(r"0x[0-9a-f]+|\d+", source):
                immediates[register_family(destination)] = int(source, 0)
            elif mnemonic == "mov" and destination == "r9":
                size_register = register_family(source)
        if size_register not in immediates:
            raise ExtractionFailed("no immediate size moved into the r9 argument")
        return immediates[size_register]

    def carve_helper(self) -> bytes:
        """The helper exactly as the stealer writes it into the browser."""
        stub_offset, loader_offset = self.locate_helper_stub()
        blob_rva = self.pe.get_rva_from_offset(stub_offset)
        if blob_rva is None:
            raise ExtractionFailed("the helper stub is outside every section")
        injected_size = self.find_injected_size(self.find_blob_reference(blob_rva))
        if not loader_offset < injected_size <= MAX_HELPER_BYTES:
            raise ExtractionFailed(f"bad sizes: loader {loader_offset:#x}, helper {injected_size:#x}")
        if stub_offset + injected_size > len(self.data):
            raise ExtractionFailed("the helper runs past the end of the file")
        return self.data[stub_offset : stub_offset + injected_size]


def check_helper(helper: bytes) -> None:
    """The stub keeps the inner PE's headers: the helper must parse as an AMD64 PE."""
    try:
        inner = pefile.PE(data=helper, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"the carved helper is not a PE: {error}") from error
    if inner.FILE_HEADER.Machine != AMD64_MACHINE:
        raise ExtractionFailed("the carved helper is not AMD64")


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Carve the embedded helper and hand it to the collector; return the parent tag."""
    helper = StealcStealer(input_path.read_bytes()).carve_helper()
    check_helper(helper)
    collector.add(CHILD_NAME, helper)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs. No external tool."""
    return "StealcStealer helper carving (pefile, capstone)"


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
