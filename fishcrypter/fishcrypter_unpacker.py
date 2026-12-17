#!/usr/bin/env python3
"""FishCrypter stub unpacker: decoder DLL, embedded zip members and the two decrypted payload blobs.

Standalone core: class ``FishCrypter`` (the recipe), ``extract()`` and the generic ``unpack()`` entry with its command
line. The MACO wrapper beside it (``fishcrypter_maco_unpacker.py``) exposes it to the unpacker service. Static only:
the input and every child are read and written as data, never run.

    python3 -I fishcrypter_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; children are written to DIR/<sha256>. How the stub hides its payloads is
explained once in README.md.

Recipe (shape first: no offset, token or password is hardcoded):
1. read the .NET stub with dnfile: the #US heap (ldstr literals) and the managed resources;
2. hand over each resource that is a PE (the decoder DLL) and the members of each zip resource;
3. find the decoder calls by their IL shape: ``ldstr blob; ...; ldstr password; ...; ldstr "Benchmark"; ldc.i4.s 24``;
4. decode each blob with the decoder DLL's chain: basE91, PBKDF2-HMAC-SHA1, X25519 self-exchange, Threefish-256 CBC;
5. keep a decrypted blob only if it is a PE (``MZ``): a wrong password gives noise and no child.
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import hashlib
import io
import json
import logging
import os
import re
import struct
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

import dnfile
import pefile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "fishcrypter"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "2.0.0"
CHILD_TAGS = ["unpacker:fishcrypter"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:fishcrypter"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # blobs are decrypted; the decoder DLL and zip members are carved (the name tells which)
MAGIC_PREFIX = b"MZ"  # the stub is a .NET PE; the real gate is the decoder call shape
MIN_INPUT_BYTES = 1024  # PE headers plus a CLR header; the known stubs are 0.9 and 1.8 MB
DEFAULT_MAX_CHILDREN = 8  # decoder DLL, zip member(s), two blobs
DEFAULT_TIMEOUT_SECONDS = 240  # unused by this module (no external tool); kept for the generic Limits

# The decoder call, IL of both known stubs (the second form has no ldnull):
#   ldstr blob; stloc.s; [ldnull; stloc.s]; ldstr password; stloc.s; ldloc.s; ldstr "Benchmark";
#   ldc.i4.s 24 (BindingFlags Static|Public). ldstr = 0x72 + 3-byte #US offset + table byte 0x70.
DECODER_CALL = re.compile(
    rb"\x72(...)\x70\x13.(?:\x14\x13.)?\x72(...)\x70\x13.\x11.\x72(...)\x70\x1f\x18", re.DOTALL
)
DECODER_METHOD = "Benchmark"  # IBar2Double.ADXPlot.Benchmark(string base91Text, string password)
MAX_BLOB_CHARS = 2_000_000  # bound of one basE91 literal (the known ones hold 75k to 520k characters)
MAX_ZIP_MEMBERS = 4
PE_MAGIC = b"MZ"
ZIP_MAGIC = b"PK\x03\x04"

# Decoder chain constants, read from the decoder DLL.
BASE91_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\""
SALT_BYTES = 16  # blob header: salt(16) || iv(32) || ciphertext
IV_BYTES = 32
BLOCK_BYTES = 32  # Threefish-256 block and key size
PBKDF2_ITERATIONS = 100000
FIELD_PRIME = 2**255 - 19  # Curve25519 field, used by the decoder's scalar hardening
X25519_BASE_POINT = (9).to_bytes(32, "little")
THREEFISH_ROUNDS = 72
THREEFISH_KEY_PARITY = 0x1BD11BDAA9FC1A22  # Threefish key schedule constant C240
THREEFISH_ROTATIONS = (14, 16, 52, 57, 23, 40, 5, 37, 25, 33, 46, 12, 58, 22, 32, 32)  # two per round, period 8
THREEFISH_PERMUTATION = (0, 3, 2, 1)  # Threefish-256 word permutation
WORD_MASK = 2**64 - 1

# dnfile logs "string missing trailing flag" for a #US entry without its flag byte (the cover strings of the known
# stubs have none; the literals this core reads have it). extract() drops that one message while it parses, so a build
# whose call literals lack the byte stays quiet in the CLI, the tests and the service; other dnfile warnings pass.
DNFILE_NOISE_LOGGER = logging.getLogger("dnfile.stream")
DNFILE_NOISE_MESSAGE = "string missing trailing flag"


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


class FishCrypter:
    """One FishCrypter stub, read as data: its resources and its decoder calls."""

    def __init__(self, data: bytes, collector: "ChildCollector") -> None:
        try:
            self.dotnet = dnfile.dnPE(data=data)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        if self.dotnet.net is None or self.dotnet.net.user_strings is None:
            raise NotApplicable("not a .NET assembly with a #US heap")
        self.data = data
        self.collector = collector

    # ---- 2. Resources: decoder DLL, zip of another build ---------------------------------------
    def carve_resources(self) -> None:
        """Hand over each managed resource that is a PE and the members of each zip resource."""
        for resource in self.dotnet.net.resources or []:
            content = resource.data
            if not isinstance(content, bytes):
                continue
            if content[:2] == PE_MAGIC:
                self.collector.add(f"decoder-dll-{resource.name}", content)
            elif content[:4] == ZIP_MAGIC:
                self.carve_zip_members(content)

    def carve_zip_members(self, archive_bytes: bytes) -> None:
        """Read the zip in memory; a member above the child cap is skipped before it is inflated."""
        try:
            archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
        except zipfile.BadZipFile as error:
            raise ExtractionFailed(f"a resource looks like a zip but is damaged: {error}") from error
        for info in archive.infolist()[:MAX_ZIP_MEMBERS]:
            if info.file_size > self.collector.limits.max_child_bytes:
                self.collector.notes.append(f"zip member {clean_name(info.filename)}: larger than the child cap")
                continue
            self.collector.add(f"zip-member-{info.filename}", archive.read(info))

    # ---- 3. Decoder calls: blob and password of each Benchmark call ----------------------------
    def find_decoder_calls(self) -> List[Tuple[str, str]]:
        """(basE91 blob, password) of each ``Benchmark`` call, in IL order."""
        calls = []
        for match in DECODER_CALL.finditer(self.data):
            blob, password, method = (self.read_literal(group) for group in match.groups())
            if method == DECODER_METHOD and blob and password:
                calls.append((blob, password))
        return calls

    def read_literal(self, offset_bytes: bytes) -> Optional[str]:
        """The #US literal at a 3-byte little-endian heap offset, or None if there is none."""
        heap = self.dotnet.net.user_strings
        offset = int.from_bytes(offset_bytes, "little")
        if not 0 < offset < heap.sizeof():
            return None
        entry = heap.get(offset, encoding="utf-16-le", errors="replace")
        return None if entry is None else entry.value

    # ---- 4-5. Decode each blob, keep the PE files ----------------------------------------------
    def decode_payload_blobs(self, calls: List[Tuple[str, str]]) -> None:
        """Decode every call's blob with its password; keep the results that are PE files."""
        for number, (blob, password) in enumerate(calls, start=1):
            if len(blob) > MAX_BLOB_CHARS:
                raise ExtractionFailed(f"blob {number}: {len(blob)} characters exceed the bound")
            try:
                plain = decode_blob(blob, password)
            except ValueError as error:
                raise ExtractionFailed(f"blob {number}: {error}") from error
            if plain[:2] != PE_MAGIC:
                self.collector.notes.append(f"blob {number}: decrypted bytes are not a PE (wrong password?)")
                continue
            self.collector.add(f"blob-{number}-payload", plain)


# ---- Decoder chain: IBar2Double.ADXPlot.Benchmark(text, password) of the decoder DLL ---------------------------------
def decode_base91(text: str) -> bytes:
    """Standard basE91 decode; characters outside the alphabet are skipped, as the decoder does."""
    value_of = {char: index for index, char in enumerate(BASE91_ALPHABET)}
    output = bytearray()
    bit_buffer = 0
    bit_count = 0
    pending = -1
    for char in text:
        if char not in value_of:
            continue
        if pending < 0:
            pending = value_of[char]
            continue
        pending += value_of[char] * 91
        bit_buffer |= pending << bit_count
        bit_count += 13 if (pending & 8191) > 88 else 14
        pending = -1
        while bit_count > 7:
            output.append(bit_buffer & 255)
            bit_buffer >>= 8
            bit_count -= 8
    if pending >= 0:
        output.append((bit_buffer | pending << bit_count) & 255)
    return bytes(output)


def harden_scalar(digest: bytes) -> bytes:
    """The decoder's Harden: x = le(digest) mod 2^255, y = x * (2x)^(2^252-3), h = y + y^2 (mod p)."""
    x_value = int.from_bytes(digest, "little") & (2**255 - 1)
    y_value = x_value * pow(2 * x_value, 2**252 - 3, FIELD_PRIME) % FIELD_PRIME
    return ((y_value + y_value * y_value) % FIELD_PRIME).to_bytes(32, "little")


def derive_threefish_key(password: str, salt: bytes) -> bytes:
    """PBKDF2 -> SHA-256 -> Harden -> X25519 exchange with its own public key -> SHA-256."""
    derived = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)
    private_key = X25519PrivateKey.from_private_bytes(harden_scalar(hashlib.sha256(derived).digest()))
    return hashlib.sha256(private_key.exchange(private_key.public_key())).digest()


def rotate_left(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (64 - amount))) & WORD_MASK


def build_subkeys(key: bytes) -> List[List[int]]:
    """Threefish-256 key schedule with a zero tweak: fifth word = C240 xor the key words; 19 subkeys."""
    words = list(struct.unpack("<4Q", key))
    parity = THREEFISH_KEY_PARITY
    for word in words:
        parity ^= word
    words.append(parity)
    subkeys = []
    for subkey_index in range(THREEFISH_ROUNDS // 4 + 1):
        subkey = [words[(subkey_index + position) % 5] for position in range(4)]
        subkey[3] = (subkey[3] + subkey_index) & WORD_MASK
        subkeys.append(subkey)
    return subkeys


def decrypt_block(block: bytes, subkeys: List[List[int]]) -> bytes:
    """Threefish-256 decryption: undo the 72 rounds (permute back, un-mix), subtracting the subkeys."""
    state = list(struct.unpack("<4Q", block))
    for round_index in range(THREEFISH_ROUNDS, -1, -1):
        if round_index % 4 == 0:
            subkey = subkeys[round_index // 4]
            state = [(state[word] - subkey[word]) & WORD_MASK for word in range(4)]
        if round_index == 0:
            break
        previous = list(state)
        for position in range(4):
            state[THREEFISH_PERMUTATION[position]] = previous[position]
        rotation_row = (round_index - 1) % 8
        for pair in range(2):
            rotation = THREEFISH_ROTATIONS[rotation_row * 2 + pair]
            first = state[2 * pair]
            second = rotate_left(first ^ state[2 * pair + 1], 64 - rotation)
            state[2 * pair] = (first - second) & WORD_MASK
            state[2 * pair + 1] = second
    return struct.pack("<4Q", *state)


def decode_blob(text: str, password: str) -> bytes:
    """basE91 -> salt | IV | ciphertext -> Threefish-256 CBC with the derived key -> lenient unpad."""
    raw = decode_base91(text)
    ciphertext = raw[SALT_BYTES + IV_BYTES :]
    if not ciphertext or len(ciphertext) % BLOCK_BYTES:
        raise ValueError(f"ciphertext length must be a non-zero multiple of 32, got {len(ciphertext)}")
    subkeys = build_subkeys(derive_threefish_key(password, raw[:SALT_BYTES]))
    previous = raw[SALT_BYTES : SALT_BYTES + IV_BYTES]
    plain = bytearray()
    for offset in range(0, len(ciphertext), BLOCK_BYTES):
        block = ciphertext[offset : offset + BLOCK_BYTES]
        plain += bytes(left ^ right for left, right in zip(decrypt_block(block, subkeys), previous))
        previous = block
    pad_length = plain[-1]  # the decoder drops 1..32 bytes without checking them
    return bytes(plain[:-pad_length]) if 1 <= pad_length <= BLOCK_BYTES else bytes(plain)


def is_not_dnfile_noise(record: logging.LogRecord) -> bool:
    """Logging filter: False only for the known harmless dnfile message."""
    return record.getMessage() != DNFILE_NOISE_MESSAGE


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Run the recipe on the stub; return the parent tags. NotApplicable when there is no decoder call."""
    DNFILE_NOISE_LOGGER.addFilter(is_not_dnfile_noise)
    try:
        stub = FishCrypter(input_path.read_bytes(), collector)
        calls = stub.find_decoder_calls()
        if not calls:
            raise NotApplicable("no ldstr blob / ldstr password / ldstr Benchmark call")
        stub.carve_resources()
        stub.decode_payload_blobs(calls)
    finally:
        DNFILE_NOISE_LOGGER.removeFilter(is_not_dnfile_noise)
    if not collector.files:
        raise ExtractionFailed("the stub has the decoder call but no child could be recovered")
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs (tool name and version)."""
    return f"{UNPACKER_NAME} {UNPACKER_VERSION} (dnfile, cryptography X25519, basE91 and Threefish-256 in Python)"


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
        "Example: python fishcrypter_unpacker.py stub.bin --output-dir out/",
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
