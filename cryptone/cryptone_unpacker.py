#!/usr/bin/env python3
"""CryptOne unpacker core: recover the build's parameters, decrypt stage-2, carve the embedded PE. Static only.

Standalone core: class ``CryptOne`` plus the ``unpack()`` entry and the command line. The wrapper beside it
(``cryptone_maco_unpacker.py``) exposes the class to a MACO service. The input is only read as data:
nothing here runs it, allocates executable memory for it, or runs what it recovers.

    cti-team sandbox run <folder>/cryptone_unpacker.py <file> --output-dir <dir> [--verbose]      (in the lab; plain `python -I` elsewhere)

The result is always printed as one JSON object.

Input : a CryptOne (Delphi crypter) stub PE32 that carries its ciphered stage-2 in a PE resource of any name, or (CLI
        only) an already-isolated ciphered blob that does not parse as a PE ("standalone" fallback).
Output: the embedded PE payload (one child, named by SHA-256, label ``cryptone-payload.exe``). The decrypted stage-2 buffer
        itself is not written (raw code with no file magic: the classifier would drop it); its sha256 is in the notes.
Exit codes: 0 unpacked, 10 identified (parent tags only), 11 not applicable (nothing written), 12 refused (a guard
stopped it), 13 failed, 2 usage.

The recipe, which hardcodes no value of a given build:
1. recover : ``recover_parameters()`` -- for each resource of at least 4096 bytes, add_xorkey by a known-plaintext attack
             on its first 24 bytes (``KNOWN_PLAINTEXTS``), then data/junk block sizes from the stub's code signature or,
             failing that, a bounded structural search confirmed by a valid embedded PE. No resource name, key or block
             size of a given build is hardcoded.
2. locate  : the resource (or the whole input in standalone mode)
3. decrypt : drop the 4-byte size prefix, de-interleave (keep data_block_size, skip junk_block_size), reverse
             ``plaintext_dword = (ciphered_dword + i) XOR (i + add_xorkey)``
4. check   : longest known-plaintext prefix (log only)
5. carve   : the last ``<size dword><MZ...>`` candidate that parses as a size-consistent PE (pefile)

Not mine (no parameters recoverable) is ``not_applicable``; parameters recovered but no stage-2 or no PE is ``failed``.
Example of a real build: data_block_size 0xDC, junk_block_size 0x15, add_xorkey 0x92F98, recovered with no config.
Third-party import: pefile (guarded import, ``failed`` when absent).
The PER-UNPACKER block has five sections: parameters, cipher, recovery, pipeline, known plaintexts.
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
from typing import List, Optional, Union

try:  # pefile parses the stub and validates the carved PE
    import pefile
except ImportError:  # the module still imports (CLI --help, the service's scan); extract() then reports "failed"
    pefile = None


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "cryptone"
CHILD_TAGS = ["unpacker:cryptone"]  # on every recovered child
UNPACKER_VERSION = "2.0.0"  # parameters recovered from the file, no build constant
PARENT_TAGS_ALLOWED = ["packer:cryptone"]  # every tag extract() may return (read by the service, allowlist)
CHILD_RELATION = "carved"  # the embedded PE is carved out of the decrypted stage-2 buffer
MAGIC_PREFIX = b""  # no magic gate: the standalone fallback takes a non-PE blob (CLI); the service gates with yara_rule
MIN_INPUT_BYTES = 1024
DEFAULT_MAX_CHILDREN = 1  # one child per stub: the embedded PE
DEFAULT_TIMEOUT_SECONDS = 180  # informative (no subprocess): the structural search takes up to ~1 min on a multi-MB resource
CHILD_NAME = "cryptone-payload.exe"  # label only, as data
NOTE_PREFIX = "cryptone:"  # marks the informative notes (recovered parameters), apart from the guard notes

# Loggers of the cipher and recovery sections, under the unpacker logger tree.
CRYPTO_LOG = logging.getLogger(f"unpacker.{UNPACKER_NAME}.crypto")
RECOVERY_LOG = logging.getLogger(f"unpacker.{UNPACKER_NAME}.recovery")


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


# ======== Parameters: CryptoneParams ========
# CryptoneParams -- the per-build parameters that drive decryption.
#
# Shared between the pipeline section (uses them to decrypt) and
# the recovery section (derives them from the sample itself, without a
# human having reverse-engineered the build first).

ResourceId = Union[str, int]


def _as_int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _as_hex(value: int) -> str:
    return f"0x{value:X}"


@dataclass
class CryptoneParams:
    """Per-build CryptOne decryption parameters."""

    data_block_size: int
    junk_block_size: int
    add_xorkey: int
    location: str = "resource"          # "resource", "offset", or "standalone"
    resource_type: Optional[ResourceId] = None
    resource_name: Optional[ResourceId] = None
    file_offset: Optional[int] = None
    length: Optional[int] = None

    @classmethod
    def from_config_file(cls, path: Path) -> "CryptoneParams":
        raw = json.loads(path.read_text(encoding="utf-8"))

        for key in ("data_block_size", "junk_block_size", "add_xorkey"):
            if key not in raw:
                raise ValueError(f"Config {path} is missing required key {key!r}")

        location = raw.get("location", "resource")
        if location == "resource":
            for key in ("resource_type", "resource_name"):
                if key not in raw:
                    raise ValueError(f"Config {path} has location=resource but is missing {key!r}")
        elif location == "offset":
            for key in ("file_offset", "length"):
                if key not in raw:
                    raise ValueError(f"Config {path} has location=offset but is missing {key!r}")
        elif location == "standalone":
            pass  # no extra keys required -- the whole file is the ciphered blob
        else:
            raise ValueError(f"Config {path} has unknown location {location!r} (expected 'resource', 'offset', or 'standalone')")

        return cls(
            data_block_size=_as_int(raw["data_block_size"]),
            junk_block_size=_as_int(raw["junk_block_size"]),
            add_xorkey=_as_int(raw["add_xorkey"]),
            location=location,
            resource_type=raw.get("resource_type"),
            resource_name=raw.get("resource_name"),
            file_offset=_as_int(raw["file_offset"]) if "file_offset" in raw else None,
            length=_as_int(raw["length"]) if "length" in raw else None,
        )

    def to_dict(self) -> dict:
        d = {
            "location": self.location,
            "data_block_size": _as_hex(self.data_block_size),
            "junk_block_size": _as_hex(self.junk_block_size),
            "add_xorkey": _as_hex(self.add_xorkey),
        }
        if self.location == "resource":
            d["resource_type"] = self.resource_type
            d["resource_name"] = self.resource_name
        elif self.location == "offset":
            d["file_offset"] = _as_hex(self.file_offset)
            d["length"] = _as_hex(self.length)
        # standalone: nothing extra -- the whole file is the ciphered blob
        return d

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_dict(), indent=4) + "\n", encoding="utf-8")


# ======== Cipher: cipher and payload location ========
# CryptOne's stage-2 cipher, and locating the payload inside it.
#
# Pure functions with no notion of *where* parameters come from (a config
# file or automatic recovery) -- both the pipeline section and
# the recovery section build on these.


def deinterleave_blocks(ciphered: bytes, data_block_size: int, junk_block_size: int) -> bytes:
    """Strip CryptOne's interleaved junk bytes, reproducing the stub's loop:

        for (i = 0; i < total; i += data_block_size + junk_block_size)
            memcpy(dst, src + i + 4, data_block_size)

    The leading 4 bytes of `ciphered` are CryptOne's own size-prefix DWORD
    (not part of the interleaved data); skipping them once at the start is
    equivalent to the stub's per-window "+4", since both produce the same
    block-start offsets (4, 4+stride, 4+2*stride, ...).
    """
    stride = data_block_size + junk_block_size
    cleaned = bytearray()
    offset = 4
    while offset < len(ciphered):
        cleaned += ciphered[offset:offset + data_block_size]
        offset += stride
    return bytes(cleaned)


def add_xor_decrypt(cleaned: bytes, add_xorkey: int) -> bytes:
    """Reverse the per-DWORD ADD-then-XOR cipher:

        plaintext_dword = (ciphered_dword + i) XOR (i + add_xorkey)  (mod 2**32)

    where `i` is the running byte offset into the de-interleaved ciphertext.
    """
    usable_len = len(cleaned) - (len(cleaned) % 4)
    out = bytearray(usable_len)
    for i in range(0, usable_len, 4):
        (ciphered_dword,) = struct.unpack_from("<I", cleaned, i)
        plaintext_dword = ((ciphered_dword + i) & 0xFFFFFFFF) ^ ((i + add_xorkey) & 0xFFFFFFFF)
        struct.pack_into("<I", out, i, plaintext_dword)
    return bytes(out)


def decrypt_stage2(ciphered: bytes, params: CryptoneParams) -> bytes:
    cleaned = deinterleave_blocks(ciphered, params.data_block_size, params.junk_block_size)
    return add_xor_decrypt(cleaned, params.add_xorkey)


def looks_like_valid_pe(candidate: bytes, declared_size: int) -> bool:
    """Confirm `candidate` parses as a PE whose own section table is
    consistent with `declared_size` -- the check that rejects a coincidental
    'MZ' byte pair rather than accepting a truncated or garbage slice."""
    try:
        pe = pefile.PE(data=candidate, fast_load=True)
        pe.parse_data_directories(directories=[])
    except Exception:
        return False
    if not pe.sections:
        return False
    last_section_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    return 0 < last_section_end <= declared_size


def find_embedded_pe_candidates(buffer: bytes) -> list[tuple[int, int]]:
    """Scan for every '<4-byte size DWORD><MZ ...>' pattern in `buffer` and
    keep the ones that validate as a size-consistent PE. CryptOne stage-2
    buffers place the payload after a stub or a decoy PE, at a build-specific
    offset, so this scans rather than assuming a fixed layout."""
    candidates = []
    idx = buffer.find(b"MZ")
    while idx != -1:
        if idx >= 4:
            declared_size = struct.unpack_from("<I", buffer, idx - 4)[0]
            if 0 < declared_size <= len(buffer) - idx:
                candidate = buffer[idx:idx + declared_size]
                if looks_like_valid_pe(candidate, declared_size):
                    candidates.append((idx, declared_size))
        idx = buffer.find(b"MZ", idx + 1)
    return candidates


def extract_payload(stage2: bytes) -> tuple[Optional[bytes], Optional[int]]:
    """Return (payload_bytes, offset_in_stage2), or (None, None) if no
    payload could be located.

    If stage-2 itself parses as a PE at offset 0, it *is* the payload. Some
    builds instead prepend a decoy PE ahead of the real one; when the scan
    finds several validated candidates, the last one is used, matching the
    "decoy first, real payload last" layout seen in those builds.
    """
    if stage2[:2] == b"MZ" and looks_like_valid_pe(stage2, len(stage2)):
        return stage2, 0

    candidates = find_embedded_pe_candidates(stage2)
    if not candidates:
        return None, None
    for offset, size in candidates:
        CRYPTO_LOG.info("Embedded PE candidate at stage-2 offset 0x%X, declared size 0x%X", offset, size)
    offset, size = candidates[-1]
    return stage2[offset:offset + size], offset


# ======== Recovery: automatic parameter recovery ========
# Find CryptOne's decryption parameters without a
# human having reverse-engineered the build first.
#
# Two independent techniques, in order:
#
# 1. `find_block_and_junk_sizes_from_code` -- data_block_size and
#    junk_block_size are constants the packer stub's own code loads and adds
#    together; matching the instruction sequence that does that reads them
#    straight from the binary. Deterministic when it matches; only covers the
#    instruction shapes seen in RE so far (see README.md).
#
# 2. `search_block_and_junk_sizes` -- a bounded structural search, used only
#    when (1) finds no signature match. It doesn't need an exact match to a
#    previously-seen build: each candidate is screened by whether decrypting
#    with it produces *only* printable-ASCII/NUL bytes at several block
#    boundaries (the way an API-import table reads) and confirmed by whether
#    a valid embedded PE falls out at the end.
#
# Both need add_xorkey first: `recover_add_xorkey` gets that from a
# known-plaintext attack against the known-plaintext table, but only needs a short,
# family-level shared prefix -- not an exact match to one specific previously
# recorded build -- which is what actually generalizes to new samples.

IMAGE_SCN_MEM_EXECUTE = 0x20000000

# Resources smaller than this are skipped as candidates (icons, version
# info, manifests, ...) -- every observed CryptOne stage-2 blob has run in
# the hundreds of KB. Lower this if a future build turns out smaller.
MIN_CANDIDATE_SIZE = 4096

# A recovered key must repeat exactly for this many leading DWORDs before
# it's trusted (also used as the structural search's per-block-boundary
# check depth, see CHECK_BLOCKS below). The cipher is deterministic, so a
# handful of matching DWORDs is already very unlikely by chance for
# genuinely random ciphertext -- but real stage-2 buffers contain repeated,
# text-like API-name fragments, which are more self-similar than random
# noise and need more than the bare minimum to reliably tell a real match
# from a coincidental one. Empirically, 6 roughly halves the number of
# false positives that reach the expensive confirming check (measured
# against a 3MB stage-2 resource) compared to 4, without missing the real
# match.
MIN_CONSISTENT_DWORDS = 6

# Bounds for the structural fallback search (technique 2). Both are well
# above every value seen in RE so far; raise them if a future build needs
# it, at the cost of a longer search.
MAX_DATA_BLOCK_SIZE = 4096
MAX_JUNK_BLOCK_SIZE = 2048


# ----------- Technique 1: read the constants out of the stub's own code -----------

# Both variants match: push <reg>; call <memcpy-like helper>; add esp, 0xC;
# then two "mov reg, [junk_size_va]" / "add reg, [block_size_va]" loads that
# get summed into a running destination index. group(1) = junk_block_size's
# VA, group(2) = data_block_size's VA.
_BLOCK_JUNK_SIZE_CODE_SIGNATURES = [
    re.compile(rb"[\x50-\x57]\xE8.{4}\x83\xC4\x0C\xA1(.{4})\x03\x05(.{4})\x03\x05.{4}", re.DOTALL),
    re.compile(rb"[\x50-\x57]\xE8.{4}\x83\xC4\x0C\x8B\x15(.{4})\x03\x15(.{4})\x03\x15.{4}", re.DOTALL),
]


def read_dword_from_va(pe: "pefile.PE", va: int) -> Optional[int]:
    """Read a little-endian DWORD stored at absolute virtual address `va`."""
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for section in pe.sections:
        start = section.VirtualAddress
        size = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if not (start <= rva < start + size):
            continue
        data = section.get_data()
        offset = rva - start
        if offset + 4 > len(data):
            return None
        return struct.unpack_from("<I", data, offset)[0]
    return None


def find_block_and_junk_sizes_from_code(pe: "pefile.PE") -> Optional[tuple[int, int]]:
    """Return (data_block_size, junk_block_size) read directly from the
    packer stub's code, or None if no known instruction signature matches."""
    for section in pe.sections:
        if not (section.Characteristics & IMAGE_SCN_MEM_EXECUTE):
            continue
        code = section.get_data()
        for pattern in _BLOCK_JUNK_SIZE_CODE_SIGNATURES:
            m = pattern.search(code)
            if m is None:
                continue
            junk_va, block_va = struct.unpack("<I", m.group(1))[0], struct.unpack("<I", m.group(2))[0]
            junk_block_size = read_dword_from_va(pe, junk_va)
            data_block_size = read_dword_from_va(pe, block_va)
            if data_block_size and junk_block_size is not None:
                return data_block_size, junk_block_size
    return None


# ----------- Recovering the XOR key (needed by both techniques) -----------

def _key_at(ciphered: bytes, known_plaintext: bytes, i: int) -> int:
    """Solve `plaintext_dword = (ciphered_dword + i) XOR (i + key)` for key,
    at destination byte offset `i` into the first data block -- valid only
    while `i` stays within that block, before any junk has been mixed in."""
    (ciphered_dword,) = struct.unpack_from("<I", ciphered, 4 + i)
    (plaintext_dword,) = struct.unpack_from("<I", known_plaintext, i)
    i_plus_key = ((ciphered_dword + i) & 0xFFFFFFFF) ^ plaintext_dword
    return (i_plus_key - i) & 0xFFFFFFFF


def recover_add_xorkey(ciphered: bytes, min_consistent_dwords: int = MIN_CONSISTENT_DWORDS) -> Optional[tuple[int, int]]:
    """Recover add_xorkey via a known-plaintext attack against the first
    few DWORDs of `ciphered`, right after CryptOne's own 4-byte size prefix.

    Deliberately only checks a short window: per-build randomization means
    the *rest* of a stage-2 buffer usually won't match a specific recorded
    case, but the leading stub-header bytes are shared across many builds
    of the same family, which is enough to solve for the key. Returns
    (add_xorkey, matching known-plaintext case index), or None.
    """
    for case_index, known_plaintext in enumerate(KNOWN_PLAINTEXTS):
        span = min_consistent_dwords * 4
        if len(known_plaintext) < span or len(ciphered) < 4 + span:
            continue
        key = _key_at(ciphered, known_plaintext, 0)
        if all(_key_at(ciphered, known_plaintext, i) == key for i in range(4, span, 4)):
            return key, case_index
    return None


# ----------- Technique 2: structural fallback search -----------

def _printable_or_nul_ratio(data: bytes) -> float:
    good = sum(1 for b in data if b == 0 or 0x20 <= b <= 0x7E)
    return good / len(data) if data else 0.0


# How many block boundaries the cheap pass checks before treating a
# candidate as worth the expensive confirming decrypt. This is what keeps
# the search's cost roughly independent of the ciphered resource's size:
# checking only the second block gives a false-positive rate too high to
# stay cheap once the resource runs into the megabytes (each false positive
# then costs a full decrypt of the whole thing); checking several widely
# separated blocks drives the false-positive rate down geometrically for a
# per-candidate cost that's still O(1), not O(resource size).
CHECK_BLOCKS = 3


def _looks_plausible_at_block_boundaries(
    ciphered: bytes, data_block_size: int, junk_block_size: int, add_xorkey: int, confirm_dwords: int, check_blocks: int = CHECK_BLOCKS,
) -> bool:
    stride = data_block_size + junk_block_size
    blocks_checked = 0
    for block_index in range(1, check_blocks + 1):
        base = 4 + block_index * stride
        if base + confirm_dwords * 4 > len(ciphered):
            break
        dest_start = block_index * data_block_size
        for step in range(confirm_dwords):
            i = dest_start + step * 4
            (ciphered_dword,) = struct.unpack_from("<I", ciphered, base + step * 4)
            plaintext_dword = ((ciphered_dword + i) & 0xFFFFFFFF) ^ ((i + add_xorkey) & 0xFFFFFFFF)
            if _printable_or_nul_ratio(struct.pack("<I", plaintext_dword)) < 1.0:
                return False
        blocks_checked += 1
    return blocks_checked > 0


def search_block_and_junk_sizes(
    ciphered: bytes,
    add_xorkey: int,
    max_data_block_size: int = MAX_DATA_BLOCK_SIZE,
    max_junk_block_size: int = MAX_JUNK_BLOCK_SIZE,
) -> Optional[tuple[int, int]]:
    """Search for (data_block_size, junk_block_size) independent of any
    specific known plaintext, using the already-recovered add_xorkey.

    Cheap pass: for each candidate pair, decrypt a handful of DWORDs at
    several widely separated block boundaries and require every one of those
    bytes to be printable ASCII or NUL (the way an API-import table reads --
    a strict all-or-nothing check, not a majority) -- a statistical filter,
    not a content match, so
    it doesn't need this exact build to have been seen before, and its cost
    doesn't grow with the resource's size. Confirming pass: survivors are
    validated by running the real decrypt-then-extract-payload pipeline and
    requiring a valid embedded PE to fall out, which is essentially a
    zero-false-positive check -- the cheap pass exists so this rarely runs.
    """
    for data_block_size in range(16, max_data_block_size, 4):
        if 4 + data_block_size + 4 > len(ciphered):
            break
        confirm_dwords = min(MIN_CONSISTENT_DWORDS, data_block_size // 4)

        for junk_block_size in range(max_junk_block_size):
            if 4 + data_block_size + junk_block_size + confirm_dwords * 4 > len(ciphered):
                break
            if not _looks_plausible_at_block_boundaries(ciphered, data_block_size, junk_block_size, add_xorkey, confirm_dwords):
                continue

            params = CryptoneParams(data_block_size=data_block_size, junk_block_size=junk_block_size, add_xorkey=add_xorkey)
            stage2 = decrypt_stage2(ciphered, params)
            payload, _ = extract_payload(stage2)
            if payload is not None:
                return data_block_size, junk_block_size
    return None


# ----------- Locating candidate resources -----------

def iter_pe_resources(pe: "pefile.PE"):
    """Yield (resource_type, resource_name, data) for every leaf resource
    entry in the PE, both identifiers as a str (named) or int (numeric ID)
    -- the same representation CryptoneParams.resource_type/name expects."""
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return
    image = pe.get_memory_mapped_image()
    for type_entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if not hasattr(type_entry, "directory"):
            continue
        resource_type: ResourceId = str(type_entry.name) if type_entry.name is not None else type_entry.id
        for name_entry in type_entry.directory.entries:
            if not hasattr(name_entry, "directory"):
                continue
            resource_name: ResourceId = str(name_entry.name) if name_entry.name is not None else name_entry.id
            for lang_entry in name_entry.directory.entries:
                data_rva = lang_entry.data.struct.OffsetToData
                size = lang_entry.data.struct.Size
                yield resource_type, resource_name, image[data_rva:data_rva + size]


# ----------- Top-level recovery -----------

def recover_parameters_standalone(sample_path: Path) -> Optional[CryptoneParams]:
    """Recover parameters when `sample_path` IS the ciphered stage-2 blob
    itself -- e.g. a resource already isolated by an external tool, with no
    parent PE available to read a resource directory or code section from.

    Skips `find_block_and_junk_sizes_from_code` entirely: there is no code
    section to read the two constants from in this mode, so recovery always
    falls to the structural search (technique 2), which costs up to roughly
    a minute on a multi-MB blob (see README.md's perf note).
    """
    data = sample_path.read_bytes()
    if len(data) < MIN_CANDIDATE_SIZE:
        return None

    key_result = recover_add_xorkey(data)
    if key_result is None:
        return None
    add_xorkey, case_index = key_result
    RECOVERY_LOG.info(
        "Recovered add_xorkey=0x%X from standalone input (known-plaintext case %d)",
        add_xorkey, case_index,
    )

    block_and_junk = search_block_and_junk_sizes(data, add_xorkey)
    if block_and_junk is None:
        return None
    RECOVERY_LOG.info("Recovered block/junk sizes via structural search: data_block_size=0x%X junk_block_size=0x%X", *block_and_junk)

    return CryptoneParams(
        data_block_size=block_and_junk[0],
        junk_block_size=block_and_junk[1],
        add_xorkey=add_xorkey,
        location="standalone",
    )


def recover_parameters(sample_path: Path) -> Optional[CryptoneParams]:
    """Search the sample's PE resources for CryptOne's ciphered stage-2 blob
    and recover the parameters needed to decrypt it. Returns None if no
    resource yielded a usable key, or if block/junk sizes couldn't be
    determined for one that did.

    Falls back to `recover_parameters_standalone` if `sample_path` doesn't
    parse as a PE at all -- e.g. an already-isolated resource with no parent
    PE (see that function's docstring).
    """
    try:
        pe = pefile.PE(str(sample_path))
    except pefile.PEFormatError:
        RECOVERY_LOG.info("Input does not parse as a PE -- trying standalone (already-isolated blob) recovery")
        return recover_parameters_standalone(sample_path)

    code_derived = find_block_and_junk_sizes_from_code(pe)
    if code_derived is not None:
        RECOVERY_LOG.info("Found block/junk size constants in code: data_block_size=0x%X junk_block_size=0x%X", *code_derived)
    else:
        RECOVERY_LOG.info("No known code signature for block/junk sizes matched; falling back to structural search if needed")

    for resource_type, resource_name, data in iter_pe_resources(pe):
        if len(data) < MIN_CANDIDATE_SIZE:
            continue

        key_result = recover_add_xorkey(data)
        if key_result is None:
            continue
        add_xorkey, case_index = key_result
        RECOVERY_LOG.info(
            "Recovered add_xorkey=0x%X from resource type=%r name=%r (known-plaintext case %d)",
            add_xorkey, resource_type, resource_name, case_index,
        )

        block_and_junk = code_derived
        if block_and_junk is not None:
            params = CryptoneParams(data_block_size=block_and_junk[0], junk_block_size=block_and_junk[1], add_xorkey=add_xorkey)
            stage2 = decrypt_stage2(data, params)
            payload, _ = extract_payload(stage2)
            if payload is None:
                RECOVERY_LOG.warning("Code-derived block/junk sizes did not yield a valid payload for this resource; trying structural search")
                block_and_junk = None

        if block_and_junk is None:
            block_and_junk = search_block_and_junk_sizes(data, add_xorkey)
            if block_and_junk is None:
                continue
            RECOVERY_LOG.info("Recovered block/junk sizes via structural search: data_block_size=0x%X junk_block_size=0x%X", *block_and_junk)

        return CryptoneParams(
            data_block_size=block_and_junk[0],
            junk_block_size=block_and_junk[1],
            add_xorkey=add_xorkey,
            location="resource",
            resource_type=resource_type,
            resource_name=resource_name,
        )

    return None


# ======== Pipeline: CryptOne stage-2 decryptor ========
#
# Reverses the decryption that a CryptOne (Delphi crypter) stub performs on
# itself at runtime, so the ciphered stage-2 blob it carries can be recovered
# for static analysis:
#
#     1. Get the build's decryption parameters -- from a config file, or
#        recovered automatically from the sample (see the recovery section).
#     2. Locate the ciphered stage-2 blob (a named/typed PE resource, or a raw
#        byte range).
#     3. Decrypt it (the cipher section: de-interleave the junk bytes, then reverse the
#        per-DWORD ADD-then-XOR cipher).
#     4. Sanity-check the result against known CryptOne stage-2 plaintexts.
#     5. Locate and extract the embedded PE payload within the decrypted
#        buffer (also the cipher section).
#
# This is a read-only, offline decryptor: it does not execute, allocate
# executable memory for, or inject the recovered buffers. See README.md for
# the design rationale and known limitations.
#
# For direct import: `cryptone_unpack()`, `CryptoneUnpackResult`, and the
# `CryptoneUnpackError` exception hierarchy below. `cryptone_unpack()` never
# calls `sys.exit()` or `logging.basicConfig()`, so it is safe to call from a
# long-lived process; attach a handler to the unpacker logger (or its
# `.crypto`/`.recovery` children) to capture its logs.

class CryptoneUnpackError(Exception):
    """Base class for all recoverable `unpack()` failures.

    A caller importing `unpack()` directly (rather than invoking the CLI and
    reading a subprocess exit code) catches this, or one of the specific
    subclasses below, to distinguish "not CryptOne" / "recovery failed" from
    a genuine bug -- the same distinctions the CLI's exit codes used to carry
    across a subprocess boundary.
    """


class ParameterRecoveryError(CryptoneUnpackError):
    """No CryptOne decryption parameters could be recovered automatically."""


class StageLocationError(CryptoneUnpackError):
    """The ciphered stage-2 blob could not be located (bad resource/offset)."""


@dataclass
class CryptoneUnpackResult:
    stage2: bytes
    stage2_sha256: str
    payload: Optional[bytes]
    payload_sha256: Optional[str]
    payload_offset: Optional[int]
    known_plaintext_case: Optional[int]
    params: CryptoneParams
    """The parameters actually used for this run -- whichever was passed in,
    or whatever was auto-recovered. Callers that need to record/report what
    was used (e.g. as a packer attribute) read it from here rather than
    having to hold onto their own `CryptoneParams` separately."""


# ----------- Step 1: locate the ciphered stage-2 blob -----------

def _resource_id_matches(entry, wanted: ResourceId) -> bool:
    if isinstance(wanted, int):
        return entry.id == wanted
    return entry.name is not None and str(entry.name).lower() == str(wanted).lower()


def extract_named_resource(pe: "pefile.PE", resource_type: ResourceId, resource_name: ResourceId) -> bytes:
    """Return the raw bytes of a PE resource identified by type and name.

    CryptOne builds commonly randomize both identifiers as strings, but
    either may also be a numeric resource ID -- config values are matched
    as given (JSON numbers as numeric IDs, JSON strings as names).
    """
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        raise StageLocationError("PE has no resource directory")

    for type_entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if not _resource_id_matches(type_entry, resource_type) or not hasattr(type_entry, "directory"):
            continue
        for name_entry in type_entry.directory.entries:
            if not _resource_id_matches(name_entry, resource_name) or not hasattr(name_entry, "directory"):
                continue
            lang_entry = name_entry.directory.entries[0]
            data_rva = lang_entry.data.struct.OffsetToData
            size = lang_entry.data.struct.Size
            image = pe.get_memory_mapped_image()
            return image[data_rva:data_rva + size]

    raise StageLocationError(f"Resource type={resource_type!r} name={resource_name!r} not found in PE resource directory")


def extract_raw_range(file_bytes: bytes, file_offset: int, length: int) -> bytes:
    """Return a raw byte range, for builds that carry stage-2 directly in a
    section instead of a PE resource. `file_offset`/`length` must come from
    RE -- there is no auto-detection of this layout (see README.md)."""
    return file_bytes[file_offset:file_offset + length]


def locate_ciphered_stage2(pe: Optional["pefile.PE"], file_bytes: bytes, params: CryptoneParams) -> bytes:
    if params.location == "resource":
        return extract_named_resource(pe, params.resource_type, params.resource_name)
    if params.location == "standalone":
        return file_bytes
    return extract_raw_range(file_bytes, params.file_offset, params.length)


# ----------- Step 4: sanity-check the decrypted buffer -----------

def _common_prefix_length(a: bytes, b: bytes) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def match_known_plaintext(decrypted_head: bytes) -> tuple[Optional[int], int]:
    """Compare a decrypted stage-2 head against known-good CryptOne stage-2
    plaintexts (see the known-plaintext table).

    Per-build randomization means even a correct decryption rarely matches a
    known case byte-for-byte past its stub header, so this returns the case
    with the longest matching prefix and that prefix's length, rather than a
    plain yes/no -- a short prefix still confirms "same family, different
    build", which a strict full-buffer comparison would miss.
    """
    best_index, best_length = None, 0
    for index, known in enumerate(KNOWN_PLAINTEXTS):
        length = _common_prefix_length(decrypted_head, known)
        if length > best_length:
            best_index, best_length = index, length
    return best_index, best_length


# ----------- Top-level pipeline -----------

def cryptone_unpack(sample_path: Path, params: Optional[CryptoneParams] = None) -> CryptoneUnpackResult:
    """Run the full pipeline. If `params` is omitted, parameters are
    recovered automatically from the sample (see the recovery section)
    before decryption -- pass an explicit CryptoneParams to skip that and
    use RE-confirmed values instead."""
    if params is None:
        params = recover_parameters(sample_path)
        if params is None:
            raise ParameterRecoveryError(
                "Could not automatically recover CryptOne parameters from any PE resource "
                "-- provide a config file with RE-confirmed parameters instead"
            )

    pe = pefile.PE(str(sample_path)) if params.location == "resource" else None
    file_bytes = sample_path.read_bytes()

    ciphered = locate_ciphered_stage2(pe, file_bytes, params)
    LOG.info("Located %d bytes of ciphered stage-2 data (location=%s)", len(ciphered), params.location)

    stage2 = decrypt_stage2(ciphered, params)
    stage2_sha256 = hashlib.sha256(stage2).hexdigest()
    LOG.info("Decrypted %d bytes of stage-2 data (sha256=%s)", len(stage2), stage2_sha256)

    known_case, matched_length = match_known_plaintext(stage2)
    if matched_length >= 16:
        LOG.info("Stage-2 head matches known-plaintext case %d (%d bytes)", known_case, matched_length)
    else:
        LOG.warning("Stage-2 head matches no known-plaintext case (closest: case %s, %d bytes) "
                     "-- verify decryption parameters manually", known_case, matched_length)

    payload, payload_offset = extract_payload(stage2)
    payload_sha256 = hashlib.sha256(payload).hexdigest() if payload is not None else None
    if payload is not None:
        LOG.info("Extracted payload (%d bytes) at stage-2 offset 0x%X (sha256=%s)",
                  len(payload), payload_offset, payload_sha256)
    else:
        LOG.warning("No embedded PE payload found in the decrypted stage-2 buffer")

    return CryptoneUnpackResult(
        stage2=stage2,
        stage2_sha256=stage2_sha256,
        payload=payload,
        payload_sha256=payload_sha256,
        payload_offset=payload_offset,
        known_plaintext_case=known_case,
        params=params,
    )


# ======== Lab entry: the class the wrapper exposes, and the extract() hook ========

def recovery_notes(result: CryptoneUnpackResult) -> List[str]:
    """Informative notes: recovered parameters (hex), stage-2 hash and length, payload offset, known-plaintext case.

    Resource names are sample data and stay out of the notes (Rule 1): only numbers and hashes computed here.
    """
    params = result.params
    return [
        f"{NOTE_PREFIX} parameters location={params.location} data_block_size={_as_hex(params.data_block_size)} "
        f"junk_block_size={_as_hex(params.junk_block_size)} add_xorkey={_as_hex(params.add_xorkey)}",
        f"{NOTE_PREFIX} stage2 sha256={result.stage2_sha256} length={len(result.stage2)}",
        f"{NOTE_PREFIX} payload offset={_as_hex(result.payload_offset)} known_plaintext_case={result.known_plaintext_case}",
    ]


class CryptOne:
    """CryptOne stub: recover the parameters, decrypt stage-2, carve the embedded PE and hand it to the collector."""

    @staticmethod
    def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
        """Recover the parameters from the input, decrypt the stage-2 blob, carve the embedded PE, give it to the collector.

        No parameters recoverable raises NotApplicable (nothing written). Parameters recovered but no stage-2 located or
        no PE carved raises ExtractionFailed. Returns the parent tag. Everything is read as data, never run.
        """
        if pefile is None:
            raise ExtractionFailed("pefile is not installed (expected pefile==2024.8.26)")
        params = recover_parameters(input_path)
        if params is None:
            raise NotApplicable("no CryptOne parameters recoverable (no resource gave a known-plaintext key and a valid PE)")
        try:
            result = cryptone_unpack(input_path, params)
        except (CryptoneUnpackError, pefile.PEFormatError) as error:
            raise ExtractionFailed(f"parameters recovered but stage-2 not located: {error}") from error
        if result.payload is None:
            raise ExtractionFailed("parameters recovered but no embedded PE in the decrypted stage-2 buffer")
        collector.notes.extend(recovery_notes(result))
        collector.add(CHILD_NAME, result.payload)
        return [f"packer:{UNPACKER_NAME}"]

    @staticmethod
    def describe_tool(limits: "Limits") -> str:
        """One line for the startup log."""
        version = getattr(pefile, "__version__", "missing")
        return f"CryptOne parameter recovery (known-plaintext key + code signature / structural search) + PE carve, pefile {version}"


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Hook called by ``unpack()``."""
    return CryptOne.extract(input_path, collector, scratch_dir, limits)


def describe_tool(limits: "Limits") -> str:
    """Tool line for logs."""
    return CryptOne.describe_tool(limits)


# ======== Known plaintexts: data block ========
# Known-plaintext reference data for CryptOne stage-2 buffers.
#
# Each entry is the leading bytes of a *decrypted* stage-2 buffer (an API
# import-name table CryptOne's stub writes ahead of the payload), captured
# from real samples during prior RE work. match_known_plaintext() in
# the pipeline section compares a freshly decrypted buffer's head against
# these to sanity-check that decryption parameters were correct.

KNOWN_PLAINTEXTS = [
    # case 0 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: b75c6286b6ebd7c28d48e300fe99aba15f82c810113ff9fbccca01e77d3c45ec
    bytes.fromhex(
        "47657450726f6341646472657373000000000000005669727475616c416c6c6f"
        "630000000000000000005669727475616c467265650000000000000000000055"
        "6e6d6170566965774f6646696c650000000000005669727475616c50726f7465"
        "6374000000000000004c6f61644c696272617279457841000000000000004765"
        "744d6f64756c6548616e646c6541000000000043726561746546696c65410000"
        "000000000000000053657446696c65506f696e74657200000000000000577269"
        "746546696c65000000000000000000000000436c6f736548616e646c65000000"
        "0000000000000047657454656d7050617468410000000000000000006c737472"
        "6c656e41000000000000000000000000006c7374726361744100000000000000"
        "00000000000052746c41646446756e6374696f6e5461626c6500004d65737361"
        "6765426f78410000000000000000000047657450726f63416464726573730000"
        "4c6f61644c69627261727945784100006b65726e656c33322e646c6c00000000"
        "4d657373616765426f784100000000007573657233322e646c6c000000000000"
    ),
    # case 1 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: bac677b25c0998e9b424636d86702807c1835cf7220f7a6249164870874f19f4
    bytes.fromhex(
        "47657450726f634164647265737300000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000476574"
        "4d6f64756c6546696c654e616d6541004765744d6f64756c6546696c654e616d"
        "655700467265654c6962726172790000000000000000"
    ),
    # case 2 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 069967a61f4f23017e703915e254ef64a1ddeb5f9487091451e687ec738e41b1
    bytes.fromhex(
        "313233343536373839303132333400000000003169727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 3 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 19d6695cdc59fc05d140a3ca9fa401705bc8fcc04860cd2753de64540f9b869c
    bytes.fromhex(
        "313233343536373839303132333400000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 4 -- CryptOne v2 (stage-2 in a PE resource)
    # Variante avec un '2' à la place du 'V' de 'VirtualProtect'
    # sha256 known plaintext: 7befc18070e6b280c021d066014a1ff7c4f888b3e41f2a3f8471ac0084e2c001
    bytes.fromhex(
        "616161343536373839303132333400000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000003269727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 5 -- CryptOne v2 (stage-2 in a PE resource)
    # Variante avec un '3' à la place du 'V' de 'VirtualProtect'
    # sha256 known plaintext: d63bd8d003855f65e13620dca6ec73046a42d5cd7ee06db74ed1341f34d672e0
    bytes.fromhex(
        "616161343536373839303132333400000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000003369727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 6 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: d7a44d548cafc7faaeb11c2b1fb4a67482ef224808a8a18f5d67e30ff6469502
    bytes.fromhex(
        "616161343536373839303132333400000000003169727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000006f69727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 7 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 597afd54acf08b373f72d642f8c968d691279101323f05425ae1c58ae9e82e5f
    bytes.fromhex(
        "363636343536373839303132333400000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000003369727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 8 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 8bd5a29a86835c789f6e79fa0de5cbbcc9114b5fe628328e27ca132ad0b24c0c
    bytes.fromhex(
        "47657450726f634164647265737300000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "654100000043726561746546696c6541000000000000000053657446696c6550"
        "6f696e7465720000000000577269746546696c6500000000000000000000436c"
        "6f736548616e646c65000000000000000047657454656d705061746841000000"
        "000000006c7374726c656e4100000000000000000000006c7374726361744100"
        "000000000000000000004765744d6f64756c6546696c654e616d654100476574"
        "4d6f64756c6546696c654e616d655700"
    ),
    # case 9 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 824c3a64050a0fd141b4d63657546aee165355e8eacb7c3602a41b302104f754
    bytes.fromhex(
        "31657450726f634164647265737300000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "654100000043726561746546696c6541000000000000000053657446696c6550"
        "6f696e7465720000000000577269746546696c6500000000000000000000436c"
        "6f736548616e646c65000000000000000047657454656d705061746841000000"
        "000000006c7374726c656e4100000000000000000000006c7374726361744100"
        "000000000000000000004765744d6f64756c6546696c654e616d654100476574"
        "4d6f64756c6546696c654e616d655700"
    ),
    # case 10 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 0f11bb9070c7630f5029b4e68873237a4260ee3f87f85d8a671a50689c9917c8
    bytes.fromhex(
        "706c6f696b36373839303132333400000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000467265"
        "654c6962726172790000000000000000"
    ),
    # case 11 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 9912c9226b8300fca3f49e68f4f8e49a239b9c16a4922dede80a90cf3b3e1416
    bytes.fromhex(
        "6d6b6e6a68743334746673657264676677313131313132636c64647231313100"
        "00006d6e31313232767634346f6300000000006e6d6a6b316962316166664578"
        "4100000066666767336c65506f696e7465720000006c7374726c656e41000000"
        "0000000000006c737472636174410000000000000000005669727475616c5072"
        "6f74656374000000556e6d6170566965774f6646696c6500004765744d6f6475"
        "6c6548616e646c654100577269746546696c650000000000000000436c6f7365"
        "48616e646c650000000000005669727475616c46726565000000000000476574"
        "54656d705061746841000000000043726561746546696c6541000000000000"
    ),
    # case 12 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: de8381310c077ac4d817521925084ccb3a0bf5d6d4fab8605c96c99c769547ef
    bytes.fromhex(
        "3939393939393334746673657264676677313131313132636c64647231313100"
        "00006d6e31313232767634346f6300000000006e6d6a6b316962316166664578"
        "4100000066666767336c65506f696e7465720000006c7374726c656e41000000"
        "0000000000006c737472636174410000000000000000005669727475616c5072"
        "6f74656374000000556e6d6170566965774f6646696c650000393939396f6475"
        "6c6548616e646c654100577269746546696c650000000000000000436c6f7365"
        "48616e646c650000000000005669727475616c46726565000000000000476574"
        "54656d705061746841000000000043726561746546696c6541000000000000"
    ),
    # case 13 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: f8e4ab4388ef9429dbb6885d21af2efafe537c646188127338b3b94d28fa8ef1
    bytes.fromhex(
        "31657446696c65506f696e746572000000436c6f736548616e646c6500000000"
        "00005669727475616c467265650000000000006c7374726c656e410000000000"
        "0000000047657454656d70506174684100000000006c73747263617441000000"
        "0000000000005669727475616c416c6c6f63000000000047657450726f634164"
        "6472657373000000556e6d6170566965774f6646696c6500005669727475616c"
        "50726f746563740000004c6f61644c6962726172794578410000004765744d6f"
        "64756c6548616e646c65410043726561746546696c6541000000000000577269"
        "746546696c650000000000000000"
    ),
    # case 14 -- CryptOne v2 (stage-2 in a PE resource)
    # sha256 known plaintext: 38460ae587ffcf69c4f831c5a52b6dfd3f82cf44aa31ee550b0e447f14146c89
    bytes.fromhex(
        "31323334353637383930313233340000005669727475616c416c6c6f63000000"
        "00004c6f61644c69627261727945784100000053657446696c65506f696e7465"
        "720000006c7374726c656e410000000000000000006c73747263617441000000"
        "0000000000005669727475616c50726f74656374000000556e6d617056696577"
        "4f6646696c6500004765744d6f64756c6548616e646c65410057726974654669"
        "6c650000000000000000436c6f736548616e646c650000000000005669727475"
        "616c4672656500000000000047657454656d7050617468410000000000437265"
        "61746546696c6541000000000000"
    ),
    # case 15 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: 0de9f2c9c39e37d65fcb1fe20b6dd5b47093271cc10de2f1e4e6c5e127fae0c4
    bytes.fromhex(
        "2424242424242424242424242424242424242424242400003132333435363738"
        "39303132333400000000003169727475616c416c6c6f63000000000000005669"
        "727475616c467265650000000000000000556e6d6170566965774f6646696c65"
        "000000005669727475616c50726f7465637400000000004c6f61644c69627261"
        "727945784100000000004765744d6f64756c6548616e646c6541000000476574"
        "4d6f64756c6548616e646c655700000043726561746546696c65410000000000"
        "00000053657446696c65506f696e7465720000000000577269746546696c6500"
        "000000000000000000436c6f736548616e646c65000000000000000047657454"
        "656d705061746841000000000000006c7374726c656e41000000000000000000"
        "00006c737472636174410000000000000000000000467265654c696272617279"
        "0000000000000000"
    ),
    # case 16 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: 35cdb9eb1876dfdf1fc310560c64cbfea2ded8bf5d2c199293249839b60826fe
    bytes.fromhex(
        "2424242424242424242424242424242424242424242400003132333435363738"
        "39303132333400000000005669727475616c416c6c6f63000000000000005669"
        "727475616c467265650000000000000000556e6d6170566965774f6646696c65"
        "000000005669727475616c50726f7465637400000000004c6f61644c69627261"
        "727945784100000000004765744d6f64756c6548616e646c6541000000476574"
        "4d6f64756c6548616e646c655700000043726561746546696c65410000000000"
        "00000053657446696c65506f696e7465720000000000577269746546696c6500"
        "000000000000000000436c6f736548616e646c65000000000000000047657454"
        "656d705061746841000000000000006c7374726c656e41000000000000000000"
        "00006c737472636174410000000000000000000000467265654c696272617279"
        "0000000000000000"
    ),
    # case 17 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: bac677b25c0998e9b424636d86702807c1835cf7220f7a6249164870874f19f4
    bytes.fromhex(
        "47657450726f634164647265737300000000005669727475616c416c6c6f6300"
        "0000000000005669727475616c467265650000000000000000556e6d61705669"
        "65774f6646696c65000000005669727475616c50726f7465637400000000004c"
        "6f61644c69627261727945784100000000004765744d6f64756c6548616e646c"
        "65410000004765744d6f64756c6548616e646c65570000004372656174654669"
        "6c6541000000000000000053657446696c65506f696e74657200000000005772"
        "69746546696c6500000000000000000000436c6f736548616e646c6500000000"
        "0000000047657454656d705061746841000000000000006c7374726c656e4100"
        "000000000000000000006c737472636174410000000000000000000000476574"
        "4d6f64756c6546696c654e616d6541004765744d6f64756c6546696c654e616d"
        "655700467265654c6962726172790000000000000000"
    ),
    # case 18 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: 800593fdd0742671e6ed9d1b4ef980ec0f71aeab040a522212edc97ed2771267
    bytes.fromhex(
        "2424242424242424242424242424242424242424242400003132333435363738"
        "39303132333400000000005669727475616c416c6c6f63000000000000005669"
        "727475616c467265650000000000000000556e6d6170566965774f6646696c65"
        "000000005669727475616c50726f7465637400000000004c6f61644c69627261"
        "727945784100000000004765744d6f64756c6548616e646c6541000000476574"
        "4d6f64756c6548616e646c655700000043726561746546696c65410000000000"
        "00000053657446696c65506f696e7465720000000000577269746546696c6500"
        "000000000000000000436c6f736548616e646c65000000000000000047657454"
        "656d705061746841000000000000006c7374726c656e41000000000000000000"
        "00006c737472636174410000000000000000000000467265654c696272617279"
        "000000000000"
    ),
    # case 19 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: aa46b8a4f22c6238bf640102a188f9858f1507a1d0c999729fb3bbd3af278d22
    bytes.fromhex(
        "46464646454525254754504f4955000000000000000000000000476574436f6d"
        "6d616e644c696e654100000000000000000000005669727475616c416c6c6f63"
        "00000000000000000000000000005669727475616c50726f7465637445780000"
        "00000000000000005669727475616c4672656500000000000000000000000000"
        "00005669727475616c467265654578000000000000000000000000004c6f6164"
        "4c6962726172794578410000000000000000000000004765744d6f64756c6548"
        "616e646c65410000000000000000000043726561746546696c65410000000000"
        "00000000000000000000436c6f736548616e646c650000000000000000000000"
        "0000000043726561746546696c654d617070696e67410000000000000000466c"
        "757368496e737472756374696f6e436163686500000000004d6170566965774f"
        "6646696c6500000000000000000000000000556e6d6170566965774f6646696c"
        "650000000000000000000000556e6d6170566965774f6646696c654578000000"
        "0000000000005769646543686172546f4d756c74694279746500000000000000"
        "536c656570000000000000000000000000000000000000000000457869745072"
        "6f6365737300000000000000000000000000000043726561746550726f636573"
        "7341000000000000000000000000437265617465546f6f6c68656c703332536e"
        "617073686f74000050726f636573733332466972737400000000000000000000"
        "000050726f6365737333324e657874000000000000000000000000004f70656e"
        "50726f636573730000000000000000000000000000006c737472636d70410000"
        "00000000000000000000000000000000577269746550726f636573734d656d6f"
        "72790000000000000000476574546872656164436f6e74657874000000000000"
        "00000000536574546872656164436f6e74657874000000000000000000005265"
        "73756d6554687265616400000000000000000000000000005669727475616c41"
        "6c6c6f63457800000000000000000000000047657454656d7050617468410000"
        "000000000000000000000000577269746546696c650000000000000000000000"
        "00000000000047657454656d7046696c654e616d654100000000000000000000"
        "6c737472636174410000000000000000000000000000000000006c7374726361"
        "74570000000000000000000000000000000000006c7374726370795700000000"
        "00000000000000000000000000004372656174655472616e73616374696f6e00"
        "000000000000000043726561746546696c655472616e73616374656441000000"
        "0000526f6c6c6261636b5472616e73616374696f6e000000000000004e745072"
        "6f746563745669727475616c4d656d6f7279000000004e744372656174655365"
        "6374696f6e00000000000000000000004e744d6170566965774f665365637469"
        "6f6e00000000000000004e74556e6d6170566965774f6653656374696f6e0000"
        "000000004e74416c6c6f636174655669727475616c4d656d6f72790000004e74"
        "4372656174655468726561644578000000000000000000004e7457616974466f"
        "7253696e676c654f626a656374000000000052746c496e6974556e69636f6465"
        "537472696e67000000000000"
    ),
    # case 20 -- CryptOne v3 (stage-2 in a PE resource)
    # sha256 known plaintext: 3b1e62060f5ca6388c5708fb03ebc803d0650cf915274317fe6ed14f2afa6ff4
    bytes.fromhex(
        "46464646454525254754504f4955000000000000000000000000566972747561"
        "6c416c6c6f6300000000000000000000000000005669727475616c50726f7465"
        "63744578000000000000000000005669727475616c4672656500000000000000"
        "00000000000000004c6f61644c69627261727945784100000000000000000000"
        "00004765744d6f64756c6548616e646c65410000000000000000000043726561"
        "746546696c6541000000000000000000000000000000436c6f736548616e646c"
        "6500000000000000000000000000000043726561746546696c654d617070696e"
        "67410000000000000000466c757368496e737472756374696f6e436163686500"
        "000000004d6170566965774f6646696c6500000000000000000000000000556e"
        "6d6170566965774f6646696c6500000000000000000000005769646543686172"
        "546f4d756c74694279746500000000000000536c656570000000000000000000"
        "0000000000000000000000004578697450726f63657373000000000000000000"
        "00000000000043726561746550726f6365737341000000000000000000000000"
        "437265617465546f6f6c68656c703332536e617073686f74000050726f636573"
        "733332466972737400000000000000000000000050726f6365737333324e6578"
        "74000000000000000000000000004f70656e50726f6365737300000000000000"
        "00000000000000006c737472636d704100000000000000000000000000000000"
        "0000577269746550726f636573734d656d6f7279000000000000000047657454"
        "6872656164436f6e746578740000000000000000000053657454687265616443"
        "6f6e7465787400000000000000000000526573756d6554687265616400000000"
        "000000000000000000005669727475616c416c6c6f6345780000000000000000"
        "0000000047657454656d70506174684100000000000000000000000000005772"
        "69746546696c65000000000000000000000000000000000047657454656d7046"
        "696c654e616d6541000000000000000000006c73747263617441000000000000"
        "0000000000000000000000006c73747263617457000000000000000000000000"
        "0000000000006c73747263707957000000000000000000000000000000000000"
        "4372656174655472616e73616374696f6e000000000000000000437265617465"
        "46696c655472616e736163746564410000000000526f6c6c6261636b5472616e"
        "73616374696f6e000000000000004e7450726f746563745669727475616c4d65"
        "6d6f7279000000004e7443726561746553656374696f6e000000000000000000"
        "00004e744d6170566965774f6653656374696f6e00000000000000004e74556e"
        "6d6170566965774f6653656374696f6e0000000000004e74416c6c6f63617465"
        "5669727475616c4d656d6f72790000004e744372656174655468726561644578"
        "000000000000000000004e7457616974466f7253696e676c654f626a65637400"
        "0000000052746c496e6974556e69636f6465537472696e6700000000"
    ),
    # case 21 -- CryptOne stage-2 embedded directly in the .text section
    # sha256 known plaintext: 7471ac1982b37dbdf4408529527b44d027fe147617817fd5bf0d9bbb85861926
    bytes.fromhex(
        "47657450726f63416464726573730000005669727475616c416c6c6f63000000"
        "00005669727475616c46726565000000000000556e6d6170566965774f664669"
        "6c6500005669727475616c50726f746563740000004c6f61644c696272617279"
        "4578410000004765744d6f64756c6548616e646c65410043726561746546696c"
        "654100000000000053657446696c65506f696e74657200000057726974654669"
        "6c650000000000000000436c6f736548616e646c650000000000004765745465"
        "6d70506174684100000000006c7374726c656e410000000000000000006c7374"
        "72636174410000000000000000000000"
    ),
    # case 22 -- CryptOne stage-2 embedded directly in the .text section
    # sha256 known plaintext: b75c6286b6ebd7c28d48e300fe99aba15f82c810113ff9fbccca01e77d3c45ec
    bytes.fromhex(
        "47657450726f6341646472657373000000000000005669727475616c416c6c6f"
        "630000000000000000005669727475616c467265650000000000000000000055"
        "6e6d6170566965774f6646696c650000000000005669727475616c50726f7465"
        "6374000000000000004c6f61644c696272617279457841000000000000004765"
        "744d6f64756c6548616e646c6541000000000043726561746546696c65410000"
        "000000000000000053657446696c65506f696e74657200000000000000577269"
        "746546696c65000000000000000000000000436c6f736548616e646c65000000"
        "0000000000000047657454656d7050617468410000000000000000006c737472"
        "6c656e41000000000000000000000000006c7374726361744100000000000000"
        "00000000000052746c41646446756e6374696f6e5461626c6500004d65737361"
        "6765426f78410000000000000000000047657450726f63416464726573730000"
        "4c6f61644c69627261727945784100006b65726e656c33322e646c6c00000000"
        "4d657373616765426f784100000000007573657233322e646c6c000000000000"
    ),
    # case 23 -- CryptOne stage-2 embedded directly in the .text section
    # sha256 known plaintext: 110b556d4f3a454bedf58aad5b06f221b07d80aae7b3a17be143b1cb7e216ad8
    bytes.fromhex(
        "008c4200ffffffff47657450726f634164647265737300005669727475616c41"
        "6c6c6f6300000000556e6d6170566965774f6646696c65005669727475616c50"
        "726f7465637400004c6f61644c69627261727945784100004765744d6f64756c"
        "6548616e646c65410000000043726561746546696c65410053657446696c6550"
        "6f696e7465720000577269746546696c65000000436c6f736548616e646c6500"
        "47657454656d705061746841000000006c7374726c656e41000000006c737472"
        "6361744100000000080240001802400028024000380240004802400058024000"
        "6c024000780240008802400094024000a0024000b0024000bc0240005c5f5f74"
        "333474000a00000047657450726f634164647265737300004c6f61644c696272"
        "61727945784100006b65726e656c33322e646c6c000000006b65726e656c3332"
        "2e646c6c00000000000000000000000000"
    ),
    # case 24 -- CryptOne stage-2 embedded directly in the .text section
    # sha256 known plaintext: (not recorded)
    bytes.fromhex(
        "00be4100ffffffff47657450726f634164647265737300005669727475616c41"
        "6c6c6f6300000000556e6d6170566965774f6646696c65005669727475616c50"
        "726f7465637400004c6f61644c69627261727945784100004765744d6f64756c"
        "6548616e646c65410000000043726561746546696c65410053657446696c6550"
        "6f696e7465720000577269746546696c65000000436c6f736548616e646c6500"
        "47657454656d705061746841000000006c7374726c656e41000000006c737472"
        "6361744100000000080240001802400028024000380240004802400058024000"
        "6c024000780240008802400094024000a0024000b0024000bc0240005c5f5f74"
        "333474000a00000047657450726f634164647265737300004c6f61644c696272"
        "61727945784100006b65726e656c33322e646c6c000000006b65726e656c3332"
        "2e646c6c00000000000000000000000000"
    ),
]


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
        "Example: python cryptone_unpacker.py packed.bin --output-dir out/",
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
