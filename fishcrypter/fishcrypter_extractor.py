#!/usr/bin/env python3
"""FishCrypter stub config extractor: decoder password, payload blobs, injection target, markers.

Reads the file as data (dnfile); nothing is executed, decoded or fetched. How the stub hides and
uses its config is explained once in README.md.

    python -I fishcrypter_extractor.py FILE

Prints the full config as JSON on stdout. The password is a per-build secret: treat the output
as sensitive.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import dnfile
import pefile

FAMILY = "FishCrypter"  # family name reported in every config
MAX_FILE_BYTES = 16 << 20  # same bound as the yara_rule; the known stubs are 0.9 and 1.8 MB
# The decoder call, IL of both known stubs:
#   ldstr blob; stloc.s; [ldnull; stloc.s]; ldstr password; stloc.s; ldloc.s; ldstr "Benchmark";
#   ldc.i4.s 24 (BindingFlags Static|Public). ldstr = 0x72 + 3-byte #US offset + table byte 0x70.
DECODER_CALL = re.compile(
    rb"\x72(...)\x70\x13.(?:\x14\x13.)?\x72(...)\x70\x13.\x11.\x72(...)\x70\x1f\x18", re.DOTALL
)
DECODER_METHOD = "Benchmark"  # IBar2Double.ADXPlot.Benchmark(string base91Text, string password)
SHORT_LITERAL_BYTES = 1024  # literals kept as text; the basE91 blobs are 150 KB to 1 MB
MAX_USER_STRINGS = 200000
# The injection target is an absolute .exe path literal; the marker pieces follow it in #US.
INJECTION_TARGET = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"*?<>|]+\.exe")
MARKER_FILE_SUFFIX = ".dat"  # last piece: stub_exe.dat
# Folders come from the code, not the heap: GetFolderPath(28) and GetTempPath, then 3 and 2
# literal pieces.
MARKER_LAYOUT = (("%LOCALAPPDATA%", 3), ("%TEMP%", 2))
MARKER_PIECE_COUNT = 3 + 2 + 1  # the folder pieces of MARKER_LAYOUT and the file name
# Fixed names of the toolkit, identical in both known stubs.
TOOLKIT_NAMES = ("LfdReader.dll", "IBar2Double.ADXPlot", "R4.Hollow", "Run", "DynamicCallerV")
EMBEDDED_KINDS = {b"MZ": "pe", b"PK": "zip"}  # decoder DLL; zip of a next build (x86 stub only)
DECODER_CHAIN = (
    "decoder resource LfdReader.dll, IBar2Double.ADXPlot.Benchmark(blob, password): basE91, "
    "salt 16 B | IV 32 B | ciphertext, PBKDF2-HMAC-SHA1 x100000, SHA-256, X25519 self-exchange, "
    "SHA-256 key, Threefish-256 CBC, PKCS7 (the decoder DLL's chain, not the stub's)"
)
ROLE_INJECTION_TARGET = (
    "injection target: argument 2 of R4.Hollow.Run(payload, path), blob 2 plaintext is argument 1; "
    "process hollowing inferred from the call, not traced"
)
ROLE_MARKER = "marker file: the stub writes its own path into it"


# dnfile logs "string missing trailing flag" on the cover .resources sets of both known stubs (their
# strings lack the #US flag byte; nothing the config depends on). extract() drops that one message
# while it parses, so the CLI, the tests and the service stay quiet; other dnfile warnings pass.
DNFILE_NOISE_LOGGER = logging.getLogger("dnfile.stream")
DNFILE_NOISE_MESSAGE = "string missing trailing flag"


def is_not_dnfile_noise(record: logging.LogRecord) -> bool:
    """Logging filter: False only for the known harmless dnfile message."""
    return record.getMessage() != DNFILE_NOISE_MESSAGE


class FishCrypter:
    def __init__(self, data: bytes):
        self.data = data
        self.dotnet = dnfile.dnPE(data=data)
        if self.dotnet.net is None or self.dotnet.net.user_strings is None:
            raise ValueError("not a .NET assembly with a #US heap")

    def extract(self) -> Optional[dict]:
        """Decoder calls first (they identify the stub), then paths and embedded files."""
        literals, blob_lengths = self.read_user_strings()
        calls = self.find_decoder_calls(literals, blob_lengths)
        if not calls:
            return None
        texts = list(literals.values())
        config = self.build_config(calls, literals, blob_lengths)
        self.add_paths(config, texts)
        config["other"]["toolkit_names"] = [name for name in TOOLKIT_NAMES if name in texts]
        config["other"]["embedded_files"] = self.list_embedded_files()
        return config

    # ---- 1. #US heap: every ldstr literal, in heap order ---------------------------------------
    def read_user_strings(self) -> Tuple[Dict[int, str], Dict[int, int]]:
        """Short literals as text and long ones as a length in characters, keyed by #US offset."""
        heap = self.dotnet.net.user_strings
        literals, blob_lengths = {}, {}
        offset = 1  # entry 0 is the empty string
        while offset < heap.sizeof() and len(literals) + len(blob_lengths) < MAX_USER_STRINGS:
            entry = heap.get_with_size(offset)
            if entry is None or entry[1] == 0:
                break
            raw, entry_bytes = entry
            if len(raw) >= SHORT_LITERAL_BYTES:
                blob_lengths[offset] = len(raw) // 2  # UTF-16LE code units; dnfile drops the flag
            elif len(raw) > 1:  # an empty entry has no text, only the length byte
                literals[offset] = heap.get(offset).value
            offset += entry_bytes
        return literals, blob_lengths

    # ---- 2. Decoder calls: password and blob of each Benchmark call ----------------------------
    def find_decoder_calls(self, literals: dict, blob_lengths: dict) -> List[Tuple[int, int, int]]:
        """Per Benchmark call: blob and password #US offsets, file offset of the blob ldstr."""
        calls = []
        for match in DECODER_CALL.finditer(self.data):
            blob, password, method = (int.from_bytes(group, "little") for group in match.groups())
            is_decoder_call = literals.get(method) == DECODER_METHOD
            if is_decoder_call and blob in blob_lengths and password in literals:
                calls.append((blob, password, match.start()))
        return calls

    @staticmethod
    def build_config(calls: list, literals: dict, blob_lengths: dict) -> dict:
        """The MACO dict of the decoder calls; `other` holds only what has no model field."""
        passwords = list(dict.fromkeys(literals[password] for _, password, _ in calls))
        encryption = [
            {"algorithm": "Threefish-256", "mode": "CBC", "password": password, "usage": "binary"}
            for password in passwords
        ]
        config = {"family": FAMILY, "password": passwords, "encryption": encryption}
        config.update({"paths": [], "other": {}})
        config["other"]["payload_decoder"] = DECODER_CHAIN
        config["other"]["payload_blobs"] = [
            {
                "us_token": hex(0x70000000 | blob),
                "length_chars": blob_lengths[blob],
                "blob_ldstr_file_offset": hex(call_offset),
            }
            for blob, _, call_offset in calls
        ]
        return config

    # ---- 3. Injection target and marker files --------------------------------------------------
    @staticmethod
    def add_paths(config: dict, texts: List[str]) -> None:
        """The absolute .exe literal, then the marker pieces after it up to the first .dat name."""
        roles = config["other"].setdefault("path_roles", {})
        for index, text in enumerate(texts):
            if not INJECTION_TARGET.fullmatch(text):
                continue
            config["paths"].append({"path": text, "usage": "other"})
            roles[text] = ROLE_INJECTION_TARGET
            pieces = texts[index + 1 : index + 1 + MARKER_PIECE_COUNT]
            for path in assemble_marker_paths(pieces):
                config["paths"].append({"path": path, "usage": "other"})
                roles[path] = ROLE_MARKER

    # ---- 4. Embedded files: decoder DLL, zip ----------------------------------------------------
    def list_embedded_files(self) -> List[dict]:
        """Name, kind, size and SHA-256 of each managed resource that is a PE or a zip."""
        found = []
        for resource in self.dotnet.net.resources or []:
            content = resource.data
            if not isinstance(content, bytes) or content[:2] not in EMBEDDED_KINDS:
                continue
            found.append(
                {
                    "resource": str(resource.name),  # dnfile gives a HeapItemString
                    "kind": EMBEDDED_KINDS[content[:2]],
                    "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            )
        return found


def assemble_marker_paths(pieces: List[str]) -> List[str]:
    """`%LOCALAPPDATA%\\<3 pieces>\\<file>` and `%TEMP%\\<2 pieces>\\<file>`, or [] if not."""
    if len(pieces) != MARKER_PIECE_COUNT or not pieces[-1].endswith(MARKER_FILE_SUFFIX):
        return []
    paths, start = [], 0
    for base_folder, piece_count in MARKER_LAYOUT:
        paths.append("\\".join([base_folder, *pieces[start : start + piece_count], pieces[-1]]))
        start += piece_count
    return paths


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES:
        return None
    DNFILE_NOISE_LOGGER.addFilter(is_not_dnfile_noise)
    try:
        return FishCrypter(data).extract()
    except (pefile.PEFormatError, ValueError):
        return None
    finally:
        DNFILE_NOISE_LOGGER.removeFilter(is_not_dnfile_noise)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("file", type=Path, help="file to read as data")
    arguments = parser.parse_args()
    if not arguments.file.is_file():
        parser.error(f"not a readable file: {arguments.file}")
    config = extract(arguments.file.read_bytes())
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
