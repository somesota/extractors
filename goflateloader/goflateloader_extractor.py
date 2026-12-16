#!/usr/bin/env python3
"""GoFlateLoader config extractor. Static: the file and the payload it carries are read as data.

Neither is started or loaded.

GoFlateLoader is a Go program that keeps a PE file encoded in its read-only data, decodes it and maps it in its own
process. Start reading at `extract`. The decoder of each known build is in builds/, one file per decoder.

    cti-team sandbox run <folder>/goflateloader_extractor.py <file> [--unpack <directory>]

With `--unpack`, the decoded payload is also written to the directory, named by its SHA-256. It is malware, written as
data: never start it.

Exit codes: 0 a config was extracted, 10 not this family, 2 usage.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Optional

if __name__ == "__main__" and not __package__:  # run as a script: the relative imports need the name of the folder
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = Path(__file__).resolve().parent.name

from .builds.detect import decode_known_build
from .builds.detect import name_build
from .shared.output import FAMILY as FAMILY
from .shared.output import build_config
from .shared.output import describe_decoded_loader
from .shared.payload_copy import find_payload_copies
from .shared.pe_file import MAX_INPUT_BYTES
from .shared.pe_file import open_pe_file
from .unknown.fallback import read_unknown_loader


def extract(data: bytes) -> Optional[dict]:
    """The configuration in MACO field names, or None when the file is not this family."""
    return extract_with_payload(data)[0]


def extract_with_payload(data: bytes) -> tuple[Optional[dict], Optional[bytes]]:
    """The configuration and the decoded payload. The payload is None when the decoder was not read.

    The payload is the one that `other.payload.sha256` names: as the file holds it, with what the builder put at its end.
    """
    file = open_pe_file(data)
    if file is None:
        return None, None
    warnings = [f"input: only the first {MAX_INPUT_BYTES} bytes were read"] if len(data) > MAX_INPUT_BYTES else []

    copies = find_payload_copies(file)
    builds, encoded, payload = decode_known_build(file, copies)
    if payload is None:
        return read_unknown_loader(file, copies, warnings)
    sections = describe_decoded_loader(file, copies, encoded, payload, warnings)
    version = name_build(builds, sections.get("markers", {}), payload, warnings)
    return build_config(version, sections, warnings, payload), payload.data


def write_payload(payload: Optional[bytes], directory: Path) -> None:
    """The payload as a file named by its SHA-256, not executable. The place is said on stderr: stdout is the config."""
    if payload is None:
        print("unpack: no payload was decoded, nothing is written", file=sys.stderr)
        return
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / hashlib.sha256(payload).hexdigest()
    path.write_bytes(payload)
    path.chmod(0o600)
    print(f"unpack: payload written to {path} ({len(payload)} bytes)", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract the configuration of a file, read as data only.")
    parser.add_argument("input", type=Path, help="file to read")
    parser.add_argument(
        "--unpack", type=Path, metavar="DIRECTORY", help="also write the decoded payload there, named by its SHA-256"
    )
    arguments = parser.parse_args()
    path = arguments.input
    if not path.is_file():
        print(f"error: input is not a readable file: {path}", file=sys.stderr)
        return 2
    if arguments.unpack and arguments.unpack.exists() and not arguments.unpack.is_dir():
        print(f"error: not a directory: {arguments.unpack}", file=sys.stderr)
        return 2
    with path.open("rb") as stream:
        config, payload = extract_with_payload(stream.read(MAX_INPUT_BYTES + 1))
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    if arguments.unpack:
        write_payload(payload, arguments.unpack)
    return 0


if __name__ == "__main__":
    sys.exit(main())
