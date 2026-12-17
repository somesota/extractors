#!/usr/bin/env python3
"""Check the unpacker core against tests/unpack_dataset.json for every build present in a samples folder.

Usage: python -I check_unpack_dataset.py SAMPLES_DIR   (files named by SHA256, read as data only)
Each build must give the expected status and exactly the expected children (SHA256 and size).
Exit codes: 0 all present builds match, 1 a mismatch, 2 usage. Absent builds are skipped.
"""

import json
import sys
import tempfile
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

from fishcrypter_unpacker import unpack  # noqa: E402  (the unpacker core, not sample code)


def check_build(path: Path, expected: dict) -> str:
    """'ok' or a short description of the difference, children written to a private folder."""
    with tempfile.TemporaryDirectory() as directory:
        result = unpack(path, Path(directory))
    found = {child.sha256: child.size for child in result.files}
    if result.status != expected["status"]:
        return f"MISMATCH status {result.status} ({result.message})"
    if found != expected["children"]:
        return f"MISMATCH children {sorted(found)}"
    return f"ok ({result.status}, {len(found)} children)"


def main(argv: list) -> int:
    if len(argv) != 2 or not Path(argv[1]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    builds = json.loads((FOLDER / "tests" / "unpack_dataset.json").read_text())["builds"]
    failed = False
    for sha256, expected in builds.items():
        path = Path(argv[1]) / sha256
        if not path.is_file():
            print(f"{sha256[:12]}: file absent, skipped")
            continue
        verdict = check_build(path, expected)
        print(f"{sha256[:12]}: {verdict}")
        failed = failed or verdict.startswith("MISMATCH")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
