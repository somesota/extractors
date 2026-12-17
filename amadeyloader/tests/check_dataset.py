#!/usr/bin/env python3
"""Check the core extractor against tests/dataset.json for every build present in a samples folder.

Usage: python -I check_dataset.py SAMPLES_DIR   (files named by SHA256, read as data only)
Exit codes: 0 all present builds match, 1 a mismatch, 2 usage. Absent builds are skipped.
Keys and the mutex are per-build secrets: dataset.json holds them as `sha256:<hex>` only.
"""

import hashlib
import json
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

from amadeyloader_extractor import extract  # noqa: E402  (the extractor core, not sample code)


def as_digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


def mismatches(expected: dict, config: dict) -> list:
    """Names of the expected fields the config does not reproduce."""
    checks = {
        "http": config["http"] == expected["http"],
        "paths": config["paths"] == expected["paths"],
        "version": config.get("version") == expected["version"],
        "identifier": config["identifier"] == expected["identifier"],
        "mutex": [as_digest(value) for value in config["mutex"]] == expected["mutex"],
        "encryption_keys": [as_digest(item["key"]) for item in config["encryption"]]
        == expected["encryption_keys"],
        "decoded_strings_count": len(config["decoded_strings"])
        == expected["decoded_strings_count"],
    }
    return [name for name, passed in checks.items() if not passed]


def main(argv: list) -> int:
    if len(argv) != 2 or not Path(argv[1]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    builds = json.loads((FOLDER / "tests" / "dataset.json").read_text())["builds"]
    failed = False
    for sha256, expected in builds.items():
        path = Path(argv[1]) / sha256
        if not path.is_file():
            print(f"{sha256[:12]}: file absent, skipped")
            continue
        config = extract(path.read_bytes())
        problems = ["not extracted"] if config is None else mismatches(expected, config)
        print(f"{sha256[:12]}: {'ok' if not problems else 'MISMATCH ' + ', '.join(problems)}")
        failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
