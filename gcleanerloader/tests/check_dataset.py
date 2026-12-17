#!/usr/bin/env python3
"""Check the core extractor against tests/dataset.json for every build present in a samples folder.

Usage: python -I check_dataset.py SAMPLES_DIR   (files named by SHA256, read as data only)
Exit codes: 0 all present builds match, 1 a mismatch, 2 usage. Absent builds are skipped.
"""

import json
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

from gcleanerloader_extractor import extract  # noqa: E402  (the extractor core, not sample code)


def mismatches(expected: dict, config: dict) -> list:
    """Names of the expected fields the config does not reproduce."""
    resolver = config["other"]["dead_drop_resolver"]
    expected_uris = {entry["uri"] for entry in expected["http"]}
    checks = {
        "http": config["http"] == expected["http"],
        "encryption": config.get("encryption") == expected["encryption"],
        "decoded_strings_count": len(config["decoded_strings"])
        == expected["decoded_strings_count"],
        "table_anchor": resolver.get("table_anchor") == expected["table_anchor"],
        "url_roles_cover_every_url": set(config["other"]["url_roles"]) == expected_uris,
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
