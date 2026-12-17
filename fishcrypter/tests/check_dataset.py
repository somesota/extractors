#!/usr/bin/env python3
"""Check the core extractor against tests/dataset.json for every build present in a samples folder.

Usage: python -I check_dataset.py SAMPLES_DIR   (files named by SHA256, read as data only)
dataset.json holds the expected config of each real build with every password replaced by
`sha256:<hex>` (a per-build secret, never stored in clear here).
Exit codes: 0 all present builds match, 1 a mismatch, 2 usage. Absent builds are skipped.
"""

import copy
import hashlib
import json
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

from fishcrypter_extractor import extract  # noqa: E402  (the extractor core, not sample code)


def hide_password(password: str) -> str:
    return "sha256:" + hashlib.sha256(password.encode("utf-8")).hexdigest()


def hide_passwords(config: dict) -> dict:
    """A copy of the config with `password` and `encryption[].password` hashed."""
    hidden = copy.deepcopy(config)
    hidden["password"] = [hide_password(password) for password in hidden["password"]]
    for entry in hidden["encryption"]:
        entry["password"] = hide_password(entry["password"])
    return hidden


def mismatches(expected: dict, config: dict) -> list:
    """Names of the top-level and `other` keys the config does not reproduce."""
    found = hide_passwords(config)
    problems = [key for key in expected if key != "other" and found.get(key) != expected[key]]
    problems += [
        "other." + key
        for key in expected["other"]
        if found["other"].get(key) != expected["other"][key]
    ]
    return problems + ["extra key " + key for key in found if key not in expected]


def main(argv: list) -> int:
    if len(argv) != 2 or not Path(argv[1]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    builds = json.loads((FOLDER / "tests" / "dataset.json").read_text())["builds"]
    failed = False
    for sha256, build in builds.items():
        path = Path(argv[1]) / sha256
        if not path.is_file():
            print(f"{sha256[:12]}: file absent, skipped")
            continue
        config = extract(path.read_bytes())
        problems = ["not extracted"] if config is None else mismatches(build["config"], config)
        print(f"{sha256[:12]}: {'ok' if not problems else 'MISMATCH ' + ', '.join(problems)}")
        failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
