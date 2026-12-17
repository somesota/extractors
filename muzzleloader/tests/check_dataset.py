#!/usr/bin/env python3
"""Check the core extractor against tests/dataset.json for every build present in a samples folder.

Usage: python -I check_dataset.py SAMPLES_DIR   (files named by SHA256, read as data only)
Exit codes: 0 all present builds match, 1 a mismatch, 2 usage. Absent builds are skipped.
"""

import hashlib
import json
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

from muzzleloader_extractor import extract  # noqa: E402  (the extractor core, not sample code)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def mismatches(expected: dict, config: dict) -> list:
    """Names of the expected fields the config does not reproduce."""
    http = config["http"]
    download_headers = http[0].get("headers", {})
    other = config["other"]
    expected_uris = [entry["uri"] for entry in expected["http"]]
    expected_usages = [entry["usage"] for entry in expected["http"]]
    checks = {
        "http_uris": [entry["uri"] for entry in http] == expected_uris,
        "http_usage": [entry.get("usage") for entry in http] == expected_usages,
        "header_names": list(download_headers) == expected["http"][0]["header_names"],
        "header_value": [sha256_text(value) for value in download_headers.values()]
        == [expected["header_value_sha256"]],
        "user_agent": http[1].get("user_agent") == expected["http"][1]["user_agent"],
        "key_base": sha256_text(config["encryption"][0]["key"]) == expected["key_base_sha256"],
        "decoded_strings_count": len(config["decoded_strings"])
        == expected["decoded_strings_count"],
        "drivers_count": len(other["targeted_security_drivers"])
        == expected["targeted_security_drivers_count"],
        "device": other["vulnerable_driver_device"] == expected["vulnerable_driver_device"],
        "flags": other["command_line_flags"] == expected["command_line_flags"],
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
