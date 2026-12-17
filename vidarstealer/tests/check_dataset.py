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

from vidarstealer_extractor import extract  # noqa: E402  (the extractor core, not sample code)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def mismatches(expected: dict, config: dict) -> list:
    """Names of the expected fields the config does not reproduce."""
    keys = {entry["algorithm"]: entry for entry in config.get("encryption", [])}
    seed = keys.get("SHA256-XOR", {}).get("seed", "")
    roles = config["other"]["url_roles"]
    checks = {
        "campaign_id": config["campaign_id"] == expected["campaign_id"],
        "version": config.get("version") == expected["version"],
        "http": config["http"] == expected["http"],
        "marker": config["other"]["dead_drop_resolver"].get("marker") == expected["marker"],
        "enc_seed": sha256_text(seed) == expected["enc_seed_sha256"],
        "enc_key_is_sha256_of_seed": keys.get("SHA256-XOR", {}).get("key") == sha256_text(seed),
        "aes_key": sha256_text(keys.get("AES-256-GCM", {}).get("key", ""))
        == expected["aes_key_sha256"],
        "decoded_strings_count": len(config["decoded_strings"])
        == expected["decoded_strings_count"],
        "url_roles_cover_every_url": set(roles) == {entry["uri"] for entry in config["http"]},
        "url_roles": all(
            roles.get(url, "").startswith(start)
            for url, start in expected["url_role_starts"].items()
        ),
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
