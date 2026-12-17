#!/usr/bin/env python3
"""Write the SYNTHETIC inputs of the Inno Setup unpacker (no sample bytes, never run). Recipe: fixture_inno.py:
tiny PE32 files that carry (or not) the RT_RCDATA/11111 offset
table with Inno's magic. They hold no installer data: positive extraction is NOT exercised (no harmless real installer yet).

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Writes table_v2_7x.bin (identified: innosetup, innosetup:7x), table_v1_legacy.bin (identified: innosetup, innosetup:legacy;
innoextract runs and refuses it) and no_table.bin (not_applicable). Exit codes: 0 written, 2 usage.
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fixture_inno  # noqa: E402


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, version in (("table_v2_7x", 2), ("table_v1_legacy", 1), ("no_table", None)):
        (out / f"{name}.bin").write_bytes(fixture_inno.build_synthetic_pe(version))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
