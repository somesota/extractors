#!/usr/bin/env python3
"""MACO wrapper for StealcStealer: one class gives the config and the children.

The config comes from ``stealcstealer_extractor.py`` and the children from ``stealcstealer_unpacker.py``; this file only maps both
results to one MACO model. Nothing is ever run from the input.
"""

import tempfile
from pathlib import Path
from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .stealcstealer_extractor import FAMILY, MAX_FILE_BYTES, extract
from .stealcstealer_unpacker import (
    CHILD_RELATION,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
)

# Service gate: the CIS language exit switch (GetUserDefaultLangID, sub chain over 0x419, 0x422,
# 0x423, 0x43F, 0x443, then ExitProcess), the same switch the core reads. Code shape only.
YARA_RULE = """
rule stealcstealer_cis_language_switch
{
    strings:
        $lang = { FF 15 ?? ?? ?? ?? 0F B7 C8 81 E9 19 04 00 00 74 ?? 83 E9 09 74 ?? 83 E9 01 74 ?? 83 E9 1C 74 ?? 83 F9 04 75 ?? 33 C9 FF 15 }
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $lang
}
"""
# Gate of the unpacker, in the same rule set: the class runs when either rule matches.
# Service gate: the family's CIS language exit switch (GetUserDefaultLangID, sub chain over 0x419, 0x422, 0x423,
# 0x43F, 0x443, ExitProcess) plus the public pe_to_shellcode stub that opens the embedded helper. Code shape only.
YARA_RULE += """
rule StealcStealer_unpacker_abe_helper
{
    strings:
        $lang = { FF 15 ?? ?? ?? ?? 0F B7 C8 81 E9 19 04 00 00 74 ?? 83 E9 09 74 ?? 83 E9 01 74 ?? 83 E9 1C 74 ?? 83 F9 04 75 ?? 33 C9 FF 15 }
        $stub = { 4D 5A 45 52 E8 00 00 00 00 59 48 83 E9 09 48 8B C1 48 05 ?? ?? ?? ?? FF D0 C3 }
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $lang and $stub
}
"""


class StealcStealerExtractor(Extractor):
    """StealcStealer: C2 URL, string and traffic RC4 keys, build id, expiry date, languages."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        data = stream.read()
        return add_children(self.read_config(data), self.family, data)

    def read_config(self, data: bytes) -> Any:
        """The model of the config, or None when the file holds none."""
        config = extract(data[: MAX_FILE_BYTES + 1])
        return None if config is None else ExtractorModel.model_validate(config)


def add_children(model: Any, family: str, data: bytes) -> Any:
    """Run the unpacker core on the same bytes and add what it recovers to the model of the config.

    ``not_applicable`` leaves the model as it is (``None`` when there is no config either: the library then reports
    nothing). ``failed`` raises ``ExtractionFailed`` when there is no config; with a config it is kept and the message
    goes to ``other.unpack_error``. ``unpacked``, ``identified`` and ``refused`` add the unpacker's verdict and tags to
    ``other`` and the children to ``binaries`` (``datatype=payload``). The children are read back into memory before
    the private folder is removed. Nothing is ever run.
    """
    limits = Limits.from_env()
    with tempfile.TemporaryDirectory(prefix=f"maco-{UNPACKER_NAME}-") as directory:
        input_path = Path(directory) / "input.bin"
        input_path.write_bytes(data[: limits.max_input_bytes + 1])  # one byte over the cap: the core refuses
        result = unpack(input_path, Path(directory) / "out", limits)
        binaries = [
            ExtractorModel.Binary(
                datatype="payload", data=Path(child.path).read_bytes(), other={"name": child.name, "relation": CHILD_RELATION}
            )
            for child in result.files
        ]
    if result.status == STATUS_NOT_APPLICABLE:
        return model
    if result.status == STATUS_FAILED:
        if model is None:
            raise ExtractionFailed(result.message)
        model.other = {**(model.other or {}), "unpack_error": result.message}
        return model
    if model is None:
        model = ExtractorModel(family=family)
    verdict = {
        "unpacker": UNPACKER_NAME, "unpacker_version": UNPACKER_VERSION, "status": result.status, "message": result.message,
        "parent_tags": result.parent_tags, "child_tags": result.child_tags, "notes": result.notes,
    }
    model.other = {**(model.other or {}), **verdict}
    model.binaries = binaries
    return model
