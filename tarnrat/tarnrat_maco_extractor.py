#!/usr/bin/env python3
"""MACO wrapper for TarnRat: one class gives the config and the children.

The config comes from ``tarnrat_extractor.py`` and the children from ``tarnrat_unpacker.py``; this file only maps both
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

from .tarnrat_extractor import FAMILY, MAX_FILE_BYTES, extract
from .tarnrat_unpacker import (
    CHILD_RELATION,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
)

# Service gate: the helper DLL's export-name block (in the helper and in the agent image that
# carries it), or the agent's inline string decoders (golden-ratio seed mixer and the 13/7/17
# shift step, inlined at many sites). Family code, not per-build config.
YARA_RULE = """
rule tarnrat_agent_or_helper
{
    strings:
        $exports = { 68 76 6E 63 5F 61 62 65 2E 64 6C 6C 00 61 62 65 5F 62 6F 6F 74 73 74 72 61 70 00 67 5F 61 62 65 5F 73 63 72 61 74 63 68 00 }
        $mixer = { 48 B? 15 7C 4A 7F B9 79 37 9E }
        $shifts = { 48 C1 ?? 0D 48 31 ?? 48 89 ?? 48 C1 ?? 07 48 31 ?? 48 89 ?? 48 C1 ?? 11 48 31 }
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and ($exports or (#mixer > 20 and #shifts > 20))
}
"""
# Gate of the unpacker, in the same rule set: the class runs when either rule matches.
# Service gate: an x64 PE that is not a DLL (the agent), with the agent's inline string
# decoders (golden-ratio seed mixer and 13/7/17 shift step, inlined at many sites) and the
# helper's export-name block. The helper DLL alone is a DLL: the rule stays silent on it.
YARA_RULE += """
rule tarnrat_agent_with_helper
{
    strings:
        $exports = { 68 76 6E 63 5F 61 62 65 2E 64 6C 6C 00 61 62 65 5F 62 6F 6F 74 73 74 72 61 70 00 }
        $mixer = { 48 B? 15 7C 4A 7F B9 79 37 9E }
        $shifts = { 48 C1 ?? 0D 48 31 ?? 48 89 ?? 48 C1 ?? 07 48 31 ?? 48 89 ?? 48 C1 ?? 11 48 31 }
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
        and uint16(uint32(0x3C) + 0x16) & 0x2000 == 0
        and filesize < 8MB and $exports and #mixer > 20 and #shifts > 20
}
"""


class TarnRatExtractor(Extractor):
    """TarnRat: C2, build token, build tag, SPKI pin, signing and stub keys, helper DLL facts."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:AMBER"  # the config holds the build token and the operator signing key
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
