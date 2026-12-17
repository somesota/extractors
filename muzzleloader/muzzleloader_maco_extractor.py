#!/usr/bin/env python3
"""MACO wrapper for MuzzleLoader: one class gives the config and the children.

The config comes from ``muzzleloader_extractor.py`` and the children from ``muzzleloader_unpacker.py``; this file only maps both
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

from .muzzleloader_extractor import FAMILY, MAX_FILE_BYTES, extract
from .muzzleloader_unpacker import (
    CHILD_RELATION,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
)

# Service gate: the string decryptor prologue (A1, three copies in a known build) with one of the
# two DJB2 API-hash loops (A2: module names, seed 0x1505; A2b: export names). Code shape only:
# the RIP displacements and the frame offset are wildcarded, no per-build key byte.
YARA_RULE = """
rule MuzzleLoader_family_string_decryptor_api_hash
{
    strings:
        $a1 = { 41 8b 39 0f 10 05 ?? ?? ?? ?? 48 8d 8d ?? ?? ?? ?? 0f 29 41 10 0f 10 05 ?? ?? ?? ?? 0f 29 01 89 79 20 6a 24 5a }
        $a2 = { be 05 15 00 00 31 ff 49 39 fa 74 ?? 41 0f b6 1c 7b 44 8d 73 bf 41 89 df 41 80 cf 20 41 80 fe 1a 45 0f b6 f7 44 0f 43 f3 6b de 21 }
        $a2b = { b8 05 15 00 00 0f b6 11 85 d2 74 ?? 6b c0 21 01 d0 48 ff c1 eb ?? }
    condition:
        uint16(0) == 0x5a4d and filesize < 2MB and $a1 and ($a2 or $a2b)
}
"""
# Gate of the unpacker, in the same rule set: the class runs when either rule matches.
# Service gate: the family rule (string decryptor prologue A1 with a DJB2 API-hash loop A2 or A2b) plus the code
# that builds the GCM counter block J0 (two movabs: 8 nonce bytes, then 4 nonce bytes and counter 00 00 00 01).
# Code shape only, no per-build key, nonce or address.
YARA_RULE += """
rule MuzzleLoader_unpacker_gcm_driver
{
    strings:
        $a1 = { 41 8b 39 0f 10 05 ?? ?? ?? ?? 48 8d 8d ?? ?? ?? ?? 0f 29 41 10 0f 10 05 ?? ?? ?? ?? 0f 29 01 89 79 20 6a 24 5a }
        $a2 = { be 05 15 00 00 31 ff 49 39 fa 74 ?? 41 0f b6 1c 7b 44 8d 73 bf 41 89 df 41 80 cf 20 41 80 fe 1a 45 0f b6 f7 44 0f 43 f3 6b de 21 }
        $a2b = { b8 05 15 00 00 0f b6 11 85 d2 74 ?? 6b c0 21 01 d0 48 ff c1 eb ?? }
        $j0 = { 4? b? [8-32] 4? b? ?? ?? ?? ?? 00 00 00 01 }
    condition:
        uint16(0) == 0x5a4d and filesize < 2MB and $a1 and ($a2 or $a2b) and $j0
}
"""


class MuzzleLoaderExtractor(Extractor):
    """MuzzleLoader: AES-256-CTR protected strings, next-stage URL and header, targeted drivers."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:AMBER"  # the config holds the per-build string key base and download header
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        data = stream.read()
        return add_children(self.read_config(data), self.family, data)

    def read_config(self, data: bytes) -> Any:
        """The model of the config, or None when the file holds none."""
        config = extract(data[: MAX_FILE_BYTES + 1])
        if config is None:
            return None
        return ExtractorModel.model_validate(config)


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
