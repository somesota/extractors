#!/usr/bin/env python3
"""MACO wrapper for LodgerStealer: one class gives the config and the children.

The config comes from ``lodgerstealer_extractor.py`` and the children from ``lodgerstealer_unpacker.py``; this file only maps both
results to one MACO model. Nothing is ever run from the input.
"""

import os
import tempfile
from pathlib import Path
from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .lodgerstealer_extractor import FAMILY, MAX_FILE_BYTES, extract, resolve_dead_drop
from .lodgerstealer_unpacker import (
    CHILD_RELATION,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
)

RESOLVE_ENV_VAR = "CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS"  # "1": fetch the Telegram dead drop
# Service gate: the toolkit code both stages share (injector and stealer DLL), all three required
# because the cryptify key load alone matches any build of the public crate.
YARA_RULE = """
rule LodgerStealer_family_syscall_toolkit
{
    strings:
        $invoker = { 55 48 8B EC 53 57 56 48 81 EC ?? ?? ?? ?? 48 8B D9 4C 8B D2 49 8B D0 4D 8B C1 4C 8B 4D 30 48 8D 75 38 48 8D 7C 24 20 48 C7 C1 ?? 00 00 00 F3 48 A5 0F B7 43 0C 4C 8B 1B 41 FF D3 }
        $key_load = { 48 B? 78 6E 61 73 66 66 33 77 4? 89 ?? C7 4? 08 63 65 64 6A }
        $block = { 16 1A 05 1F 0A 48 57 1B 0F 65 3E 0F 08 1F 03 02 13 03 0C 45 02 03 16 0A 41 01 03 17 46 1E 11 00 }
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and all of them
}
"""
# Gate of the unpacker, in the same rule set: the class runs when either rule matches.
# Service gate: the toolkit code both stages share (indirect-syscall invoker, cryptify key load,
# syscall string block), limited to PE files that are not DLLs: the injector. The stealer DLL
# carries no payload. The core then looks for the XORed blob.
YARA_RULE += """
rule LodgerStealer_injector_toolkit_exe
{
    strings:
        $invoker = { 55 48 8B EC 53 57 56 48 81 EC ?? ?? ?? ?? 48 8B D9 4C 8B D2 49 8B D0 4D 8B C1 4C 8B 4D 30 48 8D 75 38 48 8D 7C 24 20 48 C7 C1 ?? 00 00 00 F3 48 A5 0F B7 43 0C 4C 8B 1B 41 FF D3 }
        $key_load = { 48 B? 78 6E 61 73 66 66 33 77 4? 89 ?? C7 4? 08 63 65 64 6A }
        $block = { 16 1A 05 1F 0A 48 57 1B 0F 65 3E 0F 08 1F 03 02 13 03 0C 45 02 03 16 0A 41 01 03 17 46 1E 11 00 }
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
        and uint16(uint32(0x3C) + 0x16) & 0x2000 == 0
        and filesize < 8MB and all of them
}
"""


class LodgerStealerExtractor(Extractor):
    """LodgerStealer: stealer DLL C2 config (dead drop, fallback C2, AES key), injector payload."""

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
        if config is None:
            return None
        if os.environ.get(RESOLVE_ENV_VAR) == "1":
            config = resolve_dead_drop(config)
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
