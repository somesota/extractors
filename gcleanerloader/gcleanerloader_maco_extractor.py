#!/usr/bin/env python3
"""MACO wrapper for the GCleanerLoader extractor; all logic is in gcleanerloader_extractor.py."""

import os
from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .gcleanerloader_extractor import FAMILY, MAX_FILE_BYTES, GCleanerLoader, extract

RESOLVE_ENV_VAR = "CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS"  # "1": fetch the Drive dead drop (service)
# Service gate: anchors A1 (XOR helper) and A2 (inline XOR decoder).
YARA_RULE = """
rule gcleaner_xor_string_decoders
{
    strings:
        $a1 = { 80 79 ?? 00 74 0C 33 C0 80 34 08 ?? 40 83 F8 ?? 72 F6 8B C1 C3 }
        $a2 = { 80 3D ?? ?? ?? ?? 00 74 0F (33 C0 | 8B C3) 80 B0 ?? ?? ?? ?? ?? 40 83 F8 ?? 72 F3 }
    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and #a1 >= 5 and #a2 >= 4
}
"""


class GCleanerLoaderExtractor(Extractor):
    """GCleanerLoader: XOR stack strings, hardcoded C2 strings and the Google Drive dead drop."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-02"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        if config is None:
            return None
        if os.environ.get(RESOLVE_ENV_VAR) == "1":
            config = GCleanerLoader.resolve_dead_drop(config)
        return ExtractorModel.model_validate(config)
