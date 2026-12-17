#!/usr/bin/env python3
"""MACO wrapper for the VidarStealer extractor; all logic is in vidarstealer_extractor.py."""

import os
from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .vidarstealer_extractor import FAMILY, MAX_INPUT_BYTES, VidarStealer, extract

RESOLVE_ENV_VAR = "CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS"  # "1": fetch the dead drop (service)
# Service gate: a PE of the build's size range; the core then needs a 32-hex build id and a URL.
YARA_RULE = """
rule vidar_string_vm_precondition
{
    condition:
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 3MB
}
"""


class VidarStealerExtractor(Extractor):
    """VidarStealer: build id, version, URLs with roles, ENC and log keys, Pinterest dead drop."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_INPUT_BYTES + 1))
        if config is None:
            return None
        if os.environ.get(RESOLVE_ENV_VAR) == "1":
            config = VidarStealer.resolve_dead_drop(config)
        return ExtractorModel.model_validate(config)
