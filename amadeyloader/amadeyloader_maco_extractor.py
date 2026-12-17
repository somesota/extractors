#!/usr/bin/env python3
"""MACO wrapper for the AmadeyLoader extractor; all logic is in amadeyloader_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .amadeyloader_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: the 63-character string alphabet with its NUL (same in every build) and the
# shape of the hex config block (string key, mutex, build id, unused value).
YARA_RULE = """
rule amadeyloader_alphabet_and_config_block
{
    strings:
        $alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \\x00"
        $config_block = /[0-9a-f]{32}\\x00+[0-9a-f]{32}\\x00+[0-9a-f]{6}\\x00+[0-9a-f]{32}\\x00/
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and $alphabet and $config_block
}
"""


class AmadeyLoaderExtractor(Extractor):
    """AmadeyLoader: C2 slots, RC4 key and mutex, build id, version, install and plugin paths."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-02"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
