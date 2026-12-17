#!/usr/bin/env python3
"""MACO wrapper for the WardenStealer extractor; all logic is in wardenstealer_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .wardenstealer_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate, one branch per string codec generation. First: the keystream init (A1), mixer loop
# (A2) and more than 20 cell hot-path sites (A5), which the injector of the same toolkit does not
# have. Second: the rotated-base64 reverse-table loop (rev) and the LZ77 word decode (lz), which
# the loader sharing the second-generation alphabet does not have.
YARA_RULE = """
rule wardenstealer_string_codec_dll
{
    strings:
        $a1 = { 48 33 CA 48 C1 C1 19 48 B8 0D 15 48 ED 2D D6 10 2F 48 03 C8 ?? ?? ?? 48 BA B9 36 A6 07 58 66 EB 8A 48 0F 45 D1 }
        $a2 = { 48 83 E1 07 75 1F 48 C1 C2 19 48 01 C2 4C 8B ?? 49 C1 ?? 18 4C 33 ?? 4D 0F AF ?? }
        $a5 = { 8B 05 ?? ?? ?? ?? (85 C0 | 83 F8 ??) 0F 85 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 4C 8B 05 ?? ?? ?? ?? }
        $rev = { 28 ?? ?? 89 ?? 34 3F ?? 80 ?? 3F ?? 30 ?? ?? 88 }
        $lz = { 0F B6 ?? ?? 01 ?? C1 ?? 08 ?? 09 ?? ?? 0F B7 ?? [0-1] 83 ?? 1F ?? 83 ?? 02 ?? 83 ?? FC ?? C1 ?? 05 ?? F7 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and (($a1 and $a2 and #a5 > 20) or ($rev and $lz))
}
"""


class WardenStealerExtractor(Extractor):
    """WardenStealer, both string codec generations: decoded strings, C2 hosts with port and
    User-Agent, codec details, and per generation the hidden desktop name or the build ID."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-03"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
