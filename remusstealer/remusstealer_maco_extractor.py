#!/usr/bin/env python3
"""MACO wrapper for the RemusStealer extractor; all logic is in remusstealer_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .remusstealer_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: anchors A9 (SMBIOS 'RSMB' request header) and A2 (head of the 18-dword
# analyst-tool DLL hash table), identical in the known builds.
YARA_RULE = """
rule remusstealer_rsmb_and_dll_hash_table
{
    strings:
        $a9_rsmb = { 42 4D 53 52 01 00 00 00 }
        $a2_tbl = { 84 1B 10 48 D3 FA F7 E2 C3 C8 3D A2 25 D6 13 74 D6 23 E3 19 69 0F 33 EA 7A 6B BE 35 2B F2 EC F8 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $a9_rsmb and $a2_tbl
}
"""


class RemusStealerExtractor(Extractor):
    """RemusStealer: ChaCha20 C2 table, campaign tag, semaphore, EtherHiding contract, RPC host."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-03"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
