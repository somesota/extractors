#!/usr/bin/env python3
"""MACO wrapper for the PoshVeilLoader extractor; all logic is in poshveilloader_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .poshveilloader_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: both ends of the PowerShell command template (rustc literal pieces, the per-build
# URL slot left out), the PowerShell path template and two of the decoy installer window strings.
YARA_RULE = """
rule poshveilloader_rust_ps_launcher
{
    strings:
        $cmd1 = { 01 22 C0 34 22 20 2D 4E 6F 50 72 6F 66 69 6C 65 20 2D 45 78 65 63 75 74 69 6F 6E 50 6F 6C 69 63 79 20 42 79 70 61 73 73 20 2D 43 6F 6D 6D 61 6E 64 20 22 69 77 72 20 27 }
        $cmd2 = { C0 19 27 20 2D 55 73 65 42 61 73 69 63 50 61 72 73 69 6E 67 20 7C 20 69 65 78 22 }
        $ps = { C0 26 5C 57 69 6E 64 6F 77 73 50 6F 77 65 72 53 68 65 6C 6C 5C 76 31 2E 30 5C 70 6F 77 65 72 73 68 65 6C 6C 2E 65 78 65 }
        $ui1 = "Install in progress"
        $ui2 = "InstallWnd"
        $ui3 = "Could not start setup"
        $ui4 = "Preparing setup..."
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $cmd1 and $cmd2 and $ps and 2 of ($ui*)
}
"""


class PoshVeilLoaderExtractor(Extractor):
    """PoshVeilLoader: next-stage PowerShell script URL and the hidden PowerShell command line."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-03"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
