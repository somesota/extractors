#!/usr/bin/env python3
"""MACO wrapper for the PruvaFarmBotnet extractor; all logic is in pruvafarmbotnet_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .pruvafarmbotnet_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: the config resource name (UTF-8, metadata #Strings of the agent assembly) and the
# User-Agent prefix (UTF-16LE, #US). Both sit in the agent assembly, so the rule fires on the
# single-file bundle (stored uncompressed) and on the bare assembly alike.
YARA_RULE = """
rule pruvafarmbotnet_installation_config
{
    strings:
        $resource = "Pruva.Installation.json" ascii
        $user_agent = "PruvaDotNet/" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 200MB and $resource and $user_agent
}
"""


class PruvaFarmBotnetExtractor(Extractor):
    """PruvaFarmBotnet: panel URL, enrollment token, User-Agent, Ed25519 keys, install id."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-03"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
