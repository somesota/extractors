#!/usr/bin/env python3
"""MACO wrapper for the OverlordRat extractor; all logic is in overlordrat_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .overlordrat_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: the agent's operator command names, plaintext in the Go string data (garble does
# not hide them), one from each capability group, or a linker-adjacent run of names plus three.
# Family code, not per-build config, so a new build with other defaults still fires.
YARA_RULE = """
rule overlordrat_command_names
{
    strings:
        $c1 = "winre_install" ascii
        $c2 = "winre_uninstall" ascii
        $c3 = "plugin_load_http" ascii
        $c4 = "agent_update" ascii
        $c5 = "backstage_start_browser_injected" ascii
        $c6 = "desktop_encoder_capabilities" ascii
        $r1 = "client_logs_requestclipboard_sync_stop" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 80MB and (5 of ($c*) or ($r1 and 3 of ($c*)))
}
"""


class OverlordRatExtractor(Extractor):
    """OverlordRat: C2 URLs, agent token, mutex, build id and time, key pin and digest, switches."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-04"
    sharing = "TLP:AMBER"  # the config holds the per-build agent token that authenticates to the C2
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
