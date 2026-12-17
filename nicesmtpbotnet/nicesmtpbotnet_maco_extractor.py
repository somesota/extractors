#!/usr/bin/env python3
"""MACO wrapper for the NiceSmtpBotnet extractor; all logic is in nicesmtpbotnet_extractor.py."""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .nicesmtpbotnet_extractor import FAMILY, MAX_FILE_BYTES, extract

# Service gate: family code kept in clear by the Go build, not per-build config: the task and
# resolver package paths of the pclntab, the JSON field names of the C2 task bodies and the log
# strings of the task loop. A new build with another C2 table, key or version still fires.
YARA_RULE = """
rule nicesmtpbotnet_go_task_modules
{
    strings:
        $p1 = "application/tasks/check" ascii
        $p2 = "application/tasks/find" ascii
        $p3 = "application/nameserver" ascii
        $j1 = "nsRoute" ascii
        $j2 = "fromNames" ascii
        $j3 = "xmailer" ascii
        $j4 = "fileUrl" ascii
        $l1 = "Finding site..." ascii
        $l2 = "Task mode is wait" ascii
        $l3 = "CHECK: %d  result: %v duration: %s err: %v" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 16MB and all of ($p*) and 3 of ($j*) and 2 of ($l*)
}
"""


class NiceSmtpBotnetExtractor(Extractor):
    """NiceSmtpBotnet: C2 table, dormant debug C2, RC4 key, bot version, single-instance mutex."""

    family = FAMILY
    author = "somesota"
    last_modified = "2026-12-04"
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_FILE_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
