#!/usr/bin/env python3
"""MACO wrapper for the IpBoundCrypter unpacker; all logic is in ipboundcrypter_unpacker.py.

This file only runs the core's ``unpack()`` and maps its ``UnpackResult`` to the MACO model. Run the core, not this
file, from the command line. Nothing is ever run from the input.

The key source, the victim's public IPv4, is not in the file: set ``UNPACKER_IPBOUNDCRYPTER_VICTIM_IP`` in the
environment of the process that runs the library (for example ``UNPACKER_IPBOUNDCRYPTER_VICTIM_IP=192.0.2.1 maco ...``).
Unset, the script is reported as identified with no child.
"""

import tempfile
from pathlib import Path
from typing import Any, BinaryIO

try:  # only this wrapper needs maco; the core and its CLI run without it
    from maco.exceptions import AnalysisAbortedException
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    AnalysisAbortedException = None
    Extractor = object
    ExtractorModel = None

from .ipboundcrypter_unpacker import (
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class IpBoundCrypterUnpacker(Extractor):
    """IpBoundCrypter PowerShell script: decrypts its PSP3 byte-array container with a key from the victim's IPv4."""

    family = "IpBoundCrypter"
    author = "somesota"
    last_modified = "2026-12-02"
    sharing = "TLP:CLEAR"
    # Service gate: a script-sized text (UTF-16LE or UTF-8) with at least eight "$name += @(<number>" byte-array
    # lines and the in-memory handover trampoline or the 8-byte counter helper of the keystream. Code shape only, no
    # per-build value; the core then requires the PSP3 container.
    yara_rule = r"""
rule ipboundcrypter_unpacker_gate
{
    strings:
        $append = /\$[A-Za-z0-9_]{1,64} \+= @\([0-9(]/ ascii wide
        $handover = "& ([scriptblock]::Create($args[0])) @args" ascii wide
        $counter = "0..7|ForEach-Object{$o+=[byte](($v -shr ($_*8)) -band 0xFF)}" ascii wide
    condition:
        filesize < 5MB and #append >= 8 and any of ($handover, $counter)
}
"""

    def run(self, stream: BinaryIO, matches: list) -> Any:
        return run_as_maco(self, stream)


def run_as_maco(extractor: Any, stream: BinaryIO) -> Any:
    """Run the core's ``unpack()`` on the stream and map its ``UnpackResult`` to an ``ExtractorModel``.

    ``not_applicable`` raises ``AnalysisAbortedException`` (the library then reports nothing); ``failed`` raises
    ``ExtractionFailed`` (the library records an exception); ``unpacked``, ``identified`` and ``refused`` give a model whose
    ``other`` holds the unpacker's verdict and tags and whose ``binaries`` hold the children (``datatype=payload``). The
    children are read back into memory before the private folder is removed.
    """
    if ExtractorModel is None:
        raise RuntimeError("maco is not installed: the MACO entry needs it (the command line does not)")
    limits = Limits.from_env()
    data = stream.read(limits.max_input_bytes + 1)  # one byte over the cap is enough for the core to refuse
    with tempfile.TemporaryDirectory(prefix=f"maco-{UNPACKER_NAME}-") as directory:
        input_path = Path(directory) / "input.bin"
        input_path.write_bytes(data)
        result = unpack(input_path, Path(directory) / "out", limits)
        if result.status == STATUS_NOT_APPLICABLE:
            raise AnalysisAbortedException(result.message or "not applicable")
        if result.status == STATUS_FAILED:
            raise ExtractionFailed(result.message)
        binaries = [
            ExtractorModel.Binary(
                datatype="payload", data=Path(child.path).read_bytes(), other={"name": child.name, "relation": CHILD_RELATION}
            )
            for child in result.files
        ]
    other = {
        "unpacker": UNPACKER_NAME, "unpacker_version": UNPACKER_VERSION, "status": result.status, "message": result.message,
        "parent_tags": result.parent_tags, "child_tags": result.child_tags, "notes": result.notes,
    }
    return ExtractorModel(family=extractor.family, other=other, binaries=binaries)
