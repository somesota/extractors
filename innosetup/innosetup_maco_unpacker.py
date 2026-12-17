#!/usr/bin/env python3
"""MACO wrapper for the InnoSetup unpacker.

Loaded through configextractor-py (parser id ``somesota.innosetup.innosetup_maco_unpacker.InnoSetupUnpacker``) and by ``maco``.
All logic and the standalone command line are in ``innosetup_unpacker.py``; this file maps its ``unpack()`` result to the
MACO model. Nothing is ever run.
"""

import tempfile
from pathlib import Path
from typing import Any, BinaryIO

try:  # the MACO library view; only this wrapper needs it (guarded import)
    from maco.exceptions import AnalysisAbortedException
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:  # imported for the class base when maco is absent (the core and its CLI need none of it)
    AnalysisAbortedException = None
    Extractor = object
    ExtractorModel = None

from .innosetup_unpacker import (  # the core beside this file (relative import, see README)
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class InnoSetupUnpacker(Extractor):  # MACO class: one per file, base written exactly "(Extractor)"
    """Inno Setup installer: files of the 7.x layout (pure Python) or of the legacy layout (innoextract); no password guessing."""

    family = "InnoSetup"  # the name of the public installer maker, not a malware family
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:CLEAR"
    # MZ, PE32 (Inno's loader is a 32-bit PE) and the TSetupLdrOffsetTable magic
    # (innosetup_detect.SETUPLDR_OFFSET_TABLE_MAGIC, "rDlPtS" CD E6 D7 "{" 0B "*"). The 64 KB minimum stays in pre_gate.
    yara_rule = """
rule innosetup_unpacker_gate
{
    strings:
        $offset_table_magic = { 72 44 6C 50 74 53 CD E6 D7 7B 0B 2A }
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C) + 0x18) == 0x10B and $offset_table_magic
}
"""

    def run(self, stream: BinaryIO, matches: list) -> Any:
        return run_as_maco(self, stream)


def run_as_maco(extractor: Any, stream: BinaryIO) -> Any:
    """Run the core's ``unpack()`` on the stream and map its ``UnpackResult`` to an ``ExtractorModel``.

    ``not_applicable`` raises ``AnalysisAbortedException`` (the library then reports nothing); ``failed`` raises
    ``ExtractionFailed`` (the library records an exception); ``unpacked``, ``identified`` and ``refused`` give a model whose
    ``other`` holds the unpacker's verdict and tags and whose ``binaries`` hold the children (``datatype=payload``). The
    children are read back into memory before the private folder is removed. Nothing is ever run.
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
