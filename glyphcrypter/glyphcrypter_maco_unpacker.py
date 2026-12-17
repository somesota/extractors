#!/usr/bin/env python3
"""MACO wrapper for the GlyphCrypter unpacker; all logic is in glyphcrypter_unpacker.py.

This file only runs the core's ``unpack()`` and maps its ``UnpackResult`` to the MACO model. Run the core, not this
file, from the command line. Nothing is ever run from the input.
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

from .glyphcrypter_unpacker import (
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class GlyphCrypterUnpacker(Extractor):
    """GlyphCrypter x64 crypter (PE32+ EXE): rebuilds the program it hides as symbol text in resources and blobs."""

    family = "GlyphCrypter"
    author = "somesota"
    last_modified = "2026-12-03"
    sharing = "TLP:CLEAR"
    # Service gate: either rule fires the module, the core then decides. Code shapes of the payload decoder only;
    # the per-build seed is wildcarded.
    # - GlyphCrypter_family_symbol_codec: the symbol codec block, (i + 1) xor seed then the three fmix32 multiplies
    #   and shifts 17, 13, 15.
    # - GlyphCrypter_family_unwrap_magics: the byte-wise compares of the LZ and page-dedup wrapper magics.
    yara_rule = """
rule GlyphCrypter_family_symbol_codec
{
    strings:
        $codec = { 41 8D 40 01 35 ?? ?? ?? ?? 69 C8 CF E9 88 DB 8B C1 C1 E8 11 33 C1 69 C8 F3 9B 11 08 8B C1 C1 E8 0D 33 C1 69 C8 2D 31 3F E2 8B C1 C1 E8 0F 33 C1 32 D0 }
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and $codec
}

rule GlyphCrypter_family_unwrap_magics
{
    strings:
        $lz = { 83 FB 08 0F 82 ?? ?? ?? ?? 80 3F 56 0F 85 ?? ?? ?? ?? 80 7F 01 71 0F 85 ?? ?? ?? ?? 80 7F 02 02 0F 85 ?? ?? ?? ?? 80 7F 03 05 }
        $dd = { 83 FB 14 0F 82 ?? ?? ?? ?? 80 3F 57 0F 85 ?? ?? ?? ?? 80 7F 01 74 0F 85 ?? ?? ?? ?? 80 7F 02 06 0F 85 ?? ?? ?? ?? 80 7F 03 36 }
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and any of them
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
