#!/usr/bin/env python3
"""MACO wrapper for the ArxCrypter x64 stub unpacker; all logic is in arxcrypter_unpacker.py.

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

from .arxcrypter_unpacker import (
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class ArxCrypterUnpacker(Extractor):
    """ArxCrypter x64 stub: decrypts the PE64 held in .data with the stub's custom stream cipher."""

    family = "ArxCrypter"
    author = "somesota"
    last_modified = "2026-12-02"
    sharing = "TLP:CLEAR"
    # Service gate: a PE32+ AMD64 file with the stub's decrypt-and-run call site, memcpy(buffer, ciphertext, length)
    # then decrypt(buffer, length, key, key_length), both length immediates equal (checked on the first eight matches;
    # the known build has one). Code shape only, no key material.
    yara_rule = """
rule arxcrypter_unpacker_gate
{
    strings:
        $decrypt_call_site = { 41 B8 ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 48 8B C8 E8 ?? ?? ?? ??
                               41 B9 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? BA ?? ?? ?? ?? 48 8B CB E8 }
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C) + 4) == 0x8664 and uint16(uint32(0x3C) + 0x18) == 0x20B and
        for any i in (1..8) : (
            uint32(@decrypt_call_site[i] + 2) == uint32(@decrypt_call_site[i] + 35)
        )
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
