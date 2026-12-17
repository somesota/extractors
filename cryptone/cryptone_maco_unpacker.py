#!/usr/bin/env python3
"""MACO wrapper for the CryptOne unpacker.

Loaded through configextractor-py (parser id ``somesota.cryptone.cryptone_maco_unpacker.CryptOneUnpacker``) and by
``maco``. All logic and the standalone command line are in ``cryptone_unpacker.py`` (parameters recovered from the
file, embedded PE carved); this file maps its ``unpack()`` result to the MACO model and holds the ``yara_rule`` gate.
Nothing is ever run.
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

from .cryptone_unpacker import (  # the core beside this file (relative import, see README)
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class CryptOneUnpacker(Extractor):  # MACO class: one per file, base written exactly "(Extractor)"
    """CryptOne stub (Delphi PE32): recover the build's parameters, decrypt the stage-2 resource, carve the embedded PE."""

    family = "CryptOne"
    author = "somesota"
    last_modified = "2026-12-17"
    sharing = "TLP:CLEAR"
    # Gate: PE32 under 5 MB, and either the four decoder-loop byte shapes of the family rule
    # CryptOneCrypter_family_delphi_formcreate_decoder or the two resource names of one known build (UTF-16LE in the
    # resource directory, case-insensitive). A build with other
    # resource names still runs through the decoder branch; the core recovers its parameters from the file itself.
    yara_rule = """
rule cryptone_unpacker_gate
{
    strings:
        $dechunk = { 8B 45 ?? 01 45 ?? 8B 45 ?? 01 C7 8B 45 ?? 01 C7 EB }
        $decrypt_core = { 8B 16 89 16 01 1E 8B 7D ?? 81 C7 ?? ?? ?? ?? 03 FB 03 F8 81 EF ?? ?? ?? ?? }
        $decrypt_tail = { 31 3E 83 C3 04 83 C6 04 3B 5D ?? 72 }
        $handover = { FF 75 ?? FF 75 ?? FF 75 ?? FF 75 ?? FF 75 ?? FF 35 ?? ?? ?? 00 6A 00 31 D2 03 55 ?? 52 C3 FF E2 }
        $type_name = "RTIRTWERQQ" wide nocase
        $resource_name = "TJERTIER6" wide nocase
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C) + 0x18) == 0x10B and filesize < 5MB
        and (all of ($dechunk, $decrypt_core, $decrypt_tail, $handover) or all of ($type_name, $resource_name))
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
