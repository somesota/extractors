#!/usr/bin/env python3
"""MACO wrapper for the WardenLoader injector unpacker; all logic is in wardenloader_unpacker.py.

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

from .wardenloader_unpacker import (
    CHILD_RELATION,
    UNPACKER_NAME,
    UNPACKER_VERSION,
    ExtractionFailed,
    Limits,
    unpack,
    STATUS_FAILED,
    STATUS_NOT_APPLICABLE,
)


class WardenLoaderUnpacker(Extractor):
    """WardenLoader Rust injector (PE32+ x64 EXE): rebuilds the DLL it carries as encoded base64 text (three codecs)."""

    family = "WardenLoader"
    author = "somesota"
    last_modified = "2026-12-05"
    sharing = "TLP:CLEAR"
    # Service gate: any one of five rules fires the module, the core then decides. Code shape and toolkit constants
    # only, no per-build seed, key, alphabet or address.
    # - WardenLoader_family_string_keystream_decoder and WardenLoader_family_alphabet_seed_constants: the keystream
    #   codec (key derivation or its immediates, rotate-25 multiply step, skip-57 counter or shuffle seed XOR; or the
    #   four immediates together). Its payload DLL shares that decoder, so they fire on it too: not applicable there.
    # - WardenLoader_family_ntdll_stub_scan: the ntdll scan comparing a 24-bit value with the spelling of
    #   ``mov r8d, 9``, common to both codecs' builds.
    # - WardenLoader_unpacker_rotated_alphabet_codec: the reverse-table build loop (index minus key, masked to 6 bits)
    #   and the match-word load of the byte LZ, together.
    # - WardenLoader_unpacker_splitmix_keystream_codec: the splitmix codec's three keystream immediates as 64-bit
    #   loads, each at least twice (one per decoder site), and the shuffle seed XOR. Its payload DLL holds one site.
    yara_rule = """
rule WardenLoader_family_string_keystream_decoder
{
    strings:
        $key_derivation = { 48 BA 32 45 E9 B6 04 46 06 A6 [0-3] 48 33 CA 48 C1 C1 19 48 B8 0D 15 48 ED 2D D6 10 2F 48 03 C8 [3] 48 BA B9 36 A6 07 58 66 EB 8A 48 0F 45 D1 }
        $keystream_immediates = { 32 45 E9 B6 04 46 06 A6 [0-60] 0D 15 48 ED 2D D6 10 2F [0-60] B9 36 A6 07 58 66 EB 8A [0-60] B5 B4 BC 4E C8 84 CA DC }
        $keystream_step = { 48 C1 C2 19 48 01 C2 4? 8B ?? 49 C1 E? 18 4? 33 ?? 4D 0F AF ?? 4D ?? ?? 49 C1 E? 20 4D 31 ?? }
        $skip_57_counter = { 49 FF C? BA 00 00 00 00 49 83 FE 38 74 ?? 49 FF C6 41 0F B6 5? FF }
        $shuffle_seed_xor = { DB 28 B4 A0 D1 7E 03 E7 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and ($key_derivation or $keystream_immediates) and $keystream_step
        and ($skip_57_counter or $shuffle_seed_xor)
}

rule WardenLoader_family_alphabet_seed_constants
{
    strings:
        $keystream_key_xor = { 32 45 E9 B6 04 46 06 A6 }
        $keystream_adder = { 0D 15 48 ED 2D D6 10 2F }
        $keystream_multiplier = { B5 B4 BC 4E C8 84 CA DC }
        $shuffle_seed_xor = { DB 28 B4 A0 D1 7E 03 E7 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and all of them
}

rule WardenLoader_family_ntdll_stub_scan
{
    strings:
        $scan = { 0F B7 ?? [0-1] 4? 0F B6 ?? 02 [0-1] C1 E? 10 [0-1] (09|0B) ?? [0-1] 81 F? 41 B8 09 00 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $scan
}

rule WardenLoader_unpacker_rotated_alphabet_codec
{
    strings:
        $reverse_table_loop = { 44 00 E2 80 E2 3F 88 54 04 ?? 49 FF C4 }
        $lz_match_word_load = { 42 0F B6 34 29 42 0F B6 44 29 01 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $reverse_table_loop and $lz_match_word_load
}

rule WardenLoader_unpacker_splitmix_keystream_codec
{
    strings:
        $keystream_increment = { 4? B? DF EF E5 F9 6C 2C 62 8A }
        $keystream_multiplier_1 = { 4? B? C1 ED E4 91 83 AD 25 54 }
        $keystream_multiplier_2 = { 4? B? D1 F4 D9 D8 4E 50 99 15 }
        $shuffle_seed_xor = { DB 28 B4 A0 D1 7E 03 E7 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and #keystream_increment >= 2 and #keystream_multiplier_1 >= 2
        and #keystream_multiplier_2 >= 2 and $shuffle_seed_xor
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
