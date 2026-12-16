#!/usr/bin/env python3
"""MACO wrapper of the GoFlateLoader config extractor. Static only.

Thin adapter: the extraction starts in ``goflateloader_extractor.py`` beside this file, which also runs alone.
The decoded payload goes with the configuration, as a binary of the model: a service that reads `binaries` gets it as a
child of the loader, with no option to set.
"""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .goflateloader_extractor import FAMILY
from .goflateloader_extractor import MAX_INPUT_BYTES
from .goflateloader_extractor import extract_with_payload

AUTHOR = "somesota"
PARENT_TAGS = ["packer:goflateloader"]  # for the loader, when its payload is given
CHILD_TAGS = ["unpacker:goflateloader"]  # for the payload
LAST_MODIFIED = "2026-12-16"
# Wider than the extractor on purpose: a copy, a call or a size test alone may be ordinary Go code, and the extractor then
# returns nothing. A copy to the heap counts only from 2 KB: its number of quadwords must reach 0x100.
YARA_RULE = r"""
rule goflateloader
{
    meta:
        description = "Go loader that decodes an embedded PE with byte passes: its two divisions, the call of the decoder, a large copy to the heap, its relocation code, or the first state of its stream"
    strings:
        $go = "\xff Go buildinf:"
        // modulo 53, then modulo 97, as multiplications by the reciprocal (also in the decoder function of the Factory-v3 form)
        $divisions_x64 = { D5 04 E3 AD EC 73 48 4D [0-200] E9 A8 C0 17 57 3F E8 A8 }
        $divisions_x86 = { ED 73 48 4D [0-200] AC 1F 74 54 }
        // copy of the payload to the stack, then address, length and key as arguments, then the call
        $call_x64 = { 48 8D BC 24 [4] 48 8D 35 [4] B9 [4] F3 48 A5 [0-24] 48 8D 84 24 [4-12] BB [4-12] BF [4-52] E8 }
        $call_x86 = { 8D BC 24 [4] 8D 35 [4] B9 [4] F3 A5 [0-24] 8D 8C 24 [4-12] C7 44 24 04 [4] C7 44 24 08 [4] C7 44 24 0C [4-68] E8 }
        // the newer decoders: copy of the payload to the heap, after its first bytes or as a whole
        $copy_after_head = { 48 8D 78 ?? [0-56] 48 8D 35 [4] B9 ?? ( ~00 ?? | 00 ~00 ) 00 F3 48 A5 }
        $copy_whole = { 48 89 C7 [0-56] 48 8D 35 [4] B9 ?? ( ~00 ?? | 00 ~00 ) 00 F3 48 A5 }
        // the mapping of the payload: the size of a relocation block is tested for 0, then for less than 8
        $relocation_size = { 8B ( ?? 04 | ?? ?? 04 ) [0-16] 85 ?? ( 74 ?? | 0F 84 ?? ?? 00 00 ) [0-16] 83 ( F8 | F9 | FA | FB | FC | FD | FE | FF ) 08 ( 72 | 0F 82 ) }
        // V2g has none of these. The first state of its stream is the key XOR the step of splitmix64: a constant with the
        // upper 44 bits of the step and other low bits. The generator is public, this constant beside its step is not
        $state_x64 = { ( 48 | 49 ) ( B8 | B9 | BA | BB | BC | BD | BE | BF ) ( ~15 ?? | 15 ~7C ) 4? 7F B9 79 37 9E [0-64] ( 48 | 49 ) ( B8 | B9 | BA | BB | BC | BD | BE | BF ) 15 7C 4A 7F B9 79 37 9E }
        // on x86 both are in two halves, and the halves of the state come in either order
        $state_x86_high_first = { ( B8 | B9 | BA | BB | BC | BD | BE | BF ) B9 79 37 9E ( B8 | B9 | BA | BB | BC | BD | BE | BF ) ( ~15 ?? | 15 ~7C ) 4? 7F [0-48] 15 7C 4A 7F [0-24] B9 79 37 9E }
        $state_x86_low_first = { ( B8 | B9 | BA | BB | BC | BD | BE | BF ) ( ~15 ?? | 15 ~7C ) 4? 7F ( B8 | B9 | BA | BB | BC | BD | BE | BF ) B9 79 37 9E [0-48] 15 7C 4A 7F [0-24] B9 79 37 9E }
    condition:
        uint16(0) == 0x5A4D and (any of ($call_*) or ($go and any of ($divisions_*, $copy_*, $relocation_size, $state_*)))
}
"""


class GoFlateLoader(Extractor):
    """GoFlateLoader: Go build, payload, certificate, junk, decoy and variant of the loader; the payload as a binary. Revision 7."""

    family = FAMILY
    author = AUTHOR
    last_modified = LAST_MODIFIED
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config, payload = extract_with_payload(stream.read(MAX_INPUT_BYTES + 1))
        if config is None:
            return None
        model = ExtractorModel.model_validate(config)
        if payload:
            model.other.update({"parent_tags": PARENT_TAGS, "child_tags": CHILD_TAGS})
            model.binaries = [ExtractorModel.Binary(datatype="payload", data=payload)]
        return model
