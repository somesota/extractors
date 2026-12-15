"""The result, in the field names of the MACO model. What cannot be read is left out, with its reason in `warnings`."""

import hashlib
from typing import Optional

from .certificate import read_certificate
from .go_build import read_go_build
from .go_program import MAX_PROGRAM_CODE_BYTES
from .go_program import GoProgram
from .junk_and_decoy import read_junk_and_decoy
from .loader_code import LoaderCode
from .payload import DecodedPayload
from .payload_copy import EncodedData
from .payload_copy import PayloadCopy
from .payload_copy import find_plain_pe_files
from .pe_file import PeFile

FAMILY = "GoFlateLoader"


def build_config(version: str, sections: dict, warnings: list, payload: Optional[DecodedPayload] = None) -> dict:
    """The common frame. `sections` goes to the field `other`, without its empty entries."""
    config = {"family": FAMILY, "version": version, "category": ["loader"]}
    config["other"] = {name: section for name, section in sections.items() if section}
    if warnings:
        config["warnings"] = [{"message": message} for message in warnings]
    if payload:
        config["encryption"] = [describe_encryption(payload)]
    return config


def describe_decoded_loader(
    file: PeFile, copies: list[PayloadCopy], encoded: EncodedData, payload: DecodedPayload, warnings: list
) -> dict:
    """The field `other` of a loader whose payload is decoded."""
    return {
        **describe_file(file, warnings),
        "payload": describe_payload(file, encoded, payload),
        **payload.details,
        "plain_pe_files": find_plain_pe_files(file, copies),
        **describe_code(GoProgram(file, encoded.address), encoded.address, warnings),
    }


def describe_file(file: PeFile, warnings: list) -> dict:
    return {"go_build": read_go_build(file.data, warnings), "certificate": read_certificate(file, warnings)}


def describe_payload(file: PeFile, encoded: EncodedData, payload: DecodedPayload) -> dict:
    section = {
        "file_offset": file.offset(encoded.data_address),
        "length": len(encoded.data),
        "encoded_sha256": hashlib.sha256(encoded.data).hexdigest(),
        "sha256": hashlib.sha256(payload.data).hexdigest(),
        **payload.pe,
    }
    if payload.padding_matches_key is not None:
        section["padding_matches_key"] = payload.padding_matches_key
    return section


def describe_encryption(payload: DecodedPayload) -> dict:
    """The key is there only when it is known exactly."""
    encryption = {"algorithm": payload.algorithm, "usage": "binary"}
    if payload.constants:
        encryption["constants"] = [str(number) for number in payload.constants]
    if payload.key is not None:
        encryption["key"] = f"{payload.key:x}"
    return encryption


def describe_code(program: GoProgram, copy_address: int, warnings: list) -> dict:
    """Markers of the build, junk and decoy, or the reason why they cannot be read."""
    code = LoaderCode(program, copy_address)
    if program.too_large:
        reason = f"more than {MAX_PROGRAM_CODE_BYTES} bytes of code"
    elif not program.own:
        reason = "no function table in the format of Go 1.18 and later"
    elif not program.table_matches_code():
        reason = "the function table does not match the code"
    elif not code.handover_address:
        reason = "the call that enters the payload was not found"
    else:
        if not program.has_names:
            warnings.append("decoy: the functions of this file have no names, so a string can be missing")
        return {"markers": code.read_markers(), **read_junk_and_decoy(code, warnings)}
    warnings.append(f"variant, junk, decoy: {reason}")
    return {}
