"""When no known build matches: two attempts.

1. Read the steps of the decoder from its loops (x64). It works for a new order or new numbers of known kinds of steps.
2. Say where a person should look, if the code that maps the payload shows that the file is this loader.

The proof is the same as for the known builds: the payload must be a valid PE file.
"""

from typing import Optional

from ..shared.go_program import Function
from ..shared.go_program import GoProgram
from ..shared.output import build_config
from ..shared.output import describe_code
from ..shared.output import describe_decoded_loader
from ..shared.output import describe_file
from ..shared.payload import DecodedPayload
from ..shared.payload import describe_pe
from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import find_plain_pe_files
from ..shared.pe_file import GO_MARKER
from ..shared.pe_file import PeFile
from .byte_pass import BytePass
from .decoder_reader import DecoderReading
from .decoder_reader import read_decoder
from .mapping_code import find_decode_function
from .mapping_code import maps_a_pe_file
from .mapping_code import tests_for_mz

DECODER_NOT_READ = "decoder not read"  # in place of the build
MAX_LOOPS_FOLLOWED = 100  # in the whole file; each takes about 0.03 s
MAX_WORK_BYTES = 256 * 1024 * 1024  # length of the payload times cost of its steps, in the whole file


def read_unknown_loader(
    file: PeFile, copies: list[PayloadCopy], warnings: list
) -> tuple[Optional[dict], Optional[bytes]]:
    """A config of version "unknown" with its payload, or "decoder not read" without one, or None for another program."""
    if GO_MARKER not in file.data or not (copies or tests_for_mz(file)):
        return None, None
    readings = read_decoders(file, copies)
    for reading in readings:
        payload = apply_steps(reading)
        if payload:
            warnings.append("decoder: not a known one, its steps were read from the code")
            sections = describe_decoded_loader(file, copies, reading.copy, payload, warnings)
            return build_config("unknown", sections, warnings, payload), payload.data
    program = GoProgram(file)
    if not maps_a_pe_file(program):
        return None, None
    return describe_unread_loader(file, program, find_decoder(program), copies, readings, warnings), None


def find_decoder(program: GoProgram) -> Optional[Function]:
    """On x86, results are returned on the stack, which is not followed: the function of the copy is named instead."""
    return find_decode_function(program) if program.file.word == 8 else None


def read_decoders(file: PeFile, copies: list[PayloadCopy]) -> list[DecoderReading]:
    """The steps after each copy, within the limits of the whole file. On x86, only the copies, the largest first."""
    if file.word != 8:
        largest_first = sorted(copies, key=lambda copy: len(copy.data), reverse=True)
        return [DecoderReading(copy, unread={"reason": "the loops of x86 code are not read"}) for copy in largest_first]
    readings = []
    followed = work_bytes = 0
    for copy in copies:
        reading = read_decoder(file, copy, MAX_LOOPS_FOLLOWED - followed)
        readings.append(reading)
        followed += reading.followed
        work_bytes += len(copy.data) * sum(step.cost for step in reading.steps)
        if work_bytes > MAX_WORK_BYTES:
            reading.too_long = True
            reading.unread = {"reason": "more work than the limit"}
            break
    return readings


def apply_steps(reading: DecoderReading) -> Optional[DecodedPayload]:
    """The payload, if the steps were read and give a valid PE file."""
    data = reading.decode()
    pe = describe_pe(data) if data else None
    if not pe:
        return None
    only_byte_passes = all(isinstance(step, BytePass) for step in reading.steps)
    count = {5: "five", 6: "six"}.get(len(reading.steps), "several")
    algorithm = f"{count} byte passes" if only_byte_passes else "several kinds of steps"
    return DecodedPayload(data, pe, algorithm, constants=[], details={"steps": reading.describe_steps()})


def describe_unread_loader(
    file: PeFile,
    program: GoProgram,
    decoder: Optional[Function],
    copies: list[PayloadCopy],
    readings: list[DecoderReading],
    warnings: list,
) -> dict:
    """The loader without its payload. The version and the status say it, so it cannot pass for a decoded build."""
    plain = find_plain_pe_files(file, copies)
    plain_offsets = {entry["file_offset"] for entry in plain}
    encoded = [r for r in readings if file.offset(r.copy.data_address) not in plain_offsets]
    if decoder:  # up to V2b, the copy is in the caller of the decoder
        encoded = [r for r in encoded if decoder.start <= r.copy.address < decoder.end] or encoded
    reading = next((r for r in encoded if r.unread), encoded[0] if encoded else None)
    sections = {
        "status": "loader recognised by its mapping code, decoder not read, no payload extracted",
        **describe_file(file, warnings),
        "decoder": describe_location(file, program, decoder, reading),
        "plain_pe_files": plain,
    }
    warnings.append(f"payload: {DECODER_NOT_READ}, {reason_not_read(sections['decoder'])}")
    sections.update(describe_code(program, reading.copy.address if reading else 0, warnings))
    return build_config(DECODER_NOT_READ, sections, warnings)


def describe_location(
    file: PeFile, program: GoProgram, decoder: Optional[Function], reading: Optional[DecoderReading]
) -> dict:
    """Where to look: the function, its encoded data, the steps that were read and the first that was not."""
    location: dict = {}
    function = decoder or (program.function_at(reading.copy.address) if reading else None)
    if function:
        location["found_by"] = "argument of the PE parser" if decoder else "large copy"
        location["function"] = function.name
        location["address"] = f"{function.start:x}"
    if reading:
        location["file_offset"] = file.offset(reading.copy.data_address)
        location["length"] = len(reading.copy.data)
        location["steps_read"] = reading.describe_steps()
        if reading.unread:
            location["unread_step"] = reading.unread
    return location


def reason_not_read(location: dict) -> str:
    unread = location.get("unread_step")
    if unread:
        return f"step at {unread['address']}, {unread['reason']}" if "address" in unread else unread["reason"]
    if "steps_read" in location:
        return "the steps read give no valid PE" if location["steps_read"] else "no step found after the copy"
    return "no large copy in the function that decodes" if location else "the decoder was not found"
