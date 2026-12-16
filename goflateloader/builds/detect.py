"""Which build is it? The decoder that gives a valid PE file tells the group, then the markers tell the build.

Each decoder is a file with the same names: BUILDS that use it, ALGORITHM and CONSTANTS for the result, `read_key` from
the code after the copy, `decode_bytes` with its formula, and `describe_key` for the result. V2f and V2g write the payload
as digits, in one or more strings: their files have BUILDS and `read_payload`, which does all of it.
"""

from types import ModuleType
from typing import Optional

from ..shared.digits import ALGORITHM as DIGIT_ALGORITHM
from ..shared.loader_code import HIDDEN_NAMES
from ..shared.payload import DecodedPayload
from ..shared.payload import describe_pe
from ..shared.payload_copy import EncodedData
from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import with_other_lengths
from ..shared.pe_file import PeFile
from . import v0
from . import v1_v2a_v2b
from . import v2c
from . import v2d
from . import v2e
from . import v2f
from . import v2g

DECODERS = (v2e, v2d, v2c, v1_v2a_v2b, v0)  # V0 is last: it reads more of the file than the others
DIGIT_READERS = (v2f, v2g)

# What the code around the decoder looks like. A build is named only if all five markers agree. Where a build has files
# with different values, they are all in the table.
#   handover           the call that enters the payload, with its constant arguments
#   extra_steps        which of the four Windows functions of the optional mapping steps are used: "all", "none", names,
#                      or "not visible" when the code hides the names of the functions that it uses
#   cookie_fallback    the code holds 0xDEADBEEFCAFEBABE, a spare value for the security cookie of the payload
#   exception_handler  the loader installs a vectored exception handler
#   endless_wait       after the payload has returned, the loader calls a Windows function with an infinite delay
MARKER_NAMES = ("handover", "extra_steps", "cookie_fallback", "exception_handler", "endless_wait")
NO_STEPS = ("none", HIDDEN_NAMES)  # one V0 file hides its names
# RtlAddFunctionTable is absent when the payload has no exception table. This loader knows it when it is built
NEEDED_STEPS = ("all", "ActivateActCtx,CreateActCtxW,NtQueryInformationThread")
MARKERS = {
    v0.NAME: ("Syscall(1,2,3,4)", NO_STEPS,    False,           False,             False),
    "V1":  ("Syscall(1,2,3,4)",  "none",      False,           False,             False),
    "V2a": ("SyscallN()",        "all",       True,            False,             False),
    "V2b": ("SyscallN()",        "all",       True,            True,              True),
    "V2c": ("SyscallN()",        "all",       False,           False,             False),
    "V2d": ("SyscallN()",        "all",       False,           False,             False),
    "V2e": ("SyscallN()",        "all",       False,           False,             False),
    "V2f": ("SyscallN()",        HIDDEN_NAMES, True,           False,             False),
    "V2g": ("SyscallN()",        NEEDED_STEPS, False,          False,             False),
}  # fmt: skip


def decode_known_build(
    file: PeFile, copies: list[PayloadCopy]
) -> tuple[tuple, Optional[EncodedData], Optional[DecodedPayload]]:
    """Try each decoder on each copy, then the digits: (builds that use it, encoded data, payload), or nothing."""
    for copy in copies:
        for decoder in DECODERS:
            found = decode_with_best_length(decoder, copy)
            if found:
                return decoder.BUILDS, *found
    for reader in DIGIT_READERS:
        found = reader.read_payload(file, copies)
        if found:
            return reader.BUILDS, *found
    return (), None, None


def decode_with_best_length(decoder: ModuleType, copy: PayloadCopy) -> Optional[tuple[PayloadCopy, DecodedPayload]]:
    """The copy with the length read first, unless it gives no valid PE file or letters that do not fit the key.

    The other lengths are then tried, and the first with a valid PE file and letters that fit wins. Without such a
    length, the first valid PE file is kept, so that a file whose letters never fit the key gives what it gave before.
    """
    payload = decode(decoder, copy)
    if payload and payload.padding_matches_key is not False:
        return copy, payload
    first_valid = (copy, payload) if payload else None
    for other in with_other_lengths(copy):
        payload = decode(decoder, other)
        if payload and payload.padding_matches_key is not False:
            return other, payload
        if payload and not first_valid:
            first_valid = (other, payload)
    return first_valid


def decode(decoder: ModuleType, copy: PayloadCopy) -> Optional[DecodedPayload]:
    """The payload, if the code holds a key for this decoder and the result is a valid PE file."""
    key = decoder.read_key(copy)
    if key is None:
        return None
    data = decoder.decode_bytes(copy.data, key)
    pe = describe_pe(data)
    if not pe:
        return None
    key_facts = decoder.describe_key(key, pe["trailing_letters"])
    return DecodedPayload(data, pe, decoder.ALGORITHM, decoder.CONSTANTS, **key_facts)


def name_build(builds: tuple, markers: dict, payload: DecodedPayload, warnings: list) -> str:
    """The build among those that use the decoder, or "unknown" when the markers are missing or are not its own.

    The digit builds also need letters that fit the key: the two are known from 67 files, which all agree.
    """
    if payload.algorithm == DIGIT_ALGORITHM and not payload.padding_matches_key:
        warnings.append("variant: low confidence, the letters after the payload do not fit the key")
        return "unknown"
    if not markers:
        return "unknown"  # the reason is already in the warnings
    observed = tuple(markers[name] for name in MARKER_NAMES)
    for build in builds:
        if all(agrees(value, expected) for value, expected in zip(observed, MARKERS[build])):
            return build
    warnings.append(f"variant: the decoder of {', '.join(builds)}, with markers that no known build has together")
    return "unknown"


def agrees(value: "str | bool", expected: "str | bool | tuple") -> bool:
    return value in expected if isinstance(expected, tuple) else value == expected
