#!/usr/bin/env python3
"""
innosetup_detect.py -- tells innosetup_unpacker.py
which Inno Setup generation a sample was built with, so they can dispatch to
the right backend: `innoextract` for anything it understands (Inno Setup
1.2.10 through the newest release it supports), or this project's own
from-scratch parser (innosetup7_format.py) for the newer bootstrap-struct
layout innoextract has no model of yet.

Detection reads the `TSetupLdrOffsetTable` bootstrap resource (RCDATA,
resource ID 11111 -- `SetupLdrOffsetTableResID` in Inno Setup's own
`Shared.Struct.pas`) directly via pefile and checks its `Version` field
(`SetupLdrOffsetTableVersion` in that same source): `1` is every version
innoextract already supports, `2` is the newer layout `innosetup7_format.py`
implements. If the resource is missing entirely (very old, pre-5.1.5
installers store this at a fixed file offset instead of a resource, or the
file isn't an Inno Setup installer at all), this reports "legacy" and lets
`innoextract` make the final call -- it already knows how to fall back to
that older fixed-offset scheme itself.
"""

import struct
from pathlib import Path
from typing import Optional

try:
    import pefile
except ImportError:
    pefile = None

SETUPLDR_OFFSET_TABLE_RESOURCE_ID = 11111  # = 0x2b67, RT_RCDATA
SETUPLDR_OFFSET_TABLE_MAGIC = bytes([
    ord('r'), ord('D'), ord('l'), ord('P'), ord('t'), ord('S'),
    0xCD, 0xE6, 0xD7, ord('{'), 0x0B, ord('*'),
])

LEGACY = "legacy"   # hand off to innoextract
NATIVE_7X = "7x"     # hand off to innosetup7_format.py


class DetectError(RuntimeError):
    pass


def find_offset_table_resource(sample_path: Path) -> Optional[bytes]:
    """Return the raw bytes of the RT_RCDATA/11111 resource if present, else
    None (not an error -- see module docstring)."""
    if pefile is None:
        raise DetectError("pefile is required (pip install pefile) to detect the Inno Setup generation")
    try:
        pe = pefile.PE(str(sample_path), fast_load=True)
    except pefile.PEFormatError as e:
        raise DetectError(f"not a PE file: {e}")
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return None
    RT_RCDATA = 10
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if entry.name or entry.struct.Id != RT_RCDATA:
            continue
        for name_entry in entry.directory.entries:
            name_id = name_entry.struct.Id if name_entry.name is None else str(name_entry.name)
            if name_id != SETUPLDR_OFFSET_TABLE_RESOURCE_ID:
                continue
            for lang_entry in name_entry.directory.entries:
                rva = lang_entry.data.struct.OffsetToData
                size = lang_entry.data.struct.Size
                return pe.get_data(rva, size)
    return None


def detect_generation(sample_path: Path) -> str:
    """Returns LEGACY or NATIVE_7X. Never raises for "couldn't find the
    resource" -- that's a legitimate legacy/pre-5.1.5 case, not an error;
    only raises DetectError for a genuinely unreadable file."""
    raw = find_offset_table_resource(sample_path)
    if raw is None or len(raw) < 16:
        return LEGACY
    if raw[0:12] != SETUPLDR_OFFSET_TABLE_MAGIC:
        return LEGACY
    version = struct.unpack_from("<I", raw, 12)[0]
    return NATIVE_7X if version >= 2 else LEGACY
