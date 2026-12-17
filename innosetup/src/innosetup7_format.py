#!/usr/bin/env python3
"""
innosetup7_format.py -- from-scratch reader/extractor for the Inno Setup
7.x installer format (the newer bootstrap-struct layout `innoextract` has
no model of at all -- see innosetup_detect.py). Used by
innosetup_unpacker.py as the backend for any sample innosetup_detect
classifies as NATIVE_7X.

This module does the *structural* work only: parsing the bootstrap offset
table, the encryption header, the compressed header block (entry lists,
including file entries and file-location/chunk records), and decompressing
+ (given an already-known key) decrypting actual file data. It never
guesses a password.

Every structural offset/field layout was derived directly from Inno
Setup's own current open-source definitions (jrsoftware/issrc:
`Shared.Struct.pas` for every TSetup*Entry record layout,
`Shared.SetupEntFunc.pas` for the exact string/fixed-field serialization
convention (`SECompressedBlockRead`), `Setup.MainFunc.pas` for the exact
entry-list read order, and `Setup.FileExtractor.pas` for the setup-1.bin
chunk format) -- not reverse-engineered from byte patterns.

Does not execute, inject, or run any code from the sample or its extracted
contents -- pure read-only parsing and decompression.
"""

import bz2
import hashlib
import struct
import zlib
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from typing import List, Optional, Tuple

try:
    import lzma
except ImportError:
    lzma = None

import innosetup_detect as detect
import innosetup7_crypto as crypto

POINTER_SIZE = 4  # every sample seen so far is a 32-bit (Win32) build


class FormatError(RuntimeError):
    pass


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Bootstrap offset table (RCDATA 11111) + encryption header + first block
# ---------------------------------------------------------------------------

# TSetupEncryptionHeader (Shared.Struct.pas): EncryptionUse(1) + KDFSalt(16)
# + KDFIterations(4) + BaseNonce(24: Int64 + Int32 + 3*Int32) + PasswordTest(4)
ENCRYPTION_HEADER_SIZE = 1 + 16 + 4 + 24 + 4
ENCRYPTION_USE_NAMES = {0: "euNone", 1: "euFiles", 2: "euFull"}


@dataclass
class LoaderOffsets:
    total_size: int
    offset_exe: int
    uncompressed_size_exe: int
    crc_exe: int
    offset0: int  # setup-0.bin (headers)
    offset1: int  # setup-1.bin (file data)


@dataclass
class EncryptionHeader:
    encryption_use: int
    kdf_salt: bytes
    kdf_iterations: int
    base_nonce: bytes
    password_test: int

    @property
    def encryption_use_name(self) -> str:
        return ENCRYPTION_USE_NAMES.get(self.encryption_use, f"unknown({self.encryption_use})")


def parse_loader_offsets(raw: bytes) -> LoaderOffsets:
    """Parse a revision-2 TSetupLdrOffsetTable. Caller (innosetup_detect)
    is expected to have already confirmed this is revision 2 -- this
    function still re-validates the magic/CRC itself rather than trusting
    the caller blindly."""
    if len(raw) != 64:
        raise FormatError(f"expected a 64-byte loader-offsets resource, got {len(raw)} bytes")
    if raw[0:12] != detect.SETUPLDR_OFFSET_TABLE_MAGIC:
        raise FormatError(f"unexpected loader-offsets magic: {raw[0:12].hex()}")
    version = struct.unpack_from("<I", raw, 12)[0]
    if version != 2:
        raise FormatError(f"loader-offsets table revision {version} is not the revision-2 layout this module implements")
    total_size = struct.unpack_from("<q", raw, 16)[0]
    offset_exe = struct.unpack_from("<q", raw, 24)[0]
    uncompressed_size_exe = struct.unpack_from("<I", raw, 32)[0]
    crc_exe = struct.unpack_from("<I", raw, 36)[0]
    offset0 = struct.unpack_from("<q", raw, 40)[0]
    offset1 = struct.unpack_from("<q", raw, 48)[0]
    table_crc = struct.unpack_from("<I", raw, 60)[0]
    computed_crc = crc32(raw[0:60])
    if computed_crc != table_crc:
        raise FormatError(f"loader-offsets table CRC32 mismatch: computed {computed_crc:#010x} != stored {table_crc:#010x}")
    return LoaderOffsets(total_size, offset_exe, uncompressed_size_exe, crc_exe, offset0, offset1)


def get_loader_offsets(sample_path: Path) -> LoaderOffsets:
    raw = detect.find_offset_table_resource(sample_path)
    if raw is None:
        raise FormatError("no loader-offsets resource found -- this sample is not a NATIVE_7X-generation Inno Setup installer")
    return parse_loader_offsets(raw)


def read_setup_id(f) -> bytes:
    raw = f.read(64)  # TSetupID = array[0..63] of AnsiChar
    if len(raw) != 64:
        raise FormatError("could not read the 64-byte SetupID at Offset0")
    return raw.rstrip(b"\x00")


def read_encryption_header(f) -> EncryptionHeader:
    """Read+CRC-validate the TSetupEncryptionHeader record Inno Setup 7.x
    writes directly after the SetupID string -- present unconditionally,
    not only on password-protected builds."""
    crc_bytes = f.read(4)
    hdr_bytes = f.read(ENCRYPTION_HEADER_SIZE)
    if len(crc_bytes) != 4 or len(hdr_bytes) != ENCRYPTION_HEADER_SIZE:
        raise FormatError("could not read TSetupEncryptionHeader (truncated file?)")
    stored_crc = struct.unpack("<I", crc_bytes)[0]
    computed_crc = crc32(hdr_bytes)
    if computed_crc != stored_crc:
        raise FormatError(f"TSetupEncryptionHeader CRC32 mismatch: computed {computed_crc:#010x} != stored {stored_crc:#010x}")
    encryption_use = hdr_bytes[0]
    kdf_salt = hdr_bytes[1:17]
    kdf_iterations = struct.unpack_from("<i", hdr_bytes, 17)[0]
    base_nonce = hdr_bytes[21:45]
    password_test = struct.unpack_from("<i", hdr_bytes, 45)[0]
    return EncryptionHeader(encryption_use, kdf_salt, kdf_iterations, base_nonce, password_test)


def read_compressed_block(f) -> bytes:
    """Read one TCompressedBlockReader-framed block (Compression.Base.pas):
    a 13-byte CRC-checked header (StoredSize is Int64 as of Inno Setup
    7.x), then StoredSize bytes of 4096-byte CRC32'd chunks (the chunk CRCs
    count towards StoredSize themselves), decompressed per the
    `compressed` flag (LZMA1, or stored/uncompressed)."""
    hdr = f.read(13)
    if len(hdr) != 13:
        raise FormatError("could not read compressed-block header (truncated file?)")
    stored_crc, stored_size, compressed = struct.unpack("<IQB", hdr)
    computed_crc = crc32(hdr[4:13])
    if computed_crc != stored_crc:
        raise FormatError(f"compressed-block header CRC32 mismatch: computed {computed_crc:#010x} != stored {stored_crc:#010x}")

    remaining = stored_size
    raw_payload = bytearray()
    while remaining > 0:
        if remaining < 5:
            raise FormatError("compressed block ended mid-chunk (truncated file?)")
        chunk_crc_bytes = f.read(4)
        if len(chunk_crc_bytes) != 4:
            raise FormatError("compressed block ended mid-chunk (truncated file?)")
        chunk_crc = struct.unpack("<I", chunk_crc_bytes)[0]
        remaining -= 4
        take = min(4096, remaining)
        chunk_data = f.read(take)
        if len(chunk_data) != take:
            raise FormatError("compressed block ended mid-chunk (truncated file?)")
        if crc32(chunk_data) != chunk_crc:
            raise FormatError("compressed-block chunk CRC32 mismatch -- data is corrupt or the format has changed again")
        raw_payload += chunk_data
        remaining -= take

    if not compressed:
        return bytes(raw_payload)
    if lzma is None:
        raise FormatError("Python's lzma module is required to decompress this block")
    if len(raw_payload) < 5:
        raise FormatError("compressed block too short to contain an LZMA1 header")
    props = raw_payload[0]
    if props > 9 * 5 * 5:
        raise FormatError(f"invalid LZMA1 properties byte: {props}")
    pb, rem = divmod(props, 9 * 5)
    lp, lc = divmod(rem, 9)
    dict_size = struct.unpack_from("<I", raw_payload, 1)[0]
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": pb}]
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters).decompress(bytes(raw_payload[5:]))


@dataclass
class HeaderBlockResult:
    plaintext: bytes
    header_strings: List[str] = dc_field(default_factory=list)
    ascii_strings: List[str] = dc_field(default_factory=list)
    utf16_strings: List[str] = dc_field(default_factory=list)


def walk_header_strings(plaintext: bytes, max_strings: int = 100) -> List[str]:
    """Walk TSetupHeader's leading length-prefixed UTF-16LE string table
    from the very start of the decompressed header block. Stops at the
    first entry that doesn't look plausible -- see parse_full_header() for
    the structured walk that continues correctly past this point."""
    strings = []
    pos = 0
    n = len(plaintext)
    while pos + 4 <= n and len(strings) < max_strings:
        length = struct.unpack_from("<i", plaintext, pos)[0]
        if length < 0 or length > 8192 or pos + 4 + length > n:
            break
        raw = plaintext[pos + 4:pos + 4 + length]
        pos += 4 + length
        if length == 0:
            strings.append("")
            continue
        if length % 2 != 0:
            break
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            break
        if not all(c.isprintable() or c in "\r\n\t" for c in text):
            break
        strings.append(text)
    return strings


def scan_all_strings(plaintext: bytes, min_length: int = 5) -> Tuple[List[str], List[str]]:
    """Decoding-agnostic printable-string scan over the entire decompressed
    buffer -- surfaces the compiled [Code] Pascal Script's own embedded
    string constants (anti-sandbox DLL/process names, dropped file paths,
    URLs, ...). Returns (ascii_strings, utf16le_strings), deduplicated,
    order preserved."""
    import re
    ascii_pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    utf16_pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)

    ascii_seen, ascii_set = [], set()
    for m in ascii_pattern.finditer(plaintext):
        text = m.group().decode("ascii")
        if text not in ascii_set:
            ascii_set.add(text)
            ascii_seen.append(text)

    utf16_seen, utf16_set = [], set()
    for m in utf16_pattern.finditer(plaintext):
        text = m.group().decode("utf-16-le")
        if text not in utf16_set:
            utf16_set.add(text)
            utf16_seen.append(text)

    return ascii_seen, utf16_seen


def read_first_header_block(sample_path: Path, offsets: LoaderOffsets) -> Tuple[EncryptionHeader, HeaderBlockResult]:
    """Seeks to Offset0, reads the version-ID string, the encryption
    header, and decompresses the first compressed block (TSetupHeader +
    every entry list up through wizard images). Raises FormatError if
    EncryptionUse=euFull -- that encrypts the header block itself, which
    this module does not implement decrypting (nothing downstream would be
    readable without the password anyway)."""
    with open(sample_path, "rb") as f:
        f.seek(offsets.offset0)
        setup_id = read_setup_id(f)
        if b"Inno Setup" not in setup_id:
            raise FormatError(f"Offset0 does not point at a recognizable SetupID string: {setup_id!r}")
        enc_header = read_encryption_header(f)
        if enc_header.encryption_use == 2:  # euFull
            raise FormatError(
                "EncryptionUse=euFull -- the header block itself is encrypted and requires "
                "the installer password to read anything at all, including the file list"
            )
        plaintext = read_compressed_block(f)
    header_strings = walk_header_strings(plaintext)
    ascii_strings, utf16_strings = scan_all_strings(plaintext)
    return enc_header, HeaderBlockResult(plaintext, header_strings, ascii_strings, utf16_strings)


def read_second_header_block(sample_path: Path, offsets: LoaderOffsets) -> bytes:
    """The file-location entries live in a second compressed block,
    directly following the first (see Setup.MainFunc.pas) -- re-reads
    (and discards) the first block to reach the same file position rather
    than tracking it across calls, since callers only need this once."""
    with open(sample_path, "rb") as f:
        f.seek(offsets.offset0 + 64 + 4 + ENCRYPTION_HEADER_SIZE)
        read_compressed_block(f)  # discard: the already-decompressed first block
        return read_compressed_block(f)


# ---------------------------------------------------------------------------
# Entry-list parsing: mirrors Shared.SetupEntFunc.pas's SECompressedBlockRead
# ---------------------------------------------------------------------------

class Cursor:
    """A forward-only cursor over an in-memory buffer, raising FormatError
    (not IndexError) on overrun."""

    def __init__(self, buf: bytes):
        self.buf = buf
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.buf):
            raise FormatError(f"unexpected end of decompressed header data at offset {self.pos} (wanted {n} more bytes)")
        chunk = self.buf[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def read_unicode_string(self) -> str:
        length = struct.unpack("<i", self.take(4))[0]
        if length < 0 or length % 2 != 0:
            raise FormatError(f"implausible unicode-string length {length} at offset {self.pos - 4}")
        return self.take(length).decode("utf-16-le")

    def read_ansi_string(self) -> bytes:
        length = struct.unpack("<i", self.take(4))[0]
        if length < 0:
            raise FormatError(f"implausible ansi-string length {length} at offset {self.pos - 4}")
        return self.take(length)


def read_entry_record(cur: Cursor, num_strings: int, num_ansi: int, flat_size: int) -> Tuple[List[str], List[bytes], bytes]:
    strings = [cur.read_unicode_string() for _ in range(num_strings)]
    ansi_strings = [cur.read_ansi_string() for _ in range(num_ansi)]
    flat = cur.take(flat_size)
    return strings, ansi_strings, flat


# (num_strings, num_ansi_strings, flat_blob_size_bytes) per entry type --
# hand-derived from Shared.Struct.pas's packed-record field lists
# (byte-tight, no padding); see this module's docstring.
ENTRY_LAYOUTS = {
    "Language":        (4, 4, 19),
    "CustomMessage":   (2, 0, 4),
    "Permission":      (0, 1, 0),
    "Type":            (4, 0, 30),
    "Component":       (5, 0, 39),
    "Task":            (6, 0, 23),
    "Dir":             (7, 0, 27),
    "ISSigKey":        (3, 0, 0),
    "File":            (15, 1, 81),
    "Icon":            (13, 0, 48),
    "Ini":             (10, 0, 21),
    "Registry":        (9, 0, 30),
    "Delete":          (7, 0, 21),   # used for both InstallDelete and UninstallDelete
    "Run":             (14, 0, 28),  # used for both Run and UninstallRun
}

# TSetupFileEntry's flat blob: Hash(32) Typ(1) MinVersion(10) OnlyBelowVersion(10)
# LocationEntry(4) Attribs(4) ExternalSize(8) PermissionsEntry(2) Bitness(1) Options(8) FileType(1)
FILE_ENTRY_LOCATION_OFFSET = 32 + 1 + 10 + 10  # = 53
FILE_ENTRY_FILETYPE_OFFSET = FILE_ENTRY_LOCATION_OFFSET + 4 + 4 + 8 + 2 + 1 + 8  # = 80

# TSetupHeader's flat blob (after 39 unicode + 4 ansi strings) -- see this
# module's docstring for the field-by-field derivation.
HEADER_NUM_FIELDS = [
    "NumLanguageEntries", "NumCustomMessageEntries", "NumPermissionEntries",
    "NumTypeEntries", "NumComponentEntries", "NumTaskEntries", "NumDirEntries",
    "NumISSigKeyEntries", "NumFileEntries", "NumFileLocationEntries",
    "NumIconEntries", "NumIniEntries", "NumRegistryEntries",
    "NumInstallDeleteEntries", "NumUninstallDeleteEntries",
    "NumRunEntries", "NumUninstallRunEntries",
]
HEADER_FLAT_SIZE = 166
HEADER_COMPRESS_METHOD_OFFSET = 147
HEADER_OPTIONS_OFFSET = 158
HEADER_OPTIONS_SIZE = 8
COMPRESS_METHOD_NAMES = ["Stored", "Zip", "Bzip", "LZMA1", "LZMA2"]
SH_PASSWORD_BIT = 6  # TSetupHeaderOption ordinal 6 = shPassword


@dataclass
class SetupHeaderInfo:
    counts: dict
    compress_method: str
    has_password_flag: bool


@dataclass
class FileEntry:
    source_filename: str
    dest_name: str
    location_entry: int
    file_type: int  # 0 = ftUserFile, 1 = ftUninstExe


@dataclass
class FileLocationEntry:
    """One TSetupFileLocationEntry (Shared.Struct.pas, 89 bytes packed):
    FirstSlice/LastSlice(4+4) StartOffset(8) ChunkSuboffset(8) OriginalSize(8)
    ChunkCompressedSize(8) SHA256Sum(32) TimeStamp(8) FileVersionMS/LS(4+4)
    Flags(1). Flags is a Pascal `set of (floVersionInfoValid,
    floTimeStampInUTC, floCallInstructionOptimized, floChunkEncrypted,
    floChunkCompressed)` -- bit i == i-th member in that order."""
    first_slice: int
    last_slice: int
    start_offset: int
    chunk_suboffset: int
    original_size: int
    chunk_compressed_size: int
    flags: int
    sha256: bytes = b""  # SHA256Sum: digest of the FINAL (decompressed, un-transformed) file

    @property
    def chunk_compressed(self) -> bool:
        return bool(self.flags & (1 << 4))  # floChunkCompressed

    @property
    def chunk_encrypted(self) -> bool:
        return bool(self.flags & (1 << 3))  # floChunkEncrypted

    @property
    def call_instruction_optimized(self) -> bool:
        """floCallInstructionOptimized: the compiler ran TransformCallInstructions
        (E8/E9 relative -> absolute) over the file before compressing it, so the
        extractor must run the inverse -- see untransform_call_instructions().
        Ignoring this bit yields a PE that still parses but whose every
        CALL/JMP operand (and any compressed stream inside it) is wrong."""
        return bool(self.flags & (1 << 2))


def parse_setup_header_fixed(cur: Cursor) -> SetupHeaderInfo:
    flat = cur.take(HEADER_FLAT_SIZE)
    counts = {name: struct.unpack_from("<i", flat, i * 4)[0] for i, name in enumerate(HEADER_NUM_FIELDS)}
    compress_method_id = flat[HEADER_COMPRESS_METHOD_OFFSET]
    if compress_method_id >= len(COMPRESS_METHOD_NAMES):
        raise FormatError(f"implausible CompressMethod enum value {compress_method_id} -- header field layout is likely wrong")
    compress_method = COMPRESS_METHOD_NAMES[compress_method_id]
    options_bytes = flat[HEADER_OPTIONS_OFFSET:HEADER_OPTIONS_OFFSET + HEADER_OPTIONS_SIZE]
    has_password = bool(options_bytes[SH_PASSWORD_BIT // 8] & (1 << (SH_PASSWORD_BIT % 8)))
    for name, count in counts.items():
        if count < 0 or count > 1_000_000:
            raise FormatError(f"implausible entry count {name}={count} -- header field layout is likely wrong")
    return SetupHeaderInfo(counts=counts, compress_method=compress_method, has_password_flag=has_password)


def skip_entries(cur: Cursor, entry_type: str, count: int) -> None:
    num_strings, num_ansi, flat_size = ENTRY_LAYOUTS[entry_type]
    for _ in range(count):
        read_entry_record(cur, num_strings, num_ansi, flat_size)


def read_file_entries(cur: Cursor, count: int) -> List[FileEntry]:
    num_strings, num_ansi, flat_size = ENTRY_LAYOUTS["File"]
    entries = []
    for _ in range(count):
        strings, _ansi, flat = read_entry_record(cur, num_strings, num_ansi, flat_size)
        location_entry = struct.unpack_from("<i", flat, FILE_ENTRY_LOCATION_OFFSET)[0]
        file_type = flat[FILE_ENTRY_FILETYPE_OFFSET]
        entries.append(FileEntry(source_filename=strings[0], dest_name=strings[1],
                                  location_entry=location_entry, file_type=file_type))
    return entries


def read_file_location_entries(cur: Cursor, count: int) -> List[FileLocationEntry]:
    entries = []
    for _ in range(count):
        raw = cur.take(89)
        first_slice, last_slice = struct.unpack_from("<ii", raw, 0)
        start_offset = struct.unpack_from("<q", raw, 8)[0]
        chunk_suboffset = struct.unpack_from("<q", raw, 16)[0]
        original_size = struct.unpack_from("<q", raw, 24)[0]
        chunk_compressed_size = struct.unpack_from("<q", raw, 32)[0]
        sha256 = bytes(raw[40:72])
        flags = raw[88]
        entries.append(FileLocationEntry(first_slice, last_slice, start_offset, chunk_suboffset,
                                          original_size, chunk_compressed_size, flags, sha256))
    return entries


def parse_full_header(plaintext: bytes) -> Tuple[SetupHeaderInfo, List[FileEntry]]:
    """Walk the decompressed first header block through to the File
    entries, skipping every entry type not needed but still consuming it
    correctly to stay byte-aligned."""
    cur = Cursor(plaintext)
    for _ in range(39):
        cur.read_unicode_string()
    for _ in range(4):
        cur.read_ansi_string()  # LicenseText, InfoBeforeText, InfoAfterText, CompiledCodeText
    info = parse_setup_header_fixed(cur)

    for entry_type, count_key in [
        ("Language", "NumLanguageEntries"), ("CustomMessage", "NumCustomMessageEntries"),
        ("Permission", "NumPermissionEntries"), ("Type", "NumTypeEntries"),
        ("Component", "NumComponentEntries"), ("Task", "NumTaskEntries"),
        ("Dir", "NumDirEntries"), ("ISSigKey", "NumISSigKeyEntries"),
    ]:
        skip_entries(cur, entry_type, info.counts[count_key])
    file_entries = read_file_entries(cur, info.counts["NumFileEntries"])
    # Icon/Ini/Registry/Delete/Run entries follow but aren't needed by callers so far.
    return info, file_entries


# ---------------------------------------------------------------------------
# setup-1.bin (file data) reading -- Setup.FileExtractor.pas
# ---------------------------------------------------------------------------

ZLIB_ID_MAGIC = b"zlb\x1a"  # TCompID = 'zlb'#26, marks the start of a data chunk


def lzma1_decompress(data: bytes) -> bytes:
    if lzma is None:
        raise FormatError("Python's lzma module is required")
    if len(data) < 5:
        raise FormatError("LZMA1 chunk too short for its own header")
    props = data[0]
    if props > 9 * 5 * 5:
        raise FormatError(f"invalid LZMA1 properties byte: {props}")
    pb, rem = divmod(props, 9 * 5)
    lp, lc = divmod(rem, 9)
    dict_size = struct.unpack_from("<I", data, 1)[0]
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": pb}]
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters).decompress(data[5:])


def lzma2_decompress(data: bytes) -> bytes:
    if lzma is None:
        raise FormatError("Python's lzma module is required")
    if len(data) < 1:
        raise FormatError("LZMA2 chunk too short for its own header")
    prop = data[0]
    if prop > 40:
        raise FormatError(f"invalid LZMA2 properties byte: {prop}")
    dict_size = 0xFFFFFFFF if prop == 40 else ((2 | (prop & 1)) << (prop // 2 + 11))
    filters = [{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}]
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters).decompress(data[1:])


DECOMPRESSORS = {
    "Stored": lambda data: data,
    "Bzip": bz2.decompress,
    "LZMA1": lzma1_decompress,
    "LZMA2": lzma2_decompress,
}


TRANSFORM_BUFFER_SIZE = 65536
"""Buffer size TCompressionHandler (compiler) and TFileExtractor (setup)
both use around TransformCallInstructions. The transform is applied per
buffer, and an E8/E9 whose operand straddles a buffer boundary is left
alone, so the inverse MUST use the same buffer size to be exact."""


def transform_call_instructions(buf: bytearray, size: int, encode: bool, addr_offset: int) -> int:
    """Inno Setup `TransformCallInstructions` [Version 3]
    (Compression.Base.pas), one buffer, in place. Returns the number of
    sites touched.

    For every 0xE8 (CALL rel32) / 0xE9 (JMP rel32) whose operand high byte
    is 0x00 or 0xFF, the low 24 bits of the operand are converted between
    "relative to the next instruction" and "relative to the start of the
    file" (`Addr = (addr_offset + operand_index + 4) & 0xFFFFFF`), and the
    high byte is inverted when bit 23 of the relative value is set so that
    both forward and backward targets encode with a 0x00 high byte. The scan
    skips the 4 operand bytes after any E8/E9 whether or not it converted
    them, which is what keeps encode and decode symmetric."""
    touched = 0
    if size < 5:
        return 0
    size -= 4
    i = 0
    while i < size:
        if buf[i] == 0xE8 or buf[i] == 0xE9:
            i += 1
            if buf[i + 3] == 0x00 or buf[i + 3] == 0xFF:
                addr = (addr_offset + i + 4) & 0xFFFFFF
                rel = buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16)
                if not encode:
                    rel = (rel - addr) & 0xFFFFFF
                if rel & 0x800000:
                    buf[i + 3] = (~buf[i + 3]) & 0xFF
                if encode:
                    rel = (rel + addr) & 0xFFFFFF
                buf[i] = rel & 0xFF
                buf[i + 1] = (rel >> 8) & 0xFF
                buf[i + 2] = (rel >> 16) & 0xFF
                touched += 1
            i += 4
        else:
            i += 1
    return touched


def untransform_call_instructions(data: bytes) -> Tuple[bytes, int]:
    """Undo floCallInstructionOptimized over a whole extracted file, exactly
    as TFileExtractor.DecompressFile does it: consecutive 64 KB buffers,
    AddrOffset = running file offset. Returns (fixed_bytes, sites_touched)."""
    out = bytearray(data)
    touched = 0
    for off in range(0, len(out), TRANSFORM_BUFFER_SIZE):
        block = out[off:off + TRANSFORM_BUFFER_SIZE]
        touched += transform_call_instructions(block, len(block), False, off)
        out[off:off + len(block)] = block
    return bytes(out), touched


def extract_file(sample_path: Path, offset1: int, compress_method: str, loc: FileLocationEntry,
                  base_nonce: Optional[bytes] = None, crypt_key: Optional[bytes] = None,
                  verify_sha256: bool = True) -> bytes:
    """Read+decompress (and, if crypt_key is supplied, decrypt) one file's
    data, then undo the call-instruction transform if the location entry
    says the compiler applied one, and finally check the result against the
    SHA-256 Inno recorded for the file (computed by Inno over the final
    bytes, i.e. after its own un-transform). Raises FormatError if the chunk
    is encrypted and no key was given -- this module never guesses a key
    itself -- or, with verify_sha256, if the digest does not match: a
    mismatch means the bytes are NOT the file the installer carries and must
    not be handed on as if they were."""
    if loc.first_slice != 0 or loc.last_slice != 0:
        raise FormatError("multi-slice (disk-spanning) archives are not supported by this module")
    if loc.chunk_encrypted and crypt_key is None:
        raise FormatError("this file's data chunk is flagged encrypted and no key was supplied")

    with open(sample_path, "rb") as f:
        f.seek(offset1 + loc.start_offset)
        magic = f.read(4)
        if magic != ZLIB_ID_MAGIC:
            raise FormatError(f"expected chunk magic {ZLIB_ID_MAGIC!r} at this offset, got {magic!r} -- offsets are likely wrong")
        compressed = f.read(loc.chunk_compressed_size)
        if len(compressed) != loc.chunk_compressed_size:
            raise FormatError("truncated chunk data (file smaller than expected)")

    if loc.chunk_encrypted:
        nonce = crypto.build_chunk_nonce(base_nonce, loc.start_offset, loc.first_slice)
        compressed = crypto.xchacha20_crypt(crypt_key, nonce, compressed, counter=0)

    if not loc.chunk_compressed:
        data = compressed
    else:
        decomp_fn = DECOMPRESSORS.get(compress_method)
        if decomp_fn is None:
            raise FormatError(f"compression method {compress_method!r} is not implemented by this module")
        decompressed = decomp_fn(compressed)

        start = loc.chunk_suboffset
        end = start + loc.original_size
        if end > len(decompressed):
            raise FormatError(
                f"decompressed chunk is shorter ({len(decompressed)} bytes) than this file's own "
                f"sub-range requires ({start}:{end}) -- another file may share this chunk, or the codec/offsets are wrong"
            )
        data = decompressed[start:end]

    if loc.call_instruction_optimized:
        data, _ = untransform_call_instructions(data)

    if verify_sha256 and any(loc.sha256):
        actual = hashlib.sha256(data).hexdigest()
        if actual != loc.sha256.hex():
            raise FormatError(
                f"extracted bytes do not match the SHA-256 Inno recorded for this file "
                f"(got {actual}, installer says {loc.sha256.hex()}) -- refusing to hand on a "
                f"file that is not what the installer carries"
            )
    return data


def sanitize_relative_path(name: str) -> Path:
    """Turn an Inno Setup DestName (Inno's own {app}-style constants,
    backslashes) into a safe relative path under the output directory --
    never absolute, never escaping via '..'."""
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    return Path(*parts) if parts else Path("_unnamed")
