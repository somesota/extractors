"""The loader's PE file, read by virtual address."""

from typing import Optional

import pefile

MAX_INPUT_BYTES = 50 * 1024 * 1024  # the service reads no more; a longer file is extracted from its first bytes
GO_MARKER = b"\xff Go buildinf:"
X64 = 0x8664
X86 = 0x14C


class PeFile:
    """Sections and addresses of an x64 or x86 file. `word` is the size of a pointer."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        machine = self.pe.FILE_HEADER.Machine
        if machine not in (X64, X86):
            raise pefile.PEFormatError("not an x64 or x86 file")
        self.word = 8 if machine == X64 else 4
        base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = [(base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in self.pe.sections]
        contents = [(base + s.VirtualAddress, s.get_data(), s.IMAGE_SCN_MEM_EXECUTE) for s in self.pe.sections]
        self.code_sections = [(start, content) for start, content, executable in contents if executable]
        self.data_sections = [(start, content) for start, content, executable in contents if not executable]

    def offset(self, address: int) -> Optional[int]:
        """File offset of an address, None outside the sections."""
        for start, raw, size in self.sections:
            if start <= address < start + size:
                return raw + address - start
        return None

    def read(self, address: int, length: int) -> bytes:
        """Bytes at an address: all of them, or nothing."""
        offset = self.offset(address)
        chunk = b"" if offset is None or length < 0 else self.data[offset : offset + length]
        return chunk if len(chunk) == length else b""

    def pointer(self, address: int) -> int:
        return int.from_bytes(self.read(address, self.word), "little")


def open_pe_file(data: bytes) -> Optional[PeFile]:
    try:
        return PeFile(data[:MAX_INPUT_BYTES])
    except pefile.PEFormatError:
        return None
