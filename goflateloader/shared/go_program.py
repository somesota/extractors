"""The functions of the Go program: their names and addresses from the table that every Go program carries, then what the
code says: who calls whom, with which constants, and which data they use."""

import bisect
import re
import struct
from collections import defaultdict
from dataclasses import dataclass
from dataclasses import field
from itertools import islice
from typing import Optional

import capstone

from .length_hints import NUMBER
from .length_hints import STORED_CONSTANT
from .length_hints import LengthHints
from .length_hints import collect_length_hints
from .length_hints import same_block
from .pe_file import PeFile

MAX_FUNCTIONS = 200_000
MAX_TABLES_TRIED = 8
UNIT_OFFSET = 32  # in the record of a function
MAX_PROGRAM_CODE_BYTES = 24 * 1024 * 1024  # code disassembled in one run: bounds the time and the memory
RIP_REFERENCE = re.compile(rf"\[rip ([+-]) {NUMBER}\]")
ABSOLUTE_REFERENCE = re.compile(rf"\[{NUMBER}\]")


@dataclass
class Function:
    start: int
    end: int
    name: str
    unit: int  # compilation unit: the same number for all the functions of a package


@dataclass
class FunctionFacts:
    """What one function does, as far as the extraction needs it."""

    references: list = field(default_factory=list)  # (address of the instruction, address referenced)
    calls: list = field(default_factory=list)  # (address of the instruction, address called, constants just before)


class GoProgram:
    """Facts for the program's own functions (package main), and string lengths from all of them.

    Some files have hashes in place of all the names. Their package main is the one that holds `own_address`.
    """

    def __init__(self, file: PeFile, own_address: int = 0) -> None:
        self.file = file
        self.functions = read_functions(file)
        self.starts = [function.start for function in self.functions]
        self.has_names = any(function.name.startswith("main.") for function in self.functions)
        holder = self.function_at(own_address)
        self.own_unit = holder.unit if holder else None
        self.own: dict[int, FunctionFacts] = {}  # package main, by start address
        self.length_hints: dict[int, LengthHints] = defaultdict(LengthHints)  # by address of the string
        mode = capstone.CS_MODE_64 if file.word == 8 else capstone.CS_MODE_32
        self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, mode)
        self.too_large = sum(max(0, f.end - f.start) for f in self.functions) > MAX_PROGRAM_CODE_BYTES
        for function in [] if self.too_large else self.functions:
            facts = self.read_facts(function)
            if self.is_own(function):
                self.own[function.start] = facts

    def is_own(self, function: Function) -> bool:
        return function.name.startswith("main.") if self.has_names else function.unit == self.own_unit

    def code(self, start: int) -> bytes:
        """The bytes of the function that starts at an address."""
        return self.file.read(start, self.function_at(start).end - start)

    def instructions(self, start: int) -> list:
        """(address, size, mnemonic, operands) for the function that starts at an address, or for its end from there."""
        return list(self.disassembler.disasm_lite(self.code(start), start))

    def read_facts(self, function: Function) -> FunctionFacts:
        facts = FunctionFacts()
        code = self.file.read(function.start, function.end - function.start)
        instructions = list(self.disassembler.disasm_lite(code, function.start))
        for index, (address, _, mnemonic, operands) in enumerate(instructions):
            if mnemonic == "call" and operands.startswith("0x"):
                before, _ = same_block(instructions, index)
                found = [STORED_CONSTANT.match(i[3]) for i in reversed(before) if i[2] == "mov"]
                facts.calls.append((address, int(operands, 16), [int(match[2], 0) for match in found if match]))
            elif mnemonic in ("lea", "mov"):
                target = referenced_address(instructions[index], self.file.word)
                if not target:
                    continue
                facts.references.append((address, target))
                if mnemonic == "lea":
                    collect_length_hints(instructions, index, self.file.word, self.length_hints[target])
        return facts

    def function_at(self, address: int) -> Optional[Function]:
        index = bisect.bisect_right(self.starts, address) - 1
        return self.functions[index] if index >= 0 and address < self.functions[index].end else None

    def name_at(self, address: int) -> str:
        function = self.function_at(address)
        return function.name if function else ""

    def table_matches_code(self) -> bool:
        """Whether the calls land where the table starts a function. A file changed after its build can fail this."""
        targets = [target for facts in self.own.values() for _, target, _ in facts.calls]
        functions = [(target, self.function_at(target)) for target in targets]
        return all(f.start == target for target, f in functions if f and f.start in self.own)

    def api_name(self, pointer_address: int) -> str:
        """The API name of the syscall.LazyProc record that a package variable points to, or an empty text."""
        record = self.file.pointer(pointer_address)
        length = self.file.pointer(record + 8 + self.file.word) & 0x3F
        name = self.file.read(self.file.pointer(record + 8), length)
        return name.decode() if re.fullmatch(rb"[A-Z][A-Za-z0-9]{3,}", name) else ""


def referenced_address(instruction: tuple, word: int) -> Optional[int]:
    """The fixed address that an instruction names, if any."""
    address, size, _, operands = instruction
    if word == 8:
        match = RIP_REFERENCE.search(operands)
        return address + size + int(match[1] + match[2], 0) if match else None
    match = ABSOLUTE_REFERENCE.search(operands)
    return int(match[1], 0) if match else None


def read_functions(file: PeFile) -> list[Function]:
    """The function table of the Go runtime (format of Go 1.18 and later), in address order."""
    magic = re.compile(rb"[\xf0\xf1]\xff\xff\xff\x00\x00[\x01\x04]" + bytes([file.word]))
    for match in islice(magic.finditer(file.data), MAX_TABLES_TRIED):
        table = match.start()
        header = file.data[table + 8 : table + 8 + 8 * file.word]
        if len(header) < 8 * file.word:
            continue
        count, _, text_start, names, _, _, _, entries = struct.unpack("<8Q" if file.word == 8 else "<8I", header)
        if not 0 < count <= MAX_FUNCTIONS:
            continue
        text_start = text_start or file.code_sections[0][0]
        try:
            functions = [read_function(file.data, table, names, table + entries, text_start, i) for i in range(count)]
        except (struct.error, ValueError, OverflowError):
            continue
        if all(file.offset(function.start) is not None for function in functions[:: max(1, count // 50)]):
            return functions
    return []


def read_function(data: bytes, table: int, names: int, entries: int, text_start: int, index: int) -> Function:
    entry, record, next_entry = struct.unpack_from("<III", data, entries + 8 * index)
    name_offset = table + names + struct.unpack_from("<i", data, entries + record + 4)[0]
    name_end = data.index(b"\0", name_offset, name_offset + 1024)
    name = data[name_offset:name_end].decode("utf-8", "replace")
    unit = struct.unpack_from("<I", data, entries + record + UNIT_OFFSET)[0]
    return Function(text_start + entry, text_start + next_entry, name, unit)
