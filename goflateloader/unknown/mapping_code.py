"""The code that maps the payload, the same in every known build: it names the family when the decoder is new.

It also leads to the decoder: what the decoder returns is the argument of the function that parses the PE file.
"""

import re
from collections import defaultdict
from typing import Callable
from typing import Optional

from ..shared.go_program import Function
from ..shared.go_program import GoProgram
from ..shared.pe_file import PeFile
from .loop import is_direct_jump
from .loop import register_writes

# By size of a pointer. The second of each has a field more, a pointer to the file header of the payload
HEADER_RECORD_BYTES = {8: (0xB8, 0xC0), 4: (0xA4, 0xA8)}
# cmp word ptr [...], "MZ"
MZ_TEST = re.compile(rb"\x66[\x40-\x4f]?\x81[\x38-\x3f\x78-\x7f\xb8-\xbf].{0,5}?\x4d\x5a", re.DOTALL)
SECTION_TABLE_USE = (re.compile(r"\+ 0xf4\]|, 0xf4$|0xf8\]"), re.compile(r"\+ 0x104\]|, 0x104$|0x108\]"))
RELOCATION_SIZE_TEST = re.compile(  # the size of a block is tested for 0, then for less than 8
    r"mov \w+, dword ptr \[[^\n]*\+ 4\]\ntest [^\n]*\nje [^\n]*\ncmp \w+, 8\njb "
)
KEEPS_RAX = ("runtime.duffzero", "runtime.duffcopy", "runtime.gcWriteBarrier")  # runtime helpers
STACK_LOAD = re.compile(r"mov rax, (qword ptr \[rsp[^\]]*\])$")
# An import name needs 3 bytes left: add r13, 3 (x64), or lea ebx, [esi + 3] ; cmp (x86), sometimes with a load between
IMPORT_NAME_TEST = re.compile(r"^(?:add r\w+, 3|lea e\w+, \[e\w+ \+ 3\]\n(?:mov .*\n)?cmp .*)$", re.MULTILINE)
MAX_TRACED_INSTRUCTIONS = 60_000  # followed back from the parser of the PE file


def tests_for_mz(file: PeFile) -> bool:
    return any(MZ_TEST.search(code) for _, code in file.code_sections)


def maps_a_pe_file(program: GoProgram) -> bool:
    """Whether the three habits of the mapping code are there, each in one function."""
    headers = relocations = imports = False
    for start, facts in program.own.items():
        lines = [f"{i[2]} {i[3]}" for i in program.instructions(start) if i[2] != "nop"]
        listing = "\n".join(lines)
        if any(line.startswith("cmp word ptr") and line.endswith("0x5a4d") for line in lines):
            records = {program.file.pointer(target) for _, target in facts.references}
            fields = all(any(use.search(line) for line in lines) for use in SECTION_TABLE_USE)
            headers = headers or (records & set(HEADER_RECORD_BYTES[program.file.word]) and fields)
        relocations = relocations or bool(RELOCATION_SIZE_TEST.search(listing))
        called = {program.name_at(target) for _, target, _ in facts.calls}
        if {"syscall.LoadLibrary", "syscall.GetProcAddress"} <= called:
            imports = imports or bool(IMPORT_NAME_TEST.search(listing))
    return headers and relocations and imports


def find_decode_function(program: GoProgram) -> Optional[Function]:
    """The function that returns the payload: what it returns is the argument of the parser of the PE file."""
    parsers = {start for start in program.own if MZ_TEST.search(program.code(start))}
    for start, facts in program.own.items():
        site = next((site for site, target, _ in facts.calls if target in parsers), None)
        if site is not None and start not in parsers:
            decoder = ReturnTrace(program.instructions(start), program.name_at).function_behind_argument(site)
            return program.function_at(decoder) if decoder in program.own else None
    return None


class ReturnTrace:
    """Works back through a function, from a call to the function that returned its first argument (in rax)."""

    def __init__(self, instructions: list, name_of: Callable) -> None:
        self.instructions = instructions
        self.name_of = name_of
        self.positions = {instruction[0]: position for position, instruction in enumerate(instructions)}
        self.before = defaultdict(list)  # position: the positions that can run just before it
        for position, instruction in enumerate(instructions):
            if is_direct_jump(instruction) and (target := self.positions.get(int(instruction[3], 16))) is not None:
                self.before[target].append(position)
            if instruction[2] not in ("jmp", "ret"):
                self.before[position + 1].append(position)

    def function_behind_argument(self, site: int) -> Optional[int]:
        """The only function whose result can be the argument of the call at this address, kept on the stack or not."""
        found = set()
        for position in self.writers_of_rax(self.positions[site]):
            slot = STACK_LOAD.match(self.text(position))
            if slot:
                stores = [p for p in range(len(self.instructions)) if self.text(p) == f"mov {slot[1]}, rax"]
                found |= {writer for store in stores for writer in self.writers_of_rax(store)}
            else:
                found.add(position)
        functions = {int(self.instructions[p][3], 16) for p in found if self.text(p).startswith("call 0x")}
        return functions.pop() if len(functions) == 1 else None

    def text(self, position: int) -> str:
        return f"{self.instructions[position][2]} {self.instructions[position][3]}"

    def writers_of_rax(self, position: int) -> set:
        """The instructions that can have set rax last, on all the ways to a position."""
        pending, seen, writers = list(self.before[position]), set(), set()
        while pending and len(seen) < MAX_TRACED_INSTRUCTIONS:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            instruction = self.instructions[current]
            called = self.name_of(int(instruction[3], 16)) if self.text(current).startswith("call 0x") else ""
            if called.startswith("runtime.panic"):
                continue  # does not come back
            is_call = instruction[2] == "call" and not called.startswith(KEEPS_RAX)
            if is_call or any(name == "rax" for name, _, _ in register_writes(instruction)):
                writers.add(current)
            else:
                pending += self.before[current]
        return writers
