"""The steps of a decoder, read from the loops that follow the copy of the payload.

Each loop is followed for some turns with numbers, then compared with the known kinds of steps. Anything else is
refused. The code is not run: turn.py works out the numbers in Python, for a short list of instructions.
To add a kind: a class with `fits`, `read`, `apply` and `describe`, and its name in STEP_KINDS.

A worked example: one loop over a payload of 5000 bytes (0x1388), whose address is in rax.

    0x1000  xor ecx, ecx
    0x1002  jmp 0x1018
    0x1004  movzx edx, byte ptr [rcx + rax]
    0x1008  imul rbx, rcx, 0x1d
    0x100c  lea edx, [rdx + rbx]
    0x100f  lea edx, [rdx + 0xd]
    0x1012  mov byte ptr [rax + rcx], dl
    0x1015  inc rcx
    0x1018  cmp rcx, 0x1388
    0x101f  jl 0x1004

1. `find_loops` (loop.py): the last jump goes back to 0x1004: the loop is 0x1004 to 0x101f. It is entered at 0x1018.
2. `Loop` (loop.py): rcx is 0 before the loop and grows by 1 in each turn: a counter. rax is not known and does not change:
   a pointer to a buffer. `count_turns` finds the turn where the last test leaves: the loop makes 5000 turns.
3. `Turn` (turn.py): in turn 3, rcx is 3. The byte read at place 3 is not known: its 256 cases are followed together
   (`ByteTable`): 0, 1, 2... become 100, 101, 102..., since 3 * 0x1d + 0xd = 100. They are stored at place 3.
4. `shape` and `fit_line` (places.py): one byte read, one stored, no generator: the shape of a `BytePass`. The places
   0, 1, 2, 3... are a line that starts at 0 and moves by 1.
5. `describe_values` (byte_pass.py): the case 0 becomes 13 in turn 0 and 42 in turn 1. The difference, 29, is the multiple
   of the index. All the other cases and turns agree: `add 29 13`, which means byte + 29 * i + 13.
"""

import re
from dataclasses import dataclass
from dataclasses import field
from typing import Optional

from ..shared.payload_copy import PayloadCopy
from ..shared.pe_file import PeFile
from .byte_pass import BytePass
from .generator_steps import KeyStream
from .generator_steps import Shuffle
from .loop import Loop
from .loop import find_loops
from .loop import read_constants
from .numbers import UnreadableLoop
from .places import Work
from .table_steps import Cut
from .table_steps import IndexTable
from .table_steps import TableMove

STEP_KINDS = (BytePass, KeyStream, IndexTable, Shuffle, TableMove)
MAX_LOOPS_TRIED = 600  # per copy
MAX_STEPS = 16
MIN_PAYLOAD_BYTES = 1024
LOOP_WINDOW = 24  # instructions before a loop that can set its first values
RETURN_WINDOW = 8  # instructions before a return that can set the returned length
DESTINATION_WINDOW = 64  # bytes before a copy that can set its destination
# mov rdi, rax ; or lea rdi, [rax + head] ; or lea rdi, [rsp + offset]
DESTINATION = re.compile(
    rb"\x48\x89\xc7|\x48\x8d\x78.|\x48\x8d\xbc\x24(?P<far>.{4})|\x48\x8d\x7c\x24(?P<near>.)", re.DOTALL
)


@dataclass
class DecoderReading:
    """What was read of the decoder after one copy."""

    copy: PayloadCopy
    steps: list = field(default_factory=list)
    followed: int = 0  # loops followed, the slow part
    unread: Optional[dict] = None  # the first loop over the payload that could not be read
    too_long: bool = False

    def decode(self) -> bytes:
        """The data after all the steps."""
        if not self.steps or self.too_long:
            return b""
        work = Work(self.copy.data)
        try:
            for step in self.steps:
                step.apply(work)
        except (IndexError, ValueError):  # steps that do not belong together, such as a shuffle without a table
            return b""
        return work.data

    def describe_steps(self) -> list[str]:
        return [" ".join(map(str, step.describe())) for step in self.steps]


def read_decoder(file: PeFile, copy: PayloadCopy, allowed: int) -> DecoderReading:
    """The steps in the order of the code, up to the end of the function. `allowed` limits the loops followed."""
    reading = DecoderReading(copy)
    instructions = copy.instructions
    length = len(copy.data)
    stack_start = find_place_on_stack(file, copy)
    end = 0
    for first, last, entry in find_loops(instructions)[:MAX_LOOPS_TRIED]:
        if reading.followed == allowed or len(reading.steps) == MAX_STEPS:
            break
        before, body = instructions[max(0, first - LOOP_WINDOW) : first], instructions[first : last + 1]
        try:
            loop = Loop(length, stack_start, before, body, entry)
            turns = loop.count_turns()
            if not turns:
                continue
            reading.followed += 1
            reading.steps.append(read_step(loop, turns))
            end = last
        except UnreadableLoop as reason:  # most loops belong to the junk: only one over the payload is worth a word
            if reading.unread is None and covers_payload(before + body, length):
                reading.unread = {"address": f"{body[0][0]:x}", "reason": str(reason)}
    returned = read_returned_length(instructions[end:])
    if reading.steps and returned is not None and MIN_PAYLOAD_BYTES <= returned < length:
        reading.steps.append(Cut(returned, length - returned))
    return reading


def find_place_on_stack(file: PeFile, copy: PayloadCopy) -> int:
    """Where the payload starts on the stack, from rsp. 0 when it is copied to the heap."""
    before = file.read(copy.address - DESTINATION_WINDOW, DESTINATION_WINDOW)
    destinations = list(DESTINATION.finditer(before))
    if not destinations:
        return 0
    offset = destinations[-1]["far"] or destinations[-1]["near"]
    head_bytes = len(copy.data) - copy.copied_bytes
    return int.from_bytes(offset, "little") - head_bytes if offset else 0


def read_step(loop: Loop, turns: int) -> object:
    """The kind of step that has the shape of this loop."""
    turn = loop.turn(0)
    for kind in STEP_KINDS:
        if kind.fits(turn):
            return kind.read(loop, turns)
    raise UnreadableLoop("a step of an unknown kind")


def covers_payload(instructions: list, length: int) -> bool:
    """Whether a loop, or the code just before it, names the length of the payload."""
    bounds = {length, length - 1, length // 2, length // 2 - 1}
    return any(int(n, 16) in bounds for i in instructions for n in re.findall(r"\b0x[0-9a-f]+\b", i[3]))


def read_returned_length(instructions: list) -> Optional[int]:
    """The length that the decoder returns in ebx, when all its returns give the same number."""
    lengths = set()
    for position, instruction in enumerate(instructions):
        if instruction[2] == "ret":
            known = read_constants(instructions[max(0, position - RETURN_WINDOW) : position])
            lengths.add(known.get("rbx", 0))
    lengths.discard(0)  # an early return without a result, or a number that is not in the code
    return lengths.pop() if len(lengths) == 1 else None
