"""The loops of a function: where they are, what their registers hold first, and how many turns they make.

A worked example is at the top of decoder_reader.py.
"""

from collections import defaultdict
from itertools import pairwise
from typing import Optional

from .numbers import MASK_64
from .numbers import REGISTERS
from .numbers import UnreadableLoop
from .numbers import to_signed
from .turn import MAX_LOOP_INSTRUCTIONS
from .turn import POINTER_SPACING
from .turn import Turn

MIN_TURNS = 1000  # a loop that turns less is not a step over a payload


class Loop:
    """A short loop of the decoder: its instructions, and what its registers hold when it starts."""

    def __init__(self, length: int, stack_start: int, before: list, body: list, entry: int) -> None:
        self.length = length  # of the payload
        self.stack_start = stack_start  # place of the payload on the stack, when it is copied there
        self.entry = entry
        self.address = body[0][0]
        self.state_register: Optional[str] = None
        self.seed: Optional[int] = None
        self.state_bits = 32
        self.pointers: dict = {}
        if any(mnemonic in ("call", "ret") for _, _, mnemonic, _ in body):
            raise UnreadableLoop("calls another function")
        if not any(i[3].partition(", ")[0].endswith("]") and i[2] not in ("cmp", "test", "nop") for i in body):
            raise UnreadableLoop("stores nothing")
        positions = {instruction[0]: position for position, instruction in enumerate(body)}
        self.body = [(i[2], i[3], positions.get(int(i[3], 16)) if is_direct_jump(i) else None) for i in body]
        self.constants = read_constants(before)
        self.counters: dict = {}  # register: first value and step
        self.sort_running_values()

    def sort_running_values(self) -> None:
        """The registers that a turn gives to the next one: counters, which move by a constant, and one generator."""
        first = Turn(self, 0, {})
        second = Turn(self, 1, {name: first.registers[name] for name in first.inputs})
        for name, value in first.inputs.items():
            values = [value, first.registers[name], second.registers.get(name)]
            if values[0] == values[1]:
                continue  # a pointer, or a number that stays
            if not all(isinstance(value, int) for value in values):
                raise UnreadableLoop(f"{name} takes the bytes of one turn to the next")
            if name not in self.constants:
                raise UnreadableLoop(f"the first value of {name} is not in the code before the loop")
            steps = [to_signed(after - before, 64) for before, after in pairwise(values)]
            if steps[0] == steps[1]:
                self.counters[name] = (value, steps[0])
            elif self.state_register:
                raise UnreadableLoop("several values go from one turn to the next")
            else:
                self.state_register, self.seed = name, value
        if self.state_register:
            wide = self.turn(0, 1 << 63 | 0x12345).registers[self.state_register]
            self.state_bits = 64 if isinstance(wide, int) and wide >> 32 else 32

    def value_before(self, register: str) -> int:
        """What a register holds before the loop: a constant, or a pointer to some buffer."""
        if register in self.constants and register != "rsp":
            return self.constants[register]
        return self.pointers.setdefault(register, (len(self.pointers) + 1) * POINTER_SPACING)

    def origin(self, buffer: int) -> int:
        """Where the payload starts from the pointer to its buffer: the stack holds other data too."""
        return self.stack_start if buffer * POINTER_SPACING == self.pointers.get("rsp") else 0

    def turn(self, index: int, state: Optional[int] = None) -> Turn:
        """Any turn of the loop. The generator holds its first value, or the given one."""
        start = {name: (first + step * index) & MASK_64 for name, (first, step) in self.counters.items()}
        if self.state_register:
            start[self.state_register] = self.seed if state is None else state
        return Turn(self, index, start)

    def count_turns(self) -> int:
        """Turns before a test leaves the loop, found by halving: the counters move in one direction."""
        stays, leaves = 0, self.length + 2
        if self.turn(MIN_TURNS - 2).left:
            return 0  # too short for the payload
        if not self.turn(leaves).left:
            raise UnreadableLoop("no bound")
        while stays < leaves:
            middle = (stays + leaves) // 2
            if self.turn(middle).left:
                leaves = middle
            else:
                stays = middle + 1
        # a loop that tests at its end has done the whole work of the turn that leaves
        return leaves + (len(self.turn(leaves).stores) == len(self.turn(0).stores) > 0)


def find_loops(instructions: list) -> list:
    """The short innermost loops in address order: first and last instruction, and where the loop is entered."""
    positions = {instruction[0]: index for index, instruction in enumerate(instructions)}
    jumps = []
    entries = defaultdict(list)  # target of a `jmp`: where the jumps are
    for index, instruction in enumerate(instructions):
        target = positions.get(int(instruction[3], 16)) if is_direct_jump(instruction) else None
        if target is not None and instruction[2] == "jmp":
            entries[target].append(index)
        if target is not None and 0 < index - target < MAX_LOOP_INSTRUCTIONS:
            jumps.append((target, index))
    jumps.sort()
    loops = []
    for number, (first, last) in enumerate(jumps):
        near = jumps[max(0, number - MAX_LOOP_INSTRUCTIONS) : number + MAX_LOOP_INSTRUCTIONS]
        if any((a, b) != (first, last) and first <= a and b <= last for a, b in near):
            continue  # another loop inside
        entered = (i - first for i in range(first, last + 1) if any(not first <= j <= last for j in entries.get(i, ())))
        loops.append((first, last, next(entered, 0)))
    return loops


def is_direct_jump(instruction: tuple) -> bool:
    return instruction[2][0] == "j" and instruction[3].startswith("0x")


def register_writes(instruction: tuple) -> list:
    """(register, mnemonic, source) for each general register that an instruction changes."""
    _, _, mnemonic, operands = instruction
    if mnemonic in ("cqo", "cdq", "div", "idiv"):
        return [("rax", mnemonic, ""), ("rdx", mnemonic, "")]
    target, _, source = operands.partition(", ")
    if target not in REGISTERS or mnemonic in ("cmp", "test", "nop", "push") or mnemonic[0] == "j":
        return []
    return [(REGISTERS[target][0], mnemonic, source)]


def read_constants(instructions: list) -> dict:
    """The registers that hold a known number after these instructions, the last one first in importance."""
    known: dict = {}
    for instruction in instructions:
        if instruction[2] == "call":
            known.clear()
        for name, mnemonic, source in register_writes(instruction):
            known.pop(name, None)
            if mnemonic in ("mov", "movabs") and source[0].isdigit():
                known[name] = int(source, 0)
            elif mnemonic == "xor" and REGISTERS.get(source, ("",))[0] == name:
                known[name] = 0
    return known
