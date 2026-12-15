"""One turn of a loop, followed with numbers. A worked example is at the top of decoder_reader.py."""

import operator
from dataclasses import dataclass
from typing import Optional

from .numbers import ARITHMETIC
from .numbers import MASK_64
from .numbers import POINTER_WIDTHS
from .numbers import REGISTERS
from .numbers import SHIFTS
from .numbers import SIGNED
from .numbers import UNSIGNED
from .numbers import ByteTable
from .numbers import UnreadableLoop
from .numbers import compute
from .numbers import named_value
from .numbers import operand_width
from .numbers import parse_address
from .numbers import to_signed

MAX_LOOP_INSTRUCTIONS = 45
POINTER_SPACING = 1 << 40  # between two unknown pointers, in the numbers that stand for them


@dataclass(frozen=True)
class Access:
    """A place in memory: which buffer, where in it, and how many bytes."""

    buffer: int
    offset: int
    width: int


class Turn:
    """One turn of a loop, followed with numbers: the registers, and the 256 cases of each byte read.

    Memory is not simulated. Every unknown pointer has its own range of addresses, so an access gives its buffer and its
    offset. A wide read, an element of an index table, gives a made-up index. Only the instructions below are known:
    anything else makes the loop unreadable.
    """

    def __init__(self, loop: "Loop", index: int, start: dict) -> None:
        self.loop = loop
        self.index = index
        self.start = start  # the registers that the turn before changed
        self.registers = dict(start)
        self.inputs: dict = {}  # registers that the turn uses as the turn before left them
        self.loads: list = []  # (Access, made-up index or None)
        self.stores: list = []  # (Access, value)
        self.divisions: list = []  # (dividend, divisor)
        self.compared: Optional[tuple] = None
        self.left = False  # whether a test leaves the loop in this turn
        self.run()

    def run(self) -> None:
        """Follow the instructions until the loop is back at its entry, or is left."""
        position: Optional[int] = self.loop.entry
        for _ in range(2 * MAX_LOOP_INSTRUCTIONS):
            mnemonic, operands, target = self.loop.body[position]
            if mnemonic == "jmp" or (mnemonic[0] == "j" and self.jumps(mnemonic)):
                position = target
            else:
                if mnemonic[0] != "j":
                    self.follow(mnemonic, operands)
                position = position + 1 if position + 1 < len(self.loop.body) else None
            if position is None:
                self.left = True
            if position in (None, self.loop.entry):
                return
        raise UnreadableLoop("a loop in the loop")

    def address(self, operand: str) -> "int | ByteTable":
        """The value of the sum between brackets."""
        total: "int | ByteTable" = 0
        for register, factor in parse_address(operand):
            term = compute(operator.mul, self.read(register), factor) if register else factor
            total = compute(operator.add, total, term)
        return total

    def access(self, operand: str) -> Access:
        """The place that a memory operand names."""
        address = self.address(operand)
        if not isinstance(address, int):
            raise UnreadableLoop("a place that depends on a byte")
        buffer = ((address & MASK_64) + POINTER_SPACING // 2) // POINTER_SPACING
        if not buffer:
            raise UnreadableLoop("an address without a pointer")
        offset = (address & MASK_64) - buffer * POINTER_SPACING - self.loop.origin(buffer)
        return Access(buffer, offset, POINTER_WIDTHS[operand.split()[0]])

    def read(self, operand: str) -> "int | ByteTable":
        """The value of a register or a stack slot, of a place in memory or of a constant."""
        if named := named_value(operand):
            name, width = named
            if name not in self.registers:
                self.registers[name] = self.inputs[name] = self.loop.value_before(name)
            elif name in self.start:
                self.inputs.setdefault(name, self.registers[name])
            value = self.registers[name]
            return value if width == 8 else compute(operator.and_, value, (1 << 8 * width) - 1)
        if "[" in operand:
            return self.load(self.access(operand))
        try:
            return int(operand, 0)
        except ValueError as error:
            raise UnreadableLoop(f"operand {operand}") from error

    def load(self, access: Access) -> "int | ByteTable":
        """A byte has 256 cases. An element of a table is an index: any one does, if it differs from the others."""
        if access.width == 1:
            self.loads.append((access, None))
            return ByteTable(len(self.loads) - 1, list(range(256)))
        if access.width == 2:
            raise UnreadableLoop("reads two bytes at once")
        made_up = (31 * self.index + 977 * (len(self.loads) + 1)) % self.loop.length
        self.loads.append((access, made_up))
        return made_up

    def write(self, operand: str, value: "int | ByteTable") -> None:
        """Set a register or a stack slot, or note what is stored in memory."""
        if not (named := named_value(operand)):
            access = self.access(operand)
            self.stores.append((access, compute(operator.and_, value, (1 << 8 * access.width) - 1)))
            return
        name, width = named
        mask = (1 << 8 * width) - 1
        value = compute(operator.and_, value, mask)
        if width < 4:  # the rest of the register stays; only its low bytes matter when it was not set before
            kept = compute(operator.and_, self.registers.get(name, 0), ~mask)
            value = compute(operator.or_, kept, value)
        self.registers[name] = value

    def follow(self, mnemonic: str, operands: str) -> None:
        """Do one instruction, except the jumps."""
        target, *sources = operands.split(", ")
        width = operand_width(target)
        if mnemonic in ("mov", "movzx", "movabs"):
            self.write(target, self.read(sources[0]))
        elif mnemonic in ("movsx", "movsxd"):
            self.write(target, compute(to_signed, self.read(sources[0]), 8 * operand_width(sources[0])))
        elif mnemonic == "lea" and "[rip" in sources[0]:
            self.write(target, self.loop.value_before(sources[0]))  # some constant: a pointer like any other
        elif mnemonic == "lea":
            self.write(target, self.address(sources[0]))
        elif mnemonic in ("cmp", "test"):
            first, second = self.read(target), self.read(sources[0])
            if mnemonic == "test":
                first, second = compute(operator.and_, first, second), 0
            self.compared = (first, second, width)
        elif mnemonic in ("cqo", "cdq", "div", "idiv"):
            self.divide(mnemonic, target)
        elif mnemonic != "nop":
            result = self.calculate(mnemonic, target, sources, 8 * width)
            self.write(target, result)
            self.compared = (result, 0, width)

    def divide(self, mnemonic: str, target: str) -> None:
        """A division, or the sign extension that comes before it."""
        wide = mnemonic == "cqo" or (target in REGISTERS and REGISTERS[target][1] == 8)
        low, high, bits = ("rax", "rdx", 64) if wide else ("eax", "edx", 32)
        if mnemonic in ("cqo", "cdq"):
            self.write(high, compute(to_signed, self.read(low), bits) >> bits)
            return
        parts = [self.read(high), self.read(low), self.read(target)]
        if not all(isinstance(part, int) for part in parts):
            raise UnreadableLoop("division that depends on a byte")
        dividend, divisor = parts[0] << bits | parts[1], parts[2]
        if mnemonic == "idiv":
            dividend, divisor = to_signed(dividend, 2 * bits), to_signed(divisor, bits)
        # a division by 0 only happens in turns past the end of the loop, which are tried to find that end
        quotient = abs(dividend) // (abs(divisor) or 1) * (1 if (dividend < 0) == (divisor < 0) else -1)
        self.divisions.append((dividend, divisor))
        self.write(low, quotient)
        self.write(high, dividend - quotient * divisor)

    def calculate(self, mnemonic: str, target: str, sources: list, bits: int) -> "int | ByteTable":
        """The result of an arithmetic instruction."""
        if mnemonic in ("xor", "sub") and sources == [target]:
            return 0
        if mnemonic == "imul" and len(sources) == 2:
            return compute(operator.mul, self.read(sources[0]), self.read(sources[1]))
        if mnemonic not in ARITHMETIC.keys() | SHIFTS.keys() | {"neg", "not"}:
            raise UnreadableLoop(f"operation {mnemonic}")
        value = self.read(target)
        if mnemonic in ("neg", "not"):
            return compute(operator.sub if mnemonic == "neg" else operator.xor, 0 if mnemonic == "neg" else -1, value)
        operand = self.read(sources[0]) if sources else 1  # `inc`, `dec` and the short form of the shifts
        if mnemonic in ARITHMETIC:
            return compute(ARITHMETIC[mnemonic], value, operand)
        return compute(SHIFTS[mnemonic], value, operand, bits)

    def jumps(self, mnemonic: str) -> bool:
        """Whether a conditional jump is taken."""
        if self.compared is None or mnemonic not in SIGNED.keys() | UNSIGNED.keys():
            raise UnreadableLoop(f"jump {mnemonic}")
        first, second, width = self.compared
        if not isinstance(first, int) or not isinstance(second, int):
            raise UnreadableLoop("a jump that depends on a byte")
        bits = 8 * width
        if mnemonic in UNSIGNED:
            return UNSIGNED[mnemonic](first & ((1 << bits) - 1), second & ((1 << bits) - 1))
        return SIGNED[mnemonic](to_signed(first, bits), to_signed(second, bits))
