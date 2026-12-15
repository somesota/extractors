"""Registers, and arithmetic on numbers or on the 256 cases of a byte that is not known."""

import operator
import re
from dataclasses import dataclass
from functools import lru_cache
from itertools import repeat
from typing import Callable
from typing import Optional

MASK_64 = (1 << 64) - 1
POINTER_WIDTHS = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
STACK_SLOT = re.compile(r"(?P<size>\w+) ptr (?P<place>\[rsp \+ \w+\])$")


class UnreadableLoop(Exception):
    """The loop is not a step of a decoder, or does something this reader does not follow."""


def build_register_table() -> dict:
    """Every name of a general register: its 64-bit register and its width in bytes."""
    table = {}
    for letter in "abcd":
        table.update({f"r{letter}x": (f"r{letter}x", 8), f"e{letter}x": (f"r{letter}x", 4)})
        table.update({f"{letter}x": (f"r{letter}x", 2), f"{letter}l": (f"r{letter}x", 1)})
    for name in ("si", "di", "bp", "sp"):
        table.update({f"r{name}": (f"r{name}", 8), f"e{name}": (f"r{name}", 4)})
        table.update({name: (f"r{name}", 2), f"{name}l": (f"r{name}", 1)})
    for number in range(8, 16):
        for suffix, width in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
            table[f"r{number}{suffix}"] = (f"r{number}", width)
    return table


REGISTERS = build_register_table()
# The comparison that each jump makes, on the operands of the last `cmp`, or on a result and 0.
SIGNED = {
    "jl": operator.lt, "jge": operator.ge, "jle": operator.le, "jg": operator.gt, "js": operator.lt, "jns": operator.ge,
}  # fmt: skip
UNSIGNED = {
    "je": operator.eq, "jne": operator.ne, "jb": operator.lt, "jae": operator.ge, "jbe": operator.le, "ja": operator.gt,
}  # fmt: skip
ARITHMETIC = {
    "add": operator.add, "sub": operator.sub, "xor": operator.xor, "and": operator.and_, "or": operator.or_,
    "imul": operator.mul, "inc": operator.add, "dec": operator.sub,
}  # fmt: skip


@dataclass
class ByteTable:
    """A value that depends on a byte read in the loop: its 256 cases, for one turn."""

    load: int  # which read of the turn
    cases: list


def compute(operation: Callable, *operands: "int | ByteTable") -> "int | ByteTable":
    """Apply an operation to numbers, or to the 256 cases of a byte."""
    tables = [operand for operand in operands if isinstance(operand, ByteTable)]
    if not tables:
        return operation(*operands)
    if len({table.load for table in tables}) > 1:
        raise UnreadableLoop("mixes two bytes")
    columns = [operand.cases if isinstance(operand, ByteTable) else repeat(operand) for operand in operands]
    return ByteTable(tables[0].load, list(map(operation, *columns)))


@lru_cache(maxsize=4096)
def parse_address(operand: str) -> tuple:
    """The sum between the brackets of an operand, as (register or None, factor or number) terms."""
    terms = []
    for sign, term in re.findall(r"([+-]?) ?([\w*]+)", operand[operand.index("[") + 1 : -1]):
        name, _, scale = term.partition("*")
        factor = int(scale or 1) if name in REGISTERS else int(name, 0) if name[0].isdigit() else 0
        if not factor and name != "0":
            raise UnreadableLoop("address outside the registers")
        terms.append((name if name in REGISTERS else None, -factor if sign == "-" else factor))
    return tuple(terms)


@lru_cache(maxsize=4096)
def named_value(operand: str) -> Optional[tuple]:
    """Name and width of a register, or of a fixed place on the stack, where the compiler can keep a register."""
    if operand in REGISTERS:
        return REGISTERS[operand]
    slot = STACK_SLOT.match(operand)
    return (slot["place"], POINTER_WIDTHS[slot["size"]]) if slot else None


def operand_width(operand: str) -> int:
    """Bytes of a register or of a place in memory. An instruction without operand works on 8."""
    if operand in REGISTERS:
        return REGISTERS[operand][1]
    return POINTER_WIDTHS.get(operand.partition(" ")[0], 8)


def to_signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def shift_left(value: int, count: int, bits: int) -> int:
    return value << (count & shift_count_mask(bits))


def shift_right(value: int, count: int, bits: int) -> int:
    return (value & ((1 << bits) - 1)) >> (count & shift_count_mask(bits))


def shift_right_signed(value: int, count: int, bits: int) -> int:
    return to_signed(value, bits) >> (count & shift_count_mask(bits))


def rotate_left(value: int, count: int, bits: int) -> int:
    value &= (1 << bits) - 1
    count = (count & shift_count_mask(bits)) % bits
    return (value << count | value >> (bits - count)) & ((1 << bits) - 1)


def rotate_right(value: int, count: int, bits: int) -> int:
    return rotate_left(value, bits - (count & shift_count_mask(bits)) % bits, bits)


def shift_count_mask(bits: int) -> int:
    """The processor uses the low 6 bits of a shift count for 64-bit registers, else the low 5."""
    return 63 if bits == 64 else 31


SHIFTS = {
    "shl": shift_left, "shr": shift_right, "sar": shift_right_signed, "rol": rotate_left, "ror": rotate_right,
}  # fmt: skip
