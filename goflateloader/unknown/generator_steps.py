"""Steps driven by a random generator: a key stream on the bytes, or a shuffle."""

import operator
from contextlib import suppress
from dataclasses import dataclass
from typing import Iterator

from .loop import Loop
from .numbers import ByteTable
from .numbers import UnreadableLoop
from .places import IDENTITY
from .places import SLOW_STEP
from .places import Work
from .places import element
from .places import fit_line
from .places import probe_turns
from .places import shape
from .places import slice_of
from .turn import Turn

STREAM_OPERATIONS = {"sub": operator.sub, "add": operator.add, "xor": operator.xor}


@dataclass
class Generator:
    """x = x * multiplier + increment, modulo a power of two. Each turn uses some bits of x."""

    multiplier: int
    increment: int
    bits: int
    seed: int
    shift: int
    mask: int
    before_change: bool  # whether the turn uses x before it changes it

    def outputs(self, turns: int) -> Iterator[int]:
        """The values used, turn after turn."""
        state, limit = self.seed, (1 << self.bits) - 1
        if self.before_change:
            yield state >> self.shift & self.mask
            turns -= 1
        for _ in range(turns):
            state = (state * self.multiplier + self.increment) & limit
            yield state >> self.shift & self.mask

    def describe(self) -> tuple:
        return self.multiplier, self.increment, self.shift, f"seed {self.seed:x}"


def read_generator(loop: Loop, probes: list[Turn], outputs: list) -> Generator:
    """The numbers of the generator, from what it does to the probed states, then the bits that make the outputs."""
    name, bits = loop.state_register, loop.state_bits
    limit = (1 << bits) - 1
    increment = loop.turn(0, 0).registers[name]
    multiplier = (loop.turn(0, 1).registers[name] - increment) & limit
    states = [turn.inputs[name] for turn in probes]
    changed = [(state * multiplier + increment) & limit for state in states]
    if any(turn.registers[name] != after for turn, after in zip(probes, changed) if not turn.left):
        raise UnreadableLoop("a generator of another kind")
    mask = (1 << max(outputs).bit_length()) - 1
    for before_change, used in ((False, changed), (True, states)):
        for shift in range(bits):
            if all(state >> shift & mask == output for state, output in zip(used, outputs)):
                return Generator(multiplier, increment, bits, loop.seed, shift, mask, before_change)
    raise UnreadableLoop("the generator is used in an unknown way")


@dataclass
class KeyStream:
    """Each byte is combined with some bits of a generator."""

    operation: str
    generator: Generator
    line: tuple
    turns: int
    cost = SLOW_STEP

    @staticmethod
    def fits(turn: Turn) -> bool:
        return shape(turn) == ((1,), (1,), True)

    @classmethod
    def read(cls, loop: Loop, turns: int) -> "KeyStream":
        probes = probe_turns(loop, turns)
        lines = [
            fit_line(probes, [getattr(turn, side)[0][0].offset for turn in probes], turns, loop.length)
            for side in ("loads", "stores")
        ]
        if lines[0] != lines[1] or not lines[0][1]:
            raise UnreadableLoop("a key stream that moves the bytes")
        tables = [turn.stores[0][1].cases for turn in probes if isinstance(turn.stores[0][1], ByteTable)]
        if len(tables) != len(probes):
            raise UnreadableLoop("stores the key stream alone")
        for operation, combine in STREAM_OPERATIONS.items():
            outputs = [-table[0] & 0xFF if operation == "sub" else table[0] for table in tables]
            if any(t != [combine(byte, key) & 0xFF for byte in range(256)] for t, key in zip(tables, outputs)):
                continue
            with suppress(UnreadableLoop):  # a key added is also a key subtracted: only the generator tells
                return cls(operation, read_generator(loop, probes, outputs), lines[0], turns)
        raise UnreadableLoop("a generator of another kind, or combined in another way")

    def apply(self, work: Work) -> None:
        combine = STREAM_OPERATIONS[self.operation]
        places = slice_of(self.line, self.turns)
        result = bytearray(work.data)
        keys = self.generator.outputs(self.turns)
        result[places] = bytes([value & 0xFF for value in map(combine, work.data[places], keys)])
        work.data = bytes(result)

    def describe(self) -> tuple:
        return (f"generator {self.operation}", *self.generator.describe())


@dataclass
class Shuffle:
    """Each turn exchanges the element of a line with the one that a generator picks, by the rest of a division."""

    generator: Generator
    line: tuple
    divisor: tuple
    turns: int
    on_bytes: bool
    cost = SLOW_STEP

    @staticmethod
    def fits(turn: Turn) -> bool:
        loads, stores, generator = shape(turn)
        return generator and len(loads) == 2 and loads == stores and loads[0] == loads[1]

    @classmethod
    def read(cls, loop: Loop, turns: int) -> "Shuffle":
        probes = probe_turns(loop, turns)
        if any(len(turn.divisions) != 1 for turn in probes):
            raise UnreadableLoop("a shuffle that does not pick by a division")
        picked = [dividend % divisor for dividend, divisor in (turn.divisions[0] for turn in probes)]
        divisor = fit_line(probes, [turn.divisions[0][1] for turn in probes], turns, loop.length + 1)
        regular = [cls.exchanged_with(turn, place) for turn, place in zip(probes, picked)]
        line = fit_line(probes, regular, turns, loop.length)
        lowest = min(divisor[0], divisor[0] + divisor[1] * (turns - 1))
        if lowest < 1:
            raise UnreadableLoop("a division by zero")
        generator = read_generator(loop, probes, [turn.divisions[0][0] for turn in probes])
        return cls(generator, line, divisor, turns, probes[0].loads[0][0].width == 1)

    @staticmethod
    def exchanged_with(turn: Turn, picked: int) -> int:
        """The other element, when the turn exchanges it with the picked one."""
        places = [element(access) for access, _ in turn.loads]
        sources = {}  # element written: element read
        for access, value in turn.stores:
            is_byte = isinstance(value, ByteTable)
            if is_byte and bytes(value.cases) != IDENTITY:
                raise UnreadableLoop("a shuffle that changes the bytes")
            if not is_byte and value not in [made_up for _, made_up in turn.loads]:
                raise UnreadableLoop("a shuffle that changes the table")
            load = value.load if is_byte else [made_up for _, made_up in turn.loads].index(value)
            sources[element(access)] = places[load]
        if picked not in places or sources != {places[0]: places[1], places[1]: places[0]}:
            raise UnreadableLoop("not an exchange with the picked element")
        return places[1] if places[0] == picked else places[0]

    def apply(self, work: Work) -> None:
        values = bytearray(work.data) if self.on_bytes else work.table
        place, divisor = self.line[0], self.divisor[0]
        for output in self.generator.outputs(self.turns):
            picked = output % divisor
            values[place], values[picked] = values[picked], values[place]
            place += self.line[1]
            divisor += self.divisor[1]
        if self.on_bytes:
            work.data = bytes(values)

    def describe(self) -> tuple:
        return ("shuffle bytes" if self.on_bytes else "shuffle", *self.generator.describe())
