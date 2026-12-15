"""Steps with an index table, and the shorter length that the decoder returns."""

from array import array
from dataclasses import dataclass
from itertools import repeat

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


@dataclass
class IndexTable:
    """A table that holds the numbers 0, 1, 2 and so on, or another line of numbers."""

    line: tuple
    turns: int
    cost = 1

    @staticmethod
    def fits(turn: Turn) -> bool:
        return shape(turn) in (((), (4,), False), ((), (8,), False))

    @classmethod
    def read(cls, loop: Loop, turns: int) -> "IndexTable":
        probes = probe_turns(loop, turns)
        if fit_line(probes, [element(turn.stores[0][0]) for turn in probes], turns, loop.length) != (0, 1):
            raise UnreadableLoop("a table that is not filled in order")
        return cls(fit_line(probes, [turn.stores[0][1] for turn in probes], turns, loop.length), turns)

    def apply(self, work: Work) -> None:
        first, step = self.line
        work.table = array("I", range(first, first + step * self.turns, step) if step else repeat(first, self.turns))

    def describe(self) -> tuple:
        return ("index table",) if self.line == (0, 1) else ("index table", *self.line)


@dataclass
class TableMove:
    """The bytes go to the places that the table names, or come from them."""

    scatter: bool
    table_line: tuple
    data_line: tuple
    turns: int
    cost = SLOW_STEP

    @staticmethod
    def fits(turn: Turn) -> bool:
        return shape(turn) in (((1, 4), (1,), False), ((1, 8), (1,), False))

    @classmethod
    def read(cls, loop: Loop, turns: int) -> "TableMove":
        probes = probe_turns(loop, turns)
        if any(not isinstance(v, ByteTable) or bytes(v.cases) != IDENTITY for v in (t.stores[0][1] for t in probes)):
            raise UnreadableLoop("a move by the table that changes the bytes")
        named = [next((access, index) for access, index in turn.loads if index is not None) for turn in probes]
        read_at = [next(access.offset for access, index in turn.loads if index is None) for turn in probes]
        written_at = [turn.stores[0][0].offset for turn in probes]
        indexes = [index for _, index in named]
        if indexes not in (read_at, written_at):
            raise UnreadableLoop("the table is used in an unknown way")
        scatter = indexes == written_at
        table_line = fit_line(probes, [element(access) for access, _ in named], turns, loop.length)
        data_line = fit_line(probes, read_at if scatter else written_at, turns, loop.length)
        if not table_line[1] or not data_line[1]:
            raise UnreadableLoop("always the same place")
        return cls(scatter, table_line, data_line, turns)

    def apply(self, work: Work) -> None:
        places = work.table[slice_of(self.table_line, self.turns)]
        result = bytearray(len(work.data))
        if self.scatter:
            for place, byte in zip(places, work.data[slice_of(self.data_line, self.turns)]):
                result[place] = byte
        else:
            result[slice_of(self.data_line, self.turns)] = bytes(map(work.data.__getitem__, places))
        work.data = bytes(result)

    def describe(self) -> tuple:
        return ("scatter" if self.scatter else "gather",)


@dataclass
class Cut:
    """The decoder returns a shorter length than the data: the last bytes are dropped."""

    returned_length: int
    dropped: int
    cost = 0

    def apply(self, work: Work) -> None:
        work.data = work.data[: self.returned_length]

    def describe(self) -> tuple:
        return "cut", self.dropped
