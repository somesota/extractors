"""A step that changes or moves the bytes, where the only number that plays a part is the index."""

from dataclasses import dataclass

from .loop import Loop
from .numbers import ByteTable
from .numbers import UnreadableLoop
from .numbers import rotate_left
from .places import IDENTITY
from .places import Work
from .places import fit_line
from .places import shape
from .places import slice_of
from .turn import Turn

PERIOD = 256  # turns after which the values of a byte pass repeat


@dataclass
class Move:
    """Bytes read at one place and stored at another, in each turn, and their new values."""

    load: tuple  # first offset and step
    store: tuple
    tables: list  # the 256 new values of a byte, for the turns 0 to 255; then they repeat


@dataclass
class BytePass:
    """Bytes are changed or moved, and the only number that plays a part is the index."""

    turns: int
    moves: list
    length: int
    cost = 1

    @staticmethod
    def fits(turn: Turn) -> bool:
        loads, stores, generator = shape(turn)
        return not generator and bool(loads) and set(loads + stores) == {1}

    @classmethod
    def read(cls, loop: Loop, turns: int) -> "BytePass":
        """Follow the first 256 turns and some later ones: they must continue the first."""
        followed = [loop.turn(index) for index in range(PERIOD)]
        followed += [loop.turn(index) for index in (PERIOD + 7, turns // 2, turns - 2, turns - 1)]
        moves = []
        for k, (store, value) in enumerate(followed[0].stores):
            if not isinstance(value, ByteTable):
                raise UnreadableLoop("stores a constant")
            loads, stores, tables = cls.follow_store(followed, k, value.load)
            load_line = fit_line(followed, [access.offset for access in loads], turns, loop.length)
            store_line = fit_line(followed, [access.offset for access in stores], turns, loop.length)
            if not load_line[1] or not store_line[1]:
                raise UnreadableLoop("always the same place")
            moves.append((Move(load_line, store_line, tables), loads[0].buffer, store.buffer))
        for move, read_from, _ in moves:
            written = [other.store for other, _, buffer in moves if buffer == read_from]
            if any(reads_earlier_result(move.load, line, turns) for line in written):
                raise UnreadableLoop("a turn that depends on an earlier one")
        return cls(turns, [move for move, _, _ in moves], loop.length)

    @staticmethod
    def follow_store(followed: list[Turn], k: int, load: int) -> tuple:
        """Where the k-th store of each turn reads and writes, and its values, which must repeat after 256 turns."""
        values = [turn.stores[k][1] if k < len(turn.stores) else None for turn in followed]
        if any(not isinstance(value, ByteTable) or value.load != load for value in values):
            raise UnreadableLoop("turns that differ")
        tables = [bytes(value.cases) for value in values]
        if any(table != tables[turn.index % PERIOD] for turn, table in zip(followed, tables)):
            raise UnreadableLoop("values that do not repeat")
        return [turn.loads[load][0] for turn in followed], [turn.stores[k][0] for turn in followed], tables[:PERIOD]

    def apply(self, work: Work) -> None:
        """Turns with the same table are done together."""
        result = bytearray(work.data)
        for move in self.moves:
            period = 1 if all(table == move.tables[0] for table in move.tables) else PERIOD
            for first in range(min(period, self.turns)):
                turns = len(range(first, self.turns, period))
                read = work.data[slice_of(move.load, turns, first, period)]
                result[slice_of(move.store, turns, first, period)] = read.translate(move.tables[first])
        work.data = bytes(result)

    def describe(self) -> tuple:
        """Kind of the pass, then its numbers: multiplier of the index and constant, or number of bits."""
        if len(self.moves) == 1 and self.moves[0].load == self.moves[0].store == (0, 1) and self.turns == self.length:
            return describe_values(self.moves[0].tables)
        if any(table != IDENTITY for move in self.moves for table in move.tables) or len(self.moves) != 2:
            return ("other",)
        (load, store), (other_load, other_store) = ((move.load, move.store) for move in self.moves)
        half = self.length // 2
        if (load, store) != (other_store, other_load) or self.turns != half:
            return ("other",)
        places = {load, store}
        exchanges = {
            "reverse": {(0, 1), (self.length - 1, -1)},
            "swap pairs": {(0, 2), (1, 2)},
            "swap halves": {(0, 1), (half, 1)},
        }
        return (next((name for name, expected in exchanges.items() if places == expected), "other"),)


def describe_values(tables: list) -> tuple:
    """The operation that gives these values: a rotation, an addition or an XOR, with the index or without."""
    for bits in range(1, 8):
        rotated = bytes(rotate_left(byte, bits, 8) for byte in range(256))
        if all(table == rotated for table in tables):
            return "rotate left", bits
    first, second = tables[0][0], tables[1][0]
    multiplier = (second - first) & 0xFF
    added = [bytes((byte + multiplier * i + first) & 0xFF for byte in range(256)) for i in range(PERIOD)]
    if tables == added:
        return "add", multiplier, first
    multiplier = second ^ first
    mixed = [bytes(byte ^ first ^ (multiplier * i & 0xFF) for byte in range(256)) for i in range(PERIOD)]
    if tables == mixed:
        return "xor", multiplier, first
    return ("other",)


def reads_earlier_result(load: tuple, store: tuple, turns: int) -> bool:
    """Whether a turn reads a byte that an earlier turn stored, for places that move at the same speed."""
    distance, step = load[0] - store[0], store[1]
    if abs(load[1]) != abs(step):
        return True  # not decided: refused
    if distance % step:
        return False
    if load[1] == step:  # the turn that wrote the byte is always the same number of turns away
        return -turns < distance // step < 0
    total = distance // step  # reading turn + writing turn
    return any(0 <= total - reading < reading for reading in {min(turns - 1, total)})
