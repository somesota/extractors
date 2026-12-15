"""What the steps have in common: some turns of the loop, and the places that they read and write.

A worked example is at the top of decoder_reader.py.
"""

from array import array
from dataclasses import dataclass
from dataclasses import field

from .loop import Loop
from .numbers import MASK_64
from .numbers import UnreadableLoop
from .turn import Access
from .turn import Turn

SLOW_STEP = 8  # cost of a step that goes byte by byte; 1 is the cost of a translation of the whole payload
IDENTITY = bytes(range(256))
PROBED_TURNS = 64
PROBE_STATES = [(0x9E3779B97F4A7C15 * k ^ 0x5851F42D4C957F2D) & MASK_64 for k in range(1, PROBED_TURNS + 5)]


@dataclass
class Work:
    """What the steps change: the payload, and the index table when there is one."""

    data: bytes
    table: array = field(default_factory=lambda: array("I"))


def shape(turn: Turn) -> tuple:
    """Widths of the places read and written in a turn, and whether a generator runs: what tells the steps apart."""
    loads = tuple(sorted(access.width for access, _ in turn.loads))
    stores = tuple(sorted(access.width for access, _ in turn.stores))
    return loads, stores, turn.loop.state_register is not None


def probe_turns(loop: Loop, turns: int) -> list[Turn]:
    """Turns spread over the loop, each with another state of the generator. Enough to tell a formula from another."""
    indexes = [*range(PROBED_TURNS), turns // 3, turns // 2, turns - 2, turns - 1]
    if loop.state_register is None:
        return [loop.turn(index) for index in indexes]
    limit = (1 << loop.state_bits) - 1
    return [loop.turn(index, state & limit) for index, state in zip(indexes, PROBE_STATES)]


def fit_line(probes: list[Turn], values: list, turns: int, limit: int) -> tuple:
    """(first, step) of values that move by a constant from turn to turn, all of them between 0 and the limit."""
    first, step = values[0], values[1] - values[0]
    if any(value != first + step * turn.index for turn, value in zip(probes, values)):
        raise UnreadableLoop("places not in a line")
    if min(first, first + step * (turns - 1)) < 0 or max(first, first + step * (turns - 1)) >= limit:
        raise UnreadableLoop("outside the buffer")
    return first, step


def element(access: Access) -> int:
    """Index of an element in its table."""
    if access.offset % access.width:
        raise UnreadableLoop("elements not aligned")
    return access.offset // access.width


def slice_of(line: tuple, turns: int, first: int = 0, period: int = 1) -> slice:
    """The places of a line in the turns first, first + period, and so on."""
    start, step = line[0] + line[1] * first, line[1] * period
    end = start + step * turns
    return slice(start, end if end >= 0 else None, step)
