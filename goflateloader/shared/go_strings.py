"""The Go string constants. They have no terminator: their lengths must be worked out."""

import bisect
from array import array
from typing import Optional

from .go_program import GoProgram

MAX_STRING_BYTES = 4096
MAX_TABLE_GAP_BYTES = 16 * 1024  # between two known strings of the same table


class StringTable:
    """Lengths of the Go string constants.

    They have no terminator, but the linker stores them side by side, sorted by length. The sure lengths of the whole
    program therefore bound the length at every other address, and a wrong candidate falls outside the bounds.
    """

    def __init__(self, program: GoProgram) -> None:
        self.file = program.file
        self.hints = program.length_hints
        self.headers: dict[int, int] = {}  # address of a string header in the data: address of its string
        self.build_ladder()
        if self.sorted_by_length:  # the headers only add strings to a table the code has already located
            self.read_headers()
            self.build_ladder()

    def build_ladder(self) -> None:
        """Keep the lengths that end where another known string starts, and that agree with the order of the table."""
        self.starts = sorted(self.hints)
        pairs = [(address, length) for address in self.starts for length in self.hints[address].argument]
        sure = [(a, n) for a, n in pairs if a + n in self.hints and self.is_text(a, n)]
        self.ladder = largest_cluster(longest_rising_run(sure))
        self.ladder_addresses = [address for address, _ in self.ladder]
        self.sorted_by_length = len(self.ladder) >= 50 and len(self.ladder) > 0.95 * len(sure)

    def read_headers(self) -> None:
        """Find the (address, length) pairs that the data sections hold for strings of the table."""
        first, last = self.ladder_addresses[0], self.ladder_addresses[-1]
        word = self.file.word
        for start, content in self.file.data_sections:
            values = array("Q" if word == 8 else "I", content[: len(content) // word * word])
            for index in [i for i, value in enumerate(values[:-1]) if first <= value <= last]:
                string_address, length = values[index], values[index + 1]
                position = bisect.bisect_right(self.ladder_addresses, string_address)
                high = self.ladder[min(position, len(self.ladder) - 1)][1]
                if self.ladder[position - 1][1] <= length <= high and self.is_text(string_address, length):
                    self.headers[start + index * word] = string_address
                    self.hints[string_address].argument[length] += 1

    def is_text(self, address: int, length: int) -> bool:
        raw = self.file.read(address, length) if 0 < length <= MAX_STRING_BYTES else b""
        try:
            return bool(raw) and all(c.isprintable() or c in "\t\n\r" for c in raw.decode("utf-8"))
        except UnicodeDecodeError:
            return False

    def length(self, address: int) -> Optional[int]:
        """The only length that fits the order of the table, None when there is none or several."""
        index = bisect.bisect_right(self.ladder_addresses, address)
        if not 0 < index < len(self.ladder):
            return None
        low, high = self.ladder[index - 1][1], self.ladder[index][1]
        gap = self.starts[bisect.bisect_right(self.starts, address)] - address
        if low == high:
            found = {low}
        elif low <= gap < 2 * low:
            found = {gap}  # no room for a second string before the next known one
        else:
            candidates = {*self.hints[address].argument, *self.hints[address].nearby}
            found = {n for n in candidates if address + n in self.hints}  # ends where another string starts
        fitting = [n for n in found if low <= n <= min(high, gap) and self.is_text(address, n)]
        return fitting[0] if len(fitting) == 1 else None

    def is_inside(self, address: int) -> bool:
        return bool(self.ladder) and self.ladder_addresses[0] <= address <= self.ladder_addresses[-1]


def longest_rising_run(pairs: list) -> list:
    """The longest selection of (address, length), in address order, whose lengths never decrease."""
    best_lengths: list = []
    best_indexes: list = []
    previous: list = []
    for index, (_, length) in enumerate(pairs):
        position = bisect.bisect_right(best_lengths, length)
        previous.append(best_indexes[position - 1] if position else None)
        best_lengths[position : position + 1] = [length]
        best_indexes[position : position + 1] = [index]
    run = []
    index = best_indexes[-1] if best_indexes else None
    while index is not None:
        run.append(pairs[index])
        index = previous[index]
    return run[::-1]


def largest_cluster(pairs: list) -> list:
    """The largest group of (address, length) without a wide gap: the table, without stray hits elsewhere."""
    clusters: list = [[]]
    for pair in pairs:
        if clusters[-1] and pair[0] - clusters[-1][-1][0] > MAX_TABLE_GAP_BYTES:
            clusters.append([])
        clusters[-1].append(pair)
    return max(clusters, key=len)
