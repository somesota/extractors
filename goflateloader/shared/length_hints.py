"""Where the code loads the address of a string, its length is close: in the next argument, or in the same block.

Go passes a string as address and length, in two consecutive registers (x64) or stack slots (x86).
"""

import re
from collections import Counter
from dataclasses import dataclass
from dataclasses import field

NUMBER = r"(0x[0-9a-f]+|\d+)"
STORED_CONSTANT = re.compile(rf"(.+), {NUMBER}$")
STACK_STORE = re.compile(rf"[dq]word ptr \[[er]sp(?: \+ {NUMBER})?\], (.+)$")
LENGTH_REGISTER = {
    "rax": "ebx", "rbx": "ecx", "rcx": "edi", "rdi": "esi", "rsi": "r8d", "r8": "r9d", "r9": "r10d", "r10": "r11d",
}  # fmt: skip
BLOCK_WINDOW = 12  # instructions read on each side of a reference, inside its basic block


@dataclass
class LengthHints:
    """Lengths seen beside the references to one address."""

    argument: Counter = field(default_factory=Counter)  # in the slot that follows the address
    nearby: set = field(default_factory=set)  # anywhere in the same basic block


def same_block(instructions: list, index: int) -> tuple[list, list]:
    """The instructions before one (nearest first) and after it, up to a jump or a call."""
    before: list = []
    for instruction in reversed(instructions[max(0, index - BLOCK_WINDOW) : index]):
        if instruction[2][0] == "j" or instruction[2] == "call":
            break
        before.append(instruction)
    after: list = []
    for instruction in instructions[index + 1 : index + 1 + BLOCK_WINDOW]:
        if instruction[2][0] == "j" or instruction[2] == "call":
            break
        after.append(instruction)
    return before, after


def collect_length_hints(instructions: list, index: int, word: int, hints: LengthHints) -> None:
    """Note the constants that may be the length of the string whose address instruction `index` loads."""
    register = instructions[index][3].split(",")[0]
    before, after = same_block(instructions, index)
    slot = None
    for instruction in after:
        store = STACK_STORE.match(instruction[3]) if instruction[2] == "mov" else None
        if not store:
            continue
        position = int(store[1] or "0", 0)
        if store[2] == register:
            slot = position
        elif slot is not None and position == slot + word and store[2][0].isdigit():
            hints.argument[int(store[2], 0)] += 1
    for instruction in before + after:
        constant = STORED_CONSTANT.match(instruction[3]) if instruction[2] == "mov" else None
        if constant and word == 8 and constant[1] == LENGTH_REGISTER.get(register):
            hints.argument[int(constant[2], 0)] += 1
        elif constant:
            hints.nearby.add(int(constant[2], 0))
