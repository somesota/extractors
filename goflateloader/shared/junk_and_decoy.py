"""The strings of the junk (filler code copied into most functions) and of the decoy (the harmless program that runs
after the handover). They link files that were built from the same template.

The builder writes one block of filler, the junk unit, and copies it many times. Each copy uses the same strings.
"""

import hashlib
from collections import Counter
from collections import defaultdict

from .go_strings import StringTable
from .loader_code import LoaderCode

MIN_STRING_BYTES = 3  # shorter ones are digits and separators of the printing code
SKETCH_SIZE = 8


def read_junk_and_decoy(code: LoaderCode, warnings: list) -> dict:
    table = StringTable(code.program)
    if not table.sorted_by_length:
        warnings.append("junk, decoy: the string constants are not sorted by length, their lengths are unknown")
        return {}
    junk_uses, decoy_addresses = sort_references(code, table)
    junk = read_strings("junk", set(junk_uses), table, warnings)
    if junk:  # most strings are used once per copy of the junk unit, so the usual number of uses is the number of copies
        junk["copies"] = Counter(junk_uses.values()).most_common(1)[0][0]
    return {"junk": junk, "decoy": read_strings("decoy", decoy_addresses, table, warnings)}


def sort_references(code: LoaderCode, table: StringTable) -> tuple[dict, set]:
    """Addresses of the junk strings, with their number of uses, and addresses of the decoy strings."""
    own = code.program.own
    loader = code.functions_before_handover()
    users = defaultdict(set)
    uses: Counter = Counter()
    decoy = set()
    for start, facts in own.items():
        for address, target in facts.references:
            target = table.headers.get(target, target)
            if not table.is_inside(target):
                continue
            users[target].add(start)
            uses[target] += 1
            if start not in loader and (start != code.host or address > code.handover_address):
                decoy.add(target)
    junk = {target: uses[target] for target in users if len(users[target]) > len(own) / 2}
    return junk, decoy - junk.keys()


def read_strings(name: str, addresses: set, table: StringTable, warnings: list) -> dict:
    lengths = {address: table.length(address) for address in addresses}
    unread = sum(1 for length in lengths.values() if length is None)
    if unread:
        warnings.append(f"{name}: partial, {unread} of {len(lengths)} strings have no proven length")
    texts = {table.file.read(a, n).decode("utf-8") for a, n in lengths.items() if n and n >= MIN_STRING_BYTES}
    if not texts:
        warnings.append(f"{name}: no string found")
        return {}
    return describe_strings(texts)


def describe_strings(strings: set) -> dict:
    """The sorted strings, the hash of the exact set, and a sketch that survives a small edit.

    The sketch is the smallest hashes of the single strings: adding, removing or changing one string changes one entry
    at most, so two builds of one template share nearly all of it.
    """
    ordered = sorted(strings)
    return {
        "strings": ordered,
        "set_sha256": digest("\0".join(ordered)),
        "sketch": sorted(digest(text)[:16] for text in ordered)[:SKETCH_SIZE],
    }


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
