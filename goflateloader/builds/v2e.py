"""V2e: the bytes are masked by one random generator, and shuffled by a second one.

The decoder copies the payload to the stack. The builder made three numbers from one key: the first values (seeds) of
both generators, and how many letters to cut at the end. They are in the code, and a seed gives the key back.
"""

from typing import Iterator
from typing import Optional

from ..shared.payload_copy import PayloadCopy
from ..shared.payload_copy import numbers_in

BUILDS = ("V2e",)
ALGORITHM = "generator stream, shuffle by a second generator"
MODULUS = 1 << 32
STREAM = (0x41C64E6D, 0x3039, 24)  # multiplier, increment, bits dropped from each value
SHUFFLE = (0x19660D, 0x3C6EF35F, 16)
CONSTANTS = [*STREAM, *SHUFFLE]
SHUFFLE_FACTOR = 0x9E3779B1  # how the key is turned into the seed of the shuffle


def stream_seed(key: int) -> int:
    return (key * 0x9E37 + 7) % MODULUS


def shuffle_seed(key: int) -> int:
    return (key * SHUFFLE_FACTOR + 1) % MODULUS


def letters_to_cut(key: int) -> int:
    return key % 16 + 1


def read_key(copy: PayloadCopy) -> Optional[int]:
    """Turn each number of the code back into a key. The right key gives the two other numbers, which must be there."""
    numbers = numbers_in(copy.listing)
    for number in sorted(numbers):
        key = (number - 1) * pow(SHUFFLE_FACTOR, -1, MODULUS) % MODULUS
        if stream_seed(key) in numbers and len(copy.data) - letters_to_cut(key) in numbers:
            return key
    return None


def generate(seed: int, multiplier: int, increment: int, dropped_bits: int) -> Iterator[int]:
    """The values of a linear congruential generator."""
    state = seed
    while True:
        state = (state * multiplier + increment) % MODULUS
        yield state >> dropped_bits


def decode_bytes(data: bytes, key: int) -> bytes:
    masked = zip(data, generate(stream_seed(key), *STREAM))
    unmasked = bytes([(byte - mask) & 0xFF for byte, mask in masked])

    places = list(range(len(data)))
    picks = generate(shuffle_seed(key), *SHUFFLE)
    for i in range(len(data) - 1, 0, -1):
        j = next(picks) % (i + 1)
        places[i], places[j] = places[j], places[i]

    payload = bytearray(len(data))
    for place, byte in zip(places, unmasked):
        payload[place] = byte
    return bytes(payload[: len(data) - letters_to_cut(key)])


def describe_key(key: int, trailing_letters: int) -> dict:
    """The decoder has removed the random letters itself: those that are left belong to the payload."""
    seeds = {"stream": f"{stream_seed(key):08x}", "shuffle": f"{shuffle_seed(key):08x}", "cut": letters_to_cut(key)}
    return {"key": key, "padding_matches_key": "not applicable", "details": {"seeds": seeds}}
