"""The operations that the decoders are made of. Each one works on the whole payload."""

from typing import Callable


def change_bytes(data: bytes, new_value: Callable[[int, int], int]) -> bytes:
    """Replace each byte by new_value(byte, i), modulo 256, where i is its index.

    Every formula of the decoders depends on i modulo 256 only, so the bytes 0, 256, 512... change together.
    """
    result = bytearray(data)
    for i in range(256):
        new_values = bytes(new_value(byte, i) & 0xFF for byte in range(256))
        result[i::256] = result[i::256].translate(new_values)
    return bytes(result)


def rotate_left(data: bytes, bits: int) -> bytes:
    """Rotate the bits of each byte."""
    return data.translate(bytes((byte << bits | byte >> (8 - bits)) & 0xFF for byte in range(256)))


def reverse(data: bytes) -> bytes:
    return data[::-1]


def swap_pairs(data: bytes) -> bytes:
    """Exchange the bytes 0 and 1, 2 and 3... A last odd byte stays."""
    result = bytearray(data)
    end = len(data) & ~1
    result[0:end:2], result[1:end:2] = data[1:end:2], data[0:end:2]
    return bytes(result)


def swap_halves(data: bytes) -> bytes:
    """Exchange the two halves. A last odd byte stays."""
    half = len(data) // 2
    return data[half : 2 * half] + data[:half] + data[2 * half :]
