#!/usr/bin/env python3
"""
innosetup7_crypto.py -- PBKDF2-HMAC-SHA256 key derivation and (X)ChaCha20
encryption/decryption, matching Inno Setup 7.x's own implementation
byte-for-byte (Components/PBKDF2.pas and Components/ChaCha20.pas in
jrsoftware/issrc). Used by innosetup7_format.py to decrypt per-file chunk
data once a key is known. This module itself never guesses a password.

PBKDF2: standard HMAC-SHA256-based PBKDF2 (Python's hashlib implements this
directly) -- the only Inno-specific detail is that the password string is
hashed as its raw UTF-16LE bytes (Delphi's native in-memory string
encoding), not UTF-8 or ANSI.

XChaCha20: HChaCha20 subkey derivation (the first 16 bytes of a 24-byte
nonce, run through ChaCha20's core permutation, taking words 0-3 and 12-15
of the *unmixed* output) feeding a standard ChaCha20 stream cipher using
the derived subkey and the nonce's remaining 8 bytes, with a 64-bit block
counter (not the 32-bit/96-bit-nonce IETF variant) -- this exact
construction, hand-verified against the reference Pascal source line by
line, not assumed from a generic "XChaCha20" library (none of Python's
common crypto packages implement this specific counter convention out of
the box).
"""

import struct
from typing import List, Optional

MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    x &= MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32


def _quarter_round(s: List[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASK32
    s[d] ^= s[a]
    s[d] = _rotl32(s[d], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] ^= s[c]
    s[b] = _rotl32(s[b], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] ^= s[a]
    s[d] = _rotl32(s[d], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] ^= s[c]
    s[b] = _rotl32(s[b], 7)


def _chacha20_permute(state: List[int]) -> List[int]:
    """The 20-round (10 double-round) ChaCha20 core permutation, returned
    WITHOUT adding the original state back in -- this pre-feedforward value
    is what HChaCha20 needs; chacha20_block() adds the feedforward itself."""
    s = list(state)
    for _ in range(10):
        _quarter_round(s, 0, 4, 8, 12)
        _quarter_round(s, 1, 5, 9, 13)
        _quarter_round(s, 2, 6, 10, 14)
        _quarter_round(s, 3, 7, 11, 15)
        _quarter_round(s, 0, 5, 10, 15)
        _quarter_round(s, 1, 6, 11, 12)
        _quarter_round(s, 2, 7, 8, 13)
        _quarter_round(s, 3, 4, 9, 14)
    return s


def _init_state(key: bytes, nonce: bytes, counter: int) -> List[int]:
    """Matches ChaCha20InitCtx: nonce must be 8 or 12 bytes. For an 8-byte
    nonce (Inno's XChaCha20 inner call always uses this), the counter is a
    full 64-bit value split across words 12/13 (words 14/15 hold the
    nonce) -- the "count64" convention, not the 96-bit-nonce/32-bit-counter
    IETF variant."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    state = [0] * 16
    state[0], state[1], state[2], state[3] = 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
    state[4:12] = struct.unpack("<8I", key)
    if len(nonce) == 12:
        state[12] = counter & MASK32
        state[13], state[14], state[15] = struct.unpack("<3I", nonce)
    elif len(nonce) == 8:
        state[12] = counter & MASK32
        state[13] = (counter >> 32) & MASK32
        state[14], state[15] = struct.unpack("<2I", nonce)
    else:
        raise ValueError("nonce must be 8 or 12 bytes")
    return state


def _chacha20_block(state: List[int]) -> bytes:
    permuted = _chacha20_permute(state)
    out = [(permuted[i] + state[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_keystream(key: bytes, nonce8: bytes, counter: int, num_bytes: int) -> bytes:
    """Generate `num_bytes` of raw ChaCha20 keystream starting at block
    `counter` (i.e. byte offset counter*64), using an 8-byte nonce and a
    64-bit block counter (Inno's "count64" mode)."""
    out = bytearray()
    block_counter = counter
    while len(out) < num_bytes:
        state = _init_state(key, nonce8, block_counter)
        out += _chacha20_block(state)
        block_counter += 1
    return bytes(out[:num_bytes])


def chacha20_crypt(key: bytes, nonce8: bytes, data: bytes, counter: int = 0) -> bytes:
    """XOR `data` with the ChaCha20 keystream -- encryption and decryption
    are the same operation for a stream cipher."""
    ks = chacha20_keystream(key, nonce8, counter, len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20 subkey derivation: run the ChaCha20 permutation over
    (constants, key, nonce) and take words 0-3 and 12-15 of the *unmixed*
    output (no feedforward addition) as the 32-byte subkey."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("key must be 32 bytes, nonce16 must be 16 bytes")
    state = [0] * 16
    state[0], state[1], state[2], state[3] = 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
    state[4:12] = struct.unpack("<8I", key)
    # ChaCha20InitCtx(ctx, Key, KeyLength, NonceBytes[4], 12, PCardinal(NonceBytes)^):
    # words 12 = the nonce's own first 4 bytes read as a Cardinal (used as the
    # "counter"), words 13-15 = the nonce's remaining 12 bytes.
    state[12] = struct.unpack("<I", nonce16[0:4])[0]
    state[13], state[14], state[15] = struct.unpack("<3I", nonce16[4:16])
    permuted = _chacha20_permute(state)
    return struct.pack("<4I", *permuted[0:4]) + struct.pack("<4I", *permuted[12:16])


def xchacha20_crypt(key: bytes, nonce24: bytes, data: bytes, counter: int = 0) -> bytes:
    """XChaCha20: derive a subkey via HChaCha20 from the first 16 bytes of
    the 24-byte nonce, then run standard ChaCha20 (64-bit counter, 8-byte
    nonce) with that subkey and the nonce's remaining 8 bytes."""
    if len(nonce24) != 24:
        raise ValueError("nonce24 must be 24 bytes")
    subkey = hchacha20(key, nonce24[0:16])
    return chacha20_crypt(subkey, nonce24[16:24], data, counter)


def pbkdf2_key(password: str, salt: bytes, iterations: int, key_length: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256, hashing the password as its raw UTF-16LE bytes
    (Delphi's native String encoding) -- see PBKDF2.pas's StringToBytes."""
    import hashlib
    password_bytes = password.encode("utf-16-le")
    return hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iterations, dklen=key_length)


def build_password_test_nonce(base_nonce: bytes) -> bytes:
    """Shared.EncryptionFunc.pas's InitCryptContext(..., Typ=sccPasswordTest, ...):
    XOR the base nonce's RandomXorFirstSlice (bytes 8:12, an Int32) with the
    sentinel -1 (sccPasswordTest is ordinal 0 of TSpecialCryptContextType,
    so SpecialFirstSlice = -1-(0-0) = -1); RandomXorStartOffset (bytes 0:8)
    is XORed with 0 (StartOffset=0 for this special context), i.e. left
    unchanged."""
    if len(base_nonce) != 24:
        raise ValueError("base_nonce must be 24 bytes")
    start_offset = struct.unpack_from("<q", base_nonce, 0)[0]  # XOR 0 -- unchanged
    first_slice = struct.unpack_from("<i", base_nonce, 8)[0]
    remaining = base_nonce[12:24]
    new_first_slice = (first_slice ^ (-1)) & 0xFFFFFFFF
    new_first_slice = struct.unpack("<i", struct.pack("<I", new_first_slice))[0]
    return struct.pack("<qi", start_offset, new_first_slice) + remaining


def build_chunk_nonce(base_nonce: bytes, start_offset: int, first_slice: int) -> bytes:
    """Setup.FileExtractor.pas's SeekTo/InitDecryption: XOR the base nonce's
    RandomXorStartOffset with this chunk's file offset, and its
    RandomXorFirstSlice with this chunk's slice index."""
    if len(base_nonce) != 24:
        raise ValueError("base_nonce must be 24 bytes")
    base_start = struct.unpack_from("<q", base_nonce, 0)[0]
    base_slice = struct.unpack_from("<i", base_nonce, 8)[0]
    remaining = base_nonce[12:24]
    new_start = (base_start ^ start_offset) & 0xFFFFFFFFFFFFFFFF
    new_start = struct.unpack("<q", struct.pack("<Q", new_start))[0]
    new_slice = (base_slice ^ first_slice) & 0xFFFFFFFF
    new_slice = struct.unpack("<i", struct.pack("<I", new_slice))[0]
    return struct.pack("<qi", new_start, new_slice) + remaining


def test_password(password: str, salt: bytes, iterations: int, base_nonce: bytes, expected_password_test: int) -> Optional[bytes]:
    """Returns the derived 32-byte key if `password` is correct, else None."""
    key = pbkdf2_key(password, salt, iterations)
    nonce = build_password_test_nonce(base_nonce)
    actual = xchacha20_crypt(key, nonce, b"\x00\x00\x00\x00")
    actual_int = struct.unpack("<i", actual)[0]
    if actual_int == expected_password_test:
        return key
    return None
