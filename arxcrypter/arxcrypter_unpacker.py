#!/usr/bin/env python3
"""ArxCrypter x64 stub unpacker: decrypts the PE64 the stub carries in its .data section.

Standalone core: class ``ArxCrypter`` (the recipe), ``extract()`` and the generic ``unpack()`` entry with its command
line. The MACO wrapper beside it (``arxcrypter_maco_unpacker.py``) exposes it to the unpacker service. Static only:
the input and the child are read and written as data, never run.

    python3 -I arxcrypter_unpacker.py FILE --output-dir DIR [--verbose]

Prints the UnpackResult as JSON on stdout; the child is written to DIR/<sha256>. How the stub hides its payload is
explained once in README.md.

Recipe (shape first: no offset, length, key or constant is hardcoded):
1. find the stub's decrypt-and-run call site by its code shape: ``memcpy(buffer, ciphertext, length)`` then
   ``decrypt(buffer, length, key, key_length)``; capstone reads the length, the key length and the two RIP-relative
   addresses (ciphertext, key) and the target of the decrypt call;
2. find the cipher's two 32-byte constant blocks C0 and C1: the only two RIP-relative ``lea`` targets of the cipher
   function that sit 32 bytes apart (C1 right after C0);
3. read key, ciphertext, C0 and C1 by RVA with pefile;
4. decrypt with the stub's custom stream cipher (pure Python, about 17 s per MB);
5. keep the result only if it is a PE32+ AMD64 whose last section ends exactly at the buffer end.
Exit codes: 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

import capstone
import pefile


# ----------------------------------------------------------------------------------------------------------------------
# PER-UNPACKER block: the only part that differs between unpackers.
# ----------------------------------------------------------------------------------------------------------------------
UNPACKER_NAME = "arxcrypter"  # internal family name, lowercase; also the prefix of UNPACKER_<NAME>_* limits
UNPACKER_VERSION = "2.0.0"
CHILD_TAGS = ["unpacker:arxcrypter"]  # on every recovered child
PARENT_TAGS_ALLOWED = ["packer:arxcrypter"]  # every tag extract() may return; the service drops any other
CHILD_RELATION = "decrypted"  # the child is the decrypted .data blob
MAGIC_PREFIX = b"MZ"  # the stub is a PE32+; the real gate is the call site and the constant pair
MIN_INPUT_BYTES = 1024  # PE headers plus a little code; the known stub is 1.9 MB
DEFAULT_MAX_CHILDREN = 1  # one payload per stub
DEFAULT_TIMEOUT_SECONDS = 240  # unused by this module (no external tool); kept for the generic Limits

# The decrypt-and-run call site of the stub (VirtualAlloc'ed buffer in rax, then rbx):
#   mov r8d, length; lea rdx, [rip+ciphertext]; mov rcx, rax; call memcpy;
#   mov r9d, key_length; lea r8, [rip+key]; mov edx, length; mov rcx, rbx; call decrypt
DECRYPT_CALL_SITE = re.compile(
    rb"\x41\xb8....\x48\x8d\x15....\x48\x8b\xc8\xe8....\x41\xb9....\x4c\x8d\x05....\xba....\x48\x8b\xcb\xe8....",
    re.DOTALL,
)
CALL_SITE_INSTRUCTIONS = 9
CIPHER_SCAN_BYTES = 0x1000  # the cipher function loads both constant blocks within its first 0x1000 bytes
CONSTANT_BLOCK_BYTES = 32  # C0 and C1, 32 bytes each, C1 stored right after C0
MAX_KEY_BYTES = 0x1000  # bound of the key length immediate (the known build uses 0x80)
MAX_CIPHERTEXT_BYTES = 16 * 1024 * 1024  # bound of the length immediate: pure Python, about 17 s per MB
CHILD_NAME = "arxcrypter-payload.bin"  # a label, not a path
PE32_PLUS_MAGIC = 0x20B


class NotApplicable(Exception):
    """The input is not something this unpacker handles (normal and frequent: stay quiet)."""


class ExtractionFailed(Exception):
    """The input looks like ours but the tool failed (error, timeout): logged, no child."""


@dataclass
class CallSite:
    """What the stub passes to its decrypt function, as image RVAs and lengths."""

    ciphertext_rva: int
    length_bytes: int
    key_rva: int
    key_length_bytes: int
    cipher_function_rva: int


class ArxCrypter:
    """One ArxCrypter stub, read as data: its decrypt call site, the cipher constants and the encrypted payload."""

    def __init__(self, data: bytes) -> None:
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as error:
            raise NotApplicable(f"not a PE: {error}") from error
        is_amd64 = self.pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]
        if not is_amd64 or self.pe.OPTIONAL_HEADER.Magic != PE32_PLUS_MAGIC:
            raise NotApplicable("not a PE32+ AMD64 image")
        self.data = data
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembler.detail = True
        self.disassembler.skipdata = True  # keep walking over a byte capstone cannot decode

    # ---- 1. Call site: length, ciphertext, key, cipher function -------------------------------
    def find_call_site(self) -> CallSite:
        """The first byte match of DECRYPT_CALL_SITE whose two length immediates agree."""
        for match in DECRYPT_CALL_SITE.finditer(self.data):
            call_site = self.read_call_site(match.start())
            if call_site is not None:
                return call_site
        raise NotApplicable("no memcpy-then-decrypt call site")

    def read_call_site(self, file_offset: int) -> Optional[CallSite]:
        """Decode the nine instructions at ``file_offset``; None if the shape is only a byte coincidence."""
        rva = self.pe.get_rva_from_offset(file_offset)
        if rva is None:
            return None
        window = self.data[file_offset : file_offset + 64]
        instructions = list(self.disassembler.disasm(window, rva, CALL_SITE_INSTRUCTIONS))
        if len(instructions) != CALL_SITE_INSTRUCTIONS:
            return None
        copy_length, key_length, decrypt_length = (instructions[index].operands[1].imm for index in (0, 4, 6))
        if copy_length != decrypt_length or not 0 < key_length <= MAX_KEY_BYTES:
            return None
        return CallSite(
            ciphertext_rva=rip_target(instructions[1]),
            length_bytes=copy_length,
            key_rva=rip_target(instructions[5]),
            key_length_bytes=key_length,
            cipher_function_rva=instructions[8].operands[0].imm,
        )

    # ---- 2. Constant blocks C0 and C1, loaded by the cipher function --------------------------
    def find_cipher_constants(self, cipher_function_rva: int) -> Tuple[bytes, bytes]:
        """C0 and C1: the two RIP-relative lea targets of the cipher function that are 32 bytes apart."""
        code = self.pe.get_data(cipher_function_rva, CIPHER_SCAN_BYTES)
        targets = set()
        for instruction in self.disassembler.disasm(code, cipher_function_rva):
            if instruction.mnemonic == "lea" and instruction.operands[1].mem.base == capstone.x86.X86_REG_RIP:
                targets.add(rip_target(instruction))
        pairs = sorted(rva for rva in targets if rva + CONSTANT_BLOCK_BYTES in targets)
        if len(pairs) != 1:
            raise NotApplicable(f"cipher function: {len(pairs)} constant block pairs, expected one")
        constants = self.read_exact(pairs[0], 2 * CONSTANT_BLOCK_BYTES, "constant blocks")
        return constants[:CONSTANT_BLOCK_BYTES], constants[CONSTANT_BLOCK_BYTES:]

    # ---- 3. Read by RVA -----------------------------------------------------------------------
    def read_exact(self, rva: int, length_bytes: int, what: str) -> bytes:
        """``length_bytes`` of file data at ``rva``; ExtractionFailed if the image holds fewer."""
        try:
            content = self.pe.get_data(rva, length_bytes)
        except pefile.PEFormatError as error:
            raise ExtractionFailed(f"{what} at RVA {rva:#x}: {error}") from error
        if len(content) != length_bytes:
            raise ExtractionFailed(f"{what} at RVA {rva:#x}: {len(content)} of {length_bytes} bytes in the file")
        return content

    # ---- 4-5. Decrypt, keep a complete PE64 ---------------------------------------------------
    def decrypt_payload(self, call_site: CallSite) -> bytes:
        """Read the cipher inputs and decrypt the payload as the stub does before mapping it."""
        if call_site.length_bytes > MAX_CIPHERTEXT_BYTES:
            raise ExtractionFailed(f"ciphertext length {call_site.length_bytes:#x} exceeds the bound")
        c0, c1 = self.find_cipher_constants(call_site.cipher_function_rva)
        key = self.read_exact(call_site.key_rva, call_site.key_length_bytes, "key")
        ciphertext = self.read_exact(call_site.ciphertext_rva, call_site.length_bytes, "ciphertext")
        return decrypt_payload(ciphertext, key, c0, c1)


def rip_target(instruction: capstone.CsInsn) -> int:
    """RVA a RIP-relative memory operand points to (the instruction was decoded at its RVA)."""
    return instruction.address + instruction.size + instruction.operands[1].mem.disp


def check_payload_is_pe64(plaintext: bytes) -> None:
    """The stub maps a PE32+ (it reads 8-byte ImageBase): AMD64, last section ending at the buffer end."""
    try:
        payload = pefile.PE(data=plaintext, fast_load=True)
    except pefile.PEFormatError as error:
        raise ExtractionFailed(f"decrypted buffer is not a PE: {error}") from error
    if payload.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
        raise ExtractionFailed("decrypted PE is not AMD64")
    raw_end = max((section.PointerToRawData + section.SizeOfRawData for section in payload.sections), default=0)
    if raw_end != len(plaintext):
        raise ExtractionFailed(f"decrypted PE ends at {raw_end:#x}, buffer is {len(plaintext):#x} bytes")


# ---- Cipher: 0x140073BE0(buffer, length, key, key_length) of the stub, reimplemented as data -------------------------
# A custom byte stream cipher: keyed tables and a 1024-byte state (three indices, RC4-like), a forward XOR pass, then
# a second whole-buffer XOR pass that depends on the final state. The state never reads the buffer, so the cipher is
# a pure XOR stream: encrypting and decrypting are the same operation.
MASK8 = 0xFF
MASK32 = 0xFFFFFFFF
# SHA-256 initial values: the sample reuses them to seed its absorb function (the G function).
SHA256_INITIAL_VALUES = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]
ABSORB_ROTATIONS = [7, 11, 13, 17, 19, 23, 29, 31]  # one rotation per word of G
GF256_REDUCTION_POLYNOMIAL = 0x11B
SBOX_AFFINE_CONSTANT = 0x63
STATE_SIZE = 0x400
WARMUP_STEPS = 0x200  # 512-step warm-up

# ---------------------------------------------------------------- primitives
def rotate_left_8(value: int, amount: int) -> int:
    """Rotate an 8-bit value left (amount taken modulo 8)."""
    amount %= 8
    return ((value << amount) | (value >> (8 - amount))) & MASK8


def rotate_right_8(value: int, amount: int) -> int:
    """Rotate an 8-bit value right (amount taken modulo 8)."""
    return rotate_left_8(value, (8 - amount % 8) % 8)


def rotate_left_32(value: int, amount: int) -> int:
    """Rotate a 32-bit value left."""
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def absorb_bytes(data: bytes) -> bytes:
    """The sample's 8x32-bit mixing function G: absorb data, output 32 bytes (LE words).

    Words start at the SHA-256 IVs; each byte updates h0..h7 sequentially, each
    step using the already updated previous word (h7 uses the new h0, its neighbour wraps).
    Odd words: rotl(h ^ b, r) ^ next. Word 0: rotl(h ^ b, r) + next. Words 2, 4, 6:
    rotl(h + b, r) + next.
    """
    words = list(SHA256_INITIAL_VALUES)
    for byte in data:
        for index in range(8):
            neighbour = words[(index + 1) % 8]
            rotation = ABSORB_ROTATIONS[index]
            if index % 2 == 1:
                words[index] = rotate_left_32(words[index] ^ byte, rotation) ^ neighbour
                continue
            if index == 0:
                inner = words[0] ^ byte
            else:
                inner = (words[index] + byte) & MASK32
            words[index] = (rotate_left_32(inner, rotation) + neighbour) & MASK32
    return b"".join(word.to_bytes(4, "little") for word in words)


def gf256_multiply(left: int, right: int) -> int:
    """Multiply in GF(2^8) modulo 0x11B."""
    product = 0
    while right:
        if right & 1:
            product ^= left
        carry = left & 0x80
        left = (left << 1) & MASK8
        if carry:
            left ^= GF256_REDUCTION_POLYNOMIAL & MASK8
        right >>= 1
    return product


def gf256_inverse(value: int) -> int:
    """Inverse in GF(2^8) as value^254 (0 maps to 0), like 0x140074A20."""
    if value == 0:
        return 0
    result = 1
    for _ in range(254):
        result = gf256_multiply(result, value)
    return result


# ---------------------------------------------------------------- 2. derive
@dataclass
class CipherState:
    key: bytes
    c0: bytes
    c1: bytes
    sbox_e: List[int]
    table_f: List[int]
    state_s: List[int]
    table_b: List[int]
    table_a: List[int]
    table_d: List[int]
    lb8: int
    b8: int


def build_sbox_e(key: bytes, c0: bytes, c1: bytes) -> List[int]:
    """Keyed S-box E (0x1400758C0): RC4-style schedule, 8 inverse+affine rounds, dedup."""
    key_length = len(key)
    sbox = list(range(256))
    j = 0
    for step in range(0x400):
        index = step & 0xFF
        current = sbox[index]
        j = (j + key[step % key_length] + c1[step & 31] + c0[step & 31] + current) & MASK8
        sbox[index] = sbox[j]
        sbox[j] = current
    inverses = [gf256_inverse(value) for value in range(256)]
    for round_index in range(8):
        apply_inverse_affine_round(sbox, inverses, round_index, key, c0, c1)
        xor_key_material(sbox, round_index, key, c0, c1)
    return replace_duplicates(sbox)


def apply_inverse_affine_round(sbox, inverses, round_index, key, c0, c1) -> None:
    """One GF inverse + affine step (rotr 2, 5, 7 xor b xor 0x63) with K/C0/C1 bytes."""
    for x in range(256):
        inverted = inverses[sbox[x]]
        sbox[x] = (
            rotate_right_8(inverted, 2)
            ^ rotate_right_8(inverted, 5)
            ^ rotate_right_8(inverted, 7)
            ^ key[(x + 7 * round_index) % len(key)]
            ^ c0[(11 * x) & 31]
            ^ c1[(13 * x) & 31]
            ^ inverted
            ^ SBOX_AFFINE_CONSTANT
        )


def xor_key_material(sbox, round_index, key, c0, c1) -> None:
    """Second half of each E round: XOR K, C0, C1 bytes into every entry."""
    for x in range(256):
        sbox[x] ^= key[(31 * round_index + x) % len(key)]
        sbox[x] ^= c0[(17 * x) & 31]
        sbox[x] ^= c1[(19 * x) & 31]


def replace_duplicates(sbox: List[int]) -> List[int]:
    """Make E a permutation: a repeated value becomes the smallest unused value."""
    used = [False] * 256
    for x in range(256):
        if used[sbox[x]]:
            sbox[x] = used.index(False)
        used[sbox[x]] = True
    return sbox


def build_table_f(key: bytes, c0: bytes, c1: bytes) -> List[int]:
    """32-byte table F (0x140074F90): G(K||C0||C1) then G of that; values below 0x10 get |0x10."""
    first = absorb_bytes(key + c0 + c1)
    second = absorb_bytes(first)
    table = []
    for x in range(32):
        value = (
            first[(x + 13) & 31] * -0x53 + second[(x + 19) & 31] * -0x2B
        ) ^ second[(x + 7) & 31] ^ first[x]
        value &= MASK8
        table.append(value | 0x10 if value < 0x10 else value)
    return table


def build_table_t(key: bytes, c0: bytes, c1: bytes) -> List[int]:
    """256-byte table T (0x140072110): eight G-blocks over K||C0||C1||counter bytes."""
    key_length = len(key)
    total = (key_length & 0x1F) + 0x41 + key_length
    table = [0] * 256
    for block_start in range(0, 0x100, 0x20):
        message = bytearray(key) + c0 + c1
        for count in range(key_length & 0x1F):
            message.append((count + block_start) & MASK8)
        message.extend(bytes(total - len(message)))
        message[total - 1] = (block_start >> 5) & MASK8
        first = absorb_bytes(bytes(message))
        second = absorb_bytes(first)
        for x in range(32):
            mixed = (second[(x + 19) & 31] + first[(x + 13) & 31]) ^ second[(x + 7) & 31] ^ first[x]
            table[block_start + x] = mixed & MASK8
    return table


def build_table_d(table_t: List[int], b8_prime: int, c0: bytes, c1: bytes) -> List[int]:
    """256-byte table D: initial fill from T/C0/C1, then 12 in-place mixing rounds."""
    table_d = [0] * 256
    for u in range(256):
        base = (table_t[u] ^ c1[u & 31] ^ c0[u & 31] ^ u) & MASK8
        inner = (
            (((c0[(u + 2) & 31] >> 2) ^ table_t[(u + 5) & 0xFF]) >> 1)
            ^ ((table_t[(u + 1) & 0xFF] * 0x1D + base) & MASK8)
            ^ ((c1[(u + 3) & 31] << 2) & MASK8)
        ) & MASK8
        table_d[u] = (
            b8_prime
            ^ ((((table_t[(u + 7) & 0xFF] * 0x2E) ^ inner) + c0[(u + 0xB) & 31] * 2) & MASK8)
            ^ (c1[(u + 0xD) & 31] >> 2)
            ^ 0xA7
        ) & MASK8
    for round_index in range(12):
        mix_table_d_round(table_d, table_t, b8_prime, round_index, c0, c1)
    return table_d


def mix_table_d_round(table_d, table_t, b8_prime, round_index, c0, c1) -> None:
    """One in-place mixing round over D (reads entries already updated in this round)."""
    offset = (b8_prime ^ 0xA7) + round_index
    for p in range(256):
        c = p & 31
        w = p + round_index
        folded = (
            table_d[(table_d[(p + 1) & 0xFF] ^ (c0[c] * 0x3F) ^ round_index) & 0xFF]
            ^ table_d[(c1[c] * 0x4A + table_d[w & 0xFF]) & 0xFF]
            ^ table_d[(table_t[p] ^ c0[c] ^ round_index) & 0xFF]
            ^ table_d[(table_t[p] + table_d[p] + offset) & 0xFF]
            ^ table_d[p]
        )
        table_d[p] = (
            b8_prime
            ^ ((folded + table_t[w & 0xFF] * 0x5B) & MASK8)
            ^ (c1[w & 31] >> 1)
            ^ ((c0[w & 31] * 2) & MASK8)
            ^ 0xA7
        ) & MASK8


def build_state_s(table_t, table_d, b8_prime, c0) -> List[int]:
    """1024-byte state S, initial value (0x140072110)."""
    state = [0] * STATE_SIZE
    for u in range(STATE_SIZE):
        t0 = table_t[u & 0xFF]
        t1 = table_t[(u + 1) & 0xFF]
        inner = (b8_prime ^ t0 ^ table_d[u & 0xFF] ^ (u & 0xFF) ^ 0xA7) + t1 * 0x6C
        state[u] = (inner ^ (c0[u & 31] * 0x7D)) & MASK8
    return state


def build_table_b(table_t, table_d, b8_prime, c0, c1) -> List[int]:
    """256-byte side table B (0x140072110)."""
    table_b = [0] * 256
    for u in range(256):
        t0 = table_t[u]
        t1_shifted = table_t[(u + 1) & 0xFF] >> 2
        partial = (
            (((t0 << 3) ^ c0[u & 31]) * 2)
            ^ ((u * -0x61 + table_t[(u + 2) & 0xFF] * -0x72) & MASK8)
            ^ t1_shifted
            ^ ((c1[u & 31] * -0x51) & MASK8)
            ^ table_d[u]
        ) & MASK8
        table_b[u] = (
            b8_prime
            ^ ((partial + table_t[(u + 3) & 0xFF] * -0x50) & MASK8)
            ^ ((table_d[(u + 7) & 0xFF] * -0x2E) & MASK8)
            ^ (table_t[(u + 4) & 0xFF] >> 1)
            ^ ((c0[(u + 5) & 31] * -0x3F) & MASK8)
            ^ ((c1[(u + 6) & 31] << 2) & MASK8)
            ^ 0xA7
        ) & MASK8
    return table_b


def build_table_a(table_t, table_d, table_b, b8_prime, c0, c1) -> List[int]:
    """128-byte side table A (0x140072110)."""
    table_a = [0] * 128
    for u in range(128):
        t1_shifted = table_t[(u + 1) & 0xFF] >> 2
        partial = (
            (((t1_shifted ^ c1[u & 31]) >> 1)
             ^ ((table_t[(u + 2) & 0xFF] << 2) & MASK8)
             ^ ((table_t[u] * -0x1D) & MASK8)
             ^ ((table_d[u] * 0x15) & MASK8)
             ^ ((c0[u & 31] * -0xC) & MASK8))
        ) & MASK8
        table_a[u] = (
            ((((table_d[(u + 6) & 0xFF] >> 1) ^ table_b[u]) >> 1)
             ^ ((table_t[(u + 3) & 0xFF] * 0x26 + partial) & MASK8)
             ^ ((c1[(u + 5) & 31] * 0x59) & MASK8)
             ^ ((c0[(u + 4) & 31] * 0x48) & MASK8)
             ^ (((b8_prime ^ 0xA7) * 0x37) & MASK8))
        ) & MASK8
    return table_a


def derive_state(key: bytes, c0: bytes, c1: bytes) -> CipherState:
    """Build every table of the cipher from K, C0, C1."""
    key_length = len(key)
    table_t = build_table_t(key, c0, c1)
    b8_prime = (
        table_t[0] ^ table_t[0x3F] ^ table_t[0x7F] ^ table_t[0x80]
        ^ table_t[0xC0] ^ table_t[0xFF] ^ (key_length & MASK8)
    )
    table_d = build_table_d(table_t, b8_prime, c0, c1)
    table_b = build_table_b(table_t, table_d, b8_prime, c0, c1)
    lb8 = key[(key_length // 3) % key_length] ^ key[(key_length >> 1) % key_length]
    lb8 ^= key[key_length - 1] ^ key[0]
    return CipherState(
        key=key,
        c0=c0,
        c1=c1,
        sbox_e=build_sbox_e(key, c0, c1),
        table_f=build_table_f(key, c0, c1),
        state_s=build_state_s(table_t, table_d, b8_prime, c0),
        table_b=table_b,
        table_a=build_table_a(table_t, table_d, table_b, b8_prime, c0, c1),
        table_d=table_d,
        lb8=lb8,
        b8=lb8 ^ 0x30,
    )


# ---------------------------------------------------------------- 3. warm up
def warm_up_state(state: CipherState) -> List[int]:
    """512 warm-up steps on S; returns the indices [i, j, k]."""
    s, b, a, d = state.state_s, state.table_b, state.table_a, state.table_d
    key, c0, c1, b8 = state.key, state.c0, state.c1, state.b8
    i = j = k = 0
    for t in range(WARMUP_STEPS):
        i = (i + 1) & 0x3FF
        first = s[i]
        j = (c0[t & 31] + b8 + key[t % len(key)] + b[t & 0xFF] + a[t & 0x7F]
             + first + d[t & 0xFF] + j) & 0x3FF
        second = s[j]
        k = (key[(t + 1) % len(key)] + k + ((c1[t & 31] ^ b8 ^ d[t & 0xFF]) ^ t) + second) & 0x3FF
        third = s[k]
        s[i] = (second + third) & MASK8
        s[j] = second ^ first
        s[k] = (first - third) & MASK8
        s[i] ^= first & 0xF
        s[j] = (s[j] + (third & 7)) & MASK8
        s[k] ^= second >> 1
    return [i, j, k]


# ---------------------------------------------------------------- 4. forward pass
def rekey_by_helper_39f0(state: CipherState, value: int, position: int) -> int:
    """0x1400739F0: byte-to-byte substitution keyed by position (used for S[j] and keystream)."""
    key, c0, c1 = state.key, state.c0, state.c1
    s, b, a, d = state.state_s, state.table_b, state.table_a, state.table_d
    kl = len(key)
    key_byte = key[position % kl]
    u = position & 31
    mask = (key[(position + 7) % kl] ^ key[(position + 6) % kl] ^ b[(position + 2) & 0xFF]
            ^ key_byte ^ d[position & 0xFF] ^ a[position & 0x7F] ^ c1[u] ^ c0[u])
    first = rotate_left_8(value, (key_byte & 7) + 1)
    first = rotate_left_8(first, 2) ^ b[(first + position) & 0xFF] ^ a[first & 0x7F] ^ mask ^ first
    mult = ((c0[u] + s[(position + first) & 0x3FF] + first) * ((key_byte & 0x9F) | 3)) & MASK8
    mult = ((mult ^ d[(position + mult) & 0xFF]) + c1[u] * 5 + mask * 3) & MASK8
    mult = rotate_left_8(mult, 3) ^ s[mult + mask] ^ b[mult] ^ mult
    return (a[(mult + position) & 0x7F] - d[(mult + position) & 0xFF] + mask + mult) & MASK8


def mix_state_by_helper_3350(state: CipherState, i: int, j: int, k: int, t: int) -> None:
    """0x140073350: three-way mix of S[i], S[j], S[k] using E and F, then side-table update."""
    mix_first_stage(state, i, j, k, t)
    mix_rotations(state, i, j, k, t)
    if t % 4 == 0:
        update_side_tables_from_state(state, i, j, k, t)
    mix_final_stage(state, i, j, k, t)


def mix_first_stage(state: CipherState, i: int, j: int, k: int, t: int) -> None:
    """First half of 0x140073350: derive m from E, F and tables and update S[i], S[j], S[k]."""
    e, f = state.sbox_e, state.table_f
    s, b, a, d, key = state.state_s, state.table_b, state.table_a, state.table_d, state.key
    kl = len(key)
    f0, f7, f13, f19 = f[t & 31], f[(t + 7) & 31], f[(t + 13) & 31], f[(t + 19) & 31]
    term8 = (e[(b[i & 0xFF] + f19) & 0xFF] * f0) & MASK8
    term7 = (e[(e[s[j]] + f7) & 0xFF] * f13) & MASK8
    term9 = ((e[(e[s[i]] + f0) & 0xFF] + e[(a[j & 0x7F] + f0) & 0xFF]) * f7) & MASK8
    m = (((e[(e[s[k]] + f13) & 0xFF] + e[(d[k & 0xFF] + f13) & 0xFF]) * f19)
         + term9 + term7 + term8) & MASK8
    s[i] = s[i] ^ ((e[(b[(m + t) & 0xFF] * f0) & 0xFF] * f7 + key[(t + 1) % kl] + m) & MASK8)
    mixed_byte = m ^ e[a[(t + 3) & 0x7F]]
    scaled_e = e[(d[(m + 2 * t) & 0xFF] * f13) & 0xFF] * f19
    s[j] = (s[j] + (mixed_byte - scaled_e)) & MASK8
    s[k] = s[k] ^ (((e[(b[(m + 3 * t) & 0xFF] * f7) & 0xFF] * f0) - key[(t + 5) % kl] + m) & MASK8)


def mix_rotations(state: CipherState, i: int, j: int, k: int, t: int) -> None:
    """Middle of 0x140073350: data-dependent rotations of S[i], S[j], S[k]."""
    e, f, s, key = state.sbox_e, state.table_f, state.state_s, state.key
    f0, f7, f13 = f[t & 31], f[(t + 7) & 31], f[(t + 13) & 31]
    x = s[i]
    e_k = e[s[k]]
    e_j = e[s[j]]
    rot1 = (e[x] ^ e_j ^ state.b8) & 7
    rot2 = (e_j ^ e_k ^ (t & 0xFF)) & 7
    rot3 = (e[x] ^ e[key[(t + 2) % len(key)]] ^ e_k) & 7
    s[i] = rotate_left_8(x, rot1 + 1) ^ e[(s[j] * f0) & 0xFF]
    s[j] = (rotate_right_8(s[j], rot2 + 1) + e[(s[k] * f7) & 0xFF]) & MASK8
    s[k] = rotate_left_8(s[k], rot3 + 1) ^ e[(s[i] * f13) & 0xFF]


def update_side_tables_from_state(state: CipherState, i: int, j: int, k: int, t: int) -> None:
    """Every 4th byte, inside 0x140073350: fold S into B, A, D."""
    e, f, s = state.sbox_e, state.table_f, state.state_s
    b, a, d = state.table_b, state.table_a, state.table_d
    f0, f7, f13, f19 = f[t & 31], f[(t + 7) & 31], f[(t + 13) & 31], f[(t + 19) & 31]
    q = t >> 2
    r = q & 0xFF
    w = q & 0x7F
    b[r] = (b[r] ^ ((e[s[i]] - d[r] * f0) + a[w])) & MASK8
    a[w] = (a[w] ^ ((e[s[j]] - d[(q + 1) & 0xFF] * f7) + b[r])) & MASK8
    d[r] = (d[r] ^ ((e[s[k]] - b[(q + 2) & 0xFF] * f13) + a[w])) & MASK8
    b[(q + 1) & 0xFF] = (b[(q + 1) & 0xFF] + (e[s[j]] * f19 - a[(q + 2) & 0x7F])) & MASK8
    a[(q + 2) & 0x7F] = (a[(q + 2) & 0x7F] ^ (e[s[k]] * f0 - d[(q + 3) & 0xFF])) & MASK8


def mix_final_stage(state: CipherState, i: int, j: int, k: int, t: int) -> None:
    """Last third of 0x140073350: final re-mix of S[i], S[j], S[k] with b8."""
    e, f, s = state.sbox_e, state.table_f, state.state_s
    b, a, d, b8 = state.table_b, state.table_a, state.table_d, state.b8
    f0, f7, f13, f19 = f[t & 31], f[(t + 7) & 31], f[(t + 13) & 31], f[(t + 19) & 31]
    low = t & 0xFF
    scaled = (e[b[low]] * f13) & MASK8
    s[i] = ((e[(a[(t + s[i]) & 0x7F] * f19) & 0xFF] * f0 - scaled) + s[i] + f7 * b8) & MASK8
    mixed = (((e[(d[(s[j] + t) & 0xFF] * f0) & 0xFF] - e[b[low]] * f7) + f13 * b8) & MASK8) ^ s[j]
    s[j] = mixed
    s[k] = (s[k] * f19 - mixed * f0 + s[i] + f7 * b8) & MASK8


def advance_indices(state: CipherState, indices: List[int], t: int) -> None:
    """Update the three indices i, j, k for byte t."""
    s, b, a, d, key = state.state_s, state.table_b, state.table_a, state.table_d, state.key
    c0, c1 = state.c0, state.c1
    i, j, k = indices
    i = (i + 1 + s[(i + t) & 0x3FF]) & 0x3FF
    j = (j + c0[(j + t) & 31] + d[(j + i + t) & 0xFF] + key[(i + t) % len(key)]
         + b[(i + t) & 0xFF] + a[(j + t) & 0x7F] + s[j]) & 0x3FF
    middle = (j ^ i) & 0x3FF
    k = (k + s[middle] + (((c1[(k + t) & 31] * 5) ^ (2 * state.b8) ^ t) & MASK32)
         + d[(k + 3 * t) & 0xFF] + s[k]) & 0x3FF
    indices[:] = [i, j, k]


def swap_mix(state: CipherState, i: int, j: int, k: int) -> None:
    """Three-way add/xor/sub exchange of S[i], S[j], S[k] before 0x140073350."""
    s = state.state_s
    x, y, z = s[j], s[k], s[i]
    s[i] = (x + y) & MASK8
    s[j] = x ^ z
    s[k] = (z - y) & MASK8


def rekey_state_entries(state: CipherState, i: int, j: int, k: int, t: int) -> int:
    """After 0x140073350: re-key S[i], S[j] (via 0x1400739F0) and S[k]; returns byte bv."""
    s, b, a, d, key = state.state_s, state.table_b, state.table_a, state.table_d, state.key
    kl = len(key)
    old_i = s[i]
    bv = (((b[k & 0xFF] * 0x71 + s[j] * -99 + old_i * -0x39) & MASK8) ^ key[(t + 7) % kl]
          ^ a[(j + i) & 0x7F] ^ d[(t * 0x11) & 0xFF] ^ state.c1[(t + 0xD) & 31]
          ^ state.c0[(t + 0xB) & 31]) & MASK8
    s[i] = (b[(key[t % kl] + state.b8 + t) & 0xFF] + d[t & 0xFF] + a[t & 0x7F] + old_i + bv) & MASK8
    s[j] = rekey_by_helper_39f0(state, s[j], key[(t + 5) % kl] ^ t)
    s[k] ^= (d[t & 0xFF] + b[t & 0xFF] + a[t & 0x7F] + bv) & MASK8
    return bv


def update_side_tables_from_keys(state: CipherState, i: int, j: int, t: int) -> None:
    """Every 4th byte, in the main loop: update B and A from key bytes and S."""
    q = t >> 2
    r = q & 0xFF
    w = q & 0x7F
    u = q & 0x1F
    key, s, b, a, d = state.key, state.state_s, state.table_b, state.table_a, state.table_d
    kl = len(key)
    b[r] = (
        state.lb8 ^ (key[(q + 7) % kl] >> 2) ^ d[r] ^ b[r] ^ a[w] ^ state.c0[u] ^ s[i] ^ 0x30
    ) & MASK8
    a[w] = (
        ((a[w] + s[j]) & MASK8) ^ key[(q + 5) % kl] ^ b[(q + 0xB) & 0xFF] ^ d[r] ^ state.c1[u]
    ) & MASK8


def keystream_byte_helper_4d90(state: CipherState, indices: List[int], t: int) -> int:
    """0x140074D90: the keystream byte for position t."""
    i, j, k = indices
    s, b, a, d, key = state.state_s, state.table_b, state.table_a, state.table_d, state.key
    kl = len(key)
    u = t & 31
    c1 = state.c1[u]
    mask = (key[(t + 6) % kl] ^ b[(t + 3) & 0xFF] ^ key[t % kl] ^ a[(t + 3) & 0x7F]
            ^ d[t & 0xFF] ^ c1 ^ state.c0[u])
    index = (s[i] + s[j] + 3 * t) & 0x3FF
    argument = (s[index] ^ a[(a[t & 0x7F] + state.c0[u]) & 0x7F]
                ^ b[(b[k & 0xFF] + mask) & 0xFF] ^ key[(t + 13) % kl])
    substituted = rekey_by_helper_39f0(state, argument, mask ^ t)
    value = (substituted + c1 + mask * 5) & MASK8
    value = rotate_left_8(value, 1) ^ d[(t + value) & 0xFF] ^ value
    return (value + state.c0[value & 31]) & MASK8


def forward_pass(state: CipherState, indices: List[int], buffer: bytearray) -> None:
    """XOR a keystream byte into every byte of buffer, in place."""
    for t in range(len(buffer)):
        advance_indices(state, indices, t)
        i, j, k = indices
        swap_mix(state, i, j, k)
        mix_state_by_helper_3350(state, i, j, k, t)
        rekey_state_entries(state, i, j, k, t)
        if t % 4 == 0:
            update_side_tables_from_keys(state, i, j, t)
        buffer[t] ^= keystream_byte_helper_4d90(state, indices, t)


# ---------------------------------------------------------------- 5. second pass
def second_pass(state: CipherState, buffer: bytearray) -> None:
    """Whole-buffer XOR that depends on the final state S, B, A, D."""
    key, c0, c1 = state.key, state.c0, state.c1
    s, b, a, d = state.state_s, state.table_b, state.table_a, state.table_d
    kl = len(key)
    for t in range(len(buffer)):
        seed = (state.lb8 ^ key[(t + 1) % kl] ^ key[t % kl] ^ d[t & 0xFF] ^ b[t & 0xFF]
                ^ a[t & 0x7F] ^ c0[t & 31] ^ c1[t & 31] ^ 0x30) & MASK8
        mask = ((rotate_left_8(seed, 3) ^ d[(t * 7) & 0xFF] ^ s[t & 0x3FF])
                + key[(t + 2) % kl] + c0[t & 31]) & MASK8
        buffer[t] ^= mask


def decrypt_payload(ciphertext: bytes, key: bytes, c0: bytes, c1: bytes) -> bytes:
    """Full decryption (0x140073BE0): derive, warm up, forward pass, second pass."""
    state = derive_state(key, c0, c1)
    indices = warm_up_state(state)
    buffer = bytearray(ciphertext)
    forward_pass(state, indices, buffer)
    second_pass(state, buffer)
    return bytes(buffer)


def extract(input_path: Path, collector: "ChildCollector", scratch_dir: Path, limits: "Limits") -> List[str]:
    """Run the recipe on the stub; return the parent tags. NotApplicable when the call site or the constants miss."""
    stub = ArxCrypter(input_path.read_bytes())
    call_site = stub.find_call_site()
    plaintext = stub.decrypt_payload(call_site)
    check_payload_is_pe64(plaintext)
    collector.add(CHILD_NAME, plaintext)
    return [f"packer:{UNPACKER_NAME}"]


def describe_tool(limits: "Limits") -> str:
    """One line for logs (tool name and version)."""
    return f"{UNPACKER_NAME} {UNPACKER_VERSION} (pefile, capstone, custom stream cipher in Python)"


# ----------------------------------------------------------------------------------------------------------------------
# Generic part (identical in every unpacker): limits, result contract, guards, core function, command line.
# Template version 2 (2026-11-26, MACO). Do not edit it in an unpacker: the services and the library rely on it.
# ----------------------------------------------------------------------------------------------------------------------
STATUS_UNPACKED = "unpacked"
STATUS_IDENTIFIED = "identified"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_REFUSED = "refused"
STATUS_FAILED = "failed"
EXIT_CODES = {STATUS_UNPACKED: 0, STATUS_IDENTIFIED: 10, STATUS_NOT_APPLICABLE: 11, STATUS_REFUSED: 12, STATUS_FAILED: 13}
EXIT_USAGE = 2

MEGABYTE = 1024 * 1024
MAX_NAME_LENGTH = 120
LOG = logging.getLogger(f"unpacker.{UNPACKER_NAME}")


def read_env_int(name: str, default: int) -> int:
    """Strictly positive integer from the environment, or ``default`` when unset."""
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw, 0)
    except ValueError as error:
        raise SystemExit(f"{name} must be an integer, got {raw!r}") from error
    if value <= 0:
        raise SystemExit(f"{name} must be greater than zero")
    return value


def read_limit(limit_name: str, default: int) -> int:
    """``UNPACKER_<NAME>_<LIMIT>`` (this unpacker only), else ``UNPACKER_<LIMIT>`` (every unpacker), else ``default``.

    One service hosts every unpacker, so a per-tool value needs the name prefix, e.g. ``UNPACKER_ARXCRYPTER_TIMEOUT_SECONDS``.
    """
    prefix = re.sub(r"[^A-Z0-9]", "_", UNPACKER_NAME.upper())
    return read_env_int(f"UNPACKER_{prefix}_{limit_name}", read_env_int(f"UNPACKER_{limit_name}", default))


@dataclass(frozen=True)
class Limits:
    """Caps, all overridable by ``UNPACKER_<NAME>_*`` then ``UNPACKER_*`` environment variables (see README)."""

    max_input_bytes: int = 50 * MEGABYTE  # MWDB upload limit: larger inputs cannot come from MWDB
    max_children: int = DEFAULT_MAX_CHILDREN
    max_child_bytes: int = 50 * MEGABYTE  # a child above the MWDB limit is lost by the reporter anyway
    max_total_bytes: int = 256 * MEGABYTE  # all children together, bounds the tmpfs use
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> "Limits":
        d = cls()
        return cls(
            max_input_bytes=read_limit("MAX_INPUT_BYTES", d.max_input_bytes),
            max_children=read_limit("MAX_CHILDREN", d.max_children),
            max_child_bytes=read_limit("MAX_CHILD_BYTES", d.max_child_bytes),
            max_total_bytes=read_limit("MAX_TOTAL_BYTES", d.max_total_bytes),
            timeout_seconds=read_limit("TIMEOUT_SECONDS", d.timeout_seconds),
        )


@dataclass
class UnpackedFile:
    """One recovered child, already written to ``path``."""

    name: str  # display name (sample-derived when the tool gives one: data, never a path)
    path: str
    sha256: str
    size: int


@dataclass
class UnpackResult:
    """The result contract of ``unpack()``: the command line prints it as JSON, the wrapper maps it to the model."""

    unpacker: str
    status: str
    message: str = ""
    input_sha256: str = ""
    files: List[UnpackedFile] = field(default_factory=list)
    parent_tags: List[str] = field(default_factory=list)  # tags for the input (the packed file)
    child_tags: List[str] = field(default_factory=list)  # tags for every child
    notes: List[str] = field(default_factory=list)  # guard decisions, one line each

    def to_dict(self) -> dict:
        return asdict(self)


def clean_name(name: str) -> str:
    """Last path component, printable ASCII only, bounded: a sample-derived name is data, never a path."""
    base = name.replace("\\", "/").split("/")[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "unnamed"
    return base[:MAX_NAME_LENGTH]


class ChildCollector:
    """Guards for the children and writes them to ``output_dir/<sha256>``. Every refusal is recorded in ``notes``."""

    def __init__(self, output_dir: Path, input_sha256: str, limits: Limits) -> None:
        self.output_dir = output_dir
        self.input_sha256 = input_sha256
        self.limits = limits
        self.files: List[UnpackedFile] = []
        self.notes: List[str] = []
        self.total_bytes = 0

    def add(self, name: str, data: bytes) -> bool:
        """Accept a child or refuse it (empty, too big, duplicate, equal to the input, over a cap). True if written."""
        digest = hashlib.sha256(data).hexdigest()
        reason = self._refusal_reason(digest, len(data))
        if reason:
            self.notes.append(f"{clean_name(name)} ({digest[:12]}): {reason}")
            return False
        path = self.output_dir / digest
        path.write_bytes(data)
        self.files.append(UnpackedFile(clean_name(name), str(path), digest, len(data)))
        self.total_bytes += len(data)
        return True

    def _refusal_reason(self, digest: str, size: int) -> Optional[str]:
        if size == 0:
            return "empty"
        if digest == self.input_sha256:
            return "identical to the input (no progress, loop guard)"
        if any(known.sha256 == digest for known in self.files):
            return "duplicate of a child already kept"
        if len(self.files) >= self.limits.max_children:
            return f"child cap reached ({self.limits.max_children})"
        if size > self.limits.max_child_bytes:
            return f"larger than the child cap ({size} > {self.limits.max_child_bytes} bytes)"
        if self.total_bytes + size > self.limits.max_total_bytes:
            return f"total output cap reached ({self.limits.max_total_bytes} bytes)"
        return None


def pre_gate(input_path: Path, limits: Limits) -> Optional[UnpackResult]:
    """Cheap checks before any tool runs: size cap, minimum size, magic. Returns a result to stop, or None."""
    size = input_path.stat().st_size
    if size > limits.max_input_bytes:
        return UnpackResult(UNPACKER_NAME, STATUS_REFUSED, f"input too large ({size} > {limits.max_input_bytes} bytes)")
    if size < MIN_INPUT_BYTES:
        return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, f"too small ({size} bytes)")
    with input_path.open("rb") as handle:
        if MAGIC_PREFIX and handle.read(len(MAGIC_PREFIX)) != MAGIC_PREFIX:
            return UnpackResult(UNPACKER_NAME, STATUS_NOT_APPLICABLE, "magic does not match")
    return None


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(MEGABYTE), b""):
            digest.update(block)
    return digest.hexdigest()


def unpack(input_path: Path, output_dir: Path, limits: Optional[Limits] = None) -> UnpackResult:
    """Detect and unpack ``input_path``; write children into ``output_dir``; never raise for an expected failure.

    The input is read as data only. No child is produced when detection fails (no empty child).
    """
    limits = limits or Limits.from_env()
    stopped = pre_gate(input_path, limits)
    if stopped is not None:
        return stopped
    output_dir.mkdir(parents=True, exist_ok=True)
    input_sha256 = hash_file(input_path)
    collector = ChildCollector(output_dir, input_sha256, limits)
    parent_tags: List[str] = []
    status, message = STATUS_NOT_APPLICABLE, ""
    with tempfile.TemporaryDirectory(prefix=f"unpack-{UNPACKER_NAME}-") as scratch:
        try:
            parent_tags = extract(input_path, collector, Path(scratch), limits)
        except NotApplicable as error:
            message = str(error) or "not applicable"
        except ExtractionFailed as error:
            status, message = STATUS_FAILED, str(error)
        except Exception as error:  # the tool is untrusted-input code: one bad file must not stop the service
            LOG.exception("unexpected error in extract()")
            status, message = STATUS_FAILED, f"unexpected {type(error).__name__}: {error}"
    if status != STATUS_FAILED:
        status = STATUS_UNPACKED if collector.files else (STATUS_IDENTIFIED if parent_tags else STATUS_NOT_APPLICABLE)
        if status == STATUS_NOT_APPLICABLE and collector.notes:
            status = STATUS_REFUSED
    return UnpackResult(
        UNPACKER_NAME, status, message, input_sha256, collector.files, parent_tags,
        CHILD_TAGS if collector.files else [], collector.notes,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"Detect and unpack {UNPACKER_NAME} files (static only, never runs the input).",
        epilog="Exit codes: 0 unpacked, 10 identified only, 11 not applicable, 12 refused, 13 failed, 2 usage.\n"
        "Limits come from UNPACKER_* environment variables (see README); flags below override them.\n"
        "Example: python arxcrypter_unpacker.py stub.bin --output-dir out/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", type=Path, help="file to unpack (read as data)")
    parser.add_argument("--output-dir", required=True, type=Path, help="folder for the children (created if missing)")
    parser.add_argument("--max-children", type=int, help="override UNPACKER_MAX_CHILDREN")
    parser.add_argument("--timeout-seconds", type=int, help="override UNPACKER_TIMEOUT_SECONDS")
    parser.add_argument("--verbose", action="store_true", help="debug logging on stderr")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if arguments.verbose else logging.WARNING, stream=sys.stderr)
    if not arguments.input.is_file():
        print(f"error: input is not a readable file: {arguments.input}", file=sys.stderr)
        return EXIT_USAGE
    limits = Limits.from_env()
    overrides = {"max_children": arguments.max_children, "timeout_seconds": arguments.timeout_seconds}
    limits = Limits(**{**asdict(limits), **{key: value for key, value in overrides.items() if value}})
    result = unpack(arguments.input, arguments.output_dir, limits)
    print(json.dumps(result.to_dict(), indent=2))
    return EXIT_CODES[result.status]


if __name__ == "__main__":
    sys.exit(main())
