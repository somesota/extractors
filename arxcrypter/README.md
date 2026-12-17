# arxcrypter: ArxCrypter x64 stub unpacker

`arxcrypter_unpacker.py` is the core (class `ArxCrypter`, `extract()`, the generic `unpack()` and its CLI; pefile,
capstone, no maco); `arxcrypter_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.arxcrypter.arxcrypter_maco_unpacker.ArxCrypterUnpacker`, family `ArxCrypter`). No `__init__.py`.
Static only: the input and the child are bytes, never run or loaded.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
unpacker service image; stdlib not listed. The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
The library view (`maco <this folder> FIXTURE --binarydir DIR --pretty`) needs an environment holding these pins.
No external binary.

## How the stub holds its payload
The stub is a 64-bit MSVC executable without C runtime. Its `.data` section holds a key and an encrypted PE; two
32-byte constant blocks C0 and C1 (C1 stored right after C0) sit in `.rdata`. Its decrypt-and-run function
allocates a buffer, copies the ciphertext into it and calls the cipher, then maps the result in its own process:
```
mov r8d, length ; lea rdx, [rip+ciphertext] ; mov rcx, rax ; call memcpy
mov r9d, key_length ; lea r8, [rip+key] ; mov edx, length ; mov rcx, rbx ; call decrypt
```
The cipher (`decrypt(buffer, length, key, key_length)`, reimplemented here as data) is a custom byte stream cipher:
1. keyed tables from key, C0 and C1: an S-box E (RC4-style schedule, eight GF(2^8)-inverse and affine rounds with
   polynomial 0x11B and constant 0x63, duplicates replaced), a 32-byte table F and the tables T, D, B, A from an
   8x32-bit absorb function seeded with the SHA-256 initial values, and a 1024-byte state S;
2. 512 warm-up steps on S with three indices;
3. a forward pass: per byte, the indices move, S is mixed through E and F, the side tables are re-keyed every
   fourth byte, and a keystream byte is XORed into the buffer;
4. a second whole-buffer XOR pass that depends on the final state.
The state never reads the buffer: the cipher is a pure XOR stream (encrypting and decrypting are the same). The
whole length must be processed before any byte is final.

## What the core does
1. `ArxCrypter.__init__`: parse the input with pefile; not a PE32+ AMD64 -> not applicable.
2. `find_call_site`: the regex `DECRYPT_CALL_SITE` over the file; capstone decodes the nine instructions and reads
   the length (both immediates must agree), the key length, the RIP-relative ciphertext and key addresses and the
   decrypt call target. No such call site -> not applicable, nothing written.
3. `find_cipher_constants`: capstone over the first 0x1000 bytes of the cipher function; the RIP-relative `lea`
   targets that are 32 bytes apart give C0 and C1 (exactly one pair, else not applicable).
4. `decrypt_payload`: read key, ciphertext and constants by RVA with pefile (short read -> failed), decrypt.
5. `check_payload_is_pe64`: the result must be a PE AMD64 whose last section ends exactly at the buffer end
   (no truncation, no trailing bytes), else failed and no child. The child is named `arxcrypter-payload.bin`.
No length, offset, key or constant is hardcoded: they all come from the stub's own code and data.

## Usage
```
python3 -I arxcrypter_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
# prints the UnpackResult as JSON; exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```

## Gate, tags, limits
- `yara_rule` `arxcrypter_unpacker_gate`: `MZ`, machine AMD64, optional header PE32+, and the decrypt-and-run call
  site above with both length immediates equal (checked on the first eight matches). Code shape only: the rule
  holds no key material.
- Parent tag `packer:arxcrypter`, child tag `unpacker:arxcrypter`; `CHILD_RELATION` `decrypted`.
- `UNPACKER_ARXCRYPTER_*` limits as in the template; `DEFAULT_MAX_CHILDREN` 1; timeout 240 s (unused: no external
  tool). The length immediate is bounded at 16 MB and the key length at 0x1000 bytes. Pure-Python cipher: about
  17 s per MB (about 18 s on the known 1.1 MB payload).

## Tests (no sample bytes)
- `tests/make_fixture.py OUT_DIR` writes `positive.bin` (call site, cipher function, random key and constant blocks,
  inner PE encrypted with the core's own cipher; exit 0, one child = `EXPECTED_CHILDREN`), `not_packed.bin`
  (PE32+ without the call site; exit 11, nothing written) and `damaged.bin` (noise instead of the ciphertext;
  exit 13). The yara rule fires on `positive.bin` and `damaged.bin`, not on `not_packed.bin`.
- `tests/check_dataset.py SAMPLES_DIR` compares the status and the exact children (SHA-256 and size) of each real
  file listed in `tests/dataset.json` (files named by SHA-256, read as data): the known stub and two x64 negatives.

Not proven by the fixture: the cipher constants of a real build (the dataset run does). Not covered: a build whose
call site uses other registers or instruction forms, or whose cipher changes; such a build gives not applicable.
