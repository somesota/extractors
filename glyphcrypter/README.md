# glyphcrypter: GlyphCrypter crypter unpacker

`glyphcrypter_unpacker.py` is the core (class `GlyphCrypter`, the decoding steps, `extract()`, the generic `unpack()` and
its CLI; pefile, no maco); `glyphcrypter_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.glyphcrypter.glyphcrypter_maco_unpacker.GlyphCrypterUnpacker`, family `GlyphCrypter`). No `__init__.py`.
Static only: the crypter and the child are bytes, never run or loaded.

## Dependencies
`requirements.txt` pins `pefile` (the core) and `maco` (the wrapper) to the versions of the unpacker service image;
stdlib not listed. No external binary. The service builds its environment from this file. In the lab, own venv:
`cti-team sandbox venv <this folder>`.

## How the crypter holds its payload
The crypter is a 64-bit Windows EXE. It rebuilds its payload into a buffer of a fixed size, checks it and hands it to
an in-process loader. The payload is text in a 32-symbol alphabet (low-nibble symbols 0x18-0x27, high-nibble symbols
0x60-0x6F), spread over permuted segments:
- the key text: one resource (a RIFF `WAVE` in the known build) after its decoy header;
- the container text: segments in a fixed order, each from a resource behind a decoy wrapper header (HTML, RIFF, INI
  or a short binary header) or from a blob in read-only data. Each segment is permuted:
  `out[j] = source[header + ((j + a) * m) mod n]`, with per-segment `a`, `m`, `n` coded in the crypter's copier
  functions.

Decoding, in the crypter's order:
1. symbol codec on the key text: byte 0 is the mode; mode 8 turns each (low, high) symbol pair into one byte, then
   XORs it with the low byte of `fmix32((i + 1) ^ symbol_seed)`; the result is the key table, 9 rows of 0x200 bytes;
2. the container is a run of records `u32 out_len | u32 in_len | u8 type | 3 unused bytes | body`; type 3 bodies go
   through the same symbol codec; the outputs, back to back, are the record stream;
3. keystream add: `q[i] = p[i] + table[(fmix32((i + 1) ^ row_seed) % 9) * 0x200 + (fmix32(i ^ column_seed) & 0x1FF)]`;
4. LZ unwrap (`Vq 02 05`, u32 output size, then tokens: `0x80 | n` copies `n + 4` bytes from a u16 distance back, any
   other `n` copies `n` literal bytes), at most twice; the output must fill the buffer exactly;
5. acceptance: the buffer starts with `MZ`, an OLE, CAB, ZIP, 7z or RAR header, or holds `XHOMEM01` 0x18 or 0x14 bytes
   before its end.

`fmix32` is the murmur3 finaliser shape with the toolkit's multipliers: `x *= 0xDB88E9CF; x ^= x >> 17;
x *= 0x08119BF3; x ^= x >> 13; x *= 0xE23F312D; x ^= x >> 15` (32-bit).

## What the core does
1. `GlyphCrypter.__init__`: parse the input with pefile; not a PE or not AMD64 -> not applicable.
2. `find_seed_candidates`: every `xor eax, imm32` a few bytes before the first fmix32 multiply in the executable
   sections; fewer than three -> not applicable (not this toolkit). The seeds are read from the code, never stored here.
3. `find_known_build`: the `KNOWN_BUILDS` row whose key permutation constants (`a`, then `m` within 12 bytes) are
   immediates in the code. No row -> identified (parent tag, no child).
4. `read_segment`: each segment's source, a resource by type name and id or a blob by RVA, the decoy header skipped,
   the permutation undone; the container is the segments concatenated.
5. `assign_seeds`: the order of the code's seeds (symbol XOR, row, column) whose first four keyed bytes spell the LZ
   magic; none -> failed.
6. `decode_symbol_text`, `parse_container_records`, `add_keystream`, `unwrap_buffer`, `check_accepted_buffer`: the
   five decoding steps above; an `MZ` buffer must also parse as a PE header. Any check that fails -> failed, no child.
The child is named `glyphcrypter-payload.bin`.

A new build is a new `KNOWN_BUILDS` row: its key resource and segments (source, decoy header size, `a`, `m`, `n`) in
container order and its buffer size, read from its copier functions; the seeds need no entry.

## Usage
```
python3 -I glyphcrypter_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
# prints the UnpackResult as JSON; exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```

## Gate, tags, limits
- `yara_rule`: two rules, either fires the module; code shapes of the payload decoder only, the seed wildcarded.
  - `GlyphCrypter_family_symbol_codec`: `MZ`, file under 10 MB, the symbol codec block: `(i + 1) xor seed`, the three
    fmix32 multiplies and shifts 17, 13, 15, ending with `xor dl, al`.
  - `GlyphCrypter_family_unwrap_magics`: `MZ`, file under 10 MB, the byte-wise compares of the LZ magic `56 71 02 05`
    or the page-dedup magic `57 74 06 36`.
- Parent tag `packer:glyphcrypter`, child tag `unpacker:glyphcrypter`; `CHILD_RELATION` `decrypted`.
- `UNPACKER_GLYPHCRYPTER_*` limits as in the template; `DEFAULT_MAX_CHILDREN` 1; timeout 120 s (unused: no external
  tool). The LZ output is capped at 64 MiB by the format and must equal the build's buffer size. About 1.5 s on the
  known build (pure-Python decode of 0.8 MB of text).

## Tests (no sample bytes)
- `tests/make_fixture.py OUT_DIR` writes:
  - `positive.bin`: a crypter with the known build's layout (resources, blob RVAs, permutation constants), synthetic
    seeds (placed in another order than the core's, to prove the order search) and a synthetic key table; its text
    holds a synthetic 0xA0C00-byte PE: exit 0, the child in `EXPECTED_CHILD` (printed);
  - `unknown_build.bin`: the same file without the key permutation constants in its code: exit 10, no child;
  - `damaged.bin`: one container symbol replaced by a byte outside the alphabet: exit 13, no child;
  - `not_packed.bin`: a PE32+ without decoder code: exit 11, nothing written, no rule fires.
  Both rules fire on the three crypter files.
- `tests/check_dataset.py SAMPLES_DIR` compares status and exact children (SHA-256 and size) of each real file in
  `tests/dataset.json` (files named by SHA-256, read as data): the known build, and its payload as a negative.

Not proven by the fixture: the real build's seeds and its layout (the dataset run covers them). Implemented as the crypter does it but
not used by the known build: a second LZ pass and the `XHOMEM01` acceptance path. Not covered: a build whose layout
is not in `KNOWN_BUILDS` (identified only), symbol modes other than 8, record types other than 3, the page-dedup
unwrap, seeds not loaded by `xor eax, imm32`, or other fmix32 multipliers or symbol tables; such a build gives identified, not applicable or failed, never a wrong
child (the LZ magic, the exact buffer size and the acceptance test must all agree).
