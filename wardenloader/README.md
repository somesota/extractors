# wardenloader: WardenLoader injector unpacker

`wardenloader_unpacker.py` is the core (class `WardenLoader`, the three codec recipes, `extract()`, the generic `unpack()` and its CLI; pefile,
no maco); `wardenloader_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.wardenloader.wardenloader_maco_unpacker.WardenLoaderUnpacker`, family `WardenLoader`). No `__init__.py`.
Static only: the injector and the child are bytes, never run or loaded.

## Dependencies
`requirements.txt` pins `pefile` (the core) and `maco` (the wrapper) to the versions of the unpacker service image;
stdlib not listed. No external binary. The service builds its environment from this file. In the lab, own venv:
`cti-team sandbox venv <this folder>`.

## How the injector holds its payload
The injector is a 64-bit Rust EXE hardened by an LLVM obfuscator. It carries one 64-bit DLL as three things in
`.rdata` and `.data`:
- the header: the DLL's PE header with `MZ` and `PE` zeroed (the injector maps the image itself and never writes them);
- the section blob: the raw data of the shipped sections, back to back;
- a section table: per shipped section one 16-byte record of four little-endian u32 taken from the DLL's own section
  header, followed by a u32 offset in the section blob.
Three string codecs are known; the header and the section blob use the injector's string codec.

Keystream codec (record order: raw size, virtual size, RVA, characteristics; relocation and exception data not shipped in the known build)
- Each blob is base64url text split over a table of Rust `&str` entries (`{pointer u64, length u64}`).
- 1. base64 with a shuffled alphabet: `A-Za-z0-9-_` shuffled by Fisher-Yates driven by splitmix64 from
  `seed ^ 0xe7037ed1a0b428db` (for `i` = 64..2: `j = z % i`, swap `a[i-1]`, `a[j]`); every 57th character is a filler
  the decoder skips;
- 2. XOR keystream from a raw 64-bit state: per 8 bytes `s = rol(s, 25) + 0x2f10d62ded48150d`,
  `z = (s ^ s >> 24) * 0xdcca84c84ebcb4b5`, `z ^= z >> 32`, bytes taken big-endian from `z`;
- 3. bit-stream decompressor, bits read most-significant first: 1-bit compressed flag, 2-bit `n`, the output length on
  `((n << 3) ^ 0x10) + 8` bits; then raw bytes, or a mode bit: LZ tokens (window `clamp(bitlen(len - 1), 4, 14)`
  bits, 4-bit length + 4 extended by 0xff additions) or canonical Huffman (286 + 30 code lengths of 4 bits, DEFLATE
  length and distance tables).
- The seed and the two states are `movabs` immediates in the injector's code; the four keystream and shuffle constants
  are the toolkit's.

Rotated-alphabet codec (record order: virtual size, characteristics, raw size, RVA; every section shipped in the known build)
- Each blob is one encoded cell: a run of standard base64 characters in `.rdata`, like the injector's string cells. The
  code passes a cell's address, its length and a key byte.
- 1. base64 with a per-build 64-character alphabet stored in clear in `.rdata`: each character's alphabet index minus
  `key & 0x3f`, mod 64, is the 6-bit value; decoding stops at `=`;
- 2. byte LZ: u32 LE output length, then flag bytes read most-significant bit first: 1 = one literal byte, 0 = a u16 LE
  match word `w`, copy `(w & 0x1f) + 4` bytes from `(w >> 5) + 1` back.
- The key is not needed from the code: character 4 of a cell carries the top six bits of the length's high byte, zero
  for any length under 16 MiB, so its alphabet index is the key.
- The injector also carries a short call-stub cell (code it patches at run time and writes into the target); it is not
  a payload file and is not emitted.

Splitmix codec (record order: raw size, virtual size, RVA, characteristics; relocation and exception data not shipped in
the known build)
- The blobs are base64url text in one table of Rust `&str` entries: the header blob in the first chunks, the section
  blob in the rest.
- 1. base64 with a shuffled alphabet: the same Fisher-Yates and splitmix64 shuffle as the keystream codec, over the
  reversed order `_-9876543210z..aZ..A` (the injector's code builds that order, it is not stored); no filler; 6-bit
  values packed most-significant first;
- 2. XOR keystream from a raw 64-bit state: per 8 bytes `s += 0x8a622c6cf9e5efdf`, `z = (s ^ s >> 25) *
  0x5425ad8391e4edc1`, `z = (z ^ z >> 23) * 0x1599504ed8d9f4d1`, `z ^= z >> 25`, bytes taken big-endian from `z`;
- 3. bit-stream decompressor, bits of each byte read least-significant first, fields assembled most-significant first:
  1-bit raw flag, 2-bit `n`, the output length on `((n << 3) ^ 0x10) + 8` bits, one unused bit; then raw bytes or LZ
  tokens: `1` + literal byte, or `0` + distance - 1 on `clamp(bitlen(len - 1), 4, 15)` bits + a 5-bit length + 2
  (extended by 8-bit additions while they are 0xff).
- The seeds and states are `movabs` immediates in the injector's code; a seed may be an immediate XORed with a qword of
  the TLS template (the initial thread-local data). The keystream constants are the codec's.

## What the core does
1. `WardenLoader.__init__`: parse the input with pefile; not a PE or not AMD64 -> not applicable.
2. `extract()` tries `unpack_keystream_build`, then `unpack_rotated_alphabet_build`, then `unpack_splitmix_build`; the
   first that finds a header is kept. All not applicable -> not applicable, with every reason in the message.
3. `unpack_keystream_build`: `movabs_immediates` (regex on `REX.W B8+r` in the executable sections; the adder,
   multiplier and seed XOR absent -> not applicable, the search is skipped); `find_chunk_tables` (runs of 16-byte
   entries in the non-executable sections whose chunks are base64url text of 16 characters or more); `find_header_blob`
   (each immediate as seed and as state, the first 16 characters of each table of at most 8192 characters give the
   declared length, only 0x200 to 0x1000 triggers a full decode, kept when it is a PE32+ AMD64 header);
   `find_section_blob` (another table and a state whose declared length equals the end of the last shipped section).
4. `unpack_rotated_alphabet_build`: `find_permuted_alphabet` (the first 64-character window of a base64 run holding
   each base64 character once, sliding count); `find_cells_in_run` over every base64 run of the data sections (key from
   character 4, kept when the byte LZ decodes; a decoded cell is skipped over); text cells dropped; exactly one cell
   shaped like a PE32+ AMD64 header, else not applicable; the section blob is the largest other cell.
5. `unpack_splitmix_build`: the four codec immediates must be `movabs` operands (else not applicable, search skipped);
   `find_chunk_runs` as above; seeds = the immediates plus each immediate XOR each TLS template qword (template up to
   0x400 bytes), states = the immediates; `find_splitmix_keys` decodes only the first characters of a text under each
   alphabet and, for each state, looks up the alphabets whose decoded header bits XOR the keystream bits declare an
   expected length; `find_splitmix_header` (lengths 0x200 to 0x1000 in 0x100 steps, the first 8192 characters of each
   table, kept when the decode is a PE32+ AMD64 header); `find_splitmix_section_blob` (the length must equal the end of
   the last shipped section, tried at each chunk boundary after the header and at every other table, kept only when the
   stream is consumed to its last byte).
6. All codecs: `restore_signatures`, then `find_shipped_sections` (each header section whose record, in the codec's field
   order, is in the injector, with the blob offset stored after it; none -> failed).
7. `rebuild_payload`: header, then each shipped section at its PointerToRawData, file size = end of the last raw
   section, unshipped raw areas zero. `check_payload`: PE32+ AMD64, sections inside the file, entry point in a section,
   else failed. The child is named `wardenloader-payload.bin`.
No address, table size, seed, state, key, shuffled or rotated alphabet, or blob length is hardcoded: they come from the
injector's code and data. Only codec constants are: the keystream and shuffle constants, the two base orders the
shuffles start from, and the decompressor tables.

## Usage
```
python3 -I wardenloader_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
# prints the UnpackResult as JSON; exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```

## Gate, tags, limits
- `yara_rule`: five rules, any one fires the module; code shape and toolkit constants only, no per-build seed, key,
  alphabet or address.
  - `WardenLoader_family_string_keystream_decoder`: `MZ`, file under 2 MB, the keystream key derivation block (or its
    four immediates within 60-byte gaps), the rotate-25 multiply step, and the skip-57 base64 counter or the shuffle
    seed XOR immediate.
  - `WardenLoader_family_alphabet_seed_constants`: `MZ`, file under 2 MB, the four keystream and shuffle immediates.
  - `WardenLoader_family_ntdll_stub_scan`: `MZ`, file under 2 MB, the ntdll scan that loads a word and a byte at +2,
    shifts and compares the 24-bit value with the spelling of `mov r8d, 9`; common to the builds of both codecs.
  - `WardenLoader_unpacker_rotated_alphabet_codec`: `MZ`, file under 2 MB, the reverse-table build loop of the
    rotated-alphabet decoder (index minus key, masked to 6 bits) and its LZ match-word load, together.
  - `WardenLoader_unpacker_splitmix_keystream_codec`: `MZ`, file under 2 MB, the splitmix keystream increment and
    both multipliers as 64-bit loads (REX and register wildcarded), each at least twice, and the shuffle seed XOR.
  The DLL of a keystream build shares that decoder, so the first two rules fire on it too; the core finds no chunk
  table and no alphabet there and reports not applicable, nothing written. The DLL of a splitmix build holds one
  splitmix decoder site, so its rule does not fire.
- Parent tag `packer:wardenloader`, child tag `unpacker:wardenloader`; `CHILD_RELATION` `decrypted`.
- `UNPACKER_WARDENLOADER_*` limits as in the template; `DEFAULT_MAX_CHILDREN` 1; timeout 120 s (unused: no external
  tool). Declared blob and cell lengths and the rebuilt file are bounded by `MAX_CHILD_BYTES`. About 1.5 s on a
  keystream build (pure-Python Huffman decode of a 0.6 MB blob), 0.2 s on a rotated-alphabet build, about 2.3 s on a
  splitmix build (about 15,000 candidate alphabets, then a pure-Python LZ decode of a 0.47 MB stream).

## Tests (no sample bytes)
- `tests/make_fixture.py OUT_DIR` writes:
  - `positive.bin`: keystream injector (header blob as a raw stream in a 2-chunk table, section blob as LZ literals in
    a 3-chunk table, a 2-entry section table, a 3-section DLL whose `.reloc` is not shipped): exit 0, the child in
    `EXPECTED_CHILD`;
  - `positive_rotated.bin`: rotated-alphabet injector (synthetic alphabet, a string cell, a header cell and a section
    blob cell as byte-LZ literal streams under three keys, a 3-entry section table): exit 0, the same child;
  - `not_packed.bin` (PE32+ without either decoder, chunk table or alphabet): exit 11, nothing written, no rule fires;
  - `damaged.bin` (keystream positive with a wrong section blob state): exit 13, no child;
  - `damaged_rotated.bin` (rotated positive without its section table): exit 13, no child;
  - `positive_splitmix.bin`: splitmix injector (one 5-chunk table: header blob as an LSB-first raw stream, then the
    section blob as LZ literals; section seed split between an immediate and a TLS template qword; a 2-entry section
    table): exit 0, the same child;
  - `damaged_splitmix.bin` (splitmix positive with a wrong section blob state): exit 13, no child.
  The keystream rules fire on `positive.bin` and `damaged.bin`, the rotated-alphabet rule on the two rotated files,
  the splitmix rule on the two splitmix files.
- `tests/check_dataset.py SAMPLES_DIR` compares status and exact children (SHA-256 and size) of each real file in
  `tests/dataset.json` (files named by SHA-256, read as data): one build of each of the three codecs, and each build's
  payload as a negative.

Not proven by the fixture: a real build's constants, the Huffman path and LZ match words (the dataset run covers
them). Not covered: a build with a fourth codec, other keystream or shuffle constants, a seed or state not loaded by
`movabs` (or, for the splitmix codec, not an immediate XOR a TLS template qword), another splitmix base order, a
rotated alphabet not stored in clear, a splitmix header blob length off the 0x100 grid, or a section table in another
field order; such a build gives not applicable or failed, never a wrong child (the header shape, the section records
and the blob lengths must all agree).
