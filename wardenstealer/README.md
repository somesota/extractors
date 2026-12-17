# wardenstealer: WardenStealer config extractor

`wardenstealer_extractor.py` is the core (class `WardenStealer`, `extract(data)`, CLI; pefile, capstone, no maco);
`wardenstealer_maco_extractor.py` is the MACO wrapper (parser id
`somesota.wardenstealer.wardenstealer_maco_extractor.WardenStealerExtractor`, family `WardenStealer`).
No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file. In the lab,
the folder's own `.venv` is built with `cti-team sandbox venv <this folder>`.

## How the sample hides its config
WardenStealer is a 64-bit Rust DLL with no config blob. Known builds use one of two string codec generations; the
port, scheme and timeouts are code immediates and the User-Agent is a plaintext `.rdata` string in both.

### First generation: keystream cells
The C2 host is an encrypted string cell; the hidden desktop name is a code immediate.
- **String cells**: each site loads a 64-bit key with `movabs`, points a `lea reg, [rip+X]` at a ciphertext packed
  among the others in `.rdata` (and often stores the cell length right after). A cell decodes as: drop every 57th
  character, map a shuffled base64url alphabet to standard base64, decode, XOR with a keystream whose state is
  `rol64(key ^ key_mask, 25) + 0x2f10d62ded48150d` (`0x8aeb665807a636b9` when `key == key_mask`), each 8 bytes
  `state = rol64(state, 25) + adder`, `word = (state ^ state >> 24) * 0xdcca84c84ebcb4b5`, `word ^= word >> 32`,
  bytes taken big-endian; then a bit-stream decompressor (1-bit compressed flag, 2-bit n, length on
  `((n << 3) ^ 0x10) + 8` bits, then raw bytes or LZ tokens or canonical Huffman). The alphabet is a splitmix64
  Fisher-Yates shuffle from `seed ^ 0xe7037ed1a0b428db`.
- **Codec values**: the seed is the `movabs` immediate loaded just before `0xe7037ed1a0b428db`; the key mask is the
  one loaded just before `rol rcx, 0x19; movabs rax, 0x2f10d62ded48150d` (the keystream init).
- **C2**: one HTTPS host contacted through WinHTTP functions resolved by name at run time, POST with a fixed
  User-Agent. The C2 messages themselves are encrypted with a per-build secret (not extracted, see limits).

### Second generation: rotated-base64 LZ77 cells and an XOR host table
- **String cells**: base64 runs in `.rdata` and `.data`, several cells packed per run. A cell decodes as: map each
  character to its index in a 64-character alphabet stored in plaintext in `.rdata` (a permutation of the base64
  set), subtract the cell key mod 64, read the result as standard base64 (stop at `=`), then an LZ77 stream:
  u32 LE output length, flag bytes read most significant bit first (1 = literal byte, 0 = u16 LE match word,
  distance `(w >> 5) + 1`, length `(w & 0x1f) + 4`). The key is not stored beside the cell: character 3 encodes
  the low 6 bits of length byte 2, which is 0 for any cell below 64 KiB, so its alphabet index is the key. A cell is
  accepted only when the LZ stream consumes exactly the bytes its characters carry.
- **C2 host table**: 24-byte records `{u64 pointer, u64 length, u64 key}` in `.rdata`/`.data`; the string at the
  pointer is XORed with the single key byte. The domain-shaped records are the C2 hosts in the order the beacon loop
  tries them; one UUID-shaped record is the build ID.
- **Build UUID and message key**: the 16 binary bytes of the build ID sit in the data sections; the envelope builder
  copies them (`lea` of their address) and then XORs the optional-field length byte with the message key
  (`xor <byte register>, imm8`, a few instructions later). The same key XORs the message body, which is then LZNT1
  compressed: envelope = u32 LE plaintext length, 16-byte build UUID, optional-field length XOR key, optional field,
  compressed body.
- **Request**: HTTPS POST to `/` on each host (the verb and path are decoded cells), fixed User-Agent.

## What the core does
`extract` tries the first generation, and the second when its keystream values are absent.

First generation:
1. `movabs_before_anchor`: alphabet seed and key mask from the two code anchors above (absent: try the second).
2. `decode_string_cells`: every `lea` into `.rdata`; the ciphertext runs to the first non-alphabet byte or the next
   referenced ciphertext; `decode_cell_at` tries the `movabs` keys of the 24 instructions before the lea (nearest
   first) and 4 after, and keeps the first printable output (3+ bytes, non-ASCII only in 16+ character text) that
   reads the stored cell length (within 2 characters) when the site stores one.
3. `is_host`: decoded strings shaped like a domain or URL, file names excluded. One host: `usage: c2` (the build
   contacts one host); several: `usage: other`, unclassified. The reason per host in `other.url_roles`.
4. Call shapes (the API names are not in the file, only their argument loads):
   `find_port` (`mov r8w, port; xor r9d, r9d; call`: WinHttpConnect), `uses_https` (dwFlags `0x800000`
   WINHTTP_FLAG_SECURE: WinHttpOpenRequest), `find_user_agent` (a `(pointer, length)` copy then WinHttpOpen with
   `0, NULL, NULL, 0`), `find_timeouts` (four whole-second immediates in edx, r8d, r9d, `[rsp+0x20]`:
   WinHttpSetTimeouts), `find_hidden_desktop_name` (name built by `movabs` + tail store, then `GENERIC_ALL`
   `0x10000000`: CreateDesktopA).
5. `build_config`: MACO fields: `http` (host, protocol, port, user_agent, usage), `encryption` (codec, seed, key
   mask as key, usage config), `decoded_strings`; `other`: `url_roles`, `string_alphabet`, `winhttp_timeouts_ms`,
   `hidden_desktop_name`.

Second generation (`extract_second_generation`):
1. `find_rotated_alphabet`: the first 64-character window of `.rdata` holding every base64 character once.
2. `find_xor_records`: every 8-aligned record whose pointer falls in the image, length 3 to 200, key below 256, and
   whose decoded bytes are printable. Domain-shaped texts are the host table, a UUID-shaped text is the build ID.
   Alphabet, at least one host and the build ID are all required, else not this family (the loader of the same
   toolkit carries the alphabet but no host table).
3. `find_lz_cells` over every base64 run of `.rdata` and `.data` (`decode_lz_cell_at`, `decode_rotated_base64`,
   `decompress_lz77`); printable plaintexts become `decoded_strings`, once each, in file order.
4. `find_message_xor_key`: the `xor <byte register>, imm8` within 6 instructions after a `lea` of the binary build
   UUID.
5. Call shapes shared with the first generation: `find_port`, `uses_https`, `find_user_agent` (the length load may
   come before or after the `lea`), `find_timeouts`.
6. `build_second_generation_config`: `http` one entry per host-table record (`uri`
   `<scheme>://<host>:<port>/`, hostname, protocol, port, path and method when the `POST` and `/` cells are present,
   user_agent, usage `c2`); `encryption` (string codec, host-table XOR with the per-record keys as `constants`,
   message codec with its key, usage `communication`); `identifier` (build ID); `decoded_strings`; `other`:
   `url_roles`, `string_alphabet`, `winhttp_timeouts_ms`.

No dead drop, no resolver: nothing is fetched.

## Usage
```
python -I wardenstealer_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate (`wardenstealer_string_codec_dll`) needs MZ, < 2 MB and one of two branches.
First generation: the keystream init (A1) and mixer loop (A2) of the string decoder, and more than 20 cell hot-path
sites (A5); A1 and A2 also occur in the Rust injector of the same toolkit, which has no A5 density and lacks the
key-mask anchor, so the CLI answers "not this family" on it. Second generation: the reverse-table loop
(`rev[alphabet[i]] = (i - key) & 0x3f`) and the LZ word decode (`& 0x1f`, `+ 4`, `>> 5`) of the cell decoder; the
loader of the same toolkit shares the alphabet but neither loop nor a host table.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--second-generation] [--negative | --foreign]`.
Default: synthetic PE32+ of the first generation with its own seed and key mask, two raw cells (`c2.example.test`,
`cookies.sqlite`) encoded by the fixture's own copy of the codec, and the five call shapes (port 8443,
`fixture-agent`, timeouts 1000/2000/3000/4000, desktop `fixturedsk`).
`--second-generation`: its own rotated alphabet, three LZ77 cells (`POST`, `/`, `cookies.sqlite`), two XOR host
records (`c2-one.example.test` key 0x41, `c2-two.example.test` key 0x77), a build-ID record and binary UUID, the
UUID copy then `xor dl, 0x5a`, the call shapes (port 8443, `fixture-agent-2`) and the two decoder-loop byte shapes.
`--negative` lacks the A5 stubs or the decoder-loop shapes (rule silent, CLI still extracts); `--foreign` lacks the
codec shapes (CLI exit 10).
`tests/check_dataset.py SAMPLES_DIR` compares with `tests/dataset.json` (expected config per real build).

## Limits
- x86-64 PE only.
- First generation: only cells whose key is a plain `movabs` near the site are decoded. Cells whose key is combined
  with a TLS or `.data` value, or built in another block of a flattened function, are not: in the known
  first-generation build this leaves out the HTTP verb and path cells (`POST`, `/`), so `http` has no `method` or
  `path`. Huffman-mode cells are skipped (one long text in that build).
- First generation: the per-build C2 message secret is produced by an obfuscated generator function whose constants
  change per build; it is not extracted, so C2 traffic cannot be decrypted from this output.
- Second generation: the hidden desktop name is not reported (no call shape established for it); `method` and
  `path` come from the presence of the `POST` and `/` cells, not from their call site; the serializer of the
  message plaintext is not part of the output; a cell of 64 KiB or more would not be found by the key probe.
- The retry delay between beacons is a bare immediate with no distinctive call shape and is not reported.
- A shape that a new build writes differently (other registers, other argument order) leaves its field out; the
  host and decoded strings do not depend on those shapes.
