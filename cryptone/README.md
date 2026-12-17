# cryptone: CryptOne unpacker

`cryptone_unpacker.py` is the core (class `CryptOne`, `extract()`, the generic `unpack()` and its CLI;
pefile, no maco); `cryptone_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.cryptone.cryptone_maco_unpacker.CryptOneUnpacker`, family `CryptOne`). No `__init__.py`.
Static only: the input, the decrypted buffer and the payload are bytes, never run, loaded or mapped as code.

CryptOne is a Delphi crypter. Its stub carries an encrypted second stage in a PE resource, and that stage carries the
payload, a PE file. The unpacker recovers the decryption parameters of the build from the file itself, decrypts the
second stage and carves the payload. No resource name, key or block size of a build is hardcoded.

## Dependencies
`requirements.txt` pins `pefile` (the core) and `maco` (the wrapper). The service builds its environment from this
file. In the lab, own venv: `cti-team sandbox venv <this folder>`. No external program. Without `pefile` the result is
`failed`.

## What it does
1. **Recover** (`recover_parameters`): for each resource of at least 4096 bytes, find `add_xorkey` by a known-plaintext
   attack on its first 24 bytes, then `data_block_size` and `junk_block_size` from the code of the stub, or else by a
   bounded search. A valid embedded PE confirms both. A file that is not a PE is taken whole as the encrypted buffer
   (command line only: the gate of the library asks for `MZ`).
2. **Decrypt**: drop the 4-byte size prefix, remove the junk blocks, reverse the ADD and XOR.
3. **Check** the head of the buffer against the known plaintexts (logged only).
4. **Carve** the last `<size dword><MZ...>` candidate that parses as a PE of that size.

One child, labelled `cryptone-payload.exe`, relation `carved`. The decrypted second stage is not written: it is raw code
without a file magic. Its SHA256 and length are in the notes.

| Result | When |
|---|---|
| `unpacked` | a payload was carved |
| `not_applicable` | no parameters could be recovered. A damaged payload ends here too, since the recovery is confirmed by a valid PE |
| `failed` | parameters recovered but no second stage or no PE; or `pefile` is missing |

The notes (prefix `cryptone:`) give the recovered parameters in hex, the SHA256 and length of the second stage,
the offset of the payload in it, and the index of the known plaintext. Resource names come from the file and are not put
in the notes; they appear only in a log line.

## How the parameters are recovered
The layout of the encrypted resource:
```
offset 0          : 4-byte size prefix
offset 4          : data_block_size encrypted bytes  (block 0)
offset 4+DB       : junk_block_size junk bytes       (dropped)
offset 4+DB+J     : data_block_size encrypted bytes  (block 1) ... same stride to the end
```
The cipher works on little-endian dwords, with `i` the offset in the plaintext, modulo 2^32:
`plaintext = (ciphered + i) XOR (i + add_xorkey)`. One real build has DB 0xDC, J 0x15 and key 0x92F98.

- **The key first.** In the first data block, encrypted offset `4+i` and plaintext offset `i` are the same whatever the
  block size. So `add_xorkey = ((c + i) XOR p) - i` is solved before the sizes are known, and must agree over 6 dwords.
  It needs a header prefix shared by the family, listed in `KNOWN_PLAINTEXTS`.
- **The sizes from the code** (`find_block_and_junk_sizes_from_code`): the stub loads the two sizes and adds them. Two
  patterns capture their addresses. Exact when it matches; a new compiler or obfuscation needs a new pattern. It has
  matched no real file yet.
- **The sizes by search** (`search_block_and_junk_sizes`): `data_block_size` in `range(16, 4096, 4)` and
  `junk_block_size` in `range(0, 2048)`. A cheap pass decrypts a few dwords at the start of blocks 1 to 3 and asks for
  printable ASCII or NUL, as in a table of API names. A full decryption and a valid embedded PE then confirm.

Comparing a decrypted buffer with a recorded plaintext to find the block boundary does not work: two builds share the
header of the stub for some bytes, then differ because their API tables differ, well before the real boundary.

The payload (`extract_payload`) is the second stage itself when it is a PE; else every `MZ` at offset 4 or more whose
preceding dword is a size, and whose slice parses with its last section inside that size. With several candidates, the
last one is taken.

## Gate
The rule `cryptone_unpacker_gate`: PE32, under 5 MB, and either
- the four byte shapes of the decoder loop (the loop that removes the junk, the core and the tail of the decryption
  loop, the hand-over by push and ret), or
- the two resource names of one known build, `RTIRTWERQQ` and `TJERTIER6`, wide, any case.

A build that changes both its names and its decoder loop does not reach this module through the library. The command
line has no gate.

## Tags and limits
Parent `packer:cryptone`, child `unpacker:cryptone`.
Limits come from `UNPACKER_CRYPTONE_<LIMIT>`, then `UNPACKER_<LIMIT>`; defaults: 1 child, 180 s. The timeout is
informative: the search has no deadline of its own, and the service bounds it. Expect up to a minute on a resource of
several megabytes when the code patterns do not match.

## Run
```
cti-team sandbox run <folder>/cryptone_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
maco <folder> FILE --binarydir DIR --pretty
```
The core prints the result as JSON. Exit codes: `0` unpacked, `10` identified, `11` not applicable, `12` refused,
`13` failed, `2` usage. Outside the lab, run the core with `python3 -I`.

Parameters known in advance can be given in Python: `CryptoneParams.from_config_file(path)`, then `cryptone_unpack()`.

| Key of the config file | Meaning |
|---|---|
| `data_block_size`, `junk_block_size`, `add_xorkey` | required; hex string or integer |
| `location` | `resource` (default; needs `resource_type` and `resource_name`: a string is a name, any case, a number an id), `offset` (needs `file_offset` and `length`), `standalone` (the whole file is the buffer) |

## Tests
`tests/make_fixture.py OUT_DIR` writes generated files, without any byte of a real build:

| File | Content | Expected |
|---|---|---|
| `positive.bin` | PE32 whose `.text` holds the four decoder shapes (bytes, not real code) and one resource of 4654 bytes: known plaintext 0, then `<size><minimal PE32>`, then padding, encrypted with key 0x1A2B3C and blocks 0x50 / 0x0D | `unpacked`, one child of 1024 bytes |
| `not_packed.bin` | same shape, no decoder bytes, a resource in no known plaintext | `not_applicable`; the gate does not fire |
| `no_resource.bin` | PE32 without decoder bytes or resource | `not_applicable`; the gate does not fire |
| `damaged.bin` | `positive.bin` with the `PE` signature of the payload broken | `not_applicable`, after about 3 s of search |

`tests/test_core.py` also covers the whole-file fallback, the `failed` cases, the child cap and the cipher round trip.

## Limits
- The generated files prove the code paths, the cipher and the gate. They do not prove that other real builds keep this
  layout.
- Only a second stage in a PE resource, or a whole-file buffer, is found. One inside a section needs `location: offset`,
  set by hand in Python.
- Resources under 4096 bytes are skipped.
- A payload that is itself encrypted again is not decrypted further.
