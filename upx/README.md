# upx: UPX unpacker

`upx_unpacker.py` is the core (class `Upx`, `extract()`, the generic `unpack()` and its CLI; standard library and the
`upx` program, no maco); `upx_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.upx.upx_maco_unpacker.UpxUnpacker`, family `UPX`). No `__init__.py`.
Static only: UPX decompresses the file, and neither the input nor the child is ever run or loaded.
`UPX` is the name of the public packer, not of a malware family.

## Dependencies
`requirements.txt` pins `maco` (the wrapper); the core needs only the standard library. The service builds its
environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.

External program: `upx`, on `PATH` or named by the variable `UPX_BINARY`. It is not shipped here. Without it the result
is `failed`. The bytes of the child depend on the UPX version: compare children made with the same version.

## What it does
1. Gate: the file starts with `MZ` and is at least 64 bytes long. In the library, the rule `upx_unpacker_gate` also asks
   for the header magic `UPX!`, which standard UPX always writes.
2. `upx -d IN -o OUT`, as a list of arguments, without a shell, with a timeout.
3. UPX prints `NotPackedException`: `not_applicable`, nothing is written. Any other error, or a timeout: `failed`.
4. The output must start with `MZ` and fit the child cap, else the result is `refused`. A child equal to the input is
   dropped.

A file whose UPX header was altered so that `upx -d` refuses it is not unpacked.

## Tags and limits
Parent `packer:upx`, only after a successful decompression. Child `unpacker:upx`, one child, named by its SHA256.
Limits come from `UNPACKER_UPX_<LIMIT>`, then `UNPACKER_<LIMIT>`; defaults: 1 child, 120 s.

## Run
```
cti-team sandbox run <folder>/upx_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
maco <folder> FILE --binarydir DIR --pretty
```
The core prints the result as JSON. Exit codes: `0` unpacked, `10` identified, `11` not applicable, `12` refused,
`13` failed, `2` usage. Outside the lab, run the core with `python3 -I`.

## Tests
- `tests/make_fixture.py OUT_DIR` writes `packed_t32.bin` (one child expected) and `plain_t32.bin` (not applicable):
  pip's harmless launcher stub `t32.exe`, packed with `upx -9`. It needs `upx`.
- `tests/test_core.py` checks the core, the guards on the children and the command line on the same generated data.
