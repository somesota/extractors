# innosetup: Inno Setup unpacker

`innosetup_unpacker.py` is the core (class `InnoSetup`, `extract()`, the generic `unpack()` and its CLI; pefile and the
`innoextract` program, no maco); `innosetup_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.innosetup.innosetup_maco_unpacker.InnoSetupUnpacker`, family `InnoSetup`). No `__init__.py`.
Static only: the installer and its files are parsed and decompressed, never run or loaded.
`InnoSetup` is the name of the public installer maker, not of a malware family.

## Dependencies
`requirements.txt` pins `pefile` (the detection) and `maco` (the wrapper). The service builds its environment from this
file. In the lab, own venv: `cti-team sandbox venv <this folder>`.

External program: `innoextract`, on `PATH`, for the legacy layout only. It is not shipped here. Without it a legacy
installer is tagged and nothing is extracted.

## What it does
1. Gate: the file starts with `MZ` and is at least 64 KB long. In the library, the rule `innosetup_unpacker_gate` also asks
   for a PE32 header and the magic of the offset table, `72 44 6C 50 74 53 CD E6 D7 7B 0B 2A`.
2. Detection: the offset table in the resource `RT_RCDATA/11111` and its version field (`src/innosetup_detect.py`).
3. Version 2 or more, the 7.x layout: read in Python (`src/innosetup7_format.py`). The transform of call instructions is
   reversed, and each file is checked against the SHA-256 that Inno Setup recorded.
4. Version 1, the legacy layout: `innoextract --extract`, as a list of arguments, without a shell, with a timeout.
5. Encrypted files are skipped and the installer is tagged. No password is ever passed or guessed.

Only the files of the installer are taken, not its uninstaller stub.

## Tags and limits
Parent: `innosetup`, then `innosetup:7x` or `innosetup:legacy`, and `innosetup:password-protected` when a file or the
header is encrypted. Child: `unpacker:innosetup`. A child keeps the file name of the installer, cleaned: last path
component, `[A-Za-z0-9._-]` only.
Limits come from `UNPACKER_INNOSETUP_<LIMIT>`, then `UNPACKER_<LIMIT>`; defaults: 16 children, 300 s.

## Run
```
cti-team sandbox run <folder>/innosetup_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
maco <folder> FILE --binarydir DIR --pretty
```
The core prints the result as JSON. Exit codes: `0` unpacked, `10` identified (an installer, nothing extracted),
`11` not applicable, `12` refused, `13` failed, `2` usage. Outside the lab, run the core with `python3 -I`.

## Tests
- `tests/make_fixture.py OUT_DIR` writes `table_v2_7x.bin` and `table_v1_legacy.bin` (identified, with their tags) and
  `no_table.bin` (not applicable): tiny PE32 files with or without the offset table, built by `tests/fixture_inno.py`.
- `tests/test_core.py` checks the gate, the detection and the dispatch on the same data.

The generated files hold no installer data. **The extraction of real files is not tested**: there is no harmless real
installer in the tests.

| Folder | Content |
|---|---|
| `src/` | `innosetup_detect.py` (which layout), `innosetup7_format.py` (the 7.x reader), `innosetup7_crypto.py` (key derivation and XChaCha20 of the 7.x format, used only with a known key) |
| `tests/` | the generated files and the checks |
