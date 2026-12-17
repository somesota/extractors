# amadeyloader: AmadeyLoader config extractor

`amadeyloader_extractor.py` is the core (class `AmadeyLoader`, `extract(data)`, CLI; pefile, no maco);
`amadeyloader_maco_extractor.py` is the MACO wrapper (parser id
`somesota.amadeyloader.amadeyloader_maco_extractor.AmadeyLoaderExtractor`, family `AmadeyLoader`). No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file.

## How the sample holds its config
The bot (x86 C++ build of the Amadey 5.x line) has no encrypted config blob. In `.rdata`:
- **Config block**: four lowercase-hex literals in a row: the 32-character string key, the 32-character mutex
  (also the RC4 key of the C2 registration body), the 6-character build id (sent as `sd` at registration) and one
  32-character value no code reads.
- **Encoded literals**: right after the block, NUL-separated literals in the family's string scheme. Per character
  of the literal: if it is in the 63-character alphabet `a-zA-Z0-9<space>`, subtract the alphabet index of the key
  character at the same position (key repeated) modulo 63; other characters (`=`, `+`, `/`) pass unchanged. The
  result is standard base64, read up to the first `=`. The first literals are the C2 slots (host, then gate path;
  empty slots have no literal), the version, the install folder and file name; then every runtime string of the bot.
- **Derived values**: the bot speaks plain HTTP on port 80 (WinINet), POST to the gate. It uploads screenshots to
  `<gate>?scr=1` and downloads plugins with GET from `<gate folder>/Plugins/<name>`. It copies itself to
  `%TEMP%\<install folder>\<install file>` (`%USERPROFILE%` instead of `%TEMP%` on server builds of Windows) and
  keeps plugins in `%APPDATA%\<first 14 characters of the mutex>\`.

## What the core does
1. `find_config_block`: the hex block (regex) in a non-executable section; the file must also carry the alphabet
   followed by a NUL.
2. `read_literals` / `decode_string`: decode the literals after the block until one does not decode to text.
3. `find_c2_slots`: each host-shaped literal (IPv4 or domain) directly followed by a `/....php` literal;
   `find_install_name`: a 10-hex literal directly followed by an `.exe` literal; version: the first `N.N` literal.
4. `build_config`: MACO fields. Per slot (`add_slot_urls`) the gate URL `usage: c2`, the screenshot URL
   `usage: upload` and the plugin folder URL `usage: download` (the last two only when the `?scr=1` and `/Plugins/`
   literals decode); `identifier` = build id; `mutex`; `encryption` = the string scheme with its key (`config`) and
   RC4 with the mutex (`communication`); `paths` = plugin folder and both install paths; `decoded_strings` = every
   decoded literal, in file order, once; `other.unused_config_value`.

No dead drop, no resolver, no `--resolve`. Nothing is fetched or executed. The string key and the mutex are per-build
secrets: treat the output as sensitive.

## Usage
```
python -I amadeyloader_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate `amadeyloader_alphabet_and_config_block` needs MZ, < 8 MB, the alphabet with its NUL and the
hex block shape.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--negative]`: synthetic PE32 with the alphabet, a made-up block and encoded literals: two
C2 slots (`192.0.2.7`, `198.51.100.8`), version `9.99`, install `0123abcdef\Fix.exe`; `--negative` lacks the alphabet
(rule silent, CLI exit 10). `tests/check_dataset.py SAMPLES_DIR` compares with `tests/dataset.json` (expected config
per real build, keys and mutex as `sha256:<hex>`).

Limits: PE builds that keep the 32/32/6/32 hex block and the 63-character alphabet; a packed build is not
extracted before unpacking. The port, methods and derived URLs come from the code of the known build, not from the
config. The C2 protocol (registration body, task records) is not reproduced here.
