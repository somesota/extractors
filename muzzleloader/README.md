# muzzleloader: MuzzleLoader config extractor and unpacker

One MACO class, `MuzzleLoaderExtractor` in `muzzleloader_maco_extractor.py` (parser id `somesota.muzzleloader.muzzleloader_maco_extractor.MuzzleLoaderExtractor`, family
`MuzzleLoader`), gives the config and the files a sample carries, in one result. It calls two cores, each usable alone:

| File | Role |
|---|---|
| `muzzleloader_extractor.py` | the config: class `MuzzleLoader`, `extract(data)` and its command line. No maco |
| `muzzleloader_unpacker.py` | the carried files: class `MuzzleLoader`, `extract()`, the generic `unpack()` and its command line. No maco |
| `muzzleloader_maco_extractor.py` | maps both results to one MACO model, and holds the YARA gate |

No `__init__.py`. Static only: the input and every child are bytes, never run or loaded.

## Dependencies
`requirements.txt` pins the third-party imports of the two cores and of the wrapper (`capstone`, `pefile`, `pycryptodomex`, `maco`).
The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
No external program.

## One result
The class runs when one of its rules matches (`MuzzleLoader_family_string_decryptor_api_hash`, `MuzzleLoader_unpacker_gcm_driver`), then calls both cores on the same bytes.

| The file holds | The model holds |
|---|---|
| a config and carried files | the config fields, the children in `binaries`, and the unpacker's verdict in `other` |
| a config only | the config fields |
| carried files only | `family`, the children in `binaries`, and the verdict in `other` |
| neither | nothing: the library reports no result |

The verdict keys in `other` are `unpacker`, `unpacker_version`, `status`, `message`, `parent_tags`, `child_tags` and `notes`.
When the unpacker fails on a file that has a config, the config is kept and `other.unpack_error` gives the message.
When it fails on a file without a config, the class raises `ExtractionFailed`.

```
maco <this folder> FILE --binarydir DIR --pretty
```

## How the sample protects its config
MuzzleLoader is a 64-bit Zig loader that drops a vulnerable signed driver to remove security-product kernel callbacks,
then downloads and runs a next stage. Every operational string is encrypted; nothing is in plain text.
- **Decryptor**: three inlined copies of one routine, each starting its body with `mov edi, [r9]` (the 4-byte salt)
  and `movups xmm0, [rip+x]` (the upper half of a 32-byte key base held in `.rdata`).
- **Per string**: `key = SHA256(key base || salt)` (AES-256), counter block `= SHA256(salt || string id as u32
  little-endian)[:16]`, AES-CTR with a 128-bit big-endian increment.
- **Call sites**: the caller passes the ciphertext in `rdx`, the length in `r8`, a pointer to the salt (stored right
  after the ciphertext) in `r9` and the string id in `[rsp+0x20]`; `and dword [rsp+0x20], 0` stores id 0.
- **Security-driver table**: 24-byte entries `{u64 ciphertext VA, u64 length, u32 string id, 4-byte salt}` with
  consecutive ids, decrypted by a loop (20 entries in the known build).
- **Use**: a WinHTTP GET of the next-stage URL with one fixed custom header and an empty User-Agent; the body runs as
  an EXE, an MSI, a footer-tagged container or shellcode. The kernel PDB comes from the Microsoft symbol server (host,
  path and User-Agent are decrypted strings).

## What the extractor does
1. `find_decryptors`: the prologue anchor in code sections; the `.pdata` function that holds it is a decryptor, and
   the RIP displacement gives the key base it loads.
2. `decryptor_calls` + `read_call_arguments`: capstone over the code, every direct call to a decryptor, the four
   arguments tracked back to the previous call (`lea reg, [rip+x]`, `mov reg, imm`, `push imm`/`pop reg`, register
   copies, the id store). `decrypt_call_sites` decrypts each one; a result that is not text is dropped.
3. `decrypt_driver_table`: in the data sections, the longest run (4 or more) of table entries with consecutive ids
   that all decrypt to text.
4. `read_plaintext_urls`: URLs stored as text in a section (none in the known build), kept without a usage.
5. `build_config`, by shape: each decrypted URL is `http` usage `download` (method GET, with the decrypted
   `Name: value` header); a host plus a `/.../symbols/` path is the symbol server URL, usage `other`, with the
   decrypted `Name/1.2.3` User-Agent; the reason per URL in `other.url_roles`. `encryption` holds the key base
   (`AES-256`, `CTR`, usage `config`); `decoded_strings` every decrypted string; `other` the scheme, the targeted
   security drivers, the vulnerable-driver device, the command-line flags and the elevation moniker.

## Extractor command line
```
python3 -I muzzleloader_extractor.py FILE    # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
No dead drop: no `--resolve`, no network. The `yara_rule` gate (`MuzzleLoader_family_string_decryptor_api_hash`)
needs MZ, a file under 2 MB, the decryptor prologue (RIP displacements wildcarded) and one of the two DJB2 API-hash
loops (seed 0x1505).

The output holds per-build secrets (the string key base and the download header value): the wrapper declares
`sharing = "TLP:AMBER"`.

## Tests of the extractor
- `tests/make_fixture.py OUT [--negative | --plaintext]`: synthetic PE32+ with one decryptor, seven call sites and a
  4-entry driver table, made-up key base and values (`payload.example.test`, `symbols.example.test`, `\\.\SynthDrv`).
  `--negative` lacks the prologue (rule silent, CLI exit 10); `--plaintext` adds `http://203.0.113.5/plain/path` as
  text (an `http` entry without usage).
- `tests/check_dataset.py SAMPLES_DIR` compares the core with `tests/dataset.json` (expected config per real build;
  the secret values are compared by their SHA256).

Limits: x64 PE only; a string whose arguments are not literal at the call site (passed through memory or computed)
is not decoded; the symbol-server URL is rebuilt as `https://` + host + path (the sample appends the PDB name, GUID
and age at run time).

## How the loader holds its driver
MuzzleLoader is a 64-bit Zig loader. It carries a signed vulnerable kernel driver (in the known build an AMD
`PDFWKRNL.sys` by its version resource, 80,536 bytes, signature data included), writes it as a randomly named `.sys`
file and starts it as a demand-start service to read and write kernel memory.
- **Ciphertext**: split into chunks stored back to back in `.rdata` (16 chunks in the known build), listed by a table
  of `{u64 VA, u64 length}` records.
- **Cipher**: AES-256-GCM, no additional data. The 12-byte nonce is built in code as the counter block J0 by two
  `movabs` (8 nonce bytes, then 4 nonce bytes followed by `00 00 00 01`); the same nonce is stored in `.rdata` between
  the 16-byte tag (before it) and the 32-byte key (after it). The loader checks the tag before it writes the file.
- **Handover**: the whole plaintext is written, read back and compared; nothing is trimmed.

## What the unpacker does
1. `MuzzleLoader.__init__`: parse with pefile; not a PE or not AMD64 -> not applicable.
2. `find_nonces`: the J0 `movabs` pair in the code sections. `find_key_material`: each copy of the nonce in a data
   section gives (key after it, tag before it). None -> not applicable.
3. `find_chunk_tables`: maximal runs (2 or more records, 1 KiB or more in all) of 16-byte records whose chunks lie in
   the file and follow each other in memory.
4. `decrypt_driver`: the first table whose concatenated chunks authenticate under a (key, nonce, tag) triple. Key
   material found but no table authenticates -> failed.
5. `check_driver`: the plaintext must parse as a PE, then it goes to `collector.add` (one child).
No address, key, nonce, chunk count or driver size is hardcoded.

## Gate, tags and limits of the unpacker
- Child tags `unpacker:muzzleloader`; parent tag `packer:muzzleloader` (the only value in `PARENT_TAGS_ALLOWED`);
  relation `decrypted`; child name `muzzleloader-driver.bin` (a label).
- `yara_rule` `MuzzleLoader_unpacker_gcm_driver`: MZ, under 2 MB, the string decryptor prologue, a DJB2 API-hash loop
  (seed 0x1505) and the J0 `movabs` pair. Code shape only, no per-build value.
- Limits from `UNPACKER_MUZZLELOADER_*` then `UNPACKER_*`: `MAX_CHILDREN` default 1; a table larger than
  `MAX_CHILD_BYTES` is skipped; `TIMEOUT_SECONDS` unused (no external tool).

## Unpacker command line
```
python3 -I muzzleloader_unpacker.py FILE --output-dir DIR [--verbose]
# exit 0 unpacked, 10 identified, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage
```

## Tests of the unpacker
`tests/make_unpack_fixture.py OUT_DIR` writes three synthetic loaders with a made-up key and nonce; the plaintext is a
1 KiB PE32+ with one section (`ret`), not a driver:
- `positive.bin`: exit 0, one child, its SHA256 printed by the fixture script;
- `not_packed.bin`: no J0 immediates: rule silent, exit 11, nothing written;
- `damaged.bin`: one tag bit flipped: exit 13, no child.

A fixture cannot prove the real build's layout; the known build was checked separately (same child SHA256 as an
independent decryption, GCM tag verified).
