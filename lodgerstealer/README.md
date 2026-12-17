# lodgerstealer: LodgerStealer config extractor and unpacker

One MACO class, `LodgerStealerExtractor` in `lodgerstealer_maco_extractor.py` (parser id `somesota.lodgerstealer.lodgerstealer_maco_extractor.LodgerStealerExtractor`, family
`LodgerStealer`), gives the config and the files a sample carries, in one result. It calls two cores, each usable alone:

| File | Role |
|---|---|
| `lodgerstealer_extractor.py` | the config: class `LodgerStealer`, `extract(data)` and its command line. No maco |
| `lodgerstealer_unpacker.py` | the carried files: class `LodgerStealer`, `extract()`, the generic `unpack()` and its command line. No maco |
| `lodgerstealer_maco_extractor.py` | maps both results to one MACO model, and holds the YARA gate |

No `__init__.py`. Static only: the input and every child are bytes, never run or loaded.

LodgerStealer is a two-stage Rust toolkit for Windows x64: an injector EXE that carries the stealer DLL XORed in
`.rdata` and injects it into a hidden browser, and the stealer DLL itself, which takes its C2 from a Telegram
channel description. The extractor reads both stages, as data only.

## Dependencies
`requirements.txt` pins the third-party imports of the two cores and of the wrapper (`pefile`, `maco`).
The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
No external program.

## One result
The class runs when one of its rules matches (`LodgerStealer_family_syscall_toolkit`, `LodgerStealer_injector_toolkit_exe`), then calls both cores on the same bytes.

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

## How the toolkit hides its values
- **Strings** (both stages): the public `cryptify` crate with its default key `xnasff3wcedj`, loaded as two
  immediates. Each literal sits in `.rdata` with no length prefix; the call site passes it as
  `lea rdx, [rip+literal]` and the length in `r8` (`mov r8d, imm32` in the stealer, `push imm8; pop r8` in the
  injector). Decoding: `plain[i] = literal[i] ^ key[i % 12]`, the index restarting for every literal.
- **Stealer network config**: three literals of the network routine: the Telegram dead drop
  `https://t.me/<channel>`, the hardcoded fallback C2 `https://<host>:443`, and a 32-digit secret. The AES-256 key of
  the C2 messages is SHA-256(secret); every request body opens with the 12-byte tag SHA-256(secret || secret)[:12].
  Requests are `POST /` over HTTPS with no User-Agent.
- **Dead drop**: the stealer GETs the channel page, takes the text of `<div class="tgme_page_description"`
  (inline tags dropped, nothing replaces them, Unicode White_Space trimmed at both ends, no entity decoding) and
  tries `https://<text>:443` first; when that fails it probes the fallback C2. Both are contacted, so both are `c2`.
- **Loader export**: the stealer DLL exports a reflective loader (PEB walk with ROR13 hashes; `kernel32.dll` hashes
  to `0x6A4ABC5B`); the injector names it as a cryptify literal and starts its remote thread there.
- **Injector payload**: the whole stealer DLL XORed with a 256-byte repeating key (`out[i] = blob[i] ^ key[i & 0xFF]`,
  no header, no compression); the key is stored right after the blob.

## What the extractor does
1. `decode_cryptify_strings`: regex over the executable section for the two call-site shapes; each literal is read by
   RVA and XORed with the key; non-printable results are not literals and are dropped.
2. Shape finder on the decoded literals: a `https://t.me/<channel>` URL is the dead drop, another full URL is the
   fallback C2 when a 32-digit secret is present (otherwise `usage: other`, role "unclassified"), the 32 digits are
   the secret.
3. `find_payload` (injector): XORed zero padding of the DLL (512 zero bytes or more, always present in section
   padding) shows up as two equal 256-byte blocks in a row: the key, rotated by its position. For each rotation, the
   blob start is where `key[:16]` turns the bytes into the standard DOS header; the size is the last section's raw end
   read from the decoded header; the layout is accepted only when the same 256 bytes follow the blob.
4. `loader_export`: the export whose code holds the ROR13 `kernel32.dll` hash; in the injector it is read from the
   decoded payload and kept only when the injector holds that name as a cryptify literal.

| Value | Field | Form | Role |
|---|---|---|---|
| Dead-drop URL | `http` (`usage: dead_drop_resolver`, `method: GET`) | URL as decoded, `https://t.me/<channel>` | dead drop, channel description names the C2 |
| Fallback C2 URL and domain | `http` (`usage: c2`, `method: POST`, `hostname`, `port`) | `https://<host>:443/`, host lowercase | fallback C2 |
| C2 secret | `encryption[AES-256-CBC].seed` | 32 decimal digits as decoded | C2 secret, key and tag derive from it |
| C2 AES-256 key | `encryption[AES-256-CBC].key` (`usage: communication`) | 64 lowercase hex | AES-256 C2 key, SHA-256 of the secret |
| C2 envelope tag | `other.c2_envelope_tag` | 12 bytes, spaced lowercase hex | 12-byte tag opening every C2 body |
| cryptify string key | `encryption[xor].key` (`usage: config`) | literal ASCII | cryptify string key, public crate default |
| Loader export name | `other.loader_export` | literal, case kept | loader export of the stealer, thread start named by the injector |
| Payload XOR key | `encryption[xor].key` (`usage: binary`) | first 16 bytes of the 256-byte key, 32 lowercase hex | payload XOR key, per build |
| Payload SHA-256 | `other.payload_sha256` | 64 lowercase hex | payload, as dropped |

`other.url_roles` gives the role of every URL. With `--resolve`, `other.dead_drop_resolver` holds
`resolved_description` (the channel text) or `resolve_error`, and the resolved `https://<text>:443/` is added as
`usage: c2` with the role "C2 named by the dead-drop channel description".

## Extractor command line
```
python3 -I lodgerstealer_extractor.py FILE [--resolve]
# exit 0 extracted, 10 not this family, 13 resolve failed, 2 usage
```
The `yara_rule` gate (`LodgerStealer_family_syscall_toolkit`) needs MZ, < 8 MB and three toolkit anchors shared by
both stages: the 71-byte hand-written indirect-syscall invoker (frame size and argument count wildcarded), the
cryptify key load (registers wildcarded) and the first 32 bytes of the cryptify ciphertext of the syscall string block.

## Dead-drop resolver (opt-in)
`--resolve` on the CLI, or `CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS=1` in the service. HTTPS GET of the dead-drop URL only,
host on `LEGIT_DEAD_DROP_HOSTS` (`t.me`), allowlist and scheme re-checked on every redirect, empty User-Agent (the
stealer sends none), 15 s timeout, 1 MB read cap. The page is parsed as data with the stealer's own rules; a failure
never changes the extraction and is reported as `resolve_error`. Nothing else is ever contacted: the resolved host and
the fallback C2 are reported, never fetched.

## Tests of the extractor
- `tests/make_fixture.py OUT_DIR`: synthetic PE32+ files: `stealer.bin` (fake `t.me/synthetic_channel`,
  `c2.example.test`, a 32-digit secret, export `SyntheticLoader`), `injector.bin` (`stealer.bin` XORed with a
  synthetic key, key after it) and `negative.bin` (no anchors: the rule is silent, the CLI exits 10).
- `tests/check_resolver_offline.py`: the page parser on synthetic channel pages (tags, trim set, stray `>`, unclosed
  `<`, entities kept, empty or missing description refused) and the redirect allowlist; no network.
- `tests/check_dataset.py SAMPLES_DIR`: compares `http`, `encryption` and `other` with `tests/dataset.json`
  (expected config per real build, both stages).

## Limits of the extractor
- x86-64 PE only. A build with another cryptify key, or another call-site shape for the literal length, is not
  decoded (the key load anchor of the rule then fails as well).
- A literal reached only through a register copy (`lea r14, ...; mov rdx, r14`) is skipped; the config literals of
  the known build use the direct form.
- The payload search needs the plaintext DLL to hold 512 zero bytes in a row (section padding) and the standard
  DOS header head `4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00`.
- The resolved C2 is only as current as the channel description at fetch time.

## How the unpacker works
The LodgerStealer injector (Rust, x64 EXE) carries the stealer DLL in `.rdata`, XORed with a 256-byte repeating key
(`out[i] = blob[i] ^ key[i & 0xFF]`, no header, no compression, no IV). The key is stored right after the blob. The
injector decodes the whole DLL and injects it, starting a remote thread at the DLL's loader export.

How the module finds it, without fixed offsets:
1. Gate: the cryptify default-key immediate (`xnasff3w`) the toolkit loads; otherwise `not_applicable`.
2. `periodic_blocks`: XORed zero padding of the DLL (512 zero bytes or more) appears as two equal 256-byte blocks
   in a row; such a block is the key, rotated by its position. Flat blocks (plain padding of the EXE) are skipped,
   64 candidates at most.
3. `find_encrypted_payload`: for each rotation, the blob start is where `key[:16]` turns the bytes into the
   standard DOS header head and whose distance to the block matches the rotation.
4. `extract`: the size is the last section's raw end read from the decoded headers; the blob must fit in the file
   and be followed by the same 256 key bytes (else `failed`); the decoded file must be an x64 DLL with its entry
   point inside a section (else `failed`). The DLL goes to `collector.add` as `lodgerstealer-payload.dll`.

| Item | Value |
|---|---|
| `CHILD_TAGS` | `unpacker:lodgerstealer` |
| `PARENT_TAGS_ALLOWED` | `packer:lodgerstealer` |
| `CHILD_RELATION` | `decrypted` |
| `DEFAULT_MAX_CHILDREN` | 1 |
| `MIN_INPUT_BYTES` | 0x400 |

## Unpacker command line
```
python3 -I lodgerstealer_unpacker.py FILE --output-dir OUT/ [--verbose]
# exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```
The `yara_rule` gate (`LodgerStealer_injector_toolkit_exe`) needs MZ and a PE signature, a file that is not a DLL
(characteristics bit 0x2000 clear), < 8 MB and three toolkit anchors: the 71-byte indirect-syscall invoker, the
cryptify key load and the first 32 bytes of the cryptify ciphertext of the syscall string block. The stealer DLL
carries the same anchors but is a DLL, so the rule stays silent on it (and the core finds no blob in it).

## Tests of the unpacker
`tests/make_unpack_fixture.py OUT_DIR` writes synthetic PE32+ files: `positive.bin` (EXE with the anchors and a harmless
synthetic DLL XORed behind them, key after it): exit 0, one child equal to `payload.dll`; `not_packed.bin` (the
synthetic DLL alone): exit 11, nothing written, rule silent; `damaged.bin` (`positive.bin` cut inside the blob):
exit 13. `tests/check_unpack_dataset.py SAMPLES_DIR` compares status and children (SHA-256, size) with `tests/unpack_dataset.json`
(expected result per real file).

A fixture cannot prove that a real build's DLL holds the zero padding the search relies on, nor that a real build
keeps the standard DOS header; the dataset check covers the known build.

## Limits of the unpacker (environment variables)
`UNPACKER_LODGERSTEALER_<LIMIT>`, then `UNPACKER_<LIMIT>`: `MAX_CHILDREN` (1), `MAX_INPUT_BYTES` (50 MB),
`MAX_CHILD_BYTES` (50 MB), `MAX_TOTAL_BYTES` (256 MB). `TIMEOUT_SECONDS` is unused (no external tool). The search
runs in well under a second on a 2 MB injector.
