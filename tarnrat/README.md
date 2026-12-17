# tarnrat: TarnRat config extractor and unpacker

One MACO class, `TarnRatExtractor` in `tarnrat_maco_extractor.py` (parser id `somesota.tarnrat.tarnrat_maco_extractor.TarnRatExtractor`, family
`TarnRat`), gives the config and the files a sample carries, in one result. It calls two cores, each usable alone:

| File | Role |
|---|---|
| `tarnrat_extractor.py` | the config: class `TarnRat`, `extract(data)` and its command line. No maco |
| `tarnrat_unpacker.py` | the carried files: class `TarnRat`, `extract()`, the generic `unpack()` and its command line. No maco |
| `tarnrat_maco_extractor.py` | maps both results to one MACO model, and holds the YARA gate |

No `__init__.py`. Static only: the input and every child are bytes, never run or loaded.

TarnRat is a toolkit of two files: an x64 MinGW HVNC agent that speaks WebSocket over pinned TLS, and a small
browser-key helper DLL the agent carries in its image and maps into browser processes. The extractor reads either.

## Dependencies
`requirements.txt` pins the third-party imports of the two cores and of the wrapper (`pefile`, `cryptography`, `maco`).
The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
No external program.

## One result
The class runs when one of its rules matches (`tarnrat_agent_or_helper`, `tarnrat_agent_with_helper`), then calls both cores on the same bytes.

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

## How the agent carries its config
- **String records**: every sensitive string is a record `{u32 seed; ciphertext[n]; u8 done}` in a 16-byte slot of
  a writable section, decrypted in place at run time (the done flag is 0 on disk, zero padding follows it up to the
  next slot). Keystream: `state = seed ^ 0x9e3779b97f4a7c15`, then for each byte `state ^= state << 13;
  state ^= state >> 7; state ^= state << 17` (64-bit) and the key byte is `(state >> 24) & 0xff`. Plaintexts are
  ASCII ended by `00`, or UTF-16LE ended by `00 00`.
- **Port**: an immediate of the defaults routine, `mov eax, <port>; lea r9, [rip+host]; mov [rbx+0x20], ax`
  (`b8 <u32> 4c 8d 0d <rel32> 66 89 43 20`). The known build uses 443.
- **Signing key**: a 32-byte Ed25519 public key in read-only data, passed by address (`lea r8|r9, [rip+key]`) to
  the routine that checks `--load` containers and update files. The agent file itself is signed: its last 64
  bytes are a pure Ed25519 signature over everything before them.
- **Stub key**: a post-link stub appended as the last section starts its data with `PGD1`, an unread u32, then a
  16-byte RC4 key meant for a region table; in the known build the table is empty and the key is never used.
- **Helper DLL**: a complete PE32+ DLL stored as is in read-only data (no encoding); its last section ends at its
  carved size.

## What the extractor does
1. `string_records`: decode every 16-byte slot of each writable section; keep the slots that decode to a
   terminated printable string followed by a zero done flag and zero padding (`decode_record`).
2. `agent_fields`: assign MACO fields by value shape, keeping every value found. A host is a dotted ASCII name whose
   last label is alphabetic and not `dll`/`exe`; the path is the record starting with `/`; the build token is 12 to
   32 lowercase letters and digits with at least one digit and one letter above `f`; the pin is 64 lowercase hex;
   the build tag is the `%LOCALAPPDATA%\<tag>` install folder record. An IPv4 record that is not globally routable
   (the builder's documentation-range placeholder, used only when no server is configured) is not reported; a
   routable one would be reported with `usage: other`.
3. `default_port`: the port immediate; exactly one anchor match, else no port.
4. `signing_key`: every `lea r8|r9, [rip+disp32]` target in the executable sections is tried as an Ed25519 key over
   the file's trailing signature; the one that verifies is the signing key (no fixed address).
5. `stub_rc4_key`: the 16 bytes 8 bytes after the last `PGD1`.
6. `embedded_dll` and `helper_facts`: the first DLL after the agent's own header whose section table ends inside the
   file; its export DLL name, its export in a code section (thread routine) and its export in a data section
   (mailbox), and its block of NUL-separated `.exe` names (exactly one such block). Given the helper DLL alone, only
   these facts are reported.

| Value | MACO field |
|---|---|
| C2 host, port, WebSocket path | `http[]` `uri` `wss://<host><path>`, `protocol: wss`, `hostname`, `port`, `path`, `usage: c2` |
| build token (body of the first type 2 message after the upgrade) | `password` |
| build tag (also the version-info name) | `identifier` |
| pinned SHA-256 of the C2 SubjectPublicKeyInfo | `encryption[]` `algorithm: TLS`, `constants`, `usage: communication` |
| Ed25519 key verifying `--load` containers and updates | `encryption[]` `algorithm: Ed25519`, `public_key` (64 lowercase hex), `usage: binary` |
| stub RC4 key, per build | `encryption[]` `algorithm: RC4`, `key` (32 lowercase hex), `usage: binary` |
| helper DLL name in the export directory | `other.helper_dll_name` |
| helper thread-routine export | `other.helper_bootstrap_export` |
| helper mailbox export | `other.helper_mailbox_export` |
| browser process-name selection block, in order | `other.browser_process_name_block` (names with `\0` written between them) |
| embedded browser-key helper DLL, as dropped | `other.helper_dll_sha256` (agent only) |
| role of `http`, `password`, `identifier` | `other.roles` |

No resolver: the agent has no dead drop on a public platform. The extractor never contacts the C2.

## Extractor command line
```
python3 -I tarnrat_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate (`tarnrat_agent_or_helper`) needs MZ, below 8 MB, and either the helper's export-name block
(`hvnc_abe.dll\0abe_bootstrap\0g_abe_scratch\0`, present in the helper and in the agent that carries it) or more than
20 of each inline string-decoder anchor (the `movabs` of `0x9e3779b97f4a7c15` and the 13/7/17 shift step).
The wrapper's `sharing` is `TLP:AMBER`: the config holds the build token and the operator signing key.

## Tests of the extractor
`tests/make_fixture.py OUT_DIR` writes synthetic PE32+ files: `agent.bin` (fabricated records, port 8443, decoder
anchors, signing key with a valid trailing signature, `PGD1` stub, synthetic helper DLL), `helper.bin` (that DLL
alone, process names `alpha.exe`, `beta.exe`, `gamma.exe`) and `negative.bin` (plain PE: rule silent, exit 10). The
script prints the expected keys and the helper SHA-256. `tests/dataset.json` holds the expected config of each
published member, keyed by its SHA-256.

## Limits of the extractor
- A build that changes the record codec, the defaults-routine layout or the stub header is reported without the
  missing values (no port without the anchor, no RC4 key without `PGD1`); no string record with a host shape means
  the file is not reported as an agent.
- A file changed after signing (bytes appended or removed) gives no signing key.
- The helper is found as the first embedded DLL; a build carrying several DLLs reports the first only. Process names
  are read from the contiguous block; a build that spreads them apart is reported without the block.
- Environment variables (`HVNC_SERVER`, `HVNC_PORT`, `HVNC_TOKEN`, `HVNC_PIN`, `HVNC_KEY`) and the `agent.ini` file
  override the built-in values on the victim at run time; they are not in the file.

## How the unpacker works
The TarnRat agent (x64 MinGW EXE, HVNC WebSocket agent) carries its browser-key helper, a complete x64 DLL, as plain
bytes in its read-only data: no encoding, no compression, no length field. At run time the agent maps that DLL into
browser processes and starts it at its code export. The DLL's own section table gives its size: the end of its last
section's raw data.

How the module finds it, without fixed offsets:
1. The input must parse as a PE and must not be a DLL (the helper alone is a DLL and carries nothing): otherwise
   `not_applicable`.
2. `embedded_pe_offsets`: the first `MZ` after the agent's own header whose `e_lfanew` (offset 0x3C) points to
   `PE\0\0`; none: `not_applicable`.
3. `carve_helper`: the bytes from that `MZ` to the end of the last section's raw data; past the end of the file:
   `failed` (truncated).
4. `check_helper`: an x64 DLL, entry point inside a section, an export directory whose exports all lie in its
   sections; otherwise `failed`. The child is handed to `collector.add`, labelled with its export DLL name
   (`tarnrat-helper.dll` when it has none).

| Item | Value |
|---|---|
| `CHILD_TAGS` | `unpacker:tarnrat` |
| `PARENT_TAGS_ALLOWED` | `packer:tarnrat` |
| `CHILD_RELATION` | `carved` |
| `DEFAULT_MAX_CHILDREN` | 1 |
| `MIN_INPUT_BYTES` | 0x400 |

## Unpacker command line
```
python3 -I tarnrat_unpacker.py FILE --output-dir OUT/ [--verbose]
# exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```
The `yara_rule` gate (`tarnrat_agent_with_helper`) needs MZ and a PE signature, a file that is not a DLL
(characteristics bit 0x2000 clear), < 8 MB, the helper's export-name block (`hvnc_abe.dll\0abe_bootstrap\0`) and more
than 20 of each inline string-decoder anchor of the agent (the `movabs` of `0x9e3779b97f4a7c15` and the 13/7/17
shift step). The helper alone is a DLL without the decoders, so the rule stays silent on it.

## Tests of the unpacker
`tests/make_unpack_fixture.py OUT_DIR` writes synthetic PE32+ files: `positive.bin` (EXE with 21 decoder sequences and a
harmless synthetic DLL stored behind them): exit 0, one child equal to `helper.dll` (SHA-256 printed by the script);
`not_packed.bin` (the synthetic DLL alone): exit 11, nothing written, rule silent; `damaged.bin` (`positive.bin`
cut inside the DLL): exit 13 from the CLI. The cut also removes the export names, so the rule is silent on
`damaged.bin` and the `failed` path is shown by the CLI only.

A fixture cannot prove that a real build keeps the helper as a plain PE, nor that the first embedded PE is the
helper; the known agent build gives the helper DLL of 21 504 bytes.

## Limits of the unpacker (environment variables)
`UNPACKER_TARNRAT_<LIMIT>`, then `UNPACKER_<LIMIT>`: `MAX_CHILDREN` (1), `MAX_INPUT_BYTES` (50 MB),
`MAX_CHILD_BYTES` (50 MB), `MAX_TOTAL_BYTES` (256 MB). `TIMEOUT_SECONDS` is unused (no external tool). The carve
runs in well under a second on a 2 MB agent.
