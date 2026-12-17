# fishcrypter: FishCrypter config extractor and unpacker

One MACO class, `FishCrypterExtractor` in `fishcrypter_maco_extractor.py` (parser id `somesota.fishcrypter.fishcrypter_maco_extractor.FishCrypterExtractor`, family
`FishCrypter`), gives the config and the files a sample carries, in one result. It calls two cores, each usable alone:

| File | Role |
|---|---|
| `fishcrypter_extractor.py` | the config: class `FishCrypter`, `extract(data)` and its command line. No maco |
| `fishcrypter_unpacker.py` | the carried files: class `FishCrypter`, `extract()`, the generic `unpack()` and its command line. No maco |
| `fishcrypter_maco_extractor.py` | maps both results to one MACO model, and holds the YARA gate |

No `__init__.py`. Static only: the input and every child are bytes, never run or loaded.

## Dependencies
`requirements.txt` pins the third-party imports of the two cores and of the wrapper (`dnfile`, `pefile`, `cryptography`, `maco`).
The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
No external program.

## One result
The class runs when one of its rules matches (`fishcrypter_stub_toolkit_names`, `fishcrypter_unpacker_gate`), then calls both cores on the same bytes.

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

## How the stub holds its config
The stub (x86 or x64 .NET build) has no network configuration and no string encryption: every control string is a
plain UTF-16LE `ldstr` literal of the `#US` heap (invisible to a plain `strings`, visible to `strings -el`).
- **Decoder calls**: the stub loads its resource `LfdReader.dll` and calls `IBar2Double.ADXPlot.Benchmark(blob,
  password)` by reflection, twice (blob 1 = the `R4` loader assembly, blob 2 = the final payload). Each call reads
  `ldstr blob; stloc.s; [ldnull; stloc.s]; ldstr password; stloc.s; ldloc.s; ldstr "Benchmark"; ldc.i4.s 24`.
  Both calls load the same password literal. The decoder chain (basE91, PBKDF2-HMAC-SHA1 x100000, X25519
  self-exchange, Threefish-256 CBC) is the decoder DLL's, not the stub's.
- **Injection target**: an absolute `MSBuild.exe` path, argument 2 of `R4.Hollow.Run(payload, path)` (hollowing
  inferred from the call, not traced).
- **Marker files**: the stub writes its own path into `stub_exe.dat` in two folders. The base folders come from the
  code (`GetFolderPath(28)` = `%LOCALAPPDATA%`, `GetTempPath` = `%TEMP%`); the 3 + 2 folder pieces and the file name
  are the `#US` literals right after the injection target.
- **Embedded files**: managed resources `LfdReader.dll` (decoder DLL) and, in the x86 stub, a zip holding the x64 build.

## What the extractor does
1. `read_user_strings`: walk the `#US` heap with dnfile; short literals as text, long ones (the basE91 blobs) as a
   length in characters, keyed by heap offset.
2. `find_decoder_calls`: the regex `DECODER_CALL` over the file; a match counts when its third literal is
   `Benchmark`, its first a blob and its second a short literal (the password).
3. `build_config`: `password` and `encryption` (Threefish-256 CBC, the password, `usage: binary`);
   `other.payload_blobs` (token, length, file offset of the blob `ldstr`), `other.payload_decoder` (the chain).
4. `add_paths`: the absolute `.exe` literal (`INJECTION_TARGET`) and, when the next six literals end in a `.dat` name,
   the two marker paths (`assemble_marker_paths`); all `paths[].usage: other`, the reason per path in
   `other.path_roles`.
5. `other.toolkit_names` (fixed names found in `#US`) and `other.embedded_files` (name, kind, size, SHA-256 of each
   PE or zip resource).

No URL, no dead drop, no resolver, no `--resolve`. The password is a per-build secret: treat the output as
sensitive.

## Extractor command line
```
python -I fishcrypter_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate `fishcrypter_stub_toolkit_names` needs MZ, < 16 MB and the wide literals `IBar2Double.ADXPlot`
and `R4.Hollow` (both stubs carry both; the toolkit's decoder and loader DLLs do not).

## Tests of the extractor
`tests/make_fixture.py OUT [--negative | --no-call]`: synthetic PE32 with a `#US`-only metadata root and both IL
forms of the decoder call; `--negative` lacks the type names (rule silent, CLI still extracts); `--no-call` renames
`Benchmark` (exit 10). `tests/check_dataset.py SAMPLES_DIR` compares with `tests/dataset.json` (expected config per
real build, passwords as `sha256:<hex>`).

Limits: the stub must keep the `ldstr ... ldstr "Benchmark"; ldc.i4.s 24` shape of the known builds; the marker paths
need the 3 + 2 + file layout right after the target path (otherwise only the target is emitted); embedded files need
the ManifestResource table (the fixture has none). dnfile logs `string missing trailing flag` on the cover
`.resources` sets: harmless; `extract()` drops that one message while it parses (filter on logger `dnfile.stream`),
so the CLI, the tests and the service do not print it; other dnfile warnings still pass.

## How the stub holds its payloads
The stub (x86 or x64 .NET build) carries:
- **the decoder DLL** as a managed resource (`LfdReader.dll`, a PE);
- in the x86 stub, **a zip resource** holding the x64 build of the stub;
- **two payload blobs**, basE91 text in `ldstr` literals of the `#US` heap, next to a plain password literal. The stub
  calls `IBar2Double.ADXPlot.Benchmark(blob, password)` of the decoder DLL by reflection, once per blob. IL of each
  call: `ldstr blob; stloc.s; [ldnull; stloc.s]; ldstr password; stloc.s; ldloc.s; ldstr "Benchmark"; ldc.i4.s 24`.
  Blob 1 is the in-memory loader DLL (`R4.Hollow`), blob 2 the final payload.

`Benchmark` (the decoder DLL's chain, reimplemented here as data):
1. basE91 decode (standard alphabet; characters outside it skipped);
2. split `salt (16 B) | IV (32 B) | ciphertext` (a non-zero multiple of 32 B);
3. `digest = SHA-256(PBKDF2-HMAC-SHA1(password UTF-8, salt, 100000, 32 B))`;
4. harden: `x = le(digest) mod 2^255`, `y = x * (2x)^(2^252-3)`, `h = y + y^2 (mod 2^255-19)`, 32 B little-endian;
5. `key = SHA-256(X25519(h, X25519(h, 9)))` (an exchange with its own public key; standard clamping);
6. Threefish-256 CBC decrypt (72 rounds, zero tweak, key schedule constant `0x1BD11BDAA9FC1A22`), IV from step 2;
7. unpad: drop the last byte's value when it is 1..32, without checking the padding bytes.

## What the unpacker does
1. `FishCrypter.__init__`: parse the input with dnfile; not a .NET PE with a `#US` heap -> not applicable.
2. `find_decoder_calls`: the regex `DECODER_CALL` over the file; a match counts when its third literal is
   `Benchmark`. No call -> not applicable, nothing written.
3. `carve_resources`: every managed resource starting with `MZ` -> child `decoder-dll-<resource name>`; every one
   starting with `PK\x03\x04` -> its members (at most 4, size checked before inflating) -> `zip-member-<name>`.
4. `decode_payload_blobs`: `decode_blob(blob, password)` per call; a result starting with `MZ` -> child
   `blob-<n>-payload`; otherwise a note (wrong password or another build's chain) and no child.
5. No child at all -> `failed`.
Children go through the template's `ChildCollector` (written to `DIR/<sha256>`, empty, duplicate and cap guards).

## Unpacker command line
```
python3 -I fishcrypter_unpacker.py FILE --output-dir DIR [--max-children N] [--verbose]
# prints the UnpackResult as JSON; exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```

## Gate, tags and limits of the unpacker
- `yara_rule` `fishcrypter_unpacker_gate`: `MZ` plus the wide literals `IBar2Double.ADXPlot` and `R4.Hollow` (the
  stub keeps them in `#US`, UTF-16LE). Both known stubs carry both; the decoder DLL, the loader DLLs and the payloads
  do not.
- Parent tag `packer:fishcrypter`, child tag `unpacker:fishcrypter`; `CHILD_RELATION` `decrypted` for every child
  (the child name tells blob, decoder DLL or zip member).
- `UNPACKER_FISHCRYPTER_*` limits as in the template; `DEFAULT_MAX_CHILDREN` 8; timeout 240 s (unused: no external
  tool). One blob literal is bounded at 2,000,000 characters. About 1 to 3 s per known stub (pure Python Threefish).
- dnfile logs `string missing trailing flag` for a `#US` entry without its flag byte (harmless). The known stubs' call
  literals have the byte, so the core prints nothing on them; `extract()` still drops that one message while it parses
  (filter on logger `dnfile.stream`), so another build stays quiet in the CLI, the tests and the service. Other dnfile
  warnings pass (a malformed .NET file of another family can print two `#~` stream warnings on the CLI; the service
  gate never sends it here).

## Tests of the unpacker
- `tests/make_unpack_fixture.py OUT_DIR` writes `positive.bin` (two decoder calls, one per IL form, blobs encrypted with the
  forward direction of the same cipher; exit 0, two children = `EXPECTED_CHILDREN`), `not_packed.bin` (PE without a
  CLR header; exit 11, nothing written) and `damaged.bin` (wrong password; exit 13). The yara rule fires on
  `positive.bin` and `damaged.bin`, not on `not_packed.bin`.
- `tests/check_unpack_dataset.py SAMPLES_DIR` compares the status and the exact children (SHA-256 and size) of each real
  build listed in `tests/unpack_dataset.json` (files named by SHA-256, read as data).

Not proven by the fixture: the constants of a real build (the dataset run does), the resource and zip path (the
fixture's metadata root has no ManifestResource table). Not covered: a build that changes the decoder call shape or
the decoder chain.
