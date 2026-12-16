# GoFlateLoader config extractor

Reads a Go loader that carries an encoded PE file, and gives its build, payload, key, certificate, junk and decoy strings.
The file and the payload are read as data: neither is started and nothing is fetched. The decoded payload is given too:
on request by the command line (`--unpack`), always by the MACO class (see [The payload](#the-payload)).
"Flate" is only a part of the public name of the family: no DEFLATE compression is involved.

## The path
Start with `extract()` in `goflateloader_extractor.py`.
```mermaid
flowchart TD
  A["file"] --> B["find the large copies of constant data<br>shared/payload_copy.py"]
  B --> C{"does a known decoder<br>give a valid PE file?<br>builds/detect.py<br>V2g is found without a large copy"}
  C -- yes --> D["read the markers, name the build<br>table in builds/detect.py"]
  C -- no --> E{"can the steps be read<br>from the loops? (x64 only)<br>unknown/fallback.py"}
  E -- yes --> F["version: unknown"]
  E -- no --> G{"is the code that maps<br>a PE file there?"}
  G -- yes --> H["version: decoder not read<br>with the place to look at"]
  G -- no --> I["None: not this family"]
  D --> J["go build, certificate, junk, decoy<br>shared/output.py"]
  F --> J
```

## The payload
The payload is the file that `other.payload.sha256` names: the decoded bytes as the loader holds them, with what the builder
put at their end (random letters or words). It is malware, written or sent as data only.

| Run | What happens |
|---|---|
| Command line, no option | the config on stdout, nothing written |
| Command line, `--unpack <directory>` | the same, and the payload in `<directory>/<sha256>` (created if missing, not executable). The place is said on stderr |
| MACO class (a pipeline such as a Karton service) | always: the payload is the one entry of `binaries` (`datatype` `payload`), `other.parent_tags` starts with `packer:goflateloader` and `other.child_tags` is `unpacker:goflateloader`. A service that reads `binaries` makes it a child of the loader |

`decoder not read` has no payload: nothing is written, the exit code is still `0`, and the model has neither `binaries` nor
`child_tags`.

## The tags
The MACO class gives the MWDB tags of the loader in `other.parent_tags`, whether or not the payload was decoded: they describe
the loader. `goflateloader_maco_extractor.py` holds the only table (`VARIANT_TAGS`) and the kinds that are given
(`LOADER_TAG_KINDS`).

| Version | `other.parent_tags` |
|---|---|
| a build of the table, payload decoded | `packer:goflateloader`, `family:goflateloader`, `version:<build in lower case>`, its `loading:` and `recipe:` |
| `unknown` (payload decoded) | `packer:goflateloader`, `family:goflateloader`: no version tag is made up |
| `decoder not read` (no payload) | `family:goflateloader` only |

| Build | `loading:` | `recipe:` |
|---|---|---|
| V0 | `l1` | `r0` |
| V1 | `l1` | `r1` |
| V2a, V2b | `l2` | `r1` |
| V2c | `l2` | `r3` |
| V2d | `l2` | `r4` |
| V2e | `l2` | `r5` |
| V2f | `l2` | `r2` |
| V2g | `l3` | `r2` |

`loading:` follows the handover (l1 `Syscall(1,2,3,4)`, l2 `SyscallN()`, l3 V2g), `recipe:` the decoder (r2: the digits of
V2f and V2g). The values are those already in MWDB (data-trace of case 21768f84, 2026-12-16).
`family:goflateloader` is given for every configuration, `decoder not read` included, by the user's decision of 2026-12-16
(the lab's `registry/mwdb-tags.md` then kept the family tag for the report). Removing `"family"` from `LOADER_TAG_KINDS`
turns it off. Whether a service applies `parent_tags` when there is no payload depends on that service.

## The builds
In a formula, `b` is a byte, `i` its index and `k` the key. Everything is modulo 256.

| Build | File | Told apart by | Decoder | Key |
|---|---|---|---|---|
| V0 | `builds/v0.py` | decoder, and the markers of V1 | as V1, but the last two passes are `b - (k>>8)` and `b ^ k ^ i` | stored on the stack before the copy: the key itself, or a pointer to it. Factory-v3 form: the key itself, loaded last before the call of a decoder function that holds both divisions |
| V1 | `builds/v1_v2a_v2b.py` | enters the payload with `Syscall(1,2,3,4)` | even `i`: `b - k%53 - 17i`, odd: `b ^ k%97 ^ 31i`; reverse; swap pairs; `b - (k>>8) - 3i`; `b ^ k ^ 5i` | argument of the decoder |
| V2a | same | `SyscallN()`, constant 0xDEADBEEFCAFEBABE | same | same |
| V2b | same | as V2a, with an exception handler and an endless wait | same | same |
| V2c | `builds/v2c.py` | decoder | `b - (k>>16) - 31i`; reverse; `b - (k>>8) - 13i`; swap pairs; `b - k - 7i` | one byte in each subtraction |
| V2d | `builds/v2d.py` | decoder | rotate left `8-r`; reverse; `b + (k>>16) + 29i`; swap halves; `b - (k>>8) - 17i`; rotate left `r` | two bytes and `r` in the code, the rest only from the number of letters: `key_range` |
| V2e | `builds/v2e.py` | decoder | subtract a generator stream; undo a shuffle made by a second generator; cut 1 to 16 letters | from the first value of the second generator |
| V2f | `builds/v2f.py` | decoder | three decimal digits make a byte; XOR with a splitmix64 stream that starts at `key ^ step`. The digits are one string, or three: hundreds, tens, units | argument of the decoder |
| V2g | `builds/v2g.py` | decoder | same, the digits are a list of short strings | the first state is a constant: `key = state ^ step` |

**The letters are names, not an order in time.** By the certificates, V2f (27 September to 7 October 2026) and V2g (8 to 14 October) were
built between V2a and V2c. The dates come from the files seen.

**Version `unknown`** has two meanings, and `encryption[0].constants` tells them apart:
- there: a known decoder, but the markers could not be read, or are those of no known build. A warning says which
- absent: a new decoder. `other.steps` lists what it does

**V0 is a provisional name.** The result takes it from `NAME` in `builds/v0.py`. To change it, also change the text: comments, this
file, `OUTPUT.md`, the expected results in `tests/dataset.json`, and the row of `VARIANT_TAGS` (its `version:` tag changes too). V0 was written from 14 files, 12 x64 and two x86.
Revision 6 adds the form whose Go module path is `Factory-v3` (13 x64 files, 4 of them DLLs): same five passes in a function of
its own, key loaded just before the call, no cut, words after the payload (`trailing_words`), no letter rule.

**A decoder that is not in the table** has its steps read in x64 files only. An x86 file with a new decoder gives
`decoder not read`, with the place of the encoded data.

## To add a build
1. `builds/<build>.py`: `BUILDS`, `ALGORITHM`, `CONSTANTS`, `read_key`, `decode_bytes`, `describe_key`. A build with a known
   decoder only adds its name to the `BUILDS` of that file. A build whose payload is digits has `read_payload` instead, and goes
   in `DIGIT_READERS`: see `v2f.py` and `shared/digits.py`.
2. `builds/detect.py`: the file in `DECODERS`, the five markers in `MARKERS`. A new kind of marker also goes to `MARKER_NAMES`
   and to `read_markers` in `shared/loader_code.py`.
3. `goflateloader_maco_extractor.py`: check that the YARA rule matches the new files, give the build its row of `VARIANT_TAGS`
   (and in `EXPECTED_LOADER_TAGS` of `tests/check_extractor.py`: the check fails without it), and set `LAST_MODIFIED`.
   MACO prints the docstring of the class next to this date: a second version on the same day has its revision number there.
4. `tests/make_fixture.py`, or `tests/make_digit_fixture.py` for digits: a generated file with the new decoder. `tests/check_extractor.py`: its check, and its name in
   `check_known_variants`, `check_fallback_reads_known_builds` and `check_damaged_files`.
5. `tests/dataset.json`: the full result of some real files, after a check by other means.
6. The table above, and in `OUTPUT.md` the row `version` and any new field.

## Changes

| Revision | Date | Change |
|---|---|---|
| 8 | 2026-12-16 | MWDB tags of the loader in `parent_tags`, also without a payload: `family:goflateloader` for every configuration, and for a known build `version:`, `loading:`, `recipe:` from the table `VARIANT_TAGS`. The kinds given are listed in `LOADER_TAG_KINDS`. The config did not change |
| 7 | 2026-12-16 | The payload is given: `--unpack <directory>` on the command line, a binary of the model in the MACO class, with `parent_tags` and `child_tags`. The config did not change |
| 6 | 2026-12-16 | V0, Factory-v3 form: the key itself loaded last before the call (after data, length and capacity), taken only if the called function multiplies by both reciprocals of 53 and 97. New fields `key_loaded_before_call` and `payload.trailing_words` (words in UTF-8 after the payload); the letter rule is not applied there (`padding_matches_key` absent, `padding_rule` says why) |
| 5 | 2026-12-15 | The length of the payload: `[rip + ...]` displacements are no longer taken for it, and when several numbers remain, the others are tried if the first gives no valid PE file or letters that do not fit the key. The size limit of a payload is now that of the input (was 32 MB): a 42.5 MB payload is known |
| 4 | 2026-12-14 | V0: key as a number on x64, header record 0xC0, a `nop` in the cut, 512 letters shown by `padding_rule`, files without function names |
| 3 | 2026-12-14 | V2f and V2g (payloads held as digits) |

## Run
```
cti-team sandbox venv <folder>
cti-team sandbox run --case <sha256> <folder>/goflateloader_extractor.py samples/open/<sha256>
cti-team sandbox run --case <sha256> <folder>/goflateloader_extractor.py samples/open/<sha256> --unpack cases/<sha256>/sandbox/out
cti-team sandbox run <folder>/tests/check_extractor.py [samples/open/<sha256> ...]
cti-team sandbox run --tool maco <folder> <file> --pretty [--binarydir <directory>]
```
Exit codes of the extractor: `0` extracted, `10` not this family, `2` usage. A sandbox run writes only in the module folder
and in the `sandbox/` of the case given by `--case`. With `--binarydir`, MACO writes the payload as `<sha256>.cart`.

| Folder | Content |
|---|---|
| `builds/` | one file per decoder, and the detection |
| `shared/` | reading of the PE file, the Go program, its strings and its certificate; the output |
| `unknown/` | what is tried when no known build matches. To understand a known build, skip it. Start at `fallback.py`, then at the worked example on top of `decoder_reader.py` |
| `tests/` | generated files (`make_fixture.py`, `make_digit_fixture.py`), the checks, and the expected result of 63 real builds (`dataset.json`) |

The fields of the result and the limits are in [OUTPUT.md](OUTPUT.md).
