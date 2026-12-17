# gcleanerloader: GCleanerLoader config extractor

`gcleanerloader_extractor.py` is the core (class `GCleanerLoader`, `extract(data)`, CLI; pefile, capstone, no maco);
`gcleanerloader_maco_extractor.py` is the MACO wrapper (parser id
`somesota.gcleanerloader.gcleanerloader_maco_extractor.GCleanerLoaderExtractor`). No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file. In the lab,
the folder's own `.venv` is built with `cti-team sandbox venv <this folder>`.

## How the sample hides its config
- **Plaintext**: the Google Drive dead-drop URL and the table head `A1B2C3D4E5F6G7H8` sit in `.rdata`.
- **Stack strings**: each C2 string is built by a small `push ebp; mov ebp, esp` function that writes XOR-encoded bytes
  with `mov [ebp+disp], imm` (or a 16-byte `.rdata` chunk through `movaps xmm0` / `movups [ebp+disp], xmm0`). The last
  byte is the key XOR NUL, i.e. the key (0x2f in the known build); short strings keep it in `mov bl, key`.
- **Dead drop**: the build fetches the Drive file over HTTPS (empty User-Agent) and maps its body to the C2 host:
  case-folded `A`-`I` -> `1`-`9`, `J` -> `0`, `K` -> `.`, other bytes dropped. Every C2 request is plain HTTP.

## What the core does
1. `read_plaintext_strings`: printable runs (7+ chars) of every section.
2. `decode_stack_strings`: if the XOR helper (yara anchor A1) occurs 5+ times, `replay_builder` walks each builder
   with capstone and rebuilds its stack bytes; `decode_runs` XORs each run with its last byte; the key is the one
   at least 3 strings agree on.
3. `find_network_strings`: bare IPv4 and host/path strings by shape (a `<bare ip>/path` duplicate is dropped).
4. `build_config`: MACO fields. Drive URL `dead_drop_resolver` (https); hardcoded IPs and the beacon URL `other`
   (http: the live C2 is the dead-drop result); the reason per URL in `other.url_roles`; the recipe in `other.dead_drop_resolver`.
5. `resolve_dead_drop` (opt-in, `--resolve` and the service): fetches the Drive file, decodes the body
   (`decode_dead_drop_body`), adds the decoded host as `usage: c2` and `resolved_body`, or `resolve_error`.
   The URL is the `DRIVE_URL` match (always drive.usercontent.google.com); `GuardedRedirect` refuses any redirect
   that leaves https or the Google hosts of `LEGIT_DEAD_DROP_HOSTS`, on every hop;
   best effort. The C2 it names is never contacted.

## Usage
```
python -I gcleanerloader_extractor.py FILE [--resolve]   # prints the full config as JSON
# exit 0 extracted, 10 not this family, 13 --resolve failed (or no dead drop), 2 usage
```
Service: `CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS=1` makes the wrapper call `resolve_dead_drop` (off by default).
The `yara_rule` gate needs MZ, < 1 MB, 5+ copies of anchor A1 and 4+ of A2 (inline XOR decoder).

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--negative | --plaintext]`: synthetic PE, key 0x2e, IP `203.0.113.7`; `--negative` lacks
A2 (rule silent, CLI still decodes); `--plaintext` has no builders (IP `198.51.100.9`, no `encryption`).
`tests/check_dataset.py SAMPLES_DIR` compares with `tests/dataset.json` (expected config per real build);
`tests/check_resolver_offline.py FIXTURE` tests `resolve_dead_drop` with a stubbed opener (no network).

Limits: x86 PE32 only; the strings built inline in the two large functions (`/update`, `/ycl`, `\YCL.exe`) are not
decoded, even with a wider window (their store pattern is not modelled).
