# vidarstealer: VidarStealer config extractor

`vidarstealer_extractor.py` is the core (class `VidarStealer`, `extract(data)`, CLI; pefile, capstone, no maco);
`vidarstealer_maco_extractor.py` is the MACO wrapper (parser id
`somesota.vidarstealer.vidarstealer_maco_extractor.VidarStealerExtractor`). No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file. In the lab,
the folder's own `.venv` is built with `cti-team sandbox venv <this folder>`.

## How the sample hides its config
- **Plaintext** (older builds): the config strings are readable in the sections.
- **Getters** (version 2 line, x64): every string comes from its own small function. 266 *byte-VM* getters build a
  program on the stack and call the VM (FUN_3600337CC, 14 opcodes, S-box at RVA 0x118430); the VM output is the
  string, or the 12-byte key of a keystream (FUN_36003389C) that decrypts an array passed as 5th/6th argument.
  568 *key-derived* getters call the key function (FUN_3600339F4, K = 0x6B519DF3) and compute each byte with
  per-getter arithmetic (three templates, no common table). Both hand the string to the copy function (FUN_360033F70).
- **Dead drop**: the build GETs a Pinterest profile with its own User-Agent, takes the value after the marker word,
  decodes `ENC:<hex>` by XOR with SHA256(seed), and adds `https://` when the value has no scheme. No marker on the
  page: the dead-drop URL itself is used.

## What the core does
1. `read_plaintext_strings`: ASCII and UTF-16LE printable runs (3+ chars) of every section.
2. `find_string_build`: the S-box head of a known build at its RVA (table `BUILDS`, a new build = one entry).
   `decode_hidden_strings` lists the functions of `.pdata` (pefile), finds their `E8 rel32` call targets, and runs
   `GetterMachine` (capstone, constant propagation over 24 mnemonics) on every function that calls the VM or the key
   function; `run_string_vm` and `decrypt_with_keystream` are the two ciphers. It also returns, per function, the
   strings of the getters it calls: the role anchors.
3. `find_config`: build id (32 hex, not the doubled hex alphabet), every URL, then beside the build id (its call
   group, or 6 strings each side on the plaintext path) the version and the longest `Mozilla/` user agent; the 64-hex
   log key; the marker (`pick_marker`) and ENC seed (`find_enc_seed`) from the call groups only. Valid = build id and URL.
4. `url_role`: the URL on a `LEGIT_DEAD_DROP_HOSTS` host is the dead drop; a URL read only by a routine that is not
   the config group is a stealer target (e.g. `https://web.telegram.org`, the Telegram Web session origin); else
   unclassified.
5. `build_config`: MACO fields. `campaign_id` = [build id]; `version`; `http`: dead drop first (`dead_drop_resolver`,
   with the `user_agent` it sends), every other URL `other` (the MACO enum has no target value); `encryption`:
   `SHA256-XOR` (seed, key = SHA256(seed)) and `AES-256-GCM` (log key); `decoded_strings` (the config strings);
   `other.url_roles` (reason per URL), `other.dead_drop_resolver` (`marker`, `page_decode` recipe), and
   `other.user_agent` only when there is no dead drop to carry it.
6. `resolve_dead_drop` (opt-in, `--resolve` and the service): fetches the profile page over HTTPS with the sample's
   User-Agent, `decode_dead_drop_page` reads the C2, added as `usage: c2` with `resolved_value`, or `resolve_error`
   (fetch failed, marker absent from the page, or no marker known: then nothing is fetched). The URL is the one
   classified on its host (pinterest.com by construction); `GuardedRedirect` refuses any redirect that leaves https
   or `LEGIT_DEAD_DROP_HOSTS`, on every hop; best effort. The C2 it names is never contacted.

## Usage
```
python -I vidarstealer_extractor.py FILE [--resolve]   # prints the full config as JSON
# exit 0 extracted, 10 not this family, 13 --resolve failed (or no dead drop), 2 usage
```
Service: `CONFIG_EXTRACTOR_RESOLVE_DEAD_DROPS=1` makes the wrapper call `resolve_dead_drop` (off by default).
The `yara_rule` gate is MZ and 500 KB to 3 MB only; the core then needs a 32-hex build id and a URL.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--plain]`: synthetic PE64; the default fixture has byte-VM getters and the three call
groups (version `9.9`, marker `mk01`, seed `SynthSeedWord`, 3 URLs: dead drop, unclassified, stealer target);
`--plain` keeps the config in plaintext (version `9.1`, 2 URLs, no marker, no seed).
`tests/check_dataset.py SAMPLES_DIR` compares with `tests/dataset.json` (expected config per real build, keys as SHA256);
`tests/check_resolver_offline.py VM_FIXTURE PLAIN_FIXTURE` tests the page decode (an ENC vector of the known build) and
`resolve_dead_drop` with a stubbed opener (no network).
Library view: `maco <this folder> FIXTURE --pretty`, from an environment holding the pins of `requirements.txt`.

Limits: one build in `BUILDS` (S-box head `81 6a af 91` at RVA 0x118430); another v2 build gives only what its
plaintext strings hold, or None. Plaintext path: no marker or seed (no call groups). A function the evaluator cannot
model is skipped, not guessed. The live C2 is on the profile page, not in the file. About 5 s per sample.
