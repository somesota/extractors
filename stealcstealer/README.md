# stealcstealer: StealcStealer config extractor and unpacker

One MACO class, `StealcStealerExtractor` in `stealcstealer_maco_extractor.py` (parser id `somesota.stealcstealer.stealcstealer_maco_extractor.StealcStealerExtractor`, family
`StealcStealer`), gives the config and the files a sample carries, in one result. It calls two cores, each usable alone:

| File | Role |
|---|---|
| `stealcstealer_extractor.py` | the config: class `StealcStealer`, `extract(data)` and its command line. No maco |
| `stealcstealer_unpacker.py` | the carried files: class `StealcStealer`, `extract()`, the generic `unpack()` and its command line. No maco |
| `stealcstealer_maco_extractor.py` | maps both results to one MACO model, and holds the YARA gate |

No `__init__.py`. Static only: the input and every child are bytes, never run or loaded.

## Dependencies
`requirements.txt` pins the third-party imports of the two cores and of the wrapper (`capstone`, `pefile`, `pycryptodomex`, `maco`).
The service builds its environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.
No external program.

## One result
The class runs when one of its rules matches (`stealcstealer_cis_language_switch`, `StealcStealer_unpacker_abe_helper`), then calls both cores on the same bytes.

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

## How the build stores its config
StealcStealer is a 64-bit MSVC executable. A builder stamps per-build values into a fixed code base:
- **String table**: NUL-terminated, NUL-padded Base64 strings back to back in `.rdata` (268 in the known build).
  Each decodes as standard Base64, then standard RC4 under the string key (the PRGA XORs every byte; no
  "skip when zero" variant).
- **String key**: plaintext ASCII in `.rdata` just before the table (it can be the first token of the run, since it
  is alphanumeric). The **build id** is the plaintext string just before the key, padded with trailing spaces the
  build strips; it is sent as the `build` field of the first C2 request.
- **Traffic key and expiry**: the table opens with the traffic RC4 key, then four two-digit entries joined as
  `dd/mm/ccyy` and parsed with `%d/%m/%Y`; past that date the build exits before any network activity.
- **C2**: a table entry holding the base URL, followed by an entry holding the path (`/`). Every message is a WinINet
  `POST` with the header `Content-Type: application/json`, an empty User-Agent, port 443 for https (80 for http), body
  `Base64(RC4(traffic key, JSON))`; the reply is decoded the same way.
- **Excluded languages**: after `GetUserDefaultLangID`, `movzx ecx, ax` then a chain of `sub ecx, imm; je` steps
  ending with `cmp ecx, imm; jne`; each step is one language id (running sum), and a match calls `ExitProcess`.

## What the extractor does
1. `read_excluded_language_ids`: the only `movzx ecx, ax; sub ecx, imm32` in `.text`, walked with capstone (absent:
   not this family).
2. `read_string_table`: the longest run of 32 or more NUL-separated Base64 tokens in `.rdata`.
3. `find_string_key`: among the printable strings of the 256 bytes before the run (and a non-Base64 token at its
   head), the only one under which every entry decodes to printable text (none or several: not this family).
4. Decode every entry; the build id is the plaintext string before the key, trailing spaces stripped.
5. `pick_expiry_and_traffic_key`: four consecutive two-digit entries (valid date), the key-shaped entry before them
   (16-32 alphanumerics mixing cases and digits). `pick_c2_entries`: every `http(s)://` entry, joined with the next
   entry when it starts with `/`; each one is a C2 (`usage: c2`): the build posts every message to it.
6. `build_config`: MACO fields `http` (uri, protocol, hostname, port, path, method, headers, usage), `campaign_id`
   (build id), `encryption` (RC4 string key, usage config; RC4 traffic key, usage communication),
   `decoded_strings` (the whole table, in order); `other`: `excluded_language_ids`, `expiry_date`,
   `expiry_date_format`.

No dead drop, no resolver: nothing is fetched.

## Extractor command line
```
python -I stealcstealer_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate (`stealcstealer_cis_language_switch`) needs MZ, < 5 MB and the language switch with its
`GetUserDefaultLangID` and `ExitProcess` calls (ids 0x419, 0x422, 0x423, 0x43F, 0x443).

## Tests of the extractor
`tests/make_fixture.py OUT [--negative]`: synthetic PE32+ with the language switch in `.text`, and in `.rdata` a
plaintext build id and string key followed by a 36-entry table encrypted by the fixture with its own key (traffic
key, expiry `01/02/2030`, filler names, `https://c2.example.test` and `/`). `--negative` lacks the switch (rule
silent, CLI exit 10).
`tests/dataset.json`: the expected config per real build (keyed by the build's SHA256), the decoded strings given as
count and SHA256.

## Limits of the extractor
- x86-64 PE only, unpacked: a packed or crypted build shows no table and no switch (exit 10).
- A build whose language list differs still decodes (the walk reads any chain), but the `yara_rule` keys on the five
  known ids: such a build is not sent to the extractor by the service.
- Values picked by shape: a build that reorders the traffic key and the expiry parts loses those two fields, the
  rest stays.
- The collection targets, loader tasks and self-delete flag come from the C2 reply at run time: not in the file.

## How the stealer holds its helper
A StealcStealer build carries, in plaintext in `.data`, an App-Bound Encryption helper for Chromium browsers. It
starts a browser suspended, writes the helper into it with WriteProcessMemory and queues an APC to its first byte.
- **Helper layout**: an x64 executable converted with the public pe_to_shellcode tool: a stub written over the
  `MZ` header (`pop r10; push r10; call $+5; pop rcx; sub rcx, 9; mov rax, rcx; add rax, imm32; call rax; ret`),
  the inner PE (its headers otherwise intact), then a reflective loader at the stub's `imm32` offset.
- **Size**: not stored next to the helper. The injector function loads it as an immediate (`mov esi, 0x6600` in the
  known build) and copies it into `r9`, the nSize argument of WriteProcessMemory, while `r8` (lpBuffer) gets the
  helper address by `lea r8, [rip + disp32]`.
- The child is exactly what the stealer writes into the browser: stub, inner PE, loader. Splitting off the inner PE
  is the helper's own unpacking, left to the helper's own analysis.

## What the unpacker does
1. `locate_helper_stub`: the stub, exactly once (absent: not applicable; twice: failed); the `imm32` after it is
   the loader offset.
2. `find_blob_reference`: in the executable sections, the `lea r8, [rip + disp32]` whose target is the stub's RVA
   (none: not applicable, e.g. the helper itself; several: failed).
3. `find_injected_size`: the `.pdata` function holding that `lea`, disassembled with capstone from its start to the
   `lea`; the immediate last moved into the register that is copied into `r9`.
4. `carve_helper`: that many bytes from the stub; the loader offset must fall inside, the size at most 1 MiB and
   inside the file. `check_helper`: the child parses as an AMD64 PE.
5. `extract`: one child (`CHILD_RELATION` `carved`), parent tag `packer:stealcstealer`, child tag
   `unpacker:stealcstealer`.

## Gate and tags of the unpacker
`yara_rule` `StealcStealer_unpacker_abe_helper`: MZ, < 5 MB, the family's CIS language exit switch
(`GetUserDefaultLangID`, sub chain over 0x419, 0x422, 0x423, 0x43F, 0x443, `ExitProcess`) and the pe_to_shellcode
stub with its `call rax; ret`. The CLI's own gate is the `MZ` magic.
`PARENT_TAGS_ALLOWED = ["packer:stealcstealer"]`, `CHILD_TAGS = ["unpacker:stealcstealer"]`. `DEFAULT_MAX_CHILDREN`
1; limits `UNPACKER_STEALCSTEALER_*` (template README, section 6); no tool timeout is used.

## Unpacker command line
```
python3 -I stealcstealer_unpacker.py FILE --output-dir DIR [--verbose]
# exit 0 unpacked, 11 not applicable (nothing written), 12 refused, 13 failed, 2 usage
```

## Tests of the unpacker
`tests/make_unpack_fixture.py OUT_DIR` writes three synthetic PE32+ files with the language switch, an injector-shaped
function and its `.pdata` entry:
- `positive.bin`: a fake 0x500-byte helper (tiny AMD64 PE under the stub, loader stand-in at 0x400): exit 0, one
  child, sha256 `6342342435a5ac539d256da2de4108dd9f0c68ad25b33728b50b575f5e3f3e42`; the rule fires.
- `not_packed.bin`: no stub: exit 11, nothing written; the rule is silent.
- `damaged.bin`: stub and injector, but `r9` is copied from a register with no immediate: exit 13; in `maco` an
  exception entry.
A fixture cannot prove that another build keeps the same injector shape (size immediate copied into `r9` in the same
function) or the same stub.

## Limits of the unpacker
- x86-64 PE only, unpacked: a crypted build shows no stub (exit 11).
- A build that computes the size, or passes it without a register copy into `r9`, fails with exit 13.
- The rule keys on the five known language ids: a build with another list is not sent to the module by the service.
