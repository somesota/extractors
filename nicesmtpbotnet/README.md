# nicesmtpbotnet: NiceSmtpBotnet config extractor

`nicesmtpbotnet_extractor.py` is the core (class `NiceSmtpBotnet`, `extract(data)`, CLI; pefile, capstone, no maco);
`nicesmtpbotnet_maco_extractor.py` is the MACO wrapper (parser id
`somesota.nicesmtpbotnet.nicesmtpbotnet_maco_extractor.NiceSmtpBotnetExtractor`, family `NiceSmtpBotnet`).
No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file.

## How the bot keeps its config
The bot is a 32-bit Go (GOARCH=386) Windows executable. It has no config blob: every setting is a Go global or literal
in clear, so the extractor reads them by shape and by the code that uses them, never by a build address.
- **C2 table**: a static array of Go string headers (4-byte pointer, 4-byte length) whose strings are all
  `https://<host>/` URLs. The bot posts a probe to each entry in table order and keeps the first that answers.
- **Dormant debug C2**: the function that walks the table returns another hardcoded URL when its argument is true; the
  bot always passes false, so that URL is never contacted.
- **RC4 key**: a `[]byte` global (pointer, length, capacity) whose three header words are loaded together before the
  RC4 function, by the request encoder, the reply decoder and the update download. The same key encrypts C2 messages
  (base64 of RC4) and the downloaded update executable.
- **Version and mutex**: the bot stores its version string into a global, then concatenates a literal prefix and that
  version into the name of its single-instance mutex.

## What the core does
1. `find_c2_table`: walk `.rdata` and `.data` in 8-byte steps (both 4-byte phases); the longest run of headers that all
   point to whole `http(s)://host/` URLs is the table (at least 10 entries).
2. `find_debug_url`: at each code reference to the table, the next `lea r, [string]` followed by `mov [..], length`
   that gives a URL outside the table.
3. `find_rc4_key`: printable `[]byte` globals in `.data` with length equal to capacity; the key is the only one loaded
   whole (`mov [G]`, `mov [G+4]`, `mov [G+8]`) before a call to the same function at two sites or more.
4. `find_version_and_mutex_prefix`: the store `mov [G+4], len; lea eax, [s]; mov [G], eax` followed by the
   `runtime.concatstring2` setup whose prefix length sits at `[esp+8]` and whose second length (at `[esp+0x10]`)
   equals the stored version length; the version must be a decimal string.
5. `build_config`: MACO fields, values in the family's indicator forms.

| Value | Field | Form | Role (`other.url_roles` for URLs) |
|---|---|---|---|
| C2 table entries | `http` (`usage: c2`, protocol, hostname) | URL as stored, `https://<host>/`, host lowercase | `live C2, entry <n> of <count>` |
| Debug URL | `http` (`usage: other`) | URL as stored | `dormant debug C2, never reached, generic shared host, do not block` |
| RC4 key | `encryption` (`algorithm: RC4`, `usage: communication`) | literal ASCII | key of C2 messages and of the update download |
| Bot version | `version` | decimal string | sent in every request, a claim of the build |
| Mutex | `mutex` | prefix plus version, as built | single-instance mutex |

The debug URL is `usage: other` because the code shows it is dead: the branch that returns it is never taken. Its role
text is the family's wording for the one known debug host, a shared generic domain; a new build with another debug
host keeps the same text, so read it as a family default, not a statement about that host.

No resolver: the C2 hosts are hardcoded, there is no dead drop; nothing is fetched, there is no `--resolve`.

## Usage
```
python -I nicesmtpbotnet_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate needs MZ, < 16 MB, the three Go package paths `application/tasks/check`,
`application/tasks/find`, `application/nameserver`, three of the task JSON field names (`nsRoute`, `fromNames`,
`xmailer`, `fileUrl`) and two of the task-loop log strings. These are family code, not per-build values.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--negative]`: synthetic PE32 (i386) with the yara anchors, twelve fake
`https://c2-NN.example.test/` URLs behind Go string headers, `http://debug.example.test/` returned after
`lea esi, [table]`, the fake key `FIXTURE_RC4_KEY` loaded whole at two sites (a decoy `[]byte` once), version `7`
and mutex prefix `fixture_bot_` (so `mutex` `fixture_bot_7`). `--negative` lacks the anchors and the table: the rule
is silent and the CLI exits 10.
`tests/dataset.json`: expected config per real build, keyed by the SHA256 of the build (one build).

Limits: 32-bit (i386) PE only; a 64-bit build would use 16-byte string headers and is not read. The version and
mutex finder expects the Go 386 `concatstring2` argument layout; a build that builds the mutex otherwise yields no
config. C2 hosts with uppercase letters or a table shorter than 10 entries are not found. Other C2 values (endpoint
paths, probe reply, update file name) are code constants, not per-build config, and are not reported.
