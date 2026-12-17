# overlordrat: OverlordRat config extractor

`overlordrat_extractor.py` is the core (class `OverlordRat`, `extract(data)`, CLI; pefile, no maco);
`overlordrat_maco_extractor.py` is the MACO wrapper (parser id
`somesota.overlordrat.overlordrat_maco_extractor.OverlordRatExtractor`, family `OverlordRat`).
No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file.

## How the build carries its config
- **Container**: a 64-bit Go executable obfuscated with garble. Garble hides most strings, but the baked default
  configuration stays in plaintext.
- **Defaults block**: 13 consecutive Go string headers (8-byte pointer, 8-byte length) in `.data`, each pointing to
  ASCII text in `.rdata`, in this order: version, enable persistence, server, raw-list mode, Solana memo mode, mutex,
  agent token, build token, startup delay (seconds), critical-process mode, fetch public IP, secure-log public key,
  TLS SPKI pins. At run time an `OVERLORD_*` environment variable replaces a default when set
  (`OVERLORD_SERVER`, `OVERLORD_MUTEX`, `OVERLORD_AGENT_TOKEN`, ...); the extractor reports the baked defaults.
- **Server list**: the server value is split on `,`; each part is trimmed and normalised: no `://` gets `wss://`,
  the scheme is compared lowercased (`ws` and `wss` kept, `http` becomes `ws`, `https` becomes `wss`, anything else
  rejected), a host is required, a trailing `/` of the path is trimmed, port and query are kept. Empty parts are
  skipped, rejected parts are skipped with a warning, order is kept; when no part is valid the raw value becomes the
  only entry. With raw-list mode on, the server value is instead the URL of a server list the agent downloads.
- **Agent token**: sent to the C2 as the `x-agent-token` HTTP header on the WebSocket upgrade.
- **Build token**: `payload.signature` in unpadded base64url (no JOSE header); the payload is JSON
  `{"v", "bid", "uid", "iat"}`: build id (UUID) and issue time (Unix seconds), both claims of the builder.
- **Keys**: the TLS SPKI pins are base64 SHA-256 digests of the C2 server key (the agent refuses another server
  key). The secure-log public key is a base64 RSA SubjectPublicKeyInfo the agent uses to encrypt its own logs for
  the operator; only its SHA-256 (of the DER) is reported.
- **Solana memo mode**: when on, the agent reads fallback server URLs from encrypted Solana memos at run time. The
  wallet address and RPC endpoints are not part of the defaults block, so nothing more can be read statically.

## What the core does
1. `find_config_block`: walk `.data` in 16-byte steps, read each header as a Go string (kept only when it points to
   printable ASCII inside `.rdata`, or is empty); a run of kept headers whose last 13 values fit the 13 field shapes
   is the block. Exactly one block must exist, otherwise the file is not reported.
2. `build_server_list` and `normalise_server_url`: the server list as the agent builds it.
3. `decode_build_token`, `spki_pins`, `key_entries`: build id and time, pins, secure-log key digest.
4. `build_config`: MACO fields.

| Value | MACO field |
|---|---|
| each normalised server URL | `http[].uri`, `protocol`, `hostname`, `port`; `usage: c2` (live C2) |
| server value in raw-list mode | `http[0].uri` with `usage: download` (a server list source, not a C2) |
| version | `version` (agent version, a claim) |
| mutex | `mutex` (single-instance mutex, random per build) |
| agent token | `password` (agent token, per build, authenticates to the C2) |
| build id | `identifier` (build id in the signed build token) |
| TLS SPKI pins | `encryption[]` `algorithm: TLS`, `constants` = the base64 pins, `usage: communication` |
| secure-log key | `encryption[]` `algorithm: RSA`, `constants` = SHA-256 of the DER, 64 lowercase hex, `usage: other` |
| persistence, critical-process, public IP lookup, Solana memo switches | `capability_enabled` / `capability_disabled`: `persistence`, `critical_process`, `public_ip_lookup`, `solana_memo_resolver` |
| build token issue time | `other.build_time` (ISO 8601 UTC, a claim) |
| startup delay | `other.startup_delay_seconds` |
| rejected server parts | `other.rejected_servers` (only when present) |

No resolver: the build has no dead drop on a public platform. The raw server list and Solana memos are fetched by
the agent from arbitrary hosts at run time; the extractor never contacts them, nor the C2.

## Usage
```
python -I overlordrat_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate needs MZ, below 80 MB, and five of six operator command names (`winre_install`,
`winre_uninstall`, `plugin_load_http`, `agent_update`, `backstage_start_browser_injected`,
`desktop_encoder_capabilities`), or the linker-adjacent run `client_logs_requestclipboard_sync_stop` plus three of
them. They are family code, plaintext in the Go string data, so a build with other defaults still fires.
The wrapper's `sharing` is `TLP:AMBER`: the config holds the per-build agent token.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--raw-list] [--negative]`: a synthetic PE32+ with `.text`, `.data` (two unrelated headers,
then the 13 headers) and `.rdata` (fake `.example.test` servers, one `ftp://` part to be rejected, fake token, fake
build token, fake RSA DER, pin of `0x11` bytes, the six command names). `--raw-list` turns raw-list mode on (one
`download` entry); `--negative` drops the command names and breaks the version shape (rule silent, CLI exit 10).
`tests/dataset.json` holds the expected config per real input file.

## Limits
- The block is positional: a build that adds, removes or reorders defaults no longer fits the 13 shapes and is not
  reported (no mislabelled values). Booleans cannot be told apart by shape, so a reorder among them would go unseen.
- Environment variables set on the victim override the defaults at run time; they are not in the file.
- URL rebuilding uses Python's `urllib.parse` in place of Go `net/url`; unusual inputs (a colon-prefixed word without
  `://`) may differ.
- The build token signature is not verified (its algorithm and key are not in the file).
