# remusstealer: RemusStealer config extractor

`remusstealer_extractor.py` is the core (class `RemusStealer`, `extract(data)`, CLI; pefile, pycryptodome, no maco);
`remusstealer_maco_extractor.py` is the MACO wrapper (parser id
`somesota.remusstealer.remusstealer_maco_extractor.RemusStealerExtractor`, family `RemusStealer`).
No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file. ChaCha20 comes from the `Crypto` namespace (pycryptodome), not from pycryptodomex.

## How the sample hides its config
- **C2 table** (`.rdata`, 16-aligned): `key(32) | nonce(8) | 8 filler | blob`. The blob is 64-byte slots, each a
  NUL-terminated URL plus random filler, encrypted as one ChaCha20 stream (original DJB variant: 8-byte nonce, 64-bit
  counter from 0, so slot N = keystream block N). The build tries the slots in order.
- **Campaign tag**: plaintext 32-lowercase-hex string, the `tag=` field of the registration. The build also names
  its single-instance semaphore after it: `NtCreateSemaphore` on `\BaseNamedObjects\<tag>`; a second copy waits up
  to 600 s instead of exiting.
- **EtherHiding fallback**: after every slot failed, the build POSTs a JSON-RPC `eth_call` (contract + selector) to a
  public Ethereum RPC host and takes the C2 URL from the reply. Body and RPC URL are encoded per use as
  `element[i] ^= i * K` (i from 1; 8-bit elements for the body, 16-bit for the URL), K per build: body 0x5d, 0x34,
  0x24; URL 0xf1d0, 0x6331, 0x3bb3 in the known builds. Some loops are written in another form (shift form
  `((i*9)&0x3f)<<2`, MBA with c=0xf1d0) that computes the same key over the string.

## What the core does
1. `find_c2_table`: slide over the non-executable sections in 16-byte steps; a candidate key (20+ distinct bytes)
   is the table when slot 0 decrypts to `http` (chance 2**-32).
2. `decrypt_c2_urls`: decrypt up to 8 slots; stop at the first slot that is not a printable `http` URL.
3. `find_campaign_tag`: the first NUL-terminated 32-hex string of those sections.
4. `find_index_xor_strings`: for a known prefix (`{"jsonrpc"`, `https://`) K follows from the first element
   (K = element ^ first crib byte); a candidate is kept when the whole prefix decodes, then decoded to its NUL.
5. `build_config`, `add_etherhiding`, `add_https_strings`: MACO fields, values in the family's indicator forms.

| Value | Field | Form | Role (`other.url_roles` for URLs) |
|---|---|---|---|
| Slot URLs | `http` (`usage: c2`, host, port, path) | URL as decoded, host lowercase | `live C2, slot<n> of <count>, slots tried in order` |
| RPC URL | `http` (`usage: dead_drop_resolver`) | URL as decoded | `dead drop resolver, legitimate public Ethereum RPC` |
| Campaign tag | `campaign_id` | 32 lowercase hex | `tag=` field and semaphore name |
| Semaphore | `mutex` | `\BaseNamedObjects\` + the tag | single-instance semaphore named after the tag |
| ChaCha20 key, nonce | `encryption` (`algorithm: ChaCha20`) | 64 and 16 lowercase hex | config key and nonce, per build |
| XOR keys | `encryption` (`algorithm: xor`, `mode` names the string) | `0x` + lowercase hex | string XOR key, eth_call body / RPC URL |
| Contract, selector | `other.etherhiding` | checksummed `0x` address; `0x` + 8 lowercase hex | dead drop, contract and function selector read by `eth_call` |

   The RPC URL is `dead_drop_resolver` only when it is the single encoded https URL and the eth_call body was
   found; otherwise it is `usage: other` with the role `unclassified: no known code path gives this URL a role`.
   MACO has no semaphore field: `mutex` is the closest and holds the full object name.

No resolver: the RPC host is a legitimate public blockchain service, not a dead-drop page, and the request is a
JSON-RPC POST; nothing is fetched, there is no `--resolve`. A host the sample contacts is `usage: c2` unless its code
shows it is a fallback or dead code. The slot URLs are contacted in order, so they are `c2`; the RPC URL is
`dead_drop_resolver` (it returns the C2, it is not one).

## Usage
```
python -I remusstealer_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate needs MZ, < 2 MB, anchors A9 (`RSMB` SMBIOS request header) and A2 (head of the 18-dword
analyst-tool DLL hash table), identical in the known builds.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--negative]`: synthetic PE32+, fake `.example.test` C2 URLs encrypted with pycryptodome,
tag (so `mutex` `\BaseNamedObjects\00112233445566778899aabbccddeeff`), eth_call body (K 0x5d) and
`https://rpc.example.test` (K 0x1234); `--negative` lacks the yara anchors (rule silent, CLI still decodes).
`tests/check_dataset.py SAMPLES_DIR` compares every field (`http`, `url_roles`, `encryption`, `campaign_id`, `mutex`,
`etherhiding`) with `tests/dataset.json` (expected config per real build, four builds).

Limits: x86-64 PE only; the table layout (nonce +0x20, blob +0x30) is the one of the known
builds; a build whose slot 0
does not start with `http` is not found. Other per-use strings (User-Agent, `Host:` header) are keyed by MBA forms
that are not `i * K` and are not decoded. The live slot index (slot selector byte) is not reported.
