# ipboundcrypter: IpBoundCrypter unpacker

`ipboundcrypter_unpacker.py` is the core (class `IpBoundCrypter`, `extract()`, the generic `unpack()` and its CLI;
standard library only, no maco); `ipboundcrypter_maco_unpacker.py` is the MACO wrapper (parser id
`somesota.ipboundcrypter.ipboundcrypter_maco_unpacker.IpBoundCrypterUnpacker`, family `IpBoundCrypter`). No
`__init__.py`. Static only: the script and the child are bytes, never run, loaded or evaluated.

## Dependencies
`requirements.txt` pins `maco` (the wrapper) to the version of the unpacker service image; the core needs only the
standard library (`hashlib`, `zlib`, `re`, `ipaddress`). No external binary. The service builds its
environment from this file. In the lab, own venv: `cti-team sandbox venv <this folder>`.

## How the script holds its payload
The crypter is an obfuscated PowerShell script (UTF-16LE with BOM in the known build). Its payload is a "PSP3"
container written as hundreds of `$name += @(...)` lines, all appending to one variable, with generator filler
statements in between. Items are decimal, hex (`0x7F`) or two-term sums (`(80+47)`). Container layout (little
endian):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `PSP3` (the script never checks it) |
| 4 | 4 | PBKDF2 iterations, uint32 |
| 8 | 16 | PBKDF2 salt |
| 24 | 16 | keystream nonce |
| 40 | 32 | SHA-256 of the decompressed payload |
| 72 | rest | ciphertext |

At run time the script asks public IP-echo services for the host's public IPv4 and uses that text as the password:
1. key = PBKDF2-HMAC-SHA1(UTF-8 of the IPv4 text, salt, iterations, 32 bytes) (`Rfc2898DeriveBytes`);
2. keystream = SHA256(key || nonce || LE64(0)) || SHA256(key || nonce || LE64(1)) || ..., XORed with the ciphertext;
3. the result is one GZip member, decompressed;
4. its SHA-256 must equal the stored digest, else the script throws; the UTF-8 text is handed to
   `[scriptblock]::Create` and invoked in memory.
The key is bound to the victim's public address: the file alone cannot be decrypted. The caller must know the IPv4
the victim host had (for example the egress address of the host that fetched the script).

## What the core does
1. `IpBoundCrypter.__init__`: decode the input as UTF-16LE (BOM) or UTF-8 text; neither -> not applicable.
2. `find_container_variable`: the variable with the most `$name += @(...)` lines (`CONTAINER_APPEND_LINE`).
3. `assemble_container`: join those lines' bytes in file order (`parse_byte_array`: an item in another form, or above
   255, -> not applicable); `read_container`: no `PSP3` header -> not applicable.
4. `read_victim_ip`: the IPv4 from `UNPACKER_IPBOUNDCRYPTER_VICTIM_IP` (the CLI `--ip` sets it). Unset -> identified
   (parent tag, no child, one note). Not a dotted IPv4 -> failed.
5. `decrypt_container`: `derive_key`, `xor_keystream`, `decompress_gzip` (no GZip head -> failed, wrong IP; output
   bounded by the child cap, no trailing bytes), then the script's own checks: SHA-256 equal to the stored digest and
   UTF-8 text, else failed. The child is the decompressed script, named `ipboundcrypter-payload.bin`.
No variable name, salt, nonce, iteration count or digest is hardcoded: they all come from the script.

## Usage
```
python3 -I ipboundcrypter_unpacker.py FILE --ip IPV4 --output-dir DIR [--max-children N] [--verbose]
# prints the UnpackResult as JSON; exit 0 unpacked, 10 identified, 11 not applicable, 12 refused, 13 failed, 2 usage
```
`--ip` is required on the command line. Through the MACO library, set the environment variable of the process:
```
UNPACKER_IPBOUNDCRYPTER_VICTIM_IP=192.0.2.1 maco <this folder> FILE --binarydir DIR --pretty
```
Without it, the library reports the script as identified (`other.status` `identified`, `packer:ipboundcrypter`, no
binary). A service-wide variable applies to every file, so in a shared service the module can, in practice, only
identify; decrypting needs a run with the victim's own address.

## Gate, tags, limits
- `yara_rule` `ipboundcrypter_unpacker_gate` (ascii or wide strings): at least eight `$name += @(<digit or (>` lines
  and either the handover trampoline `& ([scriptblock]::Create($args[0])) @args` or the keystream counter helper
  `0..7|ForEach-Object{$o+=[byte](($v -shr ($_*8)) -band 0xFF)}`, file under 5 MB. Code shape only, no per-build
  value. It fires on the known crypter script, not on its decrypted payload nor on the bare container.
- Parent tag `packer:ipboundcrypter`, child tag `unpacker:ipboundcrypter`; `CHILD_RELATION` `decrypted`.
- `UNPACKER_IPBOUNDCRYPTER_*` limits as in the template; `DEFAULT_MAX_CHILDREN` 1; timeout 120 s (unused: no external
  tool). The decompressed payload is bounded by `MAX_CHILD_BYTES`. Under 1 s on the known script.

## Tests (no sample bytes)
`tests/make_fixture.py OUT_DIR` writes synthetic scripts keyed to the documentation address `192.0.2.1`:
- `positive.bin` (UTF-16LE with BOM) and `positive_utf8.bin` (UTF-8): with `--ip 192.0.2.1` each unpacks to the one
  child in `EXPECTED_CHILD` (exit 0); with `--ip 198.51.100.7` `positive.bin` fails (exit 13, wrong IP); through
  maco without the variable it is identified;
- `not_packed.bin`: a script with no byte-array container: exit 11, nothing written; the yara rule does not fire;
- `damaged.bin`: right key, one byte of the stored digest changed: exit 13, no child.

Not proven by the fixture: a real build's salt, nonce and iteration count (they are read from the file, never
hardcoded). No dataset file: checking a real build needs its victim's IPv4, which is private data and is not kept
here. Not covered: a build that writes its container in another form (other item syntax, base64, several variables
of similar size) or changes the key derivation or keystream; such a build gives not applicable or failed, never a
wrong child (the stored SHA-256 guards the output).
