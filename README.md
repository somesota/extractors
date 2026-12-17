# somesota extractors

Malware config extractors and unpackers in the [MACO](https://github.com/CybercentreCanada/Maco) format, one folder per family.
Each module reads a file as data only: it never runs the file or what it recovers. An extractor gives the configuration;
an unpacker gives the files the sample carries, as children. Nothing is fetched, except by the dead-drop resolver of a
few extractors, which is off unless asked for.

## Families

| Folder | Family | Gives | Reads |
|---|---|---|---|
| [`amadeyloader/`](amadeyloader/) | AmadeyLoader, a downloader bot | config | C2 slots, RC4 key, mutex, build id, version, install and plugin paths |
| [`arxcrypter/`](arxcrypter/) | ArxCrypter, an x64 crypter stub | children | the PE64 held in `.data`, decrypted with the stub's stream cipher |
| [`cryptone/`](cryptone/) | CryptOne, a Delphi crypter | children | the embedded PE, after recovery of the build's parameters and decryption of the second stage |
| [`fishcrypter/`](fishcrypter/) | FishCrypter, a .NET crypter chain | config and children | decoder password, injection target, marker files; the payloads of the stub |
| [`gcleanerloader/`](gcleanerloader/) | GCleanerLoader, a pay-per-install loader | config | decoded stack strings, hardcoded C2 strings, the Google Drive dead drop |
| [`glyphcrypter/`](glyphcrypter/) | GlyphCrypter, an x64 crypter | children | the program hidden as symbol text in resources and blobs |
| [`goflateloader/`](goflateloader/) | GoFlateLoader, a Go loader that carries an encoded PE file | config | build, payload, key, certificate, junk and decoy strings |
| [`innosetup/`](innosetup/) | Inno Setup installers (a public tool, not a malware family) | children | the files of the installer, 7.x or legacy layout; no password guessing |
| [`ipboundcrypter/`](ipboundcrypter/) | IpBoundCrypter, a PowerShell crypter | children | the payload, decrypted with a key from the victim's IPv4, which the caller must give |
| [`lodgerstealer/`](lodgerstealer/) | LodgerStealer, a two-stage Rust stealer | config and children | dead drop, fallback C2, AES key; the stealer DLL the injector carries |
| [`muzzleloader/`](muzzleloader/) | MuzzleLoader, a Zig loader | config and children | decrypted strings, next-stage URL and header, targeted drivers; the driver it carries |
| [`nicesmtpbotnet/`](nicesmtpbotnet/) | NiceSmtpBotnet, a Go bot | config | C2 table, dormant debug C2, RC4 key, bot version, mutex |
| [`overlordrat/`](overlordrat/) | OverlordRat, a Go remote-access agent | config | C2 URLs, agent token, mutex, build id and time, key pin and digest, switches |
| [`poshveilloader/`](poshveilloader/) | PoshVeilLoader, a Rust downloader | config | next-stage PowerShell script URL and the hidden command line |
| [`pruvafarmbotnet/`](pruvafarmbotnet/) | PruvaFarmBotnet, a .NET bot | config | panel URL, enrollment token, User-Agent, Ed25519 keys, install id |
| [`remusstealer/`](remusstealer/) | RemusStealer, a stealer | config | C2 table, campaign tag, semaphore, EtherHiding contract, RPC host |
| [`stealcstealer/`](stealcstealer/) | StealcStealer, a stealer | config and children | C2 URL, RC4 keys, build id, expiry date, languages; the helper it carries |
| [`tarnrat/`](tarnrat/) | TarnRat, an HVNC agent and its helper DLL | config and children | C2, build token and tag, SPKI pin, signing and stub keys; the helper DLL |
| [`upx/`](upx/) | UPX-packed PE files (a public tool, not a malware family) | children | the decompressed PE, with the `upx` program |
| [`vidarstealer/`](vidarstealer/) | VidarStealer, a stealer | config | build id, version, URLs with roles, keys, the dead drop |
| [`wardenloader/`](wardenloader/) | WardenLoader, a Rust injector | children | the DLL it carries as encoded text |
| [`wardenstealer/`](wardenstealer/) | WardenStealer, a stealer | config | decoded strings, C2 hosts |

Each folder has its own `README.md` (how it works, how to run it, its limits), `requirements.txt` and `tests/`.
`goflateloader/` also has an `OUTPUT.md` (the fields of the result).

## Run
The input is malware: run in an isolated environment. Install the pins of the module first:
```
pip install -r <folder>/requirements.txt
```

**On its own.** Each module is a plain Python program that needs no MACO. It prints its result as JSON.
```
python3 -I <folder>/<family>_extractor.py <file>
python3 -I <folder>/<family>_unpacker.py <file> --output-dir <dir>
```

| Program | Gives | Exit codes |
|---|---|---|
| `<family>_extractor.py` | the configuration, on standard output | `0` extracted, `10` not this family, `2` usage |
| `<family>_unpacker.py` | the children, written in `<dir>` and named by their SHA256, and a verdict on standard output | `0` unpacked, `10` identified but nothing recovered, `11` not applicable, `12` refused by a limit, `13` failed, `2` usage |

A module that gives both a config and children has the two programs: run each one.
Options of some modules:
- `--resolve` (`gcleanerloader`, `lodgerstealer`, `vidarstealer`): also fetch the dead drop named in the config. Off by
  default; it is the only network access. A failed fetch gives exit code `13` and does not change the rest of the result.
- `--ip <IPv4>` (`ipboundcrypter`): the public address of the victim host, which is the decryption key.
- `--max-children`, `--timeout-seconds`, `--verbose` (every unpacker).

The `upx` and `innosetup` modules call the `upx` and `innoextract` programs, which must be installed.

**With MACO.** The same modules as a library, the way a pipeline loads them. The YARA rule of the class decides if it runs.
```
maco <folder> <file> --pretty
maco <folder> <file> --binarydir <dir> --pretty      # also writes the children
```

## Folder layout
```
<family>/
  <family>_maco_extractor.py   MACO class: metadata, YARA rule, call to the extractor
  <family>_extractor.py        the extractor, usable without MACO
  README.md
  requirements.txt
  tests/                       generated fixtures, checks, expected results
```
A module that only unpacks has `<family>_maco_unpacker.py` and `<family>_unpacker.py` in their place. A module that gives
both a config and children has one MACO class, `<family>_maco_extractor.py`, beside the two files `<family>_extractor.py`
and `<family>_unpacker.py`.

## Sharing
The extractors are marked `TLP:CLEAR`.
