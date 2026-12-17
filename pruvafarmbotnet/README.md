# pruvafarmbotnet: PruvaFarmBotnet config extractor

`pruvafarmbotnet_extractor.py` is the core (class `PruvaFarmBotnet`, `extract(data)`, CLI; dnfile, pefile, no maco);
`pruvafarmbotnet_maco_extractor.py` is the MACO wrapper (parser id
`somesota.pruvafarmbotnet.pruvafarmbotnet_maco_extractor.PruvaFarmBotnetExtractor`, family `PruvaFarmBotnet`).
No `__init__.py`.

## Dependencies
`requirements.txt` lists the third-party imports of the core and the wrapper, pinned to the versions of the
config-extractor service image; stdlib not listed. The service builds its environment from this file.

## How the build carries its config
- **Container**: a .NET single-file bundle (stock .NET host). The int64 before the stock bundle marker (SHA256 of
  `.net core bundle`) is the file offset of the bundle manifest (version 6: header, then per file offset, size,
  compressed size, type, path). The bot's own assemblies are the entries named `Pruva*.dll`, stored uncompressed.
- **Config**: the agent assembly (`PruvaAgent.dll`) holds the manifest resource `Pruva.Installation.json`, read by
  the installer on a double-click. It is plaintext JSON, no cipher: `server` (panel root, base of every API call),
  `token` (64-hex enrollment grant, sent once at enrollment), `name` (device name, machine name when empty),
  `tasks` (enables the browser task runner).
- **Keys**: two `AssemblyMetadataAttribute` values of the agent assembly: `PruvaInstallationPublicKey` (Ed25519, checks
  sidecar install grants, a fallback used only when the resource is absent) and `PruvaReleasePublicKey` (Ed25519,
  checks update manifests; empty means every update check fails, so the bot never updates).
- **User-Agent**: the API client sends `PruvaDotNet/` (a user string of the agent) followed by the assembly
  informational version.
- **Install id**: first 16 hex of SHA256 of the server root (`scheme://host[:port]`, host lower case, default port
  dropped, no trailing slash). It names the install and data folders and the Run and Uninstall value
  `PruvaDotNet-<id>`. The launcher copy and version folder use the first 16 hex of SHA256 of the running EXE (the
  bundle itself).

## What the core does
1. `find_agent_assembly`: find the bundle marker, read the manifest, keep the stored `Pruva*.dll` entry that is a
   .NET assembly with the `Pruva.Installation.json` resource. Without a marker, the input itself is tried as the
   agent assembly.
2. `read_installation_config`: the resource as JSON (dnfile), kept when `server` is an http(s) URL.
3. `read_assembly_attributes`: the `AssemblyMetadataAttribute` (key, value) pairs and the
   `AssemblyInformationalVersionAttribute` string, decoded from the CustomAttribute blobs (ECMA-335 SerString).
4. `build_config`: MACO fields.

| Value | MACO field |
|---|---|
| `server` | `http[0].uri`, `protocol`, `hostname`, `port` when explicit; `usage: c2` (every API call goes there) |
| User-Agent | `http[0].user_agent`, only when the `PruvaDotNet/` user string is present |
| informational version | `version` (a claim of the build) |
| install id | `identifier` |
| `PruvaInstallationPublicKey`, non-empty `PruvaReleasePublicKey` | `encryption` (`Ed25519`, `public_key`, `mode` names what it checks, `usage: other`) |
| `tasks` | `capability_enabled` or `capability_disabled`: `browser_tasks` |
| empty `PruvaReleasePublicKey` | `capability_disabled`: `self_update` |
| `token`, `name` | `other.enrollment_token`, `other.device_name` |
| bundle input only | `other.bundle_id` (bundle manifest id), `other.launcher_copy_suffix` |

No resolver: the build has no dead drop; the panel URL is the C2 and is never contacted.

## Usage
```
python -I pruvafarmbotnet_extractor.py FILE      # prints the full config as JSON
# exit 0 extracted, 10 not this family, 2 usage
```
The `yara_rule` gate needs MZ, below 200 MB, the resource name `Pruva.Installation.json` (UTF-8, metadata strings)
and the User-Agent prefix `PruvaDotNet/` (UTF-16LE user string). Both sit in the agent assembly, so the rule fires on
the bundle and on the bare agent assembly.

## Tests (no sample bytes)
`tests/make_fixture.py OUT [--assembly] [--negative]`: a synthetic PE32 .NET assembly (CLR header, five metadata
streams, the resource with a fake `.example.test` server and token, both metadata keys, informational version
`9.8.7`, the `PruvaDotNet/` user string), wrapped by default in a synthetic single-file bundle (manifest v6, one filler
entry, bundle id `FixtureBundle`). `--assembly` writes the bare assembly; `--negative` renames the resource and drops
the user string (rule silent, CLI exit 10). `tests/dataset.json` holds the expected config per real input file.

## Limits
- A bundle with compressed entries (an option of the .NET publisher) hides the agent assembly: not decompressed, no
  config. Only manifest version 6 is read.
- The sidecar grant form (`Pruva.installation.json` beside the EXE, an Ed25519-signed base64 JSON) is not read: the
  file is not part of the sample.
- Builds over 200 MB are refused; the known bundle is 79 MB, above the 50 MB input cap of the config-extractor service,
  so the service sees it only if that cap is raised. The bare agent assembly (about 140 KB) is extracted in any case.
