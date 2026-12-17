#!/usr/bin/env python3
"""PruvaFarmBotnet config extractor: plaintext panel config of the Pruva .NET browser bot.

Reads the file as data (dnfile, pefile); nothing is executed, decrypted or fetched. Accepts the
signed .NET single-file bundle (the agent assembly is stored in it uncompressed) or the bare
agent assembly. How the build carries its config is explained once in README.md.

    python -I pruvafarmbotnet_extractor.py FILE

Prints the full config as JSON on stdout.
Exit codes: 0 extracted, 10 not this family, 2 usage.
"""

import argparse
import hashlib
import json
import logging
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

import dnfile
import pefile

FAMILY = "PruvaFarmBotnet"  # family name reported in every config
MAX_FILE_BYTES = 200 << 20  # the yara_rule bounds a build below 200 MB (known build: 79 MB)
# Stock .NET single-file host marker (SHA256 of ".net core bundle"); the int64 before it is the
# file offset of the bundle manifest.
BUNDLE_SIGNATURE = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)
SUPPORTED_BUNDLE_MAJOR_VERSIONS = (6,)  # manifest v6 (.NET 6+): entries carry a compressed size
MANIFEST_HEADER_TAIL = "<qqqqQ"  # deps.json offset/size, runtimeconfig.json offset/size, flags
MANIFEST_ENTRY_FIXED = "<qqqB"  # offset, size, compressed size (0 = stored), entry type
MAX_BUNDLE_ENTRIES = 4096  # the known build bundles 178 files
# The bot's own assemblies: PruvaAgent.dll, Pruva.Distribution.dll, Pruva.Protocol.dll.
COMPONENT_PREFIX = "Pruva"
# Manifest resource read at first run by the installer: plaintext JSON {token, name, tasks, server}.
INSTALLATION_RESOURCE = "Pruva.Installation.json"
INSTALLATION_KEY = "PruvaInstallationPublicKey"  # Ed25519 key that verifies sidecar install grants
RELEASE_KEY = "PruvaReleasePublicKey"  # Ed25519 key of update manifests; empty = never updates
SIGNATURE_KEYS = ((INSTALLATION_KEY, "install grants"), (RELEASE_KEY, "update manifests"))
METADATA_ATTRIBUTE = "AssemblyMetadataAttribute"  # holds both keys as (name, value) strings
VERSION_ATTRIBUTE = "AssemblyInformationalVersionAttribute"  # the version the bot reports
READ_ATTRIBUTES = (METADATA_ATTRIBUTE, VERSION_ATTRIBUTE)
# The API client sets User-Agent to this #US prefix plus the assembly informational version.
USER_AGENT_PREFIX = "PruvaDotNet/"
INSTALL_ID_HEX_CHARS = 16  # install id and launcher suffix: first 16 hex of a SHA256
DEFAULT_PORTS = {"https": 443, "http": 80}


class PruvaFarmBotnet:
    def __init__(self, data: bytes):
        self.data = data

    def extract(self) -> Optional[dict]:
        """Agent assembly first (it carries the config resource), then fields; None if absent."""
        agent_bytes, bundle_id = self.find_agent_assembly()
        if agent_bytes is None:
            return None
        agent = dnfile.dnPE(data=agent_bytes)
        installation = read_installation_config(agent)
        if installation is None:
            return None
        attributes = read_assembly_attributes(agent)
        sets_user_agent = USER_AGENT_PREFIX.encode("utf-16-le") in agent_bytes  # #US entry
        config = build_config(installation, attributes, sets_user_agent)
        if bundle_id is not None:
            # The running EXE is the bundle: its hash names the launcher copy and version folder.
            copy_suffix = hashlib.sha256(self.data).hexdigest()[:INSTALL_ID_HEX_CHARS]
            config["other"]["launcher_copy_suffix"] = copy_suffix
            config["other"]["bundle_id"] = bundle_id
        return config

    # ---- 1. Agent assembly: a stored bundle entry, or the input itself -------------------------
    def find_agent_assembly(self) -> Tuple[Optional[bytes], Optional[str]]:
        """(agent assembly, bundle id): the Pruva*.dll entry holding the config resource."""
        signature_offset = self.data.find(BUNDLE_SIGNATURE)
        if signature_offset < 8:
            return (self.data if has_installation_resource(self.data) else None), None
        manifest_offset = struct.unpack_from("<q", self.data, signature_offset - 8)[0]
        if not 0 < manifest_offset < len(self.data):
            raise ValueError("bundle manifest offset outside the file")
        bundle_id, entries = self.read_bundle_manifest(manifest_offset)
        for path, offset, size, compressed_size in entries:
            if not path.startswith(COMPONENT_PREFIX) or not path.endswith(".dll"):
                continue
            if compressed_size:  # a compressed bundle hides the config: not handled
                continue
            entry = self.data[offset : offset + size]
            if has_installation_resource(entry):
                return entry, bundle_id
        return None, bundle_id

    def read_bundle_manifest(self, offset: int) -> Tuple[str, List[Tuple[str, int, int, int]]]:
        """Bundle id and (path, offset, size, compressed size) of every bundled file."""
        major, _minor, entry_count = struct.unpack_from("<IIi", self.data, offset)
        if major not in SUPPORTED_BUNDLE_MAJOR_VERSIONS:
            raise ValueError(f"unsupported .NET bundle manifest version {major}")
        if not 0 < entry_count <= MAX_BUNDLE_ENTRIES:
            raise ValueError(f"implausible bundle entry count {entry_count}")
        bundle_id, offset = read_bundle_string(self.data, offset + 12)
        offset += struct.calcsize(MANIFEST_HEADER_TAIL)
        entries = []
        for _ in range(entry_count):
            file_offset, size, compressed_size, _type = struct.unpack_from(
                MANIFEST_ENTRY_FIXED, self.data, offset
            )
            offset += struct.calcsize(MANIFEST_ENTRY_FIXED)
            path, offset = read_bundle_string(self.data, offset)
            if file_offset < 0 or size < 0 or file_offset + size > len(self.data):
                raise ValueError(f"bundle entry {path} outside the file")
            entries.append((path, file_offset, size, compressed_size))
        return bundle_id, entries


# ---- 2. Readers of the .NET structures ------------------------------------------------------
def read_bundle_string(data: bytes, offset: int) -> Tuple[str, int]:
    """A .NET BinaryReader string (7-bit encoded length, UTF-8): (text, next offset)."""
    length = 0
    for shift in range(0, 35, 7):
        byte = data[offset]
        offset += 1
        length |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return data[offset : offset + length].decode("utf-8"), offset + length
    raise ValueError("bundle string length prefix too long")


def has_installation_resource(assembly: bytes) -> bool:
    """True when the file is a .NET assembly that embeds the installation resource."""
    if assembly[:2] != b"MZ":
        return False
    parsed = dnfile.dnPE(data=assembly)
    if parsed.net is None or not parsed.net.resources:
        return False
    return INSTALLATION_RESOURCE in [str(resource.name) for resource in parsed.net.resources]


def read_installation_config(agent: dnfile.dnPE) -> Optional[dict]:
    """The JSON object of the installation resource, when its server is an HTTP(S) URL."""
    for resource in agent.net.resources:
        if str(resource.name) != INSTALLATION_RESOURCE or not isinstance(resource.data, bytes):
            continue
        fields = json.loads(resource.data.decode("utf-8-sig"))
        server = fields.get("server") if isinstance(fields, dict) else None
        if isinstance(server, str) and urlsplit(server).scheme in DEFAULT_PORTS:
            return fields
    return None


def read_serstring(blob: bytes, offset: int) -> Tuple[Optional[str], int]:
    """ECMA-335 SerString: compressed length then UTF-8, 0xFF = null; (text, next offset)."""
    first = blob[offset]
    if first == 0xFF:
        return None, offset + 1
    if first < 0x80:
        length, offset = first, offset + 1
    elif first < 0xC0:
        length, offset = (first & 0x3F) << 8 | blob[offset + 1], offset + 2
    else:
        raise ValueError("SerString longer than 16 KB")
    return blob[offset : offset + length].decode("utf-8"), offset + length


def read_assembly_attributes(agent: dnfile.dnPE) -> dict:
    """{metadata key: value} of AssemblyMetadataAttribute, plus the informational version."""
    attributes = {}
    table = agent.net.mdtables.CustomAttribute
    for row in table.rows if table is not None else []:
        constructor_class = getattr(getattr(row.Type, "row", None), "Class", None)
        type_name = str(getattr(getattr(constructor_class, "row", None), "TypeName", ""))
        blob = row.Value.value if row.Value else b""
        if type_name not in READ_ATTRIBUTES or not blob.startswith(b"\x01\x00"):
            continue  # 0x0001 = custom attribute blob prolog
        first, offset = read_serstring(blob, 2)
        if type_name == METADATA_ATTRIBUTE:  # (key, value) pair
            attributes[first] = read_serstring(blob, offset)[0]
        else:
            attributes[type_name] = first
    return attributes


# ---- 3. MACO config -------------------------------------------------------------------------
def server_root(server: str) -> str:
    """scheme://host[:port], host lower case, default port dropped (what the installer hashes)."""
    parts = urlsplit(server)
    port = parts.port
    root = f"{parts.scheme.lower()}://{parts.hostname}"
    return root if port in (None, DEFAULT_PORTS[parts.scheme.lower()]) else f"{root}:{port}"


def build_config(installation: dict, attributes: dict, sets_user_agent: bool) -> dict:
    """The MACO dict; `other` holds only what has no model field."""
    server = installation["server"]
    parts = urlsplit(server)
    http = {"uri": server, "protocol": parts.scheme, "hostname": parts.hostname, "usage": "c2"}
    if parts.port:
        http["port"] = parts.port
    version = attributes.get(VERSION_ATTRIBUTE)
    if version and sets_user_agent:
        http["user_agent"] = USER_AGENT_PREFIX + version
    install_id = hashlib.sha256(server_root(server).encode("utf-8")).hexdigest()
    config = {"family": FAMILY, "category": ["bot"], "http": [http], "encryption": []}
    config["identifier"] = [install_id[:INSTALL_ID_HEX_CHARS]]
    if version:
        config["version"] = version
    tasks_switch = "capability_enabled" if installation.get("tasks") else "capability_disabled"
    config[tasks_switch] = ["browser_tasks"]
    for key_name, signed_item in SIGNATURE_KEYS:
        if attributes.get(key_name):
            mode = f"Ed25519 signature check of {signed_item}"
            entry = {"algorithm": "Ed25519", "public_key": attributes[key_name], "mode": mode}
            entry["usage"] = "other"
            config["encryption"].append(entry)
    if not attributes.get(RELEASE_KEY):
        config.setdefault("capability_disabled", []).append("self_update")
    config["other"] = {
        "enrollment_token": installation.get("token"),
        "device_name": installation.get("name"),
    }
    return config


def extract(data: bytes) -> Optional[dict]:
    """The config as a MACO-model dict, or None when the file is not this family."""
    if len(data) > MAX_FILE_BYTES:
        return None
    try:
        return PruvaFarmBotnet(data).extract()
    except (pefile.PEFormatError, ValueError, struct.error, IndexError, UnicodeDecodeError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("file", type=Path, help="file to read as data")
    arguments = parser.parse_args()
    if not arguments.file.is_file():
        parser.error(f"not a readable file: {arguments.file}")
    logging.disable(logging.WARNING)  # dnfile warns on harmless metadata quirks
    config = extract(arguments.file.read_bytes())
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
