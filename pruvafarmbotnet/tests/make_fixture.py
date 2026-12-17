#!/usr/bin/env python3
"""Build a SYNTHETIC PruvaFarmBotnet-shaped file (no sample bytes, never run).

A minimal PE32 .NET assembly (CLR header, metadata root with #~, #Strings, #US, #GUID, #Blob)
standing in for the agent assembly:
- manifest resource `Pruva.Installation.json`: plaintext JSON with a fake `.example.test` server,
  a fake 64-hex token, a device name and `tasks` true;
- assembly attributes: AssemblyMetadataAttribute `PruvaInstallationPublicKey` (fake 64-hex key),
  `PruvaReleasePublicKey` (empty), AssemblyInformationalVersionAttribute `9.8.7`;
- #US entry `PruvaDotNet/` (User-Agent prefix).
By default the assembly is wrapped in a synthetic .NET single-file bundle (fake host header,
manifest v6, one filler entry and the stored `PruvaAgent.dll` entry, bundle id `FixtureBundle`).

Expected: c2 `https://panel.fixture.example.test` with user_agent `PruvaDotNet/9.8.7`,
identifier `5d4125f53ec63335`, version `9.8.7`, the Ed25519 installation key, browser_tasks
enabled, self_update disabled, enrollment token and device name in other; in bundle form also
bundle_id and launcher_copy_suffix (first 16 hex of the fixture's SHA256).

Usage: python -I make_fixture.py OUT_FILE [--assembly] [--negative]
  --assembly  write the bare assembly, without the bundle
  --negative  resource renamed and no User-Agent prefix: yara_rule silent, the CLI exits 10
Exit codes: 0 written, 2 usage.
"""

import json
import struct
import sys

SERVER = "https://panel.fixture.example.test"
INSTALLATION = {"token": "0123456789abcdef" * 4, "name": "fixture-device", "tasks": True,
                "server": SERVER}
INSTALLATION_KEY = "11" * 32
VERSION = "9.8.7"
BUNDLE_SIGNATURE = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"  # stock .NET marker
)
SECTION_RVA = 0x2000
SECTION_RAW_OFFSET = 0x200
COR_HEADER_BYTES = 72
TABLE_MODULE, TABLE_TYPEREF, TABLE_MEMBERREF = 0x00, 0x01, 0x0A
TABLE_CUSTOMATTRIBUTE, TABLE_ASSEMBLY, TABLE_MANIFESTRESOURCE = 0x0C, 0x20, 0x28


class Heap:
    """A metadata heap that returns the index of each item it stores."""

    def __init__(self, first: bytes):
        self.data = bytearray(first)

    def add(self, item: bytes) -> int:
        index = len(self.data)
        self.data += item
        return index


def blob_item(value: bytes) -> bytes:
    return bytes([len(value)]) + value  # every fixture blob is below 128 bytes


def serstring(text: str) -> bytes:
    return bytes([len(text)]) + text.encode()


def build_tables(names: Heap, blobs: Heap, resource_name: str) -> bytes:
    """#~ stream: Module, 2 TypeRef, 2 MemberRef, 3 CustomAttribute, Assembly, ManifestResource."""
    ctor_signature = blobs.add(blob_item(b"\x20\x02\x01\x0e\x0e"))
    metadata_type = names.add(b"AssemblyMetadataAttribute\0")
    version_type = names.add(b"AssemblyInformationalVersionAttribute\0")
    namespace = names.add(b"System.Reflection\0")
    ctor = names.add(b".ctor\0")
    values = [
        b"\x01\x00" + serstring("PruvaReleasePublicKey") + serstring("") + b"\x00\x00",
        b"\x01\x00" + serstring("PruvaInstallationPublicKey") + serstring(INSTALLATION_KEY)
        + b"\x00\x00",
        b"\x01\x00" + serstring(VERSION) + b"\x00\x00",
    ]
    rows = {
        TABLE_MODULE: [struct.pack("<HHHHH", 0, names.add(b"PruvaAgent.dll\0"), 1, 0, 0)],
        TABLE_TYPEREF: [struct.pack("<HHH", 0, metadata_type, namespace),
                        struct.pack("<HHH", 0, version_type, namespace)],
        TABLE_MEMBERREF: [struct.pack("<HHH", 1 << 3 | 1, ctor, ctor_signature),  # TypeRef 1
                          struct.pack("<HHH", 2 << 3 | 1, ctor, ctor_signature)],  # TypeRef 2
        # Parent = Assembly row 1 (HasCustomAttribute tag 14); Type = MemberRef (tag 3)
        TABLE_CUSTOMATTRIBUTE: [
            struct.pack("<HHH", 1 << 5 | 14, member << 3 | 3, blobs.add(blob_item(value)))
            for member, value in zip((1, 1, 2), values)
        ],
        TABLE_ASSEMBLY: [struct.pack("<IHHHHIHHH", 0x8004, 9, 8, 7, 0, 0, 0,
                                     names.add(b"PruvaAgent\0"), 0)],
        TABLE_MANIFESTRESOURCE: [struct.pack("<IIHH", 0, 1, names.add(resource_name.encode()
                                                                      + b"\0"), 0)],
    }
    valid = sum(1 << table for table in rows)
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 1 << TABLE_CUSTOMATTRIBUTE)
    header += b"".join(struct.pack("<I", len(rows[table])) for table in sorted(rows))
    return header + b"".join(b"".join(rows[table]) for table in sorted(rows))


def pad4(data: bytes) -> bytes:
    return bytes(data) + b"\0" * (-len(data) % 4)


def build_metadata_root(negative: bool) -> bytes:
    """BSJB root and its five streams."""
    names, blobs = Heap(b"\0"), Heap(b"\0")
    resource_name = "Other.Installation.json" if negative else "Pruva.Installation.json"
    tables = build_tables(names, blobs, resource_name)
    user_agent = "NotPruva/" if negative else "PruvaDotNet/"
    encoded = user_agent.encode("utf-16-le") + b"\0"
    user_strings = b"\0" + bytes([len(encoded)]) + encoded
    streams = [(b"#~", tables), (b"#Strings", names.data), (b"#US", user_strings),
               (b"#GUID", bytes(range(16))), (b"#Blob", blobs.data)]
    version = b"v4.0.30319\0\0"
    headers_size = 16 + len(version) + 4
    headers_size += sum(8 + len(pad4(name + b"\0")) for name, _ in streams)
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
    root += struct.pack("<HH", 0, len(streams))
    body, offset = b"", headers_size
    for name, data in streams:
        root += struct.pack("<II", offset, len(pad4(data))) + pad4(name + b"\0")
        body += pad4(data)
        offset += len(pad4(data))
    return root + body


def build_assembly(negative: bool) -> bytes:
    """PE32 headers, then one section: CLR header, resources, metadata."""
    resource = json.dumps(INSTALLATION, indent=2).encode()
    resources = pad4(struct.pack("<I", len(resource)) + resource)
    metadata = build_metadata_root(negative)
    resources_rva = SECTION_RVA + COR_HEADER_BYTES
    metadata_rva = resources_rva + len(resources)
    cor_header = struct.pack("<IHHIIIIII", COR_HEADER_BYTES, 2, 5, metadata_rva, len(metadata),
                             1, 0, resources_rva, len(resources)) + b"\0" * 40
    section = cor_header + resources + metadata
    section += b"\0" * (-len(section) % 0x200)
    headers = bytearray(SECTION_RAW_OFFSET)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    image_size = SECTION_RVA + len(section)
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", headers, 0x98, 0x10B, 0, 0, len(section),
                     0, 0, 0, SECTION_RVA, 0, 0x10000000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0,
                     image_size, SECTION_RAW_OFFSET, 0, 3, 0x8540, 0x100000, 0x1000, 0x100000,
                     0x1000, 0, 16)
    struct.pack_into("<II", headers, 0x98 + 96 + 14 * 8, SECTION_RVA, COR_HEADER_BYTES)
    struct.pack_into("<8sIIIIIIHHI", headers, 0x98 + 0xE0, b".text", len(section), SECTION_RVA,
                     len(section), SECTION_RAW_OFFSET, 0, 0, 0, 0, 0x60000020)
    return bytes(headers) + section


def bundle_string(text: str) -> bytes:
    return bytes([len(text)]) + text.encode()  # every fixture string is below 128 bytes


def build_bundle(assembly: bytes) -> bytes:
    """Fake host header with the marker, a filler entry, the stored agent, the v6 manifest."""
    host_size, filler = 0x200, b"\xcc" * 0x40
    agent_offset = host_size + len(filler)
    manifest_offset = agent_offset + len(assembly)
    manifest = struct.pack("<IIi", 6, 0, 2) + bundle_string("FixtureBundle")
    manifest += struct.pack("<qqqqQ", 0, 0, 0, 0, 0)
    for path, offset, size in (("System.Fixture.dll", host_size, len(filler)),
                               ("PruvaAgent.dll", agent_offset, len(assembly))):
        manifest += struct.pack("<qqqB", offset, size, 0, 1) + bundle_string(path)  # stored
    host = bytearray(host_size)
    host[0:2] = b"MZ"
    host[0x100:0x128] = struct.pack("<q", manifest_offset) + BUNDLE_SIGNATURE
    return bytes(host) + filler + assembly + manifest


def main(argv: list) -> int:
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    assembly = build_assembly(negative="--negative" in argv[2:])
    output = assembly if "--assembly" in argv[2:] else build_bundle(assembly)
    with open(argv[1], "wb") as handle:
        handle.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
