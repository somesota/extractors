"""The build data that the Go compiler leaves in the file. All of it is a claim of the file."""

import re

from .pe_file import GO_MARKER


def read_go_build(data: bytes, warnings: list) -> dict:
    build: dict = {}
    build_id = re.search(rb'Go build ID: "([\x21-\x7e]{1,200}?)"', data)
    if build_id:
        build["build_id"] = build_id[1].decode()
    header = re.search(GO_MARKER + rb".\x02", data, re.DOTALL)  # flag 2: the texts follow, at +32
    if not header or len(data) < header.start() + 64:
        warnings.append("go_build: no build data in the format of Go 1.18 and later")
        return build
    version, after_version = read_go_text(data, header.start() + 32)
    module, _ = read_go_text(data, after_version)
    build["version"] = version.decode("ascii", "replace")
    text = module[16:-16].decode("utf-8", "replace")  # 16 marker bytes on each side
    path = re.search(r"^path\t([^\t\n]+)$", text, re.MULTILINE)
    if path:
        build["module_path"] = path[1]
    build["settings"] = sorted(re.findall(r"^build\t([^\n]+)$", text, re.MULTILINE))
    return build


def read_go_text(data: bytes, offset: int) -> tuple[bytes, int]:
    """A length-prefixed text of the build data (7 bits per length byte), and the offset after it."""
    length = shift = 0
    for offset in range(offset, min(offset + 4, len(data))):
        length |= (data[offset] & 0x7F) << shift
        shift += 7
        if data[offset] < 0x80:
            break
    return data[offset + 1 : offset + 1 + length], offset + 1 + length
