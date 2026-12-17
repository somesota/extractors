"""Checks of the UPX unpacker core and of its command line, with harmless generated data only.

The inputs are pip's launcher stub ``t32.exe``, plain and packed by the local ``upx``. Nothing is run: UPX compresses and
decompresses. Needs ``upx`` on PATH.

    cti-team sandbox run <folder>/tests/test_core.py      (in the lab; plain `python -I -B` elsewhere)

The ``test_`` prefix keeps this file out of the MACO scanner.
"""

import io
import json
import sys
import tempfile
import unittest
import shutil
import subprocess
import site
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the module (upx_unpacker.py)

import upx_unpacker as unpacker  # noqa: E402

EXPECTED_CHILD_TAGS = ["unpacker:upx"]
EXPECTED_PARENT_TAGS = ["packer:upx"]


def find_harmless_pe() -> Path:
    """A real, harmless PE32 launcher stub that ships inside pip (pip/_vendor/distlib/t32.exe). Never run, only packed."""
    for root in site.getsitepackages():
        candidate = Path(root) / "pip" / "_vendor" / "distlib" / "t32.exe"
        if candidate.is_file():
            return candidate
    raise unittest.SkipTest("pip's distlib t32.exe not found")


def make_packed(content: bytes = b"") -> bytes:
    """Pack the harmless PE with the local upx binary (the test never executes either file)."""
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "plain.exe"
        shutil.copyfile(find_harmless_pe(), source)
        packed = Path(directory) / "packed.exe"
        subprocess.run([shutil.which("upx"), "-9", "-o", str(packed), str(source)], check=True, capture_output=True)
        return packed.read_bytes()


def make_not_packed() -> bytes:
    """A valid but unpacked PE: the tool must answer 'not packed', and no child may be produced."""
    return find_harmless_pe().read_bytes()


def reference_unpack(packed_bytes: bytes) -> bytes:
    """Independent oracle: ``upx -d`` called directly by the test (UPX does not always restore the original byte for byte)."""
    with tempfile.TemporaryDirectory() as directory:
        packed = Path(directory) / "packed.exe"
        packed.write_bytes(packed_bytes)
        subprocess.run([shutil.which("upx"), "-d", "-o", str(Path(directory) / "out.exe"), str(packed)], check=True, capture_output=True)
        return (Path(directory) / "out.exe").read_bytes()


CHILD_CONTENT = reference_unpack(make_packed())


class CoreTest(unittest.TestCase):
    def run_core(self, data: bytes, **limit_overrides):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        input_path = Path(directory.name) / "in.bin"
        input_path.write_bytes(data)
        limits = unpacker.Limits(**{**unpacker.Limits().__dict__, **limit_overrides})
        return unpacker.unpack(input_path, Path(directory.name) / "out", limits), Path(directory.name)

    def test_unpacks_and_reports_child(self):
        result, _ = self.run_core(make_packed())
        self.assertEqual(result.status, unpacker.STATUS_UNPACKED)
        self.assertEqual(result.child_tags, EXPECTED_CHILD_TAGS)
        self.assertEqual(result.parent_tags, EXPECTED_PARENT_TAGS)
        self.assertEqual(Path(result.files[0].path).read_bytes(), CHILD_CONTENT)
        self.assertEqual(result.files[0].name, result.files[0].sha256)  # named by its sha256

    def test_not_packed_gives_no_child(self):
        result, directory = self.run_core(make_not_packed())
        self.assertEqual(result.status, unpacker.STATUS_NOT_APPLICABLE)
        self.assertEqual(result.files, [])
        self.assertFalse((directory / "out").exists() and any((directory / "out").iterdir()))

    def test_non_pe_stops_at_the_magic_gate_without_running_upx(self):
        result, _ = self.run_core(b"plain text " * 20)
        self.assertEqual((result.status, result.message), (unpacker.STATUS_NOT_APPLICABLE, "magic does not match"))

    def test_damaged_packed_file_fails_cleanly(self):
        packed = bytearray(make_packed())
        packed[len(packed) // 2 : len(packed) // 2 + 64] = bytes(64)
        result, _ = self.run_core(bytes(packed))
        self.assertIn(result.status, (unpacker.STATUS_FAILED, unpacker.STATUS_NOT_APPLICABLE))
        self.assertEqual(result.files, [])

    def test_input_size_cap_refuses(self):
        result, _ = self.run_core(make_packed(), max_input_bytes=10)
        self.assertEqual(result.status, unpacker.STATUS_REFUSED)

    def test_child_equal_to_input_is_dropped(self):
        collector_input = make_packed()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        import hashlib

        collector = unpacker.ChildCollector(Path(directory.name), hashlib.sha256(collector_input).hexdigest(), unpacker.Limits())
        self.assertFalse(collector.add("same", collector_input))
        self.assertIn("identical to the input", collector.notes[0])

    def test_child_caps_and_dedup(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        limits = unpacker.Limits(max_children=2, max_child_bytes=100, max_total_bytes=150)
        collector = unpacker.ChildCollector(Path(directory.name), "0" * 64, limits)
        self.assertTrue(collector.add("a", b"a" * 90))
        self.assertFalse(collector.add("dup", b"a" * 90))  # duplicate
        self.assertFalse(collector.add("big", b"b" * 101))  # per child cap
        self.assertFalse(collector.add("total", b"c" * 90))  # total cap (90 + 90 > 150)
        self.assertFalse(collector.add("empty", b""))
        self.assertEqual(len(collector.files), 1)

    def test_clean_name_is_never_a_path(self):
        self.assertEqual(unpacker.clean_name("..\\..\\evil/../a b.exe"), "a_b.exe")


class CommandLineTest(unittest.TestCase):
    def run_cli(self, data: bytes, *extra: str):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        input_path = Path(directory.name) / "in.bin"
        input_path.write_bytes(data)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = unpacker.main([str(input_path), "--output-dir", str(Path(directory.name) / "o"), *extra])
        return code, buffer.getvalue()

    def test_exit_codes_and_json(self):
        code, output = self.run_cli(make_packed())
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["status"], "unpacked")
        code, _ = self.run_cli(make_not_packed())
        self.assertEqual(code, 11)

    def test_tool_version_comes_from_the_tool(self):
        self.assertRegex(unpacker.describe_tool(unpacker.Limits()), r"^upx \d+\.\d+")

    def test_missing_input_is_usage_error(self):
        self.assertEqual(unpacker.main(["/nonexistent/x", "--output-dir", "/tmp/x"]), unpacker.EXIT_USAGE)


if __name__ == "__main__":
    unittest.main()
