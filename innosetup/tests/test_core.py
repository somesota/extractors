"""Checks of the Inno Setup unpacker core with synthetic inputs only (no sample, nothing run).

    cti-team sandbox run <folder>/tests/test_core.py      (in the lab; plain `python -I -B` elsewhere)

Limit: there is no harmless real installer here, so the extraction of real files is not tested. Tested: the detection on
synthetic PE files (offset table present or absent, version 1 and 2), and the handling of a payload that is not installer
data. Needs ``innoextract`` on PATH. The ``test_`` prefix keeps this file out of the MACO scanner.
"""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the module (innosetup_unpacker.py)
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fixture_inno  # noqa: E402
import innosetup_unpacker as unpacker  # noqa: E402

LEGACY_PE = fixture_inno.build_synthetic_pe(1)
NATIVE_7X_PE = fixture_inno.build_synthetic_pe(2)
PLAIN_PE = fixture_inno.build_synthetic_pe(None)


def run_core(test: unittest.TestCase, data: bytes, **limits):
    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    input_path = Path(directory.name) / "in.bin"
    input_path.write_bytes(data)
    return unpacker.unpack(input_path, Path(directory.name) / "out", unpacker.Limits(**{**unpacker.Limits().__dict__, **limits}))


class DetectionTest(unittest.TestCase):
    def test_startup_check_sees_pefile_and_innoextract(self):
        line = unpacker.describe_tool(unpacker.Limits())
        self.assertIn("innoextract", line)
        self.assertIn("pefile ", line)

    def test_non_pe_stops_at_the_magic_gate(self):
        self.assertEqual(run_core(self, b"hello " * 20000).message, "magic does not match")

    def test_too_small_and_too_large(self):
        self.assertEqual(run_core(self, b"MZ" + bytes(100)).status, unpacker.STATUS_NOT_APPLICABLE)
        self.assertEqual(run_core(self, LEGACY_PE, max_input_bytes=1000).status, unpacker.STATUS_REFUSED)

    def test_pe_without_offset_table_is_not_inno(self):
        result = run_core(self, PLAIN_PE)
        self.assertEqual((result.status, result.message), (unpacker.STATUS_NOT_APPLICABLE, "no Inno Setup offset table"))
        self.assertEqual((result.files, result.parent_tags), ([], []))

    def test_legacy_table_dispatches_to_innoextract_and_tags_without_child(self):
        result = run_core(self, LEGACY_PE)  # innoextract runs on garbage: fails, nothing extracted
        self.assertEqual(result.status, unpacker.STATUS_IDENTIFIED)
        self.assertEqual(result.parent_tags, ["innosetup", "innosetup:legacy"])
        self.assertEqual(result.files, [])

    def test_7x_table_dispatches_to_native_parser_and_tags_without_child(self):
        result = run_core(self, NATIVE_7X_PE)  # header unreadable: the parent is tagged and nothing is extracted
        self.assertEqual(result.status, unpacker.STATUS_IDENTIFIED)
        self.assertEqual(result.parent_tags, ["innosetup", "innosetup:7x"])
        self.assertEqual(result.files, [])


if __name__ == "__main__":
    unittest.main()
