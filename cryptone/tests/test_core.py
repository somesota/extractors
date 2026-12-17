"""Stdlib tests of the CryptOne core on SYNTHETIC fixtures (no sample, nothing executed).

    cti-team sandbox run <folder>/tests/test_core.py      (in the lab; plain `python -I -B` elsewhere; needs pefile)

The ``test_`` prefix keeps this file out of the MACO scanner.
"""

import hashlib
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import cryptone_unpacker as core  # noqa: E402
import make_fixture  # noqa: E402

CHILD_SHA256 = hashlib.sha256(make_fixture.build_child_pe()).hexdigest()


def run_on(data: bytes, limits: "core.Limits" = None) -> "core.UnpackResult":
    with tempfile.TemporaryDirectory() as directory:
        input_path = Path(directory) / "in.bin"
        input_path.write_bytes(data)
        result = core.unpack(input_path, Path(directory) / "out", limits)
        written = list((Path(directory) / "out").glob("*")) if (Path(directory) / "out").exists() else []
        assert len(written) == len(result.files), (written, result.files)
        return result


def test_positive_unpacks_the_child_pe_whatever_the_resource_names() -> None:
    result = run_on(make_fixture.build_positive())
    assert result.status == "unpacked", result.message
    assert [child.sha256 for child in result.files] == [CHILD_SHA256]
    assert result.files[0].name == "cryptone-payload.exe"
    assert result.parent_tags == ["packer:cryptone"] and result.child_tags == ["unpacker:cryptone"]
    assert "data_block_size=0x50 junk_block_size=0xD add_xorkey=0x1A2B3C" in result.notes[0]
    assert "known_plaintext_case=0" in result.notes[2]
    assert not any("FIXTURE" in note for note in result.notes)  # resource names are sample data: never in the notes


def test_unknown_plaintext_and_no_resource_are_not_applicable() -> None:
    for data in (make_fixture.build_not_packed(), make_fixture.build_no_resource()):
        result = run_on(data)
        assert result.status == "not_applicable" and not result.files and not result.notes, result


def test_damaged_payload_is_not_applicable() -> None:
    # Recovery is confirmed only by a valid embedded PE, so a broken PE leaves no parameters at all (README).
    assert run_on(make_fixture.build_damaged()).status == "not_applicable"


def test_standalone_blob_is_recovered_without_a_pe() -> None:
    stage2 = make_fixture.build_stage2(make_fixture.build_child_pe(), core.KNOWN_PLAINTEXTS[0])
    result = run_on(make_fixture.interleave(make_fixture.cipher_stage2(stage2)))
    assert result.status == "unpacked" and result.files[0].sha256 == CHILD_SHA256
    assert "location=standalone" in result.notes[0]


def test_recovered_but_not_carved_is_failed() -> None:
    original = core.cryptone_unpack

    def without_payload(sample_path, params=None):
        result = original(sample_path, params)
        result.payload = None
        return result

    core.cryptone_unpack = without_payload
    try:
        assert run_on(make_fixture.build_positive()).status == "failed"
    finally:
        core.cryptone_unpack = original


def test_missing_pefile_is_failed() -> None:
    original, core.pefile = core.pefile, None
    try:
        assert run_on(make_fixture.build_positive()).status == "failed"
    finally:
        core.pefile = original


def test_child_over_the_cap_is_identified_with_a_refusal_note() -> None:
    result = run_on(make_fixture.build_positive(), core.Limits(max_child_bytes=512))
    assert result.status == "identified" and not result.files
    assert any("larger than the child cap" in note for note in result.notes)


def test_decrypt_inverts_the_fixture_cipher() -> None:
    plain = make_fixture.build_stage2(make_fixture.build_child_pe(), core.KNOWN_PLAINTEXTS[0])
    params = core.CryptoneParams(make_fixture.DATA_BLOCK_SIZE, make_fixture.JUNK_BLOCK_SIZE, make_fixture.ADD_XORKEY)
    assert core.decrypt_stage2(make_fixture.interleave(make_fixture.cipher_stage2(plain)), params) == plain


if __name__ == "__main__":
    for name, function in list(globals().items()):
        if name.startswith("test_"):
            function()
            print("ok", name)
