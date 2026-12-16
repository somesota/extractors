#!/usr/bin/env python3
"""Check the GoFlateLoader extractor on generated fixtures, and on real files when some are given (read as data only).

Usage: cti-team sandbox run [--case <sha256>] <folder>/tests/check_extractor.py [FILE ...]
A FILE listed in dataset.json must give the configuration recorded there; any other FILE must give none.
Exit codes: 0 all checks passed, 1 at least one failed.
"""

import hashlib
import io
import json
import sys
import tempfile
import time
from pathlib import Path

TESTS = Path(__file__).resolve().parent
# `python -I` does not add the folder of the script. The extractor is imported as a package, as the service does
sys.path[:0] = [str(TESTS.parents[1]), str(TESTS)]

import make_digit_fixture  # noqa: E402
import make_fixture  # noqa: E402
from goflateloader.builds import detect  # noqa: E402
from goflateloader.builds import v0  # noqa: E402
from goflateloader.goflateloader_extractor import MAX_INPUT_BYTES  # noqa: E402
from goflateloader.goflateloader_extractor import extract  # noqa: E402
from goflateloader.goflateloader_extractor import extract_with_payload  # noqa: E402
from goflateloader.goflateloader_extractor import write_payload  # noqa: E402
from goflateloader import goflateloader_maco_extractor as maco_wrapper  # noqa: E402
from goflateloader.shared.certificate import whole_bytes_hex  # noqa: E402
from goflateloader.shared.digits import CONSTANTS  # noqa: E402
from goflateloader.shared.junk_and_decoy import SKETCH_SIZE  # noqa: E402
from goflateloader.shared.junk_and_decoy import describe_strings  # noqa: E402
from goflateloader.shared.loader_code import HIDDEN_NAMES  # noqa: E402
from goflateloader.shared.payload import DecodedPayload  # noqa: E402
from goflateloader.shared.payload import count_trailing_letters  # noqa: E402
from goflateloader.shared import payload_copy  # noqa: E402
from goflateloader.shared.payload_copy import PayloadCopy  # noqa: E402
from goflateloader.shared.payload_copy import disassemble_function  # noqa: E402
from goflateloader.shared.pe_file import GO_MARKER  # noqa: E402
from goflateloader.shared.pe_file import PeFile  # noqa: E402
from goflateloader.unknown import decoder_reader  # noqa: E402
from goflateloader.unknown.decoder_reader import read_decoder  # noqa: E402
from goflateloader.unknown.decoder_reader import read_step  # noqa: E402
from goflateloader.unknown.fallback import DECODER_NOT_READ  # noqa: E402
from goflateloader.unknown.loop import Loop  # noqa: E402
from goflateloader.unknown.loop import find_loops  # noqa: E402


def check_known_variants(fixtures: dict) -> None:
    """Each variant is named, and the payload equals the one that was encoded by separate code."""
    variants = {"v0": v0.NAME, "v1": "V1", "v2a": "V2a", "v2b": "V2b", "v2c": "V2c", "v2d": "V2d"}
    expected = hashlib.sha256(make_fixture.build_payload(0x8664)).hexdigest()
    for name, variant in variants.items():
        config = extract(fixtures[name])
        other = config["other"]
        assert config["version"] == variant, config["version"]
        assert config["encryption"][0].get("key") == (None if variant == "V2d" else f"{make_fixture.KEY:x}")
        assert other["payload"]["sha256"] == expected
        assert other["payload"]["padding_matches_key"]
        assert other["junk"]["strings"] == make_fixture.JUNK
        assert other["decoy"]["strings"] == make_fixture.DECOY
        assert other["certificate"]["issuer_is_subject"]
        assert not other["certificate"]["own_signature_verifies"]
        assert other["certificate"]["serial"] == "0abcde"
        assert other["go_build"]["module_path"] == "fixturemodule"
        assert "warnings" not in config


def check_payload_without_function_table(fixtures: dict) -> None:
    """The payload does not depend on the function table; the variant does, and says why it is unknown."""
    config = extract(fixtures["x86_bare"])
    assert config["other"]["payload"]["architecture"] == "x86"
    assert config["other"]["certificate"] == {"signed": False}
    assert config["version"] == "unknown"
    assert any("no function table" in warning["message"] for warning in config["warnings"])


def check_v0_number(fixtures: dict) -> None:
    """The key itself is on the stack. The letters do not come from it: this is said, and the build keeps its name."""
    config = extract(fixtures["v0_number"])
    payload = make_fixture.build_payload_with_fixed_letters()
    assert config["version"] == v0.NAME, config
    assert config["encryption"][0]["key"] == f"{make_fixture.KEY:x}"
    assert config["other"]["payload"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert config["other"]["payload"]["trailing_letters"] == config["other"]["cut_bytes"] == 512
    assert not config["other"]["payload"]["padding_matches_key"]
    assert config["other"]["padding_rule"] == "fixed number of letters (512), not key // 10"
    assert "padding_rule" not in extract(fixtures["v0"])["other"]


def check_v0_without_names(fixtures: dict) -> None:
    """The same result as with names, and a warning. Package main is found by its compilation unit."""
    config = extract(fixtures["v0_no_names"])
    expected = extract(fixtures["v0"])
    assert b"main." not in fixtures["v0_no_names"]
    assert [warning["message"].split(":")[0] for warning in config.pop("warnings")] == ["decoy"]
    for section in (config, expected):
        section["other"]["payload"].pop("file_offset")
    assert config == expected, config


def check_v0_key_before_call(fixtures: dict) -> None:
    """Factory-v3 form: the key loaded last before the call is read, the words are counted, the build keeps its name."""
    config = extract(fixtures["v0_key_before_call"])
    payload = make_fixture.build_payload_with_words()
    other = config["other"]
    assert config["version"] == v0.NAME, config
    assert config["encryption"][0]["key"] == f"{make_fixture.KEY:x}"
    assert other["payload"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert other["payload"]["trailing_words"] == len(make_fixture.WORDS)
    assert other["payload"]["trailing_letters"] == 0
    assert "padding_matches_key" not in other["payload"]
    assert other["key_loaded_before_call"] is True
    assert other["padding_rule"].startswith("no letter rule")
    assert "key_loaded_before_call" not in extract(fixtures["v0"])["other"]
    assert "trailing_words" not in extract(fixtures["v0"])["other"]["payload"]


def check_key_before_call_needs_the_divisions(fixtures: dict) -> None:
    """The same call to a function that does not divide by 53 and 97 is not taken for the V0 decoder."""
    config = extract(fixtures["v0_key_before_call_without_divisions"])
    assert config is None or (config["version"] != v0.NAME and "key_loaded_before_call" not in config["other"]), config


def check_length_decoys(fixtures: dict) -> None:
    """A wrong length after the copy, as an address or as a number, does not hide the payload."""
    expected = extract(fixtures["v1"])["other"]["payload"]
    for name in ("v1_rip_length", "v1_number_length"):
        payload = extract(fixtures[name])["other"]["payload"]
        assert (payload["sha256"], payload["length"]) == (expected["sha256"], expected["length"]), name


def check_payload_limit(_: dict) -> None:
    """A copy can be as long as the bytes read: 0x2893160 bytes are copied in one known build."""
    assert payload_copy.MAX_PAYLOAD_BYTES == MAX_INPUT_BYTES > 0x2893160


def check_ninth_field(fixtures: dict) -> None:
    """The mapping code is known by either size of its header record."""
    assert extract(fixtures["nine_fields"])["version"] == DECODER_NOT_READ


def check_v0_x86(fixtures: dict) -> None:
    """The key itself is in the code, and the decoder cuts the end. All decoded bytes are described."""
    config = extract(fixtures["v0_x86"])
    payload = make_fixture.build_payload(0x14C)
    assert config["version"] == v0.NAME, config
    assert config["encryption"][0]["key"] == f"{make_fixture.KEY:x}"
    assert config["other"]["cut_bytes"] == 512
    assert config["other"]["markers"]["extra_steps"] == HIDDEN_NAMES  # no name of a Windows function is in this file
    assert config["other"]["payload"]["length"] == len(payload)
    assert config["other"]["payload"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert config["other"]["payload"]["trailing_letters"] == make_fixture.KEY // 10


def check_x86_not_read(fixtures: dict) -> None:
    """The result for a new x86 decoder says where its data is. Without the mapping code: none."""
    config = extract(fixtures["x86_not_read"])
    decoder = config["other"]["decoder"]
    encoded = make_fixture.encode_payload(make_fixture.build_payload(0x14C), make_fixture.KEY)
    assert config["version"] == DECODER_NOT_READ
    assert (decoder["found_by"], decoder["function"]) == ("large copy", "main.main")
    assert fixtures["x86_not_read"][decoder["file_offset"] :][: decoder["length"]] == encoded
    assert "payload: decoder not read, the loops of x86 code are not read" in [w["message"] for w in config["warnings"]]
    assert extract(fixtures["x86_without_habits"]) is None


def check_digits(fixtures: dict) -> None:
    """V2f and V2g, in their forms: build, key, payload, and what is said of the digits."""
    orders = {name: "one after the other" for name in ("v2f", "v2g", "v2g_x86")}
    orders["v2f_three_strings"] = "hundreds, tens, units"
    for name, order in orders.items():
        config = extract(fixtures[name])
        expected = make_fixture.build_payload(0x14C if name == "v2g_x86" else 0x8664)
        payload = config["other"]["payload"]
        assert config["version"] == {"v2f": "V2f", "v2g": "V2g"}[name[:3]], config
        assert config["encryption"][0]["key"] == f"{make_fixture.KEY:x}"
        assert config["encryption"][0]["constants"] == [str(number) for number in CONSTANTS]
        assert payload["sha256"] == hashlib.sha256(expected).hexdigest()
        assert payload["length"] == 3 * len(expected)
        assert payload["padding_matches_key"]
        assert config["other"]["digits"]["order"] == order
    assert extract(fixtures["v2f"])["other"]["markers"]["extra_steps"] == HIDDEN_NAMES
    assert extract(fixtures["v2g"])["other"]["markers"]["extra_steps"] == "all"


def check_letters_that_do_not_fit(fixtures: dict) -> None:
    """The payload is still given, without the name of a build, and a warning says why."""
    for name in ("v2f_other_letters", "v2g_other_letters"):
        config = extract(fixtures[name])
        assert config["version"] == "unknown"
        assert config["other"]["payload"]["trailing_letters"] == 3
        assert not config["other"]["payload"]["padding_matches_key"]
        assert any("low confidence" in warning["message"] for warning in config["warnings"])


def check_serial_keeps_whole_bytes(fixtures: dict) -> None:
    """A leading zero digit stays, and a serial of any length is not padded to another one."""
    for length_bytes in (1, 8, 15, 16, 20):
        for first_byte in ("07", "7a"):
            stored = first_byte + "5c" * (length_bytes - 1)
            assert whole_bytes_hex(int(stored, 16)) == stored


def check_changed_constants(fixtures: dict) -> None:
    """Other divisors: nothing is decoded with the known ones, and the encoded data is still located."""
    config = extract(fixtures["changed_constants"])
    decoder = config["other"]["decoder"]
    encoded = make_fixture.Recipe("V2b", constants=(59, 101)).encode()
    assert config["version"] == DECODER_NOT_READ
    assert decoder["address"] == f"{make_fixture.function_address('main.decode'):x}"
    assert fixtures["changed_constants"][decoder["file_offset"] :][: decoder["length"]] == encoded


def check_key_read_from_the_code(fixtures: dict) -> None:
    """A zero byte of the key removes its instruction from the decoder: the key and the payload are still right."""
    config = extract(fixtures["v2c_zero_byte"])
    payload = make_fixture.build_payload(0x8664, make_fixture.ZERO_BYTE_KEY)
    assert config["version"] == "V2c"
    assert config["encryption"][0]["key"] == f"{make_fixture.ZERO_BYTE_KEY:x}"
    assert config["other"]["payload"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert config["other"]["payload"]["padding_matches_key"]


def check_key_range(fixtures: dict) -> None:
    """V2d gives the two key bytes of the code and the ten values of the padding, never one exact key."""
    key_range = extract(fixtures["v2d"])["other"]["key_range"]
    assert key_range["high_and_middle_bytes"] == "0123"
    assert key_range["rotation"] == make_fixture.v2d_rotation(make_fixture.KEY)
    lowest, highest = int(key_range["lowest"], 16), int(key_range["highest"], 16)
    assert lowest <= make_fixture.KEY <= highest == lowest + 9


def check_record_before_padding(fixtures: dict) -> None:
    """The last bytes of the record are not counted with the random letters, so the key range stays right."""
    config, expected = extract(fixtures["v2d_record"]), extract(fixtures["v2d"])
    assert config["version"] == "V2d"
    assert config["other"]["key_range"] == expected["other"]["key_range"]
    assert config["other"]["payload"]["trailing_letters"] == make_fixture.KEY // 10
    assert config["other"]["payload"]["padding_matches_key"]
    assert count_trailing_letters(b"\x01\x02\x03\x04\x20ab") == 2  # too short for the record
    assert count_trailing_letters(b"a" * 50) == 50


def check_v2e(fixtures: dict) -> None:
    """The returned buffer is the PE without its padding, and the key is the one behind both seeds and the cut."""
    config = extract(fixtures["v2e"])
    recipe = make_fixture.Recipe("V2e")
    assert config["version"] == "V2e"
    assert config["encryption"][0]["key"] == f"{make_fixture.KEY:x}"
    assert config["other"]["payload"]["sha256"] == hashlib.sha256(make_fixture.build_plain_pe()).hexdigest()
    assert config["other"]["payload"]["padding_matches_key"] == "not applicable"
    seeds = {"stream": f"{recipe.stream_seed:08x}", "shuffle": f"{recipe.shuffle_seed:08x}", "cut": 6}
    assert config["other"]["seeds"] == seeds
    assert config["other"]["junk"]["strings"] == make_fixture.JUNK
    assert "warnings" not in config


def check_new_decoders(fixtures: dict) -> None:
    """A known sequence with other numbers is a new decoder: it is read from its loops, and its numbers are listed."""
    plain_pe = make_fixture.build_plain_pe()
    expected = {
        "v2c_multipliers": ("add 241 221", make_fixture.build_payload(0x8664)),
        "v2e_generators": ("generator sub 214013 2531011 16 seed", plain_pe),
        "v2e_unrelated_seeds": ("generator sub 1103515245 12345 24 seed 12345678", plain_pe),
    }
    for name, (step, payload) in expected.items():
        config = extract(fixtures[name])
        assert config["version"] == "unknown"
        assert "key" not in config["encryption"][0]
        assert any(text.startswith(step) for text in config["other"]["steps"]), config["other"]["steps"]
        assert config["other"]["payload"]["sha256"] == hashlib.sha256(payload).hexdigest()


def check_fallback_reads_known_builds(fixtures: dict) -> None:
    """Without the known builds, the loops of V2c, V2d and V2e give the same payload."""
    expected = {name: extract(fixtures[name])["other"]["payload"]["sha256"] for name in ("v2c", "v2d", "v2e")}
    algorithms = {"v2c": "five byte passes", "v2d": "six byte passes", "v2e": "several kinds of steps"}
    decoders, detect.DECODERS = detect.DECODERS, ()
    try:
        for name, sha256 in expected.items():
            config = extract(fixtures[name])
            assert config["version"] == "unknown"
            assert config["other"]["payload"]["sha256"] == sha256
            assert config["encryption"][0]["algorithm"] == algorithms[name]
    finally:
        detect.DECODERS = decoders


def check_unreadable_step(fixtures: dict) -> None:
    """The result names the function behind the parser, the encoded data, and the loop that cannot be read."""
    config = extract(fixtures["v2e_unreadable"])
    decoder = config["other"]["decoder"]
    file = PeFile(fixtures["v2e_unreadable"])
    encoded = make_fixture.Recipe("V2e", stream_seed=0x12345678).encode()
    assert config["version"] == DECODER_NOT_READ
    assert decoder["found_by"] == "argument of the PE parser"
    assert decoder["address"] == f"{make_fixture.function_address('main.decode'):x}"
    assert file.data[decoder["file_offset"] :][: decoder["length"]] == encoded
    assert decoder["unread_step"]["reason"].startswith("a generator of another kind")
    assert file.read(int(decoder["unread_step"]["address"], 16), 3) == bytes.fromhex("0fafd2")
    assert decoder["steps_read"][0] == "index table"


def check_bytes_taken_to_the_next_turn(fixtures: dict) -> None:
    """A loop that combines each byte with the result before it is of no known kind: the result says where to look."""
    config = extract(fixtures["chained"])
    decoder = config["other"]["decoder"]
    assert config["version"] == DECODER_NOT_READ
    assert decoder["address"] == f"{make_fixture.function_address('main.decode'):x}"
    assert decoder["unread_step"]["reason"] == "rdx takes the bytes of one turn to the next"


def check_markers_of_no_build(fixtures: dict) -> None:
    """A known decoder with markers that belong to no build: the version is unknown, and a warning says why."""
    markers = extract(fixtures["v2c"])["other"]["markers"]
    warnings: list = []
    payload = DecodedPayload(b"", {}, "five byte passes", [])
    assert detect.name_build(("V2c",), markers, payload, warnings) == "V2c" and not warnings
    assert detect.name_build(("V2c",), {**markers, "endless_wait": True}, payload, warnings) == "unknown"
    assert warnings == ["variant: the decoder of V2c, with markers that no known build has together"]


def check_worked_example(fixtures: dict) -> None:
    """The example at the top of decoder_reader.py is true, number by number."""
    text = decoder_reader.__doc__.partition("in rax.\n\n")[2].partition("\n\n")[0]
    rows = [line.split(None, 2) for line in text.splitlines()]
    instructions = [(int(address, 16), 0, mnemonic, operands) for address, mnemonic, operands in rows]
    [(first, last, entry)] = find_loops(instructions)
    assert (first, last, instructions[first + entry][0]) == (2, 9, 0x1018)
    loop = Loop(5000, 0, instructions[:first], instructions[first : last + 1], entry)
    assert loop.counters == {"rcx": (0, 1)} and list(loop.pointers) == ["rax"]
    assert loop.count_turns() == 5000
    [(place, value)] = loop.turn(3).stores
    assert place.offset == 3 and value.cases[:3] == [100, 101, 102]
    assert read_step(loop, 5000).describe() == ("add", 29, 13)


def check_other_building_blocks(fixtures: dict) -> None:
    """Steps that no known build has, read on their own: other streams, a 64-bit generator, a gather, a chained XOR."""
    file, data = PeFile(fixtures["v2d"]), bytes(5000)
    for name, (setup, body) in make_fixture.OTHER_LOOPS.items():
        code = make_fixture.Code("main.decode")
        code.raw(setup)
        make_fixture.add_loop(code, body, len(data))
        code.raw("c3")
        instructions = disassemble_function(code.content, code.start, word=8)
        reading = read_decoder(file, PayloadCopy(code.start, 0, data, 0, len(data), instructions, "", file), 10)
        read = reading.describe_steps()
        assert (read or [reading.unread["reason"]]) == [name], (read, reading.unread)


def check_copy_forms(fixtures: dict) -> None:
    """The copy without a head, with its destination loaded late, and to the stack, give the same result."""
    expected = extract(fixtures["v2d"])
    for name in ("v2d_whole_copy", "v2d_late_destination", "v2d_from_stack"):
        assert extract(fixtures[name]) == expected, name


def check_second_pe(fixtures: dict) -> None:
    """A PE that is copied as it is never stands for the payload: it has its own field."""
    config = extract(fixtures["v2d_second_pe"])
    content = make_fixture.Data(b"").second_pe
    assert config["other"]["payload"] == extract(fixtures["v2d"])["other"]["payload"]
    [plain] = config["other"]["plain_pe_files"]
    assert plain["length"] == len(content)
    assert plain["sha256"] == hashlib.sha256(content).hexdigest()


def check_new_passes(fixtures: dict) -> None:
    """Passes in an unknown sequence are followed and listed. The payload is right, the variant is not known."""
    config = extract(fixtures["new_passes"])
    assert config["version"] == "unknown"
    assert config["other"]["steps"] == ["xor 3 90", "reverse"]
    assert "key" not in config["encryption"][0]
    assert config["other"]["payload"]["sha256"] == hashlib.sha256(make_fixture.build_payload(0x8664)).hexdigest()


def check_decoder_not_read(fixtures: dict) -> None:
    """The mapping code alone names the family, and the result cannot be taken for an extraction."""
    config = extract(fixtures["decoder_not_read"])
    assert config["version"] == DECODER_NOT_READ
    assert "encryption" not in config
    assert "payload" not in config["other"]
    assert "no payload" in config["other"]["status"]
    assert config["other"]["decoder"]["function"] == "main.decode"
    assert config["other"]["junk"]["strings"] == make_fixture.JUNK
    assert config["other"]["go_build"]["module_path"] == "fixturemodule"


def check_payload_is_given(fixtures: dict) -> None:
    """The payload comes with the config, is the one that the config names, and is written under its SHA-256."""
    for name in ("v0", "v1", "v2c", "v2e", "v2g", "x86_bare", "new_passes"):
        config, payload = extract_with_payload(fixtures[name])
        assert config == extract(fixtures[name]), name
        assert hashlib.sha256(payload).hexdigest() == config["other"]["payload"]["sha256"], name
    assert extract_with_payload(fixtures["decoder_not_read"])[1] is None
    assert extract_with_payload(fixtures["plain_pe"]) == (None, None)
    config, payload = extract_with_payload(fixtures["v1"])
    with tempfile.TemporaryDirectory(dir=TESTS) as directory:
        write_payload(payload, Path(directory) / "new")
        write_payload(None, Path(directory) / "none")
        [written] = (Path(directory) / "new").iterdir()
        assert written.name == config["other"]["payload"]["sha256"] and written.read_bytes() == payload
        assert not written.stat().st_mode & 0o111
        assert not (Path(directory) / "none").exists()


# The tags each build gives its loader, written out as they are in MWDB: the table of the wrapper must give these
EXPECTED_LOADER_TAGS = {
    "V0":  ["version:v0", "loading:l1", "recipe:r0"],
    "V1":  ["version:v1", "loading:l1", "recipe:r1"],
    "V2a": ["version:v2a", "loading:l2", "recipe:r1"],
    "V2b": ["version:v2b", "loading:l2", "recipe:r1"],
    "V2c": ["version:v2c", "loading:l2", "recipe:r3"],
    "V2d": ["version:v2d", "loading:l2", "recipe:r4"],
    "V2e": ["version:v2e", "loading:l2", "recipe:r5"],
    "V2f": ["version:v2f", "loading:l2", "recipe:r2"],
    "V2g": ["version:v2g", "loading:l3", "recipe:r2"],
}  # fmt: skip


def check_variant_tags_cover_every_build(_: dict) -> None:
    """Every build that the extractor can name has its tags, and no row names a build that does not exist."""
    builds = {build for reader in (*detect.DECODERS, *detect.DIGIT_READERS) for build in reader.BUILDS}
    assert set(maco_wrapper.VARIANT_TAGS) == builds, set(maco_wrapper.VARIANT_TAGS) ^ builds
    assert set(EXPECTED_LOADER_TAGS) == builds


def check_loader_tags(_: dict) -> None:
    """Each build gives the family, its version, loading and recipe tags, and `packer:` only with a payload."""
    for version, expected in EXPECTED_LOADER_TAGS.items():
        assert maco_wrapper.loader_tags(version, False) == ["family:goflateloader", *expected], version
        assert maco_wrapper.loader_tags(version, True) == ["packer:goflateloader", "family:goflateloader", *expected]
    for version in ("unknown", DECODER_NOT_READ, "V9"):  # the family only: no version tag is made up
        assert maco_wrapper.loader_tags(version, True) == ["packer:goflateloader", "family:goflateloader"], version
        assert maco_wrapper.loader_tags(version, False) == ["family:goflateloader"], version
    tags = [tag for expected in EXPECTED_LOADER_TAGS.values() for tag in expected]
    assert all(tag.isascii() and tag == tag.lower() and " " not in tag for tag in tags)  # MWDB lowercases tags


def check_family_tag_is_one_switch(_: dict) -> None:
    """Without "family" in LOADER_TAG_KINDS, the family tag goes and the other tags stay as they are."""
    kinds = maco_wrapper.LOADER_TAG_KINDS
    assert "family" in kinds  # on by the user's decision of 2026-12-16
    maco_wrapper.LOADER_TAG_KINDS = tuple(kind for kind in kinds if kind != "family")
    try:
        assert maco_wrapper.loader_tags("V2e", True) == ["packer:goflateloader", *EXPECTED_LOADER_TAGS["V2e"]]
        assert maco_wrapper.loader_tags(DECODER_NOT_READ, False) == []
    finally:
        maco_wrapper.LOADER_TAG_KINDS = kinds


def check_maco_model_tags(fixtures: dict) -> None:
    """The MACO model carries the tags: with a payload, for a decoder of no known build, and without a payload."""
    extractor = maco_wrapper.GoFlateLoader()
    model = extractor.run(io.BytesIO(fixtures["v2e"]), [])
    expected = ["packer:goflateloader", "family:goflateloader", *EXPECTED_LOADER_TAGS["V2e"]]
    assert model.other["parent_tags"] == expected, model.other["parent_tags"]
    assert model.other["child_tags"] == ["unpacker:goflateloader"] and len(model.binaries) == 1
    model = extractor.run(io.BytesIO(fixtures["new_passes"]), [])
    assert model.version == "unknown"
    assert model.other["parent_tags"] == ["packer:goflateloader", "family:goflateloader"]
    model = extractor.run(io.BytesIO(fixtures["decoder_not_read"]), [])
    assert model.version == DECODER_NOT_READ and not model.binaries
    assert model.other["parent_tags"] == ["family:goflateloader"] and "child_tags" not in model.other
    assert extractor.run(io.BytesIO(fixtures["plain_pe"]), []) is None


def check_v2c_needs_a_valid_payload(fixtures: dict) -> None:
    """The copy and the loops together are not enough when the result is not a PE file."""
    broken = fixtures["v2c"].replace(bytes.fromhex("488d34b1"), bytes.fromhex("488d34f1"))  # 4 to 8
    assert broken != fixtures["v2c"]
    assert extract(broken) is None


def check_sketch_survives_one_change(fixtures: dict) -> None:
    """One string changed in a set of 60 alters the exact hash, and one entry of the sketch at most."""
    strings = set(make_fixture.FILLER)
    reference = describe_strings(strings)
    for text in strings:
        changed = describe_strings(strings - {text} | {text + " longer"})
        assert changed["set_sha256"] != reference["set_sha256"]
        assert len(set(changed["sketch"]) & set(reference["sketch"])) >= SKETCH_SIZE - 1


def check_negatives(fixtures: dict) -> None:
    for name in ("plain_pe", "go_without_decoder", "go_without_names", "v2c_copy_only", "two_habits"):
        assert extract(fixtures[name]) is None, name
    for name in ("loops_without_pe", "shuffle_without_pe", "truncated", "v2f_without_pe", "v2g_without_pe"):
        assert extract(fixtures[name]) is None, name
    for data in (b"", b"MZ", b"MZ" + GO_MARKER, bytes(4096)):
        assert extract(data) is None


def check_damaged_files(fixtures: dict) -> None:
    """Any cut or overwritten file gives a result or None, never an exception."""
    # following loops is slow: larger steps for the decoders that need it
    steps = {"v2b": (97, 61), "x86_bare": (97, 61), "decoder_not_read": (97, 61), "v2c": (997, 499), "v2d": (997, 499)}
    steps["v2e"] = (997, 499)  # the slowest, one generator after the other
    steps["chained"] = (997, 499)
    steps |= {"v0": (97, 61), "v0_x86": (97, 61), "x86_not_read": (97, 61)}
    steps |= {"v0_number": (97, 61), "v0_no_names": (97, 61), "v0_key_before_call": (97, 61)}
    steps |= {"v2f": (997, 499), "v2f_three_strings": (997, 499), "v2g": (997, 499), "v2g_x86": (997, 499)}
    for name, (cut_step, overwrite_step) in steps.items():
        data = fixtures[name]
        for end in range(0, len(data), cut_step):
            extract(data[:end])
        for start in range(0, len(data) - 8, overwrite_step):
            extract(data[:start] + b"\xff" * 8 + data[start + 8 :])


def check_real_file(path: Path, dataset: dict) -> None:
    with path.open("rb") as stream:  # a V0 file can be larger than 900 MB
        sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        data = stream.read(MAX_INPUT_BYTES + 1)
    started = time.monotonic()
    config = extract(data)
    seconds = time.monotonic() - started
    assert config == dataset.get(sha256), f"{sha256} differs from dataset.json"
    print(f"      {sha256} {config['version'] if config else 'none':8} {seconds:.1f} s")


def run_check(check, *arguments) -> bool:
    try:
        check(*arguments)
    except AssertionError as error:
        print(f"FAIL  {check.__name__}: {error}")
        return False
    print(f"ok    {check.__name__}")
    return True


def main(paths: list) -> int:
    fixtures = {**make_fixture.build_all(), **make_digit_fixture.build_digit_fixtures()}
    dataset = json.loads((TESTS / "dataset.json").read_text())
    fixture_checks = [
        check_known_variants,
        check_payload_without_function_table,
        check_v0_number,
        check_v0_without_names,
        check_v0_key_before_call,
        check_key_before_call_needs_the_divisions,
        check_ninth_field,
        check_length_decoys,
        check_payload_limit,
        check_v0_x86,
        check_x86_not_read,
        check_digits,
        check_letters_that_do_not_fit,
        check_serial_keeps_whole_bytes,
        check_changed_constants,
        check_key_read_from_the_code,
        check_key_range,
        check_record_before_padding,
        check_v2e,
        check_new_decoders,
        check_fallback_reads_known_builds,
        check_unreadable_step,
        check_bytes_taken_to_the_next_turn,
        check_markers_of_no_build,
        check_worked_example,
        check_other_building_blocks,
        check_copy_forms,
        check_second_pe,
        check_new_passes,
        check_decoder_not_read,
        check_payload_is_given,
        check_variant_tags_cover_every_build,
        check_loader_tags,
        check_family_tag_is_one_switch,
        check_maco_model_tags,
        check_v2c_needs_a_valid_payload,
        check_sketch_survives_one_change,
        check_negatives,
        check_damaged_files,
    ]
    results = [run_check(check, fixtures) for check in fixture_checks]
    results += [run_check(check_real_file, Path(path), dataset) for path in paths]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
