#!/usr/bin/env python3
"""Offline check of the dead-drop decode and resolve_dead_drop: stub opener, no socket opens.

Usage: python -I check_resolver_offline.py VM_FIXTURE PLAIN_FIXTURE   (files from make_fixture.py)
Exit codes: 0 all checks pass, 1 a check failed, 2 usage.
"""

import copy
import io
import sys
import urllib.error
import urllib.request
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))  # python -I drops the script folder; the core sits one level up

import vidarstealer_extractor as core  # noqa: E402  (the extractor core, not sample code)

# synthetic page encoded with the seed of the known build: ENC:<hex> -> example.invalid
KNOWN_BUILD_ENC_PAGE = b'<p>profile x4tte|ENC:489be1a8ea032d86b936eda193bf2e"</p>'
KNOWN_BUILD_SEED = "Glasikprostik"
FIXTURE_PAGE = b"<html>bio mk01:c2.example.test/gate <br></html>"  # fixture marker mk01, no scheme


class StubOpener:
    """Answers like urllib's opener: returns `outcome` as the body, or raises it."""

    def __init__(self, outcome):
        self.outcome = outcome

    def open(self, request, timeout):
        assert request.full_url == "https://www.pinterest.com/synthetic_profile"
        assert request.get_header("User-agent").startswith("Mozilla/5.0")  # the sample's UA
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return io.BytesIO(self.outcome)


def resolve_with(config: dict, outcome) -> dict:
    urllib.request.build_opener = lambda *handlers: StubOpener(outcome)
    return core.VidarStealer.resolve_dead_drop(copy.deepcopy(config))


def redirect_refused(url: str) -> bool:
    request = urllib.request.Request("https://www.pinterest.com/start")
    try:
        core.GuardedRedirect().redirect_request(request, None, 302, "", {}, url)
    except urllib.error.HTTPError:
        return True
    return False


def main(argv: list) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    decode = core.VidarStealer.decode_dead_drop_page
    config = core.extract(Path(argv[1]).read_bytes())
    plain = core.extract(Path(argv[2]).read_bytes())
    resolved = resolve_with(config, FIXTURE_PAGE)
    failed = resolve_with(config, TimeoutError("handshake timed out\nsecond line"))
    no_marker = resolve_with(config, b"<html>nothing here at all</html>")
    unmarked = resolve_with(plain, AssertionError("the plaintext build must not fetch"))
    checks = {
        "ENC vector of the known build decodes": decode(KNOWN_BUILD_ENC_PAGE, "x4tte", KNOWN_BUILD_SEED)
        == "https://example.invalid",
        "a value with a scheme is kept": decode(b"0123456789 mk01 http://h.test/x<", "mk01", None)
        == "http://h.test/x",
        "a bad ENC value stays raw": decode(b"0123456789 mk01 ENC:zz11 ", "mk01", KNOWN_BUILD_SEED)
        == "https://ENC:zz11",
        "an absent marker gives None": decode(b"0123456789 nothing", "mk01", None) is None,
        "page value becomes the c2 entry": resolved["http"][-1]
        == {"uri": "https://c2.example.test/gate", "protocol": "https",
            "hostname": "c2.example.test", "path": "/gate", "usage": "c2"},
        "decoded value reported": resolved["other"]["dead_drop_resolver"]["resolved_value"]
        == "https://c2.example.test/gate",
        "failure is visible": failed["other"]["dead_drop_resolver"]["resolve_error"]
        == "TimeoutError: handshake timed out",
        "failure changes nothing else": failed["http"] == config["http"],
        "marker absent from the page is visible": "resolve_error"
        in no_marker["other"]["dead_drop_resolver"],
        "no marker in the config: no fetch, error visible": unmarked["http"] == plain["http"]
        and "resolve_error" in unmarked["other"]["dead_drop_resolver"],
        "redirect to http refused": redirect_refused("http://www.pinterest.com/x"),
        "redirect off the allowlist refused": redirect_refused("https://evil.example/x"),
        "redirect to a look-alike refused": redirect_refused("https://pinterest.com.evil.test/x"),
        "redirect within the allowlist kept": not redirect_refused("https://fr.pinterest.com/x"),
    }
    for name, passed in checks.items():
        print(f"{'ok  ' if passed else 'FAIL'} {name}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
