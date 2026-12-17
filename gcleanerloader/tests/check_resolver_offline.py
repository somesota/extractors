#!/usr/bin/env python3
"""Offline check of resolve_dead_drop: the opener is replaced by a stub, no socket is opened.

Usage: python -I check_resolver_offline.py FIXTURE   (a file from make_fixture.py)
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

import gcleanerloader_extractor as core  # noqa: E402  (the extractor core, not sample code)

BODY = b"AJIKBCHKHFKAC"  # a real Drive body (fetched 2026-11-27), decodes to 109.238.86.13


class StubOpener:
    """Answers like urllib's opener: returns `outcome` as the body, or raises it."""

    def __init__(self, outcome):
        self.outcome = outcome

    def open(self, request, timeout):
        assert request.full_url.startswith("https://drive.usercontent.google.com/")
        assert request.get_header("User-agent") == ""  # the sample's empty User-Agent
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return io.BytesIO(self.outcome)


def resolve_with(config: dict, outcome) -> dict:
    urllib.request.build_opener = lambda *handlers: StubOpener(outcome)
    return core.GCleanerLoader.resolve_dead_drop(copy.deepcopy(config))


def redirect_refused(url: str) -> bool:
    request = urllib.request.Request("https://drive.google.com/start")
    try:
        core.GuardedRedirect().redirect_request(request, None, 302, "", {}, url)
    except urllib.error.HTTPError:
        return True
    return False


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    config = core.extract(Path(argv[1]).read_bytes())
    resolved = resolve_with(config, BODY)
    failed = resolve_with(config, TimeoutError("handshake timed out\nsecond line"))
    checks = {
        "body decodes to the c2 entry": resolved["http"][-1]
        == {"uri": "109.238.86.13", "hostname": "109.238.86.13", "protocol": "http", "usage": "c2"},
        "body kept as text": resolved["other"]["dead_drop_resolver"]["resolved_body"]
        == BODY.decode(),
        "failure is visible": failed["other"]["dead_drop_resolver"]["resolve_error"]
        == "TimeoutError: handshake timed out",
        "failure changes nothing else": failed["http"] == config["http"],
        "redirect to http refused": redirect_refused("http://drive.google.com/x"),
        "redirect off the allowlist refused": redirect_refused("https://evil.example/x"),
        "redirect within the allowlist kept": not redirect_refused("https://docs.google.com/x"),
    }
    for name, passed in checks.items():
        print(f"{'ok  ' if passed else 'FAIL'} {name}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
