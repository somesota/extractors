#!/usr/bin/env python3
"""Check the dead-drop page parser and the redirect allowlist offline (no network).

Synthetic Telegram channel pages, built here, go through parse_dead_drop_page(); URLs go through
is_legit_dead_drop().
Usage: python -I check_resolver_offline.py       Exit codes: 0 all ok, 1 a failure.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the core sits one level up

from lodgerstealer_extractor import is_legit_dead_drop, parse_dead_drop_page  # noqa: E402

DESCRIPTION = '<div class="tgme_page_description" dir="auto">'
PAGES = {  # description body -> host the stealer would build https://<host>:443 from
    "  c2.example<br/>.test \n": "c2.example.test",  # tags dropped, nothing replaces them
    "　\xa0host.example.test\x1f": "host.example.test\x1f",  # Rust trim set, not str.strip
    "ho>st<i>.example.test<b": "host.example.test",  # stray '>' dropped, unclosed '<' ends it
    "a&amp;b.example.test": "a&amp;b.example.test",  # no entity decoding
}
REFUSED_PAGES = ("<br/> \n", None)  # only tags and spaces; no description at all
URLS = {
    "https://t.me/synthetic_channel": True,
    "http://t.me/synthetic_channel": False,
    "https://t.me.example.test/x": False,
    "https://example.test/t.me": False,
}


def page(body) -> bytes:
    """A channel page with the description body, or none at all when body is None."""
    description = "" if body is None else DESCRIPTION + body + "</div>"
    return ("<html><body>" + description + "</body></html>").encode("utf-8")


def main() -> int:
    failures = [body for body, host in PAGES.items() if parse_dead_drop_page(page(body)) != host]
    for body in REFUSED_PAGES:
        try:
            parse_dead_drop_page(page(body))
            failures.append(body)
        except ValueError:
            pass
    failures += [url for url, allowed in URLS.items() if is_legit_dead_drop(url) != allowed]
    print("ok" if not failures else f"FAILED: {failures!r}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
