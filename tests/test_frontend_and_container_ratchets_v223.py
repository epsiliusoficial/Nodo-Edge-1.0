"""Ratchets: HTML sinks may only go down, form controls stay labelled, image stays unprivileged."""
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


def test_no_new_html_sinks():
    import re

    for path in STATIC.rglob("*.js"):
        count = len(re.findall(r"innerHTML\s*\+?=(?!=)|insertAdjacentHTML\(", path.read_text(encoding="utf-8")))
        # Every insertion goes through setHtml/appendHtml, which sanitize it.
        # The only assignment, in security-rendering.js, fills the template that gets sanitized.
        assert count == (1 if path.name == "security-rendering.js" else 0), (path.name, count)


class _Labels(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth, self.targets, self.controls, self.images = 0, set(), [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "label":
            self.depth += 1
            self.targets.add(a.get("for"))
        if tag == "img" and "alt" not in a:
            self.images.append(a.get("src"))
        if tag in {"input", "select", "textarea"} and a.get("type") not in {"hidden", "submit", "button"}:
            if not (self.depth or a.get("aria-label") or a.get("aria-labelledby") or a.get("title")):
                self.controls.append(a.get("id"))

    def handle_endtag(self, tag):
        if tag == "label":
            self.depth -= 1


