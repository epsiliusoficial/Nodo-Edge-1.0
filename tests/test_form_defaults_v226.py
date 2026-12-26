"""A form whose default values are invalid cannot be submitted, and the browser hardly says why."""
import re
from decimal import Decimal
from html.parser import HTMLParser
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "src" / "nodo_edge" / "static"


class Numbers(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "input" and attributes.get("type") in {"number", "range"}:
            self.found.append(attributes)


@pytest.mark.parametrize("page", sorted(path.name for path in STATIC.glob("*.html")))
def test_default_numbers_are_accepted_by_their_own_field(page):
    parser = Numbers()
    parser.feed((STATIC / page).read_text(encoding="utf-8"))
    wrong = []
    for field in parser.found:
        if not field.get("value"):
            continue
        value, low = Decimal(field["value"]), Decimal(field.get("min") or 0)
        step = field.get("step") or "1"
        fits = step == "any" or (value - low) % Decimal(step) == 0
        if not fits or value < low or value > Decimal(field.get("max") or "1e30"):
            wrong.append((field.get("id"), field["value"], field.get("min"), field.get("max"), step))
    assert not wrong


def test_token_fields_built_by_scripts_accept_any_whole_number():
    for path in [STATIC / "app.js", *(STATIC / "modules").glob("*.js")]:
        assert not re.search(r'step="(?!1"|any"|0)[^"]*"', path.read_text(encoding="utf-8")), path.name
