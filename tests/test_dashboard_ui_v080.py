from __future__ import annotations

from nodo_edge import __version__
from pathlib import Path
import unittest
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class DashboardUI081Tests(unittest.TestCase):
    def test_first_party_nodi_plush_asset_and_blink_overlay_are_included(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        asset = STATIC / "nodi-plush-3d.webp"
        self.assertTrue(asset.is_file())
        data = asset.read_bytes()
        self.assertTrue(data.startswith(b"RIFF") and data[8:12] == b"WEBP")
        self.assertIn(f"nodi-plush-3d.webp?v={__version__}", html)
        self.assertIn("nodi-eye-blink", html)
        css = (STATIC / "dashboard-immersive.css").read_text(encoding="utf-8")
        self.assertIn("@keyframes nodiHeroBlink", css)
        self.assertIn("prefers-reduced-motion:reduce", css)

    def test_dashboard_has_no_duplicate_ids(self):
        from collections import Counter
        from html.parser import HTMLParser
        class IdCollector(HTMLParser):
            def __init__(self):
                super().__init__()
                self.ids = []
            def handle_starttag(self, tag, attrs):
                for key, value in attrs:
                    if key == "id":
                        self.ids.append(value)
        parser = IdCollector()
        parser.feed((STATIC / "index.html").read_text(encoding="utf-8"))
        duplicates = {key: count for key, count in Counter(parser.ids).items() if count > 1}
        self.assertEqual({}, duplicates)

    def test_new_dashboard_icon_references_exist_in_first_party_sprite(self):
        import re
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        icons = (STATIC / "icons.svg").read_text(encoding="utf-8")
        referenced = set(re.findall(r"icons\.svg#(icon-[a-z0-9-]+)", html))
        available = set(re.findall(r'id="(icon-[a-z0-9-]+)"', icons))
        self.assertTrue(referenced)
        self.assertFalse(referenced - available, f"Missing icon symbols: {sorted(referenced - available)}")


    def test_nodi_quick_help_is_contextual_and_does_not_call_external_models(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        js = (STATIC / "nodi-guide.js").read_text(encoding="utf-8")
        self.assertIn('id="nodiQuickQuestionForm"', html)
        self.assertIn('id="nodiContextCard"', html)
        self.assertIn("answerQuickQuestion", js)
        self.assertIn("activeContextKey", js)
        self.assertIn("Modo guía local", html)
        self.assertIn("askConnectedModel", js)
        self.assertIn("/api/nodi/assist", js)
        self.assertIn("nodiUseConnectedAi", html)

if __name__ == "__main__":
    unittest.main()
