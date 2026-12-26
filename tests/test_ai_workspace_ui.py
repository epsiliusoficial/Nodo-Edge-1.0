from __future__ import annotations

import re
import unittest
from pathlib import Path
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class AIWorkspaceUITests(unittest.TestCase):
    def test_workspace_assets_are_shipped_and_linked(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="assistantWorkspace"', html)
        # Platform styles are intentionally shipped in the ordered workspace CSS bundle.
        self.assertIn('/static/workspace-v216.bundle.css', html)
        self.assertIn('/static/icons.svg', html)
        self.assertTrue((STATIC / "platform.css").is_file())
        bundle = (STATIC / "workspace-v216.bundle.css").read_text(encoding="utf-8")
        self.assertIn('/* ===== platform.css ===== */', bundle)
        self.assertTrue((STATIC / "icons.svg").is_file())

    def test_navigation_search_and_custom_svg_icons_exist(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        js = app_script(STATIC)
        icons = (STATIC / "icons.svg").read_text(encoding="utf-8")
        self.assertIn('id="navSearch"', html)
        self.assertIn("metaKey", js)
        self.assertIn('id="icon-nodo"', icons)
        self.assertIn('id="icon-workflow"', icons)
        nav_links = re.findall(r'<a class="nav-item".*?</a>', html, re.S)
        self.assertTrue(nav_links)
        self.assertTrue(all('/static/icons.svg#icon-' in link for link in nav_links))
        self.assertFalse(any(ord(char) > 0x1F000 or 0x2600 <= ord(char) <= 0x27BF for char in html))
        self.assertNotIn('@import url(', (STATIC / "styles.css").read_text(encoding="utf-8"))

    def test_dashboard_visual_symbols_use_first_party_svg_assets(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        icons = (STATIC / "icons.svg").read_text(encoding="utf-8")
        self.assertIn('id="icon-grid"', icons)
        self.assertIn('/static/icons.svg#icon-activity', html)
        self.assertIn('/static/icons.svg#icon-shield', html)
        for marker in ('class="mcp-symbol">', 'class="safety-icon">', 'class="metric-icon">'):
            self.assertIn(marker, html)
        self.assertNotRegex(html, r'class="(?:mcp-symbol|safety-icon|metric-icon|node node-[a-d])">[^<]+</')
        self.assertNotRegex(html, r'<div class="advanced-title"><span>[^0-9<]')
        self.assertNotIn('＋', html)
        for legacy_glyph in ('◉', '⌘', '▦', '⌁', '⬡', '◫', '▧', '◎', '▶', '⇄', '▣', '↻', '◈', '↺', '▤'):
            self.assertNotIn(legacy_glyph, html)

    def test_workspace_no_provider_secret_is_embedded(self):
        js = app_script(STATIC)
        self.assertNotIn("OPENAI_API_KEY", js)
        self.assertNotIn("ANTHROPIC_API_KEY", js)
        self.assertIn("/api/ai/providers", js)


if __name__ == "__main__":
    unittest.main()
