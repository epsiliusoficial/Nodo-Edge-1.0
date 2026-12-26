from __future__ import annotations

from nodo_edge import __version__

import json
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class BrandIdentityV122Tests(unittest.TestCase):
    def test_official_mark_is_valid_vector_and_uses_project_palette(self):
        mark = ET.parse(STATIC / "nodo-mark.svg").getroot()
        self.assertEqual("http://www.w3.org/2000/svg", mark.tag.split("}")[0].strip("{"))
        source = (STATIC / "nodo-mark.svg").read_text(encoding="utf-8")
        self.assertIn("#315CEB", source)
        self.assertEqual(4, source.count("<circle"))
        self.assertIn("M16 26.7V37.3M23.6 40.4 40.4 23.6M48 26.7V37.3", source)
        self.assertNotIn("M16 24v16M20 44 44 20M48 24v16", source)
        ET.parse(STATIC / "nodo-logo-horizontal.svg")
        ET.parse(STATIC / "favicon.svg")

    def test_pwa_icons_and_theme_match_brand(self):
        manifest = json.loads((STATIC / "app.webmanifest").read_text(encoding="utf-8"))
        self.assertEqual("#0a1122", manifest["background_color"])
        self.assertEqual("#0a1122", manifest["theme_color"])
        self.assertTrue(all(f"?v={__version__}" in item["src"] for item in manifest["icons"]))
        for filename, size in (("app-icon-180.png", 180), ("app-icon-192.png", 192), ("app-icon-512.png", 512)):
            with Image.open(STATIC / filename) as image:
                self.assertEqual((size, size), image.size)
                self.assertEqual("RGB", image.convert("RGB").mode)

    def test_service_worker_caches_brand_assets(self):
        sw = (STATIC / "sw.js").read_text(encoding="utf-8")
        self.assertIn(f"nodo-edge-shell-v{__version__}", sw)
        self.assertIn(f"nodo-mark.svg?v={__version__}", sw)
        self.assertIn(f"workspace-v216.bundle.css?v={__version__}", sw)
        self.assertIn(f"favicon.svg?v={__version__}", sw)
        self.assertIn(f"app-icon-512.png?v={__version__}", sw)

if __name__ == "__main__":
    unittest.main()
