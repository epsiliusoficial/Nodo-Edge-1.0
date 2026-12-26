from __future__ import annotations

from nodo_edge import __version__

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class UIComfortV111Tests(unittest.TestCase):
    def test_comfort_preferences_are_exposed_and_accessible(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        for marker in (
            'id="uiPreferencesTrigger"', 'id="uiPreferencesDialog"',
            'id="uiPreferencesForm"', 'id="uiDensity"', 'id="uiTextSize"',
            'id="uiReduceMotion"', 'id="uiPreferencesReset"',
            'aria-labelledby="uiPreferencesTitle"', 'aria-haspopup="dialog"',
        ):
            self.assertIn(marker, html)
        self.assertIn('value="spacious"', html)
        self.assertIn('value="compact"', html)

    def test_preferences_are_local_validated_and_persisted_without_network(self):
        js = (STATIC / "experience.js").read_text(encoding="utf-8")
        for marker in (
            "nodo.ui.preferences.v1", "validDensity", "validTextSize",
            "localStorage.getItem", "localStorage.setItem", "applyPreferences",
            "uiPreferencesReset", "preferencesDialog?.showModal",
        ):
            self.assertIn(marker, js)
        self.assertIn("storage is unavailable", js)
        self.assertIn("ctrlKey", js)

    def test_comfort_styles_include_touch_targets_focus_reduced_motion_and_mobile(self):
        css = (STATIC / "workspace-v216.bundle.css").read_text(encoding="utf-8")
        for marker in (
            "--nodo-control-height:42px", "min-height:42px", ":focus-visible",
            "data-ui-density=\"compact\"", "data-ui-density=\"spacious\"",
            "data-ui-text=\"large\"", "data-ui-motion=\"reduced\"",
            "prefers-reduced-motion:reduce", "@media(max-width:760px)",
        ):
            self.assertIn(marker, css)

    def test_dashboard_assets_are_versioned_for_111(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertIn(f"workspace-v216.bundle.css?v={__version__}", html)
        css = (STATIC / "workspace-v216.bundle.css").read_text(encoding="utf-8")
        self.assertIn('--nodo-control-height:42px', css)
        self.assertIn('data-ui-motion="reduced"', css)
        self.assertIn(f"experience.js?v={__version__}", html)
        self.assertIn(f"NODO EDGE v{__version__}", html)

    def test_release_version_matches_capability_contract(self):
        import tomllib
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        runtime = (ROOT / "src" / "nodo_edge" / "__init__.py").read_text(encoding="utf-8")
        caps = (ROOT / "src" / "nodo_edge" / "capabilities.py").read_text(encoding="utf-8")
        from nodo_edge.capabilities import CAPABILITY_CONTRACT_VERSION
        import re
        self.assertEqual(__version__, project["project"]["version"])
        self.assertIn(f'__version__ = "{__version__}"', runtime)
        match = re.search(r'^CAPABILITY_CONTRACT_VERSION = "(\d+\.\d+\.\d+)"$', caps, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(CAPABILITY_CONTRACT_VERSION, match.group(1))


if __name__ == "__main__":
    unittest.main()
