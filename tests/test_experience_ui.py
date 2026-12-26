from __future__ import annotations

from nodo_edge import __version__
import unittest
from pathlib import Path
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class ExperienceUITests(unittest.TestCase):
    def test_keyboard_command_palette_is_accessible_and_uses_real_navigation(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        js = (STATIC / "experience.js").read_text(encoding="utf-8")
        self.assertIn('<dialog class="command-palette" id="commandPalette"', html)
        self.assertIn('id="commandPaletteInput"', html)
        self.assertIn('role="listbox"', html)
        self.assertIn("nodo:open-command-palette", js)
        self.assertIn("ArrowDown", js)
        self.assertIn("ArrowUp", js)
        self.assertIn("window.location.hash = href", js)

    def test_mobile_navigation_drawer_has_backdrop_and_state(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        js = (STATIC / "experience.js").read_text(encoding="utf-8")
        css = (STATIC / "experience.css").read_text(encoding="utf-8")
        self.assertIn('id="mobileNavToggle"', html)
        self.assertIn('id="sidebarBackdrop"', html)
        self.assertIn('aria-expanded="false"', html)
        self.assertIn("is-open", js)
        self.assertIn("sidebar-backdrop", css)
        self.assertIn("max-width:760px", css)

    def test_animations_are_reduced_motion_aware_and_transform_based(self):
        css = (STATIC / "experience.css").read_text(encoding="utf-8")
        js = (STATIC / "experience.js").read_text(encoding="utf-8")
        self.assertIn("prefers-reduced-motion:reduce", css)
        self.assertIn("IntersectionObserver", js)
        self.assertIn("requestAnimationFrame", js)
        self.assertIn("transform:translate3d", css)

    def test_original_hero_vector_and_scroll_progress_ship_without_external_assets(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        css = (STATIC / "experience.css").read_text(encoding="utf-8")
        styles = (STATIC / "styles.css").read_text(encoding="utf-8")
        self.assertIn('class="hero-nodi-stage"', html)
        self.assertIn('class="hero-banner hero-command"', html)
        self.assertIn('id="scrollProgressBar"', html)
        self.assertIn("@keyframes hero-drift", css)
        self.assertNotIn("fonts.googleapis.com", styles + css)
        self.assertFalse(styles.startswith("500&family="))

    def test_primary_console_interface_uses_first_party_svg_icons_not_emoji(self):
        import re
        for path in STATIC.iterdir():
            if path.suffix.lower() not in {".html", ".js"}:
                continue
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"[\U0001F000-\U0001FAFF]", content), f"Unexpected emoji in {path.name}")
        icons = (STATIC / "icons.svg").read_text(encoding="utf-8")
        self.assertIn('<symbol id="icon-nodo"', icons)
        self.assertIn('<symbol id="nodi-plush"', icons)

if __name__ == "__main__":
    unittest.main()
