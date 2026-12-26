from __future__ import annotations

from nodo_edge import __version__

import unittest
from pathlib import Path
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


class WorkspaceRedesignV121Tests(unittest.TestCase):
    def test_every_sidebar_group_is_preserved_inside_the_new_collapsible_navigation(self):
        import re
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        js = app_script(STATIC)
        source_groups = set(re.findall(r'class="nav-item[^"]*"[^>]*data-group="([^"]+)"', html))
        rebuilt_groups = set()
        for members in re.findall(r"\['[^']+',\s*'[^']+',\s*\[([^\]]*)\]\]", js):
            rebuilt_groups.update(re.findall(r"'([^']+)'", members))
        self.assertEqual(source_groups, rebuilt_groups)
        for group in ("general", "build", "development", "agents", "intelligence", "integrations", "operations", "infrastructure", "security"):
            self.assertIn(group, rebuilt_groups)


if __name__ == "__main__":
    unittest.main()
