from __future__ import annotations

from nodo_edge import __version__

import json
import tomllib
import unittest
from pathlib import Path
from release_files import api_source, ReleaseRoot

ROOT = ReleaseRoot(Path(__file__).resolve().parents[1])


class V127SessionSecurityContracts(unittest.TestCase):
    def test_release_metadata_and_pwa_cache_are_aligned(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        runtime = (ROOT / "src/nodo_edge/__init__.py").read_text(encoding="utf-8")
        dashboard = (ROOT / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        worker = (ROOT / "src/nodo_edge/static/sw.js").read_text(encoding="utf-8")
        manifest = (ROOT / "src/nodo_edge/static/app.webmanifest").read_text(encoding="utf-8")
        self.assertEqual(__version__, project["project"]["version"])
        self.assertIn(f'__version__ = "{__version__}"', runtime)
        self.assertIn(f"v{__version__}", dashboard)
        self.assertIn(f"nodo-edge-shell-v{__version__}", worker)
        self.assertIn(f"v={__version__}", manifest)
        # Every cache-busted asset reference must match the runtime version;
        # stale community/app references can otherwise survive a deployment.
        import re
        version_refs = set()
        for asset in (ROOT / "src/nodo_edge/static").glob("*"):
            if asset.suffix not in {".html", ".js", ".css", ".json", ".webmanifest"}:
                continue
            content = asset.read_text(encoding="utf-8", errors="replace")
            version_refs.update(re.findall(r"[?&]v=(\d+\.\d+\.\d+)", content))
        self.assertTrue(version_refs, "No cache-busted asset version references found")
        self.assertEqual({__version__}, version_refs)

