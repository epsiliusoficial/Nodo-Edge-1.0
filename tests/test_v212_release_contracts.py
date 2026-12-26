from __future__ import annotations

import json
from pathlib import Path
from nodo_edge import __version__
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"
VERSION = __version__


def test_release_version_and_pwa_cache_are_aligned():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    init = (ROOT / "src" / "nodo_edge" / "__init__.py").read_text(encoding="utf-8")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    worker = (STATIC / "sw.js").read_text(encoding="utf-8")
    manifest = json.loads((STATIC / "app.webmanifest").read_text(encoding="utf-8"))
    assert f'version = "{VERSION}"' in pyproject
    assert f'__version__ = "{VERSION}"' in init
    assert f'content="v{VERSION}"' in html
    assert f"nodo-edge-shell-v{VERSION}" in worker
    assert f"?v={VERSION}" in worker
    assert f"?v={VERSION}" in html
    assert f"?v={VERSION}" in json.dumps(manifest)


