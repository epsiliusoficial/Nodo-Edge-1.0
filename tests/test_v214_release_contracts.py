from __future__ import annotations

import json
import tomllib
from pathlib import Path
from nodo_edge import __version__
from release_files import api_source

ROOT = Path(__file__).resolve().parents[1]


def test_main_workspace_uses_single_ordered_v216_stylesheet_bundle():
    import re
    root = Path(__file__).resolve().parents[1] / "src" / "nodo_edge" / "static"
    html = (root / "index.html").read_text(encoding="utf-8")
    links = re.findall(r"<link\b[^>]*rel=['\"]stylesheet['\"][^>]*>", html, re.I)
    assert len(links) == 2  # the bundle and, after it, the interface layer
    assert f"workspace-v216.bundle.css?v={__version__}" in links[0]
    assert f"interface.css?v={__version__}" in links[1]
    bundle = (root / "workspace-v216.bundle.css").read_text(encoding="utf-8")
    assert "v2.16.0 usability, accessibility, layout and hosted-cost admin guardrails" in bundle
    assert "prefers-reduced-motion: reduce" in bundle
    assert "overflow-y: auto !important" in bundle
    sw = (root / "sw.js").read_text(encoding="utf-8")
    assert f"workspace-v216.bundle.css?v={__version__}" in sw
    assert "workspace-redesign.css" not in sw
    assert "offline.html" in sw


