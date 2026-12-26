from pathlib import Path
from release_files import app_script

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "nodo_edge" / "static"


def test_v210_responsive_layer_is_preserved_in_the_ordered_css_bundle():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    bundle = (STATIC / "workspace-v216.bundle.css").read_text(encoding="utf-8")
    assert '/static/workspace-v216.bundle.css' in html
    assert bundle.index("/* ===== company-portal-v290.css ===== */") < bundle.index("/* ===== workspace-v210.css ===== */")
    assert "@container (max-width: 940px)" in bundle
    assert ".office-autonomy" in bundle


def test_dashboard_is_stacked_and_inner_office_uses_container_width():
    css = (STATIC / "workspace-v210.css").read_text(encoding="utf-8")
    assert "grid-template-columns: minmax(0, 1fr) !important" in css
    assert "@container (max-width: 940px)" in css
    assert ".office-autonomy" in css
    assert ".office-share-room-toggle" in css
    assert "@media (max-width: 520px)" in css


def test_tool_catalog_exposes_observed_evidence_and_outcome_review_action():
    js = app_script(STATIC)
    assert "TOOL_SEARCH_ALIASES" in js
    assert "normalizeToolSearch" in js
    assert "toolCatalogState.observed" in js
    assert "toolCatalogState.quality" in js
    assert "data-tool-rate=" in js
    assert "data-tool-rate" in js
    assert "toolCatalogSort" in js
    assert "data-tool-filter=\"observed\"" in (STATIC / "index.html").read_text(encoding="utf-8")
    assert "toolCatalogState.sort === 'used'" in js
    assert "toolCatalogState.sort === 'success'" in js
    assert "toolCatalogState.sort === 'rated'" in js
    assert "payload.tools" in js
    assert "quality.tools" in js


def test_release_version_and_service_worker_cache_are_aligned():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    init = (ROOT / "src" / "nodo_edge" / "__init__.py").read_text(encoding="utf-8")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    sw = (STATIC / "sw.js").read_text(encoding="utf-8")
    from nodo_edge import __version__
    assert f'version = "{__version__}"' in pyproject
    assert f'__version__ = "{__version__}"' in init
    assert f'content="v{__version__}"' in html
    assert f"nodo-edge-shell-v{__version__}" in sw
    assert f"workspace-v216.bundle.css?v={__version__}" in sw
    assert "/static/offline.html" in sw
