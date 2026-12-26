"""Size budgets for what every visitor downloads. Lower them when something shrinks."""
import gzip
import re
from pathlib import Path

from fastapi.testclient import TestClient

from nodo_edge import __version__
from nodo_edge.api import STATIC_DIR, app

# Compressed KiB, with about 5 % of room.
MODULE_BUDGET = 22  # each file of /static/modules
BUDGETS = {"index.html": 90, "app.js": 68, "workspace-v216.bundle.css": 81, "interface.css": 6}
FIRST_LOAD = 480
MODULES = {"api.py": 3600, "tools.py": 2200}


def _compressed(path: Path) -> float:
    data = path.read_bytes()
    return (len(data) if path.suffix in {".webp", ".png"} else len(gzip.compress(data, 6))) / 1024


def test_main_files_stay_within_their_budget():
    over = {name: round(_compressed(STATIC_DIR / name)) for name, limit in BUDGETS.items() if _compressed(STATIC_DIR / name) > limit}
    over |= {path.name: round(_compressed(path)) for path in (STATIC_DIR / "modules").glob("*.js") if _compressed(path) > MODULE_BUDGET}
    assert not over


def test_first_load_stays_within_its_budget():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    linked = set(re.findall(r'(?:src|href)="/static/([^"?#]+)', html))
    total = sum(_compressed(STATIC_DIR / name) for name in linked | {"index.html"})
    assert total <= FIRST_LOAD, round(total)


def test_large_modules_do_not_grow():
    source = STATIC_DIR.parent
    limits = MODULES | {f"routes/{path.name}": 1000 for path in (source / "routes").glob("*.py")}
    lines = {name: len((source / name).read_text(encoding="utf-8").splitlines()) for name in limits}
    assert all(lines[name] <= limit for name, limit in limits.items()), lines


def test_public_files_are_compressed_and_private_answers_are_not():
    client = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1")
    for path in ("/", "/static/app.js"):
        answer = client.get(path, headers={"Accept-Encoding": "gzip"})
        assert answer.headers["content-encoding"] == "gzip" and "Accept-Encoding" in answer.headers["vary"]
        plain = client.get(path, headers={"Accept-Encoding": "identity"})
        assert "content-encoding" not in plain.headers and plain.content == answer.content
    assert "content-security-policy" in client.get("/").headers
    assert "content-encoding" not in client.get("/api/auth/config", headers={"Accept-Encoding": "gzip"}).headers


def test_every_asset_reference_uses_the_current_version():
    """An old ``?v=`` makes browsers keep the previous file after an update."""
    stale = {path.name: found for path in STATIC_DIR.rglob("*") if path.suffix in {".html", ".js", ".webmanifest"}
             if (found := set(re.findall(r"\?v=([\d.]+)", path.read_text(encoding="utf-8"))) - {__version__})}
    assert not stale
