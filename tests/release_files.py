"""Find the reports of past versions, which live in ``docs/archive/v<version>/``."""
from __future__ import annotations

import re
from pathlib import Path

_VERSION = re.compile(r"v(\d+\.\d+(?:\.\d+)?)")


class ReleaseRoot(type(Path())):
    """The project root: a historical report is looked up in the archive."""

    def __truediv__(self, name):
        direct = Path(self) / name
        found = _VERSION.search(Path(name).name)
        if not found or direct.exists():
            return ReleaseRoot(direct)
        base = Path(self)
        parts = ("docs",) if base.name == "docs" else ()
        root = base.parent if parts else base
        return root.joinpath("docs", "archive", f"v{found[1]}", *parts, name)


def api_source(root: Path) -> str:
    """The HTTP API as one text: composition, models and the module of each domain."""
    package = Path(root) / "src" / "nodo_edge"
    routes = "".join(path.read_text(encoding="utf-8") for path in sorted((package / "routes").glob("*.py")))
    routes = re.sub(r"^    ", "", routes, flags=re.MULTILINE).replace("core.", "").replace("@router.", "@app.")
    return (package / "api.py").read_text(encoding="utf-8") + (package / "api_models.py").read_text(encoding="utf-8") + routes


def app_script(static: Path) -> str:
    """The web application as one text: ``app.js`` and the module of each area."""
    static = Path(static)
    modules = "".join(path.read_text(encoding="utf-8") for path in sorted((static / "modules").glob("*.js")))
    return (static / "app.js").read_text(encoding="utf-8") + re.sub(r"\bcore\.", "", modules)


def tools_source(root) -> str:
    """The tools and their catalogue, which are two files."""
    folder = Path(root) / "src" / "nodo_edge"
    return "".join((folder / name).read_text(encoding="utf-8") for name in ("tool_catalog.py", "tools.py"))


def route_paths(app) -> list[str]:
    """Every path in the order it is matched, including the ones inside routers."""
    found: list[str] = []
    for route in app.routes:
        nested = getattr(route, "original_router", None)
        found += route_paths(nested) if nested is not None else [getattr(route, "path", "")]
    return found
