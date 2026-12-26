"""The public edition is local and free: no accounts, payments or paid tools."""
import re
from pathlib import Path

import nodo_edge
from nodo_edge.api import app
from nodo_edge.security import Policy
from nodo_edge.tools import TOOL_DEFINITIONS

SOURCE = Path(nodo_edge.__file__).parent
STATIC = SOURCE / "static"
TOOLS = 497
ABSENT_MODULES = ("billing", "community_auth", "hosted_policy", "tenancy", "company_portal", "paypal_api")
ABSENT_ROUTES = ("/api/billing", "/api/community", "/api/company", "/api/portal", "/api/swarm", "/api/admin/billing")


def _paths():
    found, pending = set(), list(app.routes)
    while pending:
        route = pending.pop()
        inner = getattr(route, "original_router", None)
        if inner is not None:
            pending.extend(inner.routes)
        elif hasattr(route, "path"):
            found.add(route.path)
    return found


def test_every_tool_has_a_policy_and_the_count_is_the_published_one():
    names = [item["name"] for item in TOOL_DEFINITIONS]
    assert len(names) == len(set(names)) == TOOLS
    assert not [name for name in names if name.startswith(("swarm_", "nodo_swarm_", "nodo_event_"))]
    assert set(names) == set(Policy.TOOL_SCOPES)


def test_paid_modules_and_routes_are_absent():
    assert not [name for name in ABSENT_MODULES if (SOURCE / f"{name}.py").exists() or (SOURCE / name).exists()]
    paths = _paths()
    assert "/health" in paths
    assert not [path for path in paths if path.startswith(ABSENT_ROUTES)]


def test_the_package_ships_no_database_or_key():
    assert not [path.name for path in SOURCE.rglob("*") if re.search(r"\.(db|sqlite3?|token|pem|key)(-wal|-shm)?$", path.name)]


def test_every_request_of_the_page_has_a_route():
    def same(asked, path):  # "*" stands for a value filled in while running
        if ":path}" in path:
            path, asked = path.split("{")[0], asked[:len(path.split("{")[0])]
            return path == asked
        left, right = asked.split("/"), path.split("/")
        return len(left) == len(right) and all(a == b or a == "*" or b.startswith("{") for a, b in zip(left, right))

    known, missing = _paths(), set()
    for file in [*STATIC.glob("*.js"), *(STATIC / "modules").glob("*.js")]:
        if file.name == "sw.js":
            continue
        for raw in re.findall(r"""(?:api|fetch|authenticatedFetch|request)\(\s*['"`](/api/[^'"`?]*)""", file.read_text(encoding="utf-8")):
            asked = re.sub(r"\$\{[^}]*\}", "*", raw)
            if "${" not in asked and not any(same(asked, path) or same(asked.removesuffix("*"), path) for path in known):
                missing.add((file.name, raw))
    assert not missing
