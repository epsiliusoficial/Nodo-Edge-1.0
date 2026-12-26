"""Compact, permission-preserving MCP tool discovery and pagination."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

PAGE_SIZE = 40
_PREFERRED = ("nodo_tool_search", "nodo_tool_describe")


def _catalog_hash(tools: list[dict[str, Any]]) -> str:
    # Include schemas/descriptions so a cursor cannot continue against a
    # different contract revision that happens to reuse the same tool names.
    payload = json.dumps(tools, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _encode_cursor(offset: int, catalog_hash: str) -> str:
    raw = json.dumps({"v": 1, "o": offset, "h": catalog_hash}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: Any, catalog_hash: str) -> int:
    if cursor in (None, ""):
        return 0
    if not isinstance(cursor, str) or len(cursor) > 256:
        raise ValueError("Invalid tools/list cursor. Restart discovery without a cursor.")
    try:
        padding = "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(cursor + padding).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid tools/list cursor. Restart discovery without a cursor.") from exc
    if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("h") != catalog_hash:
        raise ValueError("The tool catalogue changed during pagination. Restart tools/list.")
    offset = payload.get("o")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > 100_000:
        raise ValueError("Invalid tools/list cursor offset.")
    return offset


def paginate_tools(tools: list[dict[str, Any]], cursor: Any = None, page_size: int = PAGE_SIZE) -> dict[str, Any]:
    indexed = list(enumerate(tools))
    ordered = [item for _index, item in sorted(indexed, key=lambda pair: (0 if pair[1].get("name") in _PREFERRED else 1, pair[0]))]
    catalog_hash = _catalog_hash(ordered)
    offset = _decode_cursor(cursor, catalog_hash)
    if offset > len(ordered) or (ordered and offset == len(ordered)):
        raise ValueError("The tools/list cursor is outside the current catalogue. Restart discovery.")
    page_size = max(1, min(int(page_size), 100))
    page = ordered[offset:offset + page_size]
    next_offset = offset + len(page)
    next_cursor = _encode_cursor(next_offset, catalog_hash) if next_offset < len(ordered) else None
    return {"tools": page, "nextCursor": next_cursor, "totalTools": len(ordered), "pageSize": page_size, "catalogHash": catalog_hash}


def search_tools(tools: list[dict[str, Any]], query: str, category: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    needle = " ".join(query.casefold().split())
    category_filter = category.casefold().strip() if isinstance(category, str) and category.strip() else None
    terms = [term for term in needle.split() if term]
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for item in tools:
        name = str(item.get("name", ""))
        desc = str(item.get("description", ""))
        prefix = name.split("_", 1)[0].casefold()
        if category_filter and category_filter not in {prefix, name.casefold(), "all"}:
            continue
        haystack = f"{name} {desc}".casefold()
        if terms and not all(term in haystack for term in terms):
            continue
        score = (100 if needle and needle == name.casefold() else 0)
        score += sum(8 for term in terms if term in name.casefold())
        score += sum(2 for term in terms if term in desc.casefold())
        ranked.append((-score, name, item))
    ranked.sort(key=lambda row: (row[0], row[1]))
    return [item for _, _, item in ranked[:max(1, min(int(limit), 50))]]
