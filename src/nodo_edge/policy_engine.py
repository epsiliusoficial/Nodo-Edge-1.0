from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .sqlite_utils import connect_sqlite


_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PRINCIPAL_RE = re.compile(r"^(?:\*|local-admin|agent:[A-Za-z0-9_.:@ -]{1,100})$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class PolicyEngine:
    """Administrative deny-overlay. It can restrict built-in grants, never expand them."""

    def __init__(self, database: Path, known_tools: set[str] | frozenset[str]) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.known_tools = frozenset(known_tools)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS policy_rules (
                    rule_id TEXT PRIMARY KEY,
                    effect TEXT NOT NULL CHECK(effect='deny'),
                    tool TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_policy_enabled ON policy_rules(enabled, tool, principal)")

    def create_deny(self, tool: str, principal: str = "*", reason: str = "Blocked by administrator policy.", created_by: str = "local-admin") -> dict[str, Any]:
        if not isinstance(tool, str) or (tool != "*" and (not _TOOL_RE.fullmatch(tool) or (tool not in self.known_tools and not re.fullmatch(r"superate_[a-z][a-z0-9_]{1,31}_[a-f0-9]{8}", tool)))):
            raise ValueError("tool must be '*' or an exact known NODO tool name.")
        if not isinstance(principal, str) or not _PRINCIPAL_RE.fullmatch(principal):
            raise ValueError("principal must be '*', 'local-admin', or an exact agent:<label> identity.")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 300:
            raise ValueError("reason must contain 1 to 300 characters.")
        if not isinstance(created_by, str) or len(created_by) > 120:
            raise ValueError("created_by is invalid.")
        rule_id = "deny_" + uuid.uuid4().hex[:20]
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO policy_rules(rule_id,effect,tool,principal,reason,enabled,created_at,created_by) VALUES(?,?,?,?,?,1,?,?)",
                (rule_id, "deny", tool, principal, reason.strip(), now, created_by),
            )
        return self.get_rule(rule_id)  # type: ignore[return-value]

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM policy_rules WHERE rule_id=?", (rule_id,)).fetchone()
        return self._row(row) if row else None

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        return item

    def list_rules(self, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer.")
        limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM policy_rules ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._row(row) for row in rows]

    def delete_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM policy_rules WHERE rule_id=?", (rule_id,))
            return cur.rowcount == 1

    def set_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be boolean.")
        with self._connect() as conn:
            cur = conn.execute("UPDATE policy_rules SET enabled=? WHERE rule_id=?", (int(enabled), rule_id))
            if cur.rowcount != 1:
                return None
        return self.get_rule(rule_id)

    def denied_tools_for(self, principal: str) -> frozenset[str]:
        """Return one principal's active deny overlay in a single indexed read.

        Tool catalogues contain hundreds of definitions. Calling ``authorize``
        once per definition opened a new SQLite connection for every tool and
        made discovery needlessly expensive. This batch query is semantically
        equivalent for a known tool catalogue: ``*`` denies every tool, while
        exact names deny only those entries. Static scope checks still run
        independently before the overlay is consulted.
        """
        if not isinstance(principal, str):
            return frozenset({"*"})
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT tool FROM policy_rules WHERE enabled=1 AND principal IN (?, '*')",
                (principal,),
            ).fetchall()
        return frozenset(str(row["tool"]) for row in rows)

    def authorize(self, tool: str, principal: str, credential_id: str | None = None) -> tuple[bool, str, str | None]:
        """Return deny-overlay decision. Static scope checks must run separately first."""
        dynamic_superate = isinstance(tool, str) and bool(re.fullmatch(r"superate_[a-z][a-z0-9_]{1,31}_[a-f0-9]{8}", tool))
        if (tool not in self.known_tools and not dynamic_superate) or not isinstance(principal, str):
            return False, "Tool or principal is not recognized by the policy engine.", None
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM policy_rules WHERE enabled=1 AND tool IN (?, '*') AND principal IN (?, '*') ORDER BY created_at ASC, rule_id ASC",
                (tool, principal),
            ).fetchall()
        for row in rows:
            return False, str(row["reason"]), str(row["rule_id"])
        return True, "No matching administrative deny rule.", None

    def explain(self, tool: str, principal: str) -> dict[str, Any]:
        allowed, reason, rule_id = self.authorize(tool, principal)
        return {
            "tool": tool, "principal": principal,
            "overlay_effect": "allow" if allowed else "deny",
            "allowed_by_overlay": allowed, "reason": reason, "matched_rule_id": rule_id,
            "note": "This is only the administrative deny-overlay. Built-in least-privilege scopes still apply and cannot be expanded here.",
        }
