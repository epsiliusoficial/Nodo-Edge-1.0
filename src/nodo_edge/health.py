"""Health manager: LIVE / READY / DEGRADED / UNAVAILABLE without leaking details."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

_MIN_FREE_BYTES = 200 * 1024 * 1024
# A failure here makes the instance unable to serve; anything else only degrades it.
CRITICAL = frozenset({"sqlite", "data_dir", "billing", "community_accounts"})


def _quick_check(path: Path) -> bool:
    if not path.exists():
        return True  # the module has not been used yet
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            return conn.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok"
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def evaluate(data_dir: Path, database: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, dict[str, Any]] = {"sqlite": database}
    try:
        with tempfile.TemporaryFile(dir=data_dir) as probe:
            probe.write(b"ok")
        checks["data_dir"] = {"ok": True}
    except OSError:
        checks["data_dir"] = {"ok": False}
    checks["billing"] = {"ok": _quick_check(data_dir / "community-billing.db")}
    checks["community_accounts"] = {"ok": _quick_check(data_dir / "community-accounts.db")}
    try:
        checks["disk_space"] = {"ok": shutil.disk_usage(data_dir).free >= _MIN_FREE_BYTES}
    except OSError:
        checks["disk_space"] = {"ok": False}
    failed = {name for name, check in checks.items() if not check.get("ok")}
    status = "UNAVAILABLE" if failed & CRITICAL else "DEGRADED" if failed else "READY"
    return {"ready": not failed & CRITICAL, "status": status, "checks": checks}
