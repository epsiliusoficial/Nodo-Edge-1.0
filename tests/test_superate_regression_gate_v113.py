from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.superate import SuperateError, SuperateService
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from release_files import app_script


def _scopes() -> frozenset[str]:
    return frozenset({"superate:design", "superate:publish", "superate:run", "superate:read", "ai:optimize"})


def _definition(*, expression_from_input: bool = True) -> dict:
    expression = {"$input": "expression"} if expression_from_input else "3+3"
    return {
        "slug": "regression_gate",
        "title": "Regression gate",
        "description": "Regression-aware candidate evaluation.",
        "input_schema": {
            "type": "object",
            "properties": {"expression": {"type": "string", "minLength": 1, "maxLength": 512}},
            "required": ["expression"],
            "additionalProperties": False,
        },
        "steps": [{
            "id": "verify",
            "tool": "nodo_ai_math_verify",
            "arguments": {"expression": expression},
        }],
    }


def _case():
    return [{
        "name": "same_fixture",
        "inputs": {"expression": "2+2"},
        "assertions": [{"path": "result.verified", "op": "equals", "expected": "2+2"}],
    }]


def _service(tmp_path: Path) -> SuperateService:
    policy = Policy()
    return SuperateService(tmp_path / "superate.db", TOOL_DEFINITIONS, policy.TOOL_SCOPES)


def _call_child(name, args):
    assert name == "nodo_ai_math_verify"
    return {"tool": name, "ok": True, "result": {"verified": args["expression"]}}


def test_regression_gate_additive_sqlite_migration_preserves_old_evaluations(tmp_path):
    import sqlite3

    database = tmp_path / "legacy.db"
    with sqlite3.connect(database) as conn:
        conn.execute("""CREATE TABLE superate_evaluations(
            evaluation_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, tool_id TEXT NOT NULL,
            version INTEGER NOT NULL, cases_sha256 TEXT NOT NULL, total_cases INTEGER NOT NULL,
            passed_cases INTEGER NOT NULL, failed_cases INTEGER NOT NULL, pass_rate REAL NOT NULL,
            min_pass_rate REAL NOT NULL, duration_ms REAL NOT NULL, recommendation TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("""INSERT INTO superate_evaluations VALUES(
            'old_eval','owner-a','sup_0123456789abcdef',1,'abc',1,1,0,1.0,1.0,2.0,'promote_candidate','2026-01-01T00:00:00Z'
        )""")
    svc = SuperateService(database, TOOL_DEFINITIONS, Policy().TOOL_SCOPES)
    with svc._connection() as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(superate_evaluations)")}
        row = conn.execute("SELECT * FROM superate_evaluations WHERE evaluation_id='old_eval'").fetchone()
    assert {"baseline_version", "regression_cases", "improvement_cases", "regression_gate_passed"}.issubset(columns)
    assert row["baseline_version"] is None
    assert row["regression_cases"] == 0
    assert row["regression_gate_passed"] == 1


