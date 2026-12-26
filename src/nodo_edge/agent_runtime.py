from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from .agent_marketplace import AgentMarketplace
from .sandbox import OciSandbox, SandboxError
from .shared_context import _reject_secret_keys
from .sqlite_utils import connect_sqlite

_AGENT_PACKAGE_RE = re.compile(r"^agent_[a-z0-9][a-z0-9_-]{1,47}@\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][0-9A-Za-z.-]{1,32})?$")
_CONNECTOR_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9-]{2,47}@\d+\.\d+\.\d+$")
_MAX_AGENT_INPUT = 16 * 1024
_MAX_BENCHMARK_CASES = 20
_SCHEMA_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}
_SCHEMA_KEYS = {"type", "properties", "required", "additionalProperties", "items", "minItems", "maxItems", "minLength", "maxLength", "minimum", "maximum", "enum"}


def _validate_schema_definition(schema: Any, depth: int = 0) -> None:
    """Validate a deliberately small, non-executable JSON-schema subset."""
    if depth > 5 or not isinstance(schema, dict) or set(schema) - _SCHEMA_KEYS:
        raise AgentRuntimeError("Runtime contract schema is malformed or exceeds the supported subset.")
    kind = schema.get("type")
    if not isinstance(kind, str) or kind not in _SCHEMA_TYPES:
        raise AgentRuntimeError("Runtime contract schema type is unsupported.")
    allowed_by_type = {
        "object": {"type", "properties", "required", "additionalProperties", "enum"},
        "array": {"type", "items", "minItems", "maxItems", "enum"},
        "string": {"type", "minLength", "maxLength", "enum"},
        "integer": {"type", "minimum", "maximum", "enum"},
        "number": {"type", "minimum", "maximum", "enum"},
        "boolean": {"type", "enum"},
        "null": {"type", "enum"},
    }
    if set(schema) - allowed_by_type[kind]:
        raise AgentRuntimeError("Runtime contract schema contains fields not supported for its type.")
    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not 1 <= len(enum) <= 32:
            raise AgentRuntimeError("Runtime contract enum must contain 1 to 32 values.")
        try:
            encoded = json.dumps(enum, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise AgentRuntimeError("Runtime contract enum must contain finite JSON values.") from exc
        if len(encoded.encode("utf-8")) > 4096:
            raise AgentRuntimeError("Runtime contract enum exceeds 4 KiB.")
        base_schema = {key: value for key, value in schema.items() if key != "enum"}
        if any(not _matches_schema(value, base_schema) for value in enum):
            raise AgentRuntimeError("Runtime contract enum contains a value incompatible with its declared type or limits.")
    if kind == "object":
        props = schema.get("properties", {})
        required = schema.get("required", [])
        additional = schema.get("additionalProperties", False)
        if not isinstance(props, dict) or len(props) > 32 or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", key) for key in props):
            raise AgentRuntimeError("Runtime contract object properties are invalid.")
        if not isinstance(required, list) or len(required) > 32 or any(not isinstance(key, str) for key in required) or len(required) != len(set(required)) or not set(required).issubset(props):
            raise AgentRuntimeError("Runtime contract required fields must reference declared properties.")
        if not isinstance(additional, bool):
            raise AgentRuntimeError("Runtime contract additionalProperties must be boolean.")
        for child in props.values():
            _validate_schema_definition(child, depth + 1)
    elif kind == "array":
        if "items" not in schema:
            raise AgentRuntimeError("Runtime contract arrays must declare an items schema.")
        _validate_schema_definition(schema["items"], depth + 1)
        for key, default in (("minItems", 0), ("maxItems", 64)):
            value = schema.get(key, default)
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 256:
                raise AgentRuntimeError(f"Runtime contract {key} is invalid.")
        if schema.get("minItems", 0) > schema.get("maxItems", 64):
            raise AgentRuntimeError("Runtime contract minItems cannot exceed maxItems.")
    elif kind == "string":
        for key, default in (("minLength", 0), ("maxLength", 4096)):
            value = schema.get(key, default)
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 8192:
                raise AgentRuntimeError(f"Runtime contract {key} is invalid.")
        if schema.get("minLength", 0) > schema.get("maxLength", 4096):
            raise AgentRuntimeError("Runtime contract minLength cannot exceed maxLength.")
    elif kind in {"integer", "number"}:
        for key in ("minimum", "maximum"):
            if key in schema and (isinstance(schema[key], bool) or not isinstance(schema[key], (int, float)) or not math.isfinite(schema[key])):
                raise AgentRuntimeError(f"Runtime contract {key} must be a finite number.")
        if schema.get("minimum", float("-inf")) > schema.get("maximum", float("inf")):
            raise AgentRuntimeError("Runtime contract minimum cannot exceed maximum.")


def _matches_schema(value: Any, schema: dict[str, Any]) -> bool:
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, dict):
            return False
        props = schema.get("properties", {})
        required = schema.get("required", [])
        if any(key not in value for key in required):
            return False
        if schema.get("additionalProperties", False) is False and any(key not in props for key in value):
            return False
        if any(key in props and not _matches_schema(item, props[key]) for key, item in value.items()):
            return False
    elif kind == "array":
        if not isinstance(value, list) or not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", 64):
            return False
        if any(not _matches_schema(item, schema["items"]) for item in value):
            return False
    elif kind == "string":
        if not isinstance(value, str) or not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 4096):
            return False
    elif kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return False
    elif kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return False
    elif kind == "boolean":
        if not isinstance(value, bool):
            return False
    elif kind == "null" and value is not None:
        return False
    if "minimum" in schema and value < schema["minimum"]:
        return False
    if "maximum" in schema and value > schema["maximum"]:
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    return True


class AgentRuntimeError(ValueError):
    """An agent binding or isolated invocation was rejected."""


class AgentRuntimeService:
    """Runs an administrator-bound agent implementation through the OCI connector sandbox.

    Agent cards stay declarative. An administrator must bind a promoted, trusted card
    to a separately signed connector package. That package's ``handle(dict)->dict``
    entrypoint is run only through OciSandbox; no host-process import or endpoint call
    is possible. This is an adapter runtime, not an LLM/model inference runtime.
    """

    def __init__(self, database: Path, agents: AgentMarketplace, sandbox: OciSandbox) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.agents = agents
        self.sandbox = sandbox
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agent_runtime_bindings (
                    agent_package_key TEXT PRIMARY KEY,
                    connector_package_key TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('enabled','revoked')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    created_by TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_runtime_runs (
                    run_id TEXT PRIMARY KEY,
                    agent_package_key TEXT NOT NULL,
                    connector_package_key TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('completed','failed')),
                    input_sha256 TEXT NOT NULL,
                    output_sha256 TEXT,
                    duration_ms REAL NOT NULL,
                    error_code TEXT,
                    created_at INTEGER NOT NULL,
                    sandbox_image_id TEXT,
                    agent_publisher_key_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_agent_runtime_runs_agent
                  ON agent_runtime_runs(agent_package_key, created_at DESC);
                CREATE TABLE IF NOT EXISTS agent_runtime_reservations (
                    run_id TEXT PRIMARY KEY,
                    agent_package_key TEXT NOT NULL,
                    reserved_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_agent_runtime_reservations_agent
                  ON agent_runtime_reservations(agent_package_key, reserved_at);
                """
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(agent_runtime_runs)").fetchall()}
            for name in ("sandbox_image_id", "agent_publisher_key_id"):
                if name not in columns:
                    conn.execute(f"ALTER TABLE agent_runtime_runs ADD COLUMN {name} TEXT")

    @staticmethod
    def _validate_agent_key(value: str) -> str:
        if not isinstance(value, str) or len(value) > 110 or not _AGENT_PACKAGE_RE.fullmatch(value):
            raise AgentRuntimeError("Agent package key is invalid.")
        return value

    @staticmethod
    def _validate_connector_key(value: str) -> str:
        if not isinstance(value, str) or len(value) > 100 or not _CONNECTOR_PACKAGE_RE.fullmatch(value):
            raise AgentRuntimeError("Connector implementation package key is invalid.")
        return value

    def _active_agent(self, package_key: str) -> dict[str, Any]:
        record = self.agents.get(package_key)
        if not record or record.get("lifecycle") != "catalog":
            raise AgentRuntimeError("Agent card must be promoted and its publisher must remain trusted.")
        publisher = record.get("publisher") or {}
        if publisher.get("signature_valid") is not True or publisher.get("trusted") is not True:
            raise AgentRuntimeError("Agent publisher trust is no longer valid.")
        return record

    def _inspect_implementation(self, connector_package_key: str) -> dict[str, Any]:
        inspector = getattr(self.sandbox, "inspect_executable_package", None)
        if callable(inspector):
            result = inspector(connector_package_key)
            if not isinstance(result, dict) or result.get("status") != "executable":
                raise AgentRuntimeError("Implementation is not currently executable under sandbox policy.")
            return result
        # Compatibility path for lightweight test doubles. Production OciSandbox
        # exposes inspect_executable_package() and returns no host filesystem paths.
        _package_dir, manifest = self.sandbox._resolve_catalog_package(connector_package_key)
        return {"package_key": connector_package_key, "connector_id": manifest.get("id"), "version": manifest.get("version"), "capabilities": list(manifest.get("capabilities", [])), "status": "executable"}

    @staticmethod
    def _runtime_contract(agent: dict[str, Any]) -> dict[str, Any]:
        card = agent.get("card") if isinstance(agent.get("card"), dict) else {}
        metadata = card.get("metadata") if isinstance(card.get("metadata"), dict) else {}
        contract = metadata.get("runtime_contract")
        if contract is None:
            return {}
        if not isinstance(contract, dict) or set(contract) - {"schema_version", "input_schema", "output_schema"} or isinstance(contract.get("schema_version"), bool) or contract.get("schema_version") != 1 or "input_schema" not in contract:
            raise AgentRuntimeError("Agent runtime_contract must use version 1 and declare input_schema.")
        _validate_schema_definition(contract["input_schema"])
        if "output_schema" in contract:
            _validate_schema_definition(contract["output_schema"])
        return contract

    def get_binding(self, agent_package_key: str) -> dict[str, Any]:
        agent_package_key = self._validate_agent_key(agent_package_key)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM agent_runtime_bindings WHERE agent_package_key=?", (agent_package_key,)).fetchone()
        if row is None or row["status"] != "enabled":
            raise AgentRuntimeError("Agent has no enabled implementation binding.")
        agent = self._active_agent(agent_package_key)
        implementation = self._inspect_implementation(row["connector_package_key"])
        publisher = agent.get("publisher") or {}
        return {
            "agent_package_key": agent_package_key,
            "connector_package_key": row["connector_package_key"],
            "agent_publisher_key_id": publisher.get("key_id") or agent.get("publisher_key_id"),
            "implementation": implementation,
            "runtime_contract": self._runtime_contract(agent),
            "status": "enabled",
        }

    def _reserve_invocation(self, run_id: str, agent_package_key: str) -> None:
        """Atomically reserve one of 20 run slots, counting in-flight requests."""
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM agent_runtime_reservations WHERE reserved_at < ?", (now - 60,))
            completed = conn.execute("SELECT COUNT(*) FROM agent_runtime_runs WHERE agent_package_key=? AND created_at>=?", (agent_package_key, now - 60)).fetchone()[0]
            active = conn.execute("SELECT COUNT(*) FROM agent_runtime_reservations WHERE agent_package_key=? AND reserved_at>=?", (agent_package_key, now - 60)).fetchone()[0]
            if int(completed) + int(active) >= 20:
                conn.rollback()
                raise AgentRuntimeError("Agent runtime rate limit exceeded: 20 invocations per minute, including concurrent runs.")
            conn.execute("INSERT INTO agent_runtime_reservations(run_id,agent_package_key,reserved_at) VALUES(?,?,?)", (run_id, agent_package_key, now))
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def bind(self, agent_package_key: str, connector_package_key: str, created_by: str) -> dict[str, Any]:
        agent_package_key = self._validate_agent_key(agent_package_key)
        connector_package_key = self._validate_connector_key(connector_package_key)
        if not isinstance(created_by, str) or not created_by or len(created_by) > 120:
            raise AgentRuntimeError("created_by must contain 1 to 120 characters.")
        agent_record = self._active_agent(agent_package_key)
        self._runtime_contract(agent_record)
        try:
            self._inspect_implementation(connector_package_key)
        except (SandboxError, ValueError, OSError) as exc:
            raise AgentRuntimeError("Implementation must be a trusted, signed, compatible connector in the local catalog.") from exc
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO agent_runtime_bindings(agent_package_key,connector_package_key,status,created_at,updated_at,created_by)
                   VALUES(?,?,'enabled',?,?,?)
                   ON CONFLICT(agent_package_key) DO UPDATE SET connector_package_key=excluded.connector_package_key,
                   status='enabled',updated_at=excluded.updated_at,created_by=excluded.created_by""",
                (agent_package_key, connector_package_key, now, now, created_by),
            )
        return {"agent_package_key": agent_package_key, "connector_package_key": connector_package_key, "status": "enabled", "execution_enabled": self.sandbox.status().get("execution_enabled") is True}

    def revoke(self, agent_package_key: str) -> bool:
        agent_package_key = self._validate_agent_key(agent_package_key)
        with self._connect() as conn:
            cursor = conn.execute("UPDATE agent_runtime_bindings SET status='revoked',updated_at=? WHERE agent_package_key=? AND status='enabled'", (int(time.time()), agent_package_key))
            return cursor.rowcount == 1

    def list_bindings(self, limit: int = 100) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise AgentRuntimeError("limit must be an integer between 1 and 500.")
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM agent_runtime_bindings ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            try:
                agent = self._active_agent(row["agent_package_key"])
                agent_status = "catalog"
            except AgentRuntimeError:
                agent = {}
                agent_status = "blocked"
            try:
                implementation = self._inspect_implementation(row["connector_package_key"])
                implementation_status = "executable"
            except (SandboxError, AgentRuntimeError, ValueError, OSError):
                implementation = {}
                implementation_status = "blocked"
            effective = row["status"] if agent_status == "catalog" and implementation_status == "executable" else "blocked"
            publisher = agent.get("publisher") or {}
            items.append({
                "agent_package_key": row["agent_package_key"],
                "connector_package_key": row["connector_package_key"],
                "status": effective,
                "agent_status": agent_status,
                "implementation_status": implementation_status,
                "implementation_version": implementation.get("version"),
                "publisher_key_id": publisher.get("key_id") or agent.get("publisher_key_id"),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "created_by": row["created_by"],
            })
        sandbox_status = self.sandbox.status()
        return {"bindings": items, "sandbox": sandbox_status, "execution_enabled": sandbox_status.get("execution_enabled") is True, "mode": "oci_isolated_agent_adapter"}

    def _record_run(self, run_id: str, agent_key: str, connector_key: str, status: str, input_digest: str, output_digest: str | None, duration_ms: float, error_code: str | None, sandbox_image_id: str | None = None, publisher_key_id: str | None = None, created_at: int | None = None) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO agent_runtime_runs(run_id,agent_package_key,connector_package_key,status,input_sha256,output_sha256,duration_ms,error_code,created_at,sandbox_image_id,agent_publisher_key_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, agent_key, connector_key, status, input_digest, output_digest, min(max(float(duration_ms), 0.0), 3_600_000.0), error_code, int(created_at if created_at is not None else time.time()), sandbox_image_id, publisher_key_id),
            )
            conn.execute("DELETE FROM agent_runtime_reservations WHERE run_id=?", (run_id,))
            conn.execute("""DELETE FROM agent_runtime_runs WHERE run_id IN (
                SELECT run_id FROM agent_runtime_runs WHERE agent_package_key=?
                ORDER BY created_at DESC, run_id DESC LIMIT -1 OFFSET 10000
            )""", (agent_key,))
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def run(self, agent_package_key: str, payload: dict[str, Any], *, expected_connector_package_key: str | None = None) -> dict[str, Any]:
        agent_package_key = self._validate_agent_key(agent_package_key)
        if not isinstance(payload, dict):
            raise AgentRuntimeError("Agent input must be a JSON object.")
        try:
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise AgentRuntimeError("Agent input must be finite JSON-compatible data.") from exc
        if len(encoded) > _MAX_AGENT_INPUT:
            raise AgentRuntimeError(f"Agent input exceeds {_MAX_AGENT_INPUT} bytes.")
        try:
            _reject_secret_keys(payload)
        except ValueError as exc:
            raise AgentRuntimeError("Agent input contains a credential-like field.") from exc
        try:
            binding = self.get_binding(agent_package_key)
        except AgentRuntimeError:
            raise
        except (SandboxError, ValueError, OSError) as exc:
            raise AgentRuntimeError("Agent implementation is no longer trusted or executable.") from exc
        if expected_connector_package_key is not None and binding["connector_package_key"] != expected_connector_package_key:
            raise AgentRuntimeError("Agent implementation binding changed during the benchmark; run was stopped.")
        input_schema = (binding.get("runtime_contract") or {}).get("input_schema")
        if input_schema is not None and not _matches_schema(payload, input_schema):
            raise AgentRuntimeError("Agent input does not match its signed runtime_contract input_schema.")
        sandbox_status = self.sandbox.status()
        if sandbox_status.get("execution_enabled") is not True:
            raise AgentRuntimeError("OCI Sandbox is not ready. Agent execution is fail-closed until Docker/Podman image attestation is valid.")
        run_id = "arun_" + uuid.uuid4().hex
        input_digest = hashlib.sha256(encoded).hexdigest()
        started_epoch = int(time.time())
        self._reserve_invocation(run_id, agent_package_key)
        started = time.monotonic()
        connector_key = binding["connector_package_key"]
        publisher_key_id = binding.get("agent_publisher_key_id")
        image_id = sandbox_status.get("image_id")
        try:
            current_binding = self.get_binding(agent_package_key)
            if current_binding["connector_package_key"] != connector_key:
                raise AgentRuntimeError("Agent implementation binding changed before execution.")
            result = self.sandbox.run_package(connector_key, payload)
            if not isinstance(result, dict) or result.get("sandboxed") is not True or not isinstance(result.get("result"), dict):
                raise AgentRuntimeError("Sandbox did not return a valid isolated agent result.")
            output_schema = (binding.get("runtime_contract") or {}).get("output_schema")
            if output_schema is not None and not _matches_schema(result["result"], output_schema):
                raise AgentRuntimeError("Agent output does not match its signed runtime_contract output_schema.")
            try:
                _reject_secret_keys(result["result"])
            except ValueError as exc:
                raise AgentRuntimeError("Agent output contains a credential-like field and was withheld.") from exc
            result_bytes = json.dumps(result["result"], ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(result_bytes) > 64 * 1024:
                raise AgentRuntimeError("Agent output exceeds 64 KiB.")
            duration_ms = (time.monotonic() - started) * 1000
            output_digest = hashlib.sha256(result_bytes).hexdigest()
            self._record_run(run_id, agent_package_key, connector_key, "completed", input_digest, output_digest, duration_ms, None, image_id, publisher_key_id, started_epoch)
            return {"run_id": run_id, "agent_package_key": agent_package_key, "connector_package_key": connector_key, "status": "completed", "result": result["result"], "input_sha256": input_digest, "output_sha256": output_digest, "duration_ms": round(duration_ms, 3), "sandboxed": True, "runtime": result.get("runtime"), "isolation": result.get("isolation"), "sandbox_image_id": image_id, "agent_publisher_key_id": publisher_key_id}
        except (SandboxError, AgentRuntimeError, OSError, ValueError, TypeError) as exc:
            duration_ms = (time.monotonic() - started) * 1000
            code = "sandbox_rejected" if isinstance(exc, SandboxError) else "runtime_validation_failed"
            self._record_run(run_id, agent_package_key, connector_key, "failed", input_digest, None, duration_ms, code, image_id, publisher_key_id, started_epoch)
            if isinstance(exc, AgentRuntimeError):
                raise
            raise AgentRuntimeError("Isolated agent execution failed; inspect the bounded runtime diagnostics.") from exc

    def list_runs(self, agent_package_key: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise AgentRuntimeError("limit must be between 1 and 200.")
        if agent_package_key is not None:
            agent_package_key = self._validate_agent_key(agent_package_key)
        with self._connect() as conn:
            if agent_package_key:
                rows = conn.execute("SELECT * FROM agent_runtime_runs WHERE agent_package_key=? ORDER BY created_at DESC LIMIT ?", (agent_package_key, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM agent_runtime_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [{key: row[key] for key in ("run_id", "agent_package_key", "connector_package_key", "status", "input_sha256", "output_sha256", "duration_ms", "error_code", "created_at", "sandbox_image_id", "agent_publisher_key_id")} for row in rows]


class AgentBenchmarkService:
    """Repeatable black-box tests for sandboxed agent adapters; only hashes and scores persist."""

    def __init__(self, database: Path, runtime: AgentRuntimeService) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.runtime = runtime
        with connect_sqlite(self.database) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS agent_benchmark_runs (
                benchmark_id TEXT PRIMARY KEY, agent_package_key TEXT NOT NULL, suite_sha256 TEXT NOT NULL,
                total_cases INTEGER NOT NULL, passed_cases INTEGER NOT NULL, failed_cases INTEGER NOT NULL,
                score REAL NOT NULL, results_json TEXT NOT NULL, created_at INTEGER NOT NULL,
                connector_package_key TEXT, sandbox_image_id TEXT
            )""")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(agent_benchmark_runs)").fetchall()}
            for name in ("connector_package_key", "sandbox_image_id"):
                if name not in columns:
                    conn.execute(f"ALTER TABLE agent_benchmark_runs ADD COLUMN {name} TEXT")

    @staticmethod
    def _subset(actual: Any, expected: Any) -> bool:
        if isinstance(expected, dict):
            return isinstance(actual, dict) and all(key in actual and AgentBenchmarkService._subset(actual[key], value) for key, value in expected.items())
        if isinstance(expected, list):
            return actual == expected
        return actual == expected

    def run(self, agent_package_key: str, cases: list[dict[str, Any]]) -> dict[str, Any]:
        if self.runtime.sandbox.status().get("execution_enabled") is not True:
            raise AgentRuntimeError("OCI Sandbox is not ready; benchmark execution is fail-closed.")
        if not isinstance(cases, list) or not 1 <= len(cases) <= _MAX_BENCHMARK_CASES:
            raise AgentRuntimeError(f"Benchmark suite must contain 1 to {_MAX_BENCHMARK_CASES} cases.")
        seen: set[str] = set()
        normalized: list[dict[str, Any]] = []
        for item in cases:
            if not isinstance(item, dict) or set(item) != {"case_id", "input", "expected"}:
                raise AgentRuntimeError("Each benchmark case must contain exactly case_id, input and expected.")
            case_id = item["case_id"]
            if not isinstance(case_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", case_id) or case_id in seen:
                raise AgentRuntimeError("Benchmark case IDs must be unique safe identifiers.")
            seen.add(case_id)
            if not isinstance(item["input"], dict) or not isinstance(item["expected"], dict):
                raise AgentRuntimeError("Benchmark input and expected values must be JSON objects.")
            try:
                encoded = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise AgentRuntimeError("Benchmark case must contain finite JSON-compatible values.") from exc
            if len(encoded) > 24 * 1024:
                raise AgentRuntimeError("Benchmark case exceeds 24 KiB.")
            try:
                _reject_secret_keys(item)
            except ValueError as exc:
                raise AgentRuntimeError("Benchmark case contains a credential-like field.") from exc
            normalized.append({"case_id": case_id, "input": item["input"], "expected": item["expected"]})
        suite_bytes = json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        suite_digest = hashlib.sha256(suite_bytes).hexdigest()
        binding = self.runtime.get_binding(agent_package_key)
        connector_package_key = binding["connector_package_key"]
        sandbox_image_id = self.runtime.sandbox.status().get("image_id")
        benchmark_id = "bench_" + uuid.uuid4().hex
        results: list[dict[str, Any]] = []
        for item in normalized:
            started = time.monotonic()
            try:
                execution = self.runtime.run(agent_package_key, item["input"], expected_connector_package_key=connector_package_key)
                actual = execution["result"]
                passed = self._subset(actual, item["expected"])
                actual_bytes = json.dumps(actual, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                results.append({"case_id": item["case_id"], "status": "passed" if passed else "failed", "actual_sha256": hashlib.sha256(actual_bytes).hexdigest(), "duration_ms": round((time.monotonic() - started) * 1000, 3), "error_code": None if passed else "expectation_mismatch"})
            except (AgentRuntimeError, ValueError, TypeError):
                results.append({"case_id": item["case_id"], "status": "error", "actual_sha256": None, "duration_ms": round((time.monotonic() - started) * 1000, 3), "error_code": "runtime_error"})
        passed_count = sum(1 for item in results if item["status"] == "passed")
        failed_count = len(results) - passed_count
        score = round(passed_count * 100 / len(results), 2)
        with connect_sqlite(self.database) as conn:
            conn.execute("INSERT INTO agent_benchmark_runs(benchmark_id,agent_package_key,suite_sha256,total_cases,passed_cases,failed_cases,score,results_json,created_at,connector_package_key,sandbox_image_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (benchmark_id, agent_package_key, suite_digest, len(results), passed_count, failed_count, score, json.dumps(results, separators=(",", ":")), int(time.time()), connector_package_key, sandbox_image_id))
        return {"benchmark_id": benchmark_id, "agent_package_key": agent_package_key, "connector_package_key": connector_package_key, "sandbox_image_id": sandbox_image_id, "suite_sha256": suite_digest, "total_cases": len(results), "passed_cases": passed_count, "failed_cases": failed_count, "score": score, "results": results, "persisted_payloads": False}

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise AgentRuntimeError("limit must be between 1 and 200.")
        with connect_sqlite(self.database) as conn:
            rows = conn.execute("SELECT benchmark_id,agent_package_key,suite_sha256,total_cases,passed_cases,failed_cases,score,created_at,connector_package_key,sandbox_image_id FROM agent_benchmark_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        fields = ("benchmark_id", "agent_package_key", "suite_sha256", "total_cases", "passed_cases", "failed_cases", "score", "created_at", "connector_package_key", "sandbox_image_id")
        return [dict(zip(fields, row)) for row in rows]

    def compare(self, first_id: str, second_id: str) -> dict[str, Any]:
        if not isinstance(first_id, str) or not re.fullmatch(r"bench_[a-f0-9]{32}", first_id):
            raise AgentRuntimeError("First benchmark ID is invalid.")
        if not isinstance(second_id, str) or not re.fullmatch(r"bench_[a-f0-9]{32}", second_id):
            raise AgentRuntimeError("Second benchmark ID is invalid.")
        with connect_sqlite(self.database) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM agent_benchmark_runs WHERE benchmark_id IN (?,?)", (first_id, second_id)).fetchall()
        if len(rows) != 2:
            raise AgentRuntimeError("Both benchmark runs must exist.")
        by_id = {row["benchmark_id"]: row for row in rows}
        left, right = by_id[first_id], by_id[second_id]
        if left["agent_package_key"] != right["agent_package_key"] or left["suite_sha256"] != right["suite_sha256"]:
            raise AgentRuntimeError("Benchmarks can only be compared for the same agent and identical test suite.")
        left_results = {item["case_id"]: item for item in json.loads(left["results_json"])}
        right_results = {item["case_id"]: item for item in json.loads(right["results_json"])}
        changes = []
        for case_id in sorted(set(left_results) | set(right_results)):
            before = left_results.get(case_id, {}).get("status", "missing")
            after = right_results.get(case_id, {}).get("status", "missing")
            if before != after:
                changes.append({"case_id": case_id, "before": before, "after": after})
        return {
            "agent_package_key": left["agent_package_key"],
            "suite_sha256": left["suite_sha256"],
            "first": {"benchmark_id": first_id, "score": left["score"], "passed_cases": left["passed_cases"], "total_cases": left["total_cases"]},
            "second": {"benchmark_id": second_id, "score": right["score"], "passed_cases": right["passed_cases"], "total_cases": right["total_cases"]},
            "score_delta": round(float(right["score"]) - float(left["score"]), 2),
            "first_connector_package_key": left["connector_package_key"],
            "second_connector_package_key": right["connector_package_key"],
            "implementation_changed": left["connector_package_key"] != right["connector_package_key"],
            "sandbox_image_changed": left["sandbox_image_id"] != right["sandbox_image_id"],
            "changed_cases": changes,
        }
