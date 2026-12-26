from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import unicodedata
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .tool_contracts import validate_schema_definition, validate_tool_arguments
from .sqlite_utils import connect_sqlite


_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_STEP_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_JSON_BYTES = 256 * 1024
_MAX_SCHEMA_DEPTH = 8
_MAX_STEPS = 16
_MAX_RUNS = 1000

# These scopes are never made available through a user-authored composite.
# Other capabilities still require the invoking principal's original scopes
# at every child call; Superate never grants a capability on its own.
_FORBIDDEN_CHILD_SCOPES = frozenset({
    "credentials:manage", "approvals:review", "policy:manage", "policy:read",
    "cloud:manage", "federation:manage", "mesh:manage", 
    "changeguard:manage", 
    "selfaudit:read", "chat-bridge:manage",
})
_FORBIDDEN_CHILD_TOOLS = frozenset({
    "request_approval", 
})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _owner(principal: Any) -> str:
    return str(getattr(principal, "credential_id", None) or getattr(principal, "name", ""))


def _json_size(value: Any) -> int:
    return len(_canonical(value).encode("utf-8"))






class SuperateError(ValueError):
    """A Superate definition, version or execution is invalid."""


class SuperateService:
    """Governed user-defined tools composed from existing NODO capabilities.

    Superate intentionally does not import, eval, exec, or shell out to code
    authored by an agent. Definitions are declarative, immutable by version,
    principal-scoped, and every child operation is dispatched back through
    ToolService's normal authorization and validation path.
    """

    def __init__(
        self,
        database: Path,
        tool_definitions: list[dict[str, Any]],
        scope_map: dict[str, set[str]],
    ) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._definitions = {
            item["name"]: item for item in tool_definitions
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
        self._scope_map = {name: frozenset(scopes) for name, scopes in scope_map.items()}
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @contextmanager
    def _connection(self):
        """Close each SQLite connection after its transaction, including errors."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS superate_tools (
                    tool_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    current_version INTEGER NOT NULL DEFAULT 1,
                    published_version INTEGER,
                    status TEXT NOT NULL DEFAULT 'draft',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(owner_id, slug)
                );
                CREATE INDEX IF NOT EXISTS idx_superate_owner_status
                    ON superate_tools(owner_id, status, updated_at DESC);
                CREATE TABLE IF NOT EXISTS superate_versions (
                    tool_id TEXT NOT NULL REFERENCES superate_tools(tool_id),
                    version INTEGER NOT NULL,
                    definition_json TEXT NOT NULL,
                    definition_sha256 TEXT NOT NULL,
                    validation_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'draft',
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    PRIMARY KEY(tool_id, version)
                );
                CREATE TABLE IF NOT EXISTS superate_runs (
                    run_id TEXT PRIMARY KEY,
                    tool_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    owner_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    step_count INTEGER NOT NULL,
                    succeeded_steps INTEGER NOT NULL,
                    failed_step_id TEXT,
                    duration_ms REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_superate_runs_owner_tool
                    ON superate_runs(owner_id, tool_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS superate_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    event_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS superate_evaluations (
                    evaluation_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    cases_sha256 TEXT NOT NULL,
                    total_cases INTEGER NOT NULL,
                    passed_cases INTEGER NOT NULL,
                    failed_cases INTEGER NOT NULL,
                    pass_rate REAL NOT NULL,
                    min_pass_rate REAL NOT NULL,
                    duration_ms REAL NOT NULL,
                    recommendation TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    baseline_version INTEGER,
                    baseline_passed_cases INTEGER,
                    baseline_failed_cases INTEGER,
                    baseline_unavailable_cases INTEGER NOT NULL DEFAULT 0,
                    regression_cases INTEGER NOT NULL DEFAULT 0,
                    improvement_cases INTEGER NOT NULL DEFAULT 0,
                    regression_gate_passed INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS idx_superate_evaluations_owner_tool
                    ON superate_evaluations(owner_id, tool_id, created_at DESC);
            """)
            # Additive migration for installations created before v1.13.0.
            # Existing evaluation history remains intact and old rows retain
            # backward-compatible defaults (no baseline requested).
            existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(superate_evaluations)").fetchall()}
            migrations = {
                "baseline_version": "INTEGER",
                "baseline_passed_cases": "INTEGER",
                "baseline_failed_cases": "INTEGER",
                "baseline_unavailable_cases": "INTEGER NOT NULL DEFAULT 0",
                "regression_cases": "INTEGER NOT NULL DEFAULT 0",
                "improvement_cases": "INTEGER NOT NULL DEFAULT 0",
                "regression_gate_passed": "INTEGER NOT NULL DEFAULT 1",
                "definition_sha256": "TEXT NOT NULL DEFAULT ''",
                "baseline_definition_sha256": "TEXT NOT NULL DEFAULT ''",
                "evidence_sha256": "TEXT NOT NULL DEFAULT ''",
            }
            for column, declaration in migrations.items():
                if column not in existing_columns:
                    conn.execute(f"ALTER TABLE superate_evaluations ADD COLUMN {column} {declaration}")

    def _audit(self, owner_id: str, action: str, tool_id: str, version: int, metadata: dict[str, Any]) -> None:
        created_at = _now()
        event = {"owner_id": owner_id, "action": action, "tool_id": tool_id, "version": version, "metadata": metadata, "created_at": created_at}
        # BEGIN IMMEDIATE serializes head lookup + append across both threads
        # and separate NODO processes sharing this SQLite database.
        with self._lock, self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT record_hash FROM superate_audit WHERE owner_id=? ORDER BY id DESC LIMIT 1", (owner_id,)).fetchone()
            previous = str(row["record_hash"]) if row else "0" * 64
            digest = hashlib.sha256((previous + _canonical(event)).encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO superate_audit(owner_id,action,tool_id,version,event_json,previous_hash,record_hash,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (owner_id, action, tool_id, version, _canonical(event), previous, digest, created_at),
            )

    def verify_audit(self, owner_id: str | None = None) -> dict[str, Any]:
        """Verify one principal's chain, or all independent principal chains.

        Audit chains are deliberately partitioned by owner so one tenant cannot
        influence another tenant's ledger head or integrity result.
        """
        with self._connection() as conn:
            if owner_id is None:
                rows = conn.execute("SELECT * FROM superate_audit ORDER BY id ASC").fetchall()
            else:
                rows = conn.execute("SELECT * FROM superate_audit WHERE owner_id=? ORDER BY id ASC", (owner_id,)).fetchall()
        previous_by_owner: dict[str, str] = {}
        for row in rows:
            current_owner = str(row["owner_id"])
            previous = previous_by_owner.get(current_owner, "0" * 64)
            try:
                event = json.loads(row["event_json"])
                expected = hashlib.sha256((previous + _canonical(event)).encode("utf-8")).hexdigest()
            except (ValueError, TypeError):
                return {"status": "invalid", "checked": len(rows), "failed_record": row["id"]}
            if row["previous_hash"] != previous or row["record_hash"] != expected or event.get("owner_id") != current_owner:
                return {"status": "invalid", "checked": len(rows), "failed_record": row["id"]}
            previous_by_owner[current_owner] = expected
        result: dict[str, Any] = {"status": "valid", "checked": len(rows)}
        if owner_id is not None:
            result["head_sha256"] = previous_by_owner.get(owner_id)
        else:
            result["head_sha256_by_owner"] = previous_by_owner
        return result

    def _allowed_child(self, tool_name: str) -> bool:
        if not isinstance(tool_name, str) or not _TOOL_RE.fullmatch(tool_name):
            return False
        if tool_name not in self._definitions or tool_name in _FORBIDDEN_CHILD_TOOLS:
            return False
        if tool_name.startswith("nodo_superate_") or tool_name.startswith("superate_"):
            return False
        required = self._scope_map.get(tool_name)
        if required is None or not required:
            return False
        return not bool(required & _FORBIDDEN_CHILD_SCOPES)

    @staticmethod
    def _schema_depth(schema: dict[str, Any], depth: int = 0) -> int:
        if depth > _MAX_SCHEMA_DEPTH:
            raise SuperateError(f"Input schema exceeds {_MAX_SCHEMA_DEPTH} nesting levels.")
        maximum = depth
        for child in (schema.get("properties") or {}).values():
            if isinstance(child, dict):
                maximum = max(maximum, SuperateService._schema_depth(child, depth + 1))
        if isinstance(schema.get("items"), dict):
            maximum = max(maximum, SuperateService._schema_depth(schema["items"], depth + 1))
        return maximum

    def _validate_definition(self, definition: dict[str, Any]) -> dict[str, Any]:
        issues: list[dict[str, str]] = []
        schema = definition.get("input_schema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            raise SuperateError("input_schema must be a JSON Schema object with type='object'.")
        if schema.get("additionalProperties") is not False:
            raise SuperateError("input_schema must set additionalProperties=false to prevent undeclared parameters.")
        issues.extend(validate_schema_definition(schema))
        self._schema_depth(schema)
        properties = schema.get("properties", {})
        if len(properties) > 32:
            issues.append({"code": "too_many_properties", "path": "$.input_schema.properties", "message": "At most 32 input properties are allowed."})
        steps = definition.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= _MAX_STEPS:
            issues.append({"code": "invalid_steps", "path": "$.steps", "message": f"A tool must contain 1 to {_MAX_STEPS} steps."})
            steps = []
        seen: set[str] = set()
        required_scopes: set[str] = set()
        step_ids: list[str] = []
        for index, step in enumerate(steps):
            path = f"$.steps[{index}]"
            if not isinstance(step, dict) or set(step) - {"id", "tool", "arguments"}:
                issues.append({"code": "invalid_step", "path": path, "message": "Each step must contain only id, tool and arguments."})
                continue
            step_id = step.get("id")
            tool_name = step.get("tool")
            arguments = step.get("arguments")
            if not isinstance(step_id, str) or not _STEP_RE.fullmatch(step_id) or step_id in seen:
                issues.append({"code": "invalid_step_id", "path": f"{path}.id", "message": "Step IDs must be unique lowercase identifiers."})
            else:
                seen.add(step_id)
                step_ids.append(step_id)
            if not isinstance(tool_name, str) or not self._allowed_child(tool_name):
                issues.append({"code": "tool_not_allowed", "path": f"{path}.tool", "message": "Step references a tool outside Superate's composable allow-list."})
            else:
                required_scopes.update(self._scope_map[tool_name])
                tool_schema = self._definitions[tool_name].get("inputSchema", {})
                tool_properties = tool_schema.get("properties", {}) if isinstance(tool_schema, dict) else {}
                tool_required = set(tool_schema.get("required", [])) if isinstance(tool_schema, dict) else set()
                if not isinstance(arguments, dict):
                    issues.append({"code": "invalid_arguments", "path": f"{path}.arguments", "message": "Step arguments must be an object."})
                else:
                    unknown = set(arguments) - set(tool_properties)
                    missing = tool_required - set(arguments)
                    if unknown:
                        issues.append({"code": "unknown_child_arguments", "path": f"{path}.arguments", "message": f"Unknown child arguments: {', '.join(sorted(unknown))}."})
                    if missing:
                        issues.append({"code": "missing_child_arguments", "path": f"{path}.arguments", "message": f"Missing child arguments: {', '.join(sorted(missing))}."})
                    issues.extend(self._validate_references(arguments, properties, seen - {step_id}, f"{path}.arguments"))
        return {
            "valid": not issues,
            "issues": issues[:80],
            "step_count": len(steps),
            "required_scopes": sorted(required_scopes),
            "child_tools": sorted({step.get("tool") for step in steps if isinstance(step, dict) and isinstance(step.get("tool"), str)}),
            "execution_model": "declarative_native_tool_composition",
            "arbitrary_code_execution": False,
        }

    def _validate_references(self, value: Any, input_properties: dict[str, Any], previous_steps: set[str], path: str) -> list[dict[str, str]]:
        issues: list[dict[str, str]] = []
        if isinstance(value, dict):
            if "$input" in value:
                if set(value) != {"$input"} or not isinstance(value["$input"], str) or value["$input"] not in input_properties:
                    issues.append({"code": "invalid_input_reference", "path": path, "message": "Input reference must point to a declared input property."})
                return issues
            if "$step" in value:
                if set(value) - {"$step", "path"} or not isinstance(value["$step"], str) or value["$step"] not in previous_steps:
                    issues.append({"code": "invalid_step_reference", "path": path, "message": "Step reference must point to an earlier step."})
                if "path" in value and (not isinstance(value["path"], str) or len(value["path"]) > 160 or value["path"].startswith(".") or ".." in value["path"].split(".")):
                    issues.append({"code": "invalid_step_path", "path": path, "message": "Step result path is invalid."})
                return issues
            for key, child in value.items():
                if any(term in str(key).lower() for term in ("password", "secret", "api_key", "access_token", "refresh_token")):
                    issues.append({"code": "sensitive_literal", "path": f"{path}.{key}", "message": "Secrets must be supplied at call time, never embedded in a saved tool."})
                issues.extend(self._validate_references(child, input_properties, previous_steps, f"{path}.{key}"))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                issues.extend(self._validate_references(child, input_properties, previous_steps, f"{path}[{index}]"))
        elif isinstance(value, str) and len(value) > 8192:
            issues.append({"code": "literal_too_large", "path": path, "message": "Literal values are limited to 8192 characters."})
        return issues

    def create(self, owner_id: str, actor: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(owner_id, str) or not owner_id or len(owner_id) > 160:
            raise SuperateError("Invalid owner identity.")
        slug = payload.get("slug")
        title = payload.get("title")
        description = payload.get("description", "")
        if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug):
            raise SuperateError("slug must be a lowercase identifier (2-32 characters).")
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 100:
            raise SuperateError("title must contain 1-100 characters.")
        if not isinstance(description, str) or len(description) > 1000:
            raise SuperateError("description must contain at most 1000 characters.")
        definition = {"input_schema": payload.get("input_schema"), "steps": payload.get("steps")}
        if _json_size(definition) > _MAX_JSON_BYTES:
            raise SuperateError("Tool definition exceeds 256 KiB.")
        validation = self._validate_definition(definition)
        tool_id = "sup_" + uuid.uuid4().hex[:16]
        now = _now()
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        with self._lock, self._connection() as conn:
            existing_count = conn.execute("SELECT COUNT(*) AS n FROM superate_tools WHERE owner_id=? AND status!='archived'", (owner_id,)).fetchone()["n"]
            if int(existing_count) >= 100:
                raise SuperateError("A principal can keep at most 100 active Superate tools. Archive unused tools first.")
            try:
                conn.execute(
                    "INSERT INTO superate_tools(tool_id,owner_id,slug,title,description,current_version,status,created_at,updated_at) VALUES(?,?,?,?,?,1,'draft',?,?)",
                    (tool_id, owner_id, slug, title.strip(), description.strip(), now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise SuperateError("A tool with this slug already exists for this principal.") from exc
            conn.execute(
                "INSERT INTO superate_versions(tool_id,version,definition_json,definition_sha256,validation_json,status,created_at,created_by) VALUES(?,?,?,?,?,'draft',?,?)",
                (tool_id, 1, _canonical(definition), digest, _canonical(validation), now, actor[:120]),
            )
        self._audit(owner_id, "created", tool_id, 1, {"slug": slug, "step_count": validation["step_count"]})
        return {"tool_id": tool_id, "slug": slug, "title": title.strip(), "version": 1, "status": "draft", "validation": validation}

    def _get(self, tool_id: str, owner_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        if not isinstance(tool_id, str) or not re.fullmatch(r"sup_[a-f0-9]{16}", tool_id):
            raise SuperateError("Invalid Superate tool ID.")
        with self._connection() as conn:
            tool = conn.execute("SELECT * FROM superate_tools WHERE tool_id=? AND owner_id=?", (tool_id, owner_id)).fetchone()
            if not tool:
                raise SuperateError("Superate tool was not found for this principal.")
            version = conn.execute("SELECT * FROM superate_versions WHERE tool_id=? AND version=?", (tool_id, tool["current_version"])).fetchone()
        if not version:
            raise SuperateError("Superate version metadata is missing.")
        return dict(tool), dict(version)

    def validate(self, tool_id: str, owner_id: str) -> dict[str, Any]:
        tool, version = self._get(tool_id, owner_id)
        definition = json.loads(version["definition_json"])
        validation = self._validate_definition(definition)
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        if digest != version["definition_sha256"]:
            raise SuperateError("Version integrity check failed.")
        with self._connection() as conn:
            conn.execute("UPDATE superate_versions SET validation_json=? WHERE tool_id=? AND version=?", (_canonical(validation), tool_id, tool["current_version"]))
        return {"tool_id": tool_id, "slug": tool["slug"], "version": tool["current_version"], "status": "valid" if validation["valid"] else "invalid", "validation": validation, "content_sha256": digest}

    def publish(self, tool_id: str, owner_id: str, scopes: frozenset[str], expected_version: int | None = None) -> dict[str, Any]:
        tool, version = self._get(tool_id, owner_id)
        version_no = int(tool["current_version"])
        if expected_version is not None and (isinstance(expected_version, bool) or expected_version != version_no):
            raise SuperateError("Draft version changed; publication refused.")
        definition = json.loads(version["definition_json"])
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        if digest != version["definition_sha256"]:
            raise SuperateError("Draft version integrity check failed; publication refused.")
        validation = self._validate_definition(definition)
        if not validation["valid"]:
            raise SuperateError("Tool cannot be published: validation failed.")
        missing = set(validation["required_scopes"]) - set(scopes)
        if missing:
            raise PermissionError("Publishing requires the child-tool scopes: " + ", ".join(sorted(missing)))
        with self._lock, self._connection() as conn:
            # Serialize the publication transition and re-check the exact version
            # under a SQLite write lock. This closes the update/publish race.
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT current_version FROM superate_tools WHERE tool_id=? AND owner_id=?", (tool_id, owner_id)).fetchone()
            if not current or int(current["current_version"]) != version_no:
                raise SuperateError("Draft version changed during publication; retry after evaluating the current version.")
            if expected_version is not None and int(current["current_version"]) != expected_version:
                raise SuperateError("Draft version changed during promotion; publication refused.")
            updated_version = conn.execute(
                "UPDATE superate_versions SET status='published',validation_json=? WHERE tool_id=? AND version=? AND definition_sha256=?",
                (_canonical(validation), tool_id, version_no, version["definition_sha256"]),
            )
            updated_tool = conn.execute(
                "UPDATE superate_tools SET published_version=?,status='published',updated_at=? WHERE tool_id=? AND owner_id=? AND current_version=?",
                (version_no, _now(), tool_id, owner_id, version_no),
            )
            if updated_version.rowcount != 1 or updated_tool.rowcount != 1:
                raise SuperateError("Publication state changed concurrently; no version was promoted.")
        self._audit(owner_id, "published", tool_id, version_no, {"tool_name": self.tool_name(tool)})
        return {"tool_id": tool_id, "tool_name": self.tool_name(tool), "version": version_no, "status": "published", "required_scopes": validation["required_scopes"], "content_sha256": version["definition_sha256"]}

    @staticmethod
    def tool_name(tool: dict[str, Any]) -> str:
        return f"superate_{tool['slug']}_{tool['tool_id'][-8:]}"

    def list_tools(self, owner_id: str, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if status not in {None, "draft", "published", "archived"}:
            raise SuperateError("status must be draft, published, archived or omitted.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SuperateError("limit must be between 1 and 100.")
        query = "SELECT * FROM superate_tools WHERE owner_id=?"
        params: list[Any] = [owner_id]
        if status:
            query += " AND status=?"
            params.append(status)
        query += " ORDER BY updated_at DESC LIMIT ?"
        params.append(limit)
        with self._connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [{"tool_id": row["tool_id"], "tool_name": self.tool_name(dict(row)), "slug": row["slug"], "title": row["title"], "description": row["description"], "version": row["current_version"], "published_version": row["published_version"], "status": row["status"], "updated_at": row["updated_at"]} for row in rows]

    def list_published_definitions(self, owner_id: str, scopes: frozenset[str]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for item in self.list_tools(owner_id, status="published", limit=100):
            tool, _current = self._get(item["tool_id"], owner_id)
            published_version = int(tool["published_version"] or 0)
            with self._connection() as conn:
                row = conn.execute("SELECT * FROM superate_versions WHERE tool_id=? AND version=? AND status='published'", (item["tool_id"], published_version)).fetchone()
            if not row:
                continue
            version = dict(row)
            definition = json.loads(version["definition_json"])
            digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
            if digest != version["definition_sha256"]:
                continue
            validation = self._validate_definition(definition)
            if not validation["valid"] or not set(validation["required_scopes"]).issubset(scopes):
                continue
            result.append({
                "name": self.tool_name(tool),
                "description": f"Herramienta creada con NODO Superate. {tool['description']} (v{tool['published_version'] or tool['current_version']}; composición declarativa).",
                "inputSchema": definition["input_schema"],
            })
        return result

    def _resolve(self, value: Any, inputs: dict[str, Any], step_outputs: dict[str, Any]) -> Any:
        if isinstance(value, dict):
            if set(value) == {"$input"}:
                return inputs[value["$input"]]
            if set(value).issubset({"$step", "path"}) and "$step" in value:
                current: Any = step_outputs[value["$step"]]
                path = value.get("path", "")
                for segment in path.split(".") if path else []:
                    if isinstance(current, dict) and segment in current:
                        current = current[segment]
                    elif isinstance(current, list) and segment.isdigit() and int(segment) < len(current):
                        current = current[int(segment)]
                    else:
                        raise SuperateError(f"Step output path '{path}' does not exist.")
                return current
            return {key: self._resolve(child, inputs, step_outputs) for key, child in value.items()}
        if isinstance(value, list):
            return [self._resolve(child, inputs, step_outputs) for child in value]
        return value

    def _execute_loaded(
        self,
        tool: dict[str, Any],
        version_no: int,
        definition: dict[str, Any],
        owner_id: str,
        inputs: dict[str, Any],
        scopes: frozenset[str],
        call_child: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        validation = self._validate_definition(definition)
        if not validation["valid"]:
            raise SuperateError("Tool definition is no longer valid.")
        missing = set(validation["required_scopes"]) - set(scopes)
        if missing:
            raise PermissionError("Tool execution requires child-tool scopes: " + ", ".join(sorted(missing)))
        validate_tool_arguments(self.tool_name(tool), inputs, {"inputSchema": definition["input_schema"]})
        run_id = "suprun_" + uuid.uuid4().hex[:16]
        started = datetime.now(timezone.utc)
        outputs: dict[str, Any] = {}
        succeeded = 0
        failed_step: str | None = None
        status = "completed"
        error_type: str | None = None
        for step in definition["steps"]:
            try:
                resolved = self._resolve(step["arguments"], inputs, outputs)
                result = call_child(step["tool"], resolved)
                if isinstance(result, dict) and result.get("ok") is False:
                    raise SuperateError(f"Child tool '{step['tool']}' reported failure.")
                outputs[step["id"]] = result
                succeeded += 1
            except Exception as exc:
                failed_step = step["id"]
                status = "failed"
                error_type = type(exc).__name__
                break
        duration_ms = round((datetime.now(timezone.utc) - started).total_seconds() * 1000, 2)
        created_at = _now()
        with self._connection() as conn:
            conn.execute(
                "INSERT INTO superate_runs(run_id,tool_id,version,owner_id,status,step_count,succeeded_steps,failed_step_id,duration_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, tool["tool_id"], version_no, owner_id, status, len(definition["steps"]), succeeded, failed_step, duration_ms, created_at),
            )
            conn.execute(
                "DELETE FROM superate_runs WHERE owner_id=? AND run_id NOT IN (SELECT run_id FROM superate_runs WHERE owner_id=? ORDER BY created_at DESC LIMIT ?)",
                (owner_id, owner_id, _MAX_RUNS),
            )
        self._audit(
            owner_id,
            "run_completed" if status == "completed" else "run_failed",
            tool["tool_id"],
            version_no,
            {"run_id": run_id, "status": status, "succeeded_steps": succeeded, "step_count": len(definition["steps"]), "failed_step_id": failed_step},
        )
        response: dict[str, Any] = {
            "run_id": run_id,
            "tool_id": tool["tool_id"],
            "tool_name": self.tool_name(tool),
            "version": version_no,
            "status": status,
            "step_count": len(definition["steps"]),
            "succeeded_steps": succeeded,
            "duration_ms": duration_ms,
            "steps": [{"id": step_id, "status": "completed"} for step_id in outputs],
        }
        if failed_step:
            response["failed_step_id"] = failed_step
            response["error_type"] = error_type
        else:
            response["result"] = outputs[definition["steps"][-1]["id"]]
        return response

    def execute(self, tool_id: str, owner_id: str, inputs: dict[str, Any], scopes: frozenset[str], call_child: Callable[[str, dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        tool, _current = self._get(tool_id, owner_id)
        if tool["status"] != "published" or not tool["published_version"]:
            raise SuperateError("Only published tools can be executed.")
        version_no = int(tool["published_version"])
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM superate_versions WHERE tool_id=? AND version=? AND status='published'", (tool_id, version_no)).fetchone()
        if not row:
            raise SuperateError("Published version is unavailable.")
        version = dict(row)
        definition = json.loads(version["definition_json"])
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        if digest != version["definition_sha256"]:
            raise SuperateError("Published version integrity check failed.")
        return self._execute_loaded(tool, version_no, definition, owner_id, inputs, scopes, call_child)

    def execute_draft(self, tool_id: str, owner_id: str, inputs: dict[str, Any], scopes: frozenset[str], call_child: Callable[[str, dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        """Execute only the current draft for evaluation; drafts never enter MCP discovery."""
        tool, version = self._get(tool_id, owner_id)
        if tool["status"] != "draft" or version["status"] != "draft":
            raise SuperateError("Only the current draft version can be evaluated before publication.")
        definition = json.loads(version["definition_json"])
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        if digest != version["definition_sha256"]:
            raise SuperateError("Draft version integrity check failed.")
        return self._execute_loaded(tool, int(version["version"]), definition, owner_id, inputs, scopes, call_child)





    def evolution_report(self, tool_id: str, owner_id: str, limit: int = 20) -> dict[str, Any]:
        self._get(tool_id, owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise SuperateError("limit must be between 1 and 50.")
        with self._connection() as conn:
            rows = conn.execute("SELECT evaluation_id,version,cases_sha256,total_cases,passed_cases,failed_cases,pass_rate,min_pass_rate,duration_ms,recommendation,created_at,baseline_version,baseline_passed_cases,baseline_failed_cases,baseline_unavailable_cases,regression_cases,improvement_cases,regression_gate_passed FROM superate_evaluations WHERE owner_id=? AND tool_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?", (owner_id, tool_id, limit)).fetchall()
        evaluations = [dict(row) for row in rows]
        comparison = None
        if len(evaluations) >= 2:
            latest, previous = evaluations[0], evaluations[1]
            same_test_set = latest["cases_sha256"] == previous["cases_sha256"] and latest["total_cases"] == previous["total_cases"]
            same_baseline = latest.get("baseline_version") == previous.get("baseline_version")
            if same_test_set and same_baseline:
                comparison = {
                    "same_test_set": True,
                    "same_baseline": True,
                    "pass_rate_delta": round(latest["pass_rate"] - previous["pass_rate"], 4),
                    "duration_delta_ms": round(latest["duration_ms"] - previous["duration_ms"], 2),
                    "regression_delta": int(latest.get("regression_cases") or 0) - int(previous.get("regression_cases") or 0),
                    "improvement_delta": int(latest.get("improvement_cases") or 0) - int(previous.get("improvement_cases") or 0),
                    "previous_version": previous["version"],
                    "current_version": latest["version"],
                    "baseline_version": latest.get("baseline_version"),
                }
            else:
                comparison = {
                    "same_test_set": same_test_set,
                    "same_baseline": same_baseline,
                    "note": "Metrics are not directly comparable because the test set or regression baseline changed.",
                }
        return {"tool_id": tool_id, "evaluations": evaluations, "comparison": comparison, "promotion_rule": "Promotion requires a passing current-draft evaluation; when a baseline is specified, it must also be executable and show zero regressions. Publication remains a separate explicit action."}

    def compare_evaluations(self, tool_id: str, owner_id: str,
                            reference_evaluation_id: str, candidate_evaluation_id: str) -> dict[str, Any]:
        """Compare two saved runs only when they used the exact same case suite."""
        self._get(tool_id, owner_id)
        for name, value in (("reference_evaluation_id", reference_evaluation_id),
                            ("candidate_evaluation_id", candidate_evaluation_id)):
            if not isinstance(value, str) or not re.fullmatch(r"supeval_[a-f0-9]{16}", value):
                raise SuperateError(f"{name} is invalid.")
        if reference_evaluation_id == candidate_evaluation_id:
            raise SuperateError("Reference and candidate evaluations must be different runs.")
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT evaluation_id,version,cases_sha256,total_cases,passed_cases,failed_cases,"
                "pass_rate,min_pass_rate,duration_ms,recommendation,created_at,baseline_version,"
                "baseline_passed_cases,baseline_failed_cases,baseline_unavailable_cases,"
                "regression_cases,improvement_cases,regression_gate_passed "
                "FROM superate_evaluations WHERE owner_id=? AND tool_id=? AND evaluation_id IN (?,?)",
                (owner_id, tool_id, reference_evaluation_id, candidate_evaluation_id),
            ).fetchall()
        by_id = {str(row["evaluation_id"]): dict(row) for row in rows}
        if reference_evaluation_id not in by_id or candidate_evaluation_id not in by_id:
            raise SuperateError("One or both evaluation runs were not found for this principal and tool.")
        reference = by_id[reference_evaluation_id]
        candidate = by_id[candidate_evaluation_id]
        same_suite = (reference["cases_sha256"] == candidate["cases_sha256"]
                      and int(reference["total_cases"]) == int(candidate["total_cases"]))
        same_baseline = reference.get("baseline_version") == candidate.get("baseline_version")
        if not same_suite:
            return {
                "schema": "nodo.superate.benchmark-comparison.v1",
                "tool_id": tool_id,
                "comparable": False,
                "reason": "test_suite_mismatch",
                "reference": {key: reference[key] for key in ("evaluation_id", "version", "cases_sha256", "total_cases", "pass_rate", "duration_ms", "created_at")},
                "candidate": {key: candidate[key] for key in ("evaluation_id", "version", "cases_sha256", "total_cases", "pass_rate", "duration_ms", "created_at")},
                "raw_cases_or_outputs_returned": False,
                "recommendation": "Rerun both versions with the exact same test cases before comparing outcomes.",
            }
        duration_reference = float(reference["duration_ms"])
        duration_candidate = float(candidate["duration_ms"])
        duration_delta = round(duration_candidate - duration_reference, 2)
        speed_change = (round((duration_reference - duration_candidate) / duration_reference, 4)
                        if duration_reference > 0 else None)
        return {
            "schema": "nodo.superate.benchmark-comparison.v1",
            "tool_id": tool_id,
            "comparable": True,
            "reference": {key: reference[key] for key in ("evaluation_id", "version", "cases_sha256", "total_cases", "passed_cases", "failed_cases", "pass_rate", "min_pass_rate", "duration_ms", "recommendation", "created_at", "baseline_version", "regression_cases", "improvement_cases")},
            "candidate": {key: candidate[key] for key in ("evaluation_id", "version", "cases_sha256", "total_cases", "passed_cases", "failed_cases", "pass_rate", "min_pass_rate", "duration_ms", "recommendation", "created_at", "baseline_version", "regression_cases", "improvement_cases")},
            "delta": {
                "pass_rate": round(float(candidate["pass_rate"]) - float(reference["pass_rate"]), 4),
                "passed_cases": int(candidate["passed_cases"]) - int(reference["passed_cases"]),
                "failed_cases": int(candidate["failed_cases"]) - int(reference["failed_cases"]),
                "duration_ms": duration_delta,
                "relative_speed_change": speed_change,
                "regression_cases": int(candidate.get("regression_cases") or 0) - int(reference.get("regression_cases") or 0),
                "improvement_cases": int(candidate.get("improvement_cases") or 0) - int(reference.get("improvement_cases") or 0),
            },
            "controls": {
                "same_test_suite": True,
                "same_regression_baseline": same_baseline,
                "same_acceptance_threshold": float(reference["min_pass_rate"]) == float(candidate["min_pass_rate"]),
                "deterministic_side_effect_free_child_tool_allowlist": True,
                "raw_cases_or_outputs_returned": False,
                "statistical_significance_claimed": False,
            },
            "interpretation": "Aggregate paired-run comparison, not a universal model benchmark or proof of causal improvement.",
        }

    def version_diff(self, tool_id: str, owner_id: str, from_version: int, to_version: int) -> dict[str, Any]:
        """Return a privacy-preserving structural diff between immutable versions.

        Values and descriptions are never returned; only paths, JSON types and
        hashes are exposed. This is an inspection aid, not a semantic proof of
        backward compatibility.
        """
        self._get(tool_id, owner_id)  # enforce ownership before version lookup
        for value, field in ((from_version, "from_version"), (to_version, "to_version")):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10000:
                raise SuperateError(f"{field} must be an integer from 1 to 10000.")
        if from_version == to_version:
            raise SuperateError("from_version and to_version must be different.")
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT v.version,v.definition_json,v.definition_sha256,v.status,v.created_at "
                "FROM superate_versions v JOIN superate_tools t ON t.tool_id=v.tool_id "
                "WHERE v.tool_id=? AND t.owner_id=? AND v.version IN (?,?)",
                (tool_id, owner_id, from_version, to_version),
            ).fetchall()
        versions = {int(row["version"]): dict(row) for row in rows}
        if from_version not in versions or to_version not in versions:
            raise SuperateError("One or both requested versions do not exist for this principal.")
        decoded: dict[int, dict[str, Any]] = {}
        for number, row in versions.items():
            try:
                definition = json.loads(row["definition_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise SuperateError(f"Version {number} definition is not valid JSON.") from exc
            digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
            if digest != row["definition_sha256"]:
                raise SuperateError(f"Version {number} integrity check failed.")
            decoded[number] = definition

        changes: list[dict[str, Any]] = []
        truncated = False
        def kind(value: Any) -> str:
            if value is None: return "null"
            if isinstance(value, bool): return "boolean"
            if isinstance(value, dict): return "object"
            if isinstance(value, list): return "array"
            if isinstance(value, (int, float)): return "number"
            if isinstance(value, str): return "string"
            return "unknown"
        def walk(left: Any, right: Any, path: str) -> None:
            nonlocal truncated
            if len(changes) >= 200:
                truncated = True
                return
            if type(left) is not type(right):
                changes.append({"path": path or "$", "change_kind": "type_changed", "from_type": kind(left), "to_type": kind(right),
                                "from_value_sha256": hashlib.sha256(_canonical(left).encode()).hexdigest(),
                                "to_value_sha256": hashlib.sha256(_canonical(right).encode()).hexdigest()})
                return
            if isinstance(left, dict):
                for key in sorted(set(left) | set(right)):
                    child = f"{path}.{key}" if path else key
                    if key not in left:
                        changes.append({"path": child, "change_kind": "added", "to_type": kind(right[key]),
                                        "to_value_sha256": hashlib.sha256(_canonical(right[key]).encode()).hexdigest()})
                    elif key not in right:
                        changes.append({"path": child, "change_kind": "removed", "from_type": kind(left[key]),
                                        "from_value_sha256": hashlib.sha256(_canonical(left[key]).encode()).hexdigest()})
                    else:
                        walk(left[key], right[key], child)
                    if len(changes) >= 200:
                        truncated = bool(set(left) | set(right))
                        return
            elif isinstance(left, list):
                for index in range(max(len(left), len(right))):
                    child = f"{path}[{index}]"
                    if index >= len(left):
                        changes.append({"path": child, "change_kind": "added", "to_type": kind(right[index]),
                                        "to_value_sha256": hashlib.sha256(_canonical(right[index]).encode()).hexdigest()})
                    elif index >= len(right):
                        changes.append({"path": child, "change_kind": "removed", "from_type": kind(left[index]),
                                        "from_value_sha256": hashlib.sha256(_canonical(left[index]).encode()).hexdigest()})
                    else:
                        walk(left[index], right[index], child)
                    if len(changes) >= 200:
                        truncated = index + 1 < max(len(left), len(right))
                        return
            elif left != right:
                changes.append({"path": path or "$", "change_kind": "changed", "from_type": kind(left), "to_type": kind(right),
                                "from_value_sha256": hashlib.sha256(_canonical(left).encode()).hexdigest(),
                                "to_value_sha256": hashlib.sha256(_canonical(right).encode()).hexdigest()})
        before, after = decoded[from_version], decoded[to_version]
        walk(before, after, "")
        breaking: list[str] = []
        old_schema = before.get("input_schema", {}) if isinstance(before, dict) else {}
        new_schema = after.get("input_schema", {}) if isinstance(after, dict) else {}
        old_props = old_schema.get("properties", {}) if isinstance(old_schema, dict) else {}
        new_props = new_schema.get("properties", {}) if isinstance(new_schema, dict) else {}
        old_required = set(old_schema.get("required", [])) if isinstance(old_schema, dict) else set()
        new_required = set(new_schema.get("required", [])) if isinstance(new_schema, dict) else set()
        if set(old_props) - set(new_props): breaking.append("input_properties_removed")
        if new_required - old_required: breaking.append("new_required_inputs")
        for name in set(old_props) & set(new_props):
            if isinstance(old_props[name], dict) and isinstance(new_props[name], dict) and old_props[name].get("type") != new_props[name].get("type"):
                breaking.append("input_property_type_changed")
                break
        old_steps, new_steps = before.get("steps", []), after.get("steps", [])
        if isinstance(old_steps, list) and isinstance(new_steps, list) and len(new_steps) < len(old_steps):
            breaking.append("steps_removed")
        diff_digest = hashlib.sha256(_canonical({"tool_id": tool_id, "from_version": from_version,
            "to_version": to_version, "changes": changes, "truncated": truncated}).encode()).hexdigest()
        return {
            "tool_id": tool_id, "from_version": from_version, "to_version": to_version,
            "from_status": versions[from_version]["status"], "to_status": versions[to_version]["status"],
            "from_definition_sha256": versions[from_version]["definition_sha256"],
            "to_definition_sha256": versions[to_version]["definition_sha256"],
            "change_count": len(changes), "changes": changes, "truncated": truncated,
            "breaking_change_likely": bool(breaking), "breaking_change_indicators": sorted(set(breaking)),
            "diff_sha256": diff_digest,
            "privacy": "Only structural paths, JSON types and value hashes are returned; definition values, descriptions and prompts are omitted.",
            "compatibility_proof": False,
        }

    def update(self, tool_id: str, owner_id: str, actor: str, payload: dict[str, Any]) -> dict[str, Any]:
        tool, _ = self._get(tool_id, owner_id)
        definition = {"input_schema": payload.get("input_schema"), "steps": payload.get("steps")}
        if _json_size(definition) > _MAX_JSON_BYTES:
            raise SuperateError("Tool definition exceeds 256 KiB.")
        validation = self._validate_definition(definition)
        next_version = int(tool["current_version"]) + 1
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        now = _now()
        with self._lock, self._connection() as conn:
            conn.execute("INSERT INTO superate_versions(tool_id,version,definition_json,definition_sha256,validation_json,status,created_at,created_by) VALUES(?,?,?,?,?,'draft',?,?)", (tool_id, next_version, _canonical(definition), digest, _canonical(validation), now, actor[:120]))
            conn.execute("UPDATE superate_tools SET current_version=?,status='draft',updated_at=? WHERE tool_id=? AND owner_id=?", (next_version, now, tool_id, owner_id))
        self._audit(owner_id, "updated", tool_id, next_version, {"step_count": validation["step_count"]})
        return {"tool_id": tool_id, "version": next_version, "status": "draft", "validation": validation}

    def rollback(self, tool_id: str, target_version: int, owner_id: str) -> dict[str, Any]:
        tool, _ = self._get(tool_id, owner_id)
        if isinstance(target_version, bool) or not isinstance(target_version, int) or target_version < 1:
            raise SuperateError("target_version must be a positive integer.")
        with self._connection() as conn:
            version = conn.execute("SELECT * FROM superate_versions WHERE tool_id=? AND version=? AND status='published'", (tool_id, target_version)).fetchone()
        if not version:
            raise SuperateError("Rollback target must be an existing published version.")
        definition = json.loads(version["definition_json"])
        digest = hashlib.sha256(_canonical(definition).encode("utf-8")).hexdigest()
        if digest != version["definition_sha256"]:
            raise SuperateError("Rollback target integrity check failed.")
        validation = self._validate_definition(definition)
        if not validation["valid"]:
            raise SuperateError("Rollback target no longer passes validation.")
        with self._connection() as conn:
            conn.execute("UPDATE superate_tools SET published_version=?,status='published',updated_at=? WHERE tool_id=? AND owner_id=?", (target_version, _now(), tool_id, owner_id))
        self._audit(owner_id, "rollback", tool_id, target_version, {"from_version": tool["published_version"]})
        return {"tool_id": tool_id, "version": target_version, "status": "published", "rolled_back": True}

    def archive(self, tool_id: str, owner_id: str) -> dict[str, Any]:
        tool, _ = self._get(tool_id, owner_id)
        with self._connection() as conn:
            conn.execute("UPDATE superate_tools SET status='archived',updated_at=? WHERE tool_id=? AND owner_id=?", (_now(), tool_id, owner_id))
        self._audit(owner_id, "archived", tool_id, int(tool["current_version"]), {})
        return {"tool_id": tool_id, "status": "archived"}

    def history(self, tool_id: str, owner_id: str, limit: int = 50) -> list[dict[str, Any]]:
        self._get(tool_id, owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SuperateError("limit must be between 1 and 100.")
        with self._connection() as conn:
            rows = conn.execute("SELECT run_id,version,status,step_count,succeeded_steps,failed_step_id,duration_ms,created_at FROM superate_runs WHERE owner_id=? AND tool_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?", (owner_id, tool_id, limit)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _capability_tokens(value: str) -> set[str]:
        normalized = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii").lower()
        stopwords = {"para", "con", "por", "que", "una", "uno", "del", "las", "los", "the", "and", "for", "with", "from", "this", "that", "into", "make", "need", "want", "create", "build"}
        return {word for word in re.findall(r"[a-z0-9_]{3,}", normalized) if word not in stopwords}

    def capability_plan(self, goal: str, limit: int = 8) -> dict[str, Any]:
        if not isinstance(goal, str) or not 8 <= len(goal.strip()) <= 2000:
            raise SuperateError("goal must contain 8-2000 characters.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 12:
            raise SuperateError("limit must be between 1 and 12.")
        query_tokens = self._capability_tokens(goal)
        if not query_tokens:
            raise SuperateError("goal must contain searchable terms.")
        documents: dict[str, tuple[set[str], set[str]]] = {}
        document_frequency: dict[str, int] = {}
        for name, item in self._definitions.items():
            if not self._allowed_child(name):
                continue
            name_tokens = self._capability_tokens(name.replace("_", " "))
            description_tokens = self._capability_tokens(str(item.get("description", "")))
            combined = name_tokens | description_tokens
            if not combined:
                continue
            documents[name] = (name_tokens, description_tokens)
            for token in combined:
                document_frequency[token] = document_frequency.get(token, 0) + 1
        total_docs = max(1, len(documents))
        weights = {token: math.log((total_docs + 1) / (document_frequency.get(token, 0) + 1)) + 1.0 for token in query_tokens}
        total_weight = sum(weights.values()) or 1.0
        scored: list[tuple[float, str, list[str]]] = []
        for name, (name_tokens, description_tokens) in documents.items():
            matched = sorted(query_tokens & (name_tokens | description_tokens))
            if not matched:
                continue
            weighted = sum(weights[token] * (1.8 if token in name_tokens else 1.0) for token in matched)
            score = min(1.0, weighted / (total_weight * 1.8))
            scored.append((score, name, matched))
        scored.sort(key=lambda pair: (-pair[0], pair[1]))
        candidates = [{"tool": name, "relevance": round(score, 3), "matched_terms": matched[:12], "description": str(self._definitions[name].get("description", ""))[:260]} for score, name, matched in scored[:limit]]
        covered = set(token for _, _, matched in scored[:limit] for token in matched)
        missing_terms = sorted(query_tokens - covered, key=lambda token: (-weights[token], token))
        coverage = round(sum(weights[token] for token in covered) / total_weight, 3)
        return {
            "goal": goal.strip(),
            "candidate_tools": candidates,
            "suggested_steps": [item["tool"] for item in candidates[:5]],
            "coverage_estimate": coverage,
            "unmatched_terms": missing_terms[:12],
            "discovery_method": "accent_normalized_inverse_document_frequency_with_name_boost",
            "note": "Coverage is lexical discovery, not proof that a workflow is sufficient. Validate a composed draft with Evolution Lab before publishing.",
        }

    def evolution_plan(self, goal: str, limit: int = 8) -> dict[str, Any]:
        discovery = self.capability_plan(goal, limit)
        candidates = discovery["candidate_tools"]
        if not candidates:
            strategy = "capability_extension_needed"
            actions = ["Inspect connector and worker catalogues.", "Design a new capability or connector using a governed extension.", "Add declarative acceptance tests before publication."]
        elif discovery["coverage_estimate"] < 0.25:
            strategy = "mixed_extension_and_composition"
            actions = ["Identify the missing capability from unmatched terms.", "Reuse the closest existing tools where possible.", "Create an extension draft for the missing capability.", "Evaluate the candidate against acceptance tests."]
        else:
            strategy = "compose_and_evaluate"
            actions = ["Compose the best-matching existing capabilities.", "Create a draft command with strict input contracts.", "Evaluate it on representative cases.", "Publish only after reviewing the evaluation report."]
        return {"goal": discovery["goal"], "strategy": strategy, "coverage_estimate": discovery["coverage_estimate"], "candidate_tools": candidates, "unmatched_terms": discovery["unmatched_terms"], "recommended_actions": actions, "automatic_execution": False, "note": "This is a deterministic capability-gap proposal. It does not claim that missing capabilities are impossible or create/publish tools automatically."}

    def find_published_by_name(self, tool_name: str, owner_id: str) -> dict[str, Any] | None:
        if not isinstance(tool_name, str) or not re.fullmatch(r"superate_[a-z][a-z0-9_]{1,31}_[a-f0-9]{8}", tool_name):
            return None
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM superate_tools WHERE owner_id=? AND status='published'", (owner_id,)).fetchall()
        for row in rows:
            item = dict(row)
            if self.tool_name(item) == tool_name:
                return item
        return None

    def definition_by_name(self, tool_name: str, owner_id: str) -> dict[str, Any] | None:
        tool = self.find_published_by_name(tool_name, owner_id)
        if not tool:
            return None
        version_no = int(tool["published_version"] or 0)
        with self._connection() as conn:
            row = conn.execute("SELECT definition_json,status FROM superate_versions WHERE tool_id=? AND version=?", (tool["tool_id"], version_no)).fetchone()
        if not row or row["status"] != "published":
            return None
        definition = json.loads(row["definition_json"])
        return {"name": tool_name, "description": f"Herramienta creada con NODO Superate. {tool['description']}", "inputSchema": definition["input_schema"]}

    def execute_by_name(self, tool_name: str, owner_id: str, inputs: dict[str, Any], scopes: frozenset[str], call_child: Callable[[str, dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        tool = self.find_published_by_name(tool_name, owner_id)
        if not tool:
            raise SuperateError("Published Superate command was not found for this principal.")
        return self.execute(tool["tool_id"], owner_id, inputs, scopes, call_child)
