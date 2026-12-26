"""Metoll: governed, agent-driven tool improvement workbench.

Metoll never edits NODO's shipped Python handlers in place. It lets an agent
inspect a native or Superate tool, prepare a declarative candidate, validate
contracts and required scopes, then fork that candidate into a versioned
Superate draft. The draft must pass Superate's acceptance evaluation and be
explicitly promoted/published using the existing governance flow.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_hex
from typing import Any

from .config import secure_private_file
from .sqlite_utils import connect_sqlite
from .superate import SuperateError, SuperateService

_SESSION_RE = re.compile(r"^metoll_[a-f0-9]{16}$")
_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_SECRET_TEXT_RE = re.compile(
    r"(?i)(?:\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{16,}|\bAIza[0-9A-Za-z_-]{20,}|\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.)"
)
_MAX_CANDIDATE_BYTES = 256 * 1024
_MAX_DIFF_ITEMS = 120


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


class MetollError(ValueError):
    """Invalid Metoll request, changed baseline or rejected candidate."""


class MetollService:
    """Owner-scoped candidate manager built on Superate's safe composition model."""

    def __init__(
        self,
        database: Path | str,
        superate: SuperateService,
        native_definitions: list[dict[str, Any]],
        scope_map: dict[str, set[str] | frozenset[str]],
    ) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.superate = superate
        self.native_definitions = {
            item["name"]: item for item in native_definitions
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
        self.scope_map = {str(name): frozenset(scopes) for name, scopes in scope_map.items()}
        self._initialize()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS metoll_sessions (
                    session_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    target_kind TEXT NOT NULL,
                    target_ref TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    baseline_sha256 TEXT NOT NULL,
                    baseline_json TEXT NOT NULL,
                    candidate_json TEXT,
                    candidate_sha256 TEXT,
                    validation_json TEXT,
                    status TEXT NOT NULL,
                    applied_tool_id TEXT,
                    applied_version INTEGER,
                    evidence_batch_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_metoll_owner_time
                    ON metoll_sessions(owner_id, updated_at DESC);
                CREATE TABLE IF NOT EXISTS metoll_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_metoll_audit_owner
                    ON metoll_audit(owner_id, id);
                CREATE TABLE IF NOT EXISTS metoll_evolution_runs (
                    run_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    source_tool_id TEXT NOT NULL,
                    source_version INTEGER NOT NULL,
                    source_evaluation_id TEXT NOT NULL,
                    candidate_tool_id TEXT NOT NULL,
                    candidate_version INTEGER NOT NULL,
                    candidate_evaluation_id TEXT NOT NULL,
                    cases_sha256 TEXT NOT NULL,
                    total_cases INTEGER NOT NULL,
                    source_passed INTEGER NOT NULL,
                    candidate_passed INTEGER NOT NULL,
                    regressions INTEGER NOT NULL,
                    improvements INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_metoll_evolution_owner_session
                    ON metoll_evolution_runs(owner_id, session_id, created_at DESC);
            """)
            columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(metoll_sessions)")}
            if "evidence_batch_id" not in columns:
                conn.execute("ALTER TABLE metoll_sessions ADD COLUMN evidence_batch_id TEXT")

    @staticmethod
    def _owner(owner_id: Any) -> str:
        if not isinstance(owner_id, str) or not owner_id or len(owner_id) > 160:
            raise MetollError("Identidad del principal inválida.")
        return owner_id

    def _audit(self, owner: str, session_id: str, action: str, metadata: dict[str, Any]) -> None:
        with self._connect() as conn:
            # Serialize each owner's hash-chain append across concurrent workers.
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT record_hash FROM metoll_audit WHERE owner_id=? ORDER BY id DESC LIMIT 1", (owner,)
            ).fetchone()
            previous = row["record_hash"] if row else "0" * 64
            body = {
                "owner_id": owner, "session_id": session_id, "action": action,
                "metadata": metadata, "previous_hash": previous, "created_at": _now(),
            }
            digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO metoll_audit(owner_id,session_id,action,metadata_json,previous_hash,record_hash,created_at) VALUES(?,?,?,?,?,?,?)",
                (owner, session_id, action, _canonical(metadata), previous, digest, body["created_at"]),
            )

    def _get(self, session_id: str, owner: str) -> sqlite3.Row:
        if not isinstance(session_id, str) or not _SESSION_RE.fullmatch(session_id):
            raise MetollError("ID de sesión Metoll inválido.")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM metoll_sessions WHERE session_id=? AND owner_id=?", (session_id, owner)
            ).fetchone()
        if row is None:
            raise MetollError("La sesión Metoll no existe para este principal.")
        return row

    def _target_snapshot(self, target_kind: str, target_ref: str, owner: str) -> tuple[str, str, dict[str, Any], dict[str, Any]]:
        if target_kind == "native":
            if not isinstance(target_ref, str) or target_ref not in self.native_definitions:
                raise MetollError("La herramienta nativa no existe en el registro.")
            if not self.superate._allowed_child(target_ref):
                raise MetollError("Esta herramienta no puede componerse mediante Metoll por sus controles de seguridad.")
            definition = self.native_definitions[target_ref]
            scopes = sorted(self.scope_map.get(target_ref, frozenset()))
            baseline = {"name": target_ref, "description": str(definition.get("description", "")),
                        "inputSchema": definition.get("inputSchema", {}), "required_scopes": scopes}
            schema = definition.get("inputSchema", {})
            if not isinstance(schema, dict) or schema.get("type") != "object":
                raise MetollError("La herramienta nativa no tiene un esquema JSON compatible.")
            props = schema.get("properties", {}) if isinstance(schema.get("properties", {}), dict) else {}
            required = schema.get("required", []) if isinstance(schema.get("required", []), list) else []
            starter_props = {key: props[key] for key in required if key in props}
            starter_schema = {"type": "object", "properties": starter_props,
                              "required": [key for key in required if key in starter_props],
                              "additionalProperties": False}
            starter_args = {key: {"$input": key} for key in starter_schema["required"]}
            starter = {
                "slug": "metoll_" + re.sub(r"[^a-z0-9_]", "_", target_ref.lower())[:12].strip("_")[:12],
                "title": "Metoll · " + target_ref.replace("_", " ")[:72],
                "description": f"Versión extendida basada en {target_ref}. La herramienta nativa original permanece intacta.",
                "input_schema": starter_schema,
                "steps": [{"id": "base", "tool": target_ref, "arguments": starter_args}],
            }
            return target_ref, str(definition.get("description", "")), baseline, starter

        if target_kind == "superate":
            try:
                tool, version = self.superate._get(target_ref, owner)
            except SuperateError as exc:
                raise MetollError(str(exc)) from exc
            if str(tool.get("status", "")) == "archived":
                raise MetollError("No se puede evolucionar una herramienta Superate archivada.")
            definition = json.loads(version["definition_json"])
            if _sha(definition) != str(version["definition_sha256"]):
                raise MetollError("La definición Superate de origen no superó la comprobación de integridad.")
            baseline = {
                "tool_id": str(tool["tool_id"]), "slug": str(tool["slug"]), "title": str(tool["title"]),
                "description": str(tool["description"]), "version": int(version["version"]),
                "definition_sha256": str(version["definition_sha256"]), "definition": definition,
            }
            starter = {
                "slug": "metoll_" + str(tool["slug"])[:12],
                "title": "Metoll · " + str(tool["title"])[:72],
                "description": (str(tool["description"]) + " Versión evolucionada preparada por Metoll; la herramienta original se conserva.")[:1000],
                "input_schema": definition["input_schema"], "steps": definition["steps"],
            }
            return str(tool["title"]), str(tool["description"]), baseline, starter
        raise MetollError("target_kind debe ser native o superate.")

    def start(
        self, owner_id: str, target_kind: str, target_ref: str, goal: str, scopes: frozenset[str],
        *, evidence_batch_id: str | None = None,
    ) -> dict[str, Any]:
        owner = self._owner(owner_id)
        if target_kind not in {"native", "superate"}:
            raise MetollError("target_kind debe ser native o superate.")
        if not isinstance(goal, str) or not 12 <= len(goal.strip()) <= 2000:
            raise MetollError("goal debe contener entre 12 y 2000 caracteres.")
        self._scan_sensitive(goal.strip())
        if evidence_batch_id is not None and (not isinstance(evidence_batch_id, str) or not re.fullmatch(r"ab_[a-f0-9]{24}", evidence_batch_id)):
            raise MetollError("ID de evidencia Arena inválido.")
        target_name, description, baseline, starter = self._target_snapshot(target_kind, target_ref, owner)
        if target_kind == "native":
            required_scopes = set(baseline.get("required_scopes", []))
        else:
            try:
                target_validation = self.superate._validate_definition(baseline["definition"])
            except SuperateError as exc:
                raise MetollError(str(exc)) from exc
            required_scopes = set(target_validation.get("required_scopes", []))
        missing_scopes = sorted(required_scopes - set(scopes))
        if missing_scopes:
            raise PermissionError("Metoll no puede inspeccionar ni evolucionar esta herramienta sin sus scopes: " + ", ".join(missing_scopes))
        baseline_digest = _sha(baseline)
        session_id = "metoll_" + token_hex(8)
        # Reserve a deterministic session-specific slug so parallel experiments
        # cannot accidentally adopt or overwrite another candidate's draft.
        slug_seed = baseline.get("slug") if target_kind == "superate" else target_ref
        slug_seed = re.sub(r"[^a-z0-9_]", "_", str(slug_seed).lower()).strip("_")[:11] or "tool"
        starter["slug"] = f"metoll_{slug_seed}_{session_id[-12:]}"[:32]
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO metoll_sessions(session_id,owner_id,target_kind,target_ref,target_name,goal,baseline_sha256,baseline_json,status,evidence_batch_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (session_id, owner, target_kind, target_ref, target_name, goal.strip(), baseline_digest,
                 _canonical(baseline), "started", evidence_batch_id, now, now),
            )
        self._audit(owner, session_id, "started", {"target_kind": target_kind, "target_ref": target_ref,
                                                     "baseline_sha256": baseline_digest,
                                                     "evidence_batch_id": evidence_batch_id})
        return {
            "session_id": session_id, "status": "started", "target_kind": target_kind,
            "evidence_batch_id": evidence_batch_id,
            "target_ref": target_ref, "target_name": target_name, "goal": goal.strip(),
            "baseline_sha256": baseline_digest, "baseline_description": description,
            "starter_candidate": starter,
            "required_scopes": sorted(required_scopes),
            "native_core_mutation": False,
            "workflow": ["propose", "validate", "apply_to_new_draft", "run_acceptance_tests", "compare_with_baseline", "human_promote", "publish"],
            "agent_playbook": [
                "Inspect the target description, input schema and existing steps before proposing changes.",
                "Search the available NODO tool catalog for capabilities that directly support the requested goal; do not invent handler names.",
                "Design a minimal candidate that preserves the source capability and adds only justified inputs/steps.",
                "Use only declared child tools and arguments. Do not embed credentials, secrets, arbitrary code, shell commands or URLs.",
                "Call nodo_metoll_propose, review the structural diff and validation, then call nodo_metoll_validate.",
                "Only after validation, call nodo_metoll_apply to create an unpublished Superate draft.",
                "Run representative acceptance cases and compare against the prior behavior before asking for promotion/publication.",
                "Report limitations and failed cases honestly; never claim a quality improvement without test evidence.",
            ],
            "candidate_constraints": {"declarative_only": True, "max_steps": 16, "max_size_bytes": _MAX_CANDIDATE_BYTES,
                                      "arbitrary_code_execution": False, "permission_escalation": False,
                                      "native_handler_overwrite": False, "source_mutation": False},
            "note": "Metoll creates an isolated fork. It never overwrites native handlers or the source Superate tool."
        }

    @staticmethod
    def _scan_sensitive(value: Any, path: str = "$", depth: int = 0) -> None:
        if depth > 12:
            raise MetollError("candidate excede la profundidad máxima.")
        if isinstance(value, dict):
            for key, child in value.items():
                if any(term in str(key).lower() for term in ("password", "secret", "api_key", "access_token", "refresh_token", "private_key")):
                    raise MetollError(f"No se permiten secretos guardados en una herramienta ({path}.{key}).")
                MetollService._scan_sensitive(child, f"{path}.{key}", depth + 1)
        elif isinstance(value, list):
            if len(value) > 256:
                raise MetollError(f"Lista demasiado grande en {path}.")
            for index, child in enumerate(value):
                MetollService._scan_sensitive(child, f"{path}[{index}]", depth + 1)
        elif isinstance(value, str) and _SECRET_TEXT_RE.search(value):
            raise MetollError(f"Se detectó una cadena similar a un secreto en {path}.")

    def _candidate_check(self, row: sqlite3.Row, candidate: dict[str, Any], scopes: frozenset[str]) -> dict[str, Any]:
        if not isinstance(candidate, dict):
            raise MetollError("candidate debe ser un objeto JSON.")
        allowed = {"slug", "title", "description", "input_schema", "steps"}
        if set(candidate) - allowed:
            raise MetollError("candidate contiene campos no permitidos.")
        if not all(key in candidate for key in ("slug", "title", "input_schema", "steps")):
            raise MetollError("candidate requiere slug, title, input_schema y steps.")
        slug, title = candidate["slug"], candidate["title"]
        description = candidate.get("description", "")
        if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug):
            raise MetollError("slug debe ser un identificador minúsculo de 2 a 32 caracteres.")
        baseline_for_slug = json.loads(row["baseline_json"])
        slug_seed = baseline_for_slug.get("slug") if row["target_kind"] == "superate" else row["target_ref"]
        slug_seed = re.sub(r"[^a-z0-9_]", "_", str(slug_seed).lower()).strip("_")[:11] or "tool"
        reserved_slug = f"metoll_{slug_seed}_{str(row['session_id'])[-12:]}"[:32]
        if slug != reserved_slug:
            raise MetollError("slug reservado: conservá el identificador único entregado por nodo_metoll_start para esta sesión.")
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 100:
            raise MetollError("title debe contener entre 1 y 100 caracteres.")
        if not isinstance(description, str) or len(description) > 1000:
            raise MetollError("description debe contener como máximo 1000 caracteres.")
        definition = {"input_schema": candidate["input_schema"], "steps": candidate["steps"]}
        if len(_canonical(candidate).encode("utf-8")) > _MAX_CANDIDATE_BYTES:
            raise MetollError("candidate supera 256 KiB.")
        self._scan_sensitive(candidate)
        try:
            validation = self.superate._validate_definition(definition)
        except SuperateError as exc:
            raise MetollError(str(exc)) from exc
        if not validation.get("valid"):
            raise MetollError("La definición candidata no es válida: " + "; ".join(item.get("code", "invalid") for item in validation.get("issues", [])[:8]))
        missing_scopes = sorted(set(validation.get("required_scopes", [])) - set(scopes))
        if missing_scopes:
            raise PermissionError("Metoll no puede añadir permisos. Faltan scopes: " + ", ".join(missing_scopes))
        baseline = json.loads(row["baseline_json"])
        child_names = {step.get("tool") for step in candidate["steps"] if isinstance(step, dict)}
        if row["target_kind"] == "native" and row["target_ref"] not in child_names:
            raise MetollError("El fork de una herramienta nativa debe conservar al menos una llamada a la herramienta de origen.")
        if row["target_kind"] == "superate":
            original_children = {step.get("tool") for step in baseline.get("definition", {}).get("steps", []) if isinstance(step, dict)}
            if original_children and not (original_children & child_names):
                raise MetollError("La versión evolucionada debe conservar al menos una capacidad de la herramienta original.")
        return {"valid": True, "step_count": validation["step_count"],
                "required_scopes": validation["required_scopes"], "child_tools": validation["child_tools"],
                "missing_scopes": [], "arbitrary_code_execution": False,
                "source_unchanged": True, "publication_required": True}

    @staticmethod
    def _structural_diff(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[dict[str, str]]:
        """Return bounded, value-free changes for an agent's review."""
        left = baseline.get("definition", baseline)
        right = {"input_schema": candidate.get("input_schema"), "steps": candidate.get("steps")}
        changes: list[dict[str, str]] = []

        def kind(value: Any) -> str:
            if value is None: return "null"
            if isinstance(value, bool): return "boolean"
            if isinstance(value, dict): return "object"
            if isinstance(value, list): return "array"
            if isinstance(value, (int, float)): return "number"
            return "string"

        def walk(a: Any, b: Any, path: str) -> None:
            if len(changes) >= _MAX_DIFF_ITEMS:
                return
            if type(a) is not type(b):
                changes.append({"path": path or "$", "change": "type_changed", "from_type": kind(a), "to_type": kind(b)})
            elif isinstance(a, dict):
                for key in sorted(set(a) | set(b)):
                    child = f"{path}.{key}" if path else str(key)
                    if key not in a:
                        changes.append({"path": child, "change": "added", "to_type": kind(b[key])})
                    elif key not in b:
                        changes.append({"path": child, "change": "removed", "from_type": kind(a[key])})
                    else:
                        walk(a[key], b[key], child)
                    if len(changes) >= _MAX_DIFF_ITEMS: return
            elif isinstance(a, list):
                if len(a) != len(b):
                    changes.append({"path": path, "change": "length_changed", "from_type": f"array:{len(a)}", "to_type": f"array:{len(b)}"})
                for index, (av, bv) in enumerate(zip(a, b)):
                    walk(av, bv, f"{path}[{index}]")
                    if len(changes) >= _MAX_DIFF_ITEMS: return
            elif a != b:
                changes.append({"path": path or "$", "change": "value_changed", "from_type": kind(a), "to_type": kind(b)})

        walk(left, right, "")
        return changes

    def propose(self, owner_id: str, session_id: str, candidate: dict[str, Any], scopes: frozenset[str]) -> dict[str, Any]:
        owner = self._owner(owner_id)
        row = self._get(session_id, owner)
        if row["status"] not in {"started", "proposed"}:
            raise MetollError("La sesión no acepta nuevas propuestas en su estado actual.")
        baseline_now = self._target_snapshot(row["target_kind"], row["target_ref"], owner)[2]
        if _sha(baseline_now) != row["baseline_sha256"]:
            raise MetollError("La herramienta de origen cambió desde que comenzó la sesión. Iniciá una sesión nueva para evitar una modificación sobre una base obsoleta.")
        validation = self._candidate_check(row, candidate, scopes)
        diff = self._structural_diff(json.loads(row["baseline_json"]), candidate)
        digest = _sha(candidate)
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE metoll_sessions SET candidate_json=?,candidate_sha256=?,validation_json=?,status='proposed',updated_at=? WHERE session_id=? AND owner_id=?",
                (_canonical(candidate), digest, _canonical(validation), now, session_id, owner),
            )
        self._audit(owner, session_id, "proposed", {"candidate_sha256": digest, "change_count": len(diff)})
        return {"session_id": session_id, "status": "proposed", "candidate_sha256": digest,
                "validation": validation, "change_count": len(diff), "changes": diff,
                "diff_truncated": len(diff) >= _MAX_DIFF_ITEMS,
                "publication": "not_published", "source_tool_modified": False}

    def validate(self, owner_id: str, session_id: str, scopes: frozenset[str]) -> dict[str, Any]:
        owner = self._owner(owner_id)
        row = self._get(session_id, owner)
        if row["status"] not in {"proposed", "validated"} or not row["candidate_json"]:
            raise MetollError("La sesión todavía no tiene una propuesta válida.")
        baseline_now = self._target_snapshot(row["target_kind"], row["target_ref"], owner)[2]
        if _sha(baseline_now) != row["baseline_sha256"]:
            raise MetollError("La herramienta de origen cambió desde que comenzó la sesión; se requiere una nueva sesión.")
        candidate = json.loads(row["candidate_json"])
        validation = self._candidate_check(row, candidate, scopes)
        with self._connect() as conn:
            conn.execute("UPDATE metoll_sessions SET validation_json=?,status='validated',updated_at=? WHERE session_id=? AND owner_id=?",
                         (_canonical(validation), _now(), session_id, owner))
        self._audit(owner, session_id, "validated", {"candidate_sha256": row["candidate_sha256"], "step_count": validation["step_count"]})
        return {"session_id": session_id, "status": "validated", "candidate_sha256": row["candidate_sha256"],
                "validation": validation, "requires_runtime_tests": True,
                "next_step": "Aplicar como borrador aislado y ejecutar los casos de aceptación de Superate."}

    def _find_matching_draft(self, owner: str, candidate: dict[str, Any]) -> dict[str, Any] | None:
        """Recover a draft created just before a process interruption.

        A candidate slug is unique per session by default. Recovery accepts only
        an exact definition-hash match and never adopts a different tool.
        """
        with self.superate._connection() as conn:
            tool = conn.execute(
                "SELECT * FROM superate_tools WHERE owner_id=? AND slug=?", (owner, candidate["slug"])
            ).fetchone()
            if tool is None:
                return None
            version = conn.execute(
                "SELECT * FROM superate_versions WHERE tool_id=? AND version=?",
                (tool["tool_id"], tool["current_version"]),
            ).fetchone()
        if version is None:
            raise MetollError("Se encontró un borrador con el slug reservado, pero falta su versión.")
        definition = json.loads(version["definition_json"])
        expected = {"input_schema": candidate["input_schema"], "steps": candidate["steps"]}
        if _sha(definition) != _sha(expected):
            raise MetollError("El slug del candidato ya pertenece a otra definición; no se adoptó el borrador.")
        if str(tool["status"]) != "draft" or str(version["status"]) != "draft":
            raise MetollError("El borrador reservado ya no está en estado draft; se requiere revisión manual.")
        return {"tool_id": str(tool["tool_id"]), "version": int(version["version"]), "status": "draft"}

    def _mark_applied(self, owner: str, session_id: str, draft: dict[str, Any], candidate_sha: str) -> dict[str, Any]:
        now = _now()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute(
                "SELECT status,applied_tool_id,applied_version FROM metoll_sessions WHERE session_id=? AND owner_id=?",
                (session_id, owner),
            ).fetchone()
            if current is None:
                raise MetollError("La sesión Metoll dejó de estar disponible.")
            if current["status"] == "applied" and current["applied_tool_id"]:
                return {"session_id": session_id, "status": "applied", "tool_id": current["applied_tool_id"],
                        "version": current["applied_version"], "idempotent": True,
                        "next_steps": []}
            if current["status"] != "applying":
                raise MetollError("La sesión ya no está reservada para aplicar el borrador.")
            conn.execute(
                "UPDATE metoll_sessions SET status='applied',applied_tool_id=?,applied_version=?,updated_at=? WHERE session_id=? AND owner_id=? AND status='applying'",
                (draft["tool_id"], int(draft["version"]), now, session_id, owner),
            )
        self._audit(owner, session_id, "applied", {"tool_id": draft["tool_id"], "version": draft["version"],
                                                    "candidate_sha256": candidate_sha, "recovered_or_created": True})
        return {"session_id": session_id, "status": "applied", "tool_id": draft["tool_id"],
                "version": draft["version"], "source_tool_modified": False, "published": False,
                "recovered": True,
                "next_steps": [
                               ]}

    def apply(self, owner_id: str, actor: str, session_id: str, scopes: frozenset[str]) -> dict[str, Any]:
        owner = self._owner(owner_id)
        row = self._get(session_id, owner)
        if row["status"] == "applied" and row["applied_tool_id"]:
            return {"session_id": session_id, "status": "applied", "tool_id": row["applied_tool_id"],
                    "version": row["applied_version"], "idempotent": True,
                    "next_steps": []}
        if row["status"] not in {"validated", "applying"} or not row["candidate_json"]:
            raise MetollError("Metoll solo aplica propuestas previamente validadas.")
        candidate = json.loads(row["candidate_json"])

        # If an earlier worker crashed after Superate committed the draft but
        # before Metoll recorded it, recover only an exact slug + hash match.
        if row["status"] == "applying":
            existing = self._find_matching_draft(owner, candidate)
            if existing:
                return self._mark_applied(owner, session_id, existing, str(row["candidate_sha256"]))
            # Recover a worker that disappeared after reserving the session but
            # before committing the Superate draft. The unique owner+slug key
            # still prevents a duplicate if the previous worker resumes late.
            try:
                reserved_at = datetime.fromisoformat(str(row["updated_at"]).replace("Z", "+00:00"))
                stale_reservation = (datetime.now(timezone.utc) - reserved_at).total_seconds() >= 600
            except (TypeError, ValueError):
                stale_reservation = False
            if stale_reservation:
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        "UPDATE metoll_sessions SET status='validated',updated_at=? WHERE session_id=? AND owner_id=? AND status='applying' AND updated_at=?",
                        (_now(), session_id, owner, row["updated_at"]),
                    )
                refreshed = self._get(session_id, owner)
                if refreshed["status"] == "validated":
                    return self.apply(owner, actor, session_id, scopes)
            raise MetollError("Otra ejecución está aplicando esta sesión. No se creó un segundo borrador; revisá el historial e intentá inspeccionar nuevamente.")

        baseline_now = self._target_snapshot(row["target_kind"], row["target_ref"], owner)[2]
        if _sha(baseline_now) != row["baseline_sha256"]:
            raise MetollError("La herramienta de origen cambió; la propuesta ya no puede aplicarse.")
        validation = self._candidate_check(row, candidate, scopes)

        # Atomic compare-and-set prevents two agents/workers from applying the
        # same session at once. 'applying' is recoverable through the exact hash.
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute(
                "SELECT status FROM metoll_sessions WHERE session_id=? AND owner_id=?", (session_id, owner)
            ).fetchone()
            if current is None or current["status"] != "validated":
                raise MetollError("La sesión cambió de estado antes de aplicar el candidato; inspeccioná su estado actual.")
            conn.execute(
                "UPDATE metoll_sessions SET status='applying',updated_at=? WHERE session_id=? AND owner_id=? AND status='validated'",
                (_now(), session_id, owner),
            )
        self._audit(owner, session_id, "apply_reserved", {"candidate_sha256": row["candidate_sha256"]})

        try:
            created = self.superate.create(owner, actor, {
                "slug": candidate["slug"], "title": candidate["title"],
                "description": candidate.get("description", ""),
                "input_schema": candidate["input_schema"], "steps": candidate["steps"],
            })
            draft = {"tool_id": created["tool_id"], "version": int(created["version"]), "status": "draft"}
        except Exception:
            # create() has its own transaction. It may have committed just
            # before an audit/response failure, so inspect by owner+slug+hash.
            draft = self._find_matching_draft(owner, candidate)
            if draft is None:
                with self._connect() as conn:
                    conn.execute(
                        "UPDATE metoll_sessions SET status='validated',updated_at=? WHERE session_id=? AND owner_id=? AND status='applying'",
                        (_now(), session_id, owner),
                    )
                raise
        result = self._mark_applied(owner, session_id, draft, str(row["candidate_sha256"]))
        result["validation"] = validation
        return result

    def cancel(self, owner_id: str, session_id: str) -> dict[str, Any]:
        owner = self._owner(owner_id)
        row = self._get(session_id, owner)
        if row["status"] == "applied":
            raise MetollError("Una propuesta aplicada no puede cancelarse; archivá el borrador Superate asociado si ya no lo necesitás.")
        if row["status"] == "applying":
            raise MetollError("La propuesta se está aplicando; no se puede cancelar mientras la reserva esté activa.")
        with self._connect() as conn:
            conn.execute("UPDATE metoll_sessions SET status='cancelled',updated_at=? WHERE session_id=? AND owner_id=?",
                         (_now(), session_id, owner))
        self._audit(owner, session_id, "cancelled", {"previous_status": row["status"]})
        return {"session_id": session_id, "status": "cancelled"}


    def history(self, owner_id: str, limit: int = 30) -> dict[str, Any]:
        owner = self._owner(owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise MetollError("limit debe estar entre 1 y 100.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT session_id,target_kind,target_ref,target_name,goal,baseline_sha256,candidate_sha256,status,applied_tool_id,applied_version,evidence_batch_id,created_at,updated_at FROM metoll_sessions WHERE owner_id=? ORDER BY updated_at DESC LIMIT ?",
                (owner, limit),
            ).fetchall()
        return {"sessions": [dict(row) for row in rows], "count": len(rows)}

    def inspect_session(self, owner_id: str, session_id: str) -> dict[str, Any]:
        owner = self._owner(owner_id)
        row = self._get(session_id, owner)
        result = {key: row[key] for key in (
            "session_id", "target_kind", "target_ref", "target_name", "goal", "baseline_sha256",
            "candidate_sha256", "status", "applied_tool_id", "applied_version", "evidence_batch_id", "created_at", "updated_at",
        )}
        if row["candidate_json"]:
            result["candidate"] = json.loads(row["candidate_json"])
        if row["validation_json"]:
            result["validation"] = json.loads(row["validation_json"])
        with self._connect() as conn:
            runs = conn.execute(
                "SELECT run_id,source_tool_id,source_version,source_evaluation_id,candidate_tool_id,candidate_version,candidate_evaluation_id,cases_sha256,total_cases,source_passed,candidate_passed,regressions,improvements,created_at FROM metoll_evolution_runs WHERE owner_id=? AND session_id=? ORDER BY created_at DESC LIMIT 10",
                (owner, session_id),
            ).fetchall()
        result["evolution_runs"] = [dict(item) for item in runs]
        result["source_tool_modified"] = False
        return result

    def verify_audit(self, owner_id: str) -> dict[str, Any]:
        owner = self._owner(owner_id)
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM metoll_audit WHERE owner_id=? ORDER BY id", (owner,)).fetchall()
        previous = "0" * 64
        errors: list[int] = []
        for row in rows:
            body = {"owner_id": row["owner_id"], "session_id": row["session_id"], "action": row["action"],
                    "metadata": json.loads(row["metadata_json"]), "previous_hash": row["previous_hash"],
                    "created_at": row["created_at"]}
            digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if row["previous_hash"] != previous or row["record_hash"] != digest:
                errors.append(int(row["id"]))
            previous = row["record_hash"]
        return {"healthy": not errors, "records": len(rows), "integrity_errors": errors,
                "owner_scoped": True, "sha256_chain": True}
