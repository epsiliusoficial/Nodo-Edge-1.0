from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_file
from .intelligence_core import IntelligenceCoreError, NODOIntelligenceCore
from .agent_swarm import AgentSwarmError
from .sqlite_utils import connect_sqlite
from .token_counting import ProviderTokenCounter

_SCHEMA = "nodo.objective-orchestrator.v1"
_ZERO_HASH = "0" * 64
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key|authorization)\s*[:=]\s*['\"]?[^\s,'\";]{6,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


class ObjectiveOrchestratorError(ValueError):
    """An objective plan, approval, integrity, or dispatch operation failed."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime | None = None) -> str:
    return (value or _now()).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ObjectiveOrchestratorError("Objective contains unsupported or non-finite data.") from exc


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _owner(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 120 or "\x00" in value:
        raise ObjectiveOrchestratorError("Authenticated owner is invalid.")
    return value.strip()


def _risk_band(goal: str, tasks: list[dict[str, Any]]) -> str:
    text = (goal + " " + " ".join(str(item.get("instructions", "")) for item in tasks)).casefold()
    critical_terms = (
        "delete", "drop database", "wipe", "destroy", "borrar", "eliminar", "destruir",
        "deploy to production", "deploy production", "desplegar en producción", "publicar automáticamente",
        "transfer funds", "transferir dinero", "payment", "pago", "credential", "credencial", "secret", "secreto",
        "send email", "enviar correo", "send message to users", "enviar mensaje a usuarios",
    )
    if any(term in text for term in critical_terms):
        return "high"
    medium_terms = ("modify", "change", "write", "edit", "update", "restart", "modificar", "cambiar", "escribir", "editar", "actualizar", "reiniciar", "install", "instalar")
    return "medium" if any(term in text for term in medium_terms) else "low"


class ObjectiveOrchestratorService:
    """Durable, human-gated goal planning on top of the existing intelligence planner and Agent Swarm.

    Planning is deterministic and local. Dispatch only queues reviewed tasks for already connected
    provider clients. This service never invokes a model, runs arbitrary code, publishes, deploys,
    sends messages, changes credentials, or controls physical devices itself.
    """

    def __init__(self, database: Path, *, max_objectives: int = 2000) -> None:
        if isinstance(max_objectives, bool) or not isinstance(max_objectives, int) or not 100 <= max_objectives <= 10000:
            raise ValueError("max_objectives must be an integer between 100 and 10000.")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.max_objectives = max_objectives
        self._init_db()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS objectives (
                    objective_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    team_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    proposal_sha256 TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    idempotency_key TEXT
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_objectives_owner_created ON objectives(owner,created_at DESC)")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_objectives_owner_idem ON objectives(owner,idempotency_key) WHERE idempotency_key IS NOT NULL")
            conn.execute(
                """CREATE TABLE IF NOT EXISTS objective_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    objective_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    previous_sha256 TEXT NOT NULL,
                    event_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(objective_id) REFERENCES objectives(objective_id)
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_objective_events ON objective_events(objective_id,sequence)")

    @staticmethod
    def _event_digest(objective_id: str, previous: str, event_type: str, created_at: str, actor: str, payload: str) -> str:
        material = "\0".join((_SCHEMA, objective_id, previous, event_type, created_at, actor, payload)).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def _append_event(self, conn: sqlite3.Connection, objective_id: str, event_type: str,
                      actor: str, payload: dict[str, Any]) -> None:
        previous = conn.execute(
            "SELECT event_sha256 FROM objective_events WHERE objective_id=? ORDER BY sequence DESC LIMIT 1",
            (objective_id,),
        ).fetchone()
        previous_hash = str(previous[0]) if previous else _ZERO_HASH
        created_at = _stamp()
        actor_value = _owner(actor)
        payload_json = _canonical(payload)
        digest = self._event_digest(objective_id, previous_hash, event_type, created_at, actor_value, payload_json)
        conn.execute(
            "INSERT INTO objective_events(objective_id,event_type,created_at,actor,previous_sha256,event_sha256,payload_json) VALUES(?,?,?,?,?,?,?)",
            (objective_id, event_type, created_at, actor_value, previous_hash, digest, payload_json),
        )

    @staticmethod
    def _proposal_material(state: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": state["schema"], "objective_id": state["objective_id"], "owner": state["owner"],
            "team_id": state["team_id"], "goal": state["goal"], "plan": state["plan"],
            "risk_band": state["risk_band"], "limits": state["limits"],
            "created_at": state["created_at"], "expires_at": state["expires_at"],
        }

    @staticmethod
    def _proposal_digest(state: dict[str, Any]) -> str:
        return _hash(ObjectiveOrchestratorService._proposal_material(state))

    @staticmethod
    def _recovery_proposal_digest(plan: dict[str, Any]) -> str:
        material = {key: value for key, value in plan.items() if key not in {
            "status", "decisions", "review", "apply_result", "applied_at", "proposal_sha256",
        }}
        return _hash(material)

    def _load(self, owner: str, objective_id: str, *, admin: bool = False) -> dict[str, Any] | None:
        if not isinstance(objective_id, str) or not re.fullmatch(r"obj_[a-f0-9]{24}", objective_id):
            raise ObjectiveOrchestratorError("objective_id is invalid.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM objectives WHERE objective_id=?", (objective_id,)).fetchone()
        if row is None:
            return None
        if row["owner"] != owner and not admin:
            return None
        try:
            state = json.loads(row["state_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ObjectiveOrchestratorError("Objective state is unreadable; dispatch is blocked.") from exc
        if self._proposal_digest(state) != row["proposal_sha256"] or state.get("proposal_sha256") != row["proposal_sha256"]:
            raise ObjectiveOrchestratorError("Objective proposal integrity check failed; dispatch is blocked.")
        recovery = state.get("recovery_plan")
        if recovery is not None and (
            not isinstance(recovery, dict)
            or recovery.get("proposal_sha256") != self._recovery_proposal_digest(recovery)
        ):
            raise ObjectiveOrchestratorError("Objective recovery proposal integrity check failed; recovery is blocked.")
        return state

    def _save_state(self, conn: sqlite3.Connection, state: dict[str, Any], *, expected_revision: int) -> None:
        state["revision"] = expected_revision + 1
        state["updated_at"] = _stamp()
        cursor = conn.execute(
            "UPDATE objectives SET updated_at=?,status=?,revision=?,state_json=? WHERE objective_id=? AND owner=? AND revision=?",
            (state["updated_at"], state["status"], state["revision"], _canonical(state),
             state["objective_id"], state["owner"], expected_revision),
        )
        if cursor.rowcount != 1:
            raise ObjectiveOrchestratorError("Objective changed concurrently; reload it before continuing.")

    def create_plan(self, *, owner: str, team_id: str, goal: str, intelligence: NODOIntelligenceCore,
                    swarm: Any, max_tasks: int = 7, ttl_hours: int = 72,
                    idempotency_key: str | None = None, dispatch_budget: Any = None,
                    dependency_gate: str = "completion", admin: bool = False) -> dict[str, Any]:
        actor = _owner(owner)
        if not isinstance(goal, str) or not 12 <= len(goal.strip()) <= 2000:
            raise ObjectiveOrchestratorError("goal must contain 12-2000 characters.")
        goal = goal.strip()
        if any(pattern.search(goal) for pattern in _SECRET_PATTERNS):
            raise ObjectiveOrchestratorError("Goal appears to contain a credential; redact it before planning.")
        if not isinstance(team_id, str) or not re.fullmatch(r"team_[a-f0-9]{16}", team_id):
            raise ObjectiveOrchestratorError("team_id is invalid.")
        if isinstance(max_tasks, bool) or not isinstance(max_tasks, int) or not 2 <= max_tasks <= 8:
            raise ObjectiveOrchestratorError("max_tasks must be between 2 and 8.")
        if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int) or not 1 <= ttl_hours <= 168:
            raise ObjectiveOrchestratorError("ttl_hours must be between 1 and 168.")
        if not isinstance(dependency_gate, str) or dependency_gate not in {"completion", "acceptance"}:
            raise ObjectiveOrchestratorError("dependency_gate must be 'completion' or 'acceptance'.")
        normalized_dispatch_budget = None
        if dispatch_budget is not None:
            if not isinstance(dispatch_budget, dict) or set(dispatch_budget) - {"source", "max_estimated_tokens", "max_output_tokens_per_task"}:
                raise ObjectiveOrchestratorError("dispatch_budget contains unsupported fields.")
            source = dispatch_budget.get("source")
            max_estimated_tokens = dispatch_budget.get("max_estimated_tokens")
            max_output_tokens = dispatch_budget.get("max_output_tokens_per_task")
            if source != "objective_pipeline":
                raise ObjectiveOrchestratorError("dispatch_budget source is invalid.")
            if isinstance(max_estimated_tokens, bool) or not isinstance(max_estimated_tokens, int) or not 256 <= max_estimated_tokens <= 500000:
                raise ObjectiveOrchestratorError("dispatch_budget.max_estimated_tokens must be from 256 to 500000.")
            if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or not 128 <= max_output_tokens <= 8192:
                raise ObjectiveOrchestratorError("dispatch_budget.max_output_tokens_per_task must be from 128 to 8192.")
            normalized_dispatch_budget = {
                "source": source, "max_estimated_tokens": max_estimated_tokens,
                "max_output_tokens_per_task": max_output_tokens,
            }
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9:_-]{8,96}", idempotency_key)
        ):
            raise ObjectiveOrchestratorError("idempotency_key must be 8-96 safe characters.")
        if idempotency_key is not None:
            with self._connect() as conn:
                prior = conn.execute("SELECT objective_id FROM objectives WHERE owner=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
            if prior:
                existing = self._load(actor, prior["objective_id"], admin=admin)
                existing_limits = existing.get("limits", {}) if isinstance(existing, dict) else {}
                if (existing is None or existing.get("goal") != goal or existing.get("team_id") != team_id
                        or int(existing_limits.get("max_tasks", -1)) != max_tasks
                        or int(existing_limits.get("ttl_hours", -1)) != ttl_hours
                        or existing_limits.get("dispatch_budget") != normalized_dispatch_budget
                        or existing_limits.get("dependency_gate", "completion") != dependency_gate):
                    raise ObjectiveOrchestratorError("idempotency_key was already used with a different objective or execution budget.")
                return self.get_objective(actor, prior["objective_id"], swarm=swarm, admin=admin)  # type: ignore[return-value]
        try:
            board = swarm.board(team_id, actor, admin=admin, recover_expired=False)
            coordination = swarm.coordination_snapshot(team_id, actor, admin=admin, recover_expired=False)
            role_load = {item["role"]: int(item.get("observed_load_score", 0)) for item in coordination.get("role_load", [])}
            role_performance = {item["role"]: item for item in coordination.get("role_performance", [])}
            plan = intelligence.plan(
                goal, board["team"]["profile"], max_tasks,
                [item["role"] for item in board.get("agents", [])], role_load, role_performance,
            )
        except (AgentSwarmError, IntelligenceCoreError, PermissionError) as exc:
            raise ObjectiveOrchestratorError(str(exc)) from exc
        objective_id = "obj_" + uuid.uuid4().hex[:24]
        now = _now()
        expires_at = _stamp(now + timedelta(hours=ttl_hours))
        limits = {
            "max_tasks": max_tasks,
            "recommended_parallel_tasks": min(max_tasks, int(plan.get("max_parallel_tasks", 1))),
            "ttl_hours": ttl_hours,
            "dependency_gate": dependency_gate,
            "execution_deadline": expires_at,
            "note": "NODO limits queued task count and objective lifetime. Provider token/cost usage is not assumed unless the connected client reports it.",
        }
        if normalized_dispatch_budget is not None:
            limits["dispatch_budget"] = normalized_dispatch_budget
        state: dict[str, Any] = {
            "schema": _SCHEMA, "objective_id": objective_id, "owner": actor, "team_id": team_id,
            "goal": goal, "plan": plan, "risk_band": _risk_band(goal, plan["tasks"]),
            "requires_human_approval": True, "status": "pending_review", "revision": 1,
            "limits": limits, "created_at": _stamp(now), "updated_at": _stamp(now),
            "expires_at": expires_at, "approval": None, "dispatch": None,
        }
        digest = self._proposal_digest(state)
        state["proposal_sha256"] = digest
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            count = int(conn.execute("SELECT COUNT(*) FROM objectives WHERE owner=?", (actor,)).fetchone()[0])
            if count >= self.max_objectives:
                raise ObjectiveOrchestratorError("Objective history is full; archive objectives before creating another.")
            if idempotency_key is not None:
                prior = conn.execute("SELECT objective_id FROM objectives WHERE owner=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
                if prior:
                    conn.execute("ROLLBACK")
                    existing = self._load(actor, prior["objective_id"], admin=admin)
                    existing_limits = existing.get("limits", {}) if isinstance(existing, dict) else {}
                    if (existing and existing.get("goal") == goal and existing.get("team_id") == team_id
                            and int(existing_limits.get("max_tasks", -1)) == max_tasks
                            and int(existing_limits.get("ttl_hours", -1)) == ttl_hours
                            and existing_limits.get("dispatch_budget") == normalized_dispatch_budget
                            and existing_limits.get("dependency_gate", "completion") == dependency_gate):
                        return self.get_objective(actor, prior["objective_id"], swarm=swarm, admin=admin)  # type: ignore[return-value]
                    raise ObjectiveOrchestratorError("idempotency_key was already used with a different objective or execution budget.")
            conn.execute(
                "INSERT INTO objectives(objective_id,owner,team_id,created_at,updated_at,status,revision,proposal_sha256,state_json,idempotency_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (objective_id, actor, team_id, state["created_at"], state["updated_at"], state["status"], 1, digest, _canonical(state), idempotency_key),
            )
            self._append_event(conn, objective_id, "objective.planned", actor, {
                "proposal_sha256": digest, "team_id": team_id, "task_count": plan["task_count"],
                "risk_band": state["risk_band"], "model_invoked": False,
            })
            conn.execute("COMMIT")
        return self.get_objective(actor, objective_id, swarm=swarm, admin=admin)  # type: ignore[return-value]

    def review(self, *, owner: str, objective_id: str, decision: str, expected_revision: int,
               reviewer: str, note: str = "", admin: bool = False) -> dict[str, Any]:
        actor = _owner(owner)
        if decision not in {"approved", "rejected"}:
            raise ObjectiveOrchestratorError("decision must be approved or rejected.")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 1:
            raise ObjectiveOrchestratorError("expected_revision must be a positive integer.")
        if not isinstance(note, str) or len(note) > 500 or any(pattern.search(note) for pattern in _SECRET_PATTERNS):
            raise ObjectiveOrchestratorError("Review note is too long or appears to contain a credential.")
        state = self._load(actor, objective_id, admin=admin)
        if state is None:
            raise ObjectiveOrchestratorError("Objective not found.")
        if state["status"] != "pending_review":
            raise ObjectiveOrchestratorError("Objective is no longer awaiting review.")
        if state["revision"] != expected_revision:
            raise ObjectiveOrchestratorError("Objective changed since it was opened; reload before reviewing.")
        if _now() >= datetime.fromisoformat(state["expires_at"].replace("Z", "+00:00")):
            raise ObjectiveOrchestratorError("Objective expired; create a fresh plan before dispatch.")
        state["approval"] = {"decision": decision, "reviewer": _owner(reviewer), "note": note.strip(), "reviewed_at": _stamp()}
        state["status"] = "approved" if decision == "approved" else "rejected"
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._save_state(conn, state, expected_revision=expected_revision)
            self._append_event(conn, objective_id, f"objective.{decision}", reviewer, {
                "expected_revision": expected_revision, "revision": state["revision"], "note": note.strip(),
            })
            conn.execute("COMMIT")
        return self.get_objective(actor, objective_id, admin=admin)  # type: ignore[return-value]

    def dispatch(self, *, owner: str, objective_id: str, expected_revision: int,
                 swarm: Any, admin: bool = False) -> dict[str, Any]:
        actor = _owner(owner)
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 1:
            raise ObjectiveOrchestratorError("expected_revision must be a positive integer.")
        state = self._load(actor, objective_id, admin=admin)
        if state is None:
            raise ObjectiveOrchestratorError("Objective not found.")
        if state["status"] == "dispatched":
            result = self.get_objective(actor, objective_id, swarm=swarm, admin=admin)
            result["idempotent_replay"] = True
            return result
        if state["status"] != "approved" or not isinstance(state.get("approval"), dict) or state["approval"].get("decision") != "approved":
            raise ObjectiveOrchestratorError("Objective requires explicit human approval before dispatch.")
        if state["revision"] != expected_revision:
            raise ObjectiveOrchestratorError("Objective changed since approval; reload before dispatch.")
        if _now() >= datetime.fromisoformat(state["expires_at"].replace("Z", "+00:00")):
            raise ObjectiveOrchestratorError("Objective expired; create a fresh plan before dispatch.")
        try:
            # The idempotency key is stable across retries. If the process crashes after
            # Agent Swarm commits but before this service records the response, replay is safe.
            dispatch_key = f"objective:{objective_id}:{state['proposal_sha256'][:16]}"
            # Task keys are unique across the whole Agent Swarm team, not merely
            # within a single objective batch. Namespace each key by objective so
            # multi-stage pipelines can reuse the same specialist team safely.
            source_tasks = state["plan"]["tasks"]
            key_map = {
                str(item.get("key")): f"o{objective_id[-8:]}_{index}_{str(item.get('key', 'task'))[:12]}"
                for index, item in enumerate(source_tasks)
            }
            queued_tasks = []
            for item in source_tasks:
                adapted = dict(item)
                source_key = str(item.get("key"))
                adapted["key"] = key_map[source_key]
                adapted["depends_on"] = [key_map.get(str(dep), str(dep)) for dep in item.get("depends_on", [])]
                adapted["dependency_gate"] = state.get("limits", {}).get("dependency_gate", "completion")
                queued_tasks.append(adapted)
            budget_check = None
            budget = state.get("limits", {}).get("dispatch_budget") if isinstance(state.get("limits"), dict) else None
            if isinstance(budget, dict):
                material = json.dumps(source_tasks, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                input_estimate = ProviderTokenCounter().count(material, provider="generic").as_dict()
                output_allowance = len(source_tasks) * int(budget["max_output_tokens_per_task"])
                total_estimate = int(input_estimate["count"]) + output_allowance
                budget_check = {
                    "status": "within_estimate" if total_estimate <= int(budget["max_estimated_tokens"]) else "exceeded",
                    "estimated_input_tokens": int(input_estimate["count"]),
                    "reserved_output_tokens": output_allowance,
                    "estimated_total_tokens": total_estimate,
                    "max_estimated_tokens": int(budget["max_estimated_tokens"]),
                    "method": input_estimate["method"],
                    "source": "pipeline_pre_dispatch_estimate",
                    "hard_provider_cap": False,
                    "note": "This gate blocks dispatch when the declared estimate exceeds the stage budget. Connected clients/providers may use more tokens; their actual usage must be reported separately and this is not a billing hard cap.",
                }
                if total_estimate > int(budget["max_estimated_tokens"]):
                    raise ObjectiveOrchestratorError(
                        f"Dispatch blocked by pipeline token estimate: {total_estimate} exceeds stage budget {budget['max_estimated_tokens']}. Increase the stage budget by recreating the pipeline or reduce its task/output limits."
                    )
            queued = swarm.create_tasks(
                state["team_id"], actor, queued_tasks,
                admin=admin, idempotency_key=dispatch_key,
            )
        except (AgentSwarmError, PermissionError) as exc:
            raise ObjectiveOrchestratorError(str(exc)) from exc
        state["dispatch"] = {
            "created_at": _stamp(), "dispatch_key": dispatch_key, "result": queued,
            "execution": "queued_for_connected_provider_clients", "model_invoked_by_nodo": False,
            "commands_executed_by_nodo": False, "automatic_merge_or_deploy": False,
            "budget_check": budget_check,
        }
        state["status"] = "dispatched"
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._save_state(conn, state, expected_revision=expected_revision)
            self._append_event(conn, objective_id, "objective.dispatched", actor, {
                "task_count": len(queued.get("created", [])), "dispatch_key": dispatch_key,
                "swarm_idempotent_replay": bool(queued.get("idempotent_replay")),
                "budget_status": budget_check.get("status") if budget_check else "not_configured",
                "estimated_tokens": budget_check.get("estimated_total_tokens") if budget_check else None,
            })
            conn.execute("COMMIT")
        return self.get_objective(actor, objective_id, swarm=swarm, admin=admin)  # type: ignore[return-value]






    def get_objective(self, owner: str, objective_id: str, *, swarm: Any | None = None,
                      admin: bool = False) -> dict[str, Any] | None:
        actor = _owner(owner)
        state = self._load(actor, objective_id, admin=admin)
        if state is None:
            return None
        result = dict(state)
        verification = self.verify_history(actor, objective_id, admin=admin)
        result["integrity"] = verification
        if state.get("dispatch") and swarm is not None:
            try:
                board = swarm.board(state["team_id"], actor, admin=admin, recover_expired=False)
                created = state["dispatch"]["result"].get("created", [])
                task_ids = {item.get("task_id") for item in created if isinstance(item, dict)}
                task_keys = {item.get("task_key") for item in created if isinstance(item, dict)}
                tasks = [item for item in board.get("tasks", []) if item.get("task_id") in task_ids or item.get("task_key") in task_keys]
                counts: dict[str, int] = {}
                for task in tasks:
                    status = str(task.get("status", "unknown"))
                    counts[status] = counts.get(status, 0) + 1
                finished = counts.get("completed", 0) + counts.get("accepted", 0)
                accepted = counts.get("accepted", 0)
                blocked = counts.get("blocked", 0)
                all_accepted = bool(created) and accepted == len(created)
                pending_review = counts.get("completed", 0) + blocked
                recommended_action = (
                    "goal_signed_off" if state.get("status") == "signed_off" else
                    "human_signoff_goal" if all_accepted else
                    "investigate_blocked_tasks" if blocked else
                    "review_task_results" if pending_review else
                    "wait_for_connected_workers" if counts.get("queued", 0) or counts.get("claimed", 0) else
                    "refresh_team_board"
                )
                result["progress"] = {
                    "total": len(created), "visible": len(tasks), "by_status": counts,
                    "finished": finished, "percent": round(finished / len(created) * 100, 1) if created else 0.0,
                    "accepted": accepted, "accepted_percent": round(accepted / len(created) * 100, 1) if created else 0.0,
                    "pending_human_review": pending_review, "all_tasks_accepted": all_accepted,
                    "ready_for_human_signoff": all_accepted and state.get("status") != "signed_off",
                    "human_goal_signoff_required": state.get("status") != "signed_off",
                    "goal_signed_off": state.get("status") == "signed_off",
                    "dependency_gate": state.get("limits", {}).get("dependency_gate", "completion"),
                    "ready_or_queued": counts.get("queued", 0), "claimed": counts.get("claimed", 0),
                    "blocked": blocked, "recommended_next_action": recommended_action,
                    "quality_gate": "signed_off" if state.get("status") == "signed_off" else "accepted" if all_accepted else "review_required" if pending_review else "in_progress",
                    "note": "Progress is based on Agent Swarm task states. Completed work is not accepted until the team owner reviews it; all accepted tasks still require human goal sign-off. Connected clients perform provider work. Percentages are task counts, not quality or goal-completion guarantees.",
                }
            except (AgentSwarmError, PermissionError) as exc:
                result["progress"] = {"status": "unavailable", "reason": str(exc)}
        return result

    def list_objectives(self, owner: str, limit: int = 20, *, admin: bool = False, swarm: Any | None = None) -> dict[str, Any]:
        actor = _owner(owner)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ObjectiveOrchestratorError("limit must be between 1 and 100.")
        with self._connect() as conn:
            if admin:
                rows = conn.execute("SELECT objective_id FROM objectives ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = conn.execute("SELECT objective_id FROM objectives WHERE owner=? ORDER BY created_at DESC LIMIT ?", (actor, limit)).fetchall()
        objectives: list[dict[str, Any]] = []
        for row in rows:
            state = self._load(actor, row["objective_id"], admin=admin)
            if state is None:
                continue
            integrity = self.verify_history(actor, row["objective_id"], admin=admin)
            item = {
                "objective_id": state["objective_id"], "team_id": state["team_id"], "goal": state["goal"],
                "status": state["status"], "revision": state["revision"], "risk_band": state["risk_band"],
                "task_count": state["plan"]["task_count"], "created_at": state["created_at"],
                "expires_at": state["expires_at"], "proposal_sha256": state["proposal_sha256"],
                "integrity": integrity,
            }
            if swarm is not None and state.get("dispatch"):
                try:
                    live = self.get_objective(actor, row["objective_id"], swarm=swarm, admin=admin)
                    if live and isinstance(live.get("progress"), dict):
                        item["progress"] = live["progress"]
                except ObjectiveOrchestratorError:
                    item["progress"] = {"quality_gate": "unavailable", "recommended_next_action": "inspect_objective_detail"}
            objectives.append(item)
        return {"objectives": objectives, "owner_scoped": not admin, "limit": limit}

    def verify_history(self, owner: str, objective_id: str, *, admin: bool = False) -> dict[str, Any]:
        actor = _owner(owner)
        state = self._load(actor, objective_id, admin=admin)
        if state is None:
            return {"valid": False, "event_count": 0, "proposal_valid": False, "history_valid": False}
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM objective_events WHERE objective_id=? ORDER BY sequence", (objective_id,)).fetchall()
        previous = _ZERO_HASH
        valid = bool(rows)
        for row in rows:
            if row["previous_sha256"] != previous:
                valid = False
                break
            calculated = self._event_digest(
                objective_id, previous, row["event_type"], row["created_at"], row["actor"], row["payload_json"],
            )
            if calculated != row["event_sha256"]:
                valid = False
                break
            try:
                json.loads(row["payload_json"])
            except json.JSONDecodeError:
                valid = False
                break
            previous = calculated
        proposal_valid = state.get("proposal_sha256") == self._proposal_digest(state)
        return {"valid": bool(valid and proposal_valid), "event_count": len(rows),
                "proposal_valid": proposal_valid, "history_valid": valid,
                "latest_event_sha256": previous if rows else None}
