"""NODO Office and Viewcode: role-focused agent workspace and change observability.

Office renders configured Agent Swarm specialist slots; it never claims that a
provider is online unless a real Swarm member has joined. Viewcode stores only
NODO-mediated activity metadata and explicitly submitted, bounded change previews.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import shutil
import subprocess
import tempfile
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .config import secure_private_directory, secure_private_file, tool_environment
from .sqlite_utils import connect_sqlite

_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key|authorization)(\s*[:=]\s*)['\"]?[^\s,'\";]{6,}"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})\b"),
)
_TEAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")



class _ClosingSQLiteConnection(sqlite3.Connection):
    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> Any:
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _redact(text: str) -> str:
    value = text
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub(lambda m: (m.group(1) + m.group(2) + "[REDACTED]") if m.lastindex and m.lastindex >= 2 else "[REDACTED]", value)
    return value


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 240:
        raise OfficeViewcodeError("file_path must be a relative path of up to 240 characters.")
    raw = value.strip().replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw) or any(part in {"", ".", ".."} for part in raw.split("/")):
        raise OfficeViewcodeError("file_path must not be absolute or contain traversal segments.")
    clean = str(PurePosixPath(raw))
    if PurePosixPath(clean).name.casefold() in {".env", "id_rsa", "id_ed25519", "credentials.json", "secrets.json"}:
        raise OfficeViewcodeError("Sensitive credential files cannot be recorded as code previews.")
    return clean


class OfficeViewcodeError(ValueError):
    pass


class OfficeService:
    """Stores visual/persona preferences per local principal, without model inference."""

    def __init__(self, database: Path | str) -> None:
        self.database = Path(database).expanduser()
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Office database cannot be a symbolic link.")
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS office_preferences(
                principal TEXT PRIMARY KEY, theme TEXT NOT NULL DEFAULT 'horizon',
                self_assign_enabled INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS office_workers(
                principal TEXT NOT NULL, role TEXT NOT NULL, display_name TEXT NOT NULL,
                personality TEXT NOT NULL, skin TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY(principal, role))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS office_shared_rooms(
                room_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, created_by TEXT NOT NULL,
                name TEXT NOT NULL, theme TEXT NOT NULL, desk TEXT NOT NULL, view_mode TEXT NOT NULL,
                worker_order_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_office_shared_rooms_team ON office_shared_rooms(team_id,updated_at DESC)")
            # Additive migrations preserve rooms created by earlier releases.
            room_columns = {row[1] for row in conn.execute("PRAGMA table_info(office_shared_rooms)").fetchall()}
            if "revision" not in room_columns:
                conn.execute("ALTER TABLE office_shared_rooms ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
            if "updated_by" not in room_columns:
                conn.execute("ALTER TABLE office_shared_rooms ADD COLUMN updated_by TEXT NOT NULL DEFAULT ''")
                conn.execute("UPDATE office_shared_rooms SET updated_by=created_by WHERE updated_by=''")
            conn.execute("""CREATE TABLE IF NOT EXISTS office_team_presence(
                team_id TEXT NOT NULL, principal TEXT NOT NULL, status TEXT NOT NULL,
                last_seen TEXT NOT NULL, PRIMARY KEY(team_id,principal))""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_office_team_presence_seen ON office_team_presence(team_id,last_seen DESC)")
            conn.execute("""CREATE TABLE IF NOT EXISTS office_room_events(
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, team_id TEXT NOT NULL, room_id TEXT,
                principal TEXT NOT NULL, event_type TEXT NOT NULL, details_json TEXT NOT NULL,
                created_at TEXT NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_office_room_events_team ON office_room_events(team_id,event_id DESC)")
            conn.execute("""CREATE TABLE IF NOT EXISTS nodi_action_proposals(
                proposal_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, created_by TEXT NOT NULL,
                goal TEXT NOT NULL, summary TEXT NOT NULL, tasks_json TEXT NOT NULL,
                status TEXT NOT NULL, decided_by TEXT, decision_note TEXT NOT NULL DEFAULT '',
                result_json TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_nodi_action_proposals_team ON nodi_action_proposals(team_id,created_at DESC)")
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, factory=_ClosingSQLiteConnection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def preferences(self, principal: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM office_preferences WHERE principal=?", (principal,)).fetchone()
        if row is None:
            return {"theme": "horizon", "self_assign_enabled": False}
        return {"theme": row["theme"], "self_assign_enabled": bool(row["self_assign_enabled"])}



    def workspace(self, principal: str, teams: list[dict[str, Any]], board: dict[str, Any] | None = None) -> dict[str, Any]:
        prefs = self.preferences(principal)
        profiles: dict[str, dict[str, Any]] = {}
        with self._connect() as conn:
            rows = conn.execute("SELECT role,display_name,personality,skin FROM office_workers WHERE principal=?", (principal,)).fetchall()
        profiles = {row["role"]: dict(row) for row in rows}
        workers: list[dict[str, Any]] = []
        if board:
            tasks = board.get("tasks", [])
            for agent in board.get("agents", []):
                role = agent.get("role", "specialist")
                related = [task for task in tasks if task.get("role") == role]
                active = next((task for task in related if task.get("status") == "claimed"), None)
                queued = next((task for task in related if task.get("status") == "queued"), None)
                custom = profiles.get(role, {})
                workers.append({
                    "role": role, "label": custom.get("display_name") or agent.get("label") or role,
                    "domain": agent.get("domain", "general"),
                    "personality": custom.get("personality", "balanced"),
                    "skin": custom.get("skin", "mint"),
                    "status": "working" if active else ("ready" if queued else "idle"),
                    "task": (active or queued or {}).get("title"),
                    "task_status": (active or queued or {}).get("status"),
                    "configured_status": agent.get("status", "configured"),
                    "presence": "role_slot_not_live_presence",
                })
        return {
            "schema": "nodo.office.workspace.v1", "preferences": prefs,
            "teams": teams, "workers": workers,
            "selected_team": (board or {}).get("team"),
            "tasks": (board or {}).get("tasks", []),
            "task_counts": (board or {}).get("task_counts", {}),
            "autonomy": {
                "enabled": prefs["self_assign_enabled"],
                "mode": "agent_initiated_claims_via_swarm_tools" if prefs["self_assign_enabled"] else "manual_claims",
                "note": "When enabled, the Office persona brief asks connected provider clients to inspect the shared board and claim suitable tasks through Agent Swarm. NODO does not generate model thoughts or claim tasks as a fake worker.",
            },
            "presence_policy": "Configured specialist role slots are not proof that a provider is online. Live activity is inferred only from real Agent Swarm task claims.",
        }








    def list_action_proposals(self, team_id: str, limit: int = 20) -> dict[str, Any]:
        if not isinstance(team_id, str) or not _TEAM_RE.fullmatch(team_id):
            raise OfficeViewcodeError("team_id is invalid.")
        limit = max(1, min(int(limit), 50))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM nodi_action_proposals WHERE team_id=? ORDER BY created_at DESC LIMIT ?", (team_id, limit)).fetchall()
        items = []
        for row in rows:
            items.append({"proposal_id": row["proposal_id"], "team_id": row["team_id"], "created_by": row["created_by"],
                          "goal": row["goal"], "summary": row["summary"], "tasks": json.loads(row["tasks_json"]),
                          "status": row["status"], "decided_by": row["decided_by"], "decision_note": row["decision_note"],
                          "result": json.loads(row["result_json"]) if row["result_json"] else None,
                          "created_at": row["created_at"], "updated_at": row["updated_at"]})
        return {"schema": "nodo.nodi.action-proposals.v1", "team_id": team_id, "proposals": items,
                "execution_policy": "only an explicit team-owner approval can enqueue the whitelisted Agent Swarm task-creation action"}







class ViewcodeService:
    """Append-only, principal-scoped activity and diff previews for NODO-mediated work."""

    MAX_PREVIEW_BYTES = 24 * 1024

    def __init__(self, database: Path | str, retention: int = 10000) -> None:
        self.database = Path(database).expanduser()
        secure_private_directory(self.database.parent)
        self.retention = retention
        if self.database.is_symlink():
            raise RuntimeError("Viewcode database cannot be a symbolic link.")
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS viewcode_events(
                event_id TEXT PRIMARY KEY, principal TEXT NOT NULL, team_id TEXT,
                event_type TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
                summary TEXT NOT NULL, status TEXT NOT NULL, before_text TEXT, after_text TEXT,
                subject_event_id TEXT, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL,
                created_at TEXT NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_viewcode_principal_created ON viewcode_events(principal,created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_viewcode_subject ON viewcode_events(subject_event_id,created_at)")
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, factory=_ClosingSQLiteConnection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _append(self, principal: str, *, team_id: str | None, event_type: str, action: str,
                target: str, summary: str, status: str, before_text: str | None = None,
                after_text: str | None = None, subject_event_id: str | None = None) -> dict[str, Any]:
        event_id, created = "vce_" + uuid.uuid4().hex[:20], _now()
        with self._connect() as conn:
            if event_type == "activity":  # one per tool call; proposals and decisions still wait for the disk
                conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("BEGIN IMMEDIATE")
            previous = conn.execute("SELECT event_hash FROM viewcode_events WHERE principal=? ORDER BY rowid DESC LIMIT 1", (principal,)).fetchone()
            previous_hash = previous["event_hash"] if previous else "0" * 64
            material = {"event_id": event_id, "principal": principal, "team_id": team_id, "event_type": event_type, "action": action, "target": target, "summary": summary, "status": status, "before": before_text, "after": after_text, "subject": subject_event_id, "created_at": created, "previous_hash": previous_hash}
            digest = hashlib.sha256(json.dumps(material, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            conn.execute("INSERT INTO viewcode_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id, principal, team_id, event_type, action, target, summary, status, before_text, after_text, subject_event_id, previous_hash, digest, created))
            conn.execute("DELETE FROM viewcode_events WHERE rowid IN (SELECT rowid FROM viewcode_events WHERE principal=? ORDER BY rowid DESC LIMIT -1 OFFSET ?)", (principal, self.retention))
            conn.commit()
        return {"event_id": event_id, "event_type": event_type, "action": action, "target": target, "summary": summary, "status": status, "created_at": created, "event_hash": digest}

    def record_activity(self, principal: str, action: str, summary: str, target: str = "", team_id: str | None = None, status: str = "observed") -> dict[str, Any]:
        safe_action = re.sub(r"[^a-z0-9_.-]", "_", str(action).casefold())[:64] or "tool.call"
        safe_target = _redact(str(target))[:240]
        safe_summary = _redact(str(summary))[:500]
        return self._append(principal, team_id=team_id, event_type="activity", action=safe_action,
                            target=safe_target, summary=safe_summary, status=status if status in {"observed", "failed", "denied"} else "observed")

    def propose_change(self, principal: str, *, action: str, file_path: str, summary: str,
                       before: str, after: str, team_id: str | None = None) -> dict[str, Any]:
        clean_path = _path(file_path)
        if action not in {"add", "remove", "improve", "refactor", "fix", "test", "document"}:
            raise OfficeViewcodeError("Unsupported Viewcode change action.")
        if not isinstance(before, str) or not isinstance(after, str):
            raise OfficeViewcodeError("before and after must be strings.")
        before, after = _redact(before), _redact(after)
        if len(before.encode("utf-8")) > self.MAX_PREVIEW_BYTES or len(after.encode("utf-8")) > self.MAX_PREVIEW_BYTES:
            raise OfficeViewcodeError("Change preview is limited to 24 KiB per side.")
        if before == after:
            raise OfficeViewcodeError("A change preview must contain a real difference.")
        return self._append(principal, team_id=team_id, event_type="change.proposed", action=action,
                            target=clean_path, summary=_redact(summary)[:500], status="proposed",
                            before_text=before, after_text=after)

    def decide(self, principal: str, event_id: str, decision: str, note: str = "") -> dict[str, Any]:
        if decision not in {"approved", "rejected", "rolled_back"}:
            raise OfficeViewcodeError("decision must be approved, rejected or rolled_back.")
        with self._connect() as conn:
            row = conn.execute("SELECT event_id,team_id,target,action FROM viewcode_events WHERE principal=? AND event_id=? AND event_type='change.proposed'", (principal, event_id)).fetchone()
            if row is None:
                raise OfficeViewcodeError("Change preview not found for this principal.")
            previous_decision = conn.execute("SELECT event_id FROM viewcode_events WHERE principal=? AND subject_event_id=? AND event_type='change.decision' ORDER BY created_at DESC LIMIT 1", (principal, event_id)).fetchone()
        if previous_decision:
            raise OfficeViewcodeError("This change preview already has a decision.")
        return self._append(principal, team_id=row["team_id"], event_type="change.decision", action=row["action"],
                            target=row["target"], summary=_redact(note)[:500] or f"Change {decision}.",
                            status=decision, subject_event_id=event_id)

    def export_approved_patch(self, principal: str, event_id: str) -> dict[str, Any]:
        """Return a unified diff only after the owner explicitly approved its preview.

        Exporting a patch never writes to a project directory. The caller must review
        and apply the downloaded patch in the intended workspace.
        """
        if not isinstance(event_id, str) or not re.fullmatch(r"vce_[a-f0-9]{20}", event_id):
            raise OfficeViewcodeError("Invalid Viewcode event ID.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM viewcode_events WHERE principal=? AND event_id=? AND event_type='change.proposed'",
                               (principal, event_id)).fetchone()
            if row is None:
                raise OfficeViewcodeError("Change preview not found for this principal.")
            decision = conn.execute("SELECT status FROM viewcode_events WHERE principal=? AND subject_event_id=? AND event_type='change.decision' ORDER BY rowid DESC LIMIT 1",
                                    (principal, event_id)).fetchone()
        if decision is None or decision["status"] != "approved":
            raise OfficeViewcodeError("Only an explicitly approved change preview can be exported as a patch.")
        before = row["before_text"] or ""
        after = row["after_text"] or ""
        path = row["target"]
        lines = list(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                         fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="\n"))
        patch = "".join(lines)
        patch_hash = hashlib.sha256(patch.encode("utf-8")).hexdigest()
        return {"event_id": event_id, "file_path": path, "patch": patch,
                "patch_sha256": patch_hash,
                "base_sha256": hashlib.sha256(before.encode("utf-8")).hexdigest(),
                "proposed_sha256": hashlib.sha256(after.encode("utf-8")).hexdigest(),
                "applied": False,
                "note": "Patch export only. NODO did not write to or modify your project files."}

    def validate_in_isolated_workspace(self, principal: str, event_id: str) -> dict[str, Any]:
        """Statically validate a proposed change in a temporary workspace.

        This is a non-executing validation lane: source code is parsed, never run;
        only temporary files are created and the user's project is never opened.
        """
        if not isinstance(principal, str) or not principal.strip() or len(principal) > 120:
            raise OfficeViewcodeError("principal is invalid.")
        if not isinstance(event_id, str) or not re.fullmatch(r"vce_[a-f0-9]{20}", event_id):
            raise OfficeViewcodeError("Invalid Viewcode event ID.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM viewcode_events WHERE principal=? AND event_id=? AND event_type='change.proposed'",
                               (principal, event_id)).fetchone()
            decision = conn.execute("SELECT status FROM viewcode_events WHERE principal=? AND subject_event_id=? AND event_type='change.decision' ORDER BY rowid DESC LIMIT 1",
                                    (principal, event_id)).fetchone()
        if row is None:
            raise OfficeViewcodeError("Change preview not found for this principal.")
        if decision is not None and decision["status"] in {"rejected", "rolled_back"}:
            raise OfficeViewcodeError("A rejected or rolled-back proposal cannot enter validation.")

        relative = _path(row["target"])
        before = row["before_text"] or ""
        after = row["after_text"] or ""
        base_hash = hashlib.sha256(before.encode("utf-8")).hexdigest()
        proposed_hash = hashlib.sha256(after.encode("utf-8")).hexdigest()
        checks: list[dict[str, Any]] = []
        status = "passed"
        with tempfile.TemporaryDirectory(prefix="nodo-viewcode-check-", dir=str(self.database.parent)) as temporary:
            isolated_root = Path(temporary).resolve()
            base_path = (isolated_root / "base" / relative).resolve()
            candidate_path = (isolated_root / "candidate" / relative).resolve()
            for candidate in (base_path, candidate_path):
                if isolated_root not in candidate.parents:
                    raise OfficeViewcodeError("Isolated validation path escaped its temporary workspace.")
                candidate.parent.mkdir(parents=True, exist_ok=True)
            base_path.write_bytes(before.encode("utf-8"))
            candidate_path.write_bytes(after.encode("utf-8"))
            checks.append({"name": "path_isolation", "status": "passed", "detail": "El archivo quedó dentro de una carpeta temporal privada."})
            checks.append({"name": "base_hash", "status": "passed" if hashlib.sha256(base_path.read_bytes()).hexdigest() == base_hash else "failed"})
            checks.append({"name": "proposed_hash", "status": "passed" if hashlib.sha256(candidate_path.read_bytes()).hexdigest() == proposed_hash else "failed"})
            suffix = candidate_path.suffix.casefold()
            try:
                if suffix == ".py":
                    ast.parse(candidate_path.read_text(encoding="utf-8"), filename=relative)
                    checks.append({"name": "python_syntax", "status": "passed", "detail": "El código Python se pudo analizar sin ejecutarlo."})
                elif suffix == ".json":
                    json.loads(candidate_path.read_text(encoding="utf-8"))
                    checks.append({"name": "json_syntax", "status": "passed", "detail": "El JSON es válido."})
                elif suffix in {".js", ".mjs", ".cjs"}:
                    node = shutil.which("node")
                    if node:
                        completed = subprocess.run([node, "--check", str(candidate_path)], cwd=isolated_root,
                                                   capture_output=True, text=True, timeout=6,
                                                   env=tool_environment())
                        if completed.returncode == 0:
                            checks.append({"name": "javascript_syntax", "status": "passed", "detail": "Node comprobó la sintaxis; el archivo no se ejecutó."})
                        else:
                            checks.append({"name": "javascript_syntax", "status": "failed", "detail": (completed.stderr or completed.stdout or "Error de sintaxis.")[-500:]})
                    else:
                        checks.append({"name": "javascript_syntax", "status": "skipped", "detail": "Node.js no está instalado; no se hizo la comprobación de sintaxis."})
                elif suffix in {".html", ".htm"}:
                    from html.parser import HTMLParser
                    parser = HTMLParser(convert_charrefs=True)
                    parser.feed(candidate_path.read_text(encoding="utf-8"))
                    parser.close()
                    checks.append({"name": "html_parse", "status": "passed", "detail": "El documento fue leído por el parser estándar; esto no sustituye una validación HTML completa."})
                else:
                    checks.append({"name": "language_validation", "status": "skipped", "detail": f"No hay validador estático integrado para {suffix or 'archivos sin extensión'}."})
            except (SyntaxError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
                checks.append({"name": f"{suffix.lstrip('.') or 'file'}_syntax", "status": "failed", "detail": f"{type(exc).__name__}: {str(exc)[:300]}"})
            except subprocess.TimeoutExpired:
                checks.append({"name": "javascript_syntax", "status": "failed", "detail": "La comprobación de sintaxis superó los 6 segundos."})

        failed = [item for item in checks if item["status"] == "failed"]
        skipped = [item for item in checks if item["status"] == "skipped"]
        status = "failed" if failed else ("partial" if skipped else "passed")
        summary = f"Viewcode validó {relative}: {len(checks) - len(failed) - len(skipped)} comprobaciones correctas, {len(failed)} fallidas y {len(skipped)} omitidas."
        event = self._append(principal, team_id=row["team_id"], event_type="change.validation", action="validate",
                             target=relative, summary=summary, status=status, subject_event_id=event_id)
        return {"schema": "nodo.viewcode.isolated-validation.v1", "event_id": event["event_id"],
                "subject_event_id": event_id, "status": status, "checks": checks,
                "isolated_workspace": True, "code_executed": False, "network_access": False,
                "project_files_modified": False,
                "note": "Se validó una copia temporal. No se ejecutó código y no se modificó el proyecto original."}

    def list_events(self, principal: str, limit: int = 100, team_id: str | None = None) -> dict[str, Any]:
        limit = max(1, min(int(limit), 250))
        with self._connect() as conn:
            if team_id:
                rows = conn.execute("SELECT * FROM viewcode_events WHERE principal=? AND (team_id=? OR team_id IS NULL) ORDER BY created_at DESC,event_id DESC LIMIT ?", (principal, team_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM viewcode_events WHERE principal=? ORDER BY created_at DESC,event_id DESC LIMIT ?", (principal, limit)).fetchall()
        events = [dict(row) for row in rows]
        decisions = {row["subject_event_id"]: row for row in events if row["event_type"] == "change.decision"}
        output = []
        for row in events:
            is_change = row["event_type"] == "change.proposed"
            output.append({
                "event_id": row["event_id"], "event_type": row["event_type"], "action": row["action"],
                "target": row["target"], "summary": row["summary"],
                "status": decisions.get(row["event_id"], {}).get("status", row["status"]) if isinstance(decisions.get(row["event_id"]), dict) else (decisions[row["event_id"]]["status"] if row["event_id"] in decisions else row["status"]),
                "decision_note": decisions[row["event_id"]]["summary"] if row["event_id"] in decisions else None,
                "before": row["before_text"] if is_change else None, "after": row["after_text"] if is_change else None,
                "event_hash": row["event_hash"], "previous_hash": row["previous_hash"], "created_at": row["created_at"],
            })
        return {"schema": "nodo.viewcode.feed.v1", "events": output,
                "coverage": "NODO tool calls are observed automatically. External file edits appear only when the connected client reports them through Viewcode change proposal; direct actions outside NODO cannot be observed.",
                "retention": self.retention, "append_only": True}

    def verify_chain(self, principal: str) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM viewcode_events WHERE principal=? ORDER BY rowid", (principal,)).fetchall()
        previous_hash = rows[0]["previous_hash"] if rows else "0" * 64
        for row in rows:
            material = {"event_id": row["event_id"], "principal": principal, "team_id": row["team_id"], "event_type": row["event_type"], "action": row["action"], "target": row["target"], "summary": row["summary"], "status": row["status"], "before": row["before_text"], "after": row["after_text"], "subject": row["subject_event_id"], "created_at": row["created_at"], "previous_hash": previous_hash}
            digest = hashlib.sha256(json.dumps(material, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if row["previous_hash"] != previous_hash or row["event_hash"] != digest:
                return {"valid": False, "checked_events": len(rows), "failed_event": row["event_id"]}
            previous_hash = digest
        return {"valid": True, "checked_events": len(rows), "head_hash": previous_hash}
