"""AI Fabric: provider capability inventory, evidence-based benchmarks and governed code patches.

This module deliberately does not execute model calls or generated project code. It
composes existing NODO execution/runtime facilities while adding owner-scoped evidence
and a two-person patch lifecycle (author -> independent reviewer -> explicit apply).
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from statistics import median
from typing import Any, Literal

from . import ai_providers
from .config import secure_private_directory, secure_private_file
from .sensitive_fields import is_sensitive_field_name
from .sqlite_utils import connect_sqlite


class AIFabricError(ValueError):
    """A safe, user-correctable AI Fabric operation error."""


_MAX_PATCH_BYTES = 128 * 1024
_MAX_SOURCE_BYTES = 1024 * 1024
_MAX_REASON = 1200
_PROJECT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|authorization|token)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=:-]{12,})"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")

_PROVIDER_SPECS = tuple(
    {"provider": spec.provider, "protocol": spec.protocol, "credential_env": spec.credential_env,
     "endpoint_env": spec.endpoint_env, "local": spec.local}
    for spec in ai_providers.SPECS
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AIFabricError("The submitted data must be finite JSON.") from exc


def _reject_secret_payload(value: Any, depth: int = 0) -> None:
    if depth > 10:
        raise AIFabricError("Payload nesting exceeds 10 levels.")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 80:
                raise AIFabricError("Payload keys must be strings of at most 80 characters.")
            if is_sensitive_field_name(key):
                raise AIFabricError(f"Sensitive field '{key}' cannot be stored as benchmark evidence.")
            _reject_secret_payload(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 300:
            raise AIFabricError("Payload lists may contain at most 300 items.")
        for child in value:
            _reject_secret_payload(child, depth + 1)
    elif isinstance(value, str) and len(value) > 16_384:
        raise AIFabricError("Payload strings are limited to 16 KiB.")


def _secret_scan(text: str) -> None:
    if _PRIVATE_KEY.search(text):
        raise AIFabricError("Patch appears to contain a private key; remove credentials before proposing it.")
    for match in _SECRET_ASSIGNMENT.finditer(text):
        value = match.group(1).strip("'\" ")
        if len(value) >= 12 and not value.lower().startswith(("your_", "replace_", "<", "${", "changeme")):
            raise AIFabricError("Patch appears to contain a credential assignment; redact it before proposing the change.")


class AIFabricService:
    """Owner-scoped AI provider inventory, benchmark evidence and governed file patches."""

    def __init__(self, database: Path | str, projects_root: Path | str, execution_engine: Any = None) -> None:
        self.database = Path(database).expanduser()
        self.projects_root = Path(projects_root).expanduser().resolve()
        self.execution_engine = execution_engine
        self.backup_root = self.database.parent / "ai-fabric-backups"
        secure_private_directory(self.database.parent)
        secure_private_directory(self.backup_root)
        if self.database.is_symlink() or self.projects_root.is_symlink():
            raise RuntimeError("AI Fabric paths cannot be symbolic links.")
        self._lock = threading.RLock()
        self._init_db()
        secure_private_file(self.database)

    @contextmanager
    def _connect(self):
        conn = connect_sqlite(self.database, timeout=12, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=12000")
        try:
            yield conn
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS fabric_benchmark_evidence(
                    evidence_id TEXT PRIMARY KEY, owner TEXT NOT NULL, provider TEXT NOT NULL,
                    model TEXT NOT NULL, suite TEXT NOT NULL, task_class TEXT NOT NULL,
                    quality_score REAL, latency_ms REAL, cost_usd REAL,
                    sample_count INTEGER NOT NULL, recorded_at TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'caller_reported'
                );
                CREATE INDEX IF NOT EXISTS idx_fabric_benchmark_scope
                    ON fabric_benchmark_evidence(owner,suite,task_class,recorded_at DESC);
                CREATE TABLE IF NOT EXISTS fabric_patch_proposals(
                    patch_id TEXT PRIMARY KEY, owner TEXT NOT NULL, project_id TEXT NOT NULL,
                    relative_path TEXT NOT NULL, proposal_type TEXT NOT NULL,
                    rationale TEXT NOT NULL, base_sha256 TEXT NOT NULL,
                    proposed_sha256 TEXT NOT NULL, original_content BLOB NOT NULL,
                    proposed_content BLOB NOT NULL, diff_text TEXT NOT NULL,
                    validation_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL,
                    created_at TEXT NOT NULL, reviewed_by TEXT, reviewed_at TEXT,
                    review_note TEXT NOT NULL DEFAULT '', applied_at TEXT,
                    applied_sha256 TEXT, backup_name TEXT, rolled_back_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_fabric_patches_owner
                    ON fabric_patch_proposals(owner,created_at DESC);
            """)

    def providers(self, provider_credentials: dict[str, str] | None = None) -> dict[str, Any]:
        """Expose adapter readiness without disclosing secrets or probing external hosts."""
        engine_inventory = {}
        if self.execution_engine is not None and callable(getattr(self.execution_engine, "available_providers", None)):
            provider_status = (self.execution_engine.available_providers(provider_credentials)
                               if provider_credentials else self.execution_engine.available_providers())
            for item in provider_status:
                if isinstance(item, dict) and isinstance(item.get("provider"), str):
                    engine_inventory[item["provider"]] = item
        providers = []
        for spec in _PROVIDER_SPECS:
            configured_item = engine_inventory.get(spec["provider"], {})
            if self.execution_engine is None:
                if spec["provider"] == "ollama":
                    fallback_configured = os.environ.get("NODO_OLLAMA_ENABLED", "false").strip().casefold() in {"1", "true", "yes"}
                elif spec["provider"] == "openai-compatible":
                    fallback_configured = bool(os.environ.get("NODO_OPENAI_COMPATIBLE_BASE_URL", "").strip())
                elif spec["credential_env"]:
                    fallback_configured = bool(os.environ.get(spec["credential_env"], "").strip())
                else:
                    fallback_configured = False
            else:
                fallback_configured = False
            configured = bool(configured_item.get("configured", fallback_configured))
            providers.append({
                "provider": spec["provider"], "protocol": spec["protocol"],
                "configured": configured,
                "credential_present": bool(os.environ.get(spec["credential_env"], "").strip()) if spec["credential_env"] else False,
                "credential_source": configured_item.get("credential_source", "environment_or_local_configuration"),
                "local": spec["local"],
                "endpoint_configured": bool(configured_item.get("endpoint_configured", configured)),
                "secret_values_exposed": False,
                "note": "Configuration presence only; no network health check or billable request was performed.",
            })
        return {"providers": providers, "count": len(providers),
                "execution_engine_providers": sorted(engine_inventory or {x["provider"]: {} for x in _PROVIDER_SPECS})}


    def list_benchmarks(self, owner: str, limit: int = 100) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise AIFabricError("limit must be between 1 and 500.")
        with self._connect() as conn:
            rows = conn.execute("SELECT evidence_id,provider,model,suite,task_class,quality_score,latency_ms,cost_usd,sample_count,recorded_at,source FROM fabric_benchmark_evidence WHERE owner=? ORDER BY recorded_at DESC LIMIT ?", (owner, limit)).fetchall()
        return {"evidence": [dict(row) | {"verified_by_nodo": False} for row in rows], "count": len(rows)}

    def compare_benchmarks(self, owner: str, suite: str, task_class: str, objective: str) -> dict[str, Any]:
        if objective not in {"cost", "quality", "latency", "balanced"}:
            raise AIFabricError("objective must be cost, quality, latency or balanced.")
        with self._connect() as conn:
            rows = conn.execute("""SELECT provider,model,quality_score,latency_ms,cost_usd,sample_count
                FROM fabric_benchmark_evidence WHERE owner=? AND suite=? AND task_class=? ORDER BY recorded_at DESC""",
                (owner, suite, task_class)).fetchall()
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in rows:
            grouped.setdefault((row["provider"], row["model"]), []).append(dict(row))
        candidates = []
        for (provider, model), samples in grouped.items():
            quality_values = [x["quality_score"] for x in samples if x["quality_score"] is not None]
            latency_values = [x["latency_ms"] for x in samples if x["latency_ms"] is not None]
            cost_values = [x["cost_usd"] for x in samples if x["cost_usd"] is not None]
            candidates.append({
                "provider": provider, "model": model, "runs": len(samples),
                "quality_score_median": median(quality_values) if quality_values else None,
                "latency_ms_median": median(latency_values) if latency_values else None,
                "cost_usd_median": median(cost_values) if cost_values else None,
                "quality_observations": len(quality_values), "latency_observations": len(latency_values),
                "cost_observations": len(cost_values),
                "sample_count_total": sum(x["sample_count"] for x in samples),
            })
        comparable = len(candidates) >= 2 and all(x["runs"] >= 3 for x in candidates)
        needed = {"cost": (("cost_usd_median", "cost_observations"),), "quality": (("quality_score_median", "quality_observations"),), "latency": (("latency_ms_median", "latency_observations"),), "balanced": (("cost_usd_median", "cost_observations"), ("quality_score_median", "quality_observations"), ("latency_ms_median", "latency_observations"))}[objective]
        comparable = comparable and all(all(c[value_key] is not None and c[count_key] >= 3 for value_key, count_key in needed) for c in candidates)
        winner = None
        if comparable:
            if objective == "cost":
                winner = min(candidates, key=lambda x: x["cost_usd_median"])
            elif objective == "quality":
                winner = max(candidates, key=lambda x: x["quality_score_median"])
            elif objective == "latency":
                winner = min(candidates, key=lambda x: x["latency_ms_median"])
            else:
                # Rank aggregation avoids comparing incompatible raw units.
                cost_order = {id(c): i for i, c in enumerate(sorted(candidates, key=lambda x: x["cost_usd_median"]))}
                quality_order = {id(c): i for i, c in enumerate(sorted(candidates, key=lambda x: x["quality_score_median"], reverse=True))}
                latency_order = {id(c): i for i, c in enumerate(sorted(candidates, key=lambda x: x["latency_ms_median"]))}
                rank_totals = {id(c): cost_order[id(c)] + quality_order[id(c)] + latency_order[id(c)] for c in candidates}
                best_rank = min(rank_totals.values())
                ranked = [candidate for candidate in candidates if rank_totals[id(candidate)] == best_rank]
                winner = ranked[0] if len(ranked) == 1 else None
        return {
            "suite": suite, "task_class": task_class, "objective": objective,
            "candidates": sorted(candidates, key=lambda x: (x["provider"], x["model"])),
            "comparable": bool(comparable), "minimum_runs_per_candidate": 3,
            "winner": ({"provider": winner["provider"], "model": winner["model"]} if winner else None),
            "evidence_quality": "caller_reported_not_independently_verified",
            "reason": ("A balanced ranking tie was detected; NODO does not pick an arbitrary winner." if comparable and winner is None else (None if comparable else "At least two candidates, three runs per candidate and all objective metrics are required. No winner is inferred from missing data.")),
        }

    def overview(self, owner: str) -> dict[str, Any]:
        with self._connect() as conn:
            benchmark_count = int(conn.execute("SELECT COUNT(*) FROM fabric_benchmark_evidence WHERE owner=?", (owner,)).fetchone()[0])
            patch_rows = conn.execute("SELECT status,COUNT(*) AS total FROM fabric_patch_proposals WHERE owner=? GROUP BY status", (owner,)).fetchall()
        statuses = {row["status"]: int(row["total"]) for row in patch_rows}
        return {
            "providers": self.providers(), "benchmark_evidence_count": benchmark_count,
            "patch_proposals": statuses, "total_patch_proposals": sum(statuses.values()),
            "governance": {"patches_require_independent_review": True, "patch_apply_requires_fresh_source_hash": True,
                           "rollback_requires_unchanged_applied_hash": True, "project_code_execution_by_fabric": False,
                           "benchmark_evidence_is_independently_verified": False},
        }

    def _project_file(self, project_id: str, relative_path: str, *, allow_hidden: bool = False) -> Path:
        if not isinstance(project_id, str) or not _PROJECT_ID.fullmatch(project_id):
            raise AIFabricError("project_id is invalid.")
        if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 240 or "\\" in relative_path or "\x00" in relative_path:
            raise AIFabricError("path must be a normalized relative POSIX path of at most 240 characters.")
        pure = PurePosixPath(relative_path)
        blocked = {".git", ".venv", "node_modules", "__pycache__", ".nodo", "secrets", "credentials", "private"}
        if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts) or any(part.casefold() in blocked for part in pure.parts):
            raise AIFabricError("Patch path is outside the permitted project workspace.")
        if any(part.startswith(".") for part in pure.parts) and not allow_hidden:
            raise AIFabricError("Hidden project paths cannot be patched.")
        if pure.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".env", ".db", ".sqlite", ".sqlite3"} or pure.name.casefold() in {"id_rsa", "id_ed25519", "authorized_keys"}:
            raise AIFabricError("Credential, key and database files cannot be patched through AI Fabric.")
        project = self.projects_root / project_id
        if project.is_symlink() or not project.is_dir():
            raise AIFabricError("Project directory was not found or is a symbolic link.")
        resolved_project = project.resolve()
        try:
            resolved_project.relative_to(self.projects_root)
        except ValueError as exc:
            raise AIFabricError("Project directory escapes the configured projects root.") from exc
        current = resolved_project
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                raise AIFabricError("Symbolic links are not allowed in patch paths.")
        try:
            target = current.resolve(strict=True)
            target.relative_to(resolved_project)
        except (FileNotFoundError, ValueError) as exc:
            raise AIFabricError("Patch target must be an existing regular file inside the project.") from exc
        if not target.is_file():
            raise AIFabricError("Patch target must be a regular file.")
        return target

    @staticmethod
    def _hash(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def create_patch(self, owner: str, project_id: str, relative_path: str, expected_sha256: str,
                     proposed_content: str, rationale: str,
                     proposal_type: Literal["project_change", "superate_evolution"] = "project_change") -> dict[str, Any]:
        if not isinstance(owner, str) or not owner or len(owner) > 120:
            raise AIFabricError("owner is invalid.")
        if not _SHA256.fullmatch(expected_sha256 or ""):
            raise AIFabricError("expected_sha256 must be a lowercase SHA-256 digest.")
        if proposal_type not in {"project_change", "superate_evolution"}:
            raise AIFabricError("proposal_type is not supported.")
        if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > _MAX_REASON:
            raise AIFabricError(f"rationale must contain 1 to {_MAX_REASON} characters.")
        if not isinstance(proposed_content, str) or len(proposed_content.encode("utf-8")) > _MAX_PATCH_BYTES:
            raise AIFabricError(f"proposed_content must be text up to {_MAX_PATCH_BYTES} bytes.")
        try:
            proposed_bytes = proposed_content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise AIFabricError("proposed_content must be valid UTF-8 text.") from exc
        _secret_scan(proposed_content)
        target = self._project_file(project_id, relative_path)
        original = target.read_bytes()
        if len(original) > _MAX_SOURCE_BYTES:
            raise AIFabricError("Patch source file exceeds 1 MiB.")
        if self._hash(original) != expected_sha256:
            raise AIFabricError("Source file changed; refresh its SHA-256 before proposing a patch.")
        try:
            old_text = original.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AIFabricError("Only UTF-8 text files can be patched by AI Fabric.") from exc
        if old_text == proposed_content:
            raise AIFabricError("Patch does not change the file.")
        diff = "".join(difflib.unified_diff(old_text.splitlines(keepends=True), proposed_content.splitlines(keepends=True), fromfile=f"a/{relative_path}", tofile=f"b/{relative_path}"))
        if len(diff.encode("utf-8")) > 256 * 1024:
            raise AIFabricError("Generated diff exceeds 256 KiB.")
        patch_id = "patch_" + uuid.uuid4().hex[:20]
        with self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM fabric_patch_proposals WHERE owner=?", (owner,)).fetchone()[0]
            if count >= 500:
                raise AIFabricError("Owner patch proposal limit reached; archive or remove old proposals before creating more.")
            conn.execute("""INSERT INTO fabric_patch_proposals
                (patch_id,owner,project_id,relative_path,proposal_type,rationale,base_sha256,proposed_sha256,original_content,proposed_content,diff_text,status,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (patch_id, owner, project_id, relative_path, proposal_type, rationale.strip(), expected_sha256,
                 self._hash(proposed_bytes), sqlite3.Binary(original), sqlite3.Binary(proposed_bytes), diff, "draft", _now()))
        return self.get_patch(patch_id, owner)



    def _atomic_write(self, target: Path, data: bytes, mode: int) -> None:
        temp = target.parent / f".nodo-fabric-{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode & 0o777)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp, mode & 0o777)
            os.replace(temp, target)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass

    def apply_patch(self, patch_id: str, owner: str, *, admin: bool = False) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM fabric_patch_proposals WHERE patch_id=?", (patch_id,)).fetchone()
            if row is None or (not admin and row["owner"] != owner):
                raise AIFabricError("Approved patch proposal not found.")
            if row["status"] != "approved":
                raise AIFabricError("Patch must be independently approved before applying it.")
            target = self._project_file(row["project_id"], row["relative_path"])
            current = target.read_bytes()
            if self._hash(current) != row["base_sha256"]:
                raise AIFabricError("Source changed after review; create and review a fresh patch proposal.")
            proposed = bytes(row["proposed_content"])
            if self._hash(proposed) != row["proposed_sha256"]:
                raise AIFabricError("Stored patch integrity check failed.")
            backup_name = f"{patch_id}.original"
            backup_path = self.backup_root / backup_name
            fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as backup:
                backup.write(current)
                backup.flush()
                os.fsync(backup.fileno())
            mode = stat.S_IMODE(target.stat().st_mode)
            self._atomic_write(target, proposed, mode)
            applied_hash = self._hash(target.read_bytes())
            conn.execute("UPDATE fabric_patch_proposals SET status='applied',applied_at=?,applied_sha256=?,backup_name=? WHERE patch_id=? AND status='approved'",
                         (_now(), applied_hash, backup_name, patch_id))
            conn.commit()
        return self.get_patch(patch_id, row["owner"])

    def rollback_patch(self, patch_id: str, owner: str, *, admin: bool = False) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM fabric_patch_proposals WHERE patch_id=?", (patch_id,)).fetchone()
            if row is None or (not admin and row["owner"] != owner):
                raise AIFabricError("Applied patch proposal not found.")
            if row["status"] != "applied" or not row["backup_name"]:
                raise AIFabricError("Only an applied patch can be rolled back.")
            target = self._project_file(row["project_id"], row["relative_path"])
            current = target.read_bytes()
            if self._hash(current) != row["applied_sha256"]:
                raise AIFabricError("File changed after patch application; refusing an unsafe rollback.")
            backup = self.backup_root / row["backup_name"]
            if backup.is_symlink() or not backup.is_file():
                raise AIFabricError("Patch backup is missing or unsafe.")
            original = backup.read_bytes()
            if self._hash(original) != row["base_sha256"]:
                raise AIFabricError("Backup integrity check failed.")
            self._atomic_write(target, original, stat.S_IMODE(target.stat().st_mode))
            conn.execute("UPDATE fabric_patch_proposals SET status='rolled_back',rolled_back_at=? WHERE patch_id=? AND status='applied'", (_now(), patch_id))
            conn.commit()
        return self.get_patch(patch_id, row["owner"])

    def get_patch(self, patch_id: str, owner: str, *, admin: bool = False) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT patch_id,owner,project_id,relative_path,proposal_type,rationale,base_sha256,proposed_sha256,diff_text,validation_json,status,created_at,reviewed_by,reviewed_at,review_note,applied_at,applied_sha256,rolled_back_at FROM fabric_patch_proposals WHERE patch_id=? AND (?=1 OR owner=?)", (patch_id, int(admin), owner)).fetchone()
        if row is None:
            raise AIFabricError("Patch proposal not found.")
        result = dict(row)
        result["validation"] = json.loads(result.pop("validation_json") or "{}")
        return result

    def list_patches(self, owner: str, limit: int = 50) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise AIFabricError("limit must be between 1 and 200.")
        with self._connect() as conn:
            rows = conn.execute("SELECT patch_id,project_id,relative_path,proposal_type,rationale,base_sha256,proposed_sha256,status,created_at,reviewed_by,reviewed_at,applied_at,rolled_back_at FROM fabric_patch_proposals WHERE owner=? ORDER BY created_at DESC LIMIT ?", (owner, limit)).fetchall()
        return {"patches": [dict(row) for row in rows], "count": len(rows)}
