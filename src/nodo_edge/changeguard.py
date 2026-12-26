from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_file
from .sensitive_fields import is_sensitive_field_name
from .sqlite_utils import connect_sqlite

_SCHEMA = "nodo.changeguard.snapshot.v1"
_ZERO_HASH = "0" * 64
_MAX_MANIFEST_BYTES = 128 * 1024
_MAX_NODES = 2000
_MAX_DIFFS = 200


class ChangeGuardError(ValueError):
    """A ChangeGuard snapshot, comparison or integrity operation failed."""


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ChangeGuardError("El manifiesto contiene datos no JSON o valores no finitos.") from exc


def _value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unsupported"


def _safe_manifest(value: Any) -> tuple[dict[str, Any], int]:
    if not isinstance(value, dict):
        raise ChangeGuardError("El manifiesto debe ser un objeto JSON.")
    budget = {"nodes": 0, "excluded": 0}

    def clean(item: Any, depth: int) -> Any:
        budget["nodes"] += 1
        if budget["nodes"] > _MAX_NODES:
            raise ChangeGuardError("El manifiesto excede el límite de nodos.")
        if depth > 6:
            raise ChangeGuardError("El manifiesto excede la profundidad permitida.")
        if item is None or isinstance(item, bool):
            return item
        if isinstance(item, int):
            if abs(item) > 10**15:
                raise ChangeGuardError("El manifiesto contiene un entero fuera de rango.")
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ChangeGuardError("El manifiesto no puede contener NaN ni infinito.")
            return round(item, 8)
        if isinstance(item, str):
            if len(item) > 512:
                raise ChangeGuardError("Un valor de texto excede 512 caracteres.")
            return item.replace("\x00", "")
        if isinstance(item, list):
            if len(item) > 100:
                raise ChangeGuardError("Una lista del manifiesto excede 100 elementos.")
            return [clean(child, depth + 1) for child in item]
        if isinstance(item, dict):
            if len(item) > 100:
                raise ChangeGuardError("Un objeto del manifiesto excede 100 propiedades.")
            result: dict[str, Any] = {}
            for key, child in item.items():
                if not isinstance(key, str) or not key or len(key) > 80 or key in {"__proto__", "constructor", "prototype"}:
                    raise ChangeGuardError("El manifiesto contiene una clave inválida.")
                if is_sensitive_field_name(key):
                    budget["excluded"] += 1
                    continue
                result[key] = clean(child, depth + 1)
            return result
        raise ChangeGuardError("El manifiesto contiene un tipo de dato no permitido.")

    result = clean(value, 0)
    encoded = _canonical(result).encode("utf-8")
    if len(encoded) > _MAX_MANIFEST_BYTES:
        raise ChangeGuardError("El manifiesto supera el límite de 128 KiB.")
    return result, budget["excluded"]


class ChangeGuardService:
    """Stores sanitized configuration baselines and compares them without exposing values."""

    def __init__(self, database: Path, *, max_snapshots: int = 5000) -> None:
        if isinstance(max_snapshots, bool) or not isinstance(max_snapshots, int) or not 50 <= max_snapshots <= 5000:
            raise ValueError("max_snapshots debe ser un entero entre 50 y 5000.")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.max_snapshots = max_snapshots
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
                """CREATE TABLE IF NOT EXISTS changeguard_snapshots (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    previous_sha256 TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    excluded_sensitive_fields INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_changeguard_created ON changeguard_snapshots(created_at DESC)")

    @staticmethod
    def _digest(sequence: int, snapshot_id: str, label: str, created_at: str, actor: str, previous: str, payload_json: str, excluded: int) -> str:
        material = "\0".join((_SCHEMA, str(sequence), snapshot_id, label, created_at, actor, previous, str(excluded), payload_json)).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _manifest_digest(payload_json: str) -> str:
        return hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

    def create_snapshot(self, manifest: dict[str, Any], *, label: str, created_by: str) -> dict[str, Any]:
        clean, excluded = _safe_manifest(manifest)
        label_value = label.strip() if isinstance(label, str) else ""
        actor_value = created_by.strip() if isinstance(created_by, str) else ""
        if not label_value or len(label_value) > 80:
            raise ChangeGuardError("La etiqueta debe contener entre 1 y 80 caracteres.")
        if not actor_value or len(actor_value) > 80:
            raise ChangeGuardError("El actor debe contener entre 1 y 80 caracteres.")
        payload_json = _canonical(clean)
        manifest_hash = self._manifest_digest(payload_json)
        snapshot_id = "cgs_" + uuid.uuid4().hex
        created_at = _stamp()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            count = int(conn.execute("SELECT COUNT(*) FROM changeguard_snapshots").fetchone()[0])
            if count >= self.max_snapshots:
                raise ChangeGuardError("Se alcanzó el máximo de snapshots; exportá o archivá el historial antes de continuar.")
            existing_rows = conn.execute("SELECT * FROM changeguard_snapshots ORDER BY sequence ASC").fetchall()
            existing_integrity = self._verify_rows(existing_rows)
            if existing_integrity["valid"] is not True:
                raise ChangeGuardError("La cadena de snapshots no es íntegra; se bloqueó la creación de nuevas líneas base.")
            previous_row = existing_rows[-1] if existing_rows else None
            previous = str(previous_row["snapshot_sha256"]) if previous_row else _ZERO_HASH
            sequence = int(previous_row["sequence"]) + 1 if previous_row else 1
            digest = self._digest(sequence, snapshot_id, label_value, created_at, actor_value, previous, payload_json, excluded)
            conn.execute(
                """INSERT INTO changeguard_snapshots(
                    snapshot_id,label,created_at,actor,previous_sha256,snapshot_sha256,
                    manifest_sha256,excluded_sensitive_fields,payload_json
                ) VALUES(?,?,?,?,?,?,?,?,?)""",
                (snapshot_id, label_value, created_at, actor_value, previous, digest, manifest_hash, excluded, payload_json),
            )
        return {
            "snapshot_id": snapshot_id, "label": label_value, "created_at": created_at,
            "created_by": actor_value, "snapshot_sha256": digest, "manifest_sha256": manifest_hash,
            "excluded_sensitive_fields": excluded, "integrity": "valid",
            "note": "Los valores del manifiesto no se muestran en las comparaciones; solo se publican tipos y hashes.",
        }

    def _rows(self) -> list[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute("SELECT * FROM changeguard_snapshots ORDER BY sequence ASC").fetchall()

    @classmethod
    def _verify_rows(cls, rows: list[sqlite3.Row]) -> dict[str, Any]:
        previous = _ZERO_HASH
        expected_sequence = 1
        checked = 0
        valid = True
        reason = "ok"
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
                if not isinstance(payload, dict):
                    raise ValueError("payload_not_object")
                clean, _ = _safe_manifest(payload)
                payload_json = _canonical(clean)
                manifest_hash = cls._manifest_digest(payload_json)
                excluded = int(row["excluded_sensitive_fields"])
                if excluded < 0:
                    raise ValueError("negative_excluded_field_count")
                expected = cls._digest(
                    expected_sequence, str(row["snapshot_id"]), str(row["label"]), str(row["created_at"]),
                    str(row["actor"]), previous, payload_json, excluded,
                )
                if (
                    int(row["sequence"]) != expected_sequence
                    or row["previous_sha256"] != previous
                    or row["manifest_sha256"] != manifest_hash
                    or row["snapshot_sha256"] != expected
                ):
                    valid = False
                    reason = "hash_mismatch"
                    break
                previous = expected
                expected_sequence += 1
                checked += 1
            except (ValueError, TypeError, KeyError, ChangeGuardError, json.JSONDecodeError):
                valid = False
                reason = "invalid_payload"
                break
        return {
            "valid": valid, "checked_snapshots": checked, "total_snapshots": len(rows),
            "head_sha256": previous if valid else None, "reason": reason,
        }

    def verify_history(self) -> dict[str, Any]:
        return self._verify_rows(self._rows())

    def list_snapshots(self, limit: int = 20) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ChangeGuardError("El límite debe ser un entero entre 1 y 100.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT snapshot_id,label,created_at,actor,snapshot_sha256,manifest_sha256,excluded_sensitive_fields FROM changeguard_snapshots ORDER BY sequence DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{
            "snapshot_id": row["snapshot_id"], "label": row["label"], "created_at": row["created_at"],
            "created_by": row["actor"], "snapshot_sha256": row["snapshot_sha256"],
            "manifest_sha256": row["manifest_sha256"], "excluded_sensitive_fields": row["excluded_sensitive_fields"],
        } for row in rows]

    def _get_payload(self, snapshot_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM changeguard_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
        if row is None:
            raise ChangeGuardError("El snapshot solicitado no existe.")
        try:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                raise ValueError
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ChangeGuardError("El snapshot contiene un manifiesto inválido.") from exc
        metadata = {
            "snapshot_id": row["snapshot_id"], "label": row["label"], "created_at": row["created_at"],
            "snapshot_sha256": row["snapshot_sha256"],
        }
        return payload, metadata

    @staticmethod
    def _diff(base: Any, target: Any, path: str, result: list[dict[str, Any]], truncated: list[bool]) -> None:
        if len(result) >= _MAX_DIFFS:
            truncated[0] = True
            return
        if isinstance(base, dict) and isinstance(target, dict):
            for key in sorted(set(base) | set(target)):
                escaped = str(key).replace("~", "~0").replace("/", "~1")
                child_path = f"{path}/{escaped}"
                if key not in target:
                    result.append({"kind": "removed", "path": child_path, "before_type": _value_type(base[key]), "after_type": "missing", "before_sha256": hashlib.sha256(_canonical(base[key]).encode()).hexdigest()})
                elif key not in base:
                    result.append({"kind": "added", "path": child_path, "before_type": "missing", "after_type": _value_type(target[key]), "after_sha256": hashlib.sha256(_canonical(target[key]).encode()).hexdigest()})
                else:
                    ChangeGuardService._diff(base[key], target[key], child_path, result, truncated)
                if len(result) >= _MAX_DIFFS:
                    truncated[0] = True
                    break
            return
        if isinstance(base, list) and isinstance(target, list):
            common = min(len(base), len(target))
            for index in range(common):
                ChangeGuardService._diff(base[index], target[index], f"{path}/{index}", result, truncated)
            if len(base) > common:
                for index in range(common, min(len(base), common + 50)):
                    result.append({"kind": "removed", "path": f"{path}/{index}", "before_type": _value_type(base[index]), "after_type": "missing", "before_sha256": hashlib.sha256(_canonical(base[index]).encode()).hexdigest()})
            if len(target) > common:
                for index in range(common, min(len(target), common + 50)):
                    result.append({"kind": "added", "path": f"{path}/{index}", "before_type": "missing", "after_type": _value_type(target[index]), "after_sha256": hashlib.sha256(_canonical(target[index]).encode()).hexdigest()})
            if len(base) - common > 50 or len(target) - common > 50:
                truncated[0] = True
            return
        if base != target or _value_type(base) != _value_type(target):
            result.append({
                "kind": "changed", "path": path or "/", "before_type": _value_type(base),
                "after_type": _value_type(target),
                "before_sha256": hashlib.sha256(_canonical(base).encode()).hexdigest(),
                "after_sha256": hashlib.sha256(_canonical(target).encode()).hexdigest(),
            })

    def compare(self, base_id: str, target_id: str) -> dict[str, Any]:
        integrity = self.verify_history()
        if integrity["valid"] is not True:
            raise ChangeGuardError("La cadena de snapshots no es íntegra; comparación bloqueada.")
        if base_id == target_id:
            raise ChangeGuardError("Los snapshots de origen y destino deben ser distintos.")
        base, base_meta = self._get_payload(base_id)
        target, target_meta = self._get_payload(target_id)
        differences: list[dict[str, Any]] = []
        truncated = [False]
        self._diff(base, target, "", differences, truncated)
        counts = {kind: sum(1 for item in differences if item["kind"] == kind) for kind in ("added", "removed", "changed")}
        return {
            "base": base_meta, "target": target_meta, "differences": differences,
            "summary": {**counts, "total": len(differences), "truncated": truncated[0]},
            "drift_detected": bool(differences), "integrity": integrity,
            "privacy_note": "La comparación no revela valores; devuelve tipos y hashes SHA-256.",
        }


    def latest(self) -> dict[str, Any] | None:
        rows = self.list_snapshots(1)
        return rows[0] if rows else None


def build_runtime_manifest(settings: Any, version: str) -> dict[str, Any]:
    """Return an explicit allow-list of non-secret runtime configuration facts."""
    return {
        "manifest_schema": "nodo.runtime-config.v1",
        "application": {"name": "NODO Edge", "version": str(version)[:32]},
        "runtime": {"python_major_minor": f"{os.sys.version_info.major}.{os.sys.version_info.minor}", "platform_family": os.name},
        "network": {"remote_access_enabled": bool(settings.allow_remote), "port": int(settings.port)},
        "mesh": {"sync_enabled": bool(settings.mesh_sync_enabled), "sync_interval_seconds": float(settings.mesh_sync_interval)},
        "simulator": {"interval_seconds": float(settings.simulator_interval)},
        "request_limits": {
            "body_bytes": int(settings.max_request_body_bytes), "query_bytes": int(settings.max_query_bytes),
            "header_bytes": int(settings.max_header_bytes), "rate_per_minute": int(settings.rate_limit_per_minute),
            "rate_burst": int(settings.rate_limit_burst), "max_concurrent": int(settings.max_concurrent_requests),
        },
    }
