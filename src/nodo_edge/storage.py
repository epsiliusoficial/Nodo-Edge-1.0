from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        secure_private_directory(self.db_path.parent)
        if self.db_path.is_symlink():
            raise RuntimeError("SQLite database path cannot be a symbolic link.")
        secure_private_file(self.db_path)
        self._initialize()
        secure_private_file(self.db_path)

    @contextmanager
    def _connect(self, *, frequent: bool = False) -> Iterator[sqlite3.Connection]:
        """Yield a transaction-scoped SQLite connection and always close it.

        ``frequent`` is for events and telemetry: they survive a crash of NODO, but
        a power cut may lose the last ones. Waiting for the disk on each of them
        made concurrent writers fail with "database is locked" on slow disks.
        """
        conn = connect_sqlite(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        # The database file is hardened once in Store.__init__. SQLite sidecars
        # are ephemeral and may be concurrently created/deleted while requests
        # run. Their permissions are inherited from the already-hardened parent
        # directory (or the process umask on POSIX); never run icacls/chmod on a
        # journal while SQLite holds it open.
        conn.execute("PRAGMA foreign_keys = ON")
        if frequent:
            conn.execute("PRAGMA synchronous = NORMAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    location TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'online',
                    temperature_warning REAL NOT NULL,
                    unit TEXT NOT NULL DEFAULT 'C',
                    simulated INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS readings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL REFERENCES devices(id),
                    temperature REAL NOT NULL,
                    status TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_readings_device_time ON readings(device_id, recorded_at DESC);
                CREATE INDEX IF NOT EXISTS idx_readings_device_id ON readings(device_id, id DESC);
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    level TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mqtt_devices (
                    device_id TEXT PRIMARY KEY,
                    topic TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    message_count INTEGER NOT NULL DEFAULT 0,
                    last_quality TEXT NOT NULL DEFAULT 'good'
                );
                CREATE TABLE IF NOT EXISTS mqtt_readings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL REFERENCES mqtt_devices(device_id),
                    topic TEXT NOT NULL,
                    values_json TEXT NOT NULL,
                    units_json TEXT NOT NULL DEFAULT '{}',
                    normalized_json TEXT NOT NULL DEFAULT '{}',
                    normalized_units_json TEXT NOT NULL DEFAULT '{}',
                    observed_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    quality TEXT NOT NULL,
                    retained INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_mqtt_readings_device_time
                    ON mqtt_readings(device_id, id DESC);
                CREATE TABLE IF NOT EXISTS modbus_devices (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    read_count INTEGER NOT NULL DEFAULT 0,
                    last_quality TEXT NOT NULL DEFAULT 'good'
                );
                CREATE TABLE IF NOT EXISTS modbus_readings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL REFERENCES modbus_devices(device_id),
                    values_json TEXT NOT NULL,
                    units_json TEXT NOT NULL DEFAULT '{}',
                    normalized_json TEXT NOT NULL DEFAULT '{}',
                    normalized_units_json TEXT NOT NULL DEFAULT '{}',
                    observed_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    quality TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_modbus_readings_device_id
                    ON modbus_readings(device_id, id DESC);
                CREATE TABLE IF NOT EXISTS api_credentials (
                    credential_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    scopes_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    last_used_at TEXT,
                    owner_id TEXT
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scenario_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_simulation_runs_created
                    ON simulation_runs(created_at DESC);
                CREATE TABLE IF NOT EXISTS approval_requests (
                    request_id TEXT PRIMARY KEY,
                    requester_id TEXT NOT NULL,
                    requester_name TEXT NOT NULL,
                    action_kind TEXT NOT NULL,
                    target_id TEXT,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewer TEXT,
                    review_note TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_approval_requests_status_created
                    ON approval_requests(status, created_at DESC);
                CREATE TABLE IF NOT EXISTS trust_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_trust_ledger_created ON trust_ledger(created_at DESC);
                CREATE TABLE IF NOT EXISTS trust_meta (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
                    base_id INTEGER NOT NULL DEFAULT 0,
                    base_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    threshold REAL NOT NULL,
                    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_triggered_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS replay_runs (
                    replay_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    sample_count INTEGER NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_replay_runs_created ON replay_runs(created_at DESC);
                """
            )
            credential_columns = {row["name"] for row in conn.execute("PRAGMA table_info(api_credentials)").fetchall()}
            if "owner_id" not in credential_columns:
                conn.execute("ALTER TABLE api_credentials ADD COLUMN owner_id TEXT")
            mqtt_columns = {row["name"] for row in conn.execute("PRAGMA table_info(mqtt_readings)").fetchall()}
            for column in ("units_json", "normalized_json", "normalized_units_json"):
                if column not in mqtt_columns:
                    conn.execute(f"ALTER TABLE mqtt_readings ADD COLUMN {column} TEXT NOT NULL DEFAULT '{{}}'")
            modbus_columns = {row["name"] for row in conn.execute("PRAGMA table_info(modbus_readings)").fetchall()}
            for column in ("normalized_json", "normalized_units_json"):
                if column not in modbus_columns:
                    conn.execute(f"ALTER TABLE modbus_readings ADD COLUMN {column} TEXT NOT NULL DEFAULT '{{}}'")
            conn.execute("INSERT OR IGNORE INTO trust_meta(singleton_id,base_id,base_hash) VALUES(1,0,?)", ("0" * 64,))
            existing = conn.execute("SELECT COUNT(*) AS n FROM devices").fetchone()["n"]
            if existing == 0:
                now = utc_now()
                conn.executemany(
                    "INSERT INTO devices(id,name,kind,location,status,temperature_warning,unit,simulated,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    [
                        ("compressor-01", "Compresor de demostración", "compressor", "Planta demo · Zona A", "online", 82.0, "°C", 1, now),
                        ("motor-01", "Motor de demostración", "motor", "Planta demo · Zona B", "online", 75.0, "°C", 1, now),
                        ("ambient-01", "Sensor ambiental", "sensor", "Planta demo · Zona central", "online", 45.0, "°C", 1, now),
                    ],
                )
                conn.execute(
                    "INSERT INTO events(level,event_type,message,details_json,created_at) VALUES(?,?,?,?,?)",
                    ("info", "system.seeded", "Entorno de demostración inicializado.", "{}", now),
                )

    def list_devices(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
            result = []
            for row in rows:
                latest = conn.execute(
                    "SELECT temperature,status,recorded_at FROM readings WHERE device_id=? ORDER BY id DESC LIMIT 1",
                    (row["id"],),
                ).fetchone()
                item = dict(row)
                item["simulated"] = bool(item["simulated"])
                item["latest_reading"] = dict(latest) if latest else None
                result.append(item)
            return result

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["simulated"] = bool(item["simulated"])
            return item

    def add_reading(self, device_id: str, temperature: float, status: str = "online") -> dict[str, Any]:
        recorded_at = utc_now()
        with self._connect(frequent=True) as conn:
            cursor = conn.execute(
                "INSERT INTO readings(device_id,temperature,status,recorded_at) VALUES(?,?,?,?)",
                (device_id, float(temperature), status, recorded_at),
            )
            conn.execute("UPDATE devices SET status=? WHERE id=?", (status, device_id))
            # Prune in batches to keep high-frequency simulation inserts inexpensive.
            if int(cursor.lastrowid) % 500 == 0:
                conn.execute(
                    """DELETE FROM readings WHERE device_id=? AND id NOT IN
                       (SELECT id FROM readings WHERE device_id=? ORDER BY id DESC LIMIT 50000)""",
                    (device_id, device_id),
                )
        return {"device_id": device_id, "temperature": float(temperature), "status": status, "recorded_at": recorded_at}

    def get_readings(self, device_id: str, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT device_id,temperature,status,recorded_at FROM readings WHERE device_id=? ORDER BY id DESC LIMIT ?",
                (device_id, limit),
            ).fetchall()
            return [dict(row) for row in reversed(rows)]


    def add_mqtt_reading(
        self,
        device_id: str,
        topic: str,
        values: dict[str, Any],
        observed_at: str,
        quality: str = "good",
        retained: bool = False,
        units: dict[str, str] | None = None,
        normalized: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist raw and canonical telemetry without losing source measurements."""
        received_at = utc_now()
        units = units or {}
        normalized = normalized or {"values": values, "units": units, "conversion_count": 0, "conversions": [], "policy": "raw"}
        values_json = json.dumps(values, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        units_json = json.dumps(units, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        normalized_json = json.dumps(normalized.get("values", values), ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        normalized_units_json = json.dumps(normalized.get("units", units), ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        with self._connect(frequent=True) as conn:
            existing_device = conn.execute("SELECT 1 FROM mqtt_devices WHERE device_id=?", (device_id,)).fetchone()
            conn.execute(
                """INSERT INTO mqtt_devices(device_id,topic,first_seen_at,last_seen_at,message_count,last_quality)
                   VALUES(?,?,?,?,1,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     topic=excluded.topic,
                     last_seen_at=excluded.last_seen_at,
                     message_count=mqtt_devices.message_count+1,
                     last_quality=excluded.last_quality""",
                (device_id, topic, received_at, received_at, quality),
            )
            cursor = conn.execute(
                """INSERT INTO mqtt_readings(device_id,topic,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality,retained)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (device_id, topic, values_json, units_json, normalized_json, normalized_units_json, observed_at, received_at, quality, int(retained)),
            )
            reading_id = int(cursor.lastrowid)
            self._append_trust_record(
                conn,
                source="mqtt",
                subject=device_id,
                payload={
                    "reading_id": reading_id,
                    "topic": topic,
                    "values": values,
                    "units": units,
                    "normalized": {"values": normalized.get("values", values), "units": normalized.get("units", units)},
                    "observed_at": observed_at,
                    "received_at": received_at,
                    "quality": quality,
                    "retained": bool(retained),
                },
            )
            # Prune periodically to avoid a full bounded-history query per MQTT sample.
            if reading_id % 100 == 0:
                conn.execute(
                    """DELETE FROM mqtt_readings WHERE device_id=? AND id NOT IN
                       (SELECT id FROM mqtt_readings WHERE device_id=? ORDER BY id DESC LIMIT 10000)""",
                    (device_id, device_id),
                )
        if existing_device is None:
            self.add_event(
                "info",
                "mqtt.device_discovered",
                "NODO descubrió un nuevo dispositivo MQTT.",
                {"device_id": device_id, "topic": topic},
            )
        return {
            "id": reading_id,
            "device_id": device_id,
            "topic": topic,
            "values": values,
            "units": units,
            "normalized": normalized,
            "observed_at": observed_at,
            "received_at": received_at,
            "quality": quality,
            "retained": bool(retained),
        }

    def add_modbus_reading(
        self,
        device_id: str,
        name: str,
        values: dict[str, Any],
        units: dict[str, str],
        observed_at: str,
        quality: str = "good",
        normalized: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist raw and canonical Modbus values with provenance in one transaction."""
        received_at = utc_now()
        normalized = normalized or {"values": dict(values), "units": dict(units)}
        normalized_values = normalized.get("values", {})
        normalized_units = normalized.get("units", {})
        values_json = json.dumps(values, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
        units_json = json.dumps(units, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
        normalized_json = json.dumps(normalized_values, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
        normalized_units_json = json.dumps(normalized_units, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
        with self._connect(frequent=True) as conn:
            existing = conn.execute("SELECT 1 FROM modbus_devices WHERE device_id=?", (device_id,)).fetchone()
            conn.execute(
                """INSERT INTO modbus_devices(device_id,name,first_seen_at,last_seen_at,read_count,last_quality)
                   VALUES(?,?,?,?,1,?)
                   ON CONFLICT(device_id) DO UPDATE SET name=excluded.name,last_seen_at=excluded.last_seen_at,
                     read_count=modbus_devices.read_count+1,last_quality=excluded.last_quality""",
                (device_id, name, received_at, received_at, quality),
            )
            cursor = conn.execute(
                "INSERT INTO modbus_readings(device_id,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality) VALUES(?,?,?,?,?,?,?,?)",
                (device_id, values_json, units_json, normalized_json, normalized_units_json, observed_at, received_at, quality),
            )
            reading_id = int(cursor.lastrowid)
            self._append_trust_record(
                conn, source="modbus-tcp", subject=device_id,
                payload={"reading_id": reading_id, "values": values, "units": units,
                         "normalized": {"values": normalized_values, "units": normalized_units},
                         "observed_at": observed_at, "received_at": received_at, "quality": quality},
            )
            if reading_id % 100 == 0:
                conn.execute(
                    """DELETE FROM modbus_readings WHERE device_id=? AND id NOT IN
                       (SELECT id FROM modbus_readings WHERE device_id=? ORDER BY id DESC LIMIT 10000)""",
                    (device_id, device_id),
                )
        if existing is None:
            self.add_event("info", "modbus.device_discovered", "NODO leyó por primera vez un dispositivo Modbus permitido.", {"device_id": device_id})
        return {"id": reading_id, "device_id": device_id, "values": values, "units": units,
                "normalized": {"values": normalized_values, "units": normalized_units},
                "observed_at": observed_at, "received_at": received_at, "quality": quality, "protocol": "modbus-tcp"}

    def list_modbus_devices(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT d.*,
                          (SELECT r.values_json FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_values_json,
                          (SELECT r.units_json FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_units_json,
                          (SELECT r.normalized_json FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_normalized_json,
                          (SELECT r.normalized_units_json FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_normalized_units_json,
                          (SELECT r.observed_at FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_observed_at,
                          (SELECT r.received_at FROM modbus_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_received_at
                   FROM modbus_devices d ORDER BY d.device_id"""
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                values = item.pop("latest_values_json", None)
                units = item.pop("latest_units_json", None)
                normalized = item.pop("latest_normalized_json", None)
                normalized_units = item.pop("latest_normalized_units_json", None)
                item["latest_values"] = json.loads(values) if values else None
                item["latest_units"] = json.loads(units) if units else None
                item["latest_normalized_values"] = json.loads(normalized) if normalized else None
                item["latest_normalized_units"] = json.loads(normalized_units) if normalized_units else None
                result.append(item)
            return result

    def get_modbus_latest_reading(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id,device_id,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality FROM modbus_readings WHERE device_id=? ORDER BY id DESC LIMIT 1",
                (device_id,),
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            item["values"] = json.loads(item.pop("values_json"))
            item["units"] = json.loads(item.pop("units_json"))
            item["normalized_values"] = json.loads(item.pop("normalized_json"))
            item["normalized_units"] = json.loads(item.pop("normalized_units_json"))
            item["protocol"] = "modbus-tcp"
            return item


    def mqtt_device_exists(self, device_id: str) -> bool:
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM mqtt_devices WHERE device_id=?", (device_id,)).fetchone() is not None

    def count_mqtt_devices(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM mqtt_devices").fetchone()[0])

    def list_mqtt_devices(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT d.*,
                          (SELECT r.values_json FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_values_json,
                          (SELECT r.normalized_json FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_normalized_json,
                          (SELECT r.normalized_units_json FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_normalized_units_json,
                          (SELECT r.observed_at FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_observed_at,
                          (SELECT r.received_at FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_received_at,
                          (SELECT r.quality FROM mqtt_readings r WHERE r.device_id=d.device_id ORDER BY r.id DESC LIMIT 1) AS latest_quality
                   FROM mqtt_devices d ORDER BY d.device_id"""
            ).fetchall()
            devices = []
            for row in rows:
                item = dict(row)
                raw = item.pop("latest_values_json", None)
                item["latest_values"] = json.loads(raw) if raw else None
                normalized_raw = item.pop("latest_normalized_json", None)
                units_raw = item.pop("latest_normalized_units_json", None)
                item["latest_normalized_values"] = json.loads(normalized_raw) if normalized_raw else None
                item["latest_normalized_units"] = json.loads(units_raw) if units_raw else None
                item["latest_observed_at"] = item.pop("latest_observed_at")
                item["latest_received_at"] = item.pop("latest_received_at")
                item["latest_quality"] = item.pop("latest_quality")
                devices.append(item)
            return devices

    def get_mqtt_latest_reading(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """SELECT id,device_id,topic,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality,retained
                   FROM mqtt_readings WHERE device_id=? ORDER BY id DESC LIMIT 1""",
                (device_id,),
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            item["values"] = json.loads(item.pop("values_json"))
            item["units"] = json.loads(item.pop("units_json"))
            item["normalized_values"] = json.loads(item.pop("normalized_json"))
            item["normalized_units"] = json.loads(item.pop("normalized_units_json"))
            item["retained"] = bool(item["retained"])
            return item

    def get_mqtt_readings(self, device_id: str, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT id,device_id,topic,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality,retained
                   FROM mqtt_readings WHERE device_id=? ORDER BY id DESC LIMIT ?""",
                (device_id, limit),
            ).fetchall()
            readings = []
            for row in reversed(rows):
                item = dict(row)
                item["values"] = json.loads(item.pop("values_json"))
                item["units"] = json.loads(item.pop("units_json"))
                item["normalized_values"] = json.loads(item.pop("normalized_json"))
                item["normalized_units"] = json.loads(item.pop("normalized_units_json"))
                item["retained"] = bool(item["retained"])
                readings.append(item)
            return readings

    @staticmethod
    def _append_trust_record(
        conn: sqlite3.Connection, source: str, subject: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Append a SHA-256 chained evidence record in the same transaction as its reading.

        This is tamper-evident, not tamper-proof: an attacker with unrestricted database
        write access could rewrite and recompute the entire chain. External anchoring is
        required for stronger independent proof.
        """
        meta = conn.execute("SELECT base_id,base_hash FROM trust_meta WHERE singleton_id=1").fetchone()
        base_id = int(meta["base_id"]) if meta else 0
        base_hash = str(meta["base_hash"]) if meta else "0" * 64
        previous = conn.execute("SELECT id,record_hash FROM trust_ledger ORDER BY id DESC LIMIT 1").fetchone()
        previous_hash = str(previous["record_hash"]) if previous else base_hash
        created_at = utc_now()
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        next_id = int(previous["id"]) + 1 if previous else base_id + 1
        canonical = json.dumps(
            {"id": next_id, "source": source, "subject": subject, "payload": json.loads(payload_json), "previous_hash": previous_hash, "created_at": created_at},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        )
        record_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO trust_ledger(id,source,subject,payload_json,previous_hash,record_hash,created_at) VALUES(?,?,?,?,?,?,?)",
            (next_id, source, subject, payload_json, previous_hash, record_hash, created_at),
        )
        # Keep a bounded local segment and retain the previous chain head as a checkpoint.
        # This bounds disk usage while preserving verifiability from the checkpoint onward.
        if next_id > 100_000 and next_id % 1_000 == 0:
            prune_through = next_id - 100_000
            checkpoint = conn.execute("SELECT record_hash FROM trust_ledger WHERE id=?", (prune_through,)).fetchone()
            if checkpoint:
                conn.execute("UPDATE trust_meta SET base_id=?,base_hash=? WHERE singleton_id=1", (prune_through, checkpoint["record_hash"]))
                conn.execute("DELETE FROM trust_ledger WHERE id<=?", (prune_through,))
        return {"id": next_id, "source": source, "subject": subject, "previous_hash": previous_hash, "record_hash": record_hash, "created_at": created_at}

    def verify_trust_chain(self) -> dict[str, Any]:
        with self._connect() as conn:
            meta = conn.execute("SELECT base_id,base_hash FROM trust_meta WHERE singleton_id=1").fetchone()
            rows = conn.execute(
                "SELECT id,source,subject,payload_json,previous_hash,record_hash,created_at FROM trust_ledger ORDER BY id"
            ).fetchall()
            # Same transaction snapshot: compare retained raw telemetry against its evidence record.
            source_mismatches: list[int] = []
            expired_source_records = 0
            base_id = int(meta["base_id"]) if meta else 0
            previous_hash = str(meta["base_hash"]) if meta else "0" * 64
            checked = 0
            expected_id = base_id + 1
            for row in rows:
                item = dict(row)
                try:
                    payload = json.loads(item["payload_json"])
                    canonical = json.dumps(
                        {"id": item["id"], "source": item["source"], "subject": item["subject"], "payload": payload, "previous_hash": previous_hash, "created_at": item["created_at"]},
                        ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
                    )
                    expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                except (TypeError, ValueError, json.JSONDecodeError):
                    return {"valid": False, "checked_records": checked, "failed_record_id": item["id"], "reason": "invalid_record_payload", "head_hash": previous_hash, "checkpoint_base_id": base_id, "tamper_evident_not_tamper_proof": True}
                if item["id"] != expected_id or item["previous_hash"] != previous_hash or item["record_hash"] != expected:
                    return {"valid": False, "checked_records": checked, "failed_record_id": item["id"], "reason": "hash_chain_mismatch", "head_hash": previous_hash, "checkpoint_base_id": base_id, "tamper_evident_not_tamper_proof": True}
                if item["source"] == "mqtt":
                    reading = conn.execute(
                        "SELECT device_id,topic,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality,retained FROM mqtt_readings WHERE id=?",
                        (payload.get("reading_id"),),
                    ).fetchone()
                    if reading is None:
                        expired_source_records += 1
                    else:
                        expected_payload = {
                            "reading_id": payload.get("reading_id"), "topic": reading["topic"],
                            "values": json.loads(reading["values_json"]), "units": json.loads(reading["units_json"]),
                            "normalized": {"values": json.loads(reading["normalized_json"]), "units": json.loads(reading["normalized_units_json"])},
                            "observed_at": reading["observed_at"], "received_at": reading["received_at"],
                            "quality": reading["quality"], "retained": bool(reading["retained"]),
                        }
                        # Expired source rows are counted separately because MQTT history has its own retention.
                        if item["subject"] != reading["device_id"] or payload != expected_payload:
                            source_mismatches.append(item["id"])
                elif item["source"] == "modbus-tcp":
                    reading = conn.execute(
                        "SELECT device_id,values_json,units_json,normalized_json,normalized_units_json,observed_at,received_at,quality FROM modbus_readings WHERE id=?",
                        (payload.get("reading_id"),),
                    ).fetchone()
                    if reading is None:
                        expired_source_records += 1
                    else:
                        expected_payload = {
                            "reading_id": payload.get("reading_id"),
                            "values": json.loads(reading["values_json"]),
                            "units": json.loads(reading["units_json"]),
                            "normalized": {"values": json.loads(reading["normalized_json"]), "units": json.loads(reading["normalized_units_json"])},
                            "observed_at": reading["observed_at"],
                            "received_at": reading["received_at"],
                            "quality": reading["quality"],
                        }
                        if item["subject"] != reading["device_id"] or payload != expected_payload:
                            source_mismatches.append(item["id"])
                previous_hash = expected
                expected_id += 1
                checked += 1
            if source_mismatches:
                return {"valid": False, "checked_records": checked, "failed_record_id": source_mismatches[0], "reason": "source_record_mismatch", "head_hash": previous_hash, "checkpoint_base_id": base_id, "source_records_checked": checked - expired_source_records, "expired_source_records": expired_source_records, "tamper_evident_not_tamper_proof": True}
            return {"valid": True, "checked_records": checked, "failed_record_id": None, "reason": None, "head_hash": previous_hash, "checkpoint_base_id": base_id, "retention_limit": 100000, "source_records_checked": checked - expired_source_records, "expired_source_records": expired_source_records, "tamper_evident_not_tamper_proof": True}


    def list_trust_records(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id,source,subject,previous_hash,record_hash,created_at FROM trust_ledger ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_rule(self, rule_id: str, name: str, metric_key: str, operator: str, threshold: float, cooldown_seconds: int) -> dict[str, Any]:
        now = utc_now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO telemetry_rules(rule_id,name,metric_key,operator,threshold,cooldown_seconds,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",
                (rule_id, name[:100], metric_key, operator, float(threshold), int(cooldown_seconds), now, now),
            )
        self.add_event("info", "rule.created", "Se creó una regla local de telemetría.", {"rule_id": rule_id, "metric_key": metric_key, "operator": operator})
        return self.get_rule(rule_id) or {}

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM telemetry_rules WHERE rule_id=?", (rule_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        return item

    def list_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM telemetry_rules ORDER BY created_at DESC").fetchall()
        output = []
        for row in rows:
            item = dict(row)
            item["enabled"] = bool(item["enabled"])
            output.append(item)
        return output

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        with self._connect() as conn:
            cursor = conn.execute("UPDATE telemetry_rules SET enabled=?,updated_at=? WHERE rule_id=?", (int(enabled), utc_now(), rule_id))
            if cursor.rowcount != 1:
                return None
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM telemetry_rules WHERE rule_id=?", (rule_id,))
            return cursor.rowcount == 1

    def evaluate_rules(self, device_id: str, values: dict[str, Any]) -> list[dict[str, Any]]:
        """Evaluate local alert-only rules and atomically create alerts/events."""
        now = datetime.now(timezone.utc)
        triggered: list[dict[str, Any]] = []
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM telemetry_rules WHERE enabled=1 ORDER BY rule_id").fetchall()
            for row in rows:
                if row["metric_key"] not in values:
                    continue
                actual = values[row["metric_key"]]
                if isinstance(actual, bool) or not isinstance(actual, (int, float)):
                    continue
                threshold = float(row["threshold"])
                comparison = {
                    "gt": actual > threshold,
                    "gte": actual >= threshold,
                    "lt": actual < threshold,
                    "lte": actual <= threshold,
                    "eq": actual == threshold,
                }.get(row["operator"], False)
                if not comparison:
                    continue
                last = row["last_triggered_at"]
                if last:
                    try:
                        last_dt = datetime.fromisoformat(last)
                    except ValueError:
                        last_dt = datetime.min.replace(tzinfo=timezone.utc)
                    if (now - last_dt).total_seconds() < int(row["cooldown_seconds"]):
                        continue
                triggered_at = now.isoformat(timespec="seconds")
                updated = conn.execute(
                    "UPDATE telemetry_rules SET last_triggered_at=?,updated_at=? WHERE rule_id=? AND enabled=1",
                    (triggered_at, triggered_at, row["rule_id"]),
                )
                if updated.rowcount != 1:
                    continue
                item = {"rule_id": row["rule_id"], "name": row["name"], "metric_key": row["metric_key"], "actual": float(actual), "operator": row["operator"], "threshold": threshold, "device_id": device_id, "triggered_at": triggered_at}
                triggered.append(item)
                title = f"Regla NODO: {row['name']}"
                message = f"{device_id} · {row['metric_key']} = {actual} {row['operator']} {threshold}. Requiere revisión humana; NODO no ejecutó ninguna acción."
                alert_cursor = conn.execute(
                    "INSERT INTO alerts(title,message,source,status,created_at) VALUES(?,?,?,'open',?)",
                    (title[:120], message[:2000], "nodo-rules", triggered_at),
                )
                conn.execute(
                    "INSERT INTO events(level,event_type,message,details_json,created_at) VALUES(?,?,?,?,?)",
                    ("warning", "rule.triggered", "Una regla local de telemetría se activó.", json.dumps({**item, "alert_id": int(alert_cursor.lastrowid)}, ensure_ascii=False), triggered_at),
                )
        return triggered

    def create_replay_run(self, replay_id: str, device_id: str, metric_key: str, sample_count: int, result: dict[str, Any]) -> dict[str, Any]:
        created_at = utc_now()
        result_json = json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO replay_runs(replay_id,device_id,metric_key,sample_count,result_json,created_at) VALUES(?,?,?,?,?,?)",
                (replay_id, device_id, metric_key, int(sample_count), result_json, created_at),
            )
            conn.execute("DELETE FROM replay_runs WHERE rowid NOT IN (SELECT rowid FROM replay_runs ORDER BY created_at DESC LIMIT 500)")
        return {"replay_id": replay_id, "device_id": device_id, "metric_key": metric_key, "sample_count": sample_count, "result": result, "created_at": created_at}

    def list_replay_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM replay_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        output = []
        for row in rows:
            item = dict(row)
            item["result"] = json.loads(item.pop("result_json"))
            output.append(item)
        return output

    def add_event(self, level: str, event_type: str, message: str, details: dict[str, Any] | None = None) -> None:
        with self._connect(frequent=True) as conn:
            cursor = conn.execute(
                "INSERT INTO events(level,event_type,message,details_json,created_at) VALUES(?,?,?,?,?)",
                (level, event_type, message, json.dumps(details or {}, ensure_ascii=False), utc_now()),
            )
            # Prune in batches instead of scanning the table on every event.
            if int(cursor.lastrowid) % 500 == 0:
                conn.execute(
                    "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 20000)"
                )

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["details"] = json.loads(item.pop("details_json"))
                output.append(item)
            return output

    def list_events_after(self, event_id: int, limit: int = 100) -> list[dict[str, Any]]:
        event_id = max(0, int(event_id))
        limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT ?",
                (event_id, limit),
            ).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["details"] = json.loads(item.pop("details_json"))
                output.append(item)
            return output

    def create_alert(self, title: str, message: str, source: str = "agent") -> dict[str, Any]:
        created_at = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO alerts(title,message,source,status,created_at) VALUES(?,?,?,'open',?)",
                (title[:120], message[:2000], source[:80], created_at),
            )
            alert_id = int(cur.lastrowid)
        self.add_event("warning", "alert.created", title[:120], {"alert_id": alert_id, "source": source[:80]})
        return {"id": alert_id, "title": title[:120], "message": message[:2000], "source": source[:80], "status": "open", "created_at": created_at}

    def list_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(row) for row in rows]

    def create_api_credential(self, credential_id: str, label: str, token_hash: str, scopes: list[str],
                              *, owner_id: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO api_credentials(credential_id,label,token_hash,scopes_json,created_at,owner_id) VALUES(?,?,?,?,?,?)",
                (credential_id, label, token_hash, json.dumps(sorted(set(scopes))), utc_now(), owner_id),
            )

    def get_api_credential_by_hash(self, token_hash: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT credential_id,label,token_hash,scopes_json,created_at,revoked_at,last_used_at,owner_id "
                "FROM api_credentials WHERE token_hash=? AND revoked_at IS NULL",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE api_credentials SET last_used_at=? WHERE credential_id=?",
                (utc_now(), row["credential_id"]),
            )
            item = dict(row)
            item["scopes"] = json.loads(item.pop("scopes_json"))
            item.pop("token_hash", None)
            return item

    def list_api_credentials(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT credential_id,label,scopes_json,created_at,revoked_at,last_used_at "
                "FROM api_credentials ORDER BY created_at DESC"
            ).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["scopes"] = json.loads(item.pop("scopes_json"))
                item["status"] = "revoked" if item["revoked_at"] else "active"
                output.append(item)
            return output

    def revoke_api_credential(self, credential_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE api_credentials SET revoked_at=? WHERE credential_id=? AND revoked_at IS NULL",
                (utc_now(), credential_id),
            )
            return cursor.rowcount > 0

    def add_simulation_run(self, scenario_id: str, title: str, result: dict[str, Any]) -> dict[str, Any]:
        created_at = utc_now()
        result_json = json.dumps(result, ensure_ascii=False, allow_nan=False)
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO simulation_runs(scenario_id,title,result_json,created_at) VALUES(?,?,?,?)",
                (scenario_id, title[:120], result_json, created_at),
            )
            run_id = int(cursor.lastrowid)
            conn.execute(
                "DELETE FROM simulation_runs WHERE id NOT IN (SELECT id FROM simulation_runs ORDER BY id DESC LIMIT 1000)"
            )
        return {"id": run_id, "scenario_id": scenario_id, "title": title, "result": result, "created_at": created_at}

    def list_simulation_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id,scenario_id,title,result_json,created_at FROM simulation_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["result"] = json.loads(item.pop("result_json"))
                output.append(item)
            return output


    def create_approval_request(
        self,
        request_id: str,
        requester_id: str,
        requester_name: str,
        action_kind: str,
        target_id: str | None,
        reason: str,
    ) -> dict[str, Any]:
        created_at = utc_now()
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO approval_requests(
                    request_id,requester_id,requester_name,action_kind,target_id,reason,status,created_at
                ) VALUES(?,?,?,?,?,?,'pending',?)""",
                (request_id, requester_id, requester_name[:100], action_kind, target_id, reason[:1000], created_at),
            )
            conn.execute(
                "DELETE FROM approval_requests WHERE rowid NOT IN (SELECT rowid FROM approval_requests ORDER BY rowid DESC LIMIT 10000)"
            )
        item = self.get_approval_request(request_id)
        if item is None:
            raise RuntimeError("Approval request could not be persisted.")
        return item

    def get_approval_request(self, request_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM approval_requests WHERE request_id=?", (request_id,)).fetchone()
            return dict(row) if row else None

    def list_approval_requests(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE status=? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            return [dict(row) for row in rows]

    def decide_approval_request(
        self, request_id: str, decision: str, reviewer: str, review_note: str = ""
    ) -> dict[str, Any] | None:
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected.")
        with self._connect() as conn:
            cursor = conn.execute(
                """UPDATE approval_requests
                   SET status=?, reviewed_at=?, reviewer=?, review_note=?
                   WHERE request_id=? AND status='pending'""",
                (decision, utc_now(), reviewer[:100], review_note[:500], request_id),
            )
            if cursor.rowcount != 1:
                return None
            row = conn.execute("SELECT * FROM approval_requests WHERE request_id=?", (request_id,)).fetchone()
            return dict(row) if row else None

    def database_health(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            return {"ok": bool(row and row[0] == "ok"), "integrity": row[0] if row else "unknown"}

    def counts(self) -> dict[str, int]:
        with self._connect() as conn:
            return {
                "devices": int(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]),
                "readings": int(conn.execute("SELECT COUNT(*) FROM readings").fetchone()[0]),
                "alerts_open": int(conn.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]),
                "events": int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]),
                "mqtt_devices": int(conn.execute("SELECT COUNT(*) FROM mqtt_devices").fetchone()[0]),
                "mqtt_readings": int(conn.execute("SELECT COUNT(*) FROM mqtt_readings").fetchone()[0]),
                "modbus_devices": int(conn.execute("SELECT COUNT(*) FROM modbus_devices").fetchone()[0]),
                "modbus_readings": int(conn.execute("SELECT COUNT(*) FROM modbus_readings").fetchone()[0]),
                "connectors_credentials": int(conn.execute("SELECT COUNT(*) FROM api_credentials WHERE revoked_at IS NULL").fetchone()[0]),
                "simulation_runs": int(conn.execute("SELECT COUNT(*) FROM simulation_runs").fetchone()[0]),
                "approval_requests_pending": int(conn.execute("SELECT COUNT(*) FROM approval_requests WHERE status='pending'").fetchone()[0]),
                "trust_records": int(conn.execute("SELECT COUNT(*) FROM trust_ledger").fetchone()[0]),
                "telemetry_rules": int(conn.execute("SELECT COUNT(*) FROM telemetry_rules").fetchone()[0]),
                "replay_runs": int(conn.execute("SELECT COUNT(*) FROM replay_runs").fetchone()[0]),
            }
