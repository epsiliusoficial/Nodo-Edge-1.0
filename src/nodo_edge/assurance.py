from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .sqlite_utils import connect_sqlite


_ZERO_HASH = "0" * 64
_SCHEMA = "nodo.assurance.report.v1"


class AssuranceError(ValueError):
    """A NODO Assurance report or history operation could not be completed."""


class AssuranceService:
    """Read-only, cross-domain posture assessment with a bounded hash-linked history.

    The service correlates existing NODO evidence. It never executes tools, changes
    policies, promotes packages, sends messages, configures nodes or actuates devices.
    Findings are deterministic and recommendations are always manual.
    """

    def __init__(
        self,
        database: Path,
        *,
        diagnostics: Any,
        store: Any,
        sandbox: Any,
        connector_marketplace: Any,
        agent_marketplace: Any,
        agent_runtime: Any,
        mesh: Any,
        fleet_intelligence: Any,
        policy_engine: Any,
        observability: Any,
        orchestrator: Any | None = None,
        max_reports: int = 500,
    ) -> None:
        if isinstance(max_reports, bool) or not isinstance(max_reports, int) or not 50 <= max_reports <= 5000:
            raise ValueError("max_reports must be an integer between 50 and 5000.")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.diagnostics = diagnostics
        self.store = store
        self.sandbox = sandbox
        self.connector_marketplace = connector_marketplace
        self.agent_marketplace = agent_marketplace
        self.agent_runtime = agent_runtime
        self.mesh = mesh
        self.fleet_intelligence = fleet_intelligence
        self.policy_engine = policy_engine
        self.observability = observability
        self.orchestrator = orchestrator
        self.max_reports = max_reports
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS assurance_reports (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_id TEXT NOT NULL UNIQUE,
                    generated_at TEXT NOT NULL,
                    previous_sha256 TEXT NOT NULL,
                    report_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assurance_generated ON assurance_reports(generated_at DESC)")
            conn.execute(
                """CREATE TABLE IF NOT EXISTS assurance_meta (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
                    anchor_sha256 TEXT NOT NULL
                )"""
            )
            conn.execute(
                "INSERT OR IGNORE INTO assurance_meta(singleton_id,anchor_sha256) VALUES(1,?)",
                (_ZERO_HASH,),
            )

    @staticmethod
    def _canonical(payload: dict[str, Any]) -> str:
        try:
            return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise AssuranceError("Assurance report contains a non-finite or non-JSON value.") from exc

    @staticmethod
    def _digest(previous_hash: str, payload_json: str) -> str:
        material = f"{_SCHEMA}\0{previous_hash}\0{payload_json}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _count(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            return 0
        return max(0, value)

    def _collect(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        risk_points = 0
        source_errors = 0

        def add(
            check_id: str,
            domain: str,
            status: str,
            summary: str,
            *,
            evidence: dict[str, Any] | None = None,
            severity: str | None = None,
            weight: int = 0,
            recommendation: str | None = None,
            code: str | None = None,
        ) -> None:
            nonlocal risk_points
            if status not in {"healthy", "warning", "error", "info"}:
                status = "warning"
            item = {
                "id": check_id,
                "domain": domain,
                "status": status,
                "summary": str(summary)[:300],
                "evidence": evidence or {},
            }
            checks.append(item)
            if status in {"warning", "error"}:
                severity_value = severity or ("critical" if status == "error" else "warning")
                bounded_weight = max(0, min(100, int(weight)))
                risk_points += bounded_weight
                findings.append({
                    "code": code or check_id.replace(".", "_"),
                    "domain": domain,
                    "severity": severity_value,
                    "title": str(summary)[:160],
                    "impact": "Requiere revisión: el estado observado puede reducir la confiabilidad o disponibilidad del dominio.",
                    "recommendation": str(recommendation or "Revisá el componente desde su panel y aplicá una corrección manual después de validar el contexto.")[:400],
                    "risk_points": bounded_weight,
                })

        # Core node diagnostics.
        try:
            snapshot = self.diagnostics.snapshot()
            raw_checks = snapshot.get("checks", []) if isinstance(snapshot, dict) else []
            for raw in raw_checks if isinstance(raw_checks, list) else []:
                if not isinstance(raw, dict):
                    continue
                check_id = str(raw.get("id", "unknown"))[:48]
                raw_status = raw.get("status")
                if raw_status == "error":
                    add(f"core.{check_id}", "core", "error", f"Check principal con error: {check_id}", evidence={"status": "error"}, weight=30, recommendation="Abrí el diagnóstico del nodo, corregí el componente y volvé a ejecutar Assurance.", code=f"core_{check_id}_error")
                elif raw_status == "warning":
                    add(f"core.{check_id}", "core", "warning", f"Check principal con advertencia: {check_id}", evidence={"status": "warning"}, weight=8, recommendation="Revisá el estado del conector o recurso. Los conectores opcionales no configurados no se consideran fallidos.", code=f"core_{check_id}_warning")
                else:
                    add(f"core.{check_id}", "core", "healthy", f"Check principal correcto: {check_id}", evidence={"status": "healthy"})
            if not raw_checks:
                add("core.diagnostics", "core", "warning", "El diagnóstico no devolvió checks", weight=8, recommendation="Comprobá el estado del servicio de diagnóstico y repetí la evaluación.")
        except Exception as exc:  # keep the report useful when one subsystem is unavailable
            source_errors += 1
            add("core.diagnostics", "core", "error", "No se pudo consultar el diagnóstico principal", evidence={"error_type": type(exc).__name__}, weight=25)

        # Tamper-evident telemetry provenance.
        try:
            trust = self.store.verify_trust_chain()
            if trust.get("valid") is True:
                add("trust.telemetry_chain", "trust", "healthy", "La cadena de procedencia de telemetría es íntegra", evidence={"checked_records": self._count(trust.get("checked_records")), "expired_source_records": self._count(trust.get("expired_source_records"))})
            else:
                add("trust.telemetry_chain", "trust", "error", "La verificación de procedencia de telemetría falló", evidence={"reason": str(trust.get("reason") or "unknown")[:80], "checked_records": self._count(trust.get("checked_records"))}, weight=45, recommendation="Detené la ingestión afectada, preservá la base y revisá el registro señalado. No borres ni reconstruyas la cadena para ocultar el fallo.", code="telemetry_provenance_invalid")
        except Exception as exc:
            source_errors += 1
            add("trust.telemetry_chain", "trust", "error", "No se pudo verificar la cadena de telemetría", evidence={"error_type": type(exc).__name__}, weight=35)

        # Connector packages are deliberately quarantined until explicit promotion.
        try:
            packages = self.connector_marketplace.list_packages()
            catalog_count = len(packages.get("catalog", []))
            quarantine_count = len(packages.get("quarantine", []))
            add("connectors.marketplace", "supply_chain", "healthy", "Marketplace de conectores consultado; la ejecución no se habilita por estar en catálogo", evidence={"catalog": catalog_count, "quarantine": quarantine_count, "execution_enabled": packages.get("execution_enabled") is True})
        except Exception as exc:
            source_errors += 1
            add("connectors.marketplace", "supply_chain", "error", "No se pudo inspeccionar el marketplace de conectores", evidence={"error_type": type(exc).__name__}, weight=15)

        try:
            cards = self.agent_marketplace.list_cards()
            catalog_count = len(cards.get("catalog", []))
            quarantine_count = len(cards.get("quarantine", []))
            add("agents.marketplace", "supply_chain", "healthy", "Marketplace declarativo de agentes consultado", evidence={"catalog": catalog_count, "quarantine": quarantine_count, "cards_are_executable": False})
        except Exception as exc:
            source_errors += 1
            add("agents.marketplace", "supply_chain", "error", "No se pudo verificar el marketplace de agentes", evidence={"error_type": type(exc).__name__}, weight=15)

        # OCI runtime: an unavailable optional runtime is informational unless a
        # previously configured binding is now blocked.
        runtime_bindings: list[dict[str, Any]] = []
        sandbox_state: dict[str, Any] = {}
        try:
            runtime_view = self.agent_runtime.list_bindings(limit=200)
            runtime_bindings = runtime_view.get("bindings", []) if isinstance(runtime_view, dict) else []
            sandbox_state = runtime_view.get("sandbox", {}) if isinstance(runtime_view, dict) else {}
        except Exception as exc:
            source_errors += 1
            add("agents.runtime", "runtime", "error", "No se pudo leer el estado de Agent Runtime", evidence={"error_type": type(exc).__name__}, weight=20)

        if not sandbox_state:
            try:
                sandbox_state = self.sandbox.status()
            except Exception as exc:
                source_errors += 1
                add("sandbox.attestation", "runtime", "error", "No se pudo consultar la atestación del sandbox", evidence={"error_type": type(exc).__name__}, weight=20)

        blocked_bindings = sum(1 for item in runtime_bindings if isinstance(item, dict) and item.get("status") == "blocked")
        enabled_bindings = sum(1 for item in runtime_bindings if isinstance(item, dict) and item.get("status") == "enabled")
        if sandbox_state.get("execution_enabled") is True:
            add("sandbox.attestation", "runtime", "healthy", "Sandbox OCI e imagen atestada disponibles", evidence={"runtime": sandbox_state.get("runtime"), "image_ready": sandbox_state.get("image_ready") is True, "enabled_bindings": enabled_bindings})
        elif blocked_bindings:
            add("sandbox.attestation", "runtime", "warning", "Hay implementaciones de agente bloqueadas por el estado del sandbox o su confianza", evidence={"blocked_bindings": blocked_bindings, "enabled_bindings": enabled_bindings, "sandbox_status": str(sandbox_state.get("status") or "unknown")[:48]}, weight=min(25, 10 + blocked_bindings * 3), recommendation="Revisá la confianza del publicador, el paquete fijado y la atestación OCI. No habilites fallback a ejecución dentro del proceso principal.", code="agent_runtime_binding_blocked")
        else:
            add("sandbox.attestation", "runtime", "info", "Sandbox OCI no disponible; la ejecución de terceros permanece deshabilitada", evidence={"sandbox_status": str(sandbox_state.get("status") or "unknown")[:48], "execution_enabled": False, "enabled_bindings": enabled_bindings})

        if not any(item["id"] == "agents.runtime" for item in checks):
            if blocked_bindings:
                add("agents.runtime", "runtime", "info", "El detalle de bindings bloqueados ya está contabilizado en el check de atestación", evidence={"blocked": blocked_bindings, "enabled": enabled_bindings})
            else:
                add("agents.runtime", "runtime", "healthy", "Estado de vinculaciones de agentes consultado", evidence={"enabled": enabled_bindings, "blocked": 0})

        # Mesh state is a local queue summary; external snapshots remain untrusted.
        try:
            mesh = self.mesh.status()
            failed = self._count(mesh.get("outbox_failed_or_expired"))
            conflicts = self._count(mesh.get("snapshot_conflicts_visible"))
            if failed:
                add("mesh.delivery", "federation", "warning", "Mesh tiene mensajes fallidos o vencidos en su cola", evidence={"failed_or_expired": failed, "pending": self._count(mesh.get("outbox_pending"))}, weight=min(18, 5 + failed * 2), recommendation="Inspeccioná los destinos y errores de entrega; reintentá manualmente solo después de validar la identidad y el endpoint HTTPS.", code="mesh_delivery_failures")
            else:
                add("mesh.delivery", "federation", "healthy" if mesh.get("identity") == "configured" else "info", "Cola Mesh sin fallos visibles" if not failed else "Mesh delivery needs attention", evidence={"identity": mesh.get("identity"), "pending": self._count(mesh.get("outbox_pending")), "delivered": self._count(mesh.get("outbox_delivered"))})
            if conflicts:
                add("mesh.snapshot_conflicts", "federation", "warning", "Mesh registró conflictos de snapshots externos", evidence={"conflicts": conflicts}, weight=min(15, 5 + conflicts), recommendation="Compará las versiones y los IDs de snapshot de ambos nodos. No conviertas los datos externos en telemetría local confiable.", code="mesh_snapshot_conflicts")
            else:
                add("mesh.snapshot_conflicts", "federation", "healthy", "No hay conflictos de snapshots visibles", evidence={"conflicts": 0})
        except Exception as exc:
            source_errors += 1
            add("mesh.status", "federation", "error", "No se pudo consultar NODO Mesh", evidence={"error_type": type(exc).__name__}, weight=15)

        # Fleet health is based only on signed heartbeat state and declared drift.
        try:
            fleet = self.fleet_intelligence.report(limit=500)
            summary = fleet.get("summary", {})
            critical_nodes = self._count(summary.get("critical_nodes"))
            stale_nodes = self._count(summary.get("stale_nodes"))
            drift_nodes = self._count(summary.get("config_drift_nodes"))
            total_nodes = self._count(summary.get("nodes"))
            if critical_nodes:
                add("fleet.critical_nodes", "fleet", "error", "La flota tiene nodos con riesgo crítico", evidence={"critical_nodes": critical_nodes, "nodes": total_nodes}, weight=min(45, 20 + critical_nodes * 8), recommendation="Abrí la evaluación de cada nodo afectado y verificá heartbeat, checks firmados y configuración declarativa. NODO no enviará comandos remotos.", code="fleet_critical_nodes")
            else:
                add("fleet.critical_nodes", "fleet", "healthy" if total_nodes else "info", "No hay nodos críticos en la flota" if total_nodes else "Todavía no hay nodos enrolados", evidence={"critical_nodes": 0, "nodes": total_nodes})
            if stale_nodes:
                add("fleet.stale_nodes", "fleet", "warning", "Hay nodos de flota con heartbeat desactualizado", evidence={"stale_nodes": stale_nodes, "nodes": total_nodes}, weight=min(25, 7 + stale_nodes * 4), recommendation="Comprobá la conectividad, el proceso local y el reloj del nodo. Un heartbeat vencido no demuestra que el equipo esté apagado.", code="fleet_stale_nodes")
            else:
                add("fleet.stale_nodes", "fleet", "healthy", "No hay heartbeats desactualizados", evidence={"stale_nodes": 0})
            if drift_nodes:
                add("fleet.configuration_drift", "fleet", "warning", "Hay nodos que reportan una versión de configuración diferente", evidence={"drift_nodes": drift_nodes, "nodes": total_nodes}, weight=min(20, 5 + drift_nodes * 3), recommendation="Compará la versión asignada y reportada. Las asignaciones de Control Plane son declarativas y no aplican cambios remotos.", code="fleet_configuration_drift")
            else:
                add("fleet.configuration_drift", "fleet", "healthy", "No hay divergencias de configuración visibles", evidence={"drift_nodes": 0})
        except Exception as exc:
            source_errors += 1
            add("fleet.assessment", "fleet", "error", "No se pudo evaluar el estado de la flota", evidence={"error_type": type(exc).__name__}, weight=20)

        # Governance: active denies are a safety control, not a risk by themselves.
        try:
            rules = self.policy_engine.list_rules(limit=200)
            active_denies = sum(1 for item in rules if isinstance(item, dict) and item.get("enabled") is True)
            add("governance.deny_overlay", "governance", "healthy", "Capa administrativa deny-only consultada", evidence={"active_deny_rules": active_denies, "rules_are_restrictive_only": True})
        except Exception as exc:
            source_errors += 1
            add("governance.deny_overlay", "governance", "error", "No se pudo consultar la capa de políticas", evidence={"error_type": type(exc).__name__}, weight=15)

        # Operational traces: ignore tiny samples to avoid noisy percentages.
        try:
            telemetry = self.observability.summary(minutes=60)
            span_count = self._count(telemetry.get("span_count"))
            error_count = self._count(telemetry.get("error_count"))
            error_rate = (error_count / span_count) if span_count else 0.0
            if span_count >= 10 and error_rate >= 0.25:
                add("observability.error_rate", "operations", "warning", "La tasa de errores HTTP/herramientas es elevada", evidence={"spans": span_count, "errors": error_count, "error_rate_percent": round(error_rate * 100, 2)}, weight=12, recommendation="Filtrá trazas recientes por ruta y tipo de error. No atribuyas automáticamente los errores a fallos del hardware.", code="observability_error_rate")
            elif span_count >= 10 and error_rate >= 0.10:
                add("observability.error_rate", "operations", "warning", "La tasa de errores supera el umbral de observación", evidence={"spans": span_count, "errors": error_count, "error_rate_percent": round(error_rate * 100, 2)}, weight=6, recommendation="Revisá las rutas y operaciones con más errores en NODO Observe.", code="observability_error_rate_elevated")
            else:
                add("observability.error_rate", "operations", "healthy", "La tasa de errores observada no supera los umbrales", evidence={"spans": span_count, "errors": error_count, "error_rate_percent": round(error_rate * 100, 2)})
        except Exception as exc:
            source_errors += 1
            add("observability.summary", "operations", "error", "No se pudo consultar la observabilidad", evidence={"error_type": type(exc).__name__}, weight=10)

        # Workflow states are metadata only; the service never resumes work here.
        if self.orchestrator is not None:
            try:
                plans = self.orchestrator.list_plans(limit=100)
                failed = sum(1 for item in plans if item.get("status") in {"failed", "interrupted"})
                if failed:
                    add("workflows.recent_failures", "workflows", "warning", "Hay workflows recientes fallidos o interrumpidos", evidence={"failed_or_interrupted": failed, "sampled_plans": len(plans)}, weight=min(18, 5 + failed * 2), recommendation="Inspeccioná cada plan y su validación. No reanudes ni reejecutes un workflow sin revisar sus pasos y aprobación.", code="workflow_failures")
                else:
                    add("workflows.recent_failures", "workflows", "healthy", "No hay workflows fallidos o interrumpidos en la muestra", evidence={"sampled_plans": len(plans), "failed_or_interrupted": 0})
            except Exception as exc:
                source_errors += 1
                add("workflows.state", "workflows", "error", "No se pudo consultar el estado de workflows", evidence={"error_type": type(exc).__name__}, weight=8)
        else:
            add("workflows.state", "workflows", "info", "La revisión de workflows no está disponible en este modo")

        risk_score = max(0, 100 - min(100, risk_points))
        has_critical = any(item["severity"] == "critical" for item in findings)
        overall = "critical" if has_critical or risk_score < 60 else "attention" if findings else "healthy"
        findings.sort(key=lambda item: ({"critical": 0, "warning": 1}.get(item["severity"], 2), -item["risk_points"], item["code"]))
        by_status = {name: sum(1 for item in checks if item["status"] == name) for name in ("healthy", "warning", "error", "info")}
        return {
            "schema": _SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "overall_status": overall,
            "risk_score": risk_score,
            "risk_band": "critical" if overall == "critical" else "attention" if overall == "attention" else "healthy",
            "summary": {
                "checks_total": len(checks),
                "healthy": by_status["healthy"],
                "warnings": by_status["warning"],
                "errors": by_status["error"],
                "info": by_status["info"],
                "findings": len(findings),
                "sources_unavailable": source_errors,
            },
            "checks": checks,
            "findings": findings,
            "method": "deterministic_cross_domain_evidence_v1",
            "model_invoked": False,
            "commands_executed": False,
            "physical_actuation_enabled": False,
            "automatic_remediation_enabled": False,
            "score_note": "Índice operativo determinista basado en checks disponibles; no es probabilidad de incidente ni certificación de seguridad.",
        }

    def run(self) -> dict[str, Any]:
        """Evaluate, persist and return one immutable report with its chain digest."""
        body = self._collect()
        report_id = "assr_" + uuid.uuid4().hex
        body["report_id"] = report_id
        payload_json = self._canonical(body)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            latest = conn.execute("SELECT report_sha256 FROM assurance_reports ORDER BY sequence DESC LIMIT 1").fetchone()
            meta = conn.execute("SELECT anchor_sha256 FROM assurance_meta WHERE singleton_id=1").fetchone()
            previous = str(latest["report_sha256"] if latest else (meta["anchor_sha256"] if meta else _ZERO_HASH))
            digest = self._digest(previous, payload_json)
            conn.execute(
                "INSERT INTO assurance_reports(report_id,generated_at,previous_sha256,report_sha256,payload_json) VALUES(?,?,?,?,?)",
                (report_id, body["generated_at"], previous, digest, payload_json),
            )
            count = int(conn.execute("SELECT COUNT(*) FROM assurance_reports").fetchone()[0])
            excess = max(0, count - self.max_reports)
            if excess:
                deleted = conn.execute("SELECT sequence,report_sha256 FROM assurance_reports ORDER BY sequence ASC LIMIT ?", (excess,)).fetchall()
                if deleted:
                    anchor = str(deleted[-1]["report_sha256"])
                    last_sequence = int(deleted[-1]["sequence"])
                    conn.execute("UPDATE assurance_meta SET anchor_sha256=? WHERE singleton_id=1", (anchor,))
                    conn.execute("DELETE FROM assurance_reports WHERE sequence<=?", (last_sequence,))
            conn.commit()
        result = dict(body)
        result["previous_report_sha256"] = previous
        result["report_sha256"] = digest
        result["history_chain"] = self.verify_history()
        return result

    def latest(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT previous_sha256,report_sha256,payload_json FROM assurance_reports ORDER BY sequence DESC LIMIT 1").fetchone()
        if row is None:
            return None
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise AssuranceError("Latest Assurance report is not valid JSON.") from exc
        payload["previous_report_sha256"] = row["previous_sha256"]
        payload["report_sha256"] = row["report_sha256"]
        payload["history_chain"] = self.verify_history()
        return payload

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AssuranceError("limit must be an integer between 1 and 100.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT report_id,generated_at,report_sha256,payload_json FROM assurance_reports ORDER BY sequence DESC LIMIT ?",
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                payload = {}
            summary = payload.get("summary", {}) if isinstance(payload, dict) else {}
            results.append({
                "report_id": row["report_id"],
                "generated_at": row["generated_at"],
                "report_sha256": row["report_sha256"],
                "overall_status": payload.get("overall_status", "unknown"),
                "risk_score": payload.get("risk_score", 0),
                "findings": summary.get("findings", 0),
            })
        return results

    def verify_history(self) -> dict[str, Any]:
        with self._connect() as conn:
            meta = conn.execute("SELECT anchor_sha256 FROM assurance_meta WHERE singleton_id=1").fetchone()
            rows = conn.execute("SELECT report_id,previous_sha256,report_sha256,payload_json FROM assurance_reports ORDER BY sequence ASC").fetchall()
        previous = str(meta["anchor_sha256"] if meta else _ZERO_HASH)
        checked = 0
        for row in rows:
            if row["previous_sha256"] != previous:
                return {"valid": False, "checked_reports": checked, "failed_report_id": row["report_id"], "reason": "previous_hash_mismatch", "head_sha256": previous, "tamper_evident_not_tamper_proof": True}
            try:
                payload = json.loads(row["payload_json"])
                if not isinstance(payload, dict) or payload.get("report_id") != row["report_id"]:
                    raise ValueError("payload identity mismatch")
                canonical = self._canonical(payload)
            except (TypeError, ValueError, json.JSONDecodeError, AssuranceError):
                return {"valid": False, "checked_reports": checked, "failed_report_id": row["report_id"], "reason": "invalid_report_payload", "head_sha256": previous, "tamper_evident_not_tamper_proof": True}
            expected = self._digest(previous, canonical)
            if row["report_sha256"] != expected:
                return {"valid": False, "checked_reports": checked, "failed_report_id": row["report_id"], "reason": "report_hash_mismatch", "head_sha256": previous, "tamper_evident_not_tamper_proof": True}
            previous = expected
            checked += 1
        return {"valid": True, "checked_reports": checked, "failed_report_id": None, "reason": None, "head_sha256": previous, "anchor_sha256": str(meta["anchor_sha256"] if meta else _ZERO_HASH), "tamper_evident_not_tamper_proof": True}
