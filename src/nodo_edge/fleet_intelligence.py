from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from .control_plane import ControlPlane, ControlPlaneError, _ORG_RE, _SITE_RE


class FleetIntelligenceError(ValueError):
    pass


class FleetIntelligenceService:
    """Deterministic, explainable fleet assessments derived from signed node state.

    This service does not invoke an LLM, execute commands, mutate nodes, or infer
    software vulnerability from version strings. Findings are based only on the
    Control Plane's verified heartbeat, node status and configuration assignment.
    """

    def __init__(self, control_plane: ControlPlane, online_window_seconds: int = 120) -> None:
        self.control_plane = control_plane
        if isinstance(online_window_seconds, bool) or not isinstance(online_window_seconds, int) or not 30 <= online_window_seconds <= 3600:
            raise ValueError("online_window_seconds must be an integer between 30 and 3600.")
        self.online_window_seconds = online_window_seconds

    @staticmethod
    def _fingerprint(node_id: str, code: str, subject: str = "") -> str:
        raw = f"nodo-fleet-finding.v1\0{node_id}\0{code}\0{subject}".encode("utf-8")
        return "finding_" + hashlib.sha256(raw).hexdigest()[:20]

    @staticmethod
    def _age_seconds(timestamp: int | None, now: int) -> int | None:
        if timestamp is None:
            return None
        return max(0, now - int(timestamp))

    def assess_node(self, node_id: str, now: int | None = None) -> dict[str, Any] | None:
        current = int(datetime.now(timezone.utc).timestamp()) if now is None else now
        if isinstance(current, bool) or not isinstance(current, int) or not 0 < current <= 253402300799:
            raise FleetIntelligenceError("now must be a valid positive Unix timestamp.")
        node = self.control_plane.get_node(node_id, current)
        if node is None:
            return None
        findings: list[dict[str, Any]] = []
        score = 0

        def add(code: str, severity: str, weight: int, title: str, message: str, recommendation: str, subject: str = "") -> None:
            nonlocal score
            score += weight
            findings.append({
                "finding_id": self._fingerprint(node_id, code, subject),
                "code": code,
                "severity": severity,
                "title": title,
                "message": message,
                "recommendation": recommendation,
                "subject": subject or None,
            })

        presence = node["presence"]
        age = self._age_seconds(node.get("last_seen_epoch"), current)
        if presence == "revoked":
            add("node_revoked", "info", 0, "Nodo revocado", "La identidad del nodo está revocada y no se aceptan nuevos heartbeats.", "Si el nodo debe volver a participar, generá una identidad nueva y enrolalo con una invitación de un solo uso.")
        elif age is None:
            add("heartbeat_never_seen", "critical", 55, "Sin primer heartbeat", "El nodo está enrolado, pero todavía no envió un heartbeat firmado aceptado.", "Comprobá conectividad HTTPS, enrolamiento, reloj del sistema y estado del agente NODO en el dispositivo.")
        elif presence == "stale":
            age_text = f"{age} segundos" if age is not None else "tiempo desconocido"
            add("heartbeat_stale", "critical", min(65, 35 + max(0, age - self.online_window_seconds) // 120 * 5), "Heartbeat desactualizado", f"No se recibió un heartbeat reciente; la última señal tiene {age_text}.", "Comprobá disponibilidad de red, proceso NODO y endpoint de Control Plane. No asumas que el dispositivo está apagado.")

        if node["status"] == "active":
            health_status = node.get("health_status", "unknown")
            if health_status == "degraded":
                add("health_degraded", "warning", 20, "Salud degradada", "El último heartbeat firmado informa estado degradado.", "Revisá los checks de salud y resolvé primero los componentes marcados como error o warning.")
            for check in node.get("health", {}).get("checks", []):
                check_id = check.get("id", "unknown")
                check_status = check.get("status")
                if check_status == "error":
                    add("health_check_error", "critical", 15, f"Check fallido: {check_id}", f"El último heartbeat informa un error en el check '{check_id}'.", "Inspeccioná el componente indicado en el nodo y enviá un heartbeat nuevo después de corregirlo.", check_id)
                elif check_status == "warning":
                    add("health_check_warning", "warning", 5, f"Advertencia: {check_id}", f"El último heartbeat informa una advertencia en el check '{check_id}'.", "Revisá el diagnóstico local antes de que el problema afecte la disponibilidad.", check_id)
            if node.get("config_drift"):
                add("configuration_drift", "warning", 15, "Configuración divergente", f"El nodo reporta la versión {node.get('reported_config_version')} y tiene asignada la versión {node.get('assigned_config_version')}.", "Compará la configuración esperada con la versión reportada. La asignación es declarativa y no aplica cambios remotos.")

        score = min(100, score)
        band = "critical" if score >= 50 else "attention" if score >= 20 else "healthy"
        severity_order = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda item: (severity_order[item["severity"]], item["code"], item["finding_id"]))
        return {
            "schema": "nodo.fleet.node-assessment.v1",
            "node": {
                "node_id": node["node_id"], "name": node["name"], "org_id": node["org_id"], "site_id": node["site_id"],
                "status": node["status"], "presence": presence, "health_status": node["health_status"],
                "last_seen_at": node.get("last_seen_at"), "heartbeat_age_seconds": age,
                "software_version": node["software_version"], "config_drift": bool(node.get("config_drift")),
            },
            "risk_score": score,
            "risk_band": band,
            "findings": findings,
            "recommendations": [item["recommendation"] for item in findings if item["severity"] != "info"],
            "basis": "verified_control_plane_heartbeat_and_declarative_state",
            "model_invoked": False,
            "commands_executed": False,
        }

    def report(self, org_id: str | None = None, site_id: str | None = None, now: int | None = None, limit: int = 500) -> dict[str, Any]:
        current = int(datetime.now(timezone.utc).timestamp()) if now is None else now
        if isinstance(current, bool) or not isinstance(current, int) or not 0 < current <= 253402300799:
            raise FleetIntelligenceError("now must be a valid positive Unix timestamp.")
        if org_id is not None and not _ORG_RE.fullmatch(org_id):
            raise FleetIntelligenceError("Organization ID is invalid.")
        if site_id is not None and not _SITE_RE.fullmatch(site_id):
            raise FleetIntelligenceError("Site ID is invalid.")
        try:
            nodes = self.control_plane.list_nodes(org_id=org_id, site_id=site_id, limit=limit, now=current)
        except ControlPlaneError as exc:
            raise FleetIntelligenceError(str(exc)) from exc
        assessments = [self.assess_node(item["node_id"], current) for item in nodes]
        assessments = [item for item in assessments if item is not None]
        active = [item for item in assessments if item["node"]["status"] == "active"]
        findings = [finding | {"node_id": item["node"]["node_id"], "node_name": item["node"]["name"]} for item in assessments for finding in item["findings"]]
        severity_order = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda item: (severity_order[item["severity"]], item["node_id"], item["code"]))
        risk_scores = [item["risk_score"] for item in active]
        return {
            "schema": "nodo.fleet.report.v1",
            "generated_at": datetime.fromtimestamp(current, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "filters": {"org_id": org_id, "site_id": site_id},
            "summary": {
                "nodes": len(assessments),
                "active_nodes": len(active),
                "online_nodes": sum(item["node"]["presence"] == "online" for item in assessments),
                "stale_nodes": sum(item["node"]["presence"] == "stale" for item in assessments),
                "revoked_nodes": sum(item["node"]["presence"] == "revoked" for item in assessments),
                "healthy_nodes": sum(item["risk_band"] == "healthy" for item in active),
                "attention_nodes": sum(item["risk_band"] == "attention" for item in active),
                "critical_nodes": sum(item["risk_band"] == "critical" for item in active),
                "config_drift_nodes": sum(bool(item["node"]["config_drift"]) for item in assessments),
                "average_risk_score": round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0.0,
            },
            "findings": findings[:1000],
            "assessments": assessments,
            "method": "deterministic_rules_v1",
            "model_invoked": False,
            "remote_commands_enabled": False,
        }
