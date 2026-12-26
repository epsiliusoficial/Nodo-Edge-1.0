"""Structural assurance and least-privilege continuation hints for tool results.

This module intentionally does not claim semantic correctness. It inspects only the
returned JSON shape and controlled status fields, never persists content, and only
suggests follow-up tools already visible to the current principal.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

_SCHEMA = "nodo.tool-result-assurance.v1"
_FAILURE_STATUSES = frozenset({"failed", "error", "denied", "rejected", "blocked", "stale_base", "unavailable", "cancelled", "canceled", "interrupted", "partial_failure", "partially_failed"})
_REVIEW_STATUSES = frozenset({"pending", "running", "needs_review", "review_required", "partially_completed", "partial", "skipped", "deferred"})
_EVIDENCE_KEYS = ("evidence", "sources", "citations", "artifacts", "files", "records", "results", "rows", "items", "findings", "checks", "cards", "questions", "scenarios", "steps", "metrics", "dependencies", "recommendations")
_FOLLOW_UPS: dict[str, tuple[tuple[str, str], ...]] = {
    "dev_model_generate": (),
    "dev_3d_mesh_repair": (),
    "dev_2d_sprite_sheet_generate": (),
    "dev_storyboard_generate": (),
    "dev_mod_package_build": (),
    "dev_mod_bedrock_pack_build": (),
    "studio_scene_edit": (),
    "studio_scene_create": (),
    "cyber_static_code_audit": (
        ("cyber_patch_preview", "Preparar una vista previa de posibles correcciones, sin aplicarlas."),
        ("cyber_verification_plan", "Definir comprobaciones defensivas para validar las correcciones."),
    ),
    "cyber_patch_preview": (("cyber_verification_plan", "Definir pruebas defensivas antes de aplicar cualquier cambio."),),
    "cyber_project_risk_assessment": (("cyber_verification_plan", "Convertir los riesgos priorizados en verificaciones comprobables."),),
    "study_notes_summary": (
        ("study_flashcards_generate", "Convertir los conceptos detectados en tarjetas de repaso."),
        ("study_quiz_generate", "Comprobar comprensión con preguntas basadas en los mismos apuntes."),
    ),
    "study_flashcards_generate": (("study_quiz_generate", "Comprobar recuperación activa de los conceptos de las tarjetas."),),
    "study_quiz_generate": (("study_spaced_review_schedule", "Programar repasos espaciados a partir de los temas evaluados."),),
}


class ToolResultAssurance:
    """Attach a bounded, non-persisted structural report to externally returned tools."""

    MAX_SERIALIZED_BYTES = 4 * 1024 * 1024

    @staticmethod
    def _count(value: Any) -> int:
        if isinstance(value, (list, tuple, set, frozenset, dict)):
            return min(len(value), 100_000)
        if value is None:
            return 0
        if isinstance(value, (str, bytes)):
            return 1 if value else 0
        return 1

    @staticmethod
    def _nonempty_list(value: Any) -> int:
        if isinstance(value, (list, tuple, set, frozenset)):
            return min(len(value), 100_000)
        return 0

    @classmethod
    def _notice_count(cls, value: Any) -> int:
        if isinstance(value, (list, tuple, set, frozenset)):
            return cls._nonempty_list(value)
        if isinstance(value, str):
            return 1 if value.strip() else 0
        if isinstance(value, dict):
            return 1 if value else 0
        return 0

    @staticmethod
    def _suggestions(tool_name: str, visible_tool_names: set[str], result: dict[str, Any]) -> list[dict[str, str]]:
        candidates: list[tuple[str, str]] = list(_FOLLOW_UPS.get(tool_name, ()))

        ahorro = result.get("_nodo_ahorro")
        if isinstance(ahorro, dict) and ahorro.get("compacted") is True and isinstance(ahorro.get("result_ref"), str):
            candidates.insert(0, (
                "nodo_ahorro_expand",
                "Recuperar el detalle omitido usando el result_ref y el propietario autenticado.",
            ))

        # Professional CRUD suggestions are inferred from the exact registered tool
        # name and exposed only when the matching read tool is already discoverable.
        if tool_name.startswith("pro_") and tool_name.endswith("_create"):
            stem = tool_name[:-7]
            target = stem + ("_get" if any(key in result for key in ("id", "record_id", "item_id")) else "_list")
            candidates.append((target, "Inspeccionar el registro creado antes de continuar con operaciones dependientes."))
        elif tool_name.startswith("pro_") and tool_name.endswith("_import"):
            stem = tool_name[:-7]
            candidates.append((stem + "_report", "Revisar el resultado de la importación con un reporte del mismo módulo."))

        visible = visible_tool_names
        output: list[dict[str, str]] = []
        seen: set[str] = set()
        for name, reason in candidates:
            if name in visible and name not in seen:
                output.append({"tool": name, "reason": reason, "arguments_required": "yes"})
                seen.add(name)
            if len(output) >= 4:
                break
        return output

    @staticmethod
    def _result_layers(result: dict[str, Any], max_depth: int = 8) -> list[dict[str, Any]]:
        """Follow only the conventional `result` envelope, never arbitrary nested records."""
        layers: list[dict[str, Any]] = []
        current: Any = result
        seen: set[int] = set()
        while isinstance(current, dict) and len(layers) < max_depth and id(current) not in seen:
            seen.add(id(current))
            layers.append(current)
            nested = current.get("result")
            if not isinstance(nested, dict):
                break
            current = nested
        return layers

    @staticmethod
    def _failed_status(status: Any, tool_name: str) -> bool:
        if not isinstance(status, str):
            return False
        value = status.strip().lower()
        if value in ("cancelled", "canceled") and "cancel" in tool_name:
            return False  # cancelling is what this tool was asked to do
        return value in _FAILURE_STATUSES

    @classmethod
    def has_explicit_failure(cls, result: Any, tool_name: str = "") -> bool:
        """Fast status-only check for service envelopes; does not serialize content."""
        if not isinstance(result, dict):
            return False
        return any(
            layer.get("ok") is False
            or cls._failed_status(layer.get("status"), tool_name)
            for layer in cls._result_layers(result)
        )

    def assess(self, tool_name: str, result: Any, visible_tool_names: Iterable[str] = ()) -> dict[str, Any]:
        """Inspect envelope and nested operation payloads; never copy their values."""
        visible = {name for name in visible_tool_names if isinstance(name, str)}
        if not isinstance(result, dict):
            return {
                "schema": _SCHEMA, "status": "not_assessed", "verification_level": "none",
                "reason": "Tool result is not a JSON object.", "suggested_next_tools": [],
                "privacy": {"content_persisted": False, "arguments_inspected_for_storage": False},
            }

        layers = self._result_layers(result)
        serialization_ok = True
        serialized_bytes: int | None = None
        try:
            encoded = json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            serialized_bytes = len(encoded)
            if serialized_bytes > self.MAX_SERIALIZED_BYTES:
                serialization_ok = False
        except (TypeError, ValueError, OverflowError, RecursionError):
            serialization_ok = False

        statuses = [
            layer.get("status").strip().lower()
            for layer in layers if isinstance(layer.get("status"), str)
        ]
        explicit_failure = any(
            layer.get("ok") is False or self._failed_status(layer.get("status"), tool_name)
            for layer in layers
        )
        explicit_review = any(
            (isinstance(layer.get("status"), str) and layer["status"].strip().lower() in _REVIEW_STATUSES)
            or layer.get("needs_review") is True
            for layer in layers
        )

        warning_count = sum(self._notice_count(layer.get("warnings")) for layer in layers)
        for layer in layers:
            if isinstance(layer.get("warning_count"), int) and not isinstance(layer.get("warning_count"), bool):
                warning_count += min(max(layer["warning_count"], 0), 100_000)
        error_count = sum(
            self._notice_count(layer.get("errors")) + self._notice_count(layer.get("error"))
            for layer in layers
        )
        limitation_count = sum(self._notice_count(layer.get("limitations")) for layer in layers)
        evidence_counts: dict[str, int] = {}
        for layer in layers:
            for key in _EVIDENCE_KEYS:
                if key in layer:
                    count = self._count(layer[key])
                    if count:
                        evidence_counts[key] = min(100_000, evidence_counts.get(key, 0) + count)
        evidence_item_count = sum(evidence_counts.values())

        truncated = any(
            layer.get("truncated") is True or layer.get("has_more") is True or bool(layer.get("next_cursor"))
            for layer in layers
        )
        compacted = any(
            isinstance(layer.get("_nodo_ahorro"), dict) and layer["_nodo_ahorro"].get("compacted") is True
            for layer in layers
        )
        truncated = truncated or compacted
        envelope_depth_limited = len(layers) >= 8 and isinstance(layers[-1].get("result"), dict)
        truncated = truncated or envelope_depth_limited

        # When a ToolService envelope is present, only the deepest `result` object
        # represents the operation payload. This prevents {tool, ok, result:{}}
        # from looking substantive merely because the envelope has a `result` key.
        payload = layers[-1]
        meaningful_keys = [
            key for key in payload
            if isinstance(key, str) and key not in {
                "ok", "status", "schema", "tool", "nodo_assurance", "_nodo_ahorro",
                "next_steps", "limitations", "evidence", "warnings", "warning_count", "errors", "error",
                "needs_review", "truncated", "has_more", "next_cursor",
            }
        ]
        has_payload = bool(meaningful_keys)

        if explicit_failure:
            status = "failed"
            recommendation = "La operación interna falló, fue bloqueada o quedó obsoleta; no presentarla como completada."
        elif explicit_review or truncated or error_count or not serialization_ok:
            status = "review_required"
            recommendation = "Inspeccionar el resultado y resolver los avisos o recuperar el detalle faltante antes de afirmar que está completo."
        elif not has_payload:
            status = "insufficient_output"
            recommendation = "El resultado no aporta datos estructurados suficientes; pedir detalle o ejecutar una comprobación apropiada."
        elif warning_count:
            status = "completed_with_warnings"
            recommendation = "Comunicar los avisos y sus implicaciones; no ocultarlos al resumir el resultado."
        else:
            status = "completed"
            recommendation = "El contrato estructural parece completo; comprobar el significado del resultado según el objetivo y el dominio."

        checks = [
            {"id": "object_result", "passed": True, "detail": "El resultado es un objeto JSON."},
            {"id": "json_serializable", "passed": serialization_ok, "detail": "El resultado puede representarse como JSON finito dentro del límite de 4 MiB."},
            {"id": "operation_status", "passed": not explicit_failure, "detail": "Ninguna capa del sobre declara fallo, bloqueo u obsolescencia."},
            {"id": "completion_state", "passed": not explicit_review, "detail": "Ninguna capa declara un estado pendiente, parcial o de revisión requerida."},
            {"id": "not_truncated", "passed": not truncated, "detail": "No se detectó truncamiento ni compactación con referencia pendiente."},
            {"id": "substantive_payload", "passed": has_payload, "detail": "El resultado interno contiene datos además de metadatos de estado."},
        ]
        # Suggestions are suppressed after a failure at any envelope depth.
        suggestions = [] if explicit_failure or not serialization_ok else self._suggestions(tool_name, visible, payload)
        caveats: list[str] = []
        if warning_count:
            caveats.append("warnings_present")
        if limitation_count:
            caveats.append("limitations_disclosed")
        if error_count:
            caveats.append("errors_present")
        if truncated:
            caveats.append("result_may_be_truncated_or_compacted")
        if not serialization_ok:
            caveats.append("result_not_json_safe_or_exceeds_size_limit")
        if len(layers) > 1:
            caveats.append("nested_result_envelope_inspected")
        if envelope_depth_limited:
            caveats.append("result_envelope_depth_limited")

        return {
            "schema": _SCHEMA,
            "status": status,
            "verification_level": "structural_only_not_semantic_correctness",
            "summary": {
                "operation_succeeded": not explicit_failure,
                "envelope_depth": len(layers),
                "observed_statuses": statuses,
                "payload_fields": len(meaningful_keys),
                "serialized_bytes": serialized_bytes,
                "evidence_items_by_field": evidence_counts,
                "evidence_item_count": evidence_item_count,
                "warning_count": warning_count,
                "error_count": error_count,
                "limitation_count": limitation_count,
                "truncated_or_compacted": truncated,
            },
            "checks": checks,
            "caveats": caveats,
            "recommendation": recommendation,
            "suggested_next_tools": suggestions,
            "automation": {"tool_executed": False, "arguments_generated": False, "permissions_changed": False, "data_modified": False},
            "privacy": {"content_persisted": False, "arguments_persisted": False, "principal_id_persisted": False},
        }

    def attach(self, tool_name: str, result: dict[str, Any], visible_tool_names: Iterable[str] = ()) -> dict[str, Any]:
        """Return an actionable envelope with fresh structural evidence; never trust a handler-supplied report."""
        copied = dict(result)
        assessment_input = {key: value for key, value in result.items() if key != "nodo_assurance"}
        report = self.assess(tool_name, assessment_input, visible_tool_names)
        copied["nodo_assurance"] = report
        suggestions = report.get("suggested_next_tools", []) if isinstance(report, dict) else []
        if not isinstance(copied.get("next_steps"), list) or not copied.get("next_steps"):
            steps = [
                f"{item.get('tool')}: {item.get('reason')}"
                for item in suggestions if isinstance(item, dict) and item.get("tool") and item.get("reason")
            ]
            if not steps and isinstance(report, dict) and report.get("recommendation"):
                steps = [str(report["recommendation"])]
            if not steps:
                steps = ["Revisá los archivos y métricas indicados por la herramienta antes de continuar.",
                         "Cuando el resultado sea importante, ejecutá una auditoría o prueba específica del entorno de destino."]
            copied["next_steps"] = steps[:6]
        limitations = copied.get("limitations")
        if isinstance(limitations, str) and limitations.strip():
            copied["limitations"] = [limitations.strip()]
        elif isinstance(limitations, list):
            copied["limitations"] = [str(item)[:500] for item in limitations[:12] if isinstance(item, (str, int, float))]
            if not copied["limitations"]:
                copied["limitations"] = ["La garantía automática es estructural; no certifica corrección semántica, estética ni comportamiento en el entorno final."]
        else:
            copied["limitations"] = ["La garantía automática es estructural; no certifica corrección semántica, estética ni comportamiento en el entorno final."]
        summary = report.get("summary", {}) if isinstance(report, dict) else {}
        evidence = dict(copied.get("evidence")) if isinstance(copied.get("evidence"), dict) else {}
        copied["evidence"] = evidence
        evidence.setdefault("verification_level", report.get("verification_level", "none") if isinstance(report, dict) else "none")
        evidence.setdefault("assurance_status", report.get("status", "not_assessed") if isinstance(report, dict) else "not_assessed")
        evidence.setdefault("payload_fields", summary.get("payload_fields"))
        evidence.setdefault("evidence_item_count", summary.get("evidence_item_count"))
        evidence.setdefault("warning_count", summary.get("warning_count"))
        evidence.setdefault("error_count", summary.get("error_count"))
        evidence.setdefault("semantic_validation", False)
        copied["evidence"] = evidence
        return copied


__all__ = ["ToolResultAssurance"]
