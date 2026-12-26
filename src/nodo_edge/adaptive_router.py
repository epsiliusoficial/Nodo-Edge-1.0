"""Evidence-based, principal-scoped model routing recommendations.

Only metadata from completed provider runs is used. This module never invokes a
provider, estimates dollars, or treats unmeasured models as proven winners.
"""
from __future__ import annotations

import math
from typing import Any


class AdaptiveRouterError(ValueError):
    """Invalid adaptive routing request or unavailable evidence."""


class AdaptiveModelRouter:
    OBJECTIVES = {"balanced", "quality", "speed", "token_efficiency"}
    MIN_COMPLETED_SAMPLES = 3

    def __init__(self, execution_engine: Any, *, min_completed_samples: int = 3) -> None:
        if isinstance(min_completed_samples, bool) or not isinstance(min_completed_samples, int) or not 3 <= min_completed_samples <= 50:
            raise ValueError("min_completed_samples must be between 3 and 50.")
        self.execution_engine = execution_engine
        self.min_completed_samples = min_completed_samples

    @staticmethod
    def _lower_is_better(value: float, values: list[float]) -> float:
        low, high = min(values), max(values)
        if math.isclose(low, high):
            return 0.5
        return max(0.0, min(1.0, 1.0 - (value - low) / (high - low)))

    @staticmethod
    def _confidence(samples: int) -> str:
        if samples >= 20:
            return "high"
        if samples >= 8:
            return "medium"
        return "low"

    def recommend(self, *, owner: Any, objective: Any = "balanced", window_days: Any = 90,
                  provider_credentials: dict[str, str] | None = None) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120 or any(ord(ch) < 32 for ch in owner):
            raise AdaptiveRouterError("owner must be a valid principal identifier.")
        owner = owner.strip()
        if not isinstance(objective, str) or objective not in self.OBJECTIVES:
            raise AdaptiveRouterError("objective must be balanced, quality, speed or token_efficiency.")
        if isinstance(window_days, bool) or not isinstance(window_days, int) or not 1 <= window_days <= 365:
            raise AdaptiveRouterError("window_days must be from 1 to 365.")

        observations = self.execution_engine.routing_observations(owner, window_days=window_days)
        provider_status = (self.execution_engine.available_providers(provider_credentials)
                           if provider_credentials else self.execution_engine.available_providers())
        configured = {item["provider"]: bool(item.get("configured")) for item in provider_status}
        governor = {item["provider"]: item for item in self.execution_engine.governor_status().get("providers", [])}
        candidates: list[dict[str, Any]] = []
        eligible: list[dict[str, Any]] = []
        for row in observations:
            provider = row["provider"]
            model = row["model"]
            live = governor.get(provider, {})
            circuit = live.get("circuit", {}).get("state", "unknown")
            available_slots = live.get("available_slots")
            remaining_admissions = live.get("remaining_dispatch_admissions_in_window")
            max_concurrent = live.get("max_concurrent")
            recent_admissions = live.get("dispatch_admissions_last_60_seconds")
            admission_limit = live.get("dispatch_admissions_per_minute_limit")
            capacity_pressure = None
            if (
                isinstance(max_concurrent, (int, float)) and not isinstance(max_concurrent, bool) and max_concurrent > 0
                and isinstance(available_slots, (int, float)) and not isinstance(available_slots, bool)
                and isinstance(recent_admissions, (int, float)) and not isinstance(recent_admissions, bool)
                and isinstance(admission_limit, (int, float)) and not isinstance(admission_limit, bool) and admission_limit > 0
            ):
                active_pressure = max(0.0, min(1.0, 1.0 - float(available_slots or 0) / float(max_concurrent)))
                request_pressure = max(0.0, min(1.0, float(recent_admissions) / float(admission_limit)))
                capacity_pressure = round((active_pressure + request_pressure) / 2, 4)
            item = {
                "provider": provider, "model": model,
                "sample_count": row["sample_count"],
                "completed_samples": row["completed_samples"],
                "accepted_rate": row["accepted_rate"],
                "success_rate": row["success_rate"],
                "median_latency_ms": row["median_latency_ms"],
                "median_tokens": row["median_tokens"],
                "token_samples": row["token_samples"],
                "configured": configured.get(provider, False),
                "circuit": circuit,
                "available_slots": available_slots,
                "remaining_dispatch_admissions": remaining_admissions,
                "capacity_pressure": capacity_pressure,
                "confidence": self._confidence(row["completed_samples"]) if row["completed_samples"] else "insufficient",
                "score": None,
                "eligible": False,
                "exclusion_reason": None,
            }
            if not item["configured"]:
                item["exclusion_reason"] = "provider_not_configured"
            elif circuit in {"open", "half_open"}:
                item["exclusion_reason"] = "provider_circuit_not_closed"
            elif isinstance(available_slots, (int, float)) and not isinstance(available_slots, bool) and available_slots <= 0:
                item["exclusion_reason"] = "provider_capacity_exhausted"
            elif isinstance(remaining_admissions, (int, float)) and not isinstance(remaining_admissions, bool) and remaining_admissions <= 0:
                item["exclusion_reason"] = "provider_rate_limit_window_exhausted"
            elif row["completed_samples"] < self.min_completed_samples:
                item["exclusion_reason"] = "insufficient_completed_samples"
            elif objective == "token_efficiency" and row["token_samples"] < self.min_completed_samples:
                item["exclusion_reason"] = "insufficient_token_measurements"
            else:
                item["eligible"] = True
                eligible.append(item)
            candidates.append(item)

        if not eligible:
            return {
                "schema": "nodo.adaptive-model-route.v1", "status": "insufficient_evidence",
                "owner_scoped": True, "objective": objective, "window_days": window_days,
                "minimum_completed_samples": self.min_completed_samples,
                "selected": None, "fallbacks": [], "candidates": candidates,
                "message": "Todavía no hay suficientes ejecuciones propias, completadas y medidas para recomendar un modelo con evidencia. Ejecutá tareas manualmente y volvé a consultar.",
                "limitations": ["Las métricas son metadatos de ejecuciones del mismo usuario.", "El control de calidad mide aceptación estructural, no corrección semántica.", "La latencia depende de red, carga y proveedor; no es una garantía futura.", "No se estiman dólares ni precios. token_efficiency solo compara tokens reportados."],
            }

        latency_values = [float(item["median_latency_ms"]) for item in eligible if item["median_latency_ms"] is not None]
        token_values = [float(item["median_tokens"]) for item in eligible if item["median_tokens"] is not None]
        weights = {
            "balanced": (0.45, 0.20, 0.20, 0.15),
            "quality": (0.70, 0.10, 0.05, 0.15),
            "speed": (0.20, 0.55, 0.10, 0.15),
            "token_efficiency": (0.20, 0.10, 0.55, 0.15),
        }[objective]
        quality_weight, speed_weight, token_weight, capacity_weight = weights
        for item in eligible:
            quality = float(item["accepted_rate"])
            latency = float(item["median_latency_ms"]) if item["median_latency_ms"] is not None else None
            tokens = float(item["median_tokens"]) if item["median_tokens"] is not None else None
            speed_score = self._lower_is_better(latency, latency_values) if latency is not None and latency_values else 0.5
            token_score = self._lower_is_better(tokens, token_values) if tokens is not None and token_values else 0.5
            # Unknown capacity data receives a neutral value; it is never fabricated.
            capacity_score = 1.0 - float(item["capacity_pressure"]) if item["capacity_pressure"] is not None else 0.5
            # If token evidence is missing for a non-token objective, its component is neutral.
            score = (quality_weight * quality + speed_weight * speed_score +
                     token_weight * token_score + capacity_weight * capacity_score)
            item["score"] = round(score * 100, 2)
            item["capacity_score"] = round(capacity_score * 100, 2)
            item["eligible"] = True
            item["exclusion_reason"] = None
        ranked = sorted(eligible, key=lambda item: (
            -float(item["score"]),
            float(item["capacity_pressure"]) if item["capacity_pressure"] is not None else 0.5,
            -int(item["completed_samples"]), item["provider"], item["model"],
        ))
        selected = ranked[0]
        public_selected = {key: selected[key] for key in ("provider", "model", "score", "sample_count", "completed_samples", "accepted_rate", "success_rate", "median_latency_ms", "median_tokens", "capacity_pressure", "capacity_score", "available_slots", "confidence")}
        public_fallbacks = [
            {key: item[key] for key in ("provider", "model", "score", "sample_count", "completed_samples", "capacity_pressure", "available_slots", "confidence")}
            for item in ranked[1:3]
        ]
        return {
            "schema": "nodo.adaptive-model-route.v1", "status": "route_available",
            "owner_scoped": True, "objective": objective, "window_days": window_days,
            "minimum_completed_samples": self.min_completed_samples,
            "selected": public_selected, "fallbacks": public_fallbacks,
            "candidates": candidates,
            "weights": {"quality": quality_weight, "speed": speed_weight, "token_efficiency": token_weight, "live_capacity": capacity_weight},
            "method": "deterministic_multi_objective_scoring_over_observed_execution_metadata_and_live_provider_capacity",
            "limitations": ["The quality signal is the deterministic structural output gate, not semantic correctness.", "The latency signal reflects past network/provider conditions and is not a guarantee.", "Live capacity is a short-lived provider-wide snapshot and may change before dispatch.", "No dollar cost is estimated. Tokens are only a token-efficiency proxy.", "Only this principal's own execution history is used; new models need at least three completed samples."],
        }


__all__ = ["AdaptiveModelRouter", "AdaptiveRouterError"]
