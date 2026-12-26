from __future__ import annotations

import math
import statistics
from secrets import token_hex
from typing import Any

from .storage import Store


class ReplayService:
    """Reproducible, read-only statistical replay of retained MQTT history."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def analyze(self, device_id: str, metric_key: str, sample_count: int = 100) -> dict[str, Any]:
        if not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 64:
            raise ValueError("device_id must contain 1 to 64 characters.")
        if not isinstance(metric_key, str) or not metric_key or len(metric_key) > 48 or not metric_key[0].isalpha() or not all(ch.isalnum() or ch in "_.-" for ch in metric_key):
            raise ValueError("metric_key must be a valid telemetry key.")
        if isinstance(sample_count, bool) or not isinstance(sample_count, int) or not 3 <= sample_count <= 500:
            raise ValueError("sample_count must be an integer between 3 and 500.")
        readings = self.store.get_mqtt_readings(device_id.strip(), sample_count)
        samples: list[dict[str, Any]] = []
        for reading in readings:
            metric_values = reading.get("normalized_values") or reading.get("values") or {}
            value = metric_values.get(metric_key)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                continue
            samples.append({"value": float(value), "observed_at": reading["observed_at"], "quality": reading["quality"], "reading_id": reading["id"]})
        if len(samples) < 3:
            raise ValueError(f"At least 3 numeric samples for '{metric_key}' are required; found {len(samples)}.")
        values = [item["value"] for item in samples]
        mean = statistics.fmean(values)
        median = statistics.median(values)
        stdev = statistics.pstdev(values)
        # Median absolute deviation is robust to a small number of extreme points.
        deviations = [abs(value - median) for value in values]
        mad = statistics.median(deviations)
        outlier_limit = 3.5 * 1.4826 * mad if mad > 0 else None
        outliers = [
            {"reading_id": item["reading_id"], "value": item["value"], "observed_at": item["observed_at"]}
            for item in samples
            if outlier_limit is not None and abs(item["value"] - median) > outlier_limit
        ]
        # Simple least-squares slope per sample index, not a future prediction.
        x_mean = (len(values) - 1) / 2
        denominator = sum((index - x_mean) ** 2 for index in range(len(values)))
        slope = sum((index - x_mean) * (value - mean) for index, value in enumerate(values)) / denominator if denominator else 0.0
        result = {
            "device_id": device_id.strip(),
            "metric_key": metric_key,
            "sample_count": len(samples),
            "requested_sample_count": sample_count,
            "minimum": min(values),
            "maximum": max(values),
            "mean": round(mean, 6),
            "median": median,
            "population_standard_deviation": round(stdev, 6),
            "delta_first_to_last": round(values[-1] - values[0], 6),
            "trend_per_sample": round(slope, 6),
            "outlier_count": len(outliers),
            "outliers": outliers[:50],
            "first_observed_at": samples[0]["observed_at"],
            "last_observed_at": samples[-1]["observed_at"],
            "quality_counts": {quality: sum(1 for sample in samples if sample["quality"] == quality) for quality in ("good", "uncertain", "bad")},
            "units": next((item.get("normalized_units", {}).get(metric_key) for item in reversed(readings) if metric_key in (item.get("normalized_values") or {})), None),
            "interpretation": "Análisis descriptivo del historial, no diagnóstico ni predicción.",
            "read_only": True,
        }
        run = self.store.create_replay_run("rpl_" + token_hex(8), device_id.strip(), metric_key, len(samples), result)
        self.store.add_event("info", "replay.completed", "Se analizó un historial MQTT sin reproducir comandos.", {"replay_id": run["replay_id"], "device_id": device_id.strip(), "metric_key": metric_key, "sample_count": len(samples)})
        return run
