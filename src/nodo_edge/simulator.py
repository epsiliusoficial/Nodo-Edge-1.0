from __future__ import annotations

import math
import random
import time
from typing import Any

from .storage import Store


class DeviceSimulator:
    """Safe synthetic telemetry source. It never sends commands to physical devices."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.started = time.monotonic()
        self.force_anomaly = False
        self._random = random.Random()
        self._warning_devices: set[str] = set()

    def tick(self) -> list[dict[str, Any]]:
        elapsed = time.monotonic() - self.started
        devices = self.store.list_devices()
        results: list[dict[str, Any]] = []
        for index, device in enumerate(devices):
            kind = device["kind"]
            if kind == "compressor":
                base = 66.0
            elif kind == "motor":
                base = 51.0
            else:
                base = 23.0
            wave = math.sin(elapsed / 19.0 + index) * (2.5 if kind != "sensor" else 1.2)
            noise = self._random.uniform(-0.8, 0.8)
            temperature = base + wave + noise
            if self.force_anomaly and device["id"] == "compressor-01":
                temperature = 91.0 + self._random.uniform(0.0, 2.0)
            result = self.store.add_reading(device["id"], round(temperature, 2), "online")
            try:
                result["rule_triggers"] = self.store.evaluate_rules(device["id"], {"temperature": round(temperature, 2)})
            except Exception:
                result["rule_triggers"] = []
            results.append(result)
            is_warning = temperature >= float(device["temperature_warning"])
            was_warning = device["id"] in self._warning_devices
            if is_warning and not was_warning:
                self.store.add_event(
                    "warning", "telemetry.threshold_exceeded", f"{device['name']}: temperatura sobre el umbral.",
                    {"device_id": device["id"], "temperature": round(temperature, 2), "threshold": device["temperature_warning"], "simulated": True},
                )
                self._warning_devices.add(device["id"])
            elif not is_warning and was_warning:
                self.store.add_event(
                    "info", "telemetry.threshold_recovered", f"{device['name']}: temperatura volvió a estar debajo del umbral.",
                    {"device_id": device["id"], "temperature": round(temperature, 2), "threshold": device["temperature_warning"], "simulated": True},
                )
                self._warning_devices.discard(device["id"])
        return results

    def set_anomaly(self, enabled: bool) -> None:
        self.force_anomaly = enabled
        self.store.add_event(
            "info", "simulator.anomaly_mode", "Modo de anomalía de demostración activado." if enabled else "Modo de anomalía de demostración desactivado.",
            {"enabled": enabled},
        )


def analyze_anomaly(readings: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    if not readings:
        return {"anomaly": False, "reason": "No hay lecturas disponibles.", "latest": None, "threshold": threshold}
    latest = readings[-1]
    value = float(latest["temperature"])
    anomaly = value >= threshold
    return {
        "anomaly": anomaly,
        "reason": "La última medición supera el umbral configurado." if anomaly else "La última medición está por debajo del umbral configurado.",
        "latest": latest,
        "threshold": threshold,
        "simulated_data": True,
    }
