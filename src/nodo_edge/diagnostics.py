from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from .storage import Store


class RuntimeDiagnostics:
    """Read-only operational checks; never treats an optional connector as mandatory."""

    def __init__(self, store: Store, data_dir: Path, mqtt_connector: Any, simulator: Any, modbus_connector: Any | None = None) -> None:
        self.store = store
        self.data_dir = data_dir
        self.mqtt_connector = mqtt_connector
        self.simulator = simulator
        self.modbus_connector = modbus_connector

    def snapshot(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        try:
            database = self.store.database_health()
            checks.append({"id": "sqlite", "status": "healthy" if database["ok"] else "error", **database})
        except Exception as exc:
            checks.append({"id": "sqlite", "status": "error", "error_type": type(exc).__name__})

        try:
            usage = shutil.disk_usage(self.data_dir)
            free_percent = round((usage.free / usage.total) * 100, 2) if usage.total else 0.0
            # Percentage alone is misleading on large volumes: 1% of a 2 TB
            # disk still leaves 20 GB. Use conservative absolute reserve gates
            # while retaining the percentage as context for operators.
            error_below_bytes = 256 * 1024 * 1024
            warning_below_bytes = 1024 * 1024 * 1024
            status = "error" if usage.free < error_below_bytes else "warning" if usage.free < warning_below_bytes else "healthy"
            checks.append({
                "id": "storage",
                "status": status,
                "free_bytes": usage.free,
                "total_bytes": usage.total,
                "free_percent": free_percent,
                "capacity_policy": {"basis": "absolute_free_bytes", "error_below_bytes": error_below_bytes,
                                    "warning_below_bytes": warning_below_bytes, "percentage_is_informational": True},
            })
        except OSError as exc:
            checks.append({"id": "storage", "status": "warning", "error_type": type(exc).__name__})

        mqtt = self.mqtt_connector.health()
        mqtt_status = mqtt.get("status")
        checks.append({
            "id": "mqtt",
            "status": "healthy" if mqtt_status in {"connected", "not_configured"} else "warning",
            "runtime_status": mqtt_status,
            "required": False,
            "read_only": True,
        })

        if self.modbus_connector is not None:
            modbus = self.modbus_connector.health()
            checks.append({
                "id": "modbus_tcp",
                "status": "healthy" if modbus.get("status") in {"configured", "not_configured"} else "warning",
                "runtime_status": modbus.get("status"),
                "configured_devices": modbus.get("configured_devices", 0),
                "required": False,
                "read_only": True,
            })

        counts = self.store.counts()
        statuses = {item["status"] for item in checks}
        overall = "error" if "error" in statuses else "degraded" if "warning" in statuses else "healthy"
        return {
            "overall_status": overall,
            "checks": checks,
            "counts": counts,
            "retention": {
                "simulator_readings_per_device": 50000,
                "mqtt_readings_per_device": 10000,
                "modbus_readings_per_device": 10000,
                "audit_events": 20000,
                "simulation_runs": 1000,
                "approval_requests": 10000,
            },
            "physical_actuation_enabled": False,
        }
