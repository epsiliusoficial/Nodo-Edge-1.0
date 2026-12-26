from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .storage import Store


class DigitalTwinService:
    """Read-only digital shadow assembled from the latest observed telemetry.

    This is not a writable digital twin: it has no desired-state channel and can
    never issue commands to a physical device.
    """

    def __init__(self, store: Store) -> None:
        self.store = store

    @staticmethod
    def _freshness(timestamp: str | None, stale_after_seconds: int) -> tuple[str, int | None]:
        if not timestamp:
            return "unknown", None
        try:
            value = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if value.tzinfo is None:
                return "unknown", None
            age = max(0, int((datetime.now(timezone.utc) - value.astimezone(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return "unknown", None
        return ("stale" if age > stale_after_seconds else "fresh"), age

    def list_twins(self, stale_after_seconds: int = 300) -> list[dict[str, Any]]:
        if not 5 <= stale_after_seconds <= 86400:
            raise ValueError("stale_after_seconds must be between 5 and 86400.")
        snapshots: list[dict[str, Any]] = []
        for device in self.store.list_devices():
            latest = device.get("latest_reading")
            observed_at = latest.get("recorded_at") if latest else None
            freshness, age = self._freshness(observed_at, stale_after_seconds)
            snapshots.append({
                "device_id": device["id"],
                "name": device["name"],
                "kind": device["kind"],
                "source": "simulator",
                "simulated": True,
                "reported": ({"temperature": latest["temperature"], "unit": device["unit"], "status": latest["status"]} if latest else {}),
                "observed_at": observed_at,
                "age_seconds": age,
                "freshness": freshness,
                "quality": "synthetic",
                "health": "synthetic" if latest else "unknown",
                "read_only": True,
            })
        for device in self.store.list_mqtt_devices():
            observed_at = device.get("latest_observed_at")
            freshness, age = self._freshness(observed_at, stale_after_seconds)
            quality = device.get("latest_quality") or device.get("last_quality") or "unknown"
            health = "stale" if freshness == "stale" else "degraded" if quality in {"bad", "uncertain"} else "healthy" if freshness == "fresh" and quality == "good" else "unknown"
            snapshots.append({
                "device_id": device["device_id"],
                "name": device["device_id"],
                "kind": "mqtt-device",
                "source": "mqtt",
                "simulated": False,
                "reported": device.get("latest_normalized_values") or device.get("latest_values") or {},
                "raw_reported": device.get("latest_values") or {},
                "units": device.get("latest_normalized_units") or {},
                "observed_at": observed_at,
                "received_at": device.get("latest_received_at"),
                "age_seconds": age,
                "freshness": freshness,
                "quality": quality,
                "health": health,
                "read_only": True,
            })
        for device in self.store.list_modbus_devices():
            observed_at = device.get("latest_observed_at")
            freshness, age = self._freshness(observed_at, stale_after_seconds)
            quality = device.get("last_quality") or "unknown"
            health = "stale" if freshness == "stale" else "degraded" if quality in {"bad", "uncertain"} else "healthy" if freshness == "fresh" and quality == "good" else "unknown"
            snapshots.append({
                "device_id": device["device_id"],
                "name": device["name"],
                "kind": "modbus-device",
                "source": "modbus-tcp",
                "simulated": False,
                "reported": device.get("latest_normalized_values") or device.get("latest_values") or {},
                "raw_reported": device.get("latest_values") or {},
                "units": device.get("latest_normalized_units") or device.get("latest_units") or {},
                "observed_at": observed_at,
                "received_at": device.get("latest_received_at"),
                "age_seconds": age,
                "freshness": freshness,
                "quality": quality,
                "health": health,
                "read_only": True,
            })
        return sorted(snapshots, key=lambda item: item["device_id"])

    def get_twin(self, device_id: str, stale_after_seconds: int = 300) -> dict[str, Any] | None:
        clean = device_id.strip() if isinstance(device_id, str) else ""
        if not clean or len(clean) > 80:
            raise ValueError("device_id must contain 1 to 80 characters.")
        for item in self.list_twins(stale_after_seconds):
            if item["device_id"] == clean:
                return item
        return None
