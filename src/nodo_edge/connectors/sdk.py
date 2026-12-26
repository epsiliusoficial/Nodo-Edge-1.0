from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .base import Connector, DeviceReading


@dataclass(frozen=True)
class ConnectorMetadata:
    connector_id: str
    version: str
    protocol: str
    capabilities: tuple[str, ...]


class ConnectorContext:
    """Narrow read-only context offered to connector authors in the SDK."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def list_demo_devices(self) -> list[dict[str, Any]]:
        return self._store.list_devices()

    def read_demo_history(self, device_id: str, limit: int = 50) -> list[dict[str, Any]]:
        if not isinstance(device_id, str) or not device_id or len(device_id) > 80:
            raise ValueError("Invalid device identifier.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer between 1 and 200.")
        if not self._store.get_device(device_id):
            raise ValueError("Device not found.")
        return self._store.get_readings(device_id, limit)


class ReadOnlyConnector(Connector):
    """SDK marker contract; inherits only health/read and has no write API."""

    metadata: ConnectorMetadata


__all__ = ["ConnectorContext", "ConnectorMetadata", "DeviceReading", "ReadOnlyConnector"]
