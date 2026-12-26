"""Example connector shape. This file is documentation, not auto-loaded by NODO."""

from datetime import datetime, timezone

from nodo_edge.connectors.base import Connector, DeviceReading


class DemoReadonlySensor(Connector):
    connector_id = "demo-readonly-sensor"

    def health(self):
        return {"connector": self.connector_id, "status": "example_only", "connected": False}

    def read(self, device_id: str) -> DeviceReading:
        # Replace with validated data from a dedicated isolated test device.
        # Never put control/actuation code in a read-only telemetry connector.
        return DeviceReading(
            device_id=device_id,
            values={"temperature_c": 22.0, "simulated": True},
            observed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
