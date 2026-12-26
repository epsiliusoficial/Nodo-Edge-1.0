from __future__ import annotations

from typing import Any

from .. import __version__


class ConnectorRegistry:
    """Built-in connector inventory with runtime status, never overstating readiness."""

    def list_connectors(
        self,
        mqtt_health: dict[str, Any] | None = None,
        modbus_health: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        health = mqtt_health or {"status": "not_configured", "connected": False}
        modbus = modbus_health or {"status": "not_configured", "configured_devices": 0}
        mqtt_status = health.get("status", "not_configured")
        if mqtt_status == "connected":
            public_status = "active"
            description = "Conectado al broker; suscripción de telemetría estrictamente de solo lectura."
        elif mqtt_status == "not_configured":
            public_status = "available_disabled"
            description = "Adaptador implementado; configurá un broker MQTT para activarlo."
        elif mqtt_status == "dependency_missing":
            public_status = "dependency_missing"
            description = "Configurado, pero falta instalar la dependencia paho-mqtt."
        elif mqtt_status == "error":
            public_status = "error"
            description = str(health.get("last_error") or "La configuración o conexión MQTT informó un error.")
        else:
            public_status = "configured_not_connected"
            description = "Adaptador implementado; el broker aún no está conectado o informó un error."
        modbus_status = modbus.get("status", "not_configured")
        if modbus_status == "configured":
            modbus_public_status = "available_manual_read"
            modbus_description = f"{int(modbus.get('configured_devices', 0))} dispositivo(s) configurado(s); las lecturas solo se ejecutan bajo solicitud y usan puntos permitidos localmente."
        elif modbus_status == "error":
            modbus_public_status = "error"
            modbus_description = str(modbus.get("last_error") or "Configuración Modbus no válida.")
        else:
            modbus_public_status = "available_disabled"
            modbus_description = "Adaptador de solo lectura implementado; configurá dispositivos en data/modbus-devices.json."
        return [
            {
                "id": "nodo-simulator",
                "name": "NODO Device Simulator",
                "version": __version__,
                "protocol": "simulator",
                "status": "active",
                "capabilities": ["telemetry.read", "events.subscribe", "alerts.create"],
                "description": "Fuente de telemetría sintética incluida para desarrollo y pruebas.",
            },
            {
                "id": "nodo-mqtt",
                "name": "NODO MQTT Read-only",
                "version": __version__,
                "protocol": "mqtt",
                "status": public_status,
                "runtime_status": mqtt_status,
                "capabilities": ["telemetry.read", "events.subscribe"],
                "description": description,
                "read_only": True,
            },
            {
                "id": "nodo-modbus-tcp",
                "name": "NODO Modbus TCP Read-only",
                "version": __version__,
                "protocol": "modbus-tcp",
                "status": modbus_public_status,
                "runtime_status": modbus_status,
                "capabilities": ["telemetry.read"],
                "description": modbus_description,
                "read_only": True,
                "manual_reads_only": True,
            },
            {
                "id": "nodo-opcua-planned",
                "name": "OPC UA Read-only",
                "version": __version__,
                "protocol": "opc-ua",
                "status": "planned",
                "capabilities": ["telemetry.read"],
                "description": "Pendiente de implementación, certificados y lista explícita de nodos.",
            },
        ]
