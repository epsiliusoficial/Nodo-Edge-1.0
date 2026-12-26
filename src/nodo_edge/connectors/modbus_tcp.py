from __future__ import annotations

import ipaddress
import json
import math
import re
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..normalization import normalize_values


_DEVICE_ID = re.compile(r"^[a-z][a-z0-9-]{2,47}$")
_FUNCTIONS = {"coils": 1, "discrete_inputs": 2, "holding_registers": 3, "input_registers": 4}
_REGISTER_TYPES = {"u16": 1, "i16": 1, "u32": 2, "i32": 2, "f32": 2}
_MAX_DEVICES = 100
_MAX_POINTS = 128
_MAX_CONFIG_BYTES = 256 * 1024


@dataclass(frozen=True)
class ModbusPoint:
    key: str
    function: str
    address: int
    datatype: str
    unit: str = ""
    scale: float = 1.0
    offset: float = 0.0
    word_order: str = "big"

    @property
    def quantity(self) -> int:
        return _REGISTER_TYPES.get(self.datatype, 1)


@dataclass(frozen=True)
class ModbusDevice:
    device_id: str
    name: str
    host: str
    port: int
    unit_id: int
    timeout_seconds: float
    points: tuple[ModbusPoint, ...]


class ModbusConfigurationError(ValueError):
    pass


class ModbusProtocolError(RuntimeError):
    pass


def _strict_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ModbusConfigurationError(f"{name} must be an integer between {low} and {high}.")
    return value


def _finite_number(value: Any, name: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModbusConfigurationError(f"{name} must be a finite number.")
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ModbusConfigurationError(f"{name} must be a finite number.") from exc
    if not math.isfinite(number) or not low <= number <= high:
        raise ModbusConfigurationError(f"{name} is outside the supported finite range.")
    return number


def parse_device_config(raw: Any) -> ModbusDevice:
    if not isinstance(raw, dict):
        raise ModbusConfigurationError("Each Modbus device must be an object.")
    allowed = {"id", "name", "host", "port", "unit_id", "timeout_seconds", "points"}
    if set(raw) - allowed:
        raise ModbusConfigurationError("Unexpected Modbus device properties.")

    device_id = raw.get("id")
    if not isinstance(device_id, str) or not _DEVICE_ID.fullmatch(device_id):
        raise ModbusConfigurationError("Device id must be 3-48 lowercase letters, digits or hyphens.")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        raise ModbusConfigurationError("Device name must contain 1-100 characters.")

    host = raw.get("host")
    if not isinstance(host, str) or not host.strip() or len(host) > 64:
        raise ModbusConfigurationError("Modbus host must be an IP address literal; DNS names are not accepted.")
    if "%" in host:
        raise ModbusConfigurationError("Scoped IPv6 addresses are not accepted; configure an explicit interface route.")
    try:
        address = ipaddress.ip_address(host.strip())
    except ValueError as exc:
        raise ModbusConfigurationError("Modbus host must be an IP address literal; DNS names are not accepted.") from exc
    if not (address.is_private or address.is_loopback or address.is_link_local) or address.is_multicast or address.is_unspecified or address.is_reserved:
        raise ModbusConfigurationError("Modbus targets must be loopback, private or link-local IP addresses.")

    port = _strict_int(raw.get("port", 502), "port", 1, 65535)
    unit_id = _strict_int(raw.get("unit_id", 1), "unit_id", 1, 247)
    timeout = _finite_number(raw.get("timeout_seconds", 2.0), "timeout_seconds", 0.1, 10.0)
    points_raw = raw.get("points")
    if not isinstance(points_raw, list) or not points_raw or len(points_raw) > _MAX_POINTS:
        raise ModbusConfigurationError(f"points must contain 1-{_MAX_POINTS} entries.")

    points: list[ModbusPoint] = []
    seen_keys: set[str] = set()
    for item in points_raw:
        if not isinstance(item, dict):
            raise ModbusConfigurationError("Each Modbus point must be an object.")
        point_allowed = {"key", "function", "address", "datatype", "unit", "scale", "offset", "word_order"}
        if set(item) - point_allowed:
            raise ModbusConfigurationError("Unexpected Modbus point properties.")
        key = item.get("key")
        if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,47}", key):
            raise ModbusConfigurationError("Point key must be 1-48 safe identifier characters.")
        if key in seen_keys:
            raise ModbusConfigurationError(f"Duplicate point key: {key}.")
        seen_keys.add(key)

        function = item.get("function")
        datatype = item.get("datatype")
        if not isinstance(function, str) or function not in _FUNCTIONS:
            raise ModbusConfigurationError("function must be coils, discrete_inputs, holding_registers or input_registers.")
        if not isinstance(datatype, str):
            raise ModbusConfigurationError("datatype must be a string.")
        if function in {"coils", "discrete_inputs"} and datatype != "bool":
            raise ModbusConfigurationError("Coils and discrete inputs support only datatype=bool.")
        if function in {"holding_registers", "input_registers"} and datatype not in _REGISTER_TYPES:
            raise ModbusConfigurationError("Register points support u16, i16, u32, i32 or f32.")
        if function in {"coils", "discrete_inputs"} and ("scale" in item or "offset" in item):
            raise ModbusConfigurationError("Boolean points cannot define scale or offset.")
        address_num = _strict_int(item.get("address"), "address", 0, 65535)
        quantity = _REGISTER_TYPES.get(datatype, 1)
        if address_num + quantity > 65536:
            raise ModbusConfigurationError("Point address range exceeds the Modbus address space.")
        if function in {"coils", "discrete_inputs"} and address_num >= 65536:
            raise ModbusConfigurationError("Bit address is outside the Modbus address space.")
        unit = item.get("unit", "")
        if not isinstance(unit, str) or len(unit) > 24:
            raise ModbusConfigurationError("unit must be a string of at most 24 characters.")
        scale = _finite_number(item.get("scale", 1.0), "scale", -1_000_000, 1_000_000)
        offset = _finite_number(item.get("offset", 0.0), "offset", -1_000_000, 1_000_000)
        word_order = item.get("word_order", "big")
        if not isinstance(word_order, str) or word_order not in {"big", "little"}:
            raise ModbusConfigurationError("word_order must be big or little.")
        points.append(ModbusPoint(key, function, address_num, datatype, unit, scale, offset, word_order))

    return ModbusDevice(device_id, name.strip(), str(address), port, unit_id, timeout, tuple(points))


def load_device_config(path: Path) -> tuple[dict[str, ModbusDevice], str | None]:
    if not path.exists():
        return {}, None
    try:
        if path.stat().st_size > _MAX_CONFIG_BYTES:
            return {}, "Configuration file exceeds 256 KiB."
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or set(raw) != {"devices"} or not isinstance(raw["devices"], list):
            return {}, "Configuration root must contain only a devices array."
        if len(raw["devices"]) > _MAX_DEVICES:
            return {}, f"Configuration exceeds {_MAX_DEVICES} devices."
        devices: dict[str, ModbusDevice] = {}
        for device_raw in raw["devices"]:
            device = parse_device_config(device_raw)
            if device.device_id in devices:
                return {}, f"Duplicate device id: {device.device_id}."
            devices[device.device_id] = device
        return devices, None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ModbusConfigurationError, TypeError, ValueError) as exc:
        return {}, f"{type(exc).__name__}: {exc}"


class ModbusTCPConnector:
    """Strictly read-only Modbus TCP client with an admin-owned allow-listed point map."""

    connector_id = "nodo-modbus-tcp"

    def __init__(self, config_path: Path, store: Any | None = None, socket_factory: Callable[..., Any] | None = None) -> None:
        self.config_path = config_path
        self.store = store
        self.socket_factory = socket_factory or socket.create_connection
        self.devices, self.config_error = load_device_config(config_path)
        self._transaction_id = secrets.randbelow(65536)
        self._read_semaphore = threading.BoundedSemaphore(4)

    def reload(self) -> dict[str, Any]:
        self.devices, self.config_error = load_device_config(self.config_path)
        return self.health()

    def health(self) -> dict[str, Any]:
        if self.config_error:
            return {"status": "error", "configured_devices": 0, "last_error": self.config_error, "read_only": True}
        if not self.config_path.exists() or not self.devices:
            return {"status": "not_configured", "configured_devices": 0, "read_only": True}
        return {"status": "configured", "configured_devices": len(self.devices), "read_only": True, "transport": "Modbus TCP"}

    def list_devices(self) -> list[dict[str, Any]]:
        output = []
        for device in self.devices.values():
            latest = self.store.get_modbus_latest_reading(device.device_id) if self.store else None
            output.append({
                "device_id": device.device_id,
                "name": device.name,
                "protocol": "modbus-tcp",
                "point_count": len(device.points),
                "last_reading": latest,
                "read_only": True,
            })
        return output

    def read_device(self, device_id: str) -> dict[str, Any]:
        device = self.devices.get(device_id)
        if device is None:
            raise ValueError("Modbus device is not present in the local allow-list.")
        if not self._read_semaphore.acquire(blocking=False):
            raise RuntimeError("Modbus connector is busy; retry the read later.")
        connection = None
        values: dict[str, float | int | bool] = {}
        units: dict[str, str] = {}
        deadline = time.monotonic() + device.timeout_seconds
        try:
            connection = self.socket_factory((device.host, device.port), timeout=device.timeout_seconds)
            for point in device.points:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Modbus read exceeded the configured total device timeout.")
                connection.settimeout(remaining)
                raw = self._read_point(connection, device, point)
                if point.datatype == "bool":
                    value: float | int | bool = bool(raw)
                else:
                    value = float(raw) * point.scale + point.offset
                    if not math.isfinite(value):
                        raise ModbusProtocolError(f"Non-finite value returned for point {point.key}.")
                    if point.datatype in {"u16", "i16", "u32", "i32"} and point.scale == 1.0 and point.offset == 0.0:
                        value = int(value)
                values[point.key] = value
                if point.unit:
                    units[point.key] = point.unit
        finally:
            try:
                if connection is not None:
                    connection.close()
            finally:
                self._read_semaphore.release()

        observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        normalized = normalize_values(values, units)
        result = {
            "device_id": device.device_id,
            "name": device.name,
            "values": values,
            "units": units,
            "normalized": {"values": normalized["values"], "units": normalized["units"]},
            "normalization": {"conversion_count": normalized["conversion_count"], "conflicts": normalized["conflicts"], "policy": normalized["policy"]},
            "observed_at": observed_at,
            "quality": "good",
            "protocol": "modbus-tcp",
            "read_only": True,
        }
        if self.store:
            self.store.add_modbus_reading(device.device_id, device.name, values, units, observed_at, "good", normalized)
        return result

    def _read_point(self, connection: Any, device: ModbusDevice, point: ModbusPoint) -> int | float | bool:
        function_code = _FUNCTIONS[point.function]
        quantity = point.quantity
        max_quantity = 2000 if function_code in {1, 2} else 125
        if quantity > max_quantity:
            raise ModbusConfigurationError("Read quantity exceeds the Modbus protocol limit.")
        self._transaction_id = (self._transaction_id + 1) & 0xFFFF
        request_pdu = struct.pack(">BHH", function_code, point.address, quantity)
        frame = struct.pack(">HHHB", self._transaction_id, 0, len(request_pdu) + 1, device.unit_id) + request_pdu
        connection.sendall(frame)
        header = _recv_exact(connection, 7)
        transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", header)
        if transaction_id != self._transaction_id or protocol_id != 0 or unit_id != device.unit_id or not 2 <= length <= 254:
            raise ModbusProtocolError("Invalid Modbus TCP MBAP header.")
        pdu = _recv_exact(connection, length - 1)
        if len(pdu) < 2:
            raise ModbusProtocolError("Truncated Modbus response PDU.")
        if pdu[0] == (function_code | 0x80):
            codes = {1: "illegal_function", 2: "illegal_data_address", 3: "illegal_data_value", 4: "server_failure", 5: "acknowledge", 6: "server_busy", 10: "gateway_path_unavailable", 11: "gateway_target_failed_to_respond"}
            description = codes.get(pdu[1], f"exception_{pdu[1]}")
            raise ModbusProtocolError(f"Modbus exception: {description}.")
        if pdu[0] != function_code:
            raise ModbusProtocolError("Modbus response function code does not match request.")
        byte_count = pdu[1]
        expected_bytes = (quantity + 7) // 8 if function_code in {1, 2} else quantity * 2
        if byte_count != expected_bytes or len(pdu) != byte_count + 2:
            raise ModbusProtocolError("Modbus response byte count is invalid.")
        data = pdu[2:]
        if function_code in {1, 2}:
            return bool((data[0] >> 0) & 1)
        words = list(struct.unpack(">" + "H" * quantity, data))
        if point.datatype in {"u16", "i16"}:
            return words[0] if point.datatype == "u16" else struct.unpack(">h", data)[0]
        if point.word_order == "little":
            words.reverse()
        payload = struct.pack(">HH", *words)
        if point.datatype == "u32":
            return struct.unpack(">I", payload)[0]
        if point.datatype == "i32":
            return struct.unpack(">i", payload)[0]
        if point.datatype == "f32":
            value = struct.unpack(">f", payload)[0]
            if not math.isfinite(value):
                raise ModbusProtocolError("Device returned a non-finite float32 value.")
            return value
        raise ModbusConfigurationError("Unsupported Modbus data type.")


def _recv_exact(connection: Any, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise ModbusProtocolError("Modbus connection closed before the complete response arrived.")
        chunks.extend(chunk)
    return bytes(chunks)
