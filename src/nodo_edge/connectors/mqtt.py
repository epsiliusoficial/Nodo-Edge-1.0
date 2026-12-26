"""Read-only MQTT telemetry connector for NODO Edge.

The adapter subscribes only to the NODO telemetry topic shape and never publishes.
It validates every payload before persistence. Paho is imported lazily so the
simulator and API can still start if the MQTT dependency is unavailable.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import secrets
import ssl
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .base import DeviceReading
from ..storage import Store
from ..normalization import normalize_values


DEVICE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
VALUE_KEY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,47}$")
TOPIC_PREFIX = "nodo/v1/devices/"
TOPIC_SUFFIX = "/telemetry"
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_VALUES = 32
MAX_STRING_VALUE = 256
MAX_MQTT_DEVICES = 1000
ALLOWED_QUALITY = {"good", "uncertain", "bad"}


@dataclass(frozen=True)
class MQTTConfig:
    broker: str | None = None
    port: int = 8883
    tls: bool = True
    username: str | None = None
    password: str | None = None
    ca_cert: str | None = None
    topic_filter: str = "nodo/v1/devices/+/telemetry"
    client_id: str = "nodo-edge"
    allow_insecure_local: bool = False

    @classmethod
    def from_env(cls) -> "MQTTConfig":
        broker = os.getenv("NODO_MQTT_BROKER", "").strip() or None
        tls = os.getenv("NODO_MQTT_TLS", "true").strip().lower() not in {"0", "false", "no"}
        try:
            port = int(os.getenv("NODO_MQTT_PORT", "8883" if tls else "1883"))
        except ValueError as exc:
            raise ValueError("NODO_MQTT_PORT must be an integer.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("NODO_MQTT_PORT must be between 1 and 65535.")
        username = os.getenv("NODO_MQTT_USERNAME", "").strip() or None
        password = os.getenv("NODO_MQTT_PASSWORD", "") or None
        if bool(username) != bool(password):
            raise ValueError("Configure both NODO_MQTT_USERNAME and NODO_MQTT_PASSWORD, or neither.")
        topic_filter = os.getenv("NODO_MQTT_TOPIC_FILTER", "nodo/v1/devices/+/telemetry").strip()
        if topic_filter != "nodo/v1/devices/+/telemetry":
            raise ValueError("Only the least-privilege topic filter nodo/v1/devices/+/telemetry is supported.")
        allow_insecure_local = os.getenv("NODO_MQTT_ALLOW_INSECURE_LOCAL", "false").lower() in {"1", "true", "yes"}
        config = cls(
            broker=broker,
            port=port,
            tls=tls,
            username=username,
            password=password,
            ca_cert=os.getenv("NODO_MQTT_CA_CERT", "").strip() or None,
            topic_filter=topic_filter,
            client_id=os.getenv("NODO_MQTT_CLIENT_ID", f"nodo-{secrets.token_hex(5)}").strip()[: client_id_max_length()],
            allow_insecure_local=allow_insecure_local,
        )
        if not config.client_id or any(ord(ch) < 33 or ord(ch) > 126 for ch in config.client_id):
            raise ValueError("NODO_MQTT_CLIENT_ID must contain printable ASCII characters.")
        config.validate()
        return config

    def validate(self) -> None:
        if self.broker:
            if len(self.broker) > 253 or any(ch.isspace() for ch in self.broker):
                raise ValueError("NODO_MQTT_BROKER must be a valid hostname or IP address.")
        if self.broker and not is_loopback_host(self.broker) and not (self.username and self.password):
            raise ValueError("Remote MQTT brokers require dedicated NODO_MQTT_USERNAME and NODO_MQTT_PASSWORD credentials.")
        if not self.tls and self.broker:
            if not self.allow_insecure_local or not is_loopback_host(self.broker):
                raise ValueError(
                    "Unencrypted MQTT is restricted to loopback brokers and requires "
                    "NODO_MQTT_ALLOW_INSECURE_LOCAL=true. Use TLS for all other brokers."
                )
        if self.ca_cert and not Path(self.ca_cert).expanduser().is_file():
            raise ValueError("NODO_MQTT_CA_CERT does not point to an existing file.")


def client_id_max_length() -> int:
    # MQTT 3.1.1 permits 1..23 for broad broker interoperability.
    return 23


def is_loopback_host(host: str) -> bool:
    """Recognize literal loopback addresses only; never trust DNS for plaintext policy."""
    normalized = host.strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _parse_timestamp(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("observed_at must be an ISO-8601 timestamp with timezone.")
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError("observed_at must be a valid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("observed_at must include a timezone.")
    now = datetime.now(timezone.utc)
    if parsed.astimezone(timezone.utc) > now.replace(microsecond=0) + timedelta(minutes=5):
        raise ValueError("observed_at cannot be more than five minutes in the future.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def _validate_values(value: Any) -> dict[str, float | int | str | bool]:
    if not isinstance(value, dict) or not value or len(value) > MAX_VALUES:
        raise ValueError(f"values must be an object with 1 to {MAX_VALUES} scalar entries.")
    output: dict[str, float | int | str | bool] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not VALUE_KEY_RE.fullmatch(key):
            raise ValueError("Each values key must be a short identifier.")
        if isinstance(item, bool):
            output[key] = item
        elif isinstance(item, int):
            if abs(item) > 1_000_000_000:
                raise ValueError(f"Value '{key}' is outside the accepted range.")
            output[key] = item
        elif isinstance(item, float):
            if not math.isfinite(item) or abs(item) > 1_000_000_000:
                raise ValueError(f"Value '{key}' must be finite and within the accepted range.")
            output[key] = item
        elif isinstance(item, str) and len(item) <= MAX_STRING_VALUE:
            output[key] = item
        else:
            raise ValueError(f"Value '{key}' must be a scalar finite number, boolean or short string.")
    return output


def _validate_units(value: Any, values: dict[str, Any]) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > MAX_VALUES:
        raise ValueError("units must be an object with at most 32 entries.")
    output: dict[str, str] = {}
    for key, unit in value.items():
        if key not in values or not isinstance(unit, str) or not unit.strip() or len(unit) > 16:
            raise ValueError("Each units entry must reference an existing value and contain a short unit string.")
        if any(ord(char) < 32 for char in unit):
            raise ValueError("Unit labels cannot contain control characters.")
        output[key] = unit.strip()
    return output


class MQTTConnector:
    connector_id = "nodo-mqtt"

    def __init__(self, store: Store, config: MQTTConfig | None = None) -> None:
        self.store = store
        self._configuration_error: str | None = None
        if config is None:
            try:
                self.config = MQTTConfig.from_env()
            except ValueError as exc:
                # A bad optional connector configuration should be visible in the
                # dashboard without taking the simulator/API offline.
                self.config = MQTTConfig()
                self._configuration_error = str(exc)
        else:
            self.config = config
            try:
                self.config.validate()
            except ValueError as exc:
                self.config = MQTTConfig()
                self._configuration_error = str(exc)
        self._client: Any | None = None
        self._lock = threading.RLock()
        self._connected = False
        self._subscribed = False
        self._started = False
        self._last_error: str | None = None
        self._accepted = 0
        self._rejected = 0
        self._last_message_at: str | None = None
        self._library_available: bool | None = None

    @property
    def configured(self) -> bool:
        return bool(self.config.broker)

    def health(self) -> dict[str, Any]:
        with self._lock:
            if self._configuration_error:
                status = "error"
            elif not self.configured:
                status = "not_configured"
            elif self._library_available is False:
                status = "dependency_missing"
            elif self._last_error:
                status = "error"
            elif self._connected and self._subscribed:
                status = "connected"
            elif self._connected:
                status = "subscribing"
            elif self._started:
                status = "connecting"
            else:
                status = "disconnected"
            return {
                "connector": self.connector_id,
                "protocol": "mqtt",
                "configured": self.configured,
                "enabled": self.configured,
                "connected": self._connected,
                "subscribed": self._subscribed,
                "status": status,
                "broker": self.config.broker,
                "port": self.config.port if self.configured else None,
                "tls": self.config.tls,
                "authentication_configured": bool(self.config.username),
                "topic_filter": self.config.topic_filter,
                "accepted_messages": self._accepted,
                "rejected_messages": self._rejected,
                "last_message_at": self._last_message_at,
                "last_error": self._configuration_error or self._last_error,
                "read_only": True,
                "publishing_enabled": False,
            }

    def start(self) -> None:
        if not self.configured or self._configuration_error:
            return
        with self._lock:
            if self._started:
                return
            self._started = True
        try:
            import paho.mqtt.client as mqtt  # type: ignore[import-not-found]
        except ImportError:
            with self._lock:
                self._library_available = False
                self._last_error = "Falta paho-mqtt. Ejecutá python -m pip install -r requirements.txt y reiniciá NODO."
            self.store.add_event("warning", "mqtt.dependency_missing", "No se inició MQTT: falta paho-mqtt.", {})
            return

        try:
            self._library_available = True
            client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=self.config.client_id, protocol=mqtt.MQTTv311)
            if self.config.username and self.config.password:
                client.username_pw_set(self.config.username, self.config.password)
            if self.config.tls:
                client.tls_set(
                    ca_certs=str(Path(self.config.ca_cert).expanduser()) if self.config.ca_cert else None,
                    cert_reqs=ssl.CERT_REQUIRED,
                    tls_version=ssl.PROTOCOL_TLS_CLIENT,
                )
                client.tls_insecure_set(False)
            client.on_connect = self._on_connect
            client.on_disconnect = self._on_disconnect
            client.on_subscribe = self._on_subscribe
            client.on_message = self._on_message
            client.reconnect_delay_set(min_delay=1, max_delay=30)
            with self._lock:
                self._client = client
            client.connect_async(self.config.broker, self.config.port, keepalive=45)
            client.loop_start()
        except Exception as exc:  # Broker/library errors must not crash the entire API.
            with self._lock:
                self._last_error = f"No se pudo iniciar el cliente MQTT: {type(exc).__name__}."
            self.store.add_event("error", "mqtt.start_failed", "No se pudo iniciar el conector MQTT.", {"error_type": type(exc).__name__})

    def stop(self) -> None:
        with self._lock:
            client = self._client
            self._client = None
            self._connected = False
            self._subscribed = False
            self._started = False
        if client is not None:
            try:
                client.disconnect()
                client.loop_stop()
            except Exception:
                pass

    def read(self, device_id: str) -> DeviceReading:
        latest = self.store.get_mqtt_latest_reading(device_id)
        if not latest:
            raise ValueError(f"No hay telemetría MQTT para el dispositivo '{device_id}'.")
        return DeviceReading(
            device_id=device_id,
            values=latest["values"],
            observed_at=latest["observed_at"],
            quality=latest["quality"],
        )

    def ingest_message(self, topic: str, payload: bytes | str, retained: bool = False) -> dict[str, Any]:
        """Validate and persist one MQTT message. Kept public for deterministic tests."""
        if not isinstance(topic, str) or len(topic) > 256 or "#" in topic or "+" in topic:
            raise ValueError("MQTT topic is invalid.")
        if not topic.startswith(TOPIC_PREFIX) or not topic.endswith(TOPIC_SUFFIX):
            raise ValueError("MQTT topic is outside the NODO telemetry namespace.")
        device_id = topic[len(TOPIC_PREFIX) : -len(TOPIC_SUFFIX)]
        if "/" in device_id or not DEVICE_ID_RE.fullmatch(device_id):
            raise ValueError("MQTT topic contains an invalid device identifier.")
        if isinstance(payload, str):
            payload_bytes = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            payload_bytes = payload
        else:
            raise ValueError("MQTT payload must be UTF-8 JSON bytes or text.")
        if not payload_bytes or len(payload_bytes) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"MQTT payload must be between 1 and {MAX_PAYLOAD_BYTES} bytes.")
        try:
            document = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("MQTT payload must contain valid UTF-8 JSON.") from exc
        if not isinstance(document, dict):
            raise ValueError("MQTT payload root must be an object.")
        allowed_keys = {"schema_version", "device_id", "observed_at", "values", "units", "quality"}
        if set(document) - allowed_keys:
            raise ValueError("MQTT payload contains unsupported properties.")
        if document.get("schema_version") != "1.0":
            raise ValueError("schema_version must be '1.0'.")
        if document.get("device_id") != device_id:
            raise ValueError("device_id in payload must match the topic.")
        observed_at = _parse_timestamp(document.get("observed_at"))
        values = _validate_values(document.get("values"))
        units = _validate_units(document.get("units"), values)
        normalized = normalize_values(values, units)
        quality = document.get("quality", "good")
        if not isinstance(quality, str) or quality not in ALLOWED_QUALITY:
            raise ValueError("quality must be good, uncertain or bad.")
        if not self.store.mqtt_device_exists(device_id) and self.store.count_mqtt_devices() >= MAX_MQTT_DEVICES:
            raise ValueError(f"NODO reached its limit of {MAX_MQTT_DEVICES} MQTT devices.")
        effective_quality = "uncertain" if retained and quality == "good" else quality
        stored = self.store.add_mqtt_reading(
            device_id=device_id,
            topic=topic,
            values=values,
            observed_at=observed_at,
            quality=effective_quality,
            retained=bool(retained),
            units=units,
            normalized=normalized,
        )
        try:
            stored["rule_triggers"] = self.store.evaluate_rules(device_id, normalized["values"])
        except Exception as exc:
            # A broken optional rule must never discard otherwise-valid telemetry.
            stored["rule_triggers"] = []
            self.store.add_event("error", "rule.evaluation_failed", "Falló la evaluación de reglas; la telemetría fue conservada.", {"device_id": device_id, "error_type": type(exc).__name__})
        with self._lock:
            self._accepted += 1
            self._last_message_at = stored["received_at"]
        return stored

    def _on_connect(self, client: Any, userdata: Any, flags: Any, reason_code: Any, properties: Any) -> None:
        failed = bool(getattr(reason_code, "is_failure", False))
        if failed:
            with self._lock:
                self._connected = False
                self._last_error = f"El broker rechazó la conexión (código {getattr(reason_code, 'value', reason_code)})."
            self.store.add_event("error", "mqtt.connection_rejected", "El broker rechazó la conexión MQTT.", {})
            return
        with self._lock:
            self._connected = True
            self._subscribed = False
            self._last_error = None
        try:
            result = client.subscribe(self.config.topic_filter, qos=1)
            if isinstance(result, tuple) and result and result[0] != 0:
                raise RuntimeError(f"subscribe returned error code {result[0]}")
            self.store.add_event("info", "mqtt.connected", "NODO se conectó al broker MQTT y solicitó la suscripción.", {"broker": self.config.broker, "topic_filter": self.config.topic_filter})
        except Exception as exc:
            with self._lock:
                self._connected = False
                self._subscribed = False
                self._last_error = f"No se pudo suscribir al topic: {type(exc).__name__}."
            self.store.add_event("error", "mqtt.subscribe_failed", "Falló la suscripción MQTT.", {"error_type": type(exc).__name__})

    def _on_subscribe(self, client: Any, userdata: Any, mid: int, reason_codes: Any, properties: Any) -> None:
        codes = reason_codes if isinstance(reason_codes, (list, tuple)) else [reason_codes]
        failed = any(
            bool(getattr(code, "is_failure", False)) or (isinstance(code, int) and code >= 128)
            for code in codes
        )
        with self._lock:
            self._subscribed = not failed
            if failed:
                self._last_error = "El broker rechazó la suscripción al filtro de telemetría NODO. Revisá las ACLs."
            else:
                self._last_error = None
        if failed:
            self.store.add_event("error", "mqtt.subscription_rejected", "El broker rechazó la suscripción MQTT.", {"topic_filter": self.config.topic_filter})
        else:
            self.store.add_event("info", "mqtt.subscribed", "NODO quedó suscripto al filtro MQTT de telemetría.", {"topic_filter": self.config.topic_filter, "qos": 1})

    def _on_disconnect(self, client: Any, userdata: Any, disconnect_flags: Any, reason_code: Any, properties: Any) -> None:
        with self._lock:
            self._connected = False
            self._subscribed = False
            if getattr(reason_code, "is_failure", False):
                self._last_error = "La conexión MQTT se interrumpió inesperadamente."
        self.store.add_event("warning", "mqtt.disconnected", "NODO se desconectó del broker MQTT.", {})

    def _on_message(self, client: Any, userdata: Any, message: Any) -> None:
        try:
            self.ingest_message(message.topic, message.payload, bool(getattr(message, "retain", False)))
        except (ValueError, UnicodeError) as exc:
            with self._lock:
                self._rejected += 1
                rejected_total = self._rejected
            # Avoid turning a malformed-message flood into an unbounded audit-log flood.
            if rejected_total == 1 or rejected_total % 100 == 0:
                self.store.add_event("warning", "mqtt.message_rejected", "NODO rechazó mensajes MQTT inválidos.", {"rejected_total": rejected_total, "reason": str(exc)[:240], "topic": str(getattr(message, "topic", ""))[:256]})
        except Exception as exc:
            with self._lock:
                self._rejected += 1
                rejected_total = self._rejected
            if rejected_total == 1 or rejected_total % 100 == 0:
                self.store.add_event("error", "mqtt.ingest_failed", "Falló el guardado de mensajes MQTT.", {"rejected_total": rejected_total, "error_type": type(exc).__name__})
