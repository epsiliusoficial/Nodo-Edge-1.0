"""Owner-scoped MCP Streamable HTTP client for connecting external tool servers.

This is a real outbound client, distinct from ``remote_mcp.py`` (NODO's inbound
MCP server). External HTTPS targets are DNS-pinned to public IPs. Plain HTTP is
accepted only for literal loopback addresses to support local MCP processes.
Credentials are referenced by environment-variable name and are never stored.
Every remote tool invocation requires an explicit confirmation flag.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import ssl
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .operator_secrets import may_use_server_secret, public_server
from . import __version__
from .integration_hub import (
    _PinnedHTTPSConnection,
    _clean_json,
    _resolve_public_ip,
)
from .remote_mcp import MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS
from .sqlite_utils import connect_sqlite


class RemoteMCPClientError(ValueError):
    """Safe, user-facing remote MCP connection or protocol error."""


_SLUG = re.compile(r"^[a-z][a-z0-9-]{1,47}$")
_SECRET_ENV = re.compile(r"^NODO_INTEGRATION_SECRET_[A-Z0-9_]{1,80}$")
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SESSION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,256}$")
_MAX_BODY = 2 * 1024 * 1024
_MAX_TOOLS = 250
_MAX_TOOL_ARGS = 128 * 1024
_MAX_SCHEMA_DEPTH = 12
_MAX_SCHEMA_NODES = 512
_MAX_SCHEMA_PROPERTIES = 64
_MAX_SCHEMA_ITEMS = 100_000  # bounded in practice by the 128 KiB JSON-RPC argument body
_SCHEMA_ANNOTATIONS = {
    "$schema", "$id", "$comment", "title", "description", "default", "examples",
    "deprecated", "readOnly", "writeOnly", "format", "contentMediaType", "contentEncoding",
    "nullable",
}
_SCHEMA_ASSERTIONS = {
    "type", "properties", "required", "additionalProperties", "items", "minItems", "maxItems",
    "uniqueItems", "minLength", "maxLength", "pattern", "minimum", "maximum", "exclusiveMinimum",
    "exclusiveMaximum", "multipleOf", "minProperties", "maxProperties", "enum", "const",
    "anyOf", "oneOf", "allOf",
}
_SCHEMA_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def _schema_json_size(value: Any) -> int:
    return len(_json_bytes(value, 64 * 1024))


def _validate_safe_pattern(pattern: Any, path: str) -> None:
    """Accept the bounded regex subset used by NODO tool contracts.

    Capturing/non-capturing groups are limited to two levels, lookarounds and
    alternation are forbidden, and unbounded repetition is limited to single
    classes/escapes or delimiter-prefixed groups. This covers IDs, package names,
    version tags and hashes without allowing backreferences or nested ambiguous
    repetition from an untrusted MCP schema.
    """
    if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
        raise RemoteMCPClientError(f"pattern de {path} debe ser texto de 1 a 256 caracteres.")
    stack: list[dict[str, Any]] = []
    in_class = False
    escaped = False
    atom_available = False
    atom_kind = ""
    closed_group: dict[str, Any] | None = None
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if escaped:
            if char.isdigit() or char in {"k", "g", "A", "Z", "z", "b", "B"}:
                raise RemoteMCPClientError(f"pattern de {path} usa referencias o escapes de límite no admitidos.")
            escaped = False
            atom_available = True
            atom_kind = "escape"
            if stack and not stack[-1]["start_kind"]:
                stack[-1]["start_kind"] = "literal-dot" if char == "." else "literal-hyphen" if char == "-" else "other"
            index += 1
            continue
        if char == "\\":
            escaped = True
            index += 1
            continue
        if in_class:
            if char == "]":
                in_class = False
                atom_available = True
                atom_kind = "class"
            elif char == "[":
                raise RemoteMCPClientError(f"pattern de {path} contiene una clase anidada no admitida.")
            index += 1
            continue
        if char == "[":
            in_class = True
            atom_available = False
            atom_kind = ""
            if stack and not stack[-1]["start_kind"]:
                stack[-1]["start_kind"] = "class"
            index += 1
            continue
        if char == "(":
            # Permit plain captures and non-capturing groups only. Any other (?X)
            # construct (lookaround, named capture, atomic group, etc.) is refused.
            if pattern[index:index + 2] == "(?" and pattern[index:index + 3] != "(?:":
                raise RemoteMCPClientError(f"pattern de {path} no admite lookarounds ni grupos especiales.")
            if len(stack) >= 2:
                raise RemoteMCPClientError(f"pattern de {path} supera dos niveles de grupos.")
            stack.append({"start_kind": "", "has_unbounded": False})
            atom_available = False
            atom_kind = ""
            index += 3 if pattern[index:index + 3] == "(?:" else 1
            continue
        if char == ")":
            if not stack:
                raise RemoteMCPClientError(f"pattern de {path} tiene paréntesis sin abrir.")
            closed_group = stack.pop()
            atom_available = True
            atom_kind = "group"
            index += 1
            continue
        if char == "|":
            raise RemoteMCPClientError(f"pattern de {path} no admite alternancia.")
        if char in "*+?{":
            if not atom_available:
                raise RemoteMCPClientError(f"pattern de {path} contiene un cuantificador inválido.")
            if char in "*+":
                # No permit `.*`, `.+`, repeated literals or ambiguous groups.
                if atom_kind not in {"class", "escape", "group"}:
                    raise RemoteMCPClientError(f"pattern de {path} usa repetición no acotada sobre un átomo no permitido.")
                if atom_kind == "group" and closed_group:
                    if closed_group["has_unbounded"] and closed_group["start_kind"] not in {"literal-dot", "literal-hyphen"}:
                        raise RemoteMCPClientError(f"pattern de {path} repite un grupo con cuantificadores internos no seguros.")
                if stack:
                    stack[-1]["has_unbounded"] = True
                atom_available = False
                atom_kind = ""
                closed_group = None
                index += 1
                continue
            if char == "?":
                atom_available = False
                atom_kind = ""
                closed_group = None
                index += 1
                continue
            match = re.match(r"\{(\d+)(?:,(\d+))?\}", pattern[index:])
            if not match:
                raise RemoteMCPClientError(f"pattern de {path} solo admite cuantificadores numéricos acotados.")
            lower = int(match.group(1))
            upper = int(match.group(2) or lower)
            if lower > upper or upper > 4096:
                raise RemoteMCPClientError(f"pattern de {path} supera el límite de repetición segura.")
            atom_available = False
            atom_kind = ""
            closed_group = None
            index += len(match.group(0))
            continue
        if char == "}":
            raise RemoteMCPClientError(f"pattern de {path} contiene una llave de cierre no válida.")
        if char not in "^$":
            atom_available = True
            atom_kind = "wildcard" if char == "." else "literal"
            if stack and not stack[-1]["start_kind"]:
                stack[-1]["start_kind"] = "literal-dot" if char == "." else "literal-hyphen" if char == "-" else "other"
        index += 1
    if escaped or in_class or stack:
        raise RemoteMCPClientError(f"pattern de {path} tiene un escape, clase o grupo sin cerrar.")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise RemoteMCPClientError(f"pattern de {path} no es una expresión regular válida.") from exc


def _validate_schema_definition(schema: Any, *, root: bool = False, path: str = "$", depth: int = 0,
                                node_count: list[int] | None = None) -> None:
    """Validate a bounded, offline JSON Schema subset used for remote MCP contracts.

    References and executable/dynamic schema features are deliberately rejected: NODO
    never fetches a schema reference from a remote server during argument validation.
    """
    if node_count is None:
        node_count = [0]
    node_count[0] += 1
    if node_count[0] > _MAX_SCHEMA_NODES or depth > _MAX_SCHEMA_DEPTH:
        raise RemoteMCPClientError(f"El esquema MCP supera el límite de complejidad en {path}.")
    if isinstance(schema, bool):
        if root:
            raise RemoteMCPClientError("El inputSchema MCP raíz debe ser un objeto JSON Schema de tipo object.")
        return
    if not isinstance(schema, dict):
        raise RemoteMCPClientError(f"El esquema MCP en {path} debe ser un objeto JSON Schema.")
    if set(schema) - _SCHEMA_ASSERTIONS - _SCHEMA_ANNOTATIONS and any(
        not str(key).startswith("x-") for key in set(schema) - _SCHEMA_ASSERTIONS - _SCHEMA_ANNOTATIONS
    ):
        unsupported = sorted(str(key) for key in set(schema) - _SCHEMA_ASSERTIONS - _SCHEMA_ANNOTATIONS if not str(key).startswith("x-"))
        raise RemoteMCPClientError(f"El esquema MCP usa restricciones todavía no compatibles en {path}: {', '.join(unsupported[:6])}.")

    kind = schema.get("type")
    if kind is not None:
        kinds = [kind] if isinstance(kind, str) else kind
        if not isinstance(kinds, list) or not kinds or len(kinds) > len(_SCHEMA_TYPES) or any(
            not isinstance(item, str) or item not in _SCHEMA_TYPES for item in kinds
        ) or len(set(kinds)) != len(kinds):
            raise RemoteMCPClientError(f"El tipo JSON Schema en {path} no es compatible.")
    if root and kind != "object":
        raise RemoteMCPClientError("El inputSchema MCP raíz debe declarar type: object.")

    if "pattern" in schema:
        _validate_safe_pattern(schema["pattern"], path)
    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not 1 <= len(enum) <= 64:
            raise RemoteMCPClientError(f"El enum del esquema MCP en {path} debe tener de 1 a 64 valores.")
        _schema_json_size(enum)
    if "const" in schema:
        _schema_json_size(schema["const"])

    if "properties" in schema:
        props = schema["properties"]
        if not isinstance(props, dict) or len(props) > _MAX_SCHEMA_PROPERTIES or any(
            not isinstance(key, str) or not key or len(key) > 128 for key in props
        ):
            raise RemoteMCPClientError(f"Las propiedades JSON Schema en {path} son inválidas o superan el límite.")
        for key, child in props.items():
            _validate_schema_definition(child, path=f"{path}/properties/{key}", depth=depth + 1, node_count=node_count)

    if "required" in schema:
        required = schema["required"]
        props = schema.get("properties", {})
        if not isinstance(required, list) or len(required) > _MAX_SCHEMA_PROPERTIES or any(
            not isinstance(item, str) for item in required
        ) or len(set(required)) != len(required):
            raise RemoteMCPClientError(f"La lista required de {path} es inválida.")
    additional = schema.get("additionalProperties", True)
    if not isinstance(additional, bool):
        _validate_schema_definition(additional, path=f"{path}/additionalProperties", depth=depth + 1, node_count=node_count)
    if "items" in schema:
        _validate_schema_definition(schema["items"], path=f"{path}/items", depth=depth + 1, node_count=node_count)

    for keyword, minimum, maximum in (
        ("minLength", 0, 16 * 1024 * 1024), ("maxLength", 0, 16 * 1024 * 1024),
        ("minItems", 0, _MAX_SCHEMA_ITEMS), ("maxItems", 0, _MAX_SCHEMA_ITEMS),
        ("minProperties", 0, _MAX_SCHEMA_PROPERTIES), ("maxProperties", 0, _MAX_SCHEMA_PROPERTIES),
    ):
        if keyword in schema and (isinstance(schema[keyword], bool) or not isinstance(schema[keyword], int)
                                  or not minimum <= schema[keyword] <= maximum):
            raise RemoteMCPClientError(f"{keyword} de {path} está fuera de los límites admitidos.")
    dimension_defaults = {"maxLength": 16 * 1024 * 1024, "maxItems": _MAX_SCHEMA_ITEMS, "maxProperties": _MAX_SCHEMA_PROPERTIES}
    for low, high in (("minLength", "maxLength"), ("minItems", "maxItems"), ("minProperties", "maxProperties")):
        if schema.get(low, 0) > schema.get(high, dimension_defaults[high]):
            raise RemoteMCPClientError(f"{low} no puede superar {high} en {path}.")
    if "nullable" in schema and not isinstance(schema["nullable"], bool):
        raise RemoteMCPClientError(f"nullable de {path} debe ser booleano.")

    for keyword in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"):
        if keyword in schema:
            value = schema[keyword]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise RemoteMCPClientError(f"{keyword} de {path} debe ser un número finito.")
            if keyword == "multipleOf" and value <= 0:
                raise RemoteMCPClientError(f"multipleOf de {path} debe ser mayor que cero.")
    lower = schema.get("exclusiveMinimum", schema.get("minimum", float("-inf")))
    upper = schema.get("exclusiveMaximum", schema.get("maximum", float("inf")))
    if lower > upper:
        raise RemoteMCPClientError(f"Los límites numéricos de {path} se contradicen.")
    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        raise RemoteMCPClientError(f"uniqueItems de {path} debe ser booleano.")
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            choices = schema[key]
            if not isinstance(choices, list) or not 1 <= len(choices) <= 16:
                raise RemoteMCPClientError(f"{key} de {path} debe contener entre 1 y 16 esquemas.")
            for index, child in enumerate(choices):
                _validate_schema_definition(child, path=f"{path}/{key}/{index}", depth=depth + 1, node_count=node_count)


def _schema_type_matches(value: Any, schema: dict[str, Any]) -> bool:
    kind = schema.get("type")
    if kind is None:
        return True
    kinds = [kind] if isinstance(kind, str) else kind
    if schema.get("nullable") is True and "null" not in kinds:
        kinds = [*kinds, "null"]
    for expected in kinds:
        if expected == "object" and isinstance(value, dict):
            return True
        if expected == "array" and isinstance(value, list):
            return True
        if expected == "string" and isinstance(value, str):
            return True
        if expected == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if expected == "number" and isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            return True
        if expected == "boolean" and isinstance(value, bool):
            return True
        if expected == "null" and value is None:
            return True
    return False


def _validate_schema_value(value: Any, schema: Any, path: str, errors: list[str], depth: int = 0) -> None:
    if len(errors) >= 20:
        return
    if depth > _MAX_SCHEMA_DEPTH:
        errors.append(f"{path}: profundidad máxima excedida")
        return
    if isinstance(schema, bool):
        if not schema:
            errors.append(f"{path}: el esquema rechaza cualquier valor")
        return
    if not isinstance(schema, dict):
        errors.append(f"{path}: esquema interno inválido")
        return

    if not _schema_type_matches(value, schema):
        expected = schema.get("type", "el tipo declarado")
        errors.append(f"{path}: se esperaba {expected}")
        return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: el valor no coincide con const")
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: el valor no pertenece al enum permitido")
        return

    for keyword in ("allOf", "anyOf", "oneOf"):
        if keyword not in schema:
            continue
        outcomes: list[list[str]] = []
        for child in schema[keyword]:
            child_errors: list[str] = []
            _validate_schema_value(value, child, path, child_errors, depth + 1)
            outcomes.append(child_errors)
        matches = sum(not result for result in outcomes)
        valid = matches == len(outcomes) if keyword == "allOf" else matches >= 1 if keyword == "anyOf" else matches == 1
        if not valid:
            errors.append(f"{path}: no satisface la combinación {keyword}")
            return

    if isinstance(value, dict):
        props = schema.get("properties", {})
        required = schema.get("required", [])
        missing = [name for name in required if name not in value]
        if missing:
            errors.append(f"{path}: faltan campos obligatorios: {', '.join(missing[:6])}")
        if len(value) < schema.get("minProperties", 0) or len(value) > schema.get("maxProperties", _MAX_SCHEMA_PROPERTIES):
            errors.append(f"{path}: cantidad de propiedades fuera de los límites")
        additional = schema.get("additionalProperties", True)
        for key, child_value in value.items():
            child_path = f"{path}/{key}"
            if key in props:
                _validate_schema_value(child_value, props[key], child_path, errors, depth + 1)
            elif additional is False:
                errors.append(f"{child_path}: propiedad no permitida")
            elif isinstance(additional, dict) or isinstance(additional, bool) and not additional:
                _validate_schema_value(child_value, additional, child_path, errors, depth + 1)
            if len(errors) >= 20:
                return

    elif isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", _MAX_SCHEMA_ITEMS):
            errors.append(f"{path}: cantidad de elementos fuera de los límites")
        if schema.get("uniqueItems"):
            encoded = [_canonical_json(item) for item in value]
            if len(set(encoded)) != len(encoded):
                errors.append(f"{path}: se requieren elementos únicos")
        if "items" in schema:
            for index, child_value in enumerate(value[:_MAX_SCHEMA_ITEMS]):
                _validate_schema_value(child_value, schema["items"], f"{path}/{index}", errors, depth + 1)
                if len(errors) >= 20:
                    return

    elif isinstance(value, str):
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 16 * 1024 * 1024):
            errors.append(f"{path}: longitud de texto fuera de los límites")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: el texto no coincide con el patrón requerido")

    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: valor menor que minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: valor mayor que maximum")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: debe ser mayor que exclusiveMinimum")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: debe ser menor que exclusiveMaximum")
        if "multipleOf" in schema:
            quotient = value / schema["multipleOf"]
            if not math.isclose(quotient, round(quotient), rel_tol=1e-9, abs_tol=1e-9):
                errors.append(f"{path}: valor no es múltiplo de {schema['multipleOf']}")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _validate_mcp_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    _validate_schema_value(arguments, schema, "$", errors)
    return errors


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _json_bytes(value: Any, maximum: int = _MAX_TOOL_ARGS) -> bytes:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RemoteMCPClientError("Los argumentos deben ser JSON válido y finito.") from exc
    if len(encoded) > maximum:
        raise RemoteMCPClientError(f"La solicitud excede el límite de {maximum} bytes.")
    return encoded


def _endpoint(url: str) -> tuple[str, str, int, str, str]:
    if not isinstance(url, str) or len(url) > 1200:
        raise RemoteMCPClientError("La dirección MCP es demasiado larga o inválida.")
    parts = urlsplit(url.strip())
    try:
        hostname = (parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        port = parts.port
    except (ValueError, UnicodeError) as exc:
        raise RemoteMCPClientError("La dirección MCP tiene un host o puerto inválido.") from exc
    scheme = parts.scheme.lower()
    if not hostname or parts.username or parts.password or parts.fragment:
        raise RemoteMCPClientError("La dirección MCP no puede incluir credenciales ni fragmentos.")
    path = parts.path or "/mcp"
    if not path.startswith("/") or "\\" in path or any(ord(char) < 32 for char in path):
        raise RemoteMCPClientError("La ruta MCP no es válida.")
    if ".." in path.split("/"):
        raise RemoteMCPClientError("La ruta MCP contiene un segmento no permitido.")
    query = parts.query
    if len(query) > 512 or re.search(r"(?i)(token|secret|password|api[_-]?key)=", query):
        raise RemoteMCPClientError("No incluyas credenciales ni parámetros sensibles en la URL MCP.")

    # Local MCP processes may use HTTP, but only on explicit loopback addresses.
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    loopback_name = hostname == "localhost"
    is_loopback = bool(address and address.is_loopback) or loopback_name
    if is_loopback and public_server():
        raise RemoteMCPClientError("En un servidor público no se permiten servidores MCP en localhost.")
    if scheme == "http":
        if not is_loopback:
            raise RemoteMCPClientError("HTTP sin TLS solo está permitido para servidores MCP locales (localhost/127.0.0.1/::1). Usá HTTPS para servicios remotos.")
        if port is None or not 1 <= port <= 65535:
            raise RemoteMCPClientError("Para un MCP local indicá el puerto, por ejemplo http://127.0.0.1:3000/mcp.")
        return scheme, hostname, port, path, query
    if scheme != "https":
        raise RemoteMCPClientError("Los servidores MCP remotos requieren HTTPS.")
    if is_loopback or port not in (None, 443):
        raise RemoteMCPClientError("Los servidores MCP HTTPS deben usar un hostname público y el puerto estándar 443.")
    if address is not None:
        raise RemoteMCPClientError("Usá un hostname DNS público, no una IP literal, para una conexión HTTPS remota.")
    if hostname.endswith((".local", ".internal", ".localhost")) or hostname in {"metadata.google.internal", "localhost.localdomain"}:
        raise RemoteMCPClientError("Ese hostname local o de metadatos no está permitido para MCP remoto.")
    return scheme, hostname, 443, path, query


class RemoteMCPClientService:
    def __init__(self, database: Path | str, *, timeout_seconds: int = 15) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.timeout_seconds = max(3, min(int(timeout_seconds), 30))
        self._initialize()

    def _connect(self):
        conn = connect_sqlite(self.database, timeout=8, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=8000")
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS remote_mcp_servers (
                    server_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    name TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    auth_mode TEXT NOT NULL,
                    auth_env_key TEXT,
                    auth_header TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    session_id TEXT,
                    protocol_version TEXT,
                    server_info_json TEXT NOT NULL DEFAULT '{}',
                    tools_json TEXT NOT NULL DEFAULT '[]',
                    connected_at TEXT,
                    last_error_code TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(owner, slug)
                );
                CREATE INDEX IF NOT EXISTS idx_remote_mcp_owner
                    ON remote_mcp_servers(owner, updated_at DESC);
            """)

    def _owner_row(self, owner: str, server_id: str) -> sqlite3.Row:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM remote_mcp_servers WHERE owner=? AND server_id=?",
                (owner, server_id),
            ).fetchone()
        if row is None:
            raise RemoteMCPClientError("No se encontró ese servidor MCP para esta credencial.")
        return row

    @staticmethod
    def _public_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "server_id": row["server_id"], "slug": row["slug"], "name": row["name"],
            "endpoint_url": row["endpoint_url"], "auth_mode": row["auth_mode"],
            "auth_env_key": row["auth_env_key"], "enabled": bool(row["enabled"]),
            "protocol_version": row["protocol_version"],
            "server_info": json.loads(row["server_info_json"] or "{}"),
            "tools": json.loads(row["tools_json"] or "[]"),
            "tool_count": len(json.loads(row["tools_json"] or "[]")),
            "connected_at": row["connected_at"], "last_error_code": row["last_error_code"],
            "updated_at": row["updated_at"],
        }

    def register(self, owner: str, *, slug: str, name: str, endpoint_url: str,
                 auth_mode: str = "none", auth_env_key: str | None = None,
                 auth_header: str | None = None) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner or len(owner) > 160:
            raise RemoteMCPClientError("Credencial propietaria inválida.")
        if auth_env_key and not may_use_server_secret(owner):
            raise RemoteMCPClientError("Las cuentas no pueden usar secretos del servidor.")
        slug = slug.strip() if isinstance(slug, str) else ""
        if not _SLUG.fullmatch(slug):
            raise RemoteMCPClientError("El identificador debe contener entre 2 y 48 letras minúsculas, números o guiones.")
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 100:
            raise RemoteMCPClientError("El nombre debe contener entre 2 y 100 caracteres.")
        _endpoint(endpoint_url)
        if auth_mode not in {"none", "bearer", "api_key"}:
            raise RemoteMCPClientError("La autenticación MCP debe ser none, bearer o api_key.")
        if auth_mode == "none":
            if auth_env_key or auth_header:
                raise RemoteMCPClientError("Una conexión sin autenticación no puede declarar un secreto.")
        else:
            if not isinstance(auth_env_key, str) or not _SECRET_ENV.fullmatch(auth_env_key):
                raise RemoteMCPClientError("Guardá la credencial en una variable privada NODO_INTEGRATION_SECRET_... y escribí aquí solo su nombre.")
            if auth_mode == "api_key":
                if not isinstance(auth_header, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", auth_header) or auth_header.lower() in {"host", "authorization", "cookie", "content-length", "connection"}:
                    raise RemoteMCPClientError("El header para API Key no es válido o está reservado.")
            elif auth_header:
                raise RemoteMCPClientError("Bearer no acepta un header personalizado.")
        now = _utc()
        server_id = "mcp_" + secrets.token_hex(8)
        with self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO remote_mcp_servers(server_id,owner,slug,name,endpoint_url,auth_mode,auth_env_key,auth_header,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (server_id, owner, slug, name.strip(), endpoint_url.strip(), auth_mode, auth_env_key, auth_header, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise RemoteMCPClientError("Ya existe una conexión MCP con ese identificador en esta credencial.") from exc
        return self.get(owner, server_id)

    def get(self, owner: str, server_id: str) -> dict[str, Any]:
        return self._public_row(self._owner_row(owner, server_id))

    def list(self, owner: str, limit: int = 100) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM remote_mcp_servers WHERE owner=? ORDER BY updated_at DESC LIMIT ?",
                (owner, max(1, min(int(limit), 100))),
            ).fetchall()
        return {"servers": [self._public_row(row) for row in rows], "total": len(rows)}

    def remove(self, owner: str, server_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM remote_mcp_servers WHERE owner=? AND server_id=?", (owner, server_id))
        if cursor.rowcount != 1:
            raise RemoteMCPClientError("No se encontró ese servidor MCP para esta credencial.")
        return {"removed": True, "server_id": server_id}

    @staticmethod
    def _secret(row: sqlite3.Row) -> str | None:
        env_key = row["auth_env_key"]
        if not env_key:
            return None
        if not may_use_server_secret(row["owner"]):
            raise RemoteMCPClientError("Las cuentas no pueden usar secretos del servidor.")
        secret = os.environ.get(env_key, "")
        if not secret:
            raise RemoteMCPClientError(f"Falta la variable privada {env_key}. Configurala en server.env y reiniciá NODO. No pegues el secreto en el navegador.")
        if len(secret) > 8192:
            raise RemoteMCPClientError("La credencial configurada supera el límite permitido.")
        return secret

    def _request(self, row: sqlite3.Row, message: dict[str, Any], *, session_id: str | None = None,
                 protocol_version: str | None = None, notification: bool = False) -> tuple[dict[str, Any] | None, str | None, str | None, int]:
        scheme, hostname, port, path, query = _endpoint(row["endpoint_url"])
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "User-Agent": f"NODO-Edge-MCP-Client/{__version__}",
            "Connection": "close",
        }
        secret = self._secret(row)
        if row["auth_mode"] == "bearer" and secret:
            headers["Authorization"] = f"Bearer {secret}"
        elif row["auth_mode"] == "api_key" and secret:
            headers[row["auth_header"]] = secret
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        if protocol_version:
            headers["MCP-Protocol-Version"] = protocol_version
        body = _json_bytes(message, _MAX_TOOL_ARGS)
        route = path + (f"?{query}" if query else "")
        if scheme == "https":
            ip = _resolve_public_ip(hostname, port)
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(hostname, ip, port, float(self.timeout_seconds))
        else:
            # _endpoint only admits the literal loopback scope for HTTP.
            target = "127.0.0.1" if hostname == "localhost" else hostname
            connection = http.client.HTTPConnection(target, port=port, timeout=float(self.timeout_seconds))
        try:
            connection.request("POST", route, body=body, headers=headers)
            response = connection.getresponse()
            status = int(response.status)
            length = response.getheader("Content-Length")
            if length and length.isdigit() and int(length) > _MAX_BODY:
                raise RemoteMCPClientError("La respuesta MCP supera el límite de 2 MiB.")
            raw = response.read(_MAX_BODY + 1)
            if len(raw) > _MAX_BODY:
                raise RemoteMCPClientError("La respuesta MCP supera el límite de 2 MiB.")
            returned_session = response.getheader("Mcp-Session-Id") or session_id
            returned_protocol = response.getheader("MCP-Protocol-Version") or protocol_version
            if returned_session and not _SESSION_ID.fullmatch(returned_session):
                raise RemoteMCPClientError("El servidor MCP devolvió un identificador de sesión inválido.")
            if notification and status in {200, 202, 204}:
                return None, returned_session, returned_protocol, status
            if status not in {200}:
                # Never echo upstream response bodies: they may contain secrets or internal data.
                raise RemoteMCPClientError(f"El servidor MCP respondió HTTP {status}. Revisá URL, autenticación y versión del protocolo.")
            content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            decoded = raw.decode("utf-8", errors="replace")
            payload: dict[str, Any] | None = None
            if "json" in content_type:
                parsed = json.loads(decoded) if decoded else None
                payload = parsed if isinstance(parsed, dict) else None
            elif content_type == "text/event-stream":
                for line in decoded.splitlines():
                    if line.startswith("data:"):
                        data = line[5:].strip()
                        if not data or data == "[DONE]":
                            continue
                        parsed = json.loads(data)
                        if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                            payload = parsed
            else:
                raise RemoteMCPClientError(f"El servidor MCP devolvió un tipo de contenido no compatible: {content_type or 'desconocido'}.")
            if not isinstance(payload, dict):
                raise RemoteMCPClientError("El servidor MCP no devolvió una respuesta JSON-RPC válida.")
            if payload.get("jsonrpc") != "2.0" or ("result" not in payload and "error" not in payload):
                raise RemoteMCPClientError("La respuesta del servidor MCP no cumple JSON-RPC 2.0.")
            expected_id = message.get("id")
            if expected_id is not None and payload.get("id") != expected_id:
                raise RemoteMCPClientError("La respuesta JSON-RPC no coincide con el identificador de solicitud enviado.")
            if payload.get("error"):
                error = payload["error"] if isinstance(payload["error"], dict) else {}
                message_text = str(error.get("message") or "Error JSON-RPC remoto")[:240]
                raise RemoteMCPClientError(f"El servidor MCP informó: {message_text}")
            return payload, returned_session, returned_protocol, status
        except (OSError, http.client.HTTPException, ssl.SSLError, json.JSONDecodeError) as exc:
            if isinstance(exc, RemoteMCPClientError):
                raise
            raise RemoteMCPClientError(f"Falló el transporte MCP ({type(exc).__name__}). No se reintentó automáticamente.") from exc
        finally:
            connection.close()

    def _initialize_and_list(self, row: sqlite3.Row) -> tuple[dict[str, Any], str | None, str, list[dict[str, Any]], dict[str, Any]]:
        initialize = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "nodo-edge", "version": __version__},
            },
        }
        response, session_id, response_version, _ = self._request(row, initialize)
        result = response.get("result", {}) if response else {}
        protocol = result.get("protocolVersion") if isinstance(result, dict) else None
        if not isinstance(protocol, str) or protocol not in SUPPORTED_PROTOCOL_VERSIONS:
            raise RemoteMCPClientError("El servidor MCP negoció una versión de protocolo que NODO no reconoce.")
        # Session-capable servers receive the negotiated version on all later requests.
        notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        _, session_id, response_version, _ = self._request(row, notification, session_id=session_id,
                                                           protocol_version=protocol, notification=True)
        normalized_tools: list[dict[str, Any]] = []
        seen: set[str] = set()
        seen_cursors: set[str] = set()
        cursor: str | None = None
        for page_number in range(20):
            params = {"cursor": cursor} if cursor else {}
            listing = {"jsonrpc": "2.0", "id": 2 + page_number, "method": "tools/list", "params": params}
            listed, session_id, response_version, _ = self._request(
                row, listing, session_id=session_id, protocol_version=protocol
            )
            tools_result = listed.get("result", {}) if listed else {}
            if not isinstance(tools_result, dict):
                raise RemoteMCPClientError("tools/list devolvió un resultado MCP inválido.")
            tools = tools_result.get("tools", [])
            if not isinstance(tools, list):
                raise RemoteMCPClientError("El catálogo MCP no contiene una lista de herramientas válida.")
            for item in tools:
                if not isinstance(item, dict):
                    raise RemoteMCPClientError("El catálogo MCP contiene una herramienta inválida.")
                tool_name = item.get("name")
                if not isinstance(tool_name, str) or not _TOOL_NAME.fullmatch(tool_name) or tool_name in seen:
                    raise RemoteMCPClientError("El catálogo MCP contiene nombres inválidos o duplicados.")
                schema = item.get("inputSchema", {"type": "object", "properties": {}})
                if not isinstance(schema, dict) or _schema_json_size(schema) > 64 * 1024:
                    raise RemoteMCPClientError(f"El esquema de entrada de {tool_name} es inválido o demasiado grande.")
                _validate_schema_definition(schema, root=True)
                seen.add(tool_name)
                normalized_tools.append({
                    "name": tool_name,
                    "description": str(item.get("description") or "")[:1000],
                    "inputSchema": _clean_json(schema),
                    "annotations": _clean_json(item.get("annotations") or {}),
                })
                if len(normalized_tools) > _MAX_TOOLS:
                    raise RemoteMCPClientError(f"El servidor MCP debe publicar como máximo {_MAX_TOOLS} herramientas.")
            next_cursor = tools_result.get("nextCursor")
            if next_cursor is None or next_cursor == "":
                cursor = None
                break
            if not isinstance(next_cursor, str) or len(next_cursor) > 2048 or next_cursor in seen_cursors:
                raise RemoteMCPClientError("El servidor MCP devolvió un cursor de paginación inválido o repetido.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            if cursor is not None:
                raise RemoteMCPClientError("El catálogo MCP excede el límite de 20 páginas; no se guardó un catálogo parcial.")
        if cursor is not None:
            raise RemoteMCPClientError("El catálogo MCP quedó incompleto; no se guardó un catálogo parcial.")
        server_info = result.get("serverInfo", {}) if isinstance(result, dict) else {}
        if not isinstance(server_info, dict):
            server_info = {}
        public_info = {"name": str(server_info.get("name") or "MCP Server")[:100],
                       "version": str(server_info.get("version") or "")[:80]}
        return public_info, session_id, protocol, normalized_tools, response_version or protocol

    def test_connection(self, owner: str, server_id: str) -> dict[str, Any]:
        row = self._owner_row(owner, server_id)
        try:
            info, session, protocol, tools, _ = self._initialize_and_list(row)
            now = _utc()
            with self._connect() as conn:
                conn.execute("UPDATE remote_mcp_servers SET session_id=?,protocol_version=?,server_info_json=?,tools_json=?,connected_at=?,last_error_code=NULL,updated_at=? WHERE owner=? AND server_id=?",
                             (session, protocol, json.dumps(info, ensure_ascii=False), json.dumps(tools, ensure_ascii=False), now, now, owner, server_id))
            return {"connected": True, "real_connection": True, "transport": "MCP Streamable HTTP", "protocol_version": protocol,
                    "server": info, "tool_count": len(tools), "tools": [{"name": t["name"], "description": t["description"]} for t in tools],
                    "connected_at": now, "note": "Conexión HTTP real y negociación MCP completadas. Ninguna herramienta remota fue ejecutada."}
        except RemoteMCPClientError as exc:
            with self._connect() as conn:
                conn.execute("UPDATE remote_mcp_servers SET last_error_code=?,updated_at=? WHERE owner=? AND server_id=?",
                             (type(exc).__name__, _utc(), owner, server_id))
            raise

    def call_tool(self, owner: str, server_id: str, tool_name: str, arguments: dict[str, Any], *, confirm_execution: bool) -> dict[str, Any]:
        if confirm_execution is not True:
            raise RemoteMCPClientError("Cada llamada a una herramienta MCP remota requiere confirmación explícita.")
        row = self._owner_row(owner, server_id)
        if not row["enabled"]:
            raise RemoteMCPClientError("La conexión MCP está pausada.")
        if not isinstance(tool_name, str) or not _TOOL_NAME.fullmatch(tool_name):
            raise RemoteMCPClientError("Nombre de herramienta MCP inválido.")
        tools = json.loads(row["tools_json"] or "[]")
        if not any(item.get("name") == tool_name for item in tools if isinstance(item, dict)):
            raise RemoteMCPClientError("Esa herramienta no está en el último catálogo descubierto. Probá la conexión nuevamente.")
        if not isinstance(arguments, dict):
            raise RemoteMCPClientError("Los argumentos de la herramienta deben ser un objeto JSON.")
        try:
            _json_bytes(arguments, _MAX_TOOL_ARGS)
        except RemoteMCPClientError as exc:
            raise RemoteMCPClientError(f"Argumentos MCP inválidos: {exc}") from exc
        matching_tool = next((item for item in tools if isinstance(item, dict) and item.get("name") == tool_name), None)
        schema = matching_tool.get("inputSchema", {"type": "object", "properties": {}}) if matching_tool else {"type": "object", "properties": {}}
        try:
            _validate_schema_definition(schema, root=True)
            validation_errors = _validate_mcp_arguments(schema, arguments)
        except RemoteMCPClientError as exc:
            raise RemoteMCPClientError(f"Contrato MCP inválido: {exc}") from exc
        if validation_errors:
            details = "; ".join(validation_errors[:8])
            raise RemoteMCPClientError(f"Argumentos MCP inválidos: {details}")
        schema_hash = hashlib.sha256(_canonical_json(schema).encode("utf-8")).hexdigest()
        message = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": tool_name, "arguments": arguments}}
        session = row["session_id"] or None
        protocol = row["protocol_version"] or MCP_PROTOCOL_VERSION
        payload, new_session, _, _ = self._request(row, message, session_id=session, protocol_version=protocol)
        result = payload.get("result", {}) if payload else {}
        if not isinstance(result, dict):
            raise RemoteMCPClientError("La herramienta remota devolvió un resultado MCP inválido.")
        with self._connect() as conn:
            conn.execute("UPDATE remote_mcp_servers SET session_id=?,updated_at=? WHERE owner=? AND server_id=?",
                         (new_session, _utc(), owner, server_id))
        # Do not persist arguments or results. The calling AI receives a bounded, sanitized response.
        bounded = _clean_json(result)
        return {"executed": True, "real_remote_execution": True, "server_id": server_id,
                "tool_name": tool_name, "isError": bool(result.get("isError", False)), "result": bounded,
                "input_validation": {"valid": True, "mode": "bounded-json-schema", "schema_sha256": schema_hash},
                "note": "La llamada se envió al servidor MCP remoto autenticado después de validar sus argumentos contra el contrato descubierto; NODO no guardó argumentos ni resultado."}
