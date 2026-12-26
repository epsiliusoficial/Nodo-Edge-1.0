"""Owner-scoped OAuth 2.0 Authorization Code + PKCE vault for Integration Hub.

Tokens, client secrets and PKCE verifiers are encrypted at rest with AES-256-GCM.
The local key is created with private file permissions next to the private database.
Only exact, owner-bound callback URIs are accepted; access tokens are never returned
from management/status APIs or written to execution history.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import ssl
import time
import base64
import http.client
import ipaddress
import socket
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlencode, urlsplit, urlunsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import net_policy
from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class OAuthVaultError(ValueError):
    """OAuth error carrying a safe machine-readable failure classification."""
    def __init__(self, message: str, *, provider_error: str | None = None, retryable: bool = False):
        super().__init__(message)
        self.provider_error = provider_error
        self.retryable = retryable


_CONNECTOR_RE = re.compile(r"^int_[a-f0-9]{16}$")
_SCOPE_RE = re.compile(r"^[A-Za-z0-9:._/-]{1,80}$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{1,240}$")

# Verified, deliberately narrow OAuth presets. These are configuration starters,
# not first-party NODO applications: each owner must register their own app and
# review the scopes/callback with the provider before authorizing.
_OAUTH_PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "google-calendar-readonly": {
        "provider_key": "google-calendar-readonly", "name": "Google Calendar · solo lectura",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth", "authorize_host": "accounts.google.com",
        "token_url": "https://oauth2.googleapis.com/token", "token_host": "oauth2.googleapis.com",
        "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
        "required_scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
        "required_access_scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
        "client_auth_method": "client_secret_post", "response_mode": "query",
        "scope_parameter": "scope", "scope_separator": " ",
        "authorization_params": {"access_type": "offline", "include_granted_scopes": "true"},
        "note": "Creá un cliente OAuth de tipo aplicación web y registrá el callback exacto de NODO. access_type=offline solicita acceso renovable cuando el proveedor lo concede.",
        "documentation_url": "https://developers.google.com/identity/protocols/oauth2/web-server",
    },
    "google-drive-metadata-readonly": {
        "provider_key": "google-drive-metadata-readonly", "name": "Google Drive · metadatos de solo lectura",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth", "authorize_host": "accounts.google.com",
        "token_url": "https://oauth2.googleapis.com/token", "token_host": "oauth2.googleapis.com",
        "scopes": ["https://www.googleapis.com/auth/drive.metadata.readonly"],
        "required_scopes": ["https://www.googleapis.com/auth/drive.metadata.readonly"],
        "required_access_scopes": ["https://www.googleapis.com/auth/drive.metadata.readonly"],
        "client_auth_method": "client_secret_post", "response_mode": "query",
        "scope_parameter": "scope", "scope_separator": " ",
        "authorization_params": {"access_type": "offline", "include_granted_scopes": "true"},
        "note": "El scope solo permite leer metadatos de Drive; no permite modificar ni descargar el contenido de archivos.",
        "documentation_url": "https://developers.google.com/identity/protocols/oauth2/web-server",
    },
    "microsoft-graph-calendar-readonly": {
        "provider_key": "microsoft-graph-calendar-readonly", "name": "Microsoft Graph Calendar · solo lectura",
        "authorize_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "authorize_host": "login.microsoftonline.com",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token", "token_host": "login.microsoftonline.com",
        "scopes": ["offline_access", "User.Read", "Calendars.Read"],
        "required_scopes": ["offline_access", "Calendars.Read"],
        # offline_access is a refresh-token request permission and is not always
        # echoed in the provider's resource access-token scope field.
        "required_access_scopes": ["Calendars.Read"],
        "client_auth_method": "client_secret_post", "response_mode": "query",
        "scope_parameter": "scope", "scope_separator": " ", "authorization_params": {},
        "note": "Aplicación registrada en Microsoft Entra ID. Calendars.Read no concede escritura; el consentimiento puede depender de la política del tenant.",
        "documentation_url": "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow",
    },
    "slack-user-profile-readonly": {
        "provider_key": "slack-user-profile-readonly", "name": "Slack · perfil de usuario (solo lectura)",
        "authorize_url": "https://slack.com/oauth/v2/authorize", "authorize_host": "slack.com",
        "token_url": "https://slack.com/api/oauth.v2.access", "token_host": "slack.com",
        "scopes": ["users:read"], "required_scopes": ["users:read"],
        "required_access_scopes": ["users:read"],
        "client_auth_method": "none", "response_mode": "query",
        "scope_parameter": "user_scope", "scope_separator": ",", "authorization_params": {"scope": ""},
        "note": "OAuth v2 con user_scope=users:read y PKCE S256. El token de usuario llega en authed_user; NODO lo normaliza internamente para Authorization: Bearer. Activá PKCE (no se puede desactivar después) y token rotation si necesitás refresh tokens. No agregues scopes de bot.",
        "documentation_url": "https://docs.slack.dev/authentication/using-pkce/",
    },
}


def list_oauth_provider_presets() -> list[dict[str, Any]]:
    """Return public starter metadata; never returns client credentials or tokens."""
    return [{key: value for key, value in preset.items()
             if key not in {"required_scopes", "required_access_scopes"}}
            for _key, preset in sorted(_OAUTH_PROVIDER_PRESETS.items())]


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _endpoint(url: str, confirmed_host: str, label: str) -> tuple[str, str, str]:
    if not isinstance(url, str) or len(url) > 1000:
        raise OAuthVaultError(f"{label} must be a bounded HTTPS URL.")
    parts = urlsplit(url.strip())
    try:
        port = parts.port
        host = (parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError) as exc:
        raise OAuthVaultError(f"{label} has an invalid host or port.") from exc
    if parts.scheme.lower() != "https" or not host or parts.username or parts.password or parts.query or parts.fragment:
        raise OAuthVaultError(f"{label} must use HTTPS and must not contain credentials, query or fragment.")
    if port not in (None, 443) or host in {"localhost", "metadata.google.internal"} or host.endswith((".local", ".internal", ".localhost")):
        raise OAuthVaultError(f"{label} host or port is not allowed.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise OAuthVaultError(f"{label} must use a public DNS hostname, not an IP literal.")
    try:
        confirmed = confirmed_host.strip().encode("idna").decode("ascii").lower().rstrip(".")
    except (AttributeError, UnicodeError) as exc:
        raise OAuthVaultError(f"{label} confirmed host is invalid.") from exc
    if confirmed != host:
        raise OAuthVaultError(f"{label} confirmed host must exactly match the URL hostname.")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", item) for item in labels):
        raise OAuthVaultError(f"{label} hostname is invalid.")
    path = parts.path or "/"
    if ".." in path.split("/") or "\\" in path or any(ord(c) < 32 for c in path):
        raise OAuthVaultError(f"{label} path contains an unsafe segment.")
    return host, path.rstrip("/") or "", f"https://{host}{path}"


def _redirect_uri(value: str, connector_id: str) -> str:
    if not isinstance(value, str) or len(value) > 1000:
        raise OAuthVaultError("redirect_uri is required and must be bounded.")
    parts = urlsplit(value.strip())
    try:
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError as exc:
        raise OAuthVaultError("redirect_uri has an invalid host or port.") from exc
    local_http = parts.scheme.lower() == "http" and host in {"127.0.0.1", "localhost", "::1"}
    if (parts.scheme.lower() != "https" and not local_http) or not host or parts.username or parts.password or parts.query or parts.fragment:
        raise OAuthVaultError("redirect_uri must be HTTPS (HTTP is permitted only for loopback development).")
    if port is not None and not (1 <= port <= 65535):
        raise OAuthVaultError("redirect_uri port is invalid.")
    expected_path = f"/api/integrations/{connector_id}/oauth/callback"
    if parts.path != expected_path:
        raise OAuthVaultError("redirect_uri must exactly target this connector's OAuth callback endpoint.")
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path, "", ""))


def _resolve_public_ip(hostname: str) -> str:
    try:
        results = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OAuthVaultError("OAuth token host could not be resolved.") from exc
    addresses = sorted({entry[4][0] for entry in results})
    if not addresses or len(addresses) > 16:
        raise OAuthVaultError("OAuth token host returned an invalid number of addresses.")
    parsed = [ipaddress.ip_address(address) for address in addresses]
    if any(not net_policy.is_public_address(item) for item in parsed):
        raise OAuthVaultError("OAuth token host resolves to a non-public address; request blocked.")
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, port=443, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _send_token_form(hostname: str, base_path: str, path: str, fields: dict[str, str],
                     headers: dict[str, str], timeout: int = 15) -> dict[str, Any]:
    ip = _resolve_public_ip(hostname)
    route = (base_path.rstrip("/") + path) or "/"
    if not route.startswith("/") or "?" in route or "#" in route or "\\" in route or ".." in route.split("/"):
        raise OAuthVaultError("OAuth token endpoint path is invalid.")
    body = urlencode(fields).encode("utf-8")
    if len(body) > 32 * 1024:
        raise OAuthVaultError("OAuth token request exceeds its size limit.")
    request_headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded",
                       "User-Agent": "NODO-IntegrationHub-OAuth/1.0"}
    request_headers.update(headers)
    connection = _PinnedHTTPSConnection(hostname, ip, float(timeout))
    try:
        connection.request("POST", route, body=body, headers=request_headers)
        response = connection.getresponse()
        raw = response.read(64 * 1024 + 1)
        if len(raw) > 64 * 1024:
            raise OAuthVaultError("OAuth token response exceeds 64 KiB.")
        if 300 <= response.status < 400:
            raise OAuthVaultError("OAuth token endpoint redirects are blocked.")
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise OAuthVaultError("OAuth token endpoint returned invalid JSON.") from exc
        if not isinstance(parsed, dict):
            raise OAuthVaultError("OAuth token endpoint returned an invalid response.")
        return {"status_code": response.status, "ok": 200 <= response.status < 300, "data": parsed}
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise OAuthVaultError(f"OAuth token transport failed ({type(exc).__name__}).") from exc
    finally:
        connection.close()


class OAuth2VaultService:
    def __init__(self, database: Path | str, key_file: Path | str, *, transport: Any = None) -> None:
        self.database = Path(database)
        self.key_file = Path(key_file)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        secure_private_directory(self.database.parent)
        self._key = self._load_key()
        self._aes = AESGCM(self._key)
        self.transport = transport or _send_token_form
        self._refresh_lock = threading.RLock()
        self._initialize()

    def _load_key(self) -> bytes:
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if self.key_file.is_symlink():
            raise RuntimeError("OAuth vault key cannot be a symbolic link.")
        try:
            descriptor = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raw = self.key_file.read_bytes()
        else:
            raw = secrets.token_bytes(32)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        if len(raw) != 32:
            raise RuntimeError("OAuth vault key must contain exactly 32 bytes.")
        secure_private_file(self.key_file)
        return raw

    @contextmanager
    def _connect(self):
        conn = connect_sqlite(self.database, timeout=8, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=8000")
        try:
            yield conn
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS integration_oauth_clients(
                    connector_id TEXT PRIMARY KEY, owner TEXT NOT NULL, client_id TEXT NOT NULL,
                    client_secret_cipher BLOB, authorize_host TEXT NOT NULL, authorize_path TEXT NOT NULL,
                    token_host TEXT NOT NULL, token_path TEXT NOT NULL, redirect_uri TEXT NOT NULL,
                    scopes_json TEXT NOT NULL, auth_method TEXT NOT NULL, response_mode TEXT NOT NULL DEFAULT 'query',
                    provider_key TEXT, scope_parameter TEXT NOT NULL DEFAULT 'scope',
                    scope_separator TEXT NOT NULL DEFAULT ' ', authorization_params_json TEXT NOT NULL DEFAULT '{}',
                    config_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_clients_owner ON integration_oauth_clients(owner,updated_at DESC);
                CREATE TABLE IF NOT EXISTS integration_oauth_states(
                    state_hash TEXT PRIMARY KEY, owner TEXT NOT NULL, connector_id TEXT NOT NULL,
                    verifier_cipher BLOB NOT NULL, config_hash TEXT NOT NULL, status TEXT NOT NULL,
                    expires_at REAL NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    FOREIGN KEY(connector_id) REFERENCES integration_connectors(connector_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_states_expiry ON integration_oauth_states(status,expires_at);
                CREATE TABLE IF NOT EXISTS integration_oauth_tokens(
                    connector_id TEXT PRIMARY KEY, owner TEXT NOT NULL, token_cipher BLOB NOT NULL,
                    expires_at REAL, scopes_json TEXT NOT NULL, status TEXT NOT NULL,
                    refresh_lease_until REAL, updated_at TEXT NOT NULL,
                    FOREIGN KEY(connector_id) REFERENCES integration_connectors(connector_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_tokens_owner ON integration_oauth_tokens(owner,status,updated_at DESC);
            """)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(integration_oauth_clients)").fetchall()}
            if "response_mode" not in columns:
                conn.execute("ALTER TABLE integration_oauth_clients ADD COLUMN response_mode TEXT NOT NULL DEFAULT 'query'")
            for column, ddl in (
                ("provider_key", "TEXT"),
                ("scope_parameter", "TEXT NOT NULL DEFAULT 'scope'"),
                ("scope_separator", "TEXT NOT NULL DEFAULT ' '"),
                ("authorization_params_json", "TEXT NOT NULL DEFAULT '{}'"),
            ):
                if column not in columns:
                    conn.execute(f"ALTER TABLE integration_oauth_clients ADD COLUMN {column} {ddl}")
        secure_private_file(self.database)

    @staticmethod
    def provider_presets() -> list[dict[str, Any]]:
        return list_oauth_provider_presets()

    def _encrypt(self, purpose: str, owner: str, connector_id: str, value: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = f"nodo-oauth-v1|{purpose}|{owner}|{connector_id}".encode("utf-8")
        return nonce + self._aes.encrypt(nonce, value, aad)

    def _decrypt(self, purpose: str, owner: str, connector_id: str, value: bytes) -> bytes:
        if not isinstance(value, (bytes, bytearray)) or len(value) < 29:
            raise OAuthVaultError("OAuth encrypted material is unavailable; reconnect this integration.")
        nonce, ciphertext = bytes(value[:12]), bytes(value[12:])
        aad = f"nodo-oauth-v1|{purpose}|{owner}|{connector_id}".encode("utf-8")
        try:
            return self._aes.decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise OAuthVaultError("OAuth encrypted material cannot be authenticated; verify the private key file.") from exc

    @staticmethod
    def _connector(conn: sqlite3.Connection, owner: str, connector_id: str) -> sqlite3.Row:
        if not isinstance(connector_id, str) or not _CONNECTOR_RE.fullmatch(connector_id):
            raise OAuthVaultError("Invalid connector_id.")
        row = conn.execute("SELECT * FROM integration_connectors WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
        if row is None:
            raise OAuthVaultError("Integration was not found for this owner.")
        if not row["enabled"]:
            raise OAuthVaultError("Integration is paused; resume it before authorizing OAuth.")
        return row

    @staticmethod
    def _assert_sync_idle(conn: sqlite3.Connection, owner: str, connector_id: str) -> None:
        lease = conn.execute(
            "SELECT lease_until FROM integration_sync_leases WHERE owner=? AND connector_id=?",
            (owner, connector_id),
        ).fetchone()
        if lease and float(lease["lease_until"]) > time.time():
            raise OAuthVaultError("Connector synchronization is in progress; retry after the current page finishes.", retryable=True)

    @contextmanager
    def _provider_operation_lease(self, owner: str, connector_id: str):
        """Serialize provider revocation with sync page advancement across processes."""
        now = time.time()
        lease_until = now + 60
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            connector = conn.execute(
                "SELECT connector_id FROM integration_connectors WHERE connector_id=? AND owner=?",
                (connector_id, owner),
            ).fetchone()
            if connector is None:
                raise OAuthVaultError("Integration was not found for this owner.")
            existing = conn.execute(
                "SELECT lease_until FROM integration_sync_leases WHERE owner=? AND connector_id=?",
                (owner, connector_id),
            ).fetchone()
            if existing and float(existing["lease_until"]) > now:
                conn.commit()
                raise OAuthVaultError("Connector synchronization is in progress; retry revocation after the current page finishes.", retryable=True)
            conn.execute(
                "INSERT INTO integration_sync_leases(owner,connector_id,lease_until) VALUES(?,?,?) "
                "ON CONFLICT(owner,connector_id) DO UPDATE SET lease_until=excluded.lease_until",
                (owner, connector_id, lease_until),
            )
            conn.commit()
        try:
            yield
        finally:
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM integration_sync_leases WHERE owner=? AND connector_id=? AND lease_until=?",
                    (owner, connector_id, lease_until),
                )

    def configure(self, owner: str, connector_id: str, *, authorize_url: str, authorize_host: str,
                  token_url: str, token_host: str, client_id: str, redirect_uri: str,
                  scopes: list[str] | None = None, client_secret: str | None = None,
                  client_auth_method: str = "none", response_mode: str = "query",
                  provider_key: str | None = None) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 160:
            raise OAuthVaultError("Invalid OAuth owner.")
        if not isinstance(client_id, str) or not _CLIENT_ID_RE.fullmatch(client_id):
            raise OAuthVaultError("OAuth client_id is invalid.")
        if client_auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
            raise OAuthVaultError("Unsupported OAuth client authentication method.")
        if response_mode not in {"query", "form_post"}:
            raise OAuthVaultError("OAuth response_mode must be query or form_post.")
        if client_auth_method == "none":
            if client_secret:
                raise OAuthVaultError("Public OAuth clients must not supply a client_secret.")
        elif not isinstance(client_secret, str) or not 8 <= len(client_secret) <= 4096:
            raise OAuthVaultError("Confidential OAuth clients require a client_secret of 8 to 4096 characters.")
        auth_host, auth_path, auth_base = _endpoint(authorize_url, authorize_host, "authorize_url")
        token_h, token_path, token_base = _endpoint(token_url, token_host, "token_url")
        # Connector-specific redirect URI prevents authorization-server mix-up.
        expected_redirect = _redirect_uri(redirect_uri, connector_id)
        if not isinstance(scopes, list) or not scopes or len(scopes) > 50 or any(not isinstance(item, str) or not _SCOPE_RE.fullmatch(item) for item in scopes):
            raise OAuthVaultError("OAuth scopes must contain 1 to 50 safe scope names.")
        scopes = sorted(set(scopes))
        scope_parameter = "scope"
        scope_separator = " "
        authorization_params: dict[str, str] = {}
        preset = None
        if provider_key is not None:
            preset = _OAUTH_PROVIDER_PRESETS.get(provider_key)
            if preset is None:
                raise OAuthVaultError("Unknown OAuth provider preset.")
            if (auth_base != preset["authorize_url"] or auth_host != preset["authorize_host"]
                    or token_base != preset["token_url"] or token_h != preset["token_host"]):
                raise OAuthVaultError("OAuth endpoints do not match the selected provider preset.")
            if client_auth_method != preset["client_auth_method"] or response_mode != preset["response_mode"]:
                raise OAuthVaultError("Client authentication or response mode does not match the provider preset.")
            if not set(scopes).issubset(set(preset["scopes"])) or not set(preset["required_scopes"]).issubset(set(scopes)):
                raise OAuthVaultError("Requested OAuth scopes exceed or omit required provider-preset scopes.")
            scope_parameter = preset["scope_parameter"]
            scope_separator = preset["scope_separator"]
            authorization_params = dict(preset["authorization_params"])
        config = {"client_id": client_id, "authorize_host": auth_host, "authorize_path": auth_path,
                  "authorize_url": auth_base, "token_host": token_h, "token_path": token_path,
                  "token_url": token_base, "redirect_uri": expected_redirect,
                  "scopes": scopes, "client_auth_method": client_auth_method,
                  "response_mode": response_mode, "provider_key": provider_key,
                  "scope_parameter": scope_parameter, "scope_separator": scope_separator,
                  "authorization_params": authorization_params}
        config_hash = hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        secret_cipher = self._encrypt("client_secret", owner, connector_id, client_secret.encode()) if client_secret else None
        now = _utc()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._connector(conn, owner, connector_id)
            self._assert_sync_idle(conn, owner, connector_id)
            conn.execute("INSERT INTO integration_oauth_clients(connector_id,owner,client_id,client_secret_cipher,authorize_host,authorize_path,token_host,token_path,redirect_uri,scopes_json,auth_method,response_mode,provider_key,scope_parameter,scope_separator,authorization_params_json,config_hash,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?) ON CONFLICT(connector_id) DO UPDATE SET owner=excluded.owner,client_id=excluded.client_id,client_secret_cipher=excluded.client_secret_cipher,authorize_host=excluded.authorize_host,authorize_path=excluded.authorize_path,token_host=excluded.token_host,token_path=excluded.token_path,redirect_uri=excluded.redirect_uri,scopes_json=excluded.scopes_json,auth_method=excluded.auth_method,response_mode=excluded.response_mode,provider_key=excluded.provider_key,scope_parameter=excluded.scope_parameter,scope_separator=excluded.scope_separator,authorization_params_json=excluded.authorization_params_json,config_hash=excluded.config_hash,enabled=1,updated_at=excluded.updated_at",
                (connector_id, owner, client_id, secret_cipher, auth_host, auth_path, token_h, token_path,
                 expected_redirect, json.dumps(scopes, separators=(",", ":")), client_auth_method, response_mode,
                 provider_key, scope_parameter, scope_separator, json.dumps(authorization_params, separators=(",", ":")), config_hash, now, now))
            conn.execute("UPDATE integration_connectors SET auth_mode='oauth2',auth_env_key=NULL,auth_header=NULL,revision=revision+1,updated_at=? WHERE connector_id=? AND owner=?", (now, connector_id, owner))
            conn.execute("DELETE FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner))
            conn.execute("DELETE FROM integration_sync_state WHERE connector_id=? AND owner=?", (connector_id, owner))
            conn.execute("UPDATE integration_oauth_states SET status='revoked',updated_at=? WHERE connector_id=? AND owner=? AND status IN ('pending','exchanging')", (now, connector_id, owner))
            conn.commit()
        return {"connector_id": connector_id, "configured": True, "client_id": client_id,
                "authorize_host": auth_host, "token_host": token_h, "redirect_uri": expected_redirect,
                "scopes": scopes, "client_auth_method": client_auth_method,
                "client_secret_stored_encrypted": bool(secret_cipher), "response_mode": response_mode,
                "provider_key": provider_key, "tokens_connected": False}

    def _client(self, conn: sqlite3.Connection, owner: str, connector_id: str) -> sqlite3.Row:
        self._connector(conn, owner, connector_id)
        row = conn.execute("SELECT * FROM integration_oauth_clients WHERE connector_id=? AND owner=? AND enabled=1", (connector_id, owner)).fetchone()
        if row is None:
            raise OAuthVaultError("OAuth is not configured for this integration.")
        return row

    def start(self, owner: str, connector_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            config = self._client(conn, owner, connector_id)
            raw_state = secrets.token_urlsafe(32)
            state_hash = hashlib.sha256(raw_state.encode()).hexdigest()
            verifier = secrets.token_urlsafe(48)
            encrypted = self._encrypt("pkce_verifier", owner, connector_id, verifier.encode())
            now_epoch = time.time()
            now = _utc()
            conn.execute("DELETE FROM integration_oauth_states WHERE owner=? AND connector_id=? AND status IN ('consumed','failed','revoked','expired')", (owner, connector_id))
            conn.execute("INSERT INTO integration_oauth_states(state_hash,owner,connector_id,verifier_cipher,config_hash,status,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?,?)",
                (state_hash, owner, connector_id, encrypted, config["config_hash"], now_epoch + 600, now, now))
            conn.commit()
        query = {"client_id": config["client_id"], "redirect_uri": config["redirect_uri"],
                 "response_type": "code", config["scope_parameter"]: config["scope_separator"].join(json.loads(config["scopes_json"])),
                 "state": raw_state, "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),
                 "code_challenge_method": "S256"}
        try:
            extra = json.loads(config["authorization_params_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            extra = {}
        if isinstance(extra, dict):
            for key, value in extra.items():
                if key not in query and isinstance(key, str) and isinstance(value, str):
                    query[key] = value
        if config["response_mode"] == "form_post":
            query["response_mode"] = "form_post"
        parts = urlsplit("https://" + config["authorize_host"] + config["authorize_path"])
        query_string = urlencode(query)
        authorization_url = urlunsplit(("https", parts.netloc, parts.path, query_string, ""))
        return {"connector_id": connector_id, "authorization_url": authorization_url,
                "state_expires_in_seconds": 600, "pkce_method": "S256",
                "callback_uri": config["redirect_uri"], "browser_redirect_required": True}

    @staticmethod
    def _validate_provider_granted_scopes(config: sqlite3.Row, scopes: list[str]) -> None:
        """Reject OAuth grants that omit the read permission required by a preset."""
        provider_key = config["provider_key"]
        preset = _OAUTH_PROVIDER_PRESETS.get(provider_key or "")
        if not preset:
            return
        required = set(preset.get("required_access_scopes") or preset.get("required_scopes") or [])
        granted = set(scopes)
        missing = sorted(required - granted)
        if missing:
            raise OAuthVaultError(
                "The provider did not grant every permission required by this read-only connector; authorize it again with the listed preset permissions.",
                provider_error="insufficient_scope",
            )

    def _token_request(self, config: sqlite3.Row, owner: str, connector_id: str,
                       fields: dict[str, str]) -> dict[str, Any]:
        headers: dict[str, str] = {}
        secret = None
        if config["client_secret_cipher"]:
            secret = self._decrypt("client_secret", owner, connector_id, config["client_secret_cipher"]).decode()
        method = config["auth_method"]
        if method == "client_secret_post":
            fields["client_secret"] = secret or ""
        elif method == "client_secret_basic":
            # RFC 6749 §2.3.1: form-encode each credential before joining
            # with ':' and applying HTTP Basic encoding.
            encoded_id = quote_plus(config["client_id"], safe="~")
            encoded_secret = quote_plus(secret or "", safe="~")
            basic = base64.b64encode(f"{encoded_id}:{encoded_secret}".encode("ascii")).decode("ascii")
            headers["Authorization"] = f"Basic {basic}"
        try:
            result = self.transport(config["token_host"], "", config["token_path"], fields, headers, 15)
        except OAuthVaultError:
            raise
        except Exception as exc:
            raise OAuthVaultError(f"OAuth token request failed ({type(exc).__name__}).") from exc
        if not isinstance(result, dict) or not isinstance(result.get("data"), dict):
            raise OAuthVaultError("OAuth token endpoint returned an invalid response.", retryable=True)
        if result.get("ok") is not True or result["data"].get("ok") is False:
            status = result.get("status_code")
            provider_error = result["data"].get("error")
            safe_error = provider_error if isinstance(provider_error, str) and re.fullmatch(r"[a-zA-Z0-9_]{1,64}", provider_error) else None
            retryable = status in {408, 425, 429} or isinstance(status, int) and status >= 500
            raise OAuthVaultError(
                f"OAuth authorization server rejected the token request (HTTP {status or 'unknown'}).",
                provider_error=safe_error, retryable=retryable)
        data = result["data"]
        # Slack's user-scope OAuth v2 flow returns the user token in
        # authed_user (token_type="user"), including its own rotated refresh
        # token. Keep this provider-specific: never fall back to a bot token
        # at the response root for a user-only preset.
        if config["provider_key"] == "slack-user-profile-readonly":
            user_token = data.get("authed_user")
            if not isinstance(user_token, dict):
                raise OAuthVaultError("Slack OAuth response did not contain an authed_user token.")
            normalized = dict(user_token)
            if not isinstance(normalized.get("access_token"), str):
                raise OAuthVaultError("Slack OAuth response did not contain a valid user access token.")
            slack_token_type = normalized.get("token_type")
            if not isinstance(slack_token_type, str) or slack_token_type.casefold() != "user":
                raise OAuthVaultError("Slack OAuth response contained an unexpected user token type.")
            normalized["token_type"] = "Bearer"
            # Slack scope lists are comma-separated; the vault uses a common
            # whitespace-delimited representation for downstream scope checks.
            if isinstance(normalized.get("scope"), str):
                normalized["scope"] = " ".join(item.strip() for item in normalized["scope"].split(",") if item.strip())
            if normalized.get("expires_in") is None and data.get("expires_in") is not None:
                normalized["expires_in"] = data["expires_in"]
            return normalized
        return data

    @staticmethod
    def _validate_token_response(data: dict[str, Any]) -> tuple[dict[str, Any], int | None, list[str]]:
        access = data.get("access_token")
        token_type = data.get("token_type", "Bearer")
        if not isinstance(access, str) or not 8 <= len(access) <= 8192 or any(ord(c) < 33 or ord(c) == 127 for c in access):
            raise OAuthVaultError("OAuth token response did not contain a valid access_token.")
        if not isinstance(token_type, str) or token_type.casefold() != "bearer":
            raise OAuthVaultError("Only Bearer OAuth tokens are currently supported for Integration Hub.")
        refresh = data.get("refresh_token")
        if refresh is not None and (not isinstance(refresh, str) or not 8 <= len(refresh) <= 8192 or any(ord(c) < 33 or ord(c) == 127 for c in refresh)):
            raise OAuthVaultError("OAuth token response contains an invalid refresh_token.")
        expires = data.get("expires_in")
        expires_in = None
        if expires is not None:
            if isinstance(expires, bool) or not isinstance(expires, int) or not 1 <= expires <= 31_536_000:
                raise OAuthVaultError("OAuth expires_in must be an integer from 1 to 31536000.")
            expires_in = expires
        raw_scopes = data.get("scope")
        if isinstance(raw_scopes, str):
            scopes = sorted({item for item in raw_scopes.split() if _SCOPE_RE.fullmatch(item)})[:50]
        else:
            scopes = []
        return {"access_token": access, "refresh_token": refresh, "token_type": "Bearer"}, expires_in, scopes

    def callback(self, owner: str, connector_id: str, *, state: str, code: str | None = None,
                 error: str | None = None) -> dict[str, Any]:
        if not isinstance(state, str) or not 32 <= len(state) <= 256:
            raise OAuthVaultError("OAuth state is invalid.")
        if error:
            state_hash = hashlib.sha256(state.encode()).hexdigest()
            with self._connect() as conn:
                conn.execute("UPDATE integration_oauth_states SET status='failed',updated_at=? WHERE state_hash=? AND owner=? AND connector_id=? AND status='pending'", (_utc(), state_hash, owner, connector_id))
            raise OAuthVaultError("OAuth authorization was denied by the provider.")
        if not isinstance(code, str) or not 1 <= len(code) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in code):
            raise OAuthVaultError("OAuth authorization code is invalid.")
        state_hash = hashlib.sha256(state.encode()).hexdigest()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            config = self._client(conn, owner, connector_id)
            self._assert_sync_idle(conn, owner, connector_id)
            row = conn.execute("SELECT * FROM integration_oauth_states WHERE state_hash=? AND owner=? AND connector_id=?", (state_hash, owner, connector_id)).fetchone()
            if row is None or row["status"] != "pending" or row["expires_at"] <= time.time() or row["config_hash"] != config["config_hash"]:
                raise OAuthVaultError("OAuth state was not found, expired, mismatched or already consumed.")
            updated = conn.execute("UPDATE integration_oauth_states SET status='exchanging',updated_at=? WHERE state_hash=? AND status='pending'", (_utc(), state_hash))
            if updated.rowcount != 1:
                raise OAuthVaultError("OAuth state was already used.")
            verifier = self._decrypt("pkce_verifier", owner, connector_id, row["verifier_cipher"]).decode()
            conn.commit()
        fields = {"grant_type": "authorization_code", "code": code,
                  "redirect_uri": config["redirect_uri"], "client_id": config["client_id"],
                  "code_verifier": verifier}
        try:
            response = self._token_request(config, owner, connector_id, fields)
            tokens, expires_in, scopes = self._validate_token_response(response)
            now = _utc()
            expires_at = time.time() + expires_in if expires_in is not None else None
            encrypted = self._encrypt("tokens", owner, connector_id, json.dumps(tokens, separators=(",", ":")).encode())
            if not scopes:
                scopes = json.loads(config["scopes_json"])
            self._validate_provider_granted_scopes(config, scopes)
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO integration_oauth_tokens(connector_id,owner,token_cipher,expires_at,scopes_json,status,refresh_lease_until,updated_at) VALUES(?,?,?,?,?,'connected',NULL,?) ON CONFLICT(connector_id) DO UPDATE SET owner=excluded.owner,token_cipher=excluded.token_cipher,expires_at=excluded.expires_at,scopes_json=excluded.scopes_json,status='connected',refresh_lease_until=NULL,updated_at=excluded.updated_at",
                    (connector_id, owner, encrypted, expires_at, json.dumps(scopes, separators=(",", ":")), now))
                conn.execute("UPDATE integration_oauth_states SET status='consumed',updated_at=? WHERE state_hash=? AND status='exchanging'", (now, state_hash))
                conn.commit()
            return {"connector_id": connector_id, "connected": True, "token_type": "Bearer",
                    "expires_at": expires_at, "scopes": scopes, "refresh_token_available": bool(tokens.get("refresh_token")),
                    "access_token_returned": False}
        except Exception:
            with self._connect() as conn:
                conn.execute("UPDATE integration_oauth_states SET status='failed',updated_at=? WHERE state_hash=? AND status='exchanging'", (_utc(), state_hash))
            raise

    def callback_by_state(self, connector_id: str, *, state: str, code: str | None = None,
                          error: str | None = None) -> dict[str, Any]:
        if not isinstance(state, str) or not 32 <= len(state) <= 256:
            raise OAuthVaultError("OAuth state is invalid.")
        state_hash = hashlib.sha256(state.encode()).hexdigest()
        with self._connect() as conn:
            row = conn.execute("SELECT owner FROM integration_oauth_states WHERE state_hash=? AND connector_id=?",
                               (state_hash, connector_id)).fetchone()
        if row is None:
            raise OAuthVaultError("OAuth state was not found for this connector.")
        return self.callback(row["owner"], connector_id, state=state, code=code, error=error)

    def status(self, owner: str, connector_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            self._connector(conn, owner, connector_id)
            config = conn.execute("SELECT * FROM integration_oauth_clients WHERE connector_id=? AND owner=? AND enabled=1", (connector_id, owner)).fetchone()
            token = conn.execute("SELECT * FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
        if config is None:
            return {"connector_id": connector_id, "configured": False, "connected": False}
        connected = bool(token and token["status"] == "connected")
        expires_at = token["expires_at"] if token else None
        expires_in = max(0, int(expires_at - time.time())) if isinstance(expires_at, (int, float)) else None
        refresh_available = bool(token and token["status"] == "connected" and self._token_has_refresh(owner, connector_id, token["token_cipher"]))
        if not token:
            health = "disconnected"
        elif token["status"] == "reauth_required":
            health = "reauthorization_required"
        elif token["status"] != "connected":
            health = "attention_required"
        elif expires_in is not None and expires_in <= 0 and not refresh_available:
            health = "reauthorization_required"
        elif expires_in is not None and expires_in <= 300:
            health = "refresh_due" if refresh_available else "expiring_without_refresh"
        else:
            health = "connected"
        return {"connector_id": connector_id, "configured": True, "connected": connected,
                "provider_key": config["provider_key"],
                "status": token["status"] if token else "disconnected",
                "health": health, "reauthorization_required": health == "reauthorization_required",
                "client_id": config["client_id"], "auth_method": config["auth_method"],
                "response_mode": config["response_mode"], "redirect_uri": config["redirect_uri"],
                "scopes": json.loads(token["scopes_json"]) if token else json.loads(config["scopes_json"]),
                "expires_at": expires_at, "expires_in_seconds": expires_in,
                "refresh_token_available": refresh_available,
                "secrets_returned": False}

    def _token_has_refresh(self, owner: str, connector_id: str, ciphertext: bytes) -> bool:
        try:
            data = json.loads(self._decrypt("tokens", owner, connector_id, ciphertext).decode())
            return bool(data.get("refresh_token"))
        except Exception:
            return False

    def get_access_token(self, owner: str, connector_id: str) -> str:
        with self._refresh_lock:
            with self._connect() as conn:
                config = self._client(conn, owner, connector_id)
                row = conn.execute("SELECT * FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
            if row is None or row["status"] not in {"connected", "refreshing"}:
                raise OAuthVaultError("OAuth integration is not connected; authorize it again.")
            tokens = json.loads(self._decrypt("tokens", owner, connector_id, row["token_cipher"]).decode())
            expires_at = row["expires_at"]
            if not isinstance(expires_at, (int, float)) or expires_at > time.time() + 60:
                if row["status"] == "refreshing":
                    # Another process may have refreshed the row between the read
                    # and this call. Reload once before reporting an active lease.
                    with self._connect() as conn:
                        fresh = conn.execute("SELECT * FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
                    if fresh and fresh["status"] == "connected":
                        return json.loads(self._decrypt("tokens", owner, connector_id, fresh["token_cipher"]).decode())["access_token"]
                    if fresh and fresh["refresh_lease_until"] and fresh["refresh_lease_until"] > time.time():
                        raise OAuthVaultError("OAuth refresh is already in progress; retry the request after it completes.", retryable=True)
                return tokens["access_token"]
            refresh = tokens.get("refresh_token")
            if not refresh:
                with self._connect() as conn:
                    conn.execute("UPDATE integration_oauth_tokens SET status='reauth_required',updated_at=? WHERE connector_id=? AND owner=?",
                                 (_utc(), connector_id, owner))
                raise OAuthVaultError("OAuth access token has expired and no refresh_token is available; reconnect.")
            now_epoch = time.time()
            lease_until = now_epoch + 45
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                current = conn.execute("SELECT status,refresh_lease_until,token_cipher FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
                if current is None or current["status"] not in {"connected", "refreshing"}:
                    raise OAuthVaultError("OAuth token is not available for refresh.")
                if current["refresh_lease_until"] and current["refresh_lease_until"] > now_epoch:
                    raise OAuthVaultError("OAuth refresh is already in progress; retry the request after it completes.", retryable=True)
                # Keep status connected while claiming a lease. A crashed process
                # can therefore be recovered once the short lease expires.
                claimed = conn.execute("UPDATE integration_oauth_tokens SET status='connected',refresh_lease_until=?,updated_at=? WHERE connector_id=? AND owner=? AND (refresh_lease_until IS NULL OR refresh_lease_until<=?)",
                    (lease_until, _utc(), connector_id, owner, now_epoch))
                if claimed.rowcount != 1:
                    raise OAuthVaultError("OAuth refresh lease could not be acquired; retry shortly.", retryable=True)
                conn.commit()
            try:
                response = self._token_request(config, owner, connector_id,
                    {"grant_type": "refresh_token", "refresh_token": refresh, "client_id": config["client_id"]})
                refreshed, expires_in, response_scopes = self._validate_token_response(response)
                rotated = refreshed.get("refresh_token")
                if config["auth_method"] == "none" and not rotated:
                    raise OAuthVaultError("Public OAuth client refresh did not rotate the refresh_token; reconnect instead of reusing it.",
                                          provider_error="refresh_token_rotation_missing")
                refreshed["refresh_token"] = rotated or refresh
                granted_scopes = response_scopes or json.loads(row["scopes_json"])
                self._validate_provider_granted_scopes(config, granted_scopes)
                new_expiry = time.time() + expires_in if expires_in is not None else None
                encrypted = self._encrypt("tokens", owner, connector_id, json.dumps(refreshed, separators=(",", ":")).encode())
                with self._connect() as conn:
                    updated = conn.execute("UPDATE integration_oauth_tokens SET token_cipher=?,expires_at=?,scopes_json=?,status='connected',refresh_lease_until=NULL,updated_at=? WHERE connector_id=? AND owner=? AND status='connected' AND refresh_lease_until=?",
                        (encrypted, new_expiry, json.dumps(granted_scopes, separators=(",", ":")), _utc(), connector_id, owner, lease_until))
                    if updated.rowcount != 1:
                        raise OAuthVaultError("OAuth refresh result could not be committed because the lease changed.", retryable=True)
                return refreshed["access_token"]
            except Exception as exc:
                reauth = isinstance(exc, OAuthVaultError) and exc.provider_error in {
                    "invalid_grant", "unauthorized_client", "refresh_token_rotation_missing", "insufficient_scope"}
                with self._connect() as conn:
                    conn.execute("UPDATE integration_oauth_tokens SET status=?,refresh_lease_until=NULL,updated_at=? WHERE connector_id=? AND owner=? AND refresh_lease_until=?",
                        ("reauth_required" if reauth else "connected", _utc(), connector_id, owner, lease_until))
                raise

    def revoke(self, owner: str, connector_id: str) -> dict[str, Any]:
        """Revoke a provider grant without racing an active sync page."""
        with self._provider_operation_lease(owner, connector_id):
            return self._revoke_under_lease(owner, connector_id)

    def _revoke_under_lease(self, owner: str, connector_id: str) -> dict[str, Any]:
        """Revoke supported provider grants, then remove local secrets.

        Google revocation can remove the app's complete grant. Slack revokes
        the individual access token. Microsoft has no narrow per-token revoke
        call in this adapter, so NODO removes local material and asks the user
        to remove consent from the Microsoft account/tenant.
        """
        with self._connect() as conn:
            connector = conn.execute("SELECT connector_id FROM integration_connectors WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
            if connector is None:
                raise OAuthVaultError("Integration was not found for this owner.")
            config = conn.execute("SELECT * FROM integration_oauth_clients WHERE connector_id=? AND owner=? AND enabled=1", (connector_id, owner)).fetchone()
            if config is None:
                raise OAuthVaultError("OAuth client configuration was not found for this integration.")
            row = conn.execute("SELECT * FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner)).fetchone()
        if row is None:
            return {"connector_id": connector_id, "connected": False, "local_tokens_deleted": True,
                    "provider_revocation": "not_needed", "provider_revoked": False}
        try:
            tokens = json.loads(self._decrypt("tokens", owner, connector_id, row["token_cipher"]).decode("utf-8"))
        except Exception as exc:
            raise OAuthVaultError("OAuth token material cannot be decrypted; local disconnect remains available.") from exc
        provider = config["provider_key"]
        provider_result = "unsupported"
        provider_revoked = False
        provider_error = None
        if provider in {"google-calendar-readonly", "google-drive-metadata-readonly"}:
            token = tokens.get("refresh_token") or tokens.get("access_token")
            if isinstance(token, str) and token:
                try:
                    result = self.transport("oauth2.googleapis.com", "", "/revoke", {"token": token},
                                            {"Content-Type": "application/x-www-form-urlencoded"}, 15)
                    provider_revoked = bool(isinstance(result, dict) and result.get("status_code") == 200 and result.get("ok") is True)
                    provider_result = "revoked" if provider_revoked else "failed"
                    if not provider_revoked:
                        data = result.get("data") if isinstance(result, dict) and isinstance(result.get("data"), dict) else {}
                        raw_error = data.get("error")
                        provider_error = raw_error if isinstance(raw_error, str) and re.fullmatch(r"[A-Za-z0-9_]{1,64}", raw_error) else "provider_rejected_request"
                except Exception as exc:
                    provider_result = "failed"
                    provider_error = type(exc).__name__
        elif provider == "slack-user-profile-readonly":
            token = tokens.get("access_token")
            if isinstance(token, str) and token:
                try:
                    result = self.transport("slack.com", "/api", "/auth.revoke", {},
                                            {"Authorization": f"Bearer {token}"}, 15)
                    data = result.get("data") if isinstance(result, dict) and isinstance(result.get("data"), dict) else {}
                    provider_revoked = bool(result.get("ok") is True and data.get("ok") is True and data.get("revoked") is True)
                    provider_result = "revoked" if provider_revoked else "failed"
                    if not provider_revoked:
                        raw_error = data.get("error")
                        provider_error = raw_error if isinstance(raw_error, str) and re.fullmatch(r"[A-Za-z0-9_]{1,64}", raw_error) else "provider_rejected_request"
                except Exception as exc:
                    provider_result = "failed"
                    provider_error = type(exc).__name__
        else:
            provider_result = "manual_action_required"

        # On remote failure keep the encrypted token so the owner can retry
        # revocation; on unsupported Microsoft remote revocation, local logout
        # still proceeds and the response states that provider consent remains.
        delete_local = provider_revoked or provider_result == "manual_action_required"
        if delete_local:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner))
                conn.execute("DELETE FROM integration_sync_state WHERE connector_id=? AND owner=?", (connector_id, owner))
                conn.execute("UPDATE integration_oauth_states SET status='revoked',updated_at=? WHERE connector_id=? AND owner=? AND status IN ('pending','exchanging')",
                             (_utc(), connector_id, owner))
                conn.commit()
        note = {
            "revoked": "El proveedor confirmó la revocación del token.",
            "failed": "El proveedor no confirmó la revocación. El token cifrado se conserva para poder reintentar; también podés usar desconexión local.",
            "manual_action_required": "Los tokens locales se eliminaron. Microsoft no se revoca con esta llamada de bajo privilegio; quitá el consentimiento de NODO desde la configuración de cuenta o del tenant.",
            "unsupported": "El proveedor no tiene una operación de revocación implementada en este adaptador.",
            "not_needed": "No había un token local conectado.",
        }.get(provider_result, "Revisá el estado de revocación del proveedor.")
        return {"connector_id": connector_id, "connected": not delete_local,
                "local_tokens_deleted": delete_local, "provider_revocation": provider_result,
                "provider_revoked": provider_revoked, "provider_error": provider_error,
                "note": note}

    def disconnect(self, owner: str, connector_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._connector(conn, owner, connector_id)
            self._assert_sync_idle(conn, owner, connector_id)
            conn.execute("DELETE FROM integration_oauth_tokens WHERE connector_id=? AND owner=?", (connector_id, owner))
            conn.execute("DELETE FROM integration_sync_state WHERE connector_id=? AND owner=?", (connector_id, owner))
            conn.execute("UPDATE integration_oauth_states SET status='revoked',updated_at=? WHERE connector_id=? AND owner=? AND status IN ('pending','exchanging')", (_utc(), connector_id, owner))
            conn.commit()
        return {"connector_id": connector_id, "connected": False, "local_tokens_deleted": True,
                "provider_token_revoked": False, "note": "Eliminación local. Revocá la sesión también desde el proveedor si necesitás revocación remota inmediata."}
