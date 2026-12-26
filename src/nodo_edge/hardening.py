from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[dict[str, Any]]], Callable[..., Awaitable[None]]], Awaitable[None]]

from .sqlite_utils import connect_sqlite


class _BodyTooLarge(Exception):
    pass


class _TokenBucket:
    def __init__(self, rate_per_minute: int, burst: int, max_keys: int = 20_000) -> None:
        self.rate = rate_per_minute / 60.0
        self.burst = float(burst)
        self.max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = 0.0

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, updated = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + max(0.0, now - updated) * self.rate)
            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self._buckets[key] = (tokens, now)
            if now - self._last_sweep > 60 or len(self._buckets) > self.max_keys:
                cutoff = now - max(120.0, self.burst / max(self.rate, 0.001) * 2)
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}
                if len(self._buckets) > self.max_keys:
                    oldest = sorted(self._buckets.items(), key=lambda item: item[1][1])
                    for stale_key, _ in oldest[: len(self._buckets) - self.max_keys]:
                        self._buckets.pop(stale_key, None)
                self._last_sweep = now
            return allowed


class _SqliteTokenBucket:
    """Cross-process token bucket serialized with SQLite BEGIN IMMEDIATE."""

    def __init__(self, database: Path | str, rate_per_minute: int, burst: int, *, namespace: str, max_keys: int = 20_000) -> None:
        if isinstance(rate_per_minute, bool) or not isinstance(rate_per_minute, int) or rate_per_minute < 1:
            raise ValueError("rate_per_minute must be a positive integer")
        if isinstance(burst, bool) or not isinstance(burst, int) or burst < 1:
            raise ValueError("burst must be a positive integer")
        self.database = Path(database).expanduser()
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.rate = rate_per_minute / 60.0
        self.burst = float(burst)
        self.namespace = namespace
        self.max_keys = max_keys
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS request_rate_limit_buckets(
                bucket_key TEXT PRIMARY KEY, tokens REAL NOT NULL, updated_at REAL NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_request_rate_limit_updated ON request_rate_limit_buckets(updated_at)")

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=10000")
        # Written on every request: waiting for the disk each time was most of its cost.
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def allow(self, key: str, now: float | None = None) -> bool:
        # Wall-clock time is shared across processes and survives a worker restart.
        current = time.time() if now is None else float(now)
        if not key or len(key) > 256:
            return False
        scoped = f"{self.namespace}:{key}"
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT tokens,updated_at FROM request_rate_limit_buckets WHERE bucket_key=?", (scoped,)).fetchone()
                tokens, updated = (float(row[0]), float(row[1])) if row else (self.burst, current)
                tokens = min(self.burst, tokens + max(0.0, current - updated) * self.rate)
                allowed = tokens >= 1.0
                if allowed:
                    tokens -= 1.0
                conn.execute(
                    "INSERT INTO request_rate_limit_buckets(bucket_key,tokens,updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(bucket_key) DO UPDATE SET tokens=excluded.tokens,updated_at=excluded.updated_at",
                    (scoped, tokens, current),
                )
                # Bounded cleanup is part of the same write transaction.
                if int(current) % 60 < 1:
                    cutoff = current - max(120.0, self.burst / max(self.rate, 0.001) * 2)
                    conn.execute("DELETE FROM request_rate_limit_buckets WHERE updated_at<?", (cutoff,))
                count = int(conn.execute("SELECT COUNT(*) FROM request_rate_limit_buckets").fetchone()[0])
                if count > self.max_keys:
                    excess = count - self.max_keys
                    conn.execute("DELETE FROM request_rate_limit_buckets WHERE bucket_key IN (SELECT bucket_key FROM request_rate_limit_buckets ORDER BY updated_at ASC LIMIT ?)", (excess,))
                conn.commit()
                return allowed
        except sqlite3.Error:
            # Security controls fail closed if the shared rate-limit store is unavailable.
            return False


class RequestGuardMiddleware:
    """Global byte limits, trusted-proxy TLS enforcement and bounded rate limits."""

    def __getattr__(self, name: str) -> Any:
        # Preserve FastAPI's introspection surface for integrations/tests while
        # keeping this middleware outside Starlette's exception handlers.
        return getattr(self.app, name)

    def __init__(
        self,
        app: ASGIApp,
        *,
        allow_remote: bool,
        allow_private_lan_http: bool = False,
        trusted_proxies: tuple[str, ...] = ("127.0.0.1/32", "::1/128"),
        max_body_bytes: int = 12 * 1024 * 1024,
        max_query_bytes: int = 4096,
        max_header_bytes: int = 16 * 1024,
        requests_per_minute: int = 120,
        burst: int = 100,
        max_concurrent: int = 200,
        local_requests_per_minute: int = 3600,
        local_burst: int = 1200,
        shared_rate_limit_db: Path | str | None = None,
    ) -> None:
        self.app = app
        self.allow_remote = allow_remote
        self.allow_private_lan_http = allow_private_lan_http
        self.trusted_networks = tuple(ipaddress.ip_network(value, strict=False) for value in trusted_proxies)
        self.max_body_bytes = max_body_bytes
        self.max_query_bytes = max_query_bytes
        self.max_header_bytes = max_header_bytes
        self.max_concurrent = max_concurrent
        self._active = 0
        self._active_lock = threading.Lock()
        self._limiter = (_SqliteTokenBucket(shared_rate_limit_db, requests_per_minute, burst, namespace="public")
                         if shared_rate_limit_db is not None else _TokenBucket(requests_per_minute, burst))
        # Browser dashboards fan out many independent read requests on startup.
        # Loopback operator traffic gets a separate, still bounded bucket; public
        # traffic (including requests arriving through a trusted tunnel) keeps
        # the stricter configured limits below.
        self._local_limiter = (_SqliteTokenBucket(shared_rate_limit_db, local_requests_per_minute, local_burst, namespace="local")
                               if shared_rate_limit_db is not None else _TokenBucket(local_requests_per_minute, local_burst))

    @staticmethod
    def _headers(scope: dict[str, Any]) -> tuple[dict[bytes, bytes], int]:
        values: dict[bytes, bytes] = {}
        size = 0
        for key, value in scope.get("headers", []):
            lowered = key.lower()
            size += len(key) + len(value) + 4
            if lowered in {b"x-forwarded-proto", b"content-length", b"transfer-encoding", b"authorization", b"host"} and lowered in values:
                values[lowered] = b"__duplicate__"
            else:
                values[lowered] = value
        return values, size

    def _trusted_proxy(self, client: Any) -> bool:
        if not client or not client[0]:
            return False
        try:
            address = ipaddress.ip_address(client[0])
        except ValueError:
            return False
        return any(address in network for network in self.trusted_networks)

    def _tls_valid(self, scope: dict[str, Any], headers: dict[bytes, bytes]) -> bool:
        if scope.get("scheme") == "https":
            return True
        client = scope.get("client")
        if not self._trusted_proxy(client):
            return False
        forwarded = headers.get(b"x-forwarded-proto", b"").decode("latin-1").strip().lower()
        # Only one unambiguous value is accepted. Never trust this header from arbitrary clients.
        return forwarded == "https"

    @staticmethod
    async def _reject(send: Callable[..., Awaitable[None]], status: int, detail: str, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
        body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (b"x-frame-options", b"DENY"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
            (b"content-security-policy", b"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'"),
        ]
        headers.extend(extra_headers or [])
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[dict[str, Any]]], send: Callable[..., Awaitable[None]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers, header_bytes = self._headers(scope)
        secure_transport = self._tls_valid(scope, headers)

        async def transport_hardened_send(message: dict[str, Any]) -> None:
            """Add HSTS only when TLS is direct or proven by a trusted proxy."""
            if message.get("type") == "http.response.start" and secure_transport:
                response_headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in response_headers}
                if b"strict-transport-security" not in existing:
                    response_headers.append((b"strict-transport-security", b"max-age=31536000"))
                message = {**message, "headers": response_headers}
            await send(message)

        if header_bytes > self.max_header_bytes:
            await self._reject(transport_hardened_send, 431, "Request headers exceed the configured limit.")
            return
        if len(scope.get("query_string", b"")) > self.max_query_bytes:
            await self._reject(transport_hardened_send, 414, "Request query exceeds the configured limit.")
            return
        if any(headers.get(name) == b"__duplicate__" for name in (b"content-length", b"transfer-encoding", b"authorization", b"host", b"x-forwarded-proto")):
            await self._reject(transport_hardened_send, 400, "Ambiguous duplicate request header.")
            return
        if b"content-length" in headers and b"transfer-encoding" in headers:
            await self._reject(transport_hardened_send, 400, "Content-Length and Transfer-Encoding cannot be combined.")
            return
        client = scope.get("client")
        peer_is_loopback = False
        if client and client[0]:
            try:
                peer_is_loopback = ipaddress.ip_address(client[0]).is_loopback
            except ValueError:
                peer_is_loopback = False
        # A loopback TCP peer can be either the local browser or a reverse
        # proxy/tunnel. Only the former receives the local dashboard bucket.
        # Forwarded client headers are trusted only when the TCP peer belongs
        # to NODO_TRUSTED_PROXIES (checked again before they are used as a key).
        forwarded_client = None
        peer_is_trusted_proxy = self._trusted_proxy(client)
        if peer_is_trusted_proxy:
            cf_ip = headers.get(b"cf-connecting-ip", b"").decode("latin-1").strip()
            xff = headers.get(b"x-forwarded-for", b"").decode("latin-1").strip()
            candidates = [cf_ip] if cf_ip else ([item.strip() for item in xff.split(",") if item.strip()] if xff else [])
            for candidate in candidates[:16]:
                try:
                    forwarded_client = str(ipaddress.ip_address(candidate))
                    if forwarded_client:
                        break
                except ValueError:
                    continue
        proxied_public_client = bool(peer_is_trusted_proxy and forwarded_client and not ipaddress.ip_address(forwarded_client).is_loopback)
        local_client = bool(peer_is_loopback and not proxied_public_client)
        private_lan_http = False
        if self.allow_private_lan_http and not local_client and scope.get("scheme") == "http" and client and client[0]:
            try:
                address = ipaddress.ip_address(client[0])
                if isinstance(address, ipaddress.IPv4Address):
                    allowed_lan = tuple(ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
                else:
                    allowed_lan = (ipaddress.ip_network("fc00::/7"),)
                private_lan_http = any(address in network for network in allowed_lan)
            except ValueError:
                private_lan_http = False
        if self.allow_remote and not local_client and not private_lan_http and not self._tls_valid(scope, headers):
            await self._reject(transport_hardened_send, 426, "Remote access requires HTTPS. A private-LAN HTTP exception must be explicitly enabled for trusted local Wi-Fi only.")
            return

        client_key = forwarded_client if proxied_public_client else (str(client[0]) if client and client[0] else "unknown-client")
        auth = headers.get(b"authorization", b"")
        token_key = hashlib.sha256(auth).hexdigest()[:20] if auth else "anonymous"
        if local_client:
            allowed = self._local_limiter.allow(f"local-ip:{client_key}")
        else:
            allowed = self._limiter.allow(f"ip:{client_key}") and (not auth or self._limiter.allow(f"token:{token_key}"))
        if not allowed:
            await self._reject(transport_hardened_send, 429, "Rate limit exceeded. Retry shortly.", [(b"retry-after", b"1")])
            return

        content_length = headers.get(b"content-length")
        if content_length is not None:
            # RFC 9110 Content-Length is one or more ASCII digits. Reject signs,
            # embedded whitespace and non-ASCII numerals instead of normalizing them.
            if not content_length or not content_length.isdigit():
                await self._reject(transport_hardened_send, 400, "Invalid Content-Length header.")
                return
            try:
                declared_length = int(content_length)
            except ValueError:
                await self._reject(transport_hardened_send, 400, "Invalid Content-Length header.")
                return
            if declared_length > self.max_body_bytes:
                await self._reject(transport_hardened_send, 413, "Request body exceeds the configured limit.")
                return

        with self._active_lock:
            if self._active >= self.max_concurrent:
                overloaded = True
            else:
                self._active += 1
                overloaded = False
        if overloaded:
            await self._reject(transport_hardened_send, 503, "NODO is at its concurrent request limit.", [(b"retry-after", b"1")])
            return

        received = 0

        async def bounded_receive() -> dict[str, Any]:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise _BodyTooLarge
            return message

        async def security_headers_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                response_headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in response_headers}
                path = str(scope.get("path", ""))
                if path == "/docs" or path.startswith("/docs/") or path == "/redoc":
                    csp = b"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https://fastapi.tiangolo.com; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; connect-src 'self'"
                else:
                    csp = b"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'"
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"content-security-policy", csp),
                ]
                for key, value in defaults:
                    if key not in existing:
                        response_headers.append((key, value))
                message["headers"] = response_headers
            await transport_hardened_send(message)

        try:
            await self.app(scope, bounded_receive, security_headers_send)
        except _BodyTooLarge:
            await self._reject(transport_hardened_send, 413, "Request body exceeds the configured limit.")
        finally:
            with self._active_lock:
                self._active = max(0, self._active - 1)
