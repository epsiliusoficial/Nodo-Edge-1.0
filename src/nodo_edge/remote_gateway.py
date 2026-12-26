"""Loopback-only HTTP gateway that exposes only NODO's /mcp endpoint.

A public HTTPS tunnel (for example Cloudflare Quick Tunnel) should point to
127.0.0.1:8766. The gateway forwards only MCP traffic to the protected NODO
API on 127.0.0.1:8765; it does not proxy the dashboard or administrative API.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, Request

from .secure_gateway import open_fixed
from .config import default_data_dir, secure_private_directory
from .hardening import _SqliteTokenBucket
from fastapi.responses import JSONResponse, Response

MAX_BODY_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 25


def _bounded_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")
    return value


BODY_READ_TIMEOUT_SECONDS = _bounded_int_env("NODO_MCP_GATEWAY_BODY_TIMEOUT_SECONDS", 30, 5, 120)


class _CredentialRateLimiter:
    """Bounded per-credential token buckets; only token digests are retained."""

    def __init__(
        self, rate_per_minute: int, burst: int, *, max_keys: int = 10_000,
        database: Path | str | None = None, namespace: str = "mcp-gateway",
    ) -> None:
        self.rate = rate_per_minute / 60.0
        self.burst = float(burst)
        self.max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = 0.0
        self._shared = (
            _SqliteTokenBucket(database, rate_per_minute, burst, namespace=namespace, max_keys=max_keys)
            if database is not None else None
        )

    def allow(self, authorization: str, now: float | None = None) -> bool:
        # Never persist bearer material; only a one-way digest is used as the bucket key.
        key = hashlib.sha256(authorization.encode("utf-8", errors="replace")).hexdigest()
        if self._shared is not None:
            return self._shared.allow(key, now)
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, updated = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + max(0.0, now - updated) * self.rate)
            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self._buckets[key] = (tokens, now)
            if now - self._last_sweep >= 60 or len(self._buckets) > self.max_keys:
                cutoff = now - max(120.0, self.burst / max(self.rate, 0.001) * 2)
                self._buckets = {item: bucket for item, bucket in self._buckets.items() if bucket[1] >= cutoff}
                if len(self._buckets) > self.max_keys:
                    oldest = sorted(self._buckets.items(), key=lambda item: item[1][1])
                    for stale_key, _ in oldest[:len(self._buckets) - self.max_keys]:
                        self._buckets.pop(stale_key, None)
                self._last_sweep = now
            return allowed


class _ConcurrencyGate:
    """Small process-local admission gate for the public-facing gateway."""

    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.active = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self.active >= self.maximum:
                return False
            self.active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self.active = max(0, self.active - 1)


_data_dir_raw = os.getenv("NODO_DATA_DIR", "").strip()
_gateway_data_dir = Path(_data_dir_raw).expanduser() if _data_dir_raw else default_data_dir()
if not _gateway_data_dir.is_absolute():
    _gateway_data_dir = (Path.cwd() / _gateway_data_dir).resolve()
secure_private_directory(_gateway_data_dir)
_gateway_rate_limit_db = _gateway_data_dir / "request-rate-limits.db"
_gateway_global_rate_limiter = _CredentialRateLimiter(
    _bounded_int_env("NODO_MCP_GATEWAY_GLOBAL_RATE_LIMIT_PER_MINUTE", 120, 10, 10_000),
    _bounded_int_env("NODO_MCP_GATEWAY_GLOBAL_RATE_LIMIT_BURST", 100, 5, 1_000),
    database=_gateway_rate_limit_db,
    namespace="mcp-gateway-global",
)
_gateway_rate_limiter = _CredentialRateLimiter(
    _bounded_int_env("NODO_MCP_GATEWAY_RATE_LIMIT_PER_MINUTE", 120, 10, 10_000),
    _bounded_int_env("NODO_MCP_GATEWAY_RATE_LIMIT_BURST", 40, 5, 1_000),
    database=_gateway_rate_limit_db,
    namespace="mcp-gateway-credential",
)
_gateway_concurrency = _ConcurrencyGate(
    _bounded_int_env("NODO_MCP_GATEWAY_MAX_CONCURRENT", 64, 10, 512)
)


def _loopback_url(raw: str) -> str:
    parsed = urlsplit(raw)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RuntimeError("NODO_MCP_GATEWAY_UPSTREAM must be a local HTTP URL without credentials/query/fragment.")
    try:
        host = parsed.hostname.casefold()
        is_loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        _ = parsed.port
    except ValueError as exc:
        raise RuntimeError("Invalid NODO_MCP_GATEWAY_UPSTREAM URL.") from exc
    if not is_loopback or parsed.path not in {"", "/mcp"}:
        raise RuntimeError("Remote MCP gateway upstream must be the local NODO /mcp endpoint.")
    return raw.rstrip("/") + ("" if parsed.path == "/mcp" else "/mcp")


_backend_port = os.getenv("NODO_PORT", "8765")
UPSTREAM = _loopback_url(os.getenv("NODO_MCP_GATEWAY_UPSTREAM", f"http://127.0.0.1:{_backend_port}/mcp"))
app = FastAPI(title="NODO Remote MCP Gateway", docs_url=None, redoc_url=None, openapi_url=None)

_AUTH_PROBE_BODY = json.dumps(
    {"jsonrpc": "2.0", "id": "nodo-gateway-auth-probe", "method": "ping"},
    separators=(",", ":"),
).encode("utf-8")
AUTH_PROBE_TIMEOUT_SECONDS = 5


def _verify_delegated_bearer(authorization: str) -> str:
    """Verify a credential through the local MCP backend without reading user bytes.

    Returns `valid`, `invalid`, or `unavailable`. A tiny MCP ping uses the same
    authentication dependency as the eventual request, including revocation.
    """
    probe = urllib.request.Request(
        UPSTREAM,
        data=_AUTH_PROBE_BODY,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": authorization,
        },
        method="POST",
    )
    try:
        with open_fixed(probe, timeout=AUTH_PROBE_TIMEOUT_SECONDS) as response:
            if not 200 <= int(response.status) < 300:
                return "unavailable"
            data = response.read(16 * 1024)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return "invalid" if exc.code in {401, 403} else "unavailable"
    except (urllib.error.URLError, TimeoutError, OSError):
        return "unavailable"
    try:
        decoded = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "unavailable"
    if not isinstance(decoded, dict) or decoded.get("id") != "nodo-gateway-auth-probe" or not isinstance(decoded.get("result"), dict):
        return "unavailable"
    return "valid"


@app.post("/mcp")
async def proxy_mcp(request: Request) -> Response:
    # Header-only format checks are cheap; authenticate and admit before consuming
    # attacker-controlled request bytes.
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().casefold()
    if content_type != "application/json":
        return JSONResponse({"error": "Content-Type must be application/json."}, status_code=415)
    authorization = request.headers.get("authorization", "")
    auth_parts = authorization.split()
    if len(auth_parts) != 2 or auth_parts[0].casefold() != "bearer" or len(auth_parts[1]) > 256:
        return JSONResponse({"error": "A delegated NODO bearer token is required."}, status_code=401)
    authorization = f"Bearer {auth_parts[1]}"
    length_header = request.headers.get("content-length")
    if length_header is not None:
        if not length_header.isascii() or not length_header.isdigit():
            return JSONResponse({"error": "Invalid Content-Length header."}, status_code=400)
        if int(length_header) > MAX_BODY_BYTES:
            return JSONResponse({"error": "MCP request body exceeds the 2 MiB limit."}, status_code=413)
    if not _gateway_global_rate_limiter.allow("nodo-mcp-gateway-global-admission"):
        return JSONResponse({"error": "NODO MCP gateway global rate limit exceeded."}, status_code=429, headers={"Retry-After": "1"})
    if not _gateway_rate_limiter.allow(authorization):
        return JSONResponse({"error": "NODO MCP gateway credential rate limit exceeded."}, status_code=429, headers={"Retry-After": "1"})
    if not _gateway_concurrency.try_acquire():
        return JSONResponse({"error": "NODO MCP gateway is at its concurrent request limit."}, status_code=503, headers={"Retry-After": "1"})

    try:
        auth_state = await asyncio.to_thread(_verify_delegated_bearer, authorization)
        if auth_state == "invalid":
            return JSONResponse({"error": "NODO delegated credential is invalid or revoked."}, status_code=401)
        if auth_state != "valid":
            return JSONResponse({"error": "NODO local MCP authentication probe is unavailable."}, status_code=503)

        body_buffer = bytearray()
        stream = request.stream().__aiter__()
        body_deadline = time.monotonic() + BODY_READ_TIMEOUT_SECONDS
        while True:
            try:
                remaining = body_deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                chunk = await asyncio.wait_for(stream.__anext__(), timeout=remaining)
            except StopAsyncIteration:
                break
            except asyncio.TimeoutError:
                return JSONResponse({"error": "Timed out while receiving the MCP request body."}, status_code=408)
            if len(body_buffer) + len(chunk) > MAX_BODY_BYTES:
                return JSONResponse({"error": "MCP request body exceeds the 2 MiB limit."}, status_code=413)
            body_buffer.extend(chunk)
        if not body_buffer:
            return JSONResponse({"error": "MCP request body is empty."}, status_code=400)

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": authorization,
        }
        protocol = request.headers.get("mcp-protocol-version")
        if protocol:
            headers["MCP-Protocol-Version"] = protocol
        outbound = urllib.request.Request(UPSTREAM, data=bytes(body_buffer), headers=headers, method="POST")

        def send() -> tuple[int, str, bytes, str | None]:
            try:
                with open_fixed(outbound, timeout=TIMEOUT_SECONDS) as response:
                    return response.status, response.headers.get("content-type", "application/json"), response.read(MAX_BODY_BYTES + 1), response.headers.get("mcp-protocol-version")
            except urllib.error.HTTPError as exc:
                return exc.code, exc.headers.get("content-type", "application/json"), exc.read(MAX_BODY_BYTES + 1), exc.headers.get("mcp-protocol-version")

        try:
            status, media_type, data, protocol_version = await asyncio.to_thread(send)
        except (urllib.error.URLError, TimeoutError, OSError):
            return JSONResponse({"error": "NODO local MCP endpoint is unavailable."}, status_code=503)
        if len(data) > MAX_BODY_BYTES:
            return JSONResponse({"error": "NODO MCP response exceeded the 2 MiB gateway limit."}, status_code=502)
        response_headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if protocol_version:
            response_headers["MCP-Protocol-Version"] = protocol_version
        return Response(content=data, status_code=status, media_type=media_type.split(";", 1)[0], headers=response_headers)
    finally:
        _gateway_concurrency.release()


@app.get("/mcp")
async def mcp_get_not_supported() -> Response:
    # Stateless JSON responses are used; no SSE stream is opened. This also
    # keeps Cloudflare Quick Tunnels compatible (they do not carry SSE).
    return JSONResponse({"error": "NODO uses stateless MCP JSON responses; GET/SSE is not enabled."}, status_code=405, headers={"Allow": "POST"})


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "nodo-remote-mcp-gateway", "status": "ready", "exposed_path": "/mcp"}


def main() -> None:
    host = os.getenv("NODO_MCP_GATEWAY_HOST", "127.0.0.1").strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise SystemExit("NODO_MCP_GATEWAY_HOST must be a loopback IP address.") from exc
    if not address.is_loopback:
        raise SystemExit("NODO Remote MCP Gateway refuses to bind to a non-loopback address.")
    try:
        port = int(os.getenv("NODO_MCP_GATEWAY_PORT", "8766"))
    except ValueError as exc:
        raise SystemExit("NODO_MCP_GATEWAY_PORT must be an integer.") from exc
    if not 1 <= port <= 65535:
        raise SystemExit("NODO_MCP_GATEWAY_PORT must be between 1 and 65535.")
    print(f"NODO Remote MCP Gateway: http://{host}:{port}/mcp (loopback only)", flush=True)
    print(f"Forwarding MCP only to {UPSTREAM}; dashboard/admin API are not proxied.", flush=True)
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False)


if __name__ == "__main__":
    main()
