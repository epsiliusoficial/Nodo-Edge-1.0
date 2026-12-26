"""Governed, metadata-only LLM dispatch for explicitly authorized API calls.

OpenAI Responses/Chat Completions and Anthropic Messages are built in. Other providers
can be integrated by a host adapter in a future release. Prompts and completions are
never persisted. Provider credentials are read only from process environment.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import json
import os
import re
import sqlite3
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import ipaddress
import threading
import unicodedata
from collections import OrderedDict
from contextlib import contextmanager, nullcontext
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler

from .operator_secrets import is_self_registered
from . import ai_providers, net_policy
from .config import secure_private_directory, secure_private_file
from .token_counting import ProviderTokenCounter
from .sqlite_utils import connect_sqlite


class ExecutionEngineError(ValueError):
    """Safe validation, routing or idempotency error."""


class _PinnedHTTPSHandler(HTTPSHandler):
    """Connect to the address that was validated, for requests marked ``nodo_pin``."""

    def https_open(self, req: Request) -> Any:
        if not getattr(req, "nodo_pin", False):
            return super().https_open(req)
        parsed = urlsplit(req.full_url)
        port = parsed.port or 443
        address = net_policy.resolve_destination(parsed.hostname or "", port)
        req.host, req._tunnel_host = parsed.netloc, None  # direct: a proxy would resolve again
        return self.do_open(
            lambda _host, timeout=30.0, **_kwargs: net_policy.PinnedHTTPSConnection(parsed.hostname, address, port, timeout), req,
        )


class ProviderDispatchError(RuntimeError):
    def __init__(self, code: str, *, status_code: int | None = None, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code
        self.retryable = retryable


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
_PROVIDER_KEYS = ai_providers.CREDENTIAL_ENV
_PROVIDER_CHECK = "CHECK(provider IN (" + ",".join(f"'{name}'" for name in sorted(ai_providers.PROVIDERS)) + "))"
_PROVIDER_ALIASES = {"openai": "openai", "openai api": "openai", "anthropic": "anthropic", "claude": "anthropic", "ollama": "ollama", "local ollama": "ollama", "openai-compatible": "openai-compatible", "openai compatible": "openai-compatible", "compatible": "openai-compatible"}
_RETRYABLE_HTTP = {429, 500, 502, 503, 504}
_MAX_REQUEST_BYTES = 96 * 1024
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_ANTHROPIC_API_VERSION = "2026-10-21"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _valid_model(value: Any) -> str:
    if not isinstance(value, str) or not _MODEL_RE.fullmatch(value.strip()):
        raise ExecutionEngineError("model must be a short provider model identifier.")
    return value.strip()


def _valid_text(value: Any, field: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExecutionEngineError(f"{field} must be a non-empty string.")
    clean = value.strip()
    if len(clean.encode("utf-8")) > maximum:
        raise ExecutionEngineError(f"{field} exceeds its {maximum}-byte limit.")
    return clean


def _json_bytes(value: dict[str, Any]) -> bytes:
    try:
        data = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ExecutionEngineError("Request contains unsupported JSON values.") from exc
    if len(data) > _MAX_REQUEST_BYTES:
        raise ExecutionEngineError("Serialized provider request exceeds 96 KiB.")
    return data


class ExecutionEngineService:
    """Explicit single-request dispatcher with bounded retries and idempotency.

    The service does not expose provider keys, store prompt/output data, enable model
    tools, or follow redirects. It never retries ambiguous network timeouts because
    a timed-out request may already have been billed by the provider.
    """

    PROVIDERS = ai_providers.PROVIDERS

    def __init__(self, database: Path | str, *, max_concurrent_per_provider: int | None = None,
                 requests_per_minute_per_provider: int | None = None,
                 max_concurrent_per_owner: int | None = None,
                 circuit_failure_threshold: int | None = None,
                 circuit_cooldown_seconds: int | None = None) -> None:
        if max_concurrent_per_provider is None:
            try:
                max_concurrent_per_provider = int(os.environ.get("NODO_PROVIDER_MAX_CONCURRENT_PER_PROVIDER", "3"))
            except ValueError as exc:
                raise ValueError("NODO_PROVIDER_MAX_CONCURRENT_PER_PROVIDER must be an integer.") from exc
        if requests_per_minute_per_provider is None:
            try:
                requests_per_minute_per_provider = int(os.environ.get("NODO_PROVIDER_REQUESTS_PER_MINUTE", "120"))
            except ValueError as exc:
                raise ValueError("NODO_PROVIDER_REQUESTS_PER_MINUTE must be an integer.") from exc
        if max_concurrent_per_owner is None:
            try:
                max_concurrent_per_owner = int(os.environ.get("NODO_PROVIDER_MAX_CONCURRENT_PER_OWNER", "2"))
            except ValueError as exc:
                raise ValueError("NODO_PROVIDER_MAX_CONCURRENT_PER_OWNER must be an integer.") from exc
        if circuit_failure_threshold is None:
            try:
                circuit_failure_threshold = int(os.environ.get("NODO_PROVIDER_CIRCUIT_FAILURE_THRESHOLD", "5"))
            except ValueError as exc:
                raise ValueError("NODO_PROVIDER_CIRCUIT_FAILURE_THRESHOLD must be an integer.") from exc
        if circuit_cooldown_seconds is None:
            try:
                circuit_cooldown_seconds = int(os.environ.get("NODO_PROVIDER_CIRCUIT_COOLDOWN_SECONDS", "30"))
            except ValueError as exc:
                raise ValueError("NODO_PROVIDER_CIRCUIT_COOLDOWN_SECONDS must be an integer.") from exc
        self.database = Path(database).expanduser()
        self._worker_id = uuid.uuid4().hex
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Execution Engine database cannot be a symbolic link.")
        if isinstance(max_concurrent_per_provider, bool) or not isinstance(max_concurrent_per_provider, int) or not 1 <= max_concurrent_per_provider <= 16:
            raise ValueError("max_concurrent_per_provider must be from 1 to 16.")
        if isinstance(requests_per_minute_per_provider, bool) or not isinstance(requests_per_minute_per_provider, int) or not 1 <= requests_per_minute_per_provider <= 10000:
            raise ValueError("requests_per_minute_per_provider must be from 1 to 10000.")
        if isinstance(max_concurrent_per_owner, bool) or not isinstance(max_concurrent_per_owner, int) or not 1 <= max_concurrent_per_owner <= 16:
            raise ValueError("max_concurrent_per_owner must be from 1 to 16.")
        if isinstance(circuit_failure_threshold, bool) or not isinstance(circuit_failure_threshold, int) or not 2 <= circuit_failure_threshold <= 20:
            raise ValueError("circuit_failure_threshold must be from 2 to 20.")
        if isinstance(circuit_cooldown_seconds, bool) or not isinstance(circuit_cooldown_seconds, int) or not 1 <= circuit_cooldown_seconds <= 600:
            raise ValueError("circuit_cooldown_seconds must be from 1 to 600.")
        self.max_concurrent_per_provider = max_concurrent_per_provider
        self.requests_per_minute_per_provider = requests_per_minute_per_provider
        self.max_concurrent_per_owner = max_concurrent_per_owner
        self.circuit_failure_threshold = circuit_failure_threshold
        self.circuit_cooldown_seconds = circuit_cooldown_seconds
        self._opener = build_opener(_NoRedirect(), _PinnedHTTPSHandler(context=ssl.create_default_context()))
        # Short-lived completion reuse is memory-only, owner-scoped and opt-in via Ahorro.
        # Prompts are never retained; cache keys are HMAC digests. Responses are rejected
        # when they look credential-bearing and are bounded by TTL, item count and bytes.
        self._response_cache_lock = threading.RLock()
        self._response_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._response_cache_flights: dict[str, dict[str, Any]] = {}
        self._response_cache_enabled = False
        self._response_cache_ttl_seconds = 180
        self._response_cache_max_items = 48
        self._response_cache_max_bytes = 8 * 1024 * 1024
        # Prevent one principal from monopolizing the shared in-process cache.
        self._response_cache_max_owner_items = 12
        self._response_cache_max_owner_bytes = 2 * 1024 * 1024
        self._response_cache_bytes = 0
        self._response_cache_stats = {"hits": 0, "misses": 0, "provider_requests_avoided": 0,
            "input_tokens_avoided": 0, "output_tokens_avoided": 0, "rejected_sensitive": 0,
            "rejected_personal_data": 0, "sensitive_prompt_bypasses": 0,
            "personal_data_prompt_bypasses": 0, "evictions": 0, "owner_evictions": 0,
            "coalesced_waits": 0, "canonical_json_hits": 0, "unicode_normalized_hits": 0,
            "volatile_bypasses": 0}
        # Optional append-only activity sink wired by the API composition root.
        # Prompts and completions are never passed to this recorder.
        self.viewcode = None
        self._provider_credential_resolver = None
        self._init_db()
        secure_private_file(self.database)

    _CACHE_SECRET_RE = re.compile(
        r"(?i)(?:\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|authorization)\b\s*[:=]\s*[^\s,;]+|\bbearer\s+[A-Za-z0-9._~+/=-]{12,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
    )
    # Conservative privacy guard. It intentionally accepts false positives rather
    # than retaining likely personal/payment data in a reusable response cache.
    _CACHE_EMAIL_RE = re.compile(r"(?i)(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])")
    _CACHE_PHONE_RE = re.compile(r"(?<!\w)(?:\+\d{1,3}[ .()-]?)?\(?\d{2,4}\)?[ .-]\d{3,4}[ .-]\d{3,4}(?!\w)")
    _CACHE_IBAN_RE = re.compile(r"(?i)\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
    _CACHE_DNI_RE = re.compile(r"(?i)\b(?:dni|documento|national id|identification number)\s*[:#]?\s*\d{7,9}\b")
    _CACHE_HOME_PATH_RE = re.compile(r"(?i)(?:[A-Z]:\\(?:[^\\/\s]+\\)+[^\\/\s]*|\\\\[^\\/\s]+\\[^\\/\s]+|/home/[^/\s]+|/Users/[^/\s]+)")
    _CACHE_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

    def configure_response_cache(self, enabled: bool, ttl_seconds: int = 180) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ValueError("response cache enabled must be boolean.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 900:
            raise ValueError("response cache TTL must be from 30 to 900 seconds.")
        with self._response_cache_lock:
            self._response_cache_enabled = enabled
            self._response_cache_ttl_seconds = ttl_seconds
            if not enabled:
                self._response_cache.clear()
                self._response_cache_bytes = 0
        return self.response_cache_report()

    @classmethod
    def _cache_content_safety_reason(cls, *values: str) -> str | None:
        for value in values:
            if not isinstance(value, str):
                return "invalid_content"
            if cls._CACHE_SECRET_RE.search(value):
                return "credential_or_secret"
            if (cls._CACHE_EMAIL_RE.search(value) or cls._CACHE_PHONE_RE.search(value)
                    or cls._CACHE_IBAN_RE.search(value) or cls._CACHE_DNI_RE.search(value)
                    or cls._CACHE_HOME_PATH_RE.search(value)):
                return "personal_or_payment_data"
            for candidate in cls._CACHE_CARD_RE.findall(value):
                digits = re.sub(r"\D", "", candidate)
                if 13 <= len(digits) <= 19:
                    checksum = 0
                    parity = len(digits) % 2
                    for index, char in enumerate(digits):
                        digit = int(char)
                        if index % 2 == parity:
                            digit *= 2
                            if digit > 9:
                                digit -= 9
                        checksum += digit
                    if checksum % 10 == 0:
                        return "personal_or_payment_data"
        return None

    @classmethod
    def _cache_content_is_safe(cls, *values: str) -> bool:
        return cls._cache_content_safety_reason(*values) is None

    @staticmethod
    def _canonical_cache_text(value: str, *, json_value: bool = False) -> tuple[str, str]:
        """Canonicalize only transformations that preserve request meaning.

        Text prompts receive Unicode NFC and newline normalization only. JSON-mode
        prompts that are themselves valid JSON also receive deterministic object-key
        ordering/whitespace normalization. We deliberately do not fuzzy-match paraphrases.
        """
        normalized = unicodedata.normalize("NFC", value.replace("\r\n", "\n").replace("\r", "\n"))
        if json_value:
            try:
                parsed = json.loads(normalized)
            except (TypeError, json.JSONDecodeError):
                pass
            else:
                canonical = json.dumps(parsed, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
                return canonical, ("json_canonical" if canonical != value else "exact")
        return normalized, ("unicode_nfc" if normalized != value else "exact")

    _VOLATILE_CACHE_RE = re.compile(
        r"(?i)(\b(today|today's|tomorrow|yesterday|tonight|this morning|this afternoon|this evening|now|right now|as of|current|currently|latest|breaking|this week|next week|last week|this month|next month|this year|live|real.?time|weather|forecast|stock price|exchange rate|news|price today|search the web|browse the web|look up online|hoy|mañana|ayer|esta mañana|esta tarde|esta noche|ahora|actual|actualmente|últim[oa]s?|reciente|en vivo|tiempo real|clima|pronóstico|cotización|precio actual|noticias|tipo de cambio|buscar en internet|buscar en la web)\b)"
    )

    @classmethod
    def _cache_prompt_is_volatile(cls, *values: str) -> bool:
        return any(cls._VOLATILE_CACHE_RE.search(value or "") for value in values)

    def _response_cache_owner_scope(self, owner: str) -> str:
        return hmac.new(self._idempotency_key, b"nodo-response-cache-owner\0" + owner[:120].encode("utf-8"), hashlib.sha256).hexdigest()

    def _response_cache_key(self, owner: str, request_digest: str) -> str:
        material = f"{self._response_cache_owner_scope(owner)}\0{request_digest}".encode("utf-8")
        return hmac.new(self._idempotency_key, b"nodo-response-cache\0" + material, hashlib.sha256).hexdigest()

    def _provider_cache_fingerprint(self, targets: list[tuple[str, str]]) -> str:
        """Bind a cache entry to the actual provider endpoint/config without storing secrets."""
        provider, _model = targets[0]
        env_names = {
            "openai": ("OPENAI_API_KEY",),
            "anthropic": ("ANTHROPIC_API_KEY",),
            "openai-compatible": ("NODO_OPENAI_COMPATIBLE_BASE_URL", "NODO_OPENAI_COMPATIBLE_API_KEY"),
            "ollama": ("NODO_OLLAMA_ENABLED", "NODO_OLLAMA_PORT", "NODO_OLLAMA_NUM_CTX"),
        }.get(provider, ())
        values = {name: os.environ.get(name, "") for name in env_names}
        if provider == "anthropic":
            values["ANTHROPIC_API_VERSION"] = _ANTHROPIC_API_VERSION
        material = json.dumps(values, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._idempotency_key, b"nodo-provider-cache-config-v1\0" + material, hashlib.sha256).hexdigest()

    def _response_cache_digest(self, *, prompt: str, system_prompt: str, targets: list[tuple[str, str]],
                               max_output_tokens: int, openai_api: str, output_format: str,
                               required_terms: list[str], forbidden_terms: list[str]) -> tuple[str, str]:
        canonical_prompt, prompt_mode = self._canonical_cache_text(prompt, json_value=(output_format == "json"))
        canonical_system, _ = self._canonical_cache_text(system_prompt)
        material = json.dumps({
            "prompt": canonical_prompt, "system_prompt": canonical_system, "targets": targets,
            "max_output_tokens": max_output_tokens, "openai_api": openai_api,
            "output_format": output_format, "required_terms": required_terms,
            "forbidden_terms": forbidden_terms,
            "provider_runtime_fingerprint": self._provider_cache_fingerprint(targets),
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._idempotency_key, b"nodo-cache-equivalence-v1\0" + material, hashlib.sha256).hexdigest()
        return digest, prompt_mode

    def _prune_response_cache_locked(self, now: float | None = None) -> None:
        current = time.time() if now is None else now
        for key, item in list(self._response_cache.items()):
            if float(item.get("expires_at", 0)) <= current:
                self._response_cache.pop(key, None)
                self._response_cache_bytes = max(0, self._response_cache_bytes - int(item.get("size_bytes", 0)))

    @contextmanager
    def _response_cache_flight(self, key: str):
        """Coalesce concurrent identical requests for the same owner-scoped cache key.

        The first caller performs the provider request. Followers wait, then re-check
        the cache and reuse the completion if the leader stored an accepted result.
        If the leader fails or declines caching, a follower may proceed with its own
        provider request; ambiguous failures are never replayed as cached answers.
        """
        with self._response_cache_lock:
            flight = self._response_cache_flights.get(key)
            if flight is None:
                flight = {"lock": threading.Lock(), "users": 0}
                self._response_cache_flights[key] = flight
            else:
                self._response_cache_stats["coalesced_waits"] += 1
            flight["users"] += 1
        acquired = False
        try:
            flight["lock"].acquire()
            acquired = True
            yield
        finally:
            if acquired:
                flight["lock"].release()
            with self._response_cache_lock:
                flight["users"] = max(0, int(flight["users"]) - 1)
                if flight["users"] == 0 and self._response_cache_flights.get(key) is flight:
                    self._response_cache_flights.pop(key, None)

    def _get_response_cache(self, key: str) -> dict[str, Any] | None:
        with self._response_cache_lock:
            self._prune_response_cache_locked()
            if not self._response_cache_enabled:
                return None
            item = self._response_cache.get(key)
            if item is None:
                self._response_cache_stats["misses"] += 1
                return None
            self._response_cache.move_to_end(key)
            self._response_cache_stats["hits"] += 1
            self._response_cache_stats["provider_requests_avoided"] += 1
            self._response_cache_stats["input_tokens_avoided"] += int(item.get("input_tokens", 0) or 0)
            self._response_cache_stats["output_tokens_avoided"] += int(item.get("output_tokens", 0) or 0)
            return {**item, "age_seconds": max(0, int(time.time() - float(item["created_at"]))) }

    def _store_response_cache(self, key: str, *, owner: str, completion: str, provider: str, model: str,
                              input_tokens: int | None, output_tokens: int | None,
                              finish_reason: str | None, quality_gate: dict[str, Any]) -> bool:
        safety_reason = self._cache_content_safety_reason(completion)
        if safety_reason is not None or len(completion.encode("utf-8")) > 512 * 1024:
            with self._response_cache_lock:
                if safety_reason == "personal_or_payment_data":
                    self._response_cache_stats["rejected_personal_data"] += 1
                else:
                    self._response_cache_stats["rejected_sensitive"] += 1
            return False
        payload_bytes = len(completion.encode("utf-8"))
        if payload_bytes > self._response_cache_max_bytes:
            return False
        now = time.time()
        owner_scope = self._response_cache_owner_scope(owner)
        item = {"completion": completion, "provider": provider, "model": model,
                "owner_scope": owner_scope,
                "input_tokens": int(input_tokens or 0), "output_tokens": int(output_tokens or 0),
                "finish_reason": finish_reason, "quality_gate": quality_gate,
                "created_at": now, "expires_at": now + self._response_cache_ttl_seconds,
                "size_bytes": payload_bytes}
        with self._response_cache_lock:
            if not self._response_cache_enabled:
                return False
            previous = self._response_cache.pop(key, None)
            if previous:
                self._response_cache_bytes = max(0, self._response_cache_bytes - int(previous.get("size_bytes", 0)))
            # First enforce the per-principal quota, evicting only that principal's LRU entries.
            owner_entries = [(cache_key, cache_item) for cache_key, cache_item in self._response_cache.items()
                             if cache_item.get("owner_scope") == owner_scope]
            owner_bytes = sum(int(cache_item.get("size_bytes", 0)) for _, cache_item in owner_entries)
            while owner_entries and (len(owner_entries) >= self._response_cache_max_owner_items
                                     or owner_bytes + payload_bytes > self._response_cache_max_owner_bytes):
                evict_key, evicted = owner_entries.pop(0)
                self._response_cache.pop(evict_key, None)
                evicted_size = int(evicted.get("size_bytes", 0))
                owner_bytes = max(0, owner_bytes - evicted_size)
                self._response_cache_bytes = max(0, self._response_cache_bytes - evicted_size)
                self._response_cache_stats["owner_evictions"] += 1
                self._response_cache_stats["evictions"] += 1
            while self._response_cache and (len(self._response_cache) >= self._response_cache_max_items or self._response_cache_bytes + payload_bytes > self._response_cache_max_bytes):
                _, evicted = self._response_cache.popitem(last=False)
                self._response_cache_bytes = max(0, self._response_cache_bytes - int(evicted.get("size_bytes", 0)))
                self._response_cache_stats["evictions"] += 1
            self._response_cache[key] = item
            self._response_cache_bytes += payload_bytes
            return True

    def response_cache_report(self) -> dict[str, Any]:
        with self._response_cache_lock:
            self._prune_response_cache_locked()
            return {"schema": "nodo.ai-response-cache.report.v2", "enabled": self._response_cache_enabled,
                    "ttl_seconds": self._response_cache_ttl_seconds, "entries": len(self._response_cache),
                    "bytes": self._response_cache_bytes, "max_entries": self._response_cache_max_items,
                    "max_bytes": self._response_cache_max_bytes,
                    "max_owner_entries": self._response_cache_max_owner_items,
                    "max_owner_bytes": self._response_cache_max_owner_bytes,
                    "metrics": dict(self._response_cache_stats),
                    "matching": {"mode": "semantic_safe_canonical_equivalence", "unicode": "NFC and newline normalization",
                                 "json": "object-key order and insignificant JSON whitespace canonicalized in JSON mode",
                                 "fuzzy_paraphrase_matching": False, "volatile_prompts": "bypassed",
                                 "provider_runtime_config": "HMAC fingerprint; secrets and endpoint configuration are not exposed"},
                    "privacy": "owner-scoped HMAC keys and per-owner quotas; completions only in bounded process memory; no prompt or response cache is persisted; credential, email, phone, IBAN, DNI-labelled and home-directory data are rejected"}

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS ai_execution_runs(
                run_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                request_sha256 TEXT NOT NULL,
                owner TEXT NOT NULL DEFAULT 'unknown',
                status TEXT NOT NULL CHECK(status IN ('running','completed','failed','interrupted')),
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                attempts_json TEXT NOT NULL,
                elapsed_ms REAL,
                input_tokens INTEGER,
                output_tokens INTEGER,
                usage_json TEXT NOT NULL DEFAULT '{}',
                finish_reason TEXT,
                error_code TEXT,
                delivery_status TEXT NOT NULL DEFAULT 'unknown' CHECK(delivery_status IN ('unknown','accepted','needs_review')),
                quality_gate_passed INTEGER NOT NULL DEFAULT 0 CHECK(quality_gate_passed IN (0,1)),
                worker_id TEXT,
                lease_expires_at TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            )""")
            # Additive migration for databases created by v0.51.0 builds before owner isolation.
            columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_execution_runs)")}
            if "owner" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN owner TEXT NOT NULL DEFAULT 'unknown'")
            if "delivery_status" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN delivery_status TEXT NOT NULL DEFAULT 'unknown'")
            if "quality_gate_passed" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN quality_gate_passed INTEGER NOT NULL DEFAULT 0")
            if "worker_id" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN worker_id TEXT")
            if "lease_expires_at" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN lease_expires_at TEXT")
            if "usage_json" not in columns:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN usage_json TEXT NOT NULL DEFAULT '{}'")
            if "reserved_tokens" not in {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_execution_runs)")}:
                conn.execute("ALTER TABLE ai_execution_runs ADD COLUMN reserved_tokens INTEGER NOT NULL DEFAULT 0")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_execution_lease ON ai_execution_runs(status,lease_expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_execution_created ON ai_execution_runs(created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_execution_owner_created ON ai_execution_runs(owner,created_at DESC)")
            conn.execute("CREATE TABLE IF NOT EXISTS ai_execution_meta(meta_key TEXT PRIMARY KEY, meta_value TEXT NOT NULL)")
            conn.execute(f"""CREATE TABLE IF NOT EXISTS ai_provider_slots(
                slot_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL {_PROVIDER_CHECK},
                run_id TEXT NOT NULL,
                worker_id TEXT NOT NULL,
                owner TEXT NOT NULL DEFAULT 'unknown',
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )""")
            slot_columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_provider_slots)")}
            if "owner" not in slot_columns:
                conn.execute("ALTER TABLE ai_provider_slots ADD COLUMN owner TEXT NOT NULL DEFAULT 'unknown'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_slots_active ON ai_provider_slots(provider,expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_slots_owner ON ai_provider_slots(provider,owner,expires_at)")
            conn.execute(f"""CREATE TABLE IF NOT EXISTS ai_provider_request_events(
                event_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL {_PROVIDER_CHECK},
                created_at REAL NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_events_window ON ai_provider_request_events(provider,created_at)")
            conn.execute(f"""CREATE TABLE IF NOT EXISTS ai_provider_circuit_failures(
                event_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL {_PROVIDER_CHECK},
                created_at REAL NOT NULL,
                error_code TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_circuit_failures_window ON ai_provider_circuit_failures(provider,created_at)")
            conn.execute(f"""CREATE TABLE IF NOT EXISTS ai_provider_circuits(
                provider TEXT PRIMARY KEY {_PROVIDER_CHECK},
                open_until REAL NOT NULL DEFAULT 0,
                failure_count INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT,
                probe_slot_id TEXT,
                updated_at REAL NOT NULL
            )""")
            # Rebuild legacy provider-governor tables whose CHECK constraints allowed only API vendors.
            # The tables have no foreign keys; rows are copied transactionally and indexes recreated below.
            provider_tables = {
                "ai_provider_slots": f"slot_id TEXT PRIMARY KEY, provider TEXT NOT NULL {_PROVIDER_CHECK}, run_id TEXT NOT NULL, worker_id TEXT NOT NULL, owner TEXT NOT NULL DEFAULT 'unknown', created_at REAL NOT NULL, expires_at REAL NOT NULL",
                "ai_provider_request_events": f"event_id TEXT PRIMARY KEY, provider TEXT NOT NULL {_PROVIDER_CHECK}, created_at REAL NOT NULL",
                "ai_provider_circuit_failures": f"event_id TEXT PRIMARY KEY, provider TEXT NOT NULL {_PROVIDER_CHECK}, created_at REAL NOT NULL, error_code TEXT NOT NULL",
                "ai_provider_circuits": f"provider TEXT PRIMARY KEY {_PROVIDER_CHECK}, open_until REAL NOT NULL DEFAULT 0, failure_count INTEGER NOT NULL DEFAULT 0, last_error_code TEXT, probe_slot_id TEXT, updated_at REAL NOT NULL",
            }
            for table_name, columns_sql in provider_tables.items():
                table_sql_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table_name,)).fetchone()
                if table_sql_row and _PROVIDER_CHECK not in str(table_sql_row[0]):
                    legacy_name = table_name + "_legacy_providers"
                    conn.execute(f"ALTER TABLE {table_name} RENAME TO {legacy_name}")
                    conn.execute(f"CREATE TABLE {table_name} ({columns_sql})")
                    names = ",".join(str(row[1]) for row in conn.execute(f"PRAGMA table_info({table_name})"))
                    conn.execute(f"INSERT INTO {table_name}({names}) SELECT {names} FROM {legacy_name}")
                    conn.execute(f"DROP TABLE {legacy_name}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_slots_active ON ai_provider_slots(provider,expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_slots_owner ON ai_provider_slots(provider,owner,expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_events_window ON ai_provider_request_events(provider,created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_provider_circuit_failures_window ON ai_provider_circuit_failures(provider,created_at)")

            limits: dict[str, int] = {}
            for name in sorted(ai_providers.PROVIDERS):
                suffix = name.replace("-", "_")
                limits[f"governor_concurrency_{suffix}"] = self.max_concurrent_per_provider
                limits[f"governor_rpm_{suffix}"] = self.requests_per_minute_per_provider
                limits[f"governor_owner_concurrency_{suffix}"] = self.max_concurrent_per_owner
                limits[f"governor_circuit_threshold_{suffix}"] = self.circuit_failure_threshold
                limits[f"governor_circuit_cooldown_{suffix}"] = self.circuit_cooldown_seconds
            for meta_key, configured in limits.items():
                saved = conn.execute("SELECT meta_value FROM ai_execution_meta WHERE meta_key=?", (meta_key,)).fetchone()
                if saved is None:
                    conn.execute("INSERT INTO ai_execution_meta(meta_key,meta_value) VALUES(?,?)", (meta_key, str(configured)))
                elif str(saved[0]) != str(configured):
                    raise RuntimeError("All NODO workers sharing this execution database must use identical provider governor limits.")
            # Stale slots can be reclaimed safely because each slot has an expiry
            # beyond the bounded HTTP timeout. Active slots owned by other workers remain.
            conn.execute("DELETE FROM ai_provider_slots WHERE expires_at <= ?", (time.time(),))
            conn.execute("DELETE FROM ai_provider_request_events WHERE created_at < ?", (time.time() - 3600,))
            conn.execute("DELETE FROM ai_provider_circuit_failures WHERE created_at < ?", (time.time() - 300,))
            row = conn.execute("SELECT meta_value FROM ai_execution_meta WHERE meta_key='idempotency_hmac_key'").fetchone()
            if row is None:
                conn.execute("INSERT INTO ai_execution_meta(meta_key,meta_value) VALUES(?,?)", ("idempotency_hmac_key", secrets.token_hex(32)))
                row = conn.execute("SELECT meta_value FROM ai_execution_meta WHERE meta_key='idempotency_hmac_key'").fetchone()
            self._idempotency_key = bytes.fromhex(str(row[0]))
            # Only reclaim expired leases. Starting another API worker must never
            # interrupt a request that is still running in a different process.
            conn.execute("UPDATE ai_execution_runs SET status='interrupted', error_code='process_interrupted', delivery_status='needs_review', quality_gate_passed=0, completed_at=?, worker_id=NULL, lease_expires_at=NULL WHERE status='running' AND (lease_expires_at IS NULL OR lease_expires_at < ?)", (_now(), _now()))

    def _circuit_snapshot(self, provider: str) -> dict[str, Any]:
        now = time.time()
        with self._connect() as conn:
            row = conn.execute("SELECT open_until,failure_count,last_error_code,probe_slot_id FROM ai_provider_circuits WHERE provider=?", (provider,)).fetchone()
            if row is None:
                return {"state": "closed", "retry_after_seconds": 0, "failure_count": 0, "last_error_code": None}
            open_until = float(row["open_until"] or 0)
            if open_until > now:
                state = "open"
            elif int(row["failure_count"] or 0) >= self.circuit_failure_threshold:
                state = "half_open"
            else:
                state = "closed"
            return {"state": state, "retry_after_seconds": max(0, round(open_until - now, 3)),
                    "failure_count": int(row["failure_count"] or 0), "last_error_code": row["last_error_code"]}

    def _record_provider_outcome(self, provider: str, *, success: bool, error: ProviderDispatchError | None = None,
                                 slot_id: str | None = None) -> None:
        """Update the shared provider circuit; only explicit retryable HTTP failures count."""
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if success:
                conn.execute("DELETE FROM ai_provider_circuit_failures WHERE provider=?", (provider,))
                conn.execute("DELETE FROM ai_provider_circuits WHERE provider=?", (provider,))
            elif error is not None and error.retryable:
                code = str(error.code)[:64]
                conn.execute("INSERT INTO ai_provider_circuit_failures(event_id,provider,created_at,error_code) VALUES(?,?,?,?)",
                             (uuid.uuid4().hex, provider, now, code))
                conn.execute("DELETE FROM ai_provider_circuit_failures WHERE provider=? AND created_at<?", (provider, now - 60.0))
                count = int(conn.execute("SELECT COUNT(*) FROM ai_provider_circuit_failures WHERE provider=? AND created_at>=?", (provider, now - 60.0)).fetchone()[0])
                current = conn.execute("SELECT failure_count FROM ai_provider_circuits WHERE provider=?", (provider,)).fetchone()
                previous_count = int(current[0]) if current else 0
                failure_count = max(count, previous_count + 1)
                open_until = now + self.circuit_cooldown_seconds if failure_count >= self.circuit_failure_threshold else 0.0
                conn.execute("""INSERT INTO ai_provider_circuits(provider,open_until,failure_count,last_error_code,probe_slot_id,updated_at)
                    VALUES(?,?,?,?,NULL,?) ON CONFLICT(provider) DO UPDATE SET open_until=excluded.open_until,
                    failure_count=excluded.failure_count,last_error_code=excluded.last_error_code,probe_slot_id=NULL,updated_at=excluded.updated_at""",
                    (provider, open_until, failure_count, code, now))
            elif slot_id:
                # A non-retryable result during the half-open probe is not proof
                # that the provider recovered. Re-arm the cooldown to avoid a
                # rapid stream of probes (for example, repeated auth failures).
                circuit = conn.execute("SELECT failure_count,open_until FROM ai_provider_circuits WHERE provider=? AND probe_slot_id=?",
                                       (provider, slot_id)).fetchone()
                if circuit and int(circuit["failure_count"] or 0) >= self.circuit_failure_threshold:
                    conn.execute("UPDATE ai_provider_circuits SET open_until=?,probe_slot_id=NULL,updated_at=? WHERE provider=? AND probe_slot_id=?",
                                 (now + self.circuit_cooldown_seconds, now, provider, slot_id))
                else:
                    conn.execute("UPDATE ai_provider_circuits SET probe_slot_id=NULL,updated_at=? WHERE provider=? AND probe_slot_id=?",
                                 (now, provider, slot_id))
            conn.commit()

    def _acquire_provider_slot(self, provider: str, run_id: str, *, deadline: float,
                               owner: str = "unknown") -> tuple[str | None, float]:
        """Acquire shared provider and per-owner capacity plus a rolling RPM token."""
        wait_started = time.monotonic()
        while True:
            now = time.time()
            wait_hint = 0.05
            slot_id = uuid.uuid4().hex
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM ai_provider_slots WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM ai_provider_request_events WHERE created_at < ?", (now - 3600,))
                circuit = conn.execute("SELECT open_until,failure_count,probe_slot_id FROM ai_provider_circuits WHERE provider=?", (provider,)).fetchone()
                circuit_open = bool(circuit and float(circuit["open_until"] or 0) > now)
                half_open = bool(circuit and not circuit_open and int(circuit["failure_count"] or 0) >= self.circuit_failure_threshold)
                probe_busy = bool(half_open and circuit["probe_slot_id"] and conn.execute(
                    "SELECT 1 FROM ai_provider_slots WHERE slot_id=? AND expires_at>?", (circuit["probe_slot_id"], now)).fetchone())
                active = int(conn.execute("SELECT COUNT(*) FROM ai_provider_slots WHERE provider=? AND expires_at>?", (provider, now)).fetchone()[0])
                owner_active = int(conn.execute("SELECT COUNT(*) FROM ai_provider_slots WHERE provider=? AND owner=? AND expires_at>?", (provider, owner, now)).fetchone()[0])
                recent = int(conn.execute("SELECT COUNT(*) FROM ai_provider_request_events WHERE provider=? AND created_at>?", (provider, now - 60.0)).fetchone()[0])
                if not circuit_open and not probe_busy and active < self.max_concurrent_per_provider and owner_active < self.max_concurrent_per_owner and recent < self.requests_per_minute_per_provider:
                    conn.execute("INSERT INTO ai_provider_slots(slot_id,provider,run_id,worker_id,owner,created_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                                 (slot_id, provider, run_id, self._worker_id, owner, now, now + 240.0))
                    conn.execute("INSERT INTO ai_provider_request_events(event_id,provider,created_at) VALUES(?,?,?)", (uuid.uuid4().hex, provider, now))
                    if half_open:
                        conn.execute("UPDATE ai_provider_circuits SET probe_slot_id=?,updated_at=? WHERE provider=?", (slot_id, now, provider))
                    conn.commit()
                    return slot_id, round((time.monotonic() - wait_started) * 1000, 3)
                if circuit_open:
                    wait_hint = max(0.05, float(circuit["open_until"]) - now)
                elif recent >= self.requests_per_minute_per_provider:
                    oldest = conn.execute("SELECT MIN(created_at) FROM ai_provider_request_events WHERE provider=? AND created_at>?", (provider, now - 60.0)).fetchone()[0]
                    if oldest is not None:
                        wait_hint = max(0.05, float(oldest) + 60.05 - now)
                conn.commit()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, round((time.monotonic() - wait_started) * 1000, 3)
            time.sleep(min(wait_hint, remaining, 0.25))

    def _release_provider_slot(self, slot_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM ai_provider_slots WHERE slot_id=? AND worker_id=?", (slot_id, self._worker_id))
            conn.execute("UPDATE ai_provider_circuits SET probe_slot_id=NULL,updated_at=? WHERE probe_slot_id=?", (time.time(), slot_id))

    def governor_status(self) -> dict[str, Any]:
        """Return aggregate provider capacity and circuit state, without principal data."""
        now = time.time()
        providers: list[dict[str, Any]] = []
        with self._connect() as conn:
            conn.execute("DELETE FROM ai_provider_slots WHERE expires_at <= ?", (now,))
            for provider in sorted(self.PROVIDERS):
                active = int(conn.execute("SELECT COUNT(*) FROM ai_provider_slots WHERE provider=? AND expires_at>?", (provider, now)).fetchone()[0])
                recent = int(conn.execute("SELECT COUNT(*) FROM ai_provider_request_events WHERE provider=? AND created_at>?", (provider, now - 60.0)).fetchone()[0])
                circuit_row = conn.execute("SELECT open_until,failure_count,last_error_code FROM ai_provider_circuits WHERE provider=?", (provider,)).fetchone()
                if circuit_row is None:
                    circuit_state, retry_after, failures, last_error = "closed", 0, 0, None
                else:
                    open_until = float(circuit_row["open_until"] or 0)
                    failures = int(circuit_row["failure_count"] or 0)
                    circuit_state = "open" if open_until > now else ("half_open" if failures >= self.circuit_failure_threshold else "closed")
                    retry_after = max(0, round(open_until - now, 3))
                    last_error = circuit_row["last_error_code"]
                providers.append({
                    "provider": provider, "active_slots": active, "max_concurrent": self.max_concurrent_per_provider,
                    "max_concurrent_per_owner": self.max_concurrent_per_owner,
                    "dispatch_admissions_last_60_seconds": recent,
                    "dispatch_admissions_per_minute_limit": self.requests_per_minute_per_provider,
                    "available_slots": max(0, self.max_concurrent_per_provider - active),
                    "remaining_dispatch_admissions_in_window": max(0, self.requests_per_minute_per_provider - recent),
                    "circuit": {"state": circuit_state, "retry_after_seconds": retry_after, "failure_count": failures,
                                "failure_threshold": self.circuit_failure_threshold, "cooldown_seconds": self.circuit_cooldown_seconds,
                                "last_error_code": last_error},
                })
        return {"schema": "nodo.ai-provider-governor.v2", "coordination": "shared_sqlite", "providers": providers}

    def routing_observations(self, owner: Any, *, window_days: int = 90, limit: int = 5000) -> list[dict[str, Any]]:
        """Return aggregate, owner-scoped provider/model evidence without prompts or completions."""
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120 or any(ord(ch) < 32 for ch in owner):
            raise ExecutionEngineError("owner must be a valid principal identifier.")
        if isinstance(window_days, bool) or not isinstance(window_days, int) or not 1 <= window_days <= 365:
            raise ExecutionEngineError("window_days must be from 1 to 365.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 100 <= limit <= 10000:
            raise ExecutionEngineError("limit must be from 100 to 10000.")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=window_days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT provider,model,status,elapsed_ms,input_tokens,output_tokens,
                          quality_gate_passed,delivery_status,created_at
                   FROM ai_execution_runs WHERE owner=? AND created_at>=?
                   ORDER BY created_at DESC LIMIT ?""",
                (owner.strip(), cutoff, limit),
            ).fetchall()
        grouped: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for row in rows:
            grouped.setdefault((str(row["provider"]), str(row["model"])), []).append(row)
        result: list[dict[str, Any]] = []
        for (provider, model), items in sorted(grouped.items()):
            completed = [item for item in items if item["status"] == "completed"]
            accepted = [item for item in completed if bool(item["quality_gate_passed"]) and item["delivery_status"] == "accepted"]
            latencies = sorted(float(item["elapsed_ms"]) for item in completed if item["elapsed_ms"] is not None and float(item["elapsed_ms"]) > 0)
            token_totals = sorted(int(item["input_tokens"]) + int(item["output_tokens"]) for item in completed if item["input_tokens"] is not None and item["output_tokens"] is not None)
            def median(values: list[float | int]) -> float | int | None:
                if not values:
                    return None
                middle = len(values) // 2
                return float(values[middle]) if len(values) % 2 else round((float(values[middle - 1]) + float(values[middle])) / 2, 3)
            result.append({
                "provider": provider, "model": model, "sample_count": len(items),
                "completed_samples": len(completed), "failed_samples": len(items) - len(completed),
                "accepted_rate": round(len(accepted) / len(completed), 4) if completed else 0.0,
                "success_rate": round(len(completed) / len(items), 4) if items else 0.0,
                "median_latency_ms": median(latencies), "median_tokens": median(token_totals),
                "token_samples": len(token_totals),
            })
        return result

    def usage_observations(self, owner: Any, *, window_days: int = 30, limit: int = 1000,
                           provider: str | None = None, model: str | None = None) -> list[dict[str, Any]]:
        """Return bounded per-run usage metadata for the authenticated principal.

        Prompts, completions, idempotency keys and credential material are never
        returned. Token counts remain nullable when the provider omitted usage.
        """
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120 or any(ord(ch) < 32 for ch in owner):
            raise ExecutionEngineError("owner must be a valid principal identifier.")
        if isinstance(window_days, bool) or not isinstance(window_days, int) or not 1 <= window_days <= 365:
            raise ExecutionEngineError("window_days must be from 1 to 365.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
            raise ExecutionEngineError("limit must be from 1 to 10000.")
        if provider is not None and (not isinstance(provider, str) or provider not in self.PROVIDERS):
            raise ExecutionEngineError("provider filter is unsupported.")
        if model is not None and (not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/+\-]{0,127}", model)):
            raise ExecutionEngineError("model filter is invalid.")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=window_days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        clauses = ["owner=?", "created_at>=?"]
        params: list[Any] = [owner.strip(), cutoff]
        if provider is not None:
            clauses.append("provider=?")
            params.append(provider)
        if model is not None:
            clauses.append("model=?")
            params.append(model)
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT run_id,provider,model,status,input_tokens,output_tokens,elapsed_ms,
                          delivery_status,attempts_json,usage_json,created_at,completed_at
                   FROM ai_execution_runs WHERE """ + " AND ".join(clauses) +
                " ORDER BY created_at DESC LIMIT ?", params,
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            try:
                attempts = json.loads(row["attempts_json"] or "[]")
            except (TypeError, json.JSONDecodeError):
                attempts = []
            cache_reuse = isinstance(attempts, list) and any(
                isinstance(item, dict) and item.get("status") == "cached_reuse" for item in attempts
            )
            input_tokens = row["input_tokens"]
            output_tokens = row["output_tokens"]
            valid_usage = (isinstance(input_tokens, int) and not isinstance(input_tokens, bool) and input_tokens >= 0
                           and isinstance(output_tokens, int) and not isinstance(output_tokens, bool) and output_tokens >= 0)
            result.append({
                "run_id": str(row["run_id"]), "provider": str(row["provider"]), "model": str(row["model"]),
                "status": str(row["status"]), "delivery_status": str(row["delivery_status"]),
                "input_tokens": int(input_tokens) if valid_usage else None,
                "output_tokens": int(output_tokens) if valid_usage else None,
                "usage_exact_for_provider_report": bool(valid_usage),
                "provider_usage": self._decode_usage_details(row["usage_json"]),
                "elapsed_ms": float(row["elapsed_ms"]) if row["elapsed_ms"] is not None else None,
                "cache_reuse": bool(cache_reuse), "created_at": str(row["created_at"]),
                "completed_at": str(row["completed_at"]) if row["completed_at"] else None,
            })
        return result

    def usage_summary(self, owner: Any, *, window_days: int = 30, limit: int = 10000) -> dict[str, Any]:
        """Aggregate provider-reported usage without treating missing metrics as zero."""
        observations = self.usage_observations(owner, window_days=window_days, limit=limit)
        metric_keys = ("input_tokens", "output_tokens", "total_tokens", "cached_input_tokens",
                       "cache_creation_input_tokens", "cache_read_input_tokens", "reasoning_output_tokens")
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for item in observations:
            groups.setdefault((item["provider"], item["model"]), []).append(item)

        def summarize(items: list[dict[str, Any]]) -> dict[str, Any]:
            quality = {"complete": 0, "partial": 0, "unavailable": 0}
            totals: dict[str, int] = {}
            reported: dict[str, int] = {key: 0 for key in metric_keys}
            available: dict[str, int] = {key: 0 for key in metric_keys}
            derived_total_runs = 0
            for item in items:
                details = item.get("provider_usage") if isinstance(item.get("provider_usage"), dict) else {}
                label = details.get("usage_quality", "unavailable")
                if label == "provider_reported_input_output":
                    quality["complete"] += 1
                elif label == "provider_reported_partial":
                    quality["partial"] += 1
                else:
                    quality["unavailable"] += 1
                values = {
                    "input_tokens": item.get("input_tokens"),
                    "output_tokens": item.get("output_tokens"),
                    "total_tokens": details.get("total_tokens"),
                    "cached_input_tokens": details.get("cached_input_tokens"),
                    "cache_creation_input_tokens": details.get("cache_creation_input_tokens"),
                    "cache_read_input_tokens": details.get("cache_read_input_tokens"),
                    "reasoning_output_tokens": details.get("reasoning_output_tokens"),
                }
                direct_total = values["total_tokens"]
                derive_total = (direct_total is None and isinstance(values["input_tokens"], int)
                                and not isinstance(values["input_tokens"], bool)
                                and isinstance(values["output_tokens"], int)
                                and not isinstance(values["output_tokens"], bool))
                if derive_total:
                    values["total_tokens"] = values["input_tokens"] + values["output_tokens"]
                    derived_total_runs += 1
                for key, value in values.items():
                    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                        totals[key] = totals.get(key, 0) + value
                        available[key] += 1
                        if not (key == "total_tokens" and derive_total):
                            reported[key] += 1
            return {
                "run_count": len(items), "complete_usage_runs": quality["complete"],
                "partial_usage_runs": quality["partial"], "unavailable_usage_runs": quality["unavailable"],
                "metrics": {key: totals.get(key) for key in metric_keys},
                "reported_runs": reported, "available_runs": available,
                "total_tokens_derived_runs": derived_total_runs,
                "billing_exact": False,
            }

        by_provider = []
        for (provider, model), items in sorted(groups.items()):
            by_provider.append({"provider": provider, "model": model, **summarize(items)})
        return {"quota": self.quota_status(owner), 
            "window_days": window_days, "sample_limit": limit, "observed_runs": len(observations),
            "providers": by_provider, "totals": summarize(observations),
            "measurement": "provider_reported_only",
            "billing_exact": False,
            "note": "Token dimensions are provider-reported where available. total_tokens may be derived from reported input/output counts. Missing dimensions remain null; this is not a provider invoice.",
            "privacy": "owner-scoped aggregate metadata only; prompts, completions and credentials are excluded",
        }

    def set_provider_credential_resolver(self, resolver: Any) -> None:
        """Attach an owner-scoped resolver. Secrets remain in process and are never persisted here."""
        if resolver is not None and not callable(resolver):
            raise ValueError("provider credential resolver must be callable or None.")
        self._provider_credential_resolver = resolver

    def _provider_credentials_for(self, owner: str) -> dict[str, str]:
        resolver = self._provider_credential_resolver
        if resolver is None:
            return {}
        try:
            values = resolver(owner)
        except Exception:
            # Fail closed: a vault outage cannot silently substitute another user's key.
            raise ExecutionEngineError("No se pudieron resolver las credenciales BYOK de este propietario.") from None
        if not isinstance(values, dict):
            raise ExecutionEngineError("El almacén BYOK devolvió un formato no válido.")
        clean: dict[str, str] = {}
        for provider, secret in values.items():
            if provider not in ai_providers.KEYED_PROVIDERS:
                continue
            if not isinstance(secret, str) or not 8 <= len(secret) <= 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in secret):
                raise ExecutionEngineError("Una credencial BYOK almacenada no supera la validación de formato.")
            clean[provider] = secret
        return clean

    def available_providers(self, provider_credentials: dict[str, str] | None = None) -> list[dict[str, Any]]:
        credentials = provider_credentials or {}
        providers = []
        for provider, env_name in sorted(_PROVIDER_KEYS.items()):
            if provider == "openai-compatible":
                continue
            byok = isinstance(credentials.get(provider), str) and bool(credentials.get(provider))
            environment = bool(os.environ.get(env_name))
            providers.append({"provider": provider, "configured": environment or byok,
                              "credential_source": "owner_encrypted_vault" if byok else "environment_variable",
                              "credential_name": env_name if not byok else None, "byok_configured": byok})
        ollama_enabled = os.environ.get("NODO_OLLAMA_ENABLED", "false").strip().casefold() in {"1", "true", "yes"}
        providers.append({"provider": "ollama", "configured": ollama_enabled,
                          "credential_source": "local_loopback_no_key", "endpoint": "http://127.0.0.1:<configured-port>/api/chat"})
        compatible_url = os.environ.get("NODO_OPENAI_COMPATIBLE_BASE_URL", "").strip()
        compatible_byok = isinstance(credentials.get("openai-compatible"), str) and bool(credentials.get("openai-compatible"))
        try:
            parsed = urlsplit(compatible_url)
            secure_remote = parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password
            local_http = parsed.scheme == "http" and bool(parsed.hostname) and (parsed.hostname.casefold() == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback)
        except Exception:
            secure_remote = local_http = False
        compatible_env = bool(os.environ.get("NODO_OPENAI_COMPATIBLE_API_KEY"))
        providers.append({"provider": "openai-compatible", "configured": bool(secure_remote and (compatible_byok or compatible_env) or local_http),
                          "credential_source": "owner_encrypted_vault" if compatible_byok else ("environment_variable" if compatible_env else "local_no_key"),
                          "credential_name": None if compatible_byok else "NODO_OPENAI_COMPATIBLE_API_KEY",
                          "byok_configured": compatible_byok, "endpoint_configured": bool(compatible_url),
                          "protocol": "OpenAI Chat Completions compatible", "base_url_source": "NODO_OPENAI_COMPATIBLE_BASE_URL"})
        return providers

    @staticmethod
    def _quota_limit(name: str, default: int) -> int:
        try:
            return max(0, int(os.environ.get(name, default)))
        except ValueError:
            return default

    @staticmethod
    def _quota_usage(conn: Any, owner: str) -> tuple[int, int, int]:
        """(runs, settled tokens, reserved tokens) in the rolling 24 h window.

        Running executions count their reservation until they finish. A reservation
        whose lease expired (dead worker) stops counting, so it cannot block forever.
        """
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        row = conn.execute(
            "SELECT COUNT(*), "
            "COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)),0), "
            "COALESCE(SUM(CASE WHEN status='running' AND lease_expires_at>=? THEN reserved_tokens ELSE 0 END),0) "
            "FROM ai_execution_runs WHERE owner=? AND created_at>=?", (_now(), owner, since)).fetchone()
        return int(row[0]), int(row[1]), int(row[2])

    @classmethod
    def _enforce_daily_budget(cls, conn: Any, owner: str, requested_tokens: int = 0) -> None:
        """One shared 24 h allowance per account, across agents, flows and apps."""
        runs, settled, reserved = cls._quota_usage(conn, owner)
        token_limit = cls._quota_limit("NODO_HOSTED_DAILY_AI_TOKENS", 500_000)
        if runs >= cls._quota_limit("NODO_HOSTED_DAILY_AI_RUNS", 200):
            raise ExecutionEngineError("Alcanzaste el límite diario de ejecuciones de IA de tu cuenta.")
        monthly = cls._quota_limit("NODO_HOSTED_MONTHLY_AI_TOKENS", 0)  # 0 = no monthly cap
        if monthly:
            since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            used = conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN status='running' AND lease_expires_at>=? THEN reserved_tokens "
                "ELSE COALESCE(input_tokens,0)+COALESCE(output_tokens,0) END),0) "
                "FROM ai_execution_runs WHERE owner=? AND created_at>=?", (_now(), owner, since)).fetchone()[0]
            if used + max(requested_tokens, 1) > monthly:
                raise ExecutionEngineError("Alcanzaste el límite mensual de tokens de IA de tu cuenta.")
        committed = settled + reserved
        if committed >= token_limit or committed + requested_tokens > token_limit:
            raise ExecutionEngineError("Alcanzaste el límite diario de tokens de IA de tu cuenta.")

    def quota_status(self, owner: str) -> dict[str, Any]:
        with self._connect() as conn:
            runs, settled, reserved = self._quota_usage(conn, owner)

        def meter(used: int, limit: int) -> dict[str, Any]:
            percent = 100.0 if limit <= 0 else round(min(100.0, used * 100 / limit), 1)
            return {"used": used, "limit": limit, "percent": percent,
                    "alert": next((level for level in (100, 90, 75, 50) if percent >= level), None)}

        tokens = meter(settled + reserved, self._quota_limit("NODO_HOSTED_DAILY_AI_TOKENS", 500_000))
        tokens.update(settled=settled, reserved=reserved)
        return {"window": "rolling_24h", "enforced": is_self_registered(owner),
                "runs": meter(runs, self._quota_limit("NODO_HOSTED_DAILY_AI_RUNS", 200)), "tokens": tokens}

    def _reserve_run(self, *, idempotency_key: str, request_sha256: str, provider: str, model: str, owner: str, lease_seconds: int = 240, reserved_tokens: int = 0) -> tuple[str, bool]:
        run_id = "nexec_" + uuid.uuid4().hex[:20]
        lease_expires_at = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            previous = conn.execute("SELECT run_id,request_sha256,status FROM ai_execution_runs WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if previous:
                if previous["request_sha256"] != request_sha256:
                    conn.rollback()
                    raise ExecutionEngineError("idempotency_key was already used for a different request.")
                conn.commit()
                return str(previous["run_id"]), False
            if is_self_registered(owner):
                self._enforce_daily_budget(conn, owner, reserved_tokens)
            conn.execute("""INSERT INTO ai_execution_runs
                (run_id,idempotency_key,request_sha256,owner,status,provider,model,attempts_json,worker_id,lease_expires_at,created_at,reserved_tokens)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, idempotency_key, request_sha256, owner, "running", provider, model, "[]", self._worker_id, lease_expires_at, _now(), reserved_tokens))
            conn.commit()
        return run_id, True

    def _finish_run(self, run_id: str, *, status: str, provider: str, model: str,
                    attempts: list[dict[str, Any]], elapsed_ms: float,
                    input_tokens: int | None = None, output_tokens: int | None = None,
                    usage_details: dict[str, Any] | None = None,
                    finish_reason: str | None = None, error_code: str | None = None,
                    delivery_status: str = "unknown", quality_gate_passed: bool = False) -> None:
        if delivery_status not in {"unknown", "accepted", "needs_review"}:
            delivery_status = "needs_review"
        with self._connect() as conn:
            safe_usage = self._sanitize_usage_details(usage_details or {})
            if safe_usage and "usage_quality" not in safe_usage:
                safe_usage["usage_quality"] = ("provider_reported_input_output"
                    if safe_usage.get("input_tokens") is not None and safe_usage.get("output_tokens") is not None
                    else "provider_reported_partial")
                safe_usage["billing_exact"] = False
                safe_usage["billing_note"] = "Provider-reported token counts are not an invoice-level billing guarantee."
            conn.execute("""UPDATE ai_execution_runs SET status=?,provider=?,model=?,attempts_json=?,elapsed_ms=?,
                input_tokens=?,output_tokens=?,usage_json=?,finish_reason=?,error_code=?,delivery_status=?,quality_gate_passed=?,completed_at=?,worker_id=NULL,lease_expires_at=NULL WHERE run_id=? AND worker_id=? AND status='running'""",
                (status, provider, model, json.dumps(attempts, separators=(",", ":")), elapsed_ms,
                 input_tokens, output_tokens, json.dumps(safe_usage, separators=(",", ":")), finish_reason, error_code, delivery_status, int(bool(quality_gate_passed)), _now(), run_id, self._worker_id))
            if conn.execute("SELECT changes()").fetchone()[0] != 1:
                raise ExecutionEngineError("execution lease was lost before completion.")

    def get_run(self, run_id: Any, *, owner: str | None = None) -> dict[str, Any]:
        if not isinstance(run_id, str) or not re.fullmatch(r"nexec_[a-f0-9]{20}", run_id):
            raise ExecutionEngineError("run_id is invalid.")
        with self._connect() as conn:
            if owner is None:
                row = conn.execute("SELECT * FROM ai_execution_runs WHERE run_id=?", (run_id,)).fetchone()
            else:
                row = conn.execute("SELECT * FROM ai_execution_runs WHERE run_id=? AND owner=?", (run_id, owner)).fetchone()
        if row is None:
            raise ExecutionEngineError("Execution run was not found.")
        return self._public_run(dict(row))

    @staticmethod
    def _public_run(row: dict[str, Any]) -> dict[str, Any]:
        try:
            attempts = json.loads(row["attempts_json"])
        except Exception:
            attempts = []
        return {
            "run_id": row["run_id"], "status": row["status"], "provider": row["provider"], "model": row["model"],
            "attempts": attempts, "elapsed_ms": row["elapsed_ms"], "input_tokens": row["input_tokens"],
            "output_tokens": row["output_tokens"],
            "provider_usage": ExecutionEngineService._decode_usage_details(row.get("usage_json", "{}")),
            "finish_reason": row["finish_reason"],
            "error_code": row["error_code"], "delivery_status": row.get("delivery_status", "unknown"),
            "quality_gate_passed": bool(row.get("quality_gate_passed", 0)),
            "created_at": row["created_at"], "completed_at": row["completed_at"],
            "persistence_policy": "metadata_only; prompt and completion are not stored",
        }

    @staticmethod
    def _safe_usage_detail(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000_000:
            return None
        return value

    @classmethod
    def _normalize_provider_usage(cls, provider: str, usage: dict[str, Any]) -> dict[str, Any]:
        """Normalize documented usage fields without inferring unreported billing details."""
        def first_valid(*values: Any) -> int | None:
            for value in values:
                parsed = cls._safe_usage_detail(value)
                if parsed is not None:
                    return parsed
            return None

        input_tokens = first_valid(usage.get("prompt_tokens"), usage.get("input_tokens"))
        output_tokens = first_valid(usage.get("completion_tokens"), usage.get("output_tokens"))
        details: dict[str, Any] = {"input_tokens": input_tokens, "output_tokens": output_tokens}
        input_details = usage.get("input_tokens_details")
        if not isinstance(input_details, dict):
            input_details = usage.get("prompt_tokens_details")
        if isinstance(input_details, dict):
            cached = first_valid(input_details.get("cached_tokens"), input_details.get("cache_read_input_tokens"))
            if cached is not None:
                details["cached_input_tokens"] = cached
        output_details = usage.get("output_tokens_details")
        if not isinstance(output_details, dict):
            output_details = usage.get("completion_tokens_details")
        if isinstance(output_details, dict):
            reasoning = first_valid(output_details.get("reasoning_tokens"))
            if reasoning is not None:
                details["reasoning_output_tokens"] = reasoning
        if provider == "anthropic":
            cache_creation = first_valid(usage.get("cache_creation_input_tokens"))
            cache_read = first_valid(usage.get("cache_read_input_tokens"))
            if cache_creation is not None:
                details["cache_creation_input_tokens"] = cache_creation
            if cache_read is not None:
                details["cache_read_input_tokens"] = cache_read
                details["cached_input_tokens"] = cache_read
        reported_total = first_valid(usage.get("total_tokens"))
        if reported_total is not None:
            details["total_tokens"] = reported_total
        if provider == "ollama":
            for source, target in (("total_duration", "total_duration_ns"), ("prompt_eval_duration", "prompt_eval_duration_ns"),
                                   ("eval_duration", "eval_duration_ns"), ("load_duration", "load_duration_ns")):
                value = cls._safe_usage_detail(usage.get(source))
                if value is not None:
                    details[target] = value
        quality = ("provider_reported_input_output" if input_tokens is not None and output_tokens is not None
                   else "provider_reported_partial" if input_tokens is not None or output_tokens is not None
                   else "unavailable")
        details["usage_quality"] = quality
        details["billing_exact"] = False
        details["billing_note"] = "Provider-reported usage only; may omit provider-specific billing dimensions or adjustments."
        # Preserve the legacy minimal adapter shape when the provider reports only core counts.
        return {key: value for key, value in details.items() if value is not None or key in {"input_tokens", "output_tokens"}}

    @staticmethod
    def _sanitize_usage_details(value: dict[str, Any]) -> dict[str, Any]:
        allowed = {"input_tokens", "output_tokens", "cached_input_tokens", "cache_creation_input_tokens",
                   "cache_read_input_tokens", "reasoning_output_tokens", "total_tokens",
                   "total_duration_ns", "prompt_eval_duration_ns", "eval_duration_ns", "load_duration_ns",
                   "usage_quality", "billing_exact", "billing_note"}
        clean: dict[str, Any] = {}
        for key in allowed:
            item = value.get(key)
            if key in {"usage_quality", "billing_note"}:
                if isinstance(item, str):
                    clean[key] = item[:240]
            elif key == "billing_exact":
                if isinstance(item, bool):
                    clean[key] = item
            else:
                parsed = ExecutionEngineService._safe_usage_detail(item)
                if parsed is not None:
                    clean[key] = parsed
        return clean

    @staticmethod
    def _decode_usage_details(raw: Any) -> dict[str, Any]:
        try:
            payload = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, json.JSONDecodeError):
            payload = {}
        return ExecutionEngineService._sanitize_usage_details(payload) if isinstance(payload, dict) else {}

    def _post_json(self, provider: str, model: str, system_prompt: str, prompt: str,
                   max_output_tokens: int, timeout_seconds: int, openai_api: str = "responses",
                   provider_api_key: str | None = None) -> tuple[str, dict[str, Any], str | None]:
        if provider == "ollama":
            enabled = os.environ.get("NODO_OLLAMA_ENABLED", "false").strip().casefold() in {"1", "true", "yes"}
            if not enabled:
                raise ProviderDispatchError("provider_not_configured", retryable=True)
            try:
                port = int(os.environ.get("NODO_OLLAMA_PORT", "11434"))
            except ValueError:
                raise ProviderDispatchError("ollama_port_invalid") from None
            if not 1 <= port <= 65535:
                raise ProviderDispatchError("ollama_port_invalid")
            # The host is deliberately fixed to IPv4 loopback; arbitrary hosts/URLs are not accepted.
            url = f"http://127.0.0.1:{port}/api/chat"
            messages = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + [{"role": "user", "content": prompt}]
            try:
                num_ctx = int(os.environ.get("NODO_OLLAMA_NUM_CTX", "4096"))
            except ValueError:
                raise ProviderDispatchError("ollama_context_invalid") from None
            if not 512 <= num_ctx <= 131072:
                raise ProviderDispatchError("ollama_context_invalid")
            body = {"model": model, "messages": messages, "stream": False,
                    "options": {"num_predict": max_output_tokens, "num_ctx": num_ctx}}
            headers = {}
        else:
            api_key = (provider_api_key or os.environ.get(_PROVIDER_KEYS.get(provider, ""), "")).strip()
            # OpenAI-compatible gateways may intentionally run locally without auth.
            # Remote HTTPS gateways enforce an API key in their dedicated branch below.
            if provider != "openai-compatible" and not api_key:
                raise ProviderDispatchError("provider_not_configured", retryable=True)
        if provider == "openai":
            if openai_api == "responses":
                url = "https://api.openai.com/v1/responses"
                body = {"model": model, "input": prompt, "max_output_tokens": max_output_tokens,
                        "stream": False, "store": False}
                if system_prompt:
                    body["instructions"] = system_prompt
            elif openai_api == "chat_completions":
                url = "https://api.openai.com/v1/chat/completions"
                body = {
                    "model": model,
                    "messages": ([{"role": "system", "content": system_prompt}] if system_prompt else []) + [{"role": "user", "content": prompt}],
                    "max_completion_tokens": max_output_tokens,
                    "stream": False,
                    "store": False,
                }
            else:
                raise ProviderDispatchError("openai_api_mode_unsupported")
            headers = {"Authorization": f"Bearer {api_key}"}
        elif provider == "openai-compatible":
            base_url = os.environ.get("NODO_OPENAI_COMPATIBLE_BASE_URL", "").strip()
            if not base_url:
                raise ProviderDispatchError("provider_not_configured", retryable=True)
            try:
                parsed = urlsplit(base_url)
                if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    raise ValueError
                if parsed.scheme == "http":
                    try:
                        is_loopback = ipaddress.ip_address(parsed.hostname).is_loopback
                    except ValueError:
                        is_loopback = parsed.hostname.casefold() == "localhost"
                    if not is_loopback:
                        raise ValueError
                else:
                    net_policy.reject_internal_resolution(parsed.hostname, parsed.port or 443)
                clean_path = parsed.path.rstrip("/")
                if clean_path.endswith("/chat/completions"):
                    url = urlunsplit((parsed.scheme, parsed.netloc, clean_path, "", ""))
                else:
                    url = urlunsplit((parsed.scheme, parsed.netloc, clean_path + "/chat/completions", "", ""))
            except Exception:
                raise ProviderDispatchError("openai_compatible_base_url_invalid") from None
            api_key = (provider_api_key or os.environ.get("NODO_OPENAI_COMPATIBLE_API_KEY", "")).strip()
            if parsed.scheme == "https" and not api_key:
                raise ProviderDispatchError("provider_not_configured", retryable=True)
            body = {"model": model, "messages": ([{"role": "system", "content": system_prompt}] if system_prompt else []) + [{"role": "user", "content": prompt}], "max_tokens": max_output_tokens, "stream": False}
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        elif provider == "anthropic":
            url = "https://api.anthropic.com/v1/messages"
            body = {"model": model, "max_tokens": max_output_tokens, "messages": [{"role": "user", "content": prompt}]}
            if system_prompt:
                body["system"] = system_prompt
            headers = {"Authorization": f"Bearer {api_key}", "anthropic-version": _ANTHROPIC_API_VERSION}
        elif provider == "gemini":
            try:
                model_path = ai_providers.gemini_model_path(model)
            except ValueError:
                raise ProviderDispatchError("provider_model_invalid") from None
            url = f"{ai_providers.GEMINI_BASE_URL}/models/{model_path}:generateContent"
            body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}],
                    "generationConfig": {"maxOutputTokens": max_output_tokens}, "store": False}
            if system_prompt:
                body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
            # The key travels in a header, never in the URL, so it cannot reach access logs.
            headers = {"x-goog-api-key": api_key}
        elif provider == "deepseek":
            url = f"{ai_providers.DEEPSEEK_BASE_URL}/chat/completions"
            body = {"model": model, "messages": ([{"role": "system", "content": system_prompt}] if system_prompt else []) + [{"role": "user", "content": prompt}],
                    "max_tokens": max_output_tokens, "stream": False}
            headers = {"Authorization": f"Bearer {api_key}"}
        elif provider != "ollama":
            raise ProviderDispatchError("provider_unsupported")
        data = _json_bytes(body)
        request = Request(url, data=data, headers={"Content-Type": "application/json", "Accept": "application/json", **headers}, method="POST")
        if provider == "openai-compatible" and parsed.scheme == "https" and (parsed.hostname or "").casefold() not in {"localhost", "127.0.0.1", "::1"}:
            request.nodo_pin = True
        try:
            with self._opener.open(request, timeout=timeout_seconds) as response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise ProviderDispatchError("provider_response_too_large", status_code=response.status)
                status = int(response.status)
                response.headers.get("x-request-id") or response.headers.get("request-id")
        except HTTPError as exc:
            # Never surface response bodies: provider errors can echo user content.
            retryable = exc.code in _RETRYABLE_HTTP
            code = "provider_rate_limited" if exc.code == 429 else ("provider_server_error" if exc.code >= 500 else ("provider_auth_error" if exc.code in {401, 403} else "provider_request_rejected"))
            raise ProviderDispatchError(code, status_code=exc.code, retryable=retryable) from None
        except net_policy.EgressBlocked:
            raise ProviderDispatchError("openai_compatible_base_url_invalid") from None
        except (TimeoutError, OSError, URLError):
            # Network timeouts are ambiguous and must not trigger an automatic paid replay.
            raise ProviderDispatchError("provider_network_error") from None
        if status < 200 or status >= 300:
            raise ProviderDispatchError("provider_http_error", status_code=status, retryable=status in _RETRYABLE_HTTP)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProviderDispatchError("provider_invalid_json") from None
        if provider == "openai" and openai_api == "responses":
            output = payload.get("output") if isinstance(payload, dict) else None
            text_parts: list[str] = []
            refusal_seen = False
            if isinstance(output, list):
                for item in output:
                    if not isinstance(item, dict) or item.get("type") != "message":
                        continue
                    content_items = item.get("content")
                    if not isinstance(content_items, list):
                        continue
                    for part in content_items:
                        if isinstance(part, dict) and part.get("type") == "output_text" and isinstance(part.get("text"), str):
                            text_parts.append(part["text"])
                        elif isinstance(part, dict) and part.get("type") == "refusal" and isinstance(part.get("refusal"), str):
                            text_parts.append(part["refusal"])
                            refusal_seen = True
            content = "\n".join(text_parts) if text_parts else None
            usage = payload.get("usage", {}) if isinstance(payload, dict) else {}
            finish = "refusal" if refusal_seen else (payload.get("status") if isinstance(payload, dict) else None)
            if isinstance(payload, dict) and payload.get("status") == "incomplete":
                details = payload.get("incomplete_details")
                reason = details.get("reason") if isinstance(details, dict) else None
                finish = "incomplete:" + (str(reason)[:40] if reason else "unknown")
        elif provider == "ollama":
            message = payload.get("message") if isinstance(payload, dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            usage = ({"prompt_tokens": payload.get("prompt_eval_count"), "completion_tokens": payload.get("eval_count"),
                      "total_duration": payload.get("total_duration"),
                      "prompt_eval_duration": payload.get("prompt_eval_duration"),
                      "eval_duration": payload.get("eval_duration"),
                      "load_duration": payload.get("load_duration")} if isinstance(payload, dict) else {})
            finish = payload.get("done_reason") if isinstance(payload, dict) else None
            if isinstance(payload, dict) and payload.get("done") is False:
                finish = "incomplete"
            elif finish is None and isinstance(payload, dict) and payload.get("done") is True:
                finish = "stop"
        elif provider == "gemini":
            content, usage, finish = self._parse_gemini(payload)
        elif provider in {"openai", "openai-compatible", "deepseek"}:
            choices = payload.get("choices") if isinstance(payload, dict) else None
            message = choices[0].get("message", {}) if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            content = message.get("content") if isinstance(message, dict) else None
            usage = payload.get("usage", {}) if isinstance(payload, dict) else {}
            finish = choices[0].get("finish_reason") if choices and isinstance(choices[0], dict) else None
            if isinstance(content, list):
                content = "".join(part.get("text", "") for part in content if isinstance(part, dict) and isinstance(part.get("text"), str))
        else:
            blocks = payload.get("content") if isinstance(payload, dict) else None
            content = "".join(block.get("text", "") for block in blocks if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)) if isinstance(blocks, list) else None
            usage = payload.get("usage", {}) if isinstance(payload, dict) else {}
            finish = payload.get("stop_reason") if isinstance(payload, dict) else None
        if not isinstance(content, str):
            raise ProviderDispatchError("provider_response_shape_invalid")
        usage = usage if isinstance(usage, dict) else {}
        normalized_usage = self._normalize_provider_usage(provider, usage)
        # Preserve the old minimal response shape when only core counts are reported.
        normalized_usage = {key: normalized_usage[key] for key in ("input_tokens", "output_tokens") if key in normalized_usage} | {
            key: value for key, value in normalized_usage.items()
            if key not in {"input_tokens", "output_tokens"} and key not in {"usage_quality", "billing_exact", "billing_note"}
        }
        return content, normalized_usage, str(finish)[:48] if finish is not None else None

    @staticmethod
    def _parse_gemini(payload: Any) -> tuple[str | None, dict[str, Any], str | None]:
        """Translate generateContent into the engine's shape; blocked prompts are refusals."""
        payload = payload if isinstance(payload, dict) else {}
        meta = payload.get("usageMetadata") if isinstance(payload.get("usageMetadata"), dict) else {}
        thoughts, answer = meta.get("thoughtsTokenCount"), meta.get("candidatesTokenCount")
        counts = [n for n in (thoughts, answer) if isinstance(n, int) and not isinstance(n, bool) and n >= 0]
        usage: dict[str, Any] = {
            "input_tokens": meta.get("promptTokenCount"),
            # Gemini reports thoughts apart from candidates; both are generated output.
            "output_tokens": sum(counts) if counts else None,
            "total_tokens": meta.get("totalTokenCount"),
            "input_tokens_details": {"cached_tokens": meta.get("cachedContentTokenCount")},
            "output_tokens_details": {"reasoning_tokens": thoughts},
        }
        candidates = payload.get("candidates")
        first = candidates[0] if isinstance(candidates, list) and candidates and isinstance(candidates[0], dict) else None
        if first is None:
            feedback = payload.get("promptFeedback")
            blocked = isinstance(feedback, dict) and feedback.get("blockReason")
            return ("", usage, "refusal") if blocked else (None, usage, None)
        body = first.get("content") if isinstance(first.get("content"), dict) else {}
        parts = body.get("parts") if isinstance(body.get("parts"), list) else []
        text = "".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought"))
        reason = first.get("finishReason")
        finish = {"STOP": "stop", "MAX_TOKENS": "max_tokens"}.get(reason) if isinstance(reason, str) else None
        if finish is None:
            finish = f"incomplete:{str(reason)[:36].lower()}" if reason else "incomplete:unknown"
        return text, usage, finish

    @staticmethod
    def _safe_usage(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 1_000_000_000:
            return None
        return value

    @staticmethod
    def _evaluate_output(completion: str, finish_reason: str | None, output_format: str,
                         required_terms: list[str], forbidden_terms: list[str]) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        non_empty = isinstance(completion, str) and bool(completion.strip())
        checks.append({"check": "non_empty", "passed": non_empty})
        within_size = isinstance(completion, str) and len(completion) <= 500_000
        checks.append({"check": "max_output_chars", "passed": within_size, "limit": 500_000})
        if output_format == "json":
            try:
                json.loads(completion)
                json_valid = True
            except (TypeError, json.JSONDecodeError):
                json_valid = False
            checks.append({"check": "valid_json", "passed": json_valid})
        missing = [term for term in required_terms if term.casefold() not in completion.casefold()]
        checks.append({"check": "required_terms", "passed": not missing, "missing": missing})
        present_forbidden = [term for term in forbidden_terms if term.casefold() in completion.casefold()]
        checks.append({"check": "forbidden_terms", "passed": not present_forbidden, "present": present_forbidden})
        normalized_finish = finish_reason.casefold() if isinstance(finish_reason, str) else ""
        incomplete = normalized_finish.startswith("incomplete") or normalized_finish in {"length", "max_tokens", "refusal", "failed", "cancelled", "error", "content_filter", "insufficient_system_resource", "aborted"}
        checks.append({"check": "provider_completed", "passed": not incomplete, "finish_reason": finish_reason})
        accepted = all(bool(item["passed"]) for item in checks)
        return {"schema": "nodo.output-quality-gate.v1", "accepted": accepted, "checks": checks,
                "policy": "deterministic structural checks only; not a semantic correctness or security proof"}

    def _record_viewcode_activity(self, owner: str, action: str, summary: str, target: str, status: str = "observed") -> None:
        recorder = getattr(self, "viewcode", None)
        if recorder is None:
            return
        try:
            recorder.record_activity(owner, action, summary, target=target, status=status)
        except Exception:
            # Observability must never make an otherwise safe inference fail.
            pass

    def execute(self, *, prompt: Any, provider: Any, model: Any = None,
                system_prompt: Any = "", max_output_tokens: Any = 2048,
                timeout_seconds: Any = 45, idempotency_key: Any = None,
                fallbacks: Any = None, performance_lab: Any = None,
                suite_id: Any = None, objective: Any = "balanced", owner: Any = "local-admin",
                openai_api: Any = "responses", output_format: Any = "text",
                required_terms: Any = None, forbidden_terms: Any = None,
                viewcode_owner: Any = None, bypass_response_cache: Any = False,
                provider_api_keys: Any = None) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120 or any(ord(char) < 32 for char in owner):
            raise ExecutionEngineError("owner must be a non-empty principal identifier of at most 120 characters.")
        owner = owner.strip()
        resolved_credentials = self._provider_credentials_for(owner) if provider_api_keys is None else provider_api_keys
        if not isinstance(resolved_credentials, dict) or set(resolved_credentials) - ai_providers.KEYED_PROVIDERS:
            raise ExecutionEngineError("provider_api_keys must be an owner-scoped map of supported providers.")
        clean_provider_keys: dict[str, str] = {}
        for key_provider, key_value in resolved_credentials.items():
            if not isinstance(key_value, str) or not 8 <= len(key_value) <= 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in key_value):
                raise ExecutionEngineError("A provider API key override is invalid.")
            clean_provider_keys[key_provider] = key_value
        activity_owner = viewcode_owner if viewcode_owner is not None else owner
        if not isinstance(activity_owner, str) or not activity_owner.strip() or len(activity_owner) > 120 or any(ord(char) < 32 for char in activity_owner):
            raise ExecutionEngineError("viewcode_owner must be a safe principal identifier when supplied.")
        activity_owner = activity_owner.strip()
        user_prompt = _valid_text(prompt, "prompt", 64 * 1024)
        system = "" if system_prompt == "" else _valid_text(system_prompt, "system_prompt", 16 * 1024)
        if openai_api not in {"responses", "chat_completions"}:
            raise ExecutionEngineError("openai_api must be responses or chat_completions.")
        if not isinstance(bypass_response_cache, bool):
            raise ExecutionEngineError("bypass_response_cache must be a boolean.")
        if output_format not in {"text", "json"}:
            raise ExecutionEngineError("output_format must be text or json.")
        if output_format == "json":
            json_instruction = "Return exactly one valid JSON value. Do not wrap it in Markdown fences or add commentary outside the JSON."
            system = (system + "\n" + json_instruction).strip()
            if len(system.encode("utf-8")) > 16 * 1024:
                raise ExecutionEngineError("system_prompt leaves insufficient space for the JSON output contract.")
        required_terms = [] if required_terms is None else required_terms
        forbidden_terms = [] if forbidden_terms is None else forbidden_terms
        for label, terms in (("required_terms", required_terms), ("forbidden_terms", forbidden_terms)):
            if not isinstance(terms, list) or len(terms) > 12 or any(not isinstance(term, str) or not term.strip() or len(term) > 96 for term in terms):
                raise ExecutionEngineError(f"{label} must contain at most 12 short non-empty strings.")
        if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or not 1 <= max_output_tokens <= 8192:
            raise ExecutionEngineError("max_output_tokens must be from 1 to 8192.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 5 <= timeout_seconds <= 180:
            raise ExecutionEngineError("timeout_seconds must be from 5 to 180.")
        if provider == "auto":
            if performance_lab is None or not isinstance(suite_id, str):
                raise ExecutionEngineError("Automatic routing requires a configured Performance Lab and suite_id.")
            route = performance_lab.select_route(suite_id=suite_id, objective=objective)
            if route.get("status") != "route_available" or not route.get("selected"):
                raise ExecutionEngineError("no_eligible_candidate: measured route guard refused dispatch.")
            selected = route["selected"]
            measured_provider = str(selected["provider"]).strip().casefold()
            provider_name = _PROVIDER_ALIASES.get(measured_provider, measured_provider)
            model_name = _valid_model(selected["model"])
            route_evidence = {"suite_id": suite_id, "objective": objective, "confidence": selected.get("confidence"), "samples": selected.get("samples"), "case_coverage": selected.get("case_coverage")}
            measured_fallback = route.get("fallback")
        else:
            provider_name = str(provider).casefold() if isinstance(provider, str) else ""
            model_name = _valid_model(model)
            route_evidence = None
            measured_fallback = None
        if provider_name not in self.PROVIDERS:
            raise ExecutionEngineError("provider must be " + ai_providers.PROVIDER_LIST + " or auto with measured routing.")
        if idempotency_key is None:
            key = "auto:" + uuid.uuid4().hex
        elif isinstance(idempotency_key, str) and _IDEMPOTENCY_RE.fullmatch(idempotency_key):
            key = idempotency_key
        else:
            raise ExecutionEngineError("idempotency_key must be 8-96 safe characters.")
        if fallbacks is None:
            fallbacks = []
        if not isinstance(fallbacks, list) or len(fallbacks) > 2:
            raise ExecutionEngineError("fallbacks must be an array containing at most two provider/model pairs.")
        targets = [(provider_name, model_name)]
        if isinstance(measured_fallback, dict) and isinstance(measured_fallback.get("provider"), str):
            fallback_provider = _PROVIDER_ALIASES.get(measured_fallback["provider"].strip().casefold(), measured_fallback["provider"].strip().casefold())
            fallback_model_value = measured_fallback.get("model")
            if fallback_provider in self.PROVIDERS and isinstance(fallback_model_value, str):
                fallback_target = (fallback_provider, _valid_model(fallback_model_value))
                if fallback_target not in targets:
                    targets.append(fallback_target)
        for item in fallbacks:
            if not isinstance(item, dict) or set(item) != {"provider", "model"}:
                raise ExecutionEngineError("Each fallback must contain only provider and model.")
            fallback_provider = item["provider"].casefold() if isinstance(item["provider"], str) else ""
            fallback_model = _valid_model(item["model"])
            if fallback_provider not in self.PROVIDERS:
                raise ExecutionEngineError("Fallback provider must be one of: " + ai_providers.PROVIDER_LIST + ".")
            if (fallback_provider, fallback_model) in targets:
                raise ExecutionEngineError("Duplicate primary/fallback target.")
            targets.append((fallback_provider, fallback_model))
        if openai_api == "responses" and max_output_tokens < 16 and any(target_provider == "openai" for target_provider, _ in targets):
            raise ExecutionEngineError("OpenAI Responses requires max_output_tokens of at least 16.")
        request_material = json.dumps({
            "prompt": user_prompt, "system_prompt": system, "targets": targets,
            "max_output_tokens": max_output_tokens, "timeout_seconds": timeout_seconds,
            "openai_api": openai_api, "output_format": output_format,
            "required_terms": required_terms, "forbidden_terms": forbidden_terms,
            "bypass_response_cache": bypass_response_cache,
            "provider_key_fingerprints": {name: hashlib.sha256(value.encode("utf-8")).hexdigest() for name, value in sorted(clean_provider_keys.items())},
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        request_digest = hmac.new(self._idempotency_key, request_material, hashlib.sha256).hexdigest()
        # Scope client idempotency to the authenticated principal without persisting
        # the raw key or allowing cross-principal replay/metadata disclosure.
        scoped_key = hmac.new(self._idempotency_key, (owner + "\0" + key).encode("utf-8"), hashlib.sha256).hexdigest()
        run_id, reserved = self._reserve_run(idempotency_key=scoped_key, request_sha256=request_digest, provider=provider_name, model=model_name, owner=owner, lease_seconds=timeout_seconds + 60,
                                             # Input is estimated (bytes/3); output reserves the requested maximum.
                                             reserved_tokens=(len((system + user_prompt).encode("utf-8")) + 2) // 3 + max_output_tokens)
        if not reserved:
            previous = self.get_run(run_id, owner=owner)
            self._record_viewcode_activity(activity_owner, "ai.execution.replay", "Duplicate inference request suppressed; prompt and completion were not recorded.", f"{provider_name}/{model_name}")
            return {"schema": "nodo.ai-execution.v2", "status": "duplicate_suppressed", "delivery_status": previous.get("delivery_status", "unknown"),
                    "run": previous, "completion": None,
                    "warning": "Idempotent replay suppressed. The prior completion is not stored; submit a new key only when a new paid inference is intended."}
        cache_digest, cache_match_mode = self._response_cache_digest(
            prompt=user_prompt, system_prompt=system, targets=targets, max_output_tokens=max_output_tokens,
            openai_api=openai_api, output_format=output_format, required_terms=required_terms,
            forbidden_terms=forbidden_terms,
        )
        response_cache_key = self._response_cache_key(owner, cache_digest)
        volatile_prompt = self._cache_prompt_is_volatile(user_prompt, system)
        prompt_safety_reason = self._cache_content_safety_reason(user_prompt, system)
        cache_allowed = (not bypass_response_cache and not clean_provider_keys and provider != "auto" and len(targets) == 1
                         and self._response_cache_enabled and prompt_safety_reason is None and not volatile_prompt)
        if self._response_cache_enabled and prompt_safety_reason is not None:
            with self._response_cache_lock:
                if prompt_safety_reason == "personal_or_payment_data":
                    self._response_cache_stats["personal_data_prompt_bypasses"] += 1
                else:
                    self._response_cache_stats["sensitive_prompt_bypasses"] += 1
        if self._response_cache_enabled and volatile_prompt:
            with self._response_cache_lock:
                self._response_cache_stats["volatile_bypasses"] += 1
        cache_flight = self._response_cache_flight(response_cache_key) if cache_allowed else nullcontext()
        with cache_flight:
            cached = self._get_response_cache(response_cache_key) if cache_allowed else None
            if cached is not None:
                total_elapsed = 0.05
                self._finish_run(run_id, status="completed", provider=cached["provider"], model=cached["model"],
                                 attempts=[{"provider": cached["provider"], "model": cached["model"], "status": "cached_reuse",
                                            "cache_age_seconds": cached["age_seconds"], "provider_requests": 0}],
                                 elapsed_ms=total_elapsed, input_tokens=0, output_tokens=0,
                                 usage_details={"input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
                                                "usage_quality": "cache_reuse", "billing_exact": False,
                                                "billing_note": "No provider request was made for this cache reuse."},
                                 finish_reason="cached_reuse", delivery_status="accepted", quality_gate_passed=True)
                run = self.get_run(run_id, owner=owner)
                if cache_match_mode == "json_canonical":
                    with self._response_cache_lock:
                        self._response_cache_stats["canonical_json_hits"] += 1
                elif cache_match_mode == "unicode_nfc":
                    with self._response_cache_lock:
                        self._response_cache_stats["unicode_normalized_hits"] += 1
                self._record_viewcode_activity(activity_owner, "ai.execution.cache_hit",
                    "Owner-scoped semantically safe canonical response reused from short-lived memory cache; no provider request was made.",
                    f"{cached['provider']}/{cached['model']}")
                return {"schema": "nodo.ai-execution.v2", "status": "completed", "delivery_status": "accepted",
                        "run": run, "completion": cached["completion"], "quality_gate": cached["quality_gate"],
                        "route_evidence": route_evidence, "fallback_used": False,
                        "cache": {"hit": True, "match_mode": cache_match_mode, "age_seconds": cached["age_seconds"], "provider_request_avoided": True,
                                  "input_tokens_avoided": cached["input_tokens"], "output_tokens_avoided": cached["output_tokens"]},
                        "token_usage": {"provider": cached["provider"], "model": cached["model"], "input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "source": "cache_reuse", "exact_for_billing": True},
                        "usage_note": "This exact request was reused from owner-scoped process memory; billed provider tokens for this run are zero."}
            started = time.perf_counter()
            deadline = started + float(timeout_seconds)
            attempts: list[dict[str, Any]] = []
            last_error: ProviderDispatchError | None = None
            for index, (target_provider, target_model) in enumerate(targets):
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    last_error = ProviderDispatchError("execution_deadline_exceeded")
                    attempts.append({"provider": target_provider, "model": target_model, "status": "not_started", "error_code": last_error.code, "queue_wait_ms": 0.0})
                    break
                circuit = self._circuit_snapshot(target_provider)
                if circuit["state"] == "open":
                    error = ProviderDispatchError("provider_circuit_open", retryable=True)
                    attempts.append({"provider": target_provider, "model": target_model, "status": "not_started",
                                     "error_code": error.code, "retry_after_seconds": circuit["retry_after_seconds"],
                                     "queue_wait_ms": 0.0})
                    last_error = error
                    continue
                slot_id, queue_wait_ms = self._acquire_provider_slot(
                    target_provider, run_id, deadline=time.monotonic() + remaining, owner=owner,
                )
                if slot_id is None:
                    circuit = self._circuit_snapshot(target_provider)
                    error = ProviderDispatchError("provider_circuit_open" if circuit["state"] == "open" else "provider_governor_wait_timeout", retryable=(circuit["state"] == "open"))
                    attempts.append({"provider": target_provider, "model": target_model, "status": "not_started", "error_code": error.code,
                                    "queue_wait_ms": queue_wait_ms, "governor": "shared_sqlite"})
                    last_error = error
                    break
                attempt_started = time.perf_counter()
                try:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        error = ProviderDispatchError("execution_deadline_exceeded")
                        attempts.append({"provider": target_provider, "model": target_model, "status": "not_started", "error_code": error.code, "queue_wait_ms": queue_wait_ms})
                        last_error = error
                        break
                    if target_provider in clean_provider_keys:
                        completion, usage, finish_reason = self._post_json(
                            target_provider, target_model, system, user_prompt, max_output_tokens, remaining, openai_api,
                            provider_api_key=clean_provider_keys[target_provider],
                        )
                    else:
                        completion, usage, finish_reason = self._post_json(
                            target_provider, target_model, system, user_prompt, max_output_tokens, remaining, openai_api,
                        )
                    self._record_provider_outcome(target_provider, success=True, slot_id=slot_id)
                    duration = round((time.perf_counter() - attempt_started) * 1000, 3)
                    attempts.append({"provider": target_provider, "model": target_model, "status": "completed", "duration_ms": duration, "queue_wait_ms": queue_wait_ms})
                    total_elapsed = round((time.perf_counter() - started) * 1000, 3)
                    quality_gate = self._evaluate_output(completion, finish_reason, output_format, required_terms, forbidden_terms)
                    delivery_status = "accepted" if quality_gate["accepted"] else "needs_review"
                    self._finish_run(run_id, status="completed", provider=target_provider, model=target_model, attempts=attempts,
                                     elapsed_ms=total_elapsed, input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens"),
                                     usage_details=usage, finish_reason=finish_reason, delivery_status=delivery_status,
                                     quality_gate_passed=quality_gate["accepted"])
                    token_note = f"; tokens input/output {usage['input_tokens']}/{usage['output_tokens']}" if usage.get("input_tokens") is not None or usage.get("output_tokens") is not None else ""
                    self._record_viewcode_activity(activity_owner, "ai.execution.completed",
                        f"Inference completed with delivery status {delivery_status}; elapsed {total_elapsed:.0f} ms{token_note}. Prompt and completion were not recorded.",
                        f"{target_provider}/{target_model}")
                    cache_stored = False
                    if cache_allowed and index == 0 and delivery_status == "accepted":
                        cache_stored = self._store_response_cache(response_cache_key, owner=owner, completion=completion,
                            provider=target_provider, model=target_model,
                            input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens"),
                            finish_reason=finish_reason, quality_gate=quality_gate)
                    return {"schema": "nodo.ai-execution.v2", "status": "completed", "delivery_status": delivery_status,
                            "run": self.get_run(run_id, owner=owner), "completion": completion, "quality_gate": quality_gate,
                            "route_evidence": route_evidence,
                            "cache": {"hit": False, "stored": cache_stored, "eligible": cache_allowed,
                                      "match_mode": cache_match_mode, "volatile_bypass": volatile_prompt},
                            "token_usage": ProviderTokenCounter.from_provider_usage(usage.get("input_tokens"), usage.get("output_tokens"),
                                provider=target_provider, model=target_model, provider_details=usage),
                            "usage_note": "Token usage is provider-reported and may omit cached/reasoning details; no cost is inferred.",
                            "fallback_used": index > 0}
                except ProviderDispatchError as exc:
                    self._record_provider_outcome(target_provider, success=False, error=exc, slot_id=slot_id)
                    duration = round((time.perf_counter() - attempt_started) * 1000, 3)
                    attempts.append({"provider": target_provider, "model": target_model, "status": "failed", "error_code": exc.code,
                                     "http_status": exc.status_code, "retryable": exc.retryable, "duration_ms": duration, "queue_wait_ms": queue_wait_ms})
                    last_error = exc
                    if not exc.retryable or index == len(targets) - 1:
                        break
                finally:
                    self._release_provider_slot(slot_id)
            total_elapsed = round((time.perf_counter() - started) * 1000, 3)
            error_code = last_error.code if last_error else "dispatch_failed"
            self._finish_run(run_id, status="failed", provider=provider_name, model=model_name, attempts=attempts, elapsed_ms=total_elapsed,
                             error_code=error_code, delivery_status="needs_review", quality_gate_passed=False)
            self._record_viewcode_activity(activity_owner, "ai.execution.failed",
                f"Inference did not complete; error {error_code}; {len(attempts)} provider attempt(s). Prompt and completion were not recorded.",
                f"{provider_name}/{model_name}", status="failed")
            return {"schema": "nodo.ai-execution.v2", "status": "failed", "delivery_status": "needs_review",
                    "run": self.get_run(run_id, owner=owner), "completion": None,
                    "quality_gate": {"schema": "nodo.output-quality-gate.v1", "accepted": False, "checks": [], "reason": "inference_not_completed"},
                    "route_evidence": route_evidence, "fallback_used": any(item.get("status") == "completed" for item in attempts[1:]),
                    "warning": "Provider requests are not retried after ambiguous network failures; inspect the run metadata before manually replaying."}


__all__ = ["ExecutionEngineError", "ExecutionEngineService", "ProviderDispatchError"]
