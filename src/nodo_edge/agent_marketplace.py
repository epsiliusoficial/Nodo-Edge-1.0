from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .security import ISSUABLE_SCOPES
from .shared_context import _reject_secret_keys
from .sqlite_utils import connect_sqlite

_SCHEMA = "nodo.agent-card.v1"
_DOMAIN = "nodo.agent-marketplace.card.signature.v1"
_ID_RE = re.compile(r"^agent_[a-z0-9][a-z0-9_-]{1,47}$")
_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][0-9A-Za-z.-]{1,32})?$")
_KEY_ID_RE = re.compile(r"^[a-f0-9]{64}$")
_CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
_MAX_CARD_BYTES = 64 * 1024
_ALLOWED_INTERFACES = {"REST", "MCP"}


class AgentMarketplaceError(ValueError):
    pass


def _canonical(value: dict[str, Any]) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AgentMarketplaceError("Agent card must contain finite JSON-compatible data.") from exc


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _card_payload(card: dict[str, Any]) -> bytes:
    body = {key: value for key, value in card.items() if key != "signature"}
    return _canonical({"domain": _DOMAIN, **body})


def _validate_card(card: Any) -> dict[str, Any]:
    required = {"schema", "id", "name", "version", "description", "requested_scopes", "capabilities", "interfaces", "metadata", "signature"}
    if not isinstance(card, dict) or set(card) != required:
        raise AgentMarketplaceError("Agent card must contain exactly the documented fields.")
    if card["schema"] != _SCHEMA:
        raise AgentMarketplaceError("Unsupported agent card schema.")
    if not isinstance(card["id"], str) or not _ID_RE.fullmatch(card["id"]):
        raise AgentMarketplaceError("Agent id must start with agent_ and use safe lowercase characters.")
    if not isinstance(card["name"], str) or not card["name"].strip() or len(card["name"].strip()) > 80 or any(ord(c) < 32 for c in card["name"]):
        raise AgentMarketplaceError("Agent name must contain 1 to 80 printable characters.")
    if not isinstance(card["version"], str) or not _VERSION_RE.fullmatch(card["version"]):
        raise AgentMarketplaceError("Agent version must use semantic version syntax.")
    if not isinstance(card["description"], str) or len(card["description"]) > 1000 or any(ord(c) < 32 and c not in "\n\t" for c in card["description"]):
        raise AgentMarketplaceError("Agent description is invalid or exceeds 1000 characters.")
    scopes = card["requested_scopes"]
    if not isinstance(scopes, list) or len(scopes) > 16 or any(not isinstance(item, str) for item in scopes) or len(scopes) != len(set(scopes)):
        raise AgentMarketplaceError("requested_scopes must contain up to 16 unique scope strings.")
    unknown_scopes = set(scopes) - ISSUABLE_SCOPES
    if unknown_scopes:
        raise AgentMarketplaceError("Agent requests non-delegable or unknown scopes: " + ", ".join(sorted(unknown_scopes)))
    capabilities = card["capabilities"]
    if not isinstance(capabilities, list) or len(capabilities) > 64 or any(not isinstance(item, str) or not _CAPABILITY_RE.fullmatch(item) for item in capabilities) or len(capabilities) != len(set(capabilities)):
        raise AgentMarketplaceError("capabilities must contain up to 64 unique safe capability identifiers.")
    interfaces = card["interfaces"]
    if not isinstance(interfaces, list) or not 1 <= len(interfaces) <= 2 or any(not isinstance(item, str) or item not in _ALLOWED_INTERFACES for item in interfaces) or len(interfaces) != len(set(interfaces)):
        raise AgentMarketplaceError("interfaces must contain REST and/or MCP exactly once.")
    metadata = card["metadata"]
    if not isinstance(metadata, dict) or len(_canonical(metadata)) > 8192:
        raise AgentMarketplaceError("metadata must be an object no larger than 8 KiB.")
    try:
        _reject_secret_keys(metadata)
    except ValueError as exc:
        raise AgentMarketplaceError(f"Agent metadata contains a credential-like field: {exc}") from exc
    signature = card["signature"]
    if not isinstance(signature, dict) or set(signature) != {"algorithm", "key_id", "public_key_b64", "signature_b64"}:
        raise AgentMarketplaceError("Agent signature metadata is malformed.")
    if signature["algorithm"] != "Ed25519" or not isinstance(signature["key_id"], str) or not _KEY_ID_RE.fullmatch(signature["key_id"]):
        raise AgentMarketplaceError("Agent signature algorithm or key identifier is invalid.")
    try:
        public_raw = base64.b64decode(signature["public_key_b64"], validate=True)
        signature_raw = base64.b64decode(signature["signature_b64"], validate=True)
        if len(public_raw) != 32 or len(signature_raw) != 64:
            raise ValueError("bad key or signature length")
    except (ValueError, TypeError) as exc:
        raise AgentMarketplaceError("Agent signature contains invalid base64 key material.") from exc
    key_id = hashlib.sha256(public_raw).hexdigest()
    if key_id != signature["key_id"]:
        raise AgentMarketplaceError("Agent publisher key fingerprint does not match the public key.")
    encoded = _canonical(card)
    if len(encoded) > _MAX_CARD_BYTES:
        raise AgentMarketplaceError("Agent card exceeds the 64 KiB limit.")
    return card


class AgentMarketplace:
    """Local catalogue of signed, declarative agent cards. It never executes agents or contacts endpoints."""

    def __init__(self, database: Path, trusted_publishers_dir: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.trusted_publishers_dir = Path(trusted_publishers_dir).resolve()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS agent_cards (
                package_key TEXT PRIMARY KEY, agent_id TEXT NOT NULL, version TEXT NOT NULL,
                manifest_json TEXT NOT NULL, key_id TEXT NOT NULL, lifecycle TEXT NOT NULL,
                imported_at INTEGER NOT NULL, promoted_at INTEGER,
                UNIQUE(agent_id, version)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_cards_lifecycle ON agent_cards(lifecycle, imported_at DESC)")

    def _verify(self, card: dict[str, Any]) -> dict[str, Any]:
        signature_info = card["signature"]
        public_raw = base64.b64decode(signature_info["public_key_b64"], validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(public_raw)
        try:
            public_key.verify(base64.b64decode(signature_info["signature_b64"], validate=True), _card_payload(card))
        except InvalidSignature as exc:
            raise AgentMarketplaceError("Agent card signature verification failed.") from exc
        trusted_path = self.trusted_publishers_dir / f"{signature_info['key_id']}.pub.pem"
        trusted = False
        try:
            trusted_key = serialization.load_pem_public_key(trusted_path.read_bytes())
            trusted = isinstance(trusted_key, Ed25519PublicKey) and _raw_public(trusted_key) == public_raw
        except (OSError, ValueError, TypeError):
            trusted = False
        return {"key_id": signature_info["key_id"], "signature_valid": True, "trusted": trusted}

    def import_card(self, raw: bytes) -> dict[str, Any]:
        if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_CARD_BYTES:
            raise AgentMarketplaceError("Agent card must contain 1 to 64 KiB.")
        try:
            card = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgentMarketplaceError("Agent card must be valid UTF-8 JSON.") from exc
        _validate_card(card)
        publisher = self._verify(card)
        package_key = f"{card['id']}@{card['version']}"
        lifecycle = "quarantined_verified" if publisher["trusted"] else "quarantined_untrusted"
        encoded = _canonical(card).decode("utf-8")
        now = int(time.time())
        with self._connect() as conn:
            try:
                conn.execute("INSERT INTO agent_cards(package_key,agent_id,version,manifest_json,key_id,lifecycle,imported_at) VALUES(?,?,?,?,?,?,?)", (package_key, card["id"], card["version"], encoded, publisher["key_id"], lifecycle, now))
            except sqlite3.IntegrityError as exc:
                raise AgentMarketplaceError("This agent ID and version already exists in the local registry.") from exc
        return {"package_key": package_key, "agent_id": card["id"], "version": card["version"], "lifecycle": lifecycle, "publisher": publisher, "requested_scopes": card["requested_scopes"], "execution_enabled": False, "endpoint_connection_enabled": False}

    def promote(self, package_key: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM agent_cards WHERE package_key=?", (package_key,)).fetchone()
            if row is None:
                raise AgentMarketplaceError("Agent card was not found.")
            if row["lifecycle"] == "revoked":
                raise AgentMarketplaceError("A revoked agent card cannot be promoted.")
            card = json.loads(row["manifest_json"])
            publisher = self._verify(card)
            if not publisher["trusted"]:
                raise AgentMarketplaceError("Agent publisher must be trusted locally before promotion.")
            conn.execute("UPDATE agent_cards SET lifecycle='catalog',promoted_at=? WHERE package_key=?", (int(time.time()), package_key))
        return {"package_key": package_key, "lifecycle": "catalog", "publisher": publisher, "execution_enabled": False, "endpoint_connection_enabled": False}

    def revoke(self, package_key: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE agent_cards SET lifecycle='revoked' WHERE package_key=? AND lifecycle!='revoked'", (package_key,))
            return cur.rowcount == 1

    def _refresh_row_lifecycle(self, row: sqlite3.Row, card: Any) -> tuple[str, dict[str, Any] | None]:
        lifecycle = str(row["lifecycle"])
        if lifecycle == "revoked":
            return lifecycle, None
        try:
            _validate_card(card)
            publisher = self._verify(card)
            if lifecycle == "catalog" and not publisher["trusted"]:
                lifecycle = "quarantined_untrusted"
            elif lifecycle.startswith("quarantined") and publisher["trusted"]:
                lifecycle = "quarantined_verified"
            with self._connect() as conn:
                conn.execute("UPDATE agent_cards SET lifecycle=? WHERE package_key=? AND lifecycle!='revoked'", (lifecycle, row["package_key"]))
            return lifecycle, publisher
        except (AgentMarketplaceError, ValueError, TypeError, KeyError):
            lifecycle = "quarantined_invalid"
            with self._connect() as conn:
                conn.execute("UPDATE agent_cards SET lifecycle=? WHERE package_key=? AND lifecycle!='revoked'", (lifecycle, row["package_key"]))
            return lifecycle, None

    def get(self, package_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM agent_cards WHERE package_key=?", (package_key,)).fetchone()
        if row is None:
            return None
        try:
            card = json.loads(row["manifest_json"])
        except (json.JSONDecodeError, TypeError):
            card = {}
        lifecycle, publisher = self._refresh_row_lifecycle(row, card)
        return {"package_key": row["package_key"], "lifecycle": lifecycle, "imported_at": row["imported_at"], "promoted_at": row["promoted_at"], "publisher_key_id": row["key_id"], "publisher": publisher, "card": card if isinstance(card, dict) else {}, "execution_enabled": False, "endpoint_connection_enabled": False}

    def list_cards(self) -> dict[str, list[dict[str, Any]]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT package_key,agent_id,version,manifest_json,key_id,lifecycle,imported_at,promoted_at FROM agent_cards ORDER BY imported_at DESC LIMIT 500").fetchall()
        quarantine: list[dict[str, Any]] = []
        catalog: list[dict[str, Any]] = []
        for row in rows:
            try:
                card = json.loads(row["manifest_json"])
            except (json.JSONDecodeError, TypeError):
                card = {}
            lifecycle, publisher = self._refresh_row_lifecycle(row, card)
            item = {"package_key": row["package_key"], "agent_id": row["agent_id"], "version": row["version"], "key_id": row["key_id"], "lifecycle": lifecycle, "imported_at": row["imported_at"], "promoted_at": row["promoted_at"], "card": card if isinstance(card, dict) else {}, "publisher": publisher, "execution_enabled": False, "endpoint_connection_enabled": False}
            if lifecycle == "catalog":
                catalog.append(item)
            else:
                quarantine.append(item)
        return {"quarantine": quarantine, "catalog": catalog, "mode": "signed_declarative_agent_cards_only"}


def sign_agent_card(card: dict[str, Any], private_key_path: Path, password: bytes | None = None) -> dict[str, Any]:
    """Sign a declarative card using the same local publisher key trust model as connectors."""
    body = dict(card)
    body.pop("signature", None)
    private = serialization.load_pem_private_key(Path(private_key_path).read_bytes(), password=password)
    if not isinstance(private, Ed25519PrivateKey):
        raise AgentMarketplaceError("Publisher private key must be Ed25519.")
    public_raw = _raw_public(private.public_key())
    key_id = hashlib.sha256(public_raw).hexdigest()
    unsigned = {**body, "signature": {"algorithm": "Ed25519", "key_id": key_id, "public_key_b64": base64.b64encode(public_raw).decode("ascii"), "signature_b64": ""}}
    _validate_card({**unsigned, "signature": {**unsigned["signature"], "signature_b64": base64.b64encode(b"\x00" * 64).decode("ascii")}})
    signature = private.sign(_card_payload(unsigned))
    signed = {**body, "signature": {"algorithm": "Ed25519", "key_id": key_id, "public_key_b64": base64.b64encode(public_raw).decode("ascii"), "signature_b64": base64.b64encode(signature).decode("ascii")}}
    _validate_card(signed)
    return signed
