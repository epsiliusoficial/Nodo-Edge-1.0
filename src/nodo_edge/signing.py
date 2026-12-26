from __future__ import annotations

import base64
import hashlib
import secrets
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


SIGNATURE_ALGORITHM = "Ed25519"
SIGNATURE_DOMAIN = "nodo.connector.package.v1"
_SIGNED_FIELDS = ("id", "name", "version", "description", "protocol", "entrypoint", "capabilities", "permissions", "publisher", "files_sha256", "license", "repository", "nodo_sdk_min", "nodo_sdk_max")


def _raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _key_id(public_key: Ed25519PublicKey) -> str:
    return hashlib.sha256(_raw_public_bytes(public_key)).hexdigest()


def generate_keypair(private_path: Path, public_path: Path, password: bytes | None = None) -> dict[str, str]:
    if password is not None and len(password) < 12:
        raise ValueError("Signing-key password must contain at least 12 bytes.")
    if private_path.resolve() == public_path.resolve():
        raise ValueError("Private and public key paths must be different.")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    if private_path.exists() or public_path.exists():
        raise FileExistsError("Key output already exists; choose new paths rather than overwriting a key.")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    _atomic_write(private_path, private_pem, 0o600)
    _atomic_write(public_path, public_pem, 0o644)
    return {"key_id": _key_id(public_key), "private_key": str(private_path), "public_key": str(public_path)}


def trust_public_key(public_path: Path, trusted_dir: Path) -> dict[str, str]:
    public_key = _load_public_key(public_path.read_bytes())
    key_id = _key_id(public_key)
    if is_revoked(key_id, trusted_dir):
        raise ValueError("This publisher key was revoked. A compromised key is never trusted again; use a new one.")
    trusted_dir.mkdir(parents=True, exist_ok=True)
    destination = trusted_dir / f"{key_id}.pub.pem"
    pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if destination.exists() and destination.read_bytes() != pem:
        raise ValueError("A different key already occupies this publisher identity.")
    _atomic_write(destination, pem, 0o644)
    return {"key_id": key_id, "trusted_key": str(destination)}


def is_revoked(key_id: str, trusted_dir: Path) -> bool:
    return (trusted_dir / f"{key_id}.revoked.json").exists()


def revoke_trusted_key(key_id: str, trusted_dir: Path, reason: str = "") -> dict[str, str]:
    """Stop trusting a publisher for good. Installed packages it signed stop running."""
    if not isinstance(key_id, str) or len(key_id) != 64 or any(char not in "0123456789abcdef" for char in key_id):
        raise ValueError("key_id must be a 64-character lowercase SHA-256 fingerprint.")
    target = trusted_dir / f"{key_id}.pub.pem"
    if not target.is_file():
        raise ValueError("Trusted publisher key was not found.")
    # The record goes first: a crash in between leaves the key revoked, not trusted.
    record = {"key_id": key_id, "revoked_at": datetime.now(timezone.utc).isoformat(), "reason": reason[:300]}
    _atomic_write(trusted_dir / f"{key_id}.revoked.json", json.dumps(record, ensure_ascii=False).encode("utf-8"), 0o644)
    target.unlink()
    return {"key_id": key_id, "revoked": "true"}


def sign_connector_package(package_dir: Path, private_path: Path, public_path: Path, password: bytes | None = None) -> dict[str, Any]:
    package_dir = package_dir.resolve()
    manifest_path = package_dir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError("Connector package must contain a regular manifest.json.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Connector manifest root must be an object.")
    from .plugins import ConnectorPackageInspector

    inspector = ConnectorPackageInspector(package_dir.parent)
    result = inspector.inspect(package_dir.name)
    if result.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"} or not result.get("content_sha256"):
        raise ValueError("Connector package must pass structural inspection before signing.")
    private_key = _load_private_key(private_path.read_bytes(), password)
    public_key = _load_public_key(public_path.read_bytes())
    if _raw_public_bytes(private_key.public_key()) != _raw_public_bytes(public_key):
        raise ValueError("The provided private and public keys do not match.")
    manifest["files_sha256"] = result["content_sha256"]
    payload = _canonical_payload(manifest)
    signature = private_key.sign(payload)
    raw_public = _raw_public_bytes(public_key)
    manifest["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": _key_id(public_key),
        "public_key": base64.b64encode(raw_public).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    _atomic_write(manifest_path, (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), 0o644)
    return {"package_id": manifest.get("id"), "key_id": _key_id(public_key), "files_sha256": result["content_sha256"], "signed": True}


def verify_connector_signature(manifest: dict[str, Any], content_sha256: str, trusted_dir: Path | None) -> dict[str, Any]:
    signature_info = manifest.get("signature")
    if signature_info is None:
        return {"status": "unsigned", "trusted": False, "key_id": None}
    if not isinstance(signature_info, dict) or set(signature_info) != {"algorithm", "key_id", "public_key", "signature"}:
        return {"status": "signature_invalid", "trusted": False, "key_id": None, "reason": "Malformed signature metadata."}
    if signature_info.get("algorithm") != SIGNATURE_ALGORITHM:
        return {"status": "signature_invalid", "trusted": False, "key_id": None, "reason": "Unsupported signature algorithm."}
    try:
        raw_public = base64.b64decode(signature_info["public_key"], validate=True)
        signature = base64.b64decode(signature_info["signature"], validate=True)
        if len(raw_public) != 32 or len(signature) != 64:
            raise ValueError("Unexpected Ed25519 key or signature length.")
        public_key = Ed25519PublicKey.from_public_bytes(raw_public)
        key_id = _key_id(public_key)
        if signature_info.get("key_id") != key_id:
            raise ValueError("Publisher key identifier does not match embedded public key.")
    except (KeyError, TypeError, ValueError) as exc:
        return {"status": "signature_invalid", "trusted": False, "key_id": None, "reason": str(exc)}

    if manifest.get("files_sha256") != content_sha256:
        return {"status": "signature_invalid", "trusted": False, "key_id": key_id, "reason": "Package content hash does not match signed manifest."}
    if trusted_dir is None:
        return {"status": "signature_untrusted", "trusted": False, "key_id": key_id, "reason": "No publisher trust store configured."}
    if is_revoked(key_id, trusted_dir):
        return {"status": "signature_revoked", "trusted": False, "key_id": key_id, "reason": "The publisher key was revoked."}
    trusted_path = trusted_dir / f"{key_id}.pub.pem"
    try:
        trusted_public = _load_public_key(trusted_path.read_bytes())
    except (OSError, ValueError, TypeError):
        return {"status": "signature_untrusted", "trusted": False, "key_id": key_id, "reason": "Publisher key is not trusted locally."}
    if _raw_public_bytes(trusted_public) != raw_public:
        return {"status": "signature_untrusted", "trusted": False, "key_id": key_id, "reason": "Trusted key record does not match embedded publisher key."}
    try:
        public_key.verify(signature, _canonical_payload(manifest))
    except InvalidSignature:
        return {"status": "signature_invalid", "trusted": False, "key_id": key_id, "reason": "Ed25519 signature verification failed."}
    return {"status": "signature_valid", "trusted": True, "key_id": key_id, "algorithm": SIGNATURE_ALGORITHM}


def _canonical_payload(manifest: dict[str, Any]) -> bytes:
    body = {"domain": SIGNATURE_DOMAIN}
    for field in _SIGNED_FIELDS:
        if field in manifest:
            body[field] = manifest[field]
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _load_private_key(pem: bytes, password: bytes | None) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem, password=password)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Private key must use Ed25519.")
    return key


def _load_public_key(pem: bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Public key must use Ed25519.")
    return key


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            temporary.chmod(mode)
        except OSError:
            pass
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
