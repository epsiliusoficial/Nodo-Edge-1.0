from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any


_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,47}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _valid_semver(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 32 and bool(_SEMVER_RE.fullmatch(value)) and all(len(part) <= 9 for part in value.split("."))


_ALLOWED_PROTOCOLS = {"simulator", "mqtt", "modbus-tcp", "opc-ua", "http"}
_ALLOWED_CAPABILITIES = {"telemetry.read", "events.subscribe", "alerts.create", "compute.transform"}


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    """Validate the minimal NODO connector manifest without executing connector code."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["Manifest root must be an object."]
    allowed_keys = {"id", "name", "version", "description", "protocol", "entrypoint", "capabilities", "permissions", "files_sha256", "publisher", "signature", "license", "repository", "nodo_sdk_min", "nodo_sdk_max"}
    extra_keys = set(manifest) - allowed_keys
    if extra_keys:
        errors.append(f"Unexpected manifest properties: {', '.join(sorted(str(key) for key in extra_keys))}.")
    connector_id = manifest.get("id")
    if not isinstance(connector_id, str) or not _ID_RE.fullmatch(connector_id):
        errors.append("id must be 3-48 lowercase characters, digits or hyphens and start with a letter.")
    if not isinstance(manifest.get("name"), str) or not manifest["name"].strip() or len(manifest["name"]) > 80:
        errors.append("name must be a non-empty string of at most 80 characters.")
    version = manifest.get("version")
    if not _valid_semver(version):
        errors.append("version must use x.y.z semantic version format.")
    if not isinstance(manifest.get("description"), str) or len(manifest["description"]) > 500:
        errors.append("description must be a string of at most 500 characters.")
    protocol = manifest.get("protocol")
    if not isinstance(protocol, str) or protocol not in _ALLOWED_PROTOCOLS:
        errors.append(f"protocol must be one of: {', '.join(sorted(_ALLOWED_PROTOCOLS))}.")
    capabilities = manifest.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities or any(not isinstance(item, str) or item not in _ALLOWED_CAPABILITIES for item in capabilities) or len(set(capabilities)) != len(capabilities):
        errors.append(f"capabilities must be a non-empty list selected from: {', '.join(sorted(_ALLOWED_CAPABILITIES))}.")
    permissions = manifest.get("permissions")
    if not isinstance(permissions, list) or any(not isinstance(item, str) or item not in {"telemetry:read", "events:read", "alerts:create"} for item in permissions) or len(set(permissions)) != len(permissions):
        errors.append("permissions must be a list containing only declared least-privilege scopes.")
    if "entrypoint" in manifest:
        entrypoint = manifest["entrypoint"]
        if not isinstance(entrypoint, str) or not entrypoint.strip() or len(entrypoint) > 160:
            errors.append("entrypoint must be a non-empty string of at most 160 characters.")
        elif "\x00" in entrypoint or "\\" in entrypoint or entrypoint.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", entrypoint) or ".." in PurePosixPath(entrypoint.replace("\\", "/")).parts:
            errors.append("entrypoint must not be an absolute path or contain traversal segments.")
    if "files_sha256" in manifest and (not isinstance(manifest["files_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", manifest["files_sha256"])):
        errors.append("files_sha256 must be a lowercase SHA-256 digest.")
    if "publisher" in manifest and (not isinstance(manifest["publisher"], str) or not manifest["publisher"].strip() or len(manifest["publisher"]) > 120):
        errors.append("publisher must be a non-empty string of at most 120 characters.")
    if "license" in manifest and (not isinstance(manifest["license"], str) or not manifest["license"].strip() or len(manifest["license"]) > 120):
        errors.append("license must be a non-empty string of at most 120 characters.")
    if "repository" in manifest and (not isinstance(manifest["repository"], str) or len(manifest["repository"]) > 300 or (manifest["repository"] and not manifest["repository"].startswith(("https://", "http://")))):
        errors.append("repository must be an HTTP(S) URL of at most 300 characters.")
    for field in ("nodo_sdk_min", "nodo_sdk_max"):
        if field in manifest and not _valid_semver(manifest[field]):
            errors.append(f"{field} must use x.y.z semantic version format.")
    if isinstance(manifest.get("nodo_sdk_min"), str) and isinstance(manifest.get("nodo_sdk_max"), str):
        if _valid_semver(manifest["nodo_sdk_min"]) and _valid_semver(manifest["nodo_sdk_max"]):
            if tuple(map(int, manifest["nodo_sdk_min"].split("."))) > tuple(map(int, manifest["nodo_sdk_max"].split("."))):
                errors.append("nodo_sdk_min cannot be greater than nodo_sdk_max.")
    if "signature" in manifest:
        signature = manifest["signature"]
        if not isinstance(signature, dict) or set(signature) != {"algorithm", "key_id", "public_key", "signature"}:
            errors.append("signature must contain exactly algorithm, key_id, public_key and signature.")
        else:
            if signature.get("algorithm") != "Ed25519":
                errors.append("signature.algorithm must be Ed25519.")
            if not isinstance(signature.get("key_id"), str) or not re.fullmatch(r"[a-f0-9]{64}", signature["key_id"]):
                errors.append("signature.key_id must be a SHA-256 publisher key identifier.")
            for field in ("public_key", "signature"):
                if not isinstance(signature.get(field), str) or not signature[field] or len(signature[field]) > 512:
                    errors.append(f"signature.{field} must be a bounded base64 string.")
    return errors
