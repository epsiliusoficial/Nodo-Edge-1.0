from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from . import SDK_VERSION
from .connectors.manifest import validate_manifest
from .plugins import ConnectorPackageInspector
from .sbom import LocalAdvisoryAuditor, generate_sbom

MAX_ARCHIVE_BYTES = 12 * 1024 * 1024
MAX_UNPACKED_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_FILES = 500
MAX_COMPRESSION_RATIO = 100
_PACKAGE_KEY_RE = re.compile(r"^([a-z][a-z0-9-]{2,47})@(\d+\.\d+\.\d+)$")


class MarketplaceError(ValueError):
    pass


def _version_tuple(value: str) -> tuple[int, int, int]:
    parts = value.split(".")
    if len(parts) != 3 or any(not item.isdigit() for item in parts):
        raise MarketplaceError("Version must use numeric x.y.z semantic version format.")
    return tuple(int(item) for item in parts)  # type: ignore[return-value]


def _compatibility(manifest: dict[str, Any]) -> dict[str, str]:
    current = _version_tuple(SDK_VERSION)
    minimum = manifest.get("nodo_sdk_min")
    maximum = manifest.get("nodo_sdk_max")
    if not minimum and not maximum:
        return {"status": "not_declared", "reason": "El paquete no declara un rango compatible de NODO SDK."}
    try:
        minimum_tuple = _version_tuple(minimum) if minimum else None
        maximum_tuple = _version_tuple(maximum) if maximum else None
    except (AttributeError, TypeError, ValueError):
        return {"status": "invalid_manifest", "reason": "El rango de compatibilidad SDK está mal formado."}
    if minimum_tuple and current < minimum_tuple:
        return {"status": "incompatible", "reason": f"Requires NODO SDK >= {minimum}; current is {SDK_VERSION}."}
    if maximum_tuple and current > maximum_tuple:
        return {"status": "incompatible", "reason": f"Supports NODO SDK <= {maximum}; current is {SDK_VERSION}."}
    return {"status": "compatible", "reason": f"Compatible con NODO SDK {SDK_VERSION}."}


class ConnectorMarketplace:
    """Local-first package registry. Imports and stages ZIPs; never executes connector code."""

    def __init__(self, data_dir: Path, trusted_publishers_dir: Path) -> None:
        self.root = data_dir.resolve() / "marketplace"
        self.quarantine = self.root / "quarantine"
        self.installed = self.root / "catalog"
        self.quarantine.mkdir(parents=True, exist_ok=True)
        self.installed.mkdir(parents=True, exist_ok=True)
        self.trusted_publishers_dir = trusted_publishers_dir.resolve()
        self.quarantine_inspector = ConnectorPackageInspector(self.quarantine, self.trusted_publishers_dir)
        self.installed_inspector = ConnectorPackageInspector(self.installed, self.trusted_publishers_dir)
        self.auditor = LocalAdvisoryAuditor(data_dir.resolve() / "advisories.json")

    def import_archive(self, archive: bytes) -> dict[str, Any]:
        if not isinstance(archive, bytes) or not archive:
            raise MarketplaceError("A non-empty ZIP archive is required.")
        if len(archive) > MAX_ARCHIVE_BYTES:
            raise MarketplaceError("Archive exceeds the 12 MiB upload limit.")
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(prefix=".nodo-market-", suffix=".zip", dir=self.quarantine, delete=False) as handle:
                handle.write(archive)
                temp_path = Path(handle.name)
            with zipfile.ZipFile(temp_path, "r") as bundle:
                safe_entries = self._validate_archive(bundle)
                with tempfile.TemporaryDirectory(prefix=".stage-", dir=self.quarantine) as temp_dir:
                    staging = Path(temp_dir)
                    self._extract_safe(bundle, safe_entries, staging)
                    manifest_path = staging / "manifest.json"
                    if not manifest_path.is_file() or manifest_path.is_symlink():
                        raise MarketplaceError("ZIP root must contain manifest.json.")
                    try:
                        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise MarketplaceError("manifest.json is not valid UTF-8 JSON.") from exc
                    errors = validate_manifest(manifest)
                    if errors:
                        raise MarketplaceError("Invalid connector manifest: " + " ".join(errors))
                    entrypoint = manifest.get("entrypoint")
                    if entrypoint:
                        module_path = entrypoint.split(":", 1)[0]
                        candidate = staging.joinpath(*PurePosixPath(module_path).parts)
                        if staging.resolve() not in candidate.resolve().parents or not candidate.is_file() or candidate.is_symlink():
                            raise MarketplaceError("Manifest entrypoint must reference a regular file inside the package.")
                    package_key = f"{manifest['id']}@{manifest['version']}"
                    folder_name = f"{manifest['id']}__{manifest['version']}"
                    destination = self.quarantine / folder_name
                    if destination.exists() or (self.installed / folder_name).exists():
                        raise MarketplaceError("This connector version already exists in the local registry.")
                    # Ensure every file is regular and the inspector can digest the complete tree.
                    os.replace(staging, destination)
            inspection = self.quarantine_inspector.inspect(folder_name)
            if inspection.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
                shutil.rmtree(self.quarantine / folder_name, ignore_errors=True)
                raise MarketplaceError("Package failed structural inspection: " + "; ".join(inspection.get("errors", [])))
            compatibility = _compatibility(inspection.get("manifest") or {})
            if compatibility["status"] == "incompatible":
                lifecycle = "quarantined_incompatible"
            elif inspection.get("static_risk") == "high":
                lifecycle = "quarantined_high_risk"
            elif inspection.get("publisher_signature", {}).get("trusted") is True:
                lifecycle = "quarantined_verified"
            else:
                lifecycle = "quarantined_untrusted"
            return {
                "package_key": package_key,
                "lifecycle": lifecycle,
                "inspection": inspection,
                "compatibility": compatibility,
                "execution_enabled": False,
                "next_step": "Promoción administrativa disponible únicamente para paquetes firmados por una clave localmente confiable y sin hallazgos estáticos de alto riesgo." if lifecycle == "quarantined_verified" else "Revisar publicador, firma, manifiesto y hallazgos antes de cualquier promoción.",
            }
        except zipfile.BadZipFile as exc:
            raise MarketplaceError("Uploaded file is not a valid ZIP archive.") from exc
        finally:
            if temp_path:
                temp_path.unlink(missing_ok=True)

    def _validate_archive(self, bundle: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        infos = bundle.infolist()
        if not infos or len(infos) > MAX_ARCHIVE_FILES:
            raise MarketplaceError("Archive must contain between 1 and 500 entries.")
        seen: set[str] = set()
        safe: list[zipfile.ZipInfo] = []
        file_paths: set[str] = set()
        all_paths: set[str] = set()
        unpacked = 0
        for info in infos:
            raw_name = info.filename
            if not raw_name or "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("./"):
                raise MarketplaceError("Archive contains an invalid path.")
            canonical_name = raw_name[:-1] if raw_name.endswith("/") else raw_name
            raw_parts = canonical_name.split("/")
            path = PurePosixPath(raw_name)
            if len(raw_name) > 512 or len(path.parts) > 10 or any(len(part) > 180 for part in path.parts):
                raise MarketplaceError("Archive path exceeds the path safety limits.")
            if path.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts) or (path.parts and ":" in path.parts[0]):
                raise MarketplaceError("Archive contains an absolute or traversal path.")
            invalid_windows = any(part.endswith((" ", ".")) or any(char in part for char in '<>:"|?*') or part.split(".", 1)[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))} for part in raw_parts)
            if invalid_windows:
                raise MarketplaceError("Archive contains a path that is not portable to Windows filesystems.")
            normalized = path.as_posix().casefold().rstrip("/")
            if normalized in seen:
                raise MarketplaceError("Archive contains duplicate or case-colliding paths.")
            seen.add(normalized)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise MarketplaceError("Symbolic links are not allowed in connector archives.")
            file_type = stat.S_IFMT(mode)
            if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                raise MarketplaceError("Special filesystem entries are not allowed in connector archives.")
            if info.flag_bits & 0x1:
                raise MarketplaceError("Encrypted ZIP entries are not supported.")
            all_paths.add(normalized)
            if info.is_dir():
                continue
            file_paths.add(normalized)
            unpacked += info.file_size
            if info.file_size < 0 or unpacked > MAX_UNPACKED_BYTES:
                raise MarketplaceError("Archive exceeds the 8 MiB uncompressed size limit.")
            if info.file_size and info.compress_size == 0:
                raise MarketplaceError("Archive contains an invalid compression ratio.")
            if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                raise MarketplaceError("Archive compression ratio exceeds the safety limit.")
            safe.append(info)
        for item in all_paths:
            parts = item.split("/")
            if any("/".join(parts[:index]) in file_paths for index in range(1, len(parts))):
                raise MarketplaceError("Archive contains a file/directory path collision.")
        if "manifest.json" not in seen:
            raise MarketplaceError("ZIP root must contain manifest.json.")
        if not any(info.filename == "manifest.json" for info in safe):
            raise MarketplaceError("manifest.json must be a regular file at archive root.")
        return safe

    @staticmethod
    def _extract_safe(bundle: zipfile.ZipFile, entries: list[zipfile.ZipInfo], target: Path) -> None:
        for info in entries:
            relative = PurePosixPath(info.filename)
            destination = target.joinpath(*relative.parts)
            resolved = destination.resolve()
            if target.resolve() not in resolved.parents:
                raise MarketplaceError("Archive extraction escaped the staging directory.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists() or destination.is_symlink():
                raise MarketplaceError("Archive contains colliding output paths.")
            remaining = info.file_size
            with bundle.open(info, "r") as source, destination.open("xb") as output:
                while True:
                    chunk = source.read(64 * 1024)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise MarketplaceError("ZIP entry expanded beyond its declared size.")
                    output.write(chunk)
                if remaining != 0:
                    raise MarketplaceError("ZIP entry is truncated or inconsistent.")

    def _iter(self, root: Path, inspector: ConnectorPackageInspector, lifecycle: str) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for item in inspector.scan():
            manifest = item.get("manifest") or {}
            version = manifest.get("version", "0.0.0")
            key = f"{manifest.get('id', item.get('package_id'))}@{version}"
            result.append({
                "package_key": key,
                "lifecycle": lifecycle,
                "package_id": manifest.get("id", item.get("package_id")),
                "name": manifest.get("name", item.get("package_id")),
                "version": version,
                "status": item.get("status"),
                "signature": item.get("publisher_signature", {}).get("status", "unknown"),
                "static_risk": item.get("static_risk", "unknown"),
                "compatibility": _compatibility(manifest),
                "execution_enabled": False,
                "errors": item.get("errors", []),
            })
        return result

    def list_packages(self) -> dict[str, Any]:
        return {
            "quarantine": self._iter(self.quarantine, self.quarantine_inspector, "quarantine"),
            "catalog": self._iter(self.installed, self.installed_inspector, "catalog"),
            "execution_enabled": False,
            "note": "El catálogo distribuye metadatos y paquetes inspeccionados. La ejecución de código de terceros está deshabilitada.",
        }

    def _resolve(self, package_key: str) -> tuple[Path, ConnectorPackageInspector, str]:
        if not isinstance(package_key, str) or len(package_key) > 90:
            raise MarketplaceError("Invalid package key; expected connector-id@x.y.z.")
        match = _PACKAGE_KEY_RE.fullmatch(package_key)
        if not match:
            raise MarketplaceError("Invalid package key; expected connector-id@x.y.z.")
        package_id, version = match.groups()
        folder = f"{package_id}__{version}"
        for root, inspector, lifecycle in (
            (self.quarantine, self.quarantine_inspector, "quarantine"),
            (self.installed, self.installed_inspector, "catalog"),
        ):
            path = root / folder
            if path.is_dir() and not path.is_symlink():
                return path, inspector, lifecycle
        raise MarketplaceError("Package was not found in the local marketplace.")

    def promote(self, package_key: str) -> dict[str, Any]:
        source, inspector, lifecycle = self._resolve(package_key)
        if lifecycle != "quarantine":
            raise MarketplaceError("Package is already in the catalog.")
        inspection = inspector.inspect(source.name)
        if inspection.get("declared_integrity") != "match":
            raise MarketplaceError("Package integrity must match its declared signed hash before promotion.")
        signature = inspection.get("publisher_signature", {})
        if signature.get("status") != "signature_valid" or signature.get("trusted") is not True:
            raise MarketplaceError("Promotion requires a valid Ed25519 signature from a locally trusted publisher.")
        if inspection.get("static_risk") == "high":
            raise MarketplaceError("Package has high-risk static findings and cannot be promoted.")
        compatibility = _compatibility(inspection.get("manifest") or {})
        if compatibility["status"] == "incompatible":
            raise MarketplaceError(compatibility["reason"])
        destination = self.installed / source.name
        if destination.exists():
            raise MarketplaceError("This package version already exists in the catalog.")
        os.replace(source, destination)
        return {
            "package_key": package_key,
            "lifecycle": "catalog",
            "signature": "signature_valid",
            "compatibility": compatibility,
            "execution_enabled": False,
            "message": "Package promoted to local catalog. No connector code was executed.",
        }

    def sbom(self, package_key: str) -> dict[str, Any]:
        package_dir, inspector, _ = self._resolve(package_key)
        inspection = inspector.inspect(package_dir.name)
        if inspection.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
            raise MarketplaceError("Cannot generate an SBOM for a structurally invalid package.")
        return generate_sbom(package_dir, inspection)

    def audit(self, package_key: str) -> dict[str, Any]:
        package_dir, inspector, _ = self._resolve(package_key)
        inspection = inspector.inspect(package_dir.name)
        if inspection.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
            raise MarketplaceError("Cannot audit dependencies of a structurally invalid package.")
        return self.auditor.audit(package_dir, inspection)

    def set_advisory_feed(self, feed: Any) -> dict[str, Any]:
        if not isinstance(feed, dict) or set(feed) != {"schema_version", "advisories"} or feed.get("schema_version") != "1.0":
            raise MarketplaceError("Advisory feed must contain only schema_version='1.0' and advisories.")
        advisories = feed.get("advisories")
        if not isinstance(advisories, list) or len(advisories) > 10000:
            raise MarketplaceError("Advisories must be a list of at most 10,000 entries.")
        validated: list[dict[str, Any]] = []
        seen: set[str] = set()
        for index, item in enumerate(advisories):
            if not isinstance(item, dict) or set(item) - {"id", "package", "affected_versions", "severity", "summary", "url"}:
                raise MarketplaceError(f"Advisory {index} has an invalid object shape.")
            advisory_id = item.get("id")
            package = item.get("package")
            versions = item.get("affected_versions")
            severity = item.get("severity", "unknown")
            if not isinstance(advisory_id, str) or not advisory_id.strip() or len(advisory_id) > 100:
                raise MarketplaceError(f"Advisory {index} requires a bounded non-empty id.")
            if advisory_id in seen:
                raise MarketplaceError(f"Duplicate advisory id: {advisory_id}.")
            seen.add(advisory_id)
            if not isinstance(package, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", package):
                raise MarketplaceError(f"Advisory {advisory_id} has an invalid package name.")
            if not isinstance(versions, list) or not versions or len(versions) > 100 or any(not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}", version) for version in versions):
                raise MarketplaceError(f"Advisory {advisory_id} requires bounded exact affected_versions.")
            if not isinstance(severity, str) or severity not in {"critical", "high", "medium", "low", "unknown"}:
                raise MarketplaceError(f"Advisory {advisory_id} has an unsupported severity.")
            summary = item.get("summary", "")
            url = item.get("url", "")
            if not isinstance(summary, str) or len(summary) > 500:
                raise MarketplaceError(f"Advisory {advisory_id} summary exceeds 500 characters.")
            if not isinstance(url, str) or len(url) > 500 or (url and not url.startswith(("https://", "http://"))):
                raise MarketplaceError(f"Advisory {advisory_id} URL must be HTTP(S) and at most 500 characters.")
            validated.append({"id": advisory_id, "package": package, "affected_versions": sorted(set(versions)), "severity": severity, "summary": summary, "url": url})
        payload = {"schema_version": "1.0", "advisories": validated}
        destination = self.auditor.feed_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(prefix=".advisories-", suffix=".tmp", mode="w", encoding="utf-8", dir=destination.parent, delete=False) as handle:
                temporary = Path(handle.name)
                json.dump(payload, handle, ensure_ascii=False, indent=2, allow_nan=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, destination)
        finally:
            if temporary:
                temporary.unlink(missing_ok=True)
        return {"status": "updated", "advisories": len(validated), "feed_path": str(destination), "coverage": "exact-pinned-dependencies-only"}
