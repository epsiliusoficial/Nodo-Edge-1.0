from __future__ import annotations

import hashlib
import json
import re
import tomllib
from datetime import datetime, timezone
import uuid
from pathlib import Path
from typing import Any

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")
_REQUIREMENT_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*?)(?:\s*;\s*.*)?$")
_EXACT_RE = re.compile(r"^==\s*([A-Za-z0-9][A-Za-z0-9_.+-]*)$")


def normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_line(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not isinstance(line, str):
        return None
    if not stripped or stripped.startswith(("#", "-", "git+", "http://", "https://")):
        return None
    match = _REQUIREMENT_RE.match(stripped)
    if not match:
        return None
    name, constraint = match.groups()
    constraint = constraint.strip()
    pinned = _EXACT_RE.match(constraint)
    item: dict[str, Any] = {
        "name": name,
        "normalized": normalize_package_name(name),
        "constraint": constraint,
        "version": pinned.group(1) if pinned else None,
        "source": "requirements.txt",
    }
    return item


def collect_dependencies(package_dir: Path) -> list[dict[str, Any]]:
    dependencies: dict[str, dict[str, Any]] = {}
    requirements = package_dir / "requirements.txt"
    if requirements.is_file() and not requirements.is_symlink():
        try:
            lines = requirements.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            lines = []
        for line in lines[:1000]:
            item = _requirement_line(line)
            if item:
                dependencies[item["normalized"]] = item
    pyproject = package_dir / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
            raw = pyproject.read_bytes()
            if len(raw) <= 256 * 1024:
                project = tomllib.loads(raw.decode("utf-8")).get("project", {})
                for line in project.get("dependencies", [])[:1000]:
                    item = _requirement_line(line)
                    if item:
                        item["source"] = "pyproject.toml"
                        previous = dependencies.get(item["normalized"])
                        if previous:
                            constraints = list(dict.fromkeys(previous.get("constraints", [previous["constraint"]]) + [item["constraint"]]))
                            item["constraints"] = constraints
                            if previous["constraint"] != item["constraint"] or previous.get("conflict"):
                                item["conflict"] = True
                        dependencies[item["normalized"]] = item
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError, TypeError):
            pass
    return sorted(dependencies.values(), key=lambda item: item["normalized"])


def generate_sbom(package_dir: Path, inspection: dict[str, Any]) -> dict[str, Any]:
    manifest = inspection.get("manifest") or {}
    package_name = str(manifest.get("name") or manifest.get("id") or package_dir.name)
    package_version = str(manifest.get("version") or "0.0.0")
    package_ref = f"pkg:generic/nodo-connector/{manifest.get('id', package_dir.name)}@{package_version}"
    components: list[dict[str, Any]] = [{
        "type": "application",
        "bom-ref": package_ref,
        "name": package_name,
        "version": package_version,
        "publisher": manifest.get("publisher", "Unknown publisher"),
        "description": manifest.get("description", ""),
        "properties": [
            {"name": "nodo:protocol", "value": str(manifest.get("protocol", "unknown"))},
            {"name": "nodo:execution-enabled", "value": "false"},
            {"name": "nodo:content-sha256", "value": str(inspection.get("content_sha256", ""))},
        ],
    }]
    if manifest.get("license"):
        components[0]["licenses"] = [{"license": {"name": str(manifest["license"])[:120]}}]

    for dependency in collect_dependencies(package_dir):
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{dependency['normalized']}" + (f"@{dependency['version']}" if dependency.get("version") else ""),
            "name": dependency["name"],
            "purl": f"pkg:pypi/{dependency['normalized']}" + (f"@{dependency['version']}" if dependency.get("version") else ""),
            "properties": [
                {"name": "nodo:constraint", "value": dependency["constraint"] or "unspecified"},
                {"name": "nodo:declaration-source", "value": dependency["source"]},
                {"name": "nodo:version-resolved", "value": "true" if dependency.get("version") and not dependency.get("conflict") else "false"},
                {"name": "nodo:constraint-conflict", "value": "true" if dependency.get("conflict") else "false"},
            ],
        }
        if dependency.get("version"):
            component["version"] = dependency["version"]
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.UUID(hex=hashlib.sha256((package_ref + str(inspection.get("content_sha256"))).encode()).hexdigest()[:32])),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "NODO", "name": "NODO SBOM", "version": "0.7.0"}],
            "component": {"type": "application", "bom-ref": package_ref, "name": package_name, "version": package_version},
            "properties": [
                {"name": "nodo:sbom-completeness", "value": "declared-dependencies-only"},
                {"name": "nodo:plugins-executed", "value": "false"},
            ],
        },
        "components": components[1:],
        "dependencies": [{"ref": package_ref, "dependsOn": [item["bom-ref"] for item in components[1:]]}],
    }


class LocalAdvisoryAuditor:
    """Matches a locally supplied advisory feed against exact-pinned dependencies only."""

    def __init__(self, feed_path: Path) -> None:
        self.feed_path = feed_path

    def audit(self, package_dir: Path, inspection: dict[str, Any]) -> dict[str, Any]:
        dependencies = collect_dependencies(package_dir)
        if not self.feed_path.exists():
            return {
                "status": "not_checked",
                "feed_status": "not_configured",
                "coverage": "none",
                "matches": [],
                "unresolved": [item["name"] for item in dependencies],
                "note": "No hay una fuente local de avisos configurada. Esto no significa que no existan vulnerabilidades.",
            }
        try:
            raw = self.feed_path.read_bytes()
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Advisory feed exceeds 2 MiB.")
            feed = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return {"status": "feed_invalid", "feed_status": "invalid", "coverage": "none", "matches": [], "unresolved": [item["name"] for item in dependencies], "note": f"No se pudo leer el feed local ({type(exc).__name__})."}
        if not isinstance(feed, dict) or feed.get("schema_version") != "1.0" or not isinstance(feed.get("advisories"), list):
            return {"status": "feed_invalid", "feed_status": "invalid", "coverage": "none", "matches": [], "unresolved": [item["name"] for item in dependencies], "note": "El formato del feed local no es válido."}

        exact = {item["normalized"]: item for item in dependencies if item.get("version") and not item.get("conflict")}
        unresolved = [item["name"] for item in dependencies if not item.get("version") or item.get("conflict")]
        matches: list[dict[str, Any]] = []
        for advisory in feed["advisories"][:10000]:
            if not isinstance(advisory, dict):
                continue
            name = advisory.get("package")
            versions = advisory.get("affected_versions")
            if not isinstance(name, str) or not isinstance(versions, list):
                continue
            dep = exact.get(normalize_package_name(name))
            if dep and dep["version"] in versions:
                matches.append({
                    "id": str(advisory.get("id", "UNKNOWN"))[:100],
                    "package": dep["name"],
                    "version": dep["version"],
                    "severity": str(advisory.get("severity", "unknown"))[:20],
                    "summary": str(advisory.get("summary", ""))[:500],
                    "url": str(advisory.get("url", ""))[:500],
                })
        return {
            "status": "matches_found" if matches else "no_matches_in_local_feed",
            "feed_status": "loaded",
            "feed_advisories": len(feed["advisories"]),
            "coverage": "exact-pinned-dependencies-only",
            "matches": matches,
            "unresolved": unresolved,
            "note": "Auditoría limitada al feed local y a versiones exactas declaradas. No consulta Internet, no resuelve dependencias transitivas y no demuestra ausencia de vulnerabilidades.",
        }
