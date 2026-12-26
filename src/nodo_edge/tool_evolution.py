"""Per-tool contract evolution and regression intelligence.

This lab evaluates registered tool contracts without invoking the tools. It
builds bounded, schema-derived positive/negative fixtures, stores only
aggregate check outcomes and hashes, and creates reviewable recommendations.
It never edits production code, definitions, permissions, or executes project
payloads.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
from datetime import date, datetime, timezone
from pathlib import Path
from secrets import token_hex
from typing import Any, Iterable

from .config import secure_private_file
from .sqlite_utils import connect_sqlite
from .tool_contracts import ToolContractError, validate_schema_definition, validate_tool_arguments

_SCHEMA = "nodo.tool-evolution-lab.v1"
_SUITE_VERSION = "contract-canary-v1.1"
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,99}$")
_MAX_TOOLS = 1000
_MAX_FIXTURE_DEPTH = 10
_MAX_ARRAY_FIXTURE = 24
_MAX_STORED_REPORT_BYTES = 4 * 1024 * 1024


class ToolEvolutionError(ValueError):
    """Invalid tool-evolution request or incomparable evidence."""


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _safe_name(value: Any) -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise ToolEvolutionError("tool name is invalid.")
    return value


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class ToolEvolutionLab:
    """Contract-only evolution lab for static and dynamic registered tools."""

    def __init__(self, database: Path | str, scope_map: dict[str, set[str] | frozenset[str]]) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.scope_map = {str(name): frozenset(scopes) for name, scopes in scope_map.items()}
        self._initialize()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS tool_evolution_runs (
                run_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                suite_sha256 TEXT NOT NULL,
                tool_set_sha256 TEXT NOT NULL,
                catalog_sha256 TEXT NOT NULL,
                total_tools INTEGER NOT NULL,
                passed_checks INTEGER NOT NULL,
                failed_checks INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_evolution_owner_time ON tool_evolution_runs(owner_id, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_evolution_owner_catalog ON tool_evolution_runs(owner_id, tool_set_sha256, suite_sha256)")

    @staticmethod
    def _pattern_sample(pattern: str, min_length: int = 0, max_length: int = 512) -> str | None:
        candidates = [
            "a", "x", "test", "sample", "demo", "abc", "A", "0", "1", "a1",
            "project_1", "project-1", "test-project", "2026-01-01", "2026-01-01T00:00:00Z",
            "sup_" + "a" * 16, "sxe_" + "a" * 16, "team_" + "a" * 16,
            "emulator-5554", "https://example.test", "user@example.test",
            "3d-modeling.create", "code.review", "image.generate", "project.inspect",
        ]
        seed = "a" * max(1, min(min_length, 128))
        candidates.extend([seed, "x" * max(1, min(min_length, 128)), "test" + "a" * max(0, min_length - 4)])
        try:
            compiled = re.compile(pattern)
        except re.error:
            return None
        for candidate in candidates:
            if min_length <= len(candidate) <= max_length and compiled.fullmatch(candidate):
                return candidate
        # Deterministic bounded search for common identifier and numeric patterns.
        for prefix in ("a", "A", "0", "test", "project", "device", "file", "item", "nodo", "tevr_", "cred_", "int_", "obj_", "task_", "rel_", "pmlink_", "evs_", "evsub_", "flow_", "iap_", "app_", "bench_", "nblind_", "replan_", "sup_", "supeval_", "sxe_", "itm_", "agent_", "team_", "pro_"):
            for suffix in ("", "0", "1", "_1", "-1", "-test", "123", "a" * 64):
                candidate = prefix + suffix
                if min_length <= len(candidate) <= max_length and compiled.fullmatch(candidate):
                    return candidate
        # Build samples for the common anchored identifier grammar used by
        # NODO (fixed prefix followed by a bounded character class).
        match = re.fullmatch(r"\^([A-Za-z0-9_.:-]+)(\[[^\]]+\])\{(\d+)(?:,(\d*))?\}\$", pattern)
        if match:
            prefix, char_class, minimum_repeat, _maximum_repeat = match.groups()
            allowed = char_class[1:-1]
            fill = next((ch for ch in "aA0_-" if re.fullmatch("[" + allowed + "]", ch)), None)
            if fill is not None:
                candidate = prefix + fill * int(minimum_repeat)
                if min_length <= len(candidate) <= max_length and compiled.fullmatch(candidate):
                    return candidate
        # A single repeated character class, common for hashes and opaque IDs.
        match = re.fullmatch(r"\^\[([^\]]+)\]\{(\d+)(?:,(\d*))?\}\$", pattern)
        if match:
            allowed, minimum_repeat, _maximum_repeat = match.groups()
            fill = next((ch for ch in "aA0_-" if re.fullmatch("[" + allowed + "]", ch)), None)
            if fill is not None:
                candidate = fill * int(minimum_repeat)
                if min_length <= len(candidate) <= max_length and compiled.fullmatch(candidate):
                    return candidate
        # Two-class identifier grammar: first character plus a repeated tail.
        match = re.fullmatch(r"\^\[([^\]]+)\](\[[^\]]+\])\{(\d+)(?:,(\d*))?\}\$", pattern)
        if match:
            first_class, tail_class, minimum_repeat, _maximum_repeat = match.groups()
            first = next((ch for ch in "aA0_" if re.fullmatch("[" + first_class + "]", ch)), None)
            tail_allowed = tail_class[1:-1]
            tail = next((ch for ch in "aA0_-_" if re.fullmatch("[" + tail_allowed + "]", ch)), None)
            if first is not None and tail is not None:
                candidate = first + tail * int(minimum_repeat)
                if min_length <= len(candidate) <= max_length and compiled.fullmatch(candidate):
                    return candidate
        special = {
            r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$": "com.example.app",
            r"^agent_[a-z0-9][a-z0-9_-]{1,47}@\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][0-9A-Za-z.-]{1,32})?$": "agent_demo@1.0.0",
        }.get(pattern)
        if special and min_length <= len(special) <= max_length and compiled.fullmatch(special):
            return special
        return None

    @classmethod
    def _sample_value(cls, schema: dict[str, Any], depth: int = 0) -> Any:
        if depth > _MAX_FIXTURE_DEPTH:
            raise ToolEvolutionError("fixture_depth_exceeded")
        enum = schema.get("enum")
        if isinstance(enum, list) and enum:
            return enum[0]
        expected = schema.get("type")
        if isinstance(expected, list):
            expected = next((item for item in expected if item != "null"), expected[0])
        if expected == "object" or (expected is None and isinstance(schema.get("properties"), dict)):
            props = schema.get("properties", {})
            required = schema.get("required", [])
            if not isinstance(props, dict) or not isinstance(required, list):
                raise ToolEvolutionError("object_schema_not_generatable")
            result: dict[str, Any] = {}
            for key in required:
                child = props.get(key)
                if not isinstance(child, dict):
                    raise ToolEvolutionError("required_property_schema_missing")
                result[key] = cls._sample_value(child, depth + 1)
            minimum = int(schema.get("minProperties", len(result)))
            if minimum > 64:
                raise ToolEvolutionError("object_min_properties_too_large")
            for key, child in props.items():
                if len(result) >= minimum:
                    break
                if key not in result:
                    result[key] = cls._sample_value(child, depth + 1)
            additional = schema.get("additionalProperties", True)
            while len(result) < minimum:
                if additional is False:
                    raise ToolEvolutionError("object_min_properties_conflicts_with_closed_schema")
                extra_key = f"nodo_extra_{len(result)}"
                if isinstance(additional, dict):
                    result[extra_key] = cls._sample_value(additional, depth + 1)
                else:
                    result[extra_key] = "sample"
            maximum = schema.get("maxProperties")
            if maximum is not None and len(result) > int(maximum):
                raise ToolEvolutionError("required_properties_exceed_maximum")
            return result
        if expected == "array":
            item_schema = schema.get("items")
            if not isinstance(item_schema, dict):
                raise ToolEvolutionError("array_items_schema_missing")
            minimum = int(schema.get("minItems", 0))
            if minimum > _MAX_ARRAY_FIXTURE:
                raise ToolEvolutionError("array_min_items_too_large")
            maximum = schema.get("maxItems")
            if maximum is not None and minimum > int(maximum):
                raise ToolEvolutionError("array_bounds_invalid")
            return [cls._sample_value(item_schema, depth + 1) for _ in range(minimum)]
        if expected == "string" or (expected is None and any(k in schema for k in ("pattern", "format", "minLength"))):
            minimum = int(schema.get("minLength", 0))
            maximum = int(schema.get("maxLength", max(512, minimum)))
            if minimum > maximum or minimum > 512:
                raise ToolEvolutionError("string_bounds_not_generatable")
            if schema.get("format") == "date":
                candidate = date(2026, 1, 1).isoformat()
            elif schema.get("format") == "date-time":
                candidate = "2026-01-01T00:00:00Z"
            elif schema.get("pattern"):
                candidate = cls._pattern_sample(str(schema["pattern"]), minimum, maximum)
                if candidate is None:
                    raise ToolEvolutionError("pattern_fixture_not_found")
            else:
                candidate = "x" * max(1, minimum)
            if len(candidate) < minimum:
                candidate += "x" * (minimum - len(candidate))
            if len(candidate) > maximum:
                raise ToolEvolutionError("string_fixture_exceeds_maximum")
            return candidate
        if expected == "integer":
            lower = schema.get("minimum", schema.get("exclusiveMinimum", 0))
            upper = schema.get("maximum", schema.get("exclusiveMaximum", None))
            candidate = math.ceil(float(lower))
            if "exclusiveMinimum" in schema and candidate <= float(schema["exclusiveMinimum"]):
                candidate = math.floor(float(schema["exclusiveMinimum"])) + 1
            if upper is not None:
                limit = math.floor(float(upper))
                if "exclusiveMaximum" in schema:
                    limit = math.ceil(float(upper)) - 1
                if candidate > limit:
                    raise ToolEvolutionError("integer_bounds_not_generatable")
            return int(candidate)
        if expected == "number":
            lower = schema.get("minimum", schema.get("exclusiveMinimum", 0))
            candidate = float(lower)
            if "exclusiveMinimum" in schema:
                candidate = float(schema["exclusiveMinimum"]) + 0.5
            upper = schema.get("maximum", schema.get("exclusiveMaximum"))
            if upper is not None and candidate > float(upper):
                raise ToolEvolutionError("number_bounds_not_generatable")
            if "exclusiveMaximum" in schema and candidate >= float(schema["exclusiveMaximum"]):
                raise ToolEvolutionError("number_bounds_not_generatable")
            return candidate
        if expected == "boolean":
            return False
        if expected == "null":
            return None
        if expected is None:
            return None
        raise ToolEvolutionError("unsupported_fixture_type")

    @staticmethod
    def _opposite_type(value: Any, schema: dict[str, Any]) -> Any:
        allowed = schema.get("type")
        allowed_types = set(allowed if isinstance(allowed, list) else ([allowed] if allowed else []))
        candidates = ["wrong", 7, 1.5, False, [], {}, None]
        for candidate in candidates:
            kind = (
                "null" if candidate is None else "boolean" if isinstance(candidate, bool) else
                "integer" if isinstance(candidate, int) else "number" if isinstance(candidate, float) else
                "string" if isinstance(candidate, str) else "array" if isinstance(candidate, list) else "object"
            )
            if kind not in allowed_types and not (kind == "integer" and "number" in allowed_types):
                return candidate
        return "__nodo_invalid_type__"

    @staticmethod
    def _check(name: str, passed: bool, code: str = "") -> dict[str, Any]:
        return {"name": name, "passed": bool(passed), "code": code or ("ok" if passed else "check_failed")}

    @classmethod
    def _evaluate_one(cls, definition: dict[str, Any], scopes: frozenset[str] | set[str] | None) -> dict[str, Any]:
        name = str(definition.get("name", "unknown"))
        schema = definition.get("inputSchema")
        checks: list[dict[str, Any]] = []
        issues = validate_schema_definition(schema)
        checks.append(cls._check("schema_definition_valid", not issues, "schema_invalid" if issues else ""))
        required_scopes = frozenset(scopes or ())
        checks.append(cls._check("scope_policy_registered", scopes is not None, "scope_policy_missing" if scopes is None else ""))
        description = definition.get("description")
        if not isinstance(description, str) or len(description.strip()) < 24:
            doc_issue = "description_too_short"
        else:
            doc_issue = ""
        recommendations: list[dict[str, Any]] = []
        if doc_issue:
            recommendations.append({"code": doc_issue, "priority": "medium", "change_kind": "documentation", "action": "Documentar propósito, efectos, límites y requisitos de verificación."})
        if not isinstance(schema, dict):
            schema = {}
        if schema.get("additionalProperties", True) is not False:
            recommendations.append({"code": "loose_root_contract", "priority": "medium", "change_kind": "contract_hardening", "action": "Revisar si additionalProperties=false es compatible; limitar claves inesperadas cuando corresponda."})
        properties = schema.get("properties", {}) if isinstance(schema.get("properties", {}), dict) else {}
        weak_properties = []
        for prop_name, prop_schema in properties.items():
            if not isinstance(prop_schema, dict):
                weak_properties.append(str(prop_name))
                continue
            prop_type = prop_schema.get("type")
            constrained = any(key in prop_schema for key in ("enum", "pattern", "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems", "minProperties", "maxProperties"))
            typed = set(prop_type) if isinstance(prop_type, list) else ({prop_type} if isinstance(prop_type, str) else set())
            if typed & {"string", "integer", "number", "array", "object"} and not constrained:
                weak_properties.append(str(prop_name))
        if weak_properties:
            recommendations.append({"code": "weak_parameter_constraints", "priority": "low", "change_kind": "contract_hardening", "action": "Revisar límites y formatos para los parámetros sin restricciones adicionales.", "affected_fields": weak_properties[:12]})
        high_risk = any(any(token in scope.lower() for token in ("write", "delete", "manage", "execute", "admin", "publish", "approve")) for scope in required_scopes)
        if high_risk:
            recommendations.append({"code": "privileged_operation_review", "priority": "high", "change_kind": "safety_review", "action": "Revisar confirmaciones, límites de alcance, idempotencia y rollback de esta operación."})

        fixture: dict[str, Any] | None = None
        fixture_error = ""
        try:
            if schema.get("type") != "object":
                raise ToolEvolutionError("tool_root_schema_not_object")
            fixture = cls._sample_value(schema)
            if not isinstance(fixture, dict):
                raise ToolEvolutionError("root_fixture_not_object")
            validate_tool_arguments(name, fixture, definition)
        except Exception as exc:
            fixture_error = str(exc)[:80] if isinstance(exc, ToolEvolutionError) else type(exc).__name__
        checks.append(cls._check("positive_fixture_accepted", fixture is not None, fixture_error or ""))

        if fixture is not None:
            required = schema.get("required", []) if isinstance(schema.get("required", []), list) else []
            if required:
                broken = dict(fixture)
                broken.pop(required[0], None)
                try:
                    validate_tool_arguments(name, broken, definition)
                    accepted = True
                except ToolContractError:
                    accepted = False
                checks.append(cls._check("missing_required_rejected", not accepted, "missing_required_accepted" if accepted else ""))
            else:
                checks.append({"name": "missing_required_rejected", "passed": None, "code": "not_applicable_no_required_fields"})

            if schema.get("additionalProperties", True) is False:
                broken = dict(fixture)
                broken["__nodo_unexpected_property__"] = True
                try:
                    validate_tool_arguments(name, broken, definition)
                    accepted = True
                except ToolContractError:
                    accepted = False
                checks.append(cls._check("unknown_property_rejected", not accepted, "unknown_property_accepted" if accepted else ""))
            else:
                checks.append({"name": "unknown_property_rejected", "passed": None, "code": "not_applicable_additional_properties_allowed"})

            mismatch_checked = False
            for prop_name, prop_schema in properties.items():
                if not isinstance(prop_schema, dict) or "type" not in prop_schema:
                    continue
                test_args = dict(fixture)
                if prop_name not in test_args:
                    try:
                        test_args[prop_name] = cls._sample_value(prop_schema)
                    except ToolEvolutionError:
                        continue
                bad_value = cls._opposite_type(test_args[prop_name], prop_schema)
                test_args[prop_name] = bad_value
                try:
                    validate_tool_arguments(name, test_args, definition)
                    accepted = True
                except ToolContractError:
                    accepted = False
                mismatch_checked = True
                checks.append(cls._check("invalid_type_rejected", not accepted, "invalid_type_accepted" if accepted else ""))
                break
            if not mismatch_checked:
                checks.append({"name": "invalid_type_rejected", "passed": None, "code": "not_applicable_no_typed_properties"})

        else:
            checks.extend([
                {"name": "missing_required_rejected", "passed": None, "code": "skipped_no_positive_fixture"},
                {"name": "unknown_property_rejected", "passed": None, "code": "skipped_no_positive_fixture"},
                {"name": "invalid_type_rejected", "passed": None, "code": "skipped_no_positive_fixture"},
            ])

        applicable = [item for item in checks if item["passed"] is not None]
        passed = sum(1 for item in applicable if item["passed"])
        failed = len(applicable) - passed
        failed_codes = [item["code"] for item in checks if item["passed"] is False]
        if issues:
            recommendations.append({"code": "invalid_schema_definition", "priority": "critical", "change_kind": "contract_repair", "action": "Corregir el JSON Schema y volver a ejecutar los canaries.", "issue_codes": sorted({item.get("code", "schema_invalid") for item in issues})[:12]})
        if fixture is None:
            recommendations.append({"code": "positive_fixture_not_generated", "priority": "medium", "change_kind": "test_coverage", "action": "Añadir fixtures de aceptación revisados para patrones o payloads complejos.", "reason_code": fixture_error or "unknown"})
        if failed_codes:
            recommendations.append({"code": "contract_canary_failure", "priority": "high", "change_kind": "regression_test", "action": "Corregir el contrato o el validador antes de promover cambios.", "failed_checks": failed_codes})
        recommendations.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item["priority"], 4), item["code"]))
        contract_digest = _digest({"name": name, "description": description or "", "inputSchema": schema, "scopes": sorted(required_scopes)})
        case_names = [item["name"] for item in checks if item["passed"] is not None]
        return {
            "tool": name,
            "status": "passed" if failed == 0 else "needs_attention",
            "checks_passed": passed,
            "checks_failed": failed,
            "checks_skipped": len(checks) - len(applicable),
            "checks": checks,
            "case_set_sha256": _digest(case_names),
            "contract_sha256": contract_digest,
            "risk_level": "high" if high_risk else "standard",
            "recommendations": recommendations,
            "execution": {"tool_invoked": False, "project_code_executed": False, "network_requests": 0, "provider_calls": 0},
        }

    def assess(
        self,
        definitions: Iterable[dict[str, Any]],
        *,
        quality_report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        items = list(definitions)
        profiles = []
        for definition in items:
            if not isinstance(definition, dict) or not isinstance(definition.get("name"), str):
                continue
            name = definition["name"]
            result = self._evaluate_one(definition, self.scope_map.get(name))
            profiles.append({
                "tool": name,
                "contract_sha256": result["contract_sha256"],
                "risk_level": result["risk_level"],
                "schema_status": "valid" if all(item["passed"] for item in result["checks"] if item["name"] == "schema_definition_valid") else "invalid",
                "recommendations": result["recommendations"],
            })
        feedback_alerts = {
            item.get("tool"): item for item in (quality_report or {}).get("alerts", [])
            if isinstance(item, dict) and isinstance(item.get("tool"), str)
        }
        for profile in profiles:
            alert = feedback_alerts.get(profile["tool"])
            if alert:
                profile["recommendations"].insert(0, {
                    "code": "observed_user_quality_signal", "priority": alert.get("severity", "warning"),
                    "change_kind": "reproducible_issue_investigation",
                    "action": "Reproducir el problema observado con una prueba objetiva antes de editar el código.",
                    "feedback_count": int(alert.get("feedback_count", 0)),
                    "average_score": alert.get("average_score"),
                })
        profiles.sort(key=lambda item: (
            min(({"critical": 0, "high": 1, "medium": 2, "warning": 2, "low": 3}.get(rec.get("priority"), 4) for rec in item["recommendations"]), default=9),
            item["tool"],
        ))
        recommendation_count = sum(len(item["recommendations"]) for item in profiles)
        return {
            "schema": _SCHEMA,
            "status": "needs_attention" if any(item["schema_status"] == "invalid" for item in profiles) else "assessed",
            "summary": {
                "visible_tools": len(profiles),
                "tools_with_recommendations": sum(bool(item["recommendations"]) for item in profiles),
                "recommendation_count": recommendation_count,
                "high_risk_tools": sum(item["risk_level"] == "high" for item in profiles),
                "invalid_schemas": sum(item["schema_status"] == "invalid" for item in profiles),
            },
            "priorities": profiles,
            "complete_results_available": True,
            "signals": {"quality_feedback_used": bool(feedback_alerts), "quality_alerted_tools": len(feedback_alerts)},
            "limits": [
                "La evaluación es estructural; no invoca las herramientas ni demuestra corrección semántica.",
                "Las recomendaciones son propuestas; no modifican implementación, permisos ni definiciones.",
                "Los parámetros con patrones complejos pueden necesitar fixtures humanos específicos.",
            ],
            "automation": {"production_code_modified": False, "permissions_changed": False, "tools_invoked": False},
        }

    def benchmark(
        self,
        definitions: Iterable[dict[str, Any]],
        owner_id: str,
        tool_names: list[str] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(owner_id, str) or not owner_id.strip() or len(owner_id) > 256:
            raise ToolEvolutionError("owner_id is invalid.")
        by_name = {item["name"]: item for item in definitions if isinstance(item, dict) and isinstance(item.get("name"), str)}
        if tool_names is None:
            names = sorted(by_name)
        else:
            if not isinstance(tool_names, list) or not 1 <= len(tool_names) <= 100:
                raise ToolEvolutionError("tool_names must contain between one and 100 tools.")
            names = [_safe_name(name) for name in tool_names]
            if len(names) != len(set(names)):
                raise ToolEvolutionError("tool_names must not contain duplicates.")
            missing = sorted(set(names) - set(by_name))
            if missing:
                raise PermissionError("Some requested tools are not visible to this principal.")
            names.sort()
        if not names or len(names) > _MAX_TOOLS:
            raise ToolEvolutionError("The visible tool catalogue is empty or exceeds the benchmark limit.")
        results = [self._evaluate_one(by_name[name], self.scope_map.get(name)) for name in names]
        passed = sum(int(item["checks_passed"]) for item in results)
        failed = sum(int(item["checks_failed"]) for item in results)
        skipped = sum(int(item["checks_skipped"]) for item in results)
        catalog_sha = _digest([
            {"name": item["tool"], "contract_sha256": item["contract_sha256"]}
            for item in results
        ])
        tool_set_sha = _digest(names)
        suite_sha = _digest({"suite": _SUITE_VERSION, "tool_set_sha256": tool_set_sha})
        created_at = int(time.time())
        run_id = "tevr_" + token_hex(8)
        report = {
            "schema": _SCHEMA,
            "run_id": run_id,
            "status": "passed" if failed == 0 else "needs_attention",
            "created_at": datetime.fromtimestamp(created_at, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "summary": {
                "tools_tested": len(results), "passed_checks": passed, "failed_checks": failed,
                "skipped_checks": skipped, "total_applicable_checks": passed + failed,
                "score_pct": round(passed / (passed + failed) * 100, 2) if passed + failed else None,
                "tools_needing_attention": sum(item["status"] != "passed" for item in results),
                "recommendations": sum(len(item["recommendations"]) for item in results),
            },
            "evidence": {
                "suite_version": _SUITE_VERSION, "suite_sha256": suite_sha,
                "tool_set_sha256": tool_set_sha, "catalog_sha256": catalog_sha,
                "comparison_model": "same_tool_set_and_same_per_tool_case_set_required",
            },
            "tools": results,
            "execution": {"tool_invoked": False, "tools_invoked": 0, "project_code_executed": False, "network_requests": 0, "provider_calls": 0, "production_files_modified": False},
            "privacy": {"arguments_stored": False, "outputs_stored": False, "prompts_stored": False, "secrets_stored": False, "stored_in_history": "hashes, tool IDs, check names/codes, booleans and aggregate metrics only"},
        }
        encoded = _canonical(report)
        if len(encoded.encode("utf-8")) > _MAX_STORED_REPORT_BYTES:
            raise ToolEvolutionError("The benchmark report exceeds its private storage limit.")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO tool_evolution_runs(run_id,owner_id,suite_sha256,tool_set_sha256,catalog_sha256,total_tools,passed_checks,failed_checks,created_at,report_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, owner_id, suite_sha, tool_set_sha, catalog_sha, len(results), passed, failed, created_at, encoded),
            )
            conn.execute(
                "DELETE FROM tool_evolution_runs WHERE owner_id=? AND run_id NOT IN (SELECT run_id FROM tool_evolution_runs WHERE owner_id=? ORDER BY created_at DESC LIMIT 50)",
                (owner_id, owner_id),
            )
            conn.commit()
        return report

    def history(self, owner_id: str, limit: int = 20) -> dict[str, Any]:
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise ToolEvolutionError("owner_id is invalid.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise ToolEvolutionError("limit must be between 1 and 50.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT run_id,total_tools,passed_checks,failed_checks,created_at,suite_sha256,tool_set_sha256,catalog_sha256 FROM tool_evolution_runs WHERE owner_id=? ORDER BY created_at DESC LIMIT ?",
                (owner_id, limit),
            ).fetchall()
        return {
            "schema": _SCHEMA,
            "runs": [{
                "run_id": row["run_id"], "tools_tested": int(row["total_tools"]),
                "passed_checks": int(row["passed_checks"]), "failed_checks": int(row["failed_checks"]),
                "created_at": datetime.fromtimestamp(int(row["created_at"]), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "suite_sha256": row["suite_sha256"], "tool_set_sha256": row["tool_set_sha256"], "catalog_sha256": row["catalog_sha256"],
            } for row in rows],
            "retention": "last 50 runs per owner",
        }

    def compare(self, owner_id: str, reference_run_id: str, candidate_run_id: str) -> dict[str, Any]:
        if reference_run_id == candidate_run_id:
            raise ToolEvolutionError("Reference and candidate runs must differ.")
        for value in (reference_run_id, candidate_run_id):
            if not isinstance(value, str) or not re.fullmatch(r"tevr_[a-f0-9]{16}", value):
                raise ToolEvolutionError("run ID is invalid.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tool_evolution_runs WHERE owner_id=? AND run_id IN (?,?)",
                (owner_id, reference_run_id, candidate_run_id),
            ).fetchall()
        by_id = {row["run_id"]: row for row in rows}
        if len(by_id) != 2:
            raise PermissionError("Evolution evidence was not found for this owner.")
        reference = json.loads(by_id[reference_run_id]["report_json"])
        candidate = json.loads(by_id[candidate_run_id]["report_json"])
        if by_id[reference_run_id]["suite_sha256"] != by_id[candidate_run_id]["suite_sha256"]:
            return {"schema": _SCHEMA, "comparable": False, "reason": "suite_or_tool_set_mismatch", "delta": None}
        ref_tools = {item["tool"]: item for item in reference["tools"]}
        cand_tools = {item["tool"]: item for item in candidate["tools"]}
        rows_out = []
        for name in sorted(set(ref_tools) & set(cand_tools)):
            before, after = ref_tools[name], cand_tools[name]
            if before["case_set_sha256"] != after["case_set_sha256"]:
                continue
            before_total = before["checks_passed"] + before["checks_failed"]
            after_total = after["checks_passed"] + after["checks_failed"]
            if before_total != after_total or before_total == 0:
                continue
            rows_out.append({
                "tool": name,
                "before_passed": before["checks_passed"], "after_passed": after["checks_passed"],
                "before_failed": before["checks_failed"], "after_failed": after["checks_failed"],
                "pass_rate_delta_pp": round((after["checks_passed"] / after_total - before["checks_passed"] / before_total) * 100, 2),
                "contract_changed": before["contract_sha256"] != after["contract_sha256"],
            })
        improvements = sum(item["pass_rate_delta_pp"] > 0 for item in rows_out)
        regressions = sum(item["pass_rate_delta_pp"] < 0 for item in rows_out)
        unchanged = sum(item["pass_rate_delta_pp"] == 0 for item in rows_out)
        return {
            "schema": _SCHEMA, "comparable": bool(rows_out),
            "reason": None if rows_out else "no_identical_per_tool_case_sets",
            "reference_run_id": reference_run_id, "candidate_run_id": candidate_run_id,
            "summary": {"comparable_tools": len(rows_out), "improved_tools": improvements, "regressed_tools": regressions, "unchanged_tools": unchanged},
            "tools": rows_out[:300],
            "interpretation": "Comparación estructural de canaries de contrato; no demuestra calidad semántica ni significancia estadística.",
        }


__all__ = ["ToolEvolutionLab", "ToolEvolutionError"]
