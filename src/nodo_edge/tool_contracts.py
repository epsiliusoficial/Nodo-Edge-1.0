"""Runtime JSON-Schema subset validation and registry contract diagnostics.

The MCP catalogue is a public contract. This module deliberately supports the
JSON Schema keywords used by NODO's own definitions and fails closed when a
schema uses an unsupported keyword, so advertised tools cannot silently drift
from their runtime argument validator.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from typing import Any

SUPPORTED_SCHEMA_KEYS = frozenset({
    "type", "properties", "required", "additionalProperties", "items",
    "enum", "pattern", "minLength", "maxLength", "minimum", "maximum",
    "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems",
    "minProperties", "maxProperties", "format", "default", "description", "title", "examples", "uniqueItems",
})
_SUPPORTED_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})


class ToolContractError(ValueError):
    """A tool call does not satisfy its advertised input schema."""


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def _enum_contains(value: Any, candidates: list[Any]) -> bool:
    # Python considers True == 1; JSON Schema does not consider those the same
    # JSON type, so compare both type and value.
    return any(type(value) is type(candidate) and value == candidate for candidate in candidates)


def validate_schema_definition(schema: Any, path: str = "$", issues: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    found = issues if issues is not None else []
    if not isinstance(schema, dict):
        found.append({"path": path, "code": "schema_not_object", "message": "Schema must be an object."})
        return found
    unsupported = sorted(set(schema) - SUPPORTED_SCHEMA_KEYS)
    for key in unsupported:
        found.append({"path": f"{path}.{key}", "code": "unsupported_keyword", "message": f"Unsupported schema keyword: {key}."})
    expected = schema.get("type")
    if expected is not None:
        if isinstance(expected, list):
            valid_type = bool(expected) and all(
                isinstance(item, str) and item in _SUPPORTED_TYPES for item in expected
            ) and len(expected) == len({item for item in expected if isinstance(item, str)})
        else:
            valid_type = isinstance(expected, str) and expected in _SUPPORTED_TYPES
        if not valid_type:
            found.append({"path": f"{path}.type", "code": "unsupported_type", "message": f"Unsupported JSON type: {expected!r}."})
    properties = schema.get("properties", {})
    if properties is not None and not isinstance(properties, dict):
        found.append({"path": f"{path}.properties", "code": "properties_not_object", "message": "properties must be an object."})
        properties = {}
    required = schema.get("required", [])
    if not isinstance(required, list) or any(not isinstance(item, str) for item in required):
        found.append({"path": f"{path}.required", "code": "required_not_string_array", "message": "required must be an array of strings."})
    else:
        missing = sorted(set(required) - set(properties))
        if missing:
            found.append({"path": f"{path}.required", "code": "required_property_missing", "message": f"Required properties are undefined: {', '.join(missing)}."})
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        found.append({"path": f"{path}.enum", "code": "invalid_enum", "message": "enum must be a non-empty array."})
    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        found.append({"path": f"{path}.uniqueItems", "code": "invalid_unique_items", "message": "uniqueItems must be boolean."})
    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            found.append({"path": f"{path}.pattern", "code": "invalid_pattern", "message": "pattern must be text."})
        else:
            try:
                re.compile(schema["pattern"])
            except re.error:
                found.append({"path": f"{path}.pattern", "code": "invalid_pattern", "message": "pattern is not a valid regular expression."})
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in schema and (isinstance(schema[key], bool) or not isinstance(schema[key], int) or schema[key] < 0):
            found.append({"path": f"{path}.{key}", "code": "invalid_bound", "message": f"{key} must be a non-negative integer."})
    for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if key in schema and (isinstance(schema[key], bool) or not isinstance(schema[key], (int, float)) or not math.isfinite(float(schema[key]))):
            found.append({"path": f"{path}.{key}", "code": "invalid_bound", "message": f"{key} must be a finite number."})
    for key in ("minProperties", "maxProperties"):
        if key in schema and (isinstance(schema[key], bool) or not isinstance(schema[key], int) or schema[key] < 0):
            found.append({"path": f"{path}.{key}", "code": "invalid_bound", "message": f"{key} must be a non-negative integer."})
    if "format" in schema and schema["format"] not in {"date", "date-time"}:
        found.append({"path": f"{path}.format", "code": "unsupported_format", "message": "Only ISO date and timezone-aware date-time formats are supported."})
    for lower, upper in (("minLength", "maxLength"), ("minItems", "maxItems"), ("minProperties", "maxProperties"), ("minimum", "maximum"), ("exclusiveMinimum", "exclusiveMaximum")):
        if lower in schema and upper in schema:
            try:
                if schema[lower] > schema[upper]:
                    found.append({"path": path, "code": "inverted_bounds", "message": f"{lower} cannot exceed {upper}."})
            except TypeError:
                pass
    if isinstance(required, list) and all(isinstance(item, str) for item in required) and len(required) != len(set(required)):
        found.append({"path": f"{path}.required", "code": "duplicate_required", "message": "required entries must be unique."})
    for name, child in properties.items():
        validate_schema_definition(child, f"{path}.properties.{name}", found)
    if isinstance(schema.get("items"), dict):
        validate_schema_definition(schema["items"], f"{path}.items", found)
    elif "items" in schema:
        found.append({"path": f"{path}.items", "code": "invalid_items", "message": "items must be a schema object."})
    if "additionalProperties" in schema and not isinstance(schema["additionalProperties"], (bool, dict)):
        found.append({"path": f"{path}.additionalProperties", "code": "invalid_additional_properties", "message": "additionalProperties must be boolean or schema."})
    elif isinstance(schema.get("additionalProperties"), dict):
        validate_schema_definition(schema["additionalProperties"], f"{path}.additionalProperties", found)
    return found


def _validate_value(value: Any, schema: dict[str, Any], path: str, errors: list[str], depth: int = 0, budget: list[int] | None = None) -> None:
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > 10_000:
        errors.append(f"{path}: input has too many values (maximum 10000).")
        return
    if depth > 20:
        errors.append(f"{path}: input nesting exceeds 20 levels.")
        return
    expected = schema.get("type")
    if expected:
        accepted = expected if isinstance(expected, list) else [expected]
        if not any(_matches_type(value, item) for item in accepted):
            errors.append(f"{path}: expected one of {accepted}.")
            return
    if "enum" in schema and not _enum_contains(value, schema["enum"]):
        errors.append(f"{path}: value is not one of the allowed options.")
        return
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: text is shorter than {schema['minLength']} characters.")
        if len(value) > schema.get("maxLength", 2_000_000):
            errors.append(f"{path}: text exceeds {schema['maxLength']} characters.")
        pattern = schema.get("pattern")
        if pattern and not re.fullmatch(pattern, value):
            errors.append(f"{path}: text does not match the required format.")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            errors.append(f"{path}: number must be finite.")
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: number is below the minimum {schema['minimum']}.")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: number exceeds the maximum {schema['maximum']}.")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: number must be greater than {schema['exclusiveMinimum']}.")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: number must be less than {schema['exclusiveMaximum']}.")
    if isinstance(value, str) and schema.get("format"):
        try:
            if schema["format"] == "date":
                from datetime import date
                date.fromisoformat(value)
            elif schema["format"] == "date-time":
                from datetime import datetime
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None or parsed.utcoffset() is None:
                    raise ValueError("Timezone required")
        except (TypeError, ValueError):
            errors.append(f"{path}: text does not match required ISO {schema['format']} format.")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{path}: array has fewer than {schema['minItems']} entries.")
        if len(value) > schema.get("maxItems", 100_000):
            errors.append(f"{path}: array exceeds {schema['maxItems']} entries.")
        if schema.get("uniqueItems") is True:
            try:
                canonical = [json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) for item in value]
                if len(canonical) != len(set(canonical)):
                    errors.append(f"{path}: array items must be unique.")
            except (TypeError, ValueError, OverflowError):
                errors.append(f"{path}: array items must be finite JSON-compatible values.")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                _validate_value(item, item_schema, f"{path}[{index}]", errors, depth + 1, budget)
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            errors.append(f"{path}: object has fewer than {schema['minProperties']} properties.")
        if len(value) > schema.get("maxProperties", 100_000):
            errors.append(f"{path}: object exceeds {schema['maxProperties']} properties.")
        props = schema.get("properties", {})
        for required in schema.get("required", []):
            if required not in value:
                errors.append(f"{path}.{required}: required property is missing.")
        for key, item in value.items():
            child_schema = props.get(key)
            if child_schema is not None:
                _validate_value(item, child_schema, f"{path}.{key}", errors, depth + 1, budget)
            elif schema.get("additionalProperties", True) is False:
                errors.append(f"{path}.{key}: additional property is not allowed.")
            elif isinstance(schema.get("additionalProperties"), dict):
                _validate_value(item, schema["additionalProperties"], f"{path}.{key}", errors, depth + 1, budget)


def validate_tool_arguments(name: str, arguments: Any, definition: dict[str, Any]) -> None:
    if not isinstance(arguments, dict):
        raise ToolContractError("Tool arguments must be a JSON object.")
    try:
        encoded_size = len(json.dumps(arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ToolContractError("Tool arguments must contain finite JSON-compatible values only.") from exc
    if encoded_size > 2 * 1024 * 1024:
        raise ToolContractError("Tool arguments exceed the 2 MiB contract limit.")
    schema = definition.get("inputSchema")
    issues = validate_schema_definition(schema)
    if issues:
        raise ToolContractError(f"Tool '{name}' has an invalid input contract; registry audit required.")
    errors: list[str] = []
    _validate_value(arguments, schema, "$", errors)
    if errors:
        # Keep error payloads bounded; argument values are deliberately never echoed.
        raise ToolContractError(f"Invalid arguments for '{name}': " + " ".join(errors[:12]))


def summarize_tool_contract_quality(
    definitions: list[dict[str, Any]], policy_scopes: dict[str, Any], *, issue_limit: int = 100,
) -> dict[str, Any]:
    """Summarize catalogue contract completeness without claiming runtime correctness.

    The report is intentionally descriptive: a valid schema or a documented tool
    does not prove that its handler works, that an external provider is available,
    or that its generated result is useful.
    """
    if isinstance(issue_limit, bool) or not isinstance(issue_limit, int) or not 1 <= issue_limit <= 500:
        raise ValueError("issue_limit must be between 1 and 500.")
    items = [item for item in definitions if isinstance(item, dict) and isinstance(item.get("name"), str)]
    names = {item["name"] for item in items}
    mapped = names.intersection(policy_scopes)
    documented = 0
    valid_schema = 0
    strict_schema = 0
    property_count = 0
    documented_property_count = 0
    complete = 0
    issues: list[dict[str, str]] = []

    for item in items:
        name = item["name"]
        description = item.get("description")
        has_description = isinstance(description, str) and len(description.strip()) >= 24
        if has_description:
            documented += 1
        else:
            issues.append({"tool": name, "code": "missing_or_short_description", "message": "Add a useful description explaining purpose, effects and limits."})

        schema = item.get("inputSchema")
        schema_issues = validate_schema_definition(schema)
        root_is_strict = isinstance(schema, dict) and schema.get("type") == "object" and schema.get("additionalProperties") is False
        if not schema_issues and isinstance(schema, dict) and schema.get("type") == "object":
            valid_schema += 1
        else:
            issues.append({"tool": name, "code": "invalid_or_unsupported_schema", "message": "Review the input schema and supported JSON Schema keywords."})
        if root_is_strict:
            strict_schema += 1
        else:
            issues.append({"tool": name, "code": "root_schema_not_strict", "message": "Use an object root schema with additionalProperties=false."})

        properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
        if isinstance(properties, dict):
            property_count += len(properties)
            for property_name, property_schema in properties.items():
                if isinstance(property_schema, dict) and isinstance(property_schema.get("description"), str) and property_schema["description"].strip():
                    documented_property_count += 1
                else:
                    issues.append({"tool": name, "code": "undocumented_parameter", "message": f"Document the parameter '{str(property_name)[:64]}'."})

        if name not in policy_scopes:
            issues.append({"tool": name, "code": "missing_policy", "message": "Add an explicit authorization policy for this tool."})
        if has_description and not schema_issues and root_is_strict and name in policy_scopes:
            complete += 1

    return {
        "schema": "nodo.tool-contract-quality.v1",
        "status": "complete" if items and complete == len(items) and documented_property_count == property_count else "needs_attention",
        "summary": {
            "tool_count": len(items),
            "complete_contracts": complete,
            "documented_tools": documented,
            "valid_schemas": valid_schema,
            "strict_root_schemas": strict_schema,
            "policy_mapped_tools": len(mapped),
            "parameter_count": property_count,
            "documented_parameters": documented_property_count,
            "parameter_documentation_rate": round(documented_property_count / property_count, 4) if property_count else 1.0,
        },
        "issues": issues[:issue_limit],
        "issues_truncated": len(issues) > issue_limit,
        "interpretation": "Auditoría estática del catálogo. No demuestra que el handler funcione, que un proveedor externo esté disponible ni que el resultado sea correcto.",
        "runtime_verified": False,
    }


def audit_tool_registry(definitions: list[dict[str, Any]], policy_scopes: dict[str, Any], known_scopes: set[str] | frozenset[str] | None = None) -> dict[str, Any]:
    names = [item.get("name") for item in definitions if isinstance(item, dict)]
    counts = Counter(names)
    issues: list[dict[str, str]] = []
    for name, count in sorted(counts.items()):
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name):
            issues.append({"tool": str(name), "code": "invalid_tool_name", "message": "Tool name must be a lowercase identifier."})
        if count > 1:
            issues.append({"tool": str(name), "code": "duplicate_tool_name", "message": "Tool is defined more than once."})
    definition_names = {name for name in names if isinstance(name, str)}
    policy_names = set(policy_scopes)
    for name in sorted(definition_names - policy_names):
        issues.append({"tool": name, "code": "missing_policy", "message": "Tool definition has no authorization policy."})
    for name in sorted(policy_names - definition_names):
        issues.append({"tool": name, "code": "orphan_policy", "message": "Authorization policy has no tool definition."})
    if known_scopes is not None:
        for name, scopes in policy_scopes.items():
            if not isinstance(scopes, (set, frozenset, list, tuple)) or not all(isinstance(scope, str) for scope in scopes):
                issues.append({"tool": str(name), "code": "invalid_policy_scopes", "message": "Tool policy scopes must be a collection of strings."})
                continue
            for scope in sorted(set(scopes) - set(known_scopes)):
                issues.append({"tool": str(name), "code": "unknown_policy_scope", "message": f"Policy references an unknown scope: {scope}."})
    for item in definitions:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        name = item["name"]
        schema = item.get("inputSchema")
        schema_issues = validate_schema_definition(schema)
        for issue in schema_issues:
            issues.append({"tool": name, **issue})
        if isinstance(schema, dict):
            if schema.get("type") != "object":
                issues.append({"tool": name, "code": "root_schema_not_object", "message": "Tool inputSchema must have type object."})
            if schema.get("additionalProperties") is not False:
                issues.append({"tool": name, "code": "root_additional_properties_open", "message": "Tool root schema must reject undeclared arguments."})
    return {
        "healthy": not issues,
        "tool_count": len(definition_names),
        "policy_count": len(policy_names),
        "duplicate_count": sum(1 for count in counts.values() if count > 1),
        "issues": issues[:100],
        "issues_truncated": len(issues) > 100,
        "validator": "NODO JSON Schema subset v1 (strict input validation, no third-party dependency)",
    }


__all__ = ["ToolContractError", "audit_tool_registry", "summarize_tool_contract_quality", "validate_schema_definition", "validate_tool_arguments"]
