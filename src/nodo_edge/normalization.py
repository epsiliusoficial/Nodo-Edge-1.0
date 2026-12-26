from __future__ import annotations

import math
from typing import Any


# Units are intentionally explicit. Unknown metrics/units are preserved as raw
# values instead of being guessed or silently relabelled.
UNIT_ALIASES = {
    "c": "C", "°c": "C", "degc": "C", "celsius": "C",
    "f": "F", "°f": "F", "degf": "F", "fahrenheit": "F",
    "k": "K", "kelvin": "K",
    "pa": "Pa", "kpa": "kPa", "mpa": "MPa", "bar": "bar", "psi": "psi",
    "v": "V", "mv": "mV", "a": "A", "ma": "mA",
    "%": "%", "percent": "%", "pct": "%",
    "hz": "Hz", "khz": "kHz", "rpm": "rpm",
}

METRIC_FAMILIES = {
    "temperature": {"temperature", "temp", "temperature_c", "temp_c", "temperature_f", "temp_f", "temperature_k", "temp_k"},
    "pressure": {"pressure", "pressure_pa", "pressure_kpa", "pressure_mpa", "pressure_bar", "pressure_psi"},
    "voltage": {"voltage", "voltage_v", "voltage_mv"},
    "current": {"current", "current_a", "current_ma"},
    "humidity": {"humidity", "humidity_percent", "relative_humidity"},
    "frequency": {"frequency", "frequency_hz", "frequency_khz"},
    "rotation": {"rpm", "speed_rpm"},
}

SUFFIX_UNITS = {
    "_c": "C", "_f": "F", "_k": "K", "_pa": "Pa", "_kpa": "kPa", "_mpa": "MPa",
    "_bar": "bar", "_psi": "psi", "_v": "V", "_mv": "mV", "_a": "A", "_ma": "mA",
    "_percent": "%", "_hz": "Hz", "_khz": "kHz", "_rpm": "rpm",
}


def _family(key: str) -> str | None:
    normalized = key.lower()
    for family, keys in METRIC_FAMILIES.items():
        if normalized in keys:
            return family
    return None


def _infer_unit(key: str) -> str | None:
    normalized = key.lower()
    for suffix, unit in SUFFIX_UNITS.items():
        if normalized.endswith(suffix):
            return unit
    return None


def _convert(family: str, value: float, unit: str) -> tuple[str, float, str] | None:
    if family == "temperature":
        if unit == "C": return "temperature_c", value, "°C"
        if unit == "F": return "temperature_c", (value - 32.0) * 5.0 / 9.0, "°C"
        if unit == "K": return "temperature_c", value - 273.15, "°C"
    elif family == "pressure":
        factors = {"Pa": 1.0, "kPa": 1000.0, "MPa": 1_000_000.0, "bar": 100_000.0, "psi": 6894.757293168}
        if unit in factors: return "pressure_pa", value * factors[unit], "Pa"
    elif family == "voltage":
        factors = {"V": 1.0, "mV": 0.001}
        if unit in factors: return "voltage_v", value * factors[unit], "V"
    elif family == "current":
        factors = {"A": 1.0, "mA": 0.001}
        if unit in factors: return "current_a", value * factors[unit], "A"
    elif family == "humidity" and unit == "%":
        return "humidity_percent", value, "%"
    elif family == "frequency":
        factors = {"Hz": 1.0, "kHz": 1000.0}
        if unit in factors: return "frequency_hz", value * factors[unit], "Hz"
    elif family == "rotation" and unit == "rpm":
        return "rotation_rpm", value, "rpm"
    return None


def normalize_values(values: dict[str, Any], units: dict[str, str] | None = None) -> dict[str, Any]:
    """Return a canonical numeric view while retaining raw source values separately.

    The function never guesses a unit for a generic metric. Explicit unit suffixes
    in metric names (e.g. temperature_c) are treated as declarations. If two raw
    keys map to the same canonical metric, both are preserved under their source
    names and a conflict is reported rather than silently choosing one.
    """
    units = units or {}
    normalized_values: dict[str, Any] = {}
    normalized_units: dict[str, str | None] = {}
    conversions: list[dict[str, str]] = []
    candidates: dict[str, list[tuple[str, Any, str | None, str, float, str]]] = {}
    passthrough: list[tuple[str, Any, str | None]] = []
    for key, raw in values.items():
        supplied = units.get(key)
        unit = UNIT_ALIASES.get(str(supplied).strip().lower()) if supplied is not None else _infer_unit(key)
        family = _family(key)
        converted = None
        if family and unit and isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(float(raw)):
            converted = _convert(family, float(raw), unit)
        if converted:
            canonical_key, canonical_value, canonical_unit = converted
            candidates.setdefault(canonical_key, []).append((key, raw, unit, canonical_key, canonical_value, canonical_unit))
        else:
            passthrough.append((key, raw, unit or (str(supplied)[:16] if supplied is not None else None)))

    conflicts: list[dict[str, Any]] = []
    for canonical_key, items in candidates.items():
        if len(items) > 1:
            conflicts.append({"canonical_key": canonical_key, "source_keys": [item[0] for item in items], "reason": "multiple_sources_map_to_same_metric"})
            for source_key, raw, source_unit, *_ in items:
                normalized_values[source_key] = raw
                normalized_units[source_key] = source_unit
            continue
        source_key, raw, source_unit, _, canonical_value, canonical_unit = items[0]
        normalized_values[canonical_key] = round(canonical_value, 8)
        normalized_units[canonical_key] = canonical_unit
        if canonical_key != source_key or source_unit != canonical_unit:
            conversions.append({"source_key": source_key, "source_unit": source_unit or "unknown", "canonical_key": canonical_key, "canonical_unit": canonical_unit})
    for key, raw, unit in passthrough:
        normalized_values[key] = raw
        normalized_units[key] = unit
    return {
        "values": normalized_values,
        "units": normalized_units,
        "conversion_count": len(conversions),
        "conversions": conversions,
        "conflicts": conflicts,
        "policy": "explicit_units_only",
    }
