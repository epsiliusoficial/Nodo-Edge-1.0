from __future__ import annotations

import math
import re
from secrets import token_hex
from typing import Any

from .storage import Store


METRIC_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,47}$")
OPERATORS = frozenset({"gt", "gte", "lt", "lte", "eq"})


class RuleService:
    """Local alert-only telemetry rules. Never dispatches device commands."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def create(self, name: str, metric_key: str, operator: str, threshold: float, cooldown_seconds: int = 300) -> dict[str, Any]:
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100:
            raise ValueError("name must contain 1 to 100 characters.")
        if not isinstance(metric_key, str) or not METRIC_KEY_RE.fullmatch(metric_key):
            raise ValueError("metric_key must be a valid identifier.")
        if operator not in OPERATORS:
            raise ValueError("operator must be one of gt, gte, lt, lte or eq.")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(float(threshold)):
            raise ValueError("threshold must be a finite number.")
        if isinstance(cooldown_seconds, bool) or not isinstance(cooldown_seconds, int) or not 10 <= cooldown_seconds <= 86400:
            raise ValueError("cooldown_seconds must be between 10 and 86400.")
        return self.store.create_rule("rule_" + token_hex(8), name.strip(), metric_key, operator, float(threshold), cooldown_seconds)

    def set_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean.")
        return self.store.set_rule_enabled(rule_id, enabled)

    def delete(self, rule_id: str) -> bool:
        return self.store.delete_rule(rule_id)
