"""Cost-aware reporting and provider-runtime visibility.

All prices are operator-configured inputs from NODO_MODEL_PRICING_JSON. This
module never scrapes prices, guesses provider rates, or labels estimates as
invoices. Execution usage is owner-scoped and comes from provider-reported
input/output token metadata stored by ExecutionEngineService.
"""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

from . import ai_providers

_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+\-]{0,127}$")
_PROVIDER_SET = ai_providers.PROVIDERS
_MONEY_QUANT = Decimal("0.00000001")


class RuntimeIntelligenceError(ValueError):
    """Invalid input or unavailable runtime-intelligence dependency."""


class Rates(tuple):
    """(input, output) USD per million tokens, plus an optional cached-input rate."""

    cached_input: Decimal | None

    def __new__(cls, input_rate: Decimal, output_rate: Decimal, cached_input: Decimal | None = None) -> "Rates":
        self = super().__new__(cls, (input_rate, output_rate))
        self.cached_input = cached_input
        return self


class RuntimeIntelligenceService:
    """Expose provider runtime facts and owner-scoped usage cost analysis."""

    def __init__(self, execution_engine: Any, pricing_catalog: Any = None) -> None:
        self.execution_engine = execution_engine
        self.pricing_catalog = self._normalize_catalog(pricing_catalog or {})

    @staticmethod
    def _normalize_catalog(payload: Any) -> dict[tuple[str, str], tuple[Decimal, Decimal]]:
        if not isinstance(payload, dict) or len(payload) > 256:
            raise RuntimeIntelligenceError("pricing catalog must contain at most 256 entries.")
        result: dict[tuple[str, str], tuple[Decimal, Decimal]] = {}
        for key, rates in payload.items():
            if (not isinstance(key, tuple) or len(key) != 2
                    or not isinstance(key[0], str) or key[0] not in _PROVIDER_SET
                    or not isinstance(key[1], str) or not _MODEL_RE.fullmatch(key[1])):
                raise RuntimeIntelligenceError("pricing catalog contains an invalid provider/model key.")
            if not isinstance(rates, (tuple, list)) or len(rates) != 2:
                raise RuntimeIntelligenceError("each pricing entry requires input and output rates.")
            try:
                input_rate, output_rate = Decimal(str(rates[0])), Decimal(str(rates[1]))
            except (InvalidOperation, TypeError, ValueError) as exc:
                raise RuntimeIntelligenceError("pricing rates must be finite decimal values.") from exc
            if (not input_rate.is_finite() or not output_rate.is_finite()
                    or input_rate < 0 or output_rate < 0
                    or input_rate > Decimal("100000") or output_rate > Decimal("100000")):
                raise RuntimeIntelligenceError("pricing rates must be between 0 and 100000 USD per million tokens.")
            result[(key[0], key[1])] = Rates(input_rate, output_rate, getattr(rates, "cached_input", None))
        return result

    @staticmethod
    def _owner(value: Any) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 120 or any(ord(ch) < 32 for ch in value):
            raise RuntimeIntelligenceError("owner must be a valid authenticated principal.")
        return value.strip()

    @staticmethod
    def _provider_model(provider: Any, model: Any) -> tuple[str, str]:
        if not isinstance(provider, str) or provider not in _PROVIDER_SET:
            raise RuntimeIntelligenceError("provider is unsupported.")
        if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
            raise RuntimeIntelligenceError("model must be a valid explicit model identifier.")
        return provider, model

    @staticmethod
    def _money(value: Decimal) -> str:
        return str(value.quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP))







__all__ = ["RuntimeIntelligenceError", "RuntimeIntelligenceService"]
