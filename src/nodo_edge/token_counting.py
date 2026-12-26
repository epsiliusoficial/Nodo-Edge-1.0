"""Provider-aware token counting with explicit accuracy metadata.

Exact local tokenization is available only when an optional provider tokenizer is
installed and recognizes the supplied model. All other paths are labelled estimates;
NODO never presents UTF-8 heuristics as billed provider token counts.
"""
from __future__ import annotations

import importlib
import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TokenCount:
    count: int
    method: str
    exact_for_text: bool
    provider: str
    model: str | None
    note: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "method": self.method,
            "exact_for_text": self.exact_for_text,
            "provider": self.provider,
            "model": self.model,
            "note": self.note,
        }


class ProviderTokenCounter:
    """Uses tiktoken for recognized OpenAI models when installed, otherwise falls back.

    The count covers the provided text only. It deliberately excludes chat-message
    framing, hidden system prompts, tool schemas and provider-side reasoning tokens.
    Those must come from provider-reported usage after a real execution.
    """

    def __init__(self) -> None:
        self._tiktoken: Any | None = None
        self._tiktoken_checked = False

    def _load_tiktoken(self) -> Any | None:
        if not self._tiktoken_checked:
            self._tiktoken_checked = True
            try:
                self._tiktoken = importlib.import_module("tiktoken")
            except (ImportError, RuntimeError):
                self._tiktoken = None
        return self._tiktoken

    @staticmethod
    def _fallback(text: str) -> int:
        return max(1, math.ceil(len(text.encode("utf-8")) / 4)) if text else 0

    def count(self, text: str, *, provider: str = "generic", model: str | None = None) -> TokenCount:
        if not isinstance(text, str):
            raise TypeError("token input must be a string")
        normalized_provider = (provider or "generic").strip().casefold()
        clean_model = model.strip() if isinstance(model, str) and model.strip() else None
        if normalized_provider == "openai" and clean_model:
            module = self._load_tiktoken()
            if module is not None:
                try:
                    encoding = module.encoding_for_model(clean_model)
                    return TokenCount(
                        count=len(encoding.encode(text)),
                        method=f"tiktoken:{encoding.name}:{clean_model}",
                        exact_for_text=True,
                        provider=normalized_provider,
                        model=clean_model,
                        note="Exact tokenizer count for this text only; message framing and hidden context are excluded.",
                    )
                except (KeyError, ValueError, TypeError):
                    pass
        return TokenCount(
            count=self._fallback(text),
            method="utf8_bytes_div_4_estimate",
            exact_for_text=False,
            provider=normalized_provider,
            model=clean_model,
            note="Conservative estimate only; use provider-reported usage for billed token counts.",
        )

    @staticmethod
    def from_provider_usage(input_tokens: Any, output_tokens: Any, *, provider: str, model: str,
                            provider_details: dict[str, Any] | None = None) -> dict[str, Any]:
        def valid(value: Any) -> int | None:
            if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10_000_000:
                return None
            return value

        input_count = valid(input_tokens)
        output_count = valid(output_tokens)
        result = {
            "provider": provider,
            "model": model,
            "input_tokens": input_count,
            "output_tokens": output_count,
            "total_tokens": input_count + output_count if input_count is not None and output_count is not None else None,
            "source": "provider_reported" if input_count is not None or output_count is not None else "unavailable",
            "exact_for_billing": False,
            "note": "Provider-reported counts are not equivalent to an exact invoice; provider-specific billing dimensions may be omitted.",
        }
        result["usage_quality"] = ("provider_reported_input_output" if input_count is not None and output_count is not None
                                   else "provider_reported_partial" if input_count is not None or output_count is not None
                                   else "unavailable")
        allowed = {"cached_input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
                   "reasoning_output_tokens", "total_duration_ns", "prompt_eval_duration_ns",
                   "eval_duration_ns", "load_duration_ns", "usage_quality", "billing_note"}
        if isinstance(provider_details, dict):
            for key in allowed:
                value = provider_details.get(key)
                if key in {"usage_quality", "billing_note"}:
                    if isinstance(value, str):
                        result[key] = value[:240]
                elif isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 1_000_000_000:
                    result[key] = value
        return result
