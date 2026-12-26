"""Single source of truth for the AI providers NODO can really dispatch to.

``support`` states what is implemented and tested against recorded protocol
fixtures. It never claims that a paid live call was made: live evidence is
produced only by ``scripts/certify_providers.py`` with the operator's own keys.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, get_args

AIProvider = Literal["openai", "anthropic", "gemini", "deepseek", "ollama", "openai-compatible"]
CloudProvider = Literal["openai", "anthropic", "gemini", "deepseek", "openai-compatible"]

PROVIDERS: frozenset[str] = frozenset(get_args(AIProvider))
KEYED_PROVIDERS: frozenset[str] = frozenset(get_args(CloudProvider))
PROVIDER_LIST = ", ".join(sorted(PROVIDERS))

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEEPSEEK_BASE_URL = "https://api.deepseek.com"
_GEMINI_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@dataclass(frozen=True)
class ProviderSpec:
    provider: str
    label: str
    protocol: str
    kind: str  # official_api | compatible_endpoint | local
    credential_env: str | None
    endpoint_env: str | None = None
    local: bool = False
    cost_reports: bool = False
    cached_included_in_input: bool = True


SPECS: tuple[ProviderSpec, ...] = (
    ProviderSpec("openai", "OpenAI", "openai-responses-and-chat-completions", "official_api", "OPENAI_API_KEY", cost_reports=True),
    ProviderSpec("anthropic", "Anthropic", "anthropic-messages", "official_api", "ANTHROPIC_API_KEY",
                 cost_reports=True, cached_included_in_input=False),
    ProviderSpec("gemini", "Google Gemini", "gemini-generate-content", "official_api", "GEMINI_API_KEY"),
    ProviderSpec("deepseek", "DeepSeek", "deepseek-chat-completions", "official_api", "DEEPSEEK_API_KEY"),
    ProviderSpec("ollama", "Ollama", "ollama-chat", "local", None, "OLLAMA_HOST", local=True),
    ProviderSpec("openai-compatible", "OpenAI-compatible", "openai-compatible-chat", "compatible_endpoint",
                 "NODO_OPENAI_COMPATIBLE_API_KEY", "NODO_OPENAI_COMPATIBLE_BASE_URL"),
)
CREDENTIAL_ENV = {spec.provider: spec.credential_env for spec in SPECS if spec.credential_env}

# What the execution engine really implements today, identical for every adapter.
_CAPABILITIES = {
    "text": True, "json_output_validated": True, "usage_reported": True, "timeouts": True,
    "rate_limit_handling": True, "incomplete_output_detected": True,
    "streaming": False, "function_calling": False, "multimodal": False,
}


def gemini_model_path(model: str) -> str:
    """Return a safe path segment: a model name can never change the URL route."""
    name = model.removeprefix("models/")
    if not _GEMINI_MODEL_RE.fullmatch(name):
        raise ValueError("Gemini model identifiers cannot contain path separators or actions.")
    return name


def load_live_evidence(path: Path) -> dict[str, Any]:
    """Result of the last scripts/certify_providers.py run on this installation."""
    try:
        providers = json.loads(path.read_text(encoding="utf-8"))["providers"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    return providers if isinstance(providers, dict) else {}


def support_matrix(live_evidence: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Provider support without secrets; ``live_verified`` needs recorded evidence."""
    evidence = live_evidence if isinstance(live_evidence, dict) else {}
    rows = []
    for spec in SPECS:
        proof = evidence.get(spec.provider) if isinstance(evidence.get(spec.provider), dict) else {}
        rows.append({
            "provider": spec.provider, "label": spec.label, "protocol": spec.protocol, "kind": spec.kind,
            "credential_env": spec.credential_env, "local": spec.local,
            "configured_in_environment": bool(spec.credential_env and os.environ.get(spec.credential_env, "").strip()),
            "capabilities": dict(_CAPABILITIES), "provider_cost_reports": spec.cost_reports,
            "evidence": "live_verified" if proof.get("status") == "passed" else "protocol_tests_only",
            "live_models": list(proof.get("models", [])) if proof.get("status") == "passed" else [],
            "live_verified_at": proof.get("at") if proof.get("status") == "passed" else None,
        })
    return rows
