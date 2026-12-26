"""Provider catalogue plus Gemini and DeepSeek adapters, without network access."""
import io
import json
import sqlite3
from decimal import Decimal
from urllib.error import HTTPError

import pytest

from nodo_edge import ai_providers
from nodo_edge.execution_engine import ExecutionEngineService, ProviderDispatchError
from nodo_edge.runtime_intelligence import Rates, RuntimeIntelligenceService


class _Response(io.BytesIO):
    status = 200
    headers: dict = {}


class _Opener:
    def __init__(self, payload, error=None):
        self.payload, self.error, self.request = payload, error, None

    def open(self, request, timeout):
        self.request = request
        if self.error:
            raise HTTPError(request.full_url, self.error, "x", {}, io.BytesIO(b"secret detail"))
        return _Response(json.dumps(self.payload).encode())


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "deepseek-test-key")
    return ExecutionEngineService(tmp_path / "exec.db")


def test_gemini_request_and_usage(engine):
    engine._opener = _Opener({
        "candidates": [{"content": {"parts": [{"text": "plan", "thought": True}, {"text": "hola"}]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 3, "thoughtsTokenCount": 4, "totalTokenCount": 17},
    })
    result = engine.execute(prompt="hi", provider="gemini", model="gemini-test", system_prompt="be brief")
    request = engine._opener.request
    assert request.full_url == "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent"
    assert request.get_header("X-goog-api-key") == "gemini-test-key" and "key" not in request.full_url
    assert json.loads(request.data)["systemInstruction"]["parts"][0]["text"] == "be brief"
    assert result["completion"] == "hola"  # thoughts are never shown as the answer
    assert (result["token_usage"]["input_tokens"], result["token_usage"]["output_tokens"]) == (10, 7)
    assert result["delivery_status"] == "accepted"


@pytest.mark.parametrize("payload,finish", [
    ({"candidates": [{"content": {"parts": [{"text": "cut"}]}, "finishReason": "MAX_TOKENS"}]}, "max_tokens"),
    ({"candidates": [{"finishReason": "SAFETY"}]}, "incomplete:safety"),
    ({"promptFeedback": {"blockReason": "SAFETY"}}, "refusal"),
])
def test_gemini_incomplete_output_needs_review(engine, payload, finish):
    engine._opener = _Opener(payload)
    result = engine.execute(prompt="hi", provider="gemini", model="gemini-test")
    assert result["delivery_status"] == "needs_review"
    assert result["run"]["finish_reason"] == finish


@pytest.mark.parametrize("model", ["a/b", "x:streamGenerateContent", "models/a/b"])
def test_gemini_model_cannot_change_the_route(engine, model):
    engine._opener = _Opener({})
    with pytest.raises(ProviderDispatchError, match="provider_model_invalid"):
        engine._post_json("gemini", model, "", "hi", 16, 5)
    assert engine._opener.request is None


def test_deepseek_request_cache_and_truncation(engine):
    engine._opener = _Opener({"choices": [{"message": {"content": "ok"}, "finish_reason": "insufficient_system_resource"}],
                              "usage": {"prompt_tokens": 7, "completion_tokens": 11, "prompt_tokens_details": {"cached_tokens": 5}}})
    result = engine.execute(prompt="hi", provider="deepseek", model="deepseek-test")
    assert engine._opener.request.full_url == "https://api.deepseek.com/chat/completions"
    assert result["token_usage"]["cached_input_tokens"] == 5
    assert result["delivery_status"] == "needs_review"


@pytest.mark.parametrize("provider", ["gemini", "deepseek"])
@pytest.mark.parametrize("status,code", [(429, "provider_rate_limited"), (401, "provider_auth_error"), (503, "provider_server_error")])
def test_errors_are_classified_without_leaking_bodies(engine, provider, status, code):
    engine._opener = _Opener({}, error=status)
    result = engine.execute(prompt="hi", provider=provider, model="m-test")
    assert result["status"] == "failed" and "secret detail" not in json.dumps(result)
    assert result["run"]["attempts"][0]["error_code"] == code


def test_old_governor_tables_accept_new_providers(tmp_path, monkeypatch):
    database = tmp_path / "old.db"
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE ai_provider_slots(slot_id TEXT PRIMARY KEY, provider TEXT NOT NULL CHECK(provider IN "
                     "('openai','anthropic','ollama','openai-compatible')), run_id TEXT NOT NULL, worker_id TEXT NOT NULL, "
                     "created_at REAL NOT NULL, expires_at REAL NOT NULL, owner TEXT NOT NULL DEFAULT 'unknown')")
        conn.execute("INSERT INTO ai_provider_slots VALUES('s','openai','r','w',1,9e12,'me')")
    engine = ExecutionEngineService(database)
    with engine._connect() as conn:
        row = dict(conn.execute("SELECT * FROM ai_provider_slots WHERE slot_id='s'").fetchone())
    assert row["owner"] == "me" and row["expires_at"] == 9e12  # copied by name, not by position
    slot, _ = engine._acquire_provider_slot("gemini", "run", deadline=9e12)
    assert slot


def test_support_matrix_never_claims_live_evidence_by_default():
    rows = {row["provider"]: row for row in ai_providers.support_matrix()}
    assert set(rows) == ai_providers.PROVIDERS
    assert all(row["evidence"] == "protocol_tests_only" for row in rows.values())
    assert all(not row["capabilities"]["streaming"] and not row["capabilities"]["function_calling"] for row in rows.values())
