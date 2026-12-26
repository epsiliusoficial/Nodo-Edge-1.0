from __future__ import annotations

import json
import os
from unittest.mock import patch

from nodo_edge.execution_engine import ExecutionEngineService
from nodo_edge.provider_key_vault import ProviderKeyVaultService


class _Response:
    status = 200
    headers = {"x-request-id": "req-byok"}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit=-1):
        return json.dumps({
            "output": [{"type": "message", "content": [{"type": "output_text", "text": "BYOK works"}]}],
            "usage": {"input_tokens": 3, "output_tokens": 2}, "status": "completed",
        }).encode()


class _CaptureOpener:
    def __init__(self):
        self.request = None

    def open(self, request, timeout=None):
        self.request = request
        return _Response()


def test_vault_encrypts_owner_scoped_keys_and_never_exposes_them(tmp_path):
    database = tmp_path / "provider-vault.db"
    key_file = tmp_path / "provider-vault.key"
    vault = ProviderKeyVaultService(database, key_file)
    raw_key = "sk-test-user-secret-1234567890"

    saved = vault.put("account:one", "openai", raw_key)
    assert saved["configured"] is True
    assert saved["secret_returned"] is False
    assert vault.get("account:one", "openai") == raw_key
    assert vault.get("account:two", "openai") is None
    assert raw_key.encode() not in database.read_bytes()
    assert raw_key.encode() not in repr(vault.status("account:one")).encode()
    assert "openai" in vault.get_all("account:one")

    assert vault.delete("account:one", "openai") is True
    assert vault.get("account:one", "openai") is None
    assert vault.status("account:one")[0]["configured"] is False


def test_execution_engine_resolves_vault_key_only_for_matching_owner(tmp_path):
    vault = ProviderKeyVaultService(tmp_path / "provider-vault.db", tmp_path / "provider-vault.key")
    secret = "sk-owner-specific-secret-123456"
    vault.put("workspace-a", "openai", secret)
    engine = ExecutionEngineService(tmp_path / "execution.db")
    engine.set_provider_credential_resolver(vault.get_all)
    capture = _CaptureOpener()
    engine._opener = capture

    result = engine.execute(
        prompt="simple test", provider="openai", model="gpt-4.1-mini", owner="workspace-a",
        idempotency_key="byok-owner-run-0001", bypass_response_cache=True,
    )
    assert result["completion"] == "BYOK works"
    assert capture.request.get_header("Authorization") == f"Bearer {secret}"

    other = ExecutionEngineService(tmp_path / "other-execution.db")
    other.set_provider_credential_resolver(vault.get_all)
    status = other.available_providers(other._provider_credentials_for("workspace-b"))
    assert not next(item for item in status if item["provider"] == "openai")["configured"]


def test_environment_and_byok_credentials_never_appear_in_provider_inventory(tmp_path):
    vault = ProviderKeyVaultService(tmp_path / "provider-vault.db", tmp_path / "provider-vault.key")
    secret = "sk-secret-never-display-123456"
    vault.put("account:one", "openai", secret)
    engine = ExecutionEngineService(tmp_path / "execution.db")
    with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-env-never-display-123456"}, clear=True):
        providers = engine.available_providers(vault.get_all("account:one"))
    serialized = repr(providers)
    assert "owner_encrypted_vault" in serialized
    assert secret not in serialized
    assert "sk-env-never-display" not in serialized


def test_provider_key_routes_are_owner_scoped_and_secret_is_not_returned(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from nodo_edge import api
    from nodo_edge.security import Principal

    vault = ProviderKeyVaultService(tmp_path / "route-vault.db", tmp_path / "route-vault.key")
    monkeypatch.setattr(api, "provider_key_vault", vault)
    principal = Principal(
        "community:test", frozenset({"ai:execute", "ai:credentials:manage"}),
        credential_id="community:account-a", account_id="account-a", auth_type="community_cookie",
    )
    api.app.dependency_overrides[api.require_principal] = lambda: principal
    client = TestClient(api.app)
    secret = "sk-route-user-secret-123456789"
    try:
        saved = client.put("/api/ai/providers/credentials", json={"provider": "openai", "api_key": secret})
        assert saved.status_code == 200, saved.text
        assert secret not in saved.text
        listing = client.get("/api/ai/providers")
        assert listing.status_code == 200, listing.text
        payload = listing.json()
        assert next(item for item in payload["providers"] if item["provider"] == "openai")["configured"] is True
        assert next(item for item in payload["credential_vault"] if item["provider"] == "openai")["configured"] is True
        assert secret not in listing.text
        deleted = client.delete("/api/ai/providers/credentials/openai")
        assert deleted.status_code == 200, deleted.text
        assert vault.get("community:account-a", "openai") is None
    finally:
        api.app.dependency_overrides.pop(api.require_principal, None)


