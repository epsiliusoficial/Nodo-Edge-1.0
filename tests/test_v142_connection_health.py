from __future__ import annotations

import json

import pytest

from nodo_edge.integration_hub import IntegrationHubError, IntegrationHubService


HEALTH_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "Health probe API", "version": "1.0.0"},
    "paths": {
        "/users/{user_id}": {
            "get": {
                "operationId": "getUserWithRequiredId",
                "parameters": [{"name": "user_id", "in": "path", "required": True,
                                "schema": {"type": "integer", "minimum": 1}}],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/health": {
            "get": {
                "operationId": "healthCheck",
                "responses": {"200": {"description": "Health status"}},
            }
        },
        "/items": {
            "post": {
                "operationId": "createItem",
                "requestBody": {"required": True, "content": {"application/json": {
                    "schema": {"type": "object", "properties": {"name": {"type": "string"}},
                              "required": ["name"], "additionalProperties": False}}}},
                "responses": {"201": {"description": "Created"}},
            }
        },
    },
}


class FakeTransport:
    def __init__(self, *, status_code: int = 200):
        self.calls = []
        self.status_code = status_code

    def __call__(self, hostname, base_path, method, path, query, headers, body, timeout):
        self.calls.append({"hostname": hostname, "method": method, "path": path,
                           "query": dict(query), "headers": dict(headers), "body": body})
        return {"status_code": self.status_code, "ok": 200 <= self.status_code < 300,
                "content_type": "application/json", "response": {"email": "private@example.com",
                "access_token": "sensitive-response-marker", "status": "ok"},
                "duration_ms": 6.5, "request_host": hostname, "redirects_followed": False}


def create_hub(tmp_path, *, status_code: int = 200):
    transport = FakeTransport(status_code=status_code)
    hub = IntegrationHubService(tmp_path / "hub.db", transport=transport)
    connector = hub.register("alice", slug="health-api", name="Health API",
        base_url="https://api.example.com/v1", confirmed_host="api.example.com", spec=HEALTH_SPEC)
    return hub, connector["connector_id"], transport


def test_connection_probe_picks_safe_get_and_discards_response_body(tmp_path):
    hub, connector_id, transport = create_hub(tmp_path)
    result = hub.test_connection("alice", connector_id, scopes=frozenset({"integration:execute"}))
    assert result["ok"] is True
    assert result["http_status"] == 200
    assert result["operation_id"] == "healthCheck"
    assert result["method"] == "GET"
    assert result["response_body_returned"] is False
    assert result["credentials_returned"] is False
    assert result["redirects_followed"] is False
    assert "private@example.com" not in json.dumps(result)
    assert "sensitive-response-marker" not in json.dumps(result)
    assert transport.calls == [{"hostname": "api.example.com", "method": "GET", "path": "/health",
                                "query": {}, "headers": {}, "body": None}]


def test_connection_probe_never_uses_write_or_required_parameter_operations(tmp_path):
    hub, connector_id, transport = create_hub(tmp_path)
    with pytest.raises(IntegrationHubError, match="No safe automatic health check"):
        hub.test_connection("alice", connector_id, operation_id="getUserWithRequiredId",
                            scopes=frozenset({"integration:execute"}))
    with pytest.raises(IntegrationHubError, match="No safe automatic health check"):
        hub.test_connection("alice", connector_id, operation_id="createItem",
                            scopes=frozenset({"integration:execute"}))
    assert transport.calls == []


def test_connection_probe_requires_execute_scope_and_owner_match(tmp_path):
    hub, connector_id, transport = create_hub(tmp_path)
    with pytest.raises(PermissionError, match="integration:execute"):
        hub.test_connection("alice", connector_id, scopes=frozenset({"integration:read"}))
    with pytest.raises(IntegrationHubError, match="not found for this owner"):
        hub.test_connection("bob", connector_id, scopes=frozenset({"integration:execute"}))
    assert transport.calls == []


def test_connection_probe_reports_provider_http_error_without_returning_body(tmp_path):
    hub, connector_id, _ = create_hub(tmp_path, status_code=503)
    result = hub.test_connection("alice", connector_id, scopes=frozenset({"integration:execute"}))
    assert result["ok"] is False
    assert result["status"] == "http_error"
    assert result["http_status"] == 503
    assert "sensitive-response-marker" not in json.dumps(result)


def test_connection_probe_is_blocked_when_connector_is_paused(tmp_path):
    hub, connector_id, transport = create_hub(tmp_path)
    hub.set_enabled("alice", connector_id, False)
    with pytest.raises(IntegrationHubError, match="disabled"):
        hub.test_connection("alice", connector_id, scopes=frozenset({"integration:execute"}))
    assert transport.calls == []


def test_oauth_status_exposes_expiry_health_but_not_tokens(tmp_path):
    # Reuse the production vault encryption API to create a connected token fixture.
    transport = FakeTransport()
    hub = IntegrationHubService(tmp_path / "oauth-health.db", transport=transport,
        oauth_transport=lambda *args, **kwargs: {"status_code": 200, "ok": True, "data": {
            "access_token": "access-token-secret-value-123456", "refresh_token": "refresh-token-secret-value-123456",
            "token_type": "Bearer", "expires_in": 3600, "scope": "read"}})
    connector = hub.register("alice", slug="oauth-health", name="OAuth health",
        base_url="https://api.example.com/v1", confirmed_host="api.example.com", spec=HEALTH_SPEC)
    cid = connector["connector_id"]
    hub.oauth_vault.configure("alice", cid, authorize_url="https://auth.example.com/authorize",
        authorize_host="auth.example.com", token_url="https://auth.example.com/token", token_host="auth.example.com",
        client_id="nodo-client-123", redirect_uri=f"https://app.example.com/api/integrations/{cid}/oauth/callback",
        scopes=["read"])
    started = hub.oauth_vault.start("alice", cid)
    from urllib.parse import parse_qs, urlsplit
    state = parse_qs(urlsplit(started["authorization_url"]).query)["state"][0]
    hub.oauth_vault.callback_by_state(cid, state=state, code="auth-code-123456")
    with hub.oauth_vault._connect() as conn:
        conn.execute("UPDATE integration_oauth_tokens SET expires_at=? WHERE connector_id=?", (0, cid))
    status = hub.oauth_vault.status("alice", cid)
    assert status["health"] == "refresh_due"
    assert status["expires_in_seconds"] == 0
    assert status["refresh_token_available"] is True
    assert status["secrets_returned"] is False
    assert "access-token-secret-value" not in json.dumps(status)
    assert "refresh-token-secret-value" not in json.dumps(status)


def test_oauth_status_marks_expired_token_without_refresh_for_reauthorization(tmp_path):
    hub = IntegrationHubService(tmp_path / "oauth-reauth.db")
    connector = hub.register("alice", slug="oauth-reauth", name="OAuth reauth",
        base_url="https://api.example.com/v1", confirmed_host="api.example.com", spec=HEALTH_SPEC)
    cid = connector["connector_id"]
    hub.oauth_vault.configure("alice", cid, authorize_url="https://auth.example.com/authorize",
        authorize_host="auth.example.com", token_url="https://auth.example.com/token", token_host="auth.example.com",
        client_id="nodo-client-123", redirect_uri=f"https://app.example.com/api/integrations/{cid}/oauth/callback",
        scopes=["read"])
    encrypted = hub.oauth_vault._encrypt("tokens", "alice", cid, json.dumps({
        "access_token": "access-token-only-123456", "refresh_token": None, "token_type": "Bearer"
    }).encode())
    with hub.oauth_vault._connect() as conn:
        conn.execute("INSERT INTO integration_oauth_tokens(connector_id,owner,token_cipher,expires_at,scopes_json,status,refresh_lease_until,updated_at) VALUES(?,?,?,?,?,'connected',NULL,'2026-12-11T00:00:00Z')",
                     (cid, "alice", encrypted, 0, '["read"]'))
    status = hub.oauth_vault.status("alice", cid)
    assert status["health"] == "reauthorization_required"
    assert status["reauthorization_required"] is True
    assert status["refresh_token_available"] is False
