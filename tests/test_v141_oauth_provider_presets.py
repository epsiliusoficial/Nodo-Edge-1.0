from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from nodo_edge.oauth2_vault import OAuthVaultError, list_oauth_provider_presets
from nodo_edge.integration_hub import IntegrationHubService


class FakeTokenTransport:
    def __init__(self):
        self.calls = []

    def __call__(self, hostname, base_path, path, fields, headers, timeout):
        self.calls.append({"hostname": hostname, "base_path": base_path, "path": path,
                           "fields": dict(fields), "headers": dict(headers), "timeout": timeout})
        return {"status_code": 200, "ok": True, "data": {
            "access_token": "access-token-initial-123456789", "token_type": "Bearer",
            "expires_in": 3600, "scope": "users:read"}}


def make_hub(tmp_path):
    token_transport = FakeTokenTransport()
    hub = IntegrationHubService(tmp_path / "hub.db", transport=lambda *args, **kwargs: {"status_code": 200, "ok": True, "data": {}},
                                oauth_transport=token_transport)
    spec = {"openapi": "3.1.0", "info": {"title": "Example", "version": "1"},
            "paths": {"/profile": {"get": {"operationId": "getProfile", "responses": {"200": {"description": "ok"}}}}}}
    connector = hub.register("owner-a", slug="example-api", name="Example API",
        base_url="https://api.example.com/v1", confirmed_host="api.example.com", spec=spec)
    return hub, connector["connector_id"], token_transport


def _configure(hub, connector_id, provider_key, *, secret="client-secret-value-123"):
    presets = {item["provider_key"]: item for item in hub.oauth_vault.provider_presets()}
    preset = presets[provider_key]
    return hub.oauth_vault.configure(
        "owner-a", connector_id,
        authorize_url=preset["authorize_url"], authorize_host=preset["authorize_host"],
        token_url=preset["token_url"], token_host=preset["token_host"],
        client_id="nodo-provider-client-123", client_secret=secret if preset["client_auth_method"] != "none" else None,
        client_auth_method=preset["client_auth_method"], response_mode=preset["response_mode"],
        redirect_uri=f"https://app.example.com/api/integrations/{connector_id}/oauth/callback",
        scopes=list(preset["scopes"]), provider_key=provider_key,
    )


def test_provider_preset_catalog_is_public_metadata_only(tmp_path):
    presets = list_oauth_provider_presets()
    keys = {item["provider_key"] for item in presets}
    assert keys == {
        "google-calendar-readonly", "google-drive-metadata-readonly",
        "microsoft-graph-calendar-readonly", "slack-user-profile-readonly",
    }
    assert all("required_scopes" not in item for item in presets)
    assert all("client_secret" not in item and "access_token" not in item for item in presets)


def test_google_calendar_preset_requests_offline_readonly_scope(tmp_path):
    hub, connector_id, _ = make_hub(tmp_path)
    configured = _configure(hub, connector_id, "google-calendar-readonly")
    assert configured["provider_key"] == "google-calendar-readonly"
    started = hub.oauth_vault.start("owner-a", connector_id)
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    assert query["scope"] == ["https://www.googleapis.com/auth/calendar.readonly"]
    assert query["access_type"] == ["offline"]
    assert query["include_granted_scopes"] == ["true"]


def test_microsoft_graph_preset_keeps_offline_and_calendar_read_only_scopes(tmp_path):
    hub, connector_id, _ = make_hub(tmp_path)
    _configure(hub, connector_id, "microsoft-graph-calendar-readonly")
    query = parse_qs(urlsplit(hub.oauth_vault.start("owner-a", connector_id)["authorization_url"]).query)
    assert set(query["scope"][0].split()) == {"offline_access", "User.Read", "Calendars.Read"}
    assert "Calendars.ReadWrite" not in query["scope"][0]


def test_slack_preset_uses_user_scope_comma_separator_and_pkce_public_client(tmp_path):
    hub, connector_id, token_transport = make_hub(tmp_path)
    configured = _configure(hub, connector_id, "slack-user-profile-readonly")
    assert configured["provider_key"] == "slack-user-profile-readonly"
    with hub.oauth_vault._connect() as conn:
        preset_row = conn.execute("SELECT authorize_path,token_path,authorize_host,token_host FROM integration_oauth_clients WHERE connector_id=?", (connector_id,)).fetchone()
    assert preset_row["authorize_host"] == "slack.com"
    assert preset_row["authorize_path"] == "/oauth/v2/authorize"
    assert preset_row["token_path"] == "/api/oauth.v2.access"
    started = hub.oauth_vault.start("owner-a", connector_id)
    query = parse_qs(urlsplit(started["authorization_url"]).query, keep_blank_values=True)
    assert urlsplit(started["authorization_url"]).scheme == "https"
    assert urlsplit(started["authorization_url"]).netloc == "slack.com"
    assert urlsplit(started["authorization_url"]).path == "/oauth/v2/authorize"
    assert query["user_scope"] == ["users:read"]
    assert query["scope"] == [""]  # Explicitly request no bot scopes.
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"]
    result = hub.oauth_vault.status("owner-a", connector_id)
    assert result["auth_method"] == "none"
    assert result["provider_key"] == "slack-user-profile-readonly"
    assert result["secrets_returned"] is False


def test_preset_rejects_scope_or_endpoint_expansion(tmp_path):
    hub, connector_id, _ = make_hub(tmp_path)
    preset = {item["provider_key"]: item for item in hub.oauth_vault.provider_presets()}["google-calendar-readonly"]
    with pytest.raises(OAuthVaultError, match="endpoints do not match"):
        hub.oauth_vault.configure(
            "owner-a", connector_id,
            authorize_url="https://evil.example/authorize", authorize_host="evil.example",
            token_url=preset["token_url"], token_host=preset["token_host"],
            client_id="nodo-provider-client-123", client_secret="client-secret-value-123",
            client_auth_method="client_secret_post", response_mode="query",
            redirect_uri=f"https://app.example.com/api/integrations/{connector_id}/oauth/callback",
            scopes=list(preset["scopes"]), provider_key="google-calendar-readonly",
        )
    with pytest.raises(OAuthVaultError, match="scopes exceed or omit"):
        hub.oauth_vault.configure(
            "owner-a", connector_id,
            authorize_url=preset["authorize_url"], authorize_host=preset["authorize_host"],
            token_url=preset["token_url"], token_host=preset["token_host"],
            client_id="nodo-provider-client-123", client_secret="client-secret-value-123",
            client_auth_method="client_secret_post", response_mode="query",
            redirect_uri=f"https://app.example.com/api/integrations/{connector_id}/oauth/callback",
            scopes=["https://www.googleapis.com/auth/calendar"], provider_key="google-calendar-readonly",
        )


def test_v141_oauth_openapi_starters_are_read_only_and_tied_to_provider_presets():
    import json
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "src/nodo_edge/static/openapi-connector-templates.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    templates = {item["id"]: item for item in payload["templates"]}
    expected = {
        "google-calendar-readonly": ("google-calendar-readonly", "/calendar/v3/calendars/primary/events"),
        "google-drive-metadata-readonly": ("google-drive-metadata-readonly", "/files"),
        "microsoft-graph-calendar-readonly": ("microsoft-graph-calendar-readonly", "/me/events"),
        "slack-user-profile-readonly": ("slack-user-profile-readonly", "/users.list"),
    }
    for template_id, (provider_key, expected_path) in expected.items():
        template = templates[template_id]
        assert template["oauth_provider_key"] == provider_key
        assert expected_path in template["spec"]["paths"]
        operations = [operation for path_item in template["spec"]["paths"].values()
                      for method, operation in path_item.items() if method.lower() in {"get", "post", "put", "patch", "delete"}]
        assert operations and all("get" in path_item for path_item in template["spec"]["paths"].values())
        assert all(set(path_item) == {"get"} for path_item in template["spec"]["paths"].values())
        assert all(operation.get("operationId") for operation in operations)



class SlackUserTokenTransport:
    def __init__(self):
        self.responses = [
            {"status_code": 200, "ok": True, "data": {"ok": True, "authed_user": {
                "access_token": "xoxp-" + "mock-user-access-token-initial", "token_type": "user",
                "scope": "users:read", "expires_in": 43200,
                "refresh_token": "xoxe-user-refresh-initial-123456789"},
                "team": {"id": "T123456789"}}},
            {"status_code": 200, "ok": True, "data": {"ok": True, "authed_user": {
                "access_token": "xoxp-" + "mock-user-access-token-rotated", "token_type": "user",
                "scope": "users:read", "expires_in": 43200,
                "refresh_token": "xoxe-user-refresh-rotated-123456789"}}},
        ]
        self.calls = []

    def __call__(self, hostname, base_path, path, fields, headers, timeout):
        self.calls.append({"hostname": hostname, "path": path, "fields": dict(fields),
                           "headers": dict(headers), "timeout": timeout})
        return self.responses.pop(0)


def test_slack_pkce_user_token_is_extracted_and_refresh_token_rotates(tmp_path):
    from urllib.parse import parse_qs, urlsplit

    token_transport = SlackUserTokenTransport()
    integration_calls = []
    def integration_transport(hostname, base_path, method, path, query, headers, body, timeout):
        integration_calls.append({"hostname": hostname, "method": method, "path": path,
                                  "headers": dict(headers)})
        return {"status_code": 200, "ok": True, "content_type": "application/json",
                "response": {"ok": True}, "duration_ms": 1.0,
                "request_host": hostname, "redirects_followed": False}

    hub = IntegrationHubService(tmp_path / "hub.db", transport=integration_transport,
                                oauth_transport=token_transport)
    spec = {"openapi": "3.1.0", "info": {"title": "Slack profile", "version": "1"},
            "paths": {"/users.list": {"get": {"operationId": "slackUsersList",
                "responses": {"200": {"description": "ok"}}}}}}
    connector = hub.register("owner-a", slug="slack-user-profile", name="Slack user profile",
        base_url="https://slack.com/api", confirmed_host="slack.com", spec=spec)
    connector_id = connector["connector_id"]
    _configure(hub, connector_id, "slack-user-profile-readonly", secret=None)
    started = hub.oauth_vault.start("owner-a", connector_id)
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    state = query["state"][0]
    assert query["code_challenge_method"] == ["S256"]
    hub.oauth_vault.callback_by_state(connector_id, state=state, code="slack-code-123456789")
    assert token_transport.calls[0]["path"] == "/api/oauth.v2.access"
    assert "client_secret" not in token_transport.calls[0]["fields"]
    assert token_transport.calls[0]["fields"]["code_verifier"]
    assert hub.oauth_vault.status("owner-a", connector_id)["refresh_token_available"] is True

    access = hub.oauth_vault.get_access_token("owner-a", connector_id)
    assert access == "xoxp-" + "mock-user-access-token-initial"
    executed = hub.execute("owner-a", connector_id, "slackUsersList",
                           scopes=frozenset({"integration:execute"}))
    assert executed["status"] == "succeeded"
    assert integration_calls[0]["headers"]["Authorization"] == "Bearer xoxp-" + "mock-user-access-token-initial"
    with hub.oauth_vault._connect() as conn:
        conn.execute("UPDATE integration_oauth_tokens SET expires_at=0 WHERE connector_id=?", (connector_id,))
    refreshed = hub.oauth_vault.get_access_token("owner-a", connector_id)
    assert refreshed == "xoxp-" + "mock-user-access-token-rotated"
    assert token_transport.calls[1]["fields"]["grant_type"] == "refresh_token"
    assert token_transport.calls[1]["fields"]["refresh_token"] == "xoxe-user-refresh-initial-123456789"
    assert "client_secret" not in token_transport.calls[1]["fields"]
    assert hub.oauth_vault.status("owner-a", connector_id)["status"] == "connected"
    with hub.oauth_vault._connect() as conn:
        row = conn.execute("SELECT token_cipher FROM integration_oauth_tokens WHERE connector_id=?", (connector_id,)).fetchone()
    encrypted = row["token_cipher"]
    assert b"xoxp-" + b"mock-user-access-token-rotated" not in encrypted
    assert b"xoxe-user-refresh-rotated-123456789" not in encrypted


def test_slack_preset_rejects_root_bot_token_without_user_token(tmp_path):
    class RootBotOnlyTransport:
        def __call__(self, hostname, base_path, path, fields, headers, timeout):
            return {"status_code": 200, "ok": True, "data": {"ok": True,
                "access_token": "xoxb-" + "test-bot-token-not-accepted", "token_type": "bot"}}

    hub, connector_id, _ = make_hub(tmp_path)
    hub.oauth_vault.transport = RootBotOnlyTransport()
    _configure(hub, connector_id, "slack-user-profile-readonly", secret=None)
    started = hub.oauth_vault.start("owner-a", connector_id)
    state = parse_qs(urlsplit(started["authorization_url"]).query)["state"][0]
    with pytest.raises(OAuthVaultError, match="authed_user token"):
        hub.oauth_vault.callback_by_state(connector_id, state=state, code="slack-code-123456789")
