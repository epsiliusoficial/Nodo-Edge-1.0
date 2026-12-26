from __future__ import annotations

from nodo_edge import __version__

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from nodo_edge.integration_hub import IntegrationHubService
from nodo_edge.oauth2_vault import OAuthVaultError
from release_files import api_source, app_script, ReleaseRoot

ROOT = ReleaseRoot(Path(__file__).resolve().parents[1])
TEMPLATES = json.loads((ROOT / "src/nodo_edge/static/openapi-connector-templates.json").read_text(encoding="utf-8"))
TEMPLATE_BY_ID = {item["id"]: item for item in TEMPLATES["templates"]}


class TokenTransport:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def __call__(self, hostname, base_path, path, fields, headers, timeout):
        self.calls.append({"hostname": hostname, "base_path": base_path, "path": path,
                           "fields": dict(fields), "headers": dict(headers)})
        if isinstance(self.data, list):
            data = self.data.pop(0)
        else:
            data = self.data
        return {"status_code": 200, "ok": True, "data": data}


class ApiTransport:
    def __init__(self, response=None, status_code=200):
        self.response = response if response is not None else {"ok": True}
        self.status_code = status_code
        self.calls = []

    def __call__(self, hostname, base_path, method, path, query, headers, body, timeout):
        self.calls.append({"hostname": hostname, "base_path": base_path, "method": method,
                           "path": path, "query": dict(query), "headers": dict(headers), "body": body})
        return {"status_code": self.status_code, "ok": 200 <= self.status_code < 300,
                "content_type": "application/json", "response": self.response,
                "duration_ms": 4.2, "request_host": hostname, "redirects_followed": False}


def register_template(hub, template_id):
    template = TEMPLATE_BY_ID[template_id]
    return hub.register("owner-a", slug=template["slug"], name=template["name"],
        base_url=template["base_url"], confirmed_host=template["confirmed_host"], spec=template["spec"])


def configure_provider(hub, connector_id, provider_key, token_transport):
    preset = {item["provider_key"]: item for item in hub.oauth_vault.provider_presets()}[provider_key]
    hub.oauth_vault.configure("owner-a", connector_id,
        authorize_url=preset["authorize_url"], authorize_host=preset["authorize_host"],
        token_url=preset["token_url"], token_host=preset["token_host"],
        client_id="nodo-provider-client-123",
        client_secret="nodo-client-secret-123456" if preset["client_auth_method"] != "none" else None,
        client_auth_method=preset["client_auth_method"], response_mode=preset["response_mode"],
        redirect_uri=f"https://app.example.com/api/integrations/{connector_id}/oauth/callback",
        scopes=list(preset["scopes"]), provider_key=provider_key)
    hub.oauth_vault.transport = token_transport
    started = hub.oauth_vault.start("owner-a", connector_id)
    state = parse_qs(urlsplit(started["authorization_url"]).query, keep_blank_values=True)["state"][0]
    return hub.oauth_vault.callback_by_state(connector_id, state=state, code="mock-provider-code-123456")


def test_provider_templates_use_minimal_defaults_for_health_checks():
    calendar = TEMPLATE_BY_ID["google-calendar-readonly"]["spec"]["paths"]["/calendar/v3/calendars/primary/events"]["get"]
    drive = TEMPLATE_BY_ID["google-drive-metadata-readonly"]["spec"]["paths"]["/files"]["get"]
    graph = TEMPLATE_BY_ID["microsoft-graph-calendar-readonly"]["spec"]["paths"]["/me/events"]["get"]
    slack = TEMPLATE_BY_ID["slack-user-profile-readonly"]["spec"]["paths"]["/users.list"]["get"]
    defaults = lambda operation: {p["name"]: p["schema"]["default"] for p in operation["parameters"] if "default" in p["schema"]}
    assert defaults(calendar) == {"maxResults": 1, "fields": "items(id),nextPageToken"}
    assert defaults(drive) == {"pageSize": 1, "fields": "files(id),nextPageToken"}
    assert defaults(graph) == {"$top": 1, "$select": "id"}
    assert defaults(slack) == {"limit": 1}
    assert all(set(path_item) == {"get"} for template in TEMPLATE_BY_ID.values()
               if template["id"] in {"google-calendar-readonly", "google-drive-metadata-readonly",
                                     "microsoft-graph-calendar-readonly", "slack-user-profile-readonly"}
               for path_item in template["spec"]["paths"].values())


@pytest.mark.parametrize(("template_id", "provider_key", "scope", "expected_host", "expected_base", "expected_path", "expected_query"), [
    ("google-calendar-readonly", "google-calendar-readonly", "https://www.googleapis.com/auth/calendar.readonly",
     "www.googleapis.com", "", "/calendar/v3/calendars/primary/events",
     {"maxResults": 1, "fields": "items(id),nextPageToken"}),
    ("google-drive-metadata-readonly", "google-drive-metadata-readonly", "https://www.googleapis.com/auth/drive.metadata.readonly",
     "www.googleapis.com", "/drive/v3", "/files", {"pageSize": 1, "fields": "files(id),nextPageToken"}),
    ("microsoft-graph-calendar-readonly", "microsoft-graph-calendar-readonly", "Calendars.Read",
     "graph.microsoft.com", "/v1.0", "/me/events", {"$top": 1, "$select": "id"}),
])
def test_oauth_provider_health_probe_sends_minimal_read_query(tmp_path, template_id, provider_key, scope,
                                                              expected_host, expected_base, expected_path, expected_query):
    token_data = {"access_token": "mock-access-token-123456789", "refresh_token": "mock-refresh-token-123456789",
                  "token_type": "Bearer", "expires_in": 3600, "scope": scope}
    token_transport = TokenTransport(token_data)
    api_transport = ApiTransport({"items": [{"id": "private-event-or-file-id", "summary": "not-returned"}]})
    hub = IntegrationHubService(tmp_path / f"{template_id}.db", transport=api_transport, oauth_transport=token_transport)
    connector = register_template(hub, template_id)
    configure_provider(hub, connector["connector_id"], provider_key, token_transport)
    result = hub.test_connection("owner-a", connector["connector_id"], scopes=frozenset({"integration:execute"}))
    assert result["ok"] is True
    assert result["response_body_returned"] is False
    call = api_transport.calls[0]
    assert call["hostname"] == expected_host
    assert call["base_path"] == expected_base
    assert call["method"] == "GET"
    assert call["path"] == expected_path
    assert call["query"] == expected_query
    assert call["headers"]["Authorization"] == "Bearer mock-access-token-123456789"
    assert "private-event-or-file-id" not in json.dumps(result)
    assert "not-returned" not in json.dumps(result)


def make_slack_hub(tmp_path, api_response):
    token_transport = TokenTransport({"ok": True, "authed_user": {
        "access_token": "xoxp-" + "mock-user-token-123456789", "token_type": "user",
        "scope": "users:read", "expires_in": 3600,
        "refresh_token": "xoxe-mock-refresh-token-123456789"}})
    api_transport = ApiTransport(api_response)
    hub = IntegrationHubService(tmp_path / "slack.db", transport=api_transport, oauth_transport=token_transport)
    connector = register_template(hub, "slack-user-profile-readonly")
    configure_provider(hub, connector["connector_id"], "slack-user-profile-readonly", token_transport)
    return hub, connector["connector_id"], api_transport


def test_slack_health_probe_uses_auth_test_instead_of_listing_people(tmp_path):
    hub, connector_id, transport = make_slack_hub(tmp_path, {
        "ok": True, "url": "https://workspace.slack.com/", "user": "test-user",
        "team": "Private Workspace", "user_id": "U123456"})
    result = hub.test_connection("owner-a", connector_id, scopes=frozenset({"integration:execute"}))
    assert result["ok"] is True
    assert result["operation_id"] == "slack_auth_test"
    assert result["method"] == "POST"
    assert result["response_body_returned"] is False
    assert "Private Workspace" not in json.dumps(result)
    assert "U123456" not in json.dumps(result)
    assert len(transport.calls) == 1
    call = transport.calls[0]
    assert call["hostname"] == "slack.com"
    assert call["base_path"] == "/api"
    assert call["method"] == "POST"
    assert call["path"] == "/auth.test"
    assert call["body"] == {}
    assert call["headers"]["Authorization"] == "Bearer xoxp-" + "mock-user-token-123456789"


def test_slack_auth_test_http_200_provider_error_is_not_reported_as_success(tmp_path):
    hub, connector_id, _ = make_slack_hub(tmp_path, {"ok": False, "error": "invalid_auth"})
    result = hub.test_connection("owner-a", connector_id, scopes=frozenset({"integration:execute"}))
    assert result["http_status"] == 200
    assert result["ok"] is False
    assert result["status"] == "provider_error"
    assert result["provider_error"] == "invalid_auth"
    assert "access_token" not in json.dumps(result)


def test_provider_oauth_callback_rejects_reduced_granted_scope(tmp_path):
    token_transport = TokenTransport({"access_token": "mock-access-token-123456789",
        "refresh_token": "mock-refresh-token-123456789", "token_type": "Bearer",
        "expires_in": 3600, "scope": "openid"})
    hub = IntegrationHubService(tmp_path / "insufficient-scope.db", transport=ApiTransport(), oauth_transport=token_transport)
    connector = register_template(hub, "google-calendar-readonly")
    with pytest.raises(OAuthVaultError, match="did not grant") as exc:
        configure_provider(hub, connector["connector_id"], "google-calendar-readonly", token_transport)
    assert exc.value.provider_error == "insufficient_scope"
    status = hub.oauth_vault.status("owner-a", connector["connector_id"])
    assert status["connected"] is False


def test_microsoft_access_scope_validation_does_not_require_offline_access_in_token_scope(tmp_path):
    token_transport = TokenTransport({"access_token": "mock-access-token-123456789",
        "refresh_token": "mock-refresh-token-123456789", "token_type": "Bearer",
        "expires_in": 3600, "scope": "Calendars.Read"})
    hub = IntegrationHubService(tmp_path / "ms-scope.db", transport=ApiTransport(), oauth_transport=token_transport)
    connector = register_template(hub, "microsoft-graph-calendar-readonly")
    configure_provider(hub, connector["connector_id"], "microsoft-graph-calendar-readonly", token_transport)
    status = hub.oauth_vault.status("owner-a", connector["connector_id"])
    assert status["connected"] is True
    assert "Calendars.Read" in status["scopes"]


def test_oauth_provider_refresh_rejects_downgraded_read_scope(tmp_path):
    token_transport = TokenTransport([
        {"access_token": "mock-access-token-initial-123456", "refresh_token": "mock-refresh-token-initial-123456",
         "token_type": "Bearer", "expires_in": 3600, "scope": "https://www.googleapis.com/auth/calendar.readonly"},
        {"access_token": "mock-access-token-downgraded-123456", "refresh_token": "mock-refresh-token-rotated-123456",
         "token_type": "Bearer", "expires_in": 3600, "scope": "openid"},
    ])
    hub = IntegrationHubService(tmp_path / "scope-refresh.db", transport=ApiTransport(), oauth_transport=token_transport)
    connector = register_template(hub, "google-calendar-readonly")
    configure_provider(hub, connector["connector_id"], "google-calendar-readonly", token_transport)
    with hub.oauth_vault._connect() as conn:
        conn.execute("UPDATE integration_oauth_tokens SET expires_at=0 WHERE connector_id=?", (connector["connector_id"],))
    with pytest.raises(OAuthVaultError, match="did not grant") as exc:
        hub.oauth_vault.get_access_token("owner-a", connector["connector_id"])
    assert exc.value.provider_error == "insufficient_scope"
    assert hub.oauth_vault.status("owner-a", connector["connector_id"])["health"] == "reauthorization_required"


def test_provider_denial_consumes_oauth_state_without_leaking_provider_text(tmp_path):
    token_transport = TokenTransport({"access_token": "mock-access-token-123456789", "token_type": "Bearer",
                                      "expires_in": 3600, "scope": "https://www.googleapis.com/auth/calendar.readonly"})
    hub = IntegrationHubService(tmp_path / "denied.db", transport=ApiTransport(), oauth_transport=token_transport)
    connector = register_template(hub, "google-calendar-readonly")
    preset = {item["provider_key"]: item for item in hub.oauth_vault.provider_presets()}["google-calendar-readonly"]
    hub.oauth_vault.configure("owner-a", connector["connector_id"],
        authorize_url=preset["authorize_url"], authorize_host=preset["authorize_host"],
        token_url=preset["token_url"], token_host=preset["token_host"], client_id="nodo-provider-client-123",
        client_secret="nodo-client-secret-123456", client_auth_method=preset["client_auth_method"],
        response_mode=preset["response_mode"],
        redirect_uri=f"https://app.example.com/api/integrations/{connector['connector_id']}/oauth/callback",
        scopes=list(preset["scopes"]), provider_key="google-calendar-readonly")
    started = hub.oauth_vault.start("owner-a", connector["connector_id"])
    state = parse_qs(urlsplit(started["authorization_url"]).query)["state"][0]
    with pytest.raises(OAuthVaultError, match="authorization was denied"):
        hub.oauth_vault.callback_by_state(connector["connector_id"], state=state, error="access_denied")
    with hub.oauth_vault._connect() as conn:
        row = conn.execute("SELECT status FROM integration_oauth_states WHERE connector_id=?", (connector["connector_id"],)).fetchone()
    assert row["status"] == "failed"
    assert hub.oauth_vault.status("owner-a", connector["connector_id"])["connected"] is False
    assert token_transport.calls == []


