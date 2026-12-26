from __future__ import annotations

import json
import sqlite3

import pytest

from nodo_edge.integration_hub import IntegrationHubService
from nodo_edge.oauth2_vault import OAuthVaultError
from test_v143_oauth_provider_probes import configure_provider, register_template, TokenTransport


class SequenceApiTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, hostname, base_path, method, path, query, headers, body, timeout):
        self.calls.append({"hostname": hostname, "base_path": base_path, "method": method,
                           "path": path, "query": dict(query), "headers": dict(headers), "body": body})
        if not self.responses:
            raise AssertionError("Unexpected additional provider request")
        response = self.responses.pop(0)
        if isinstance(response, tuple):
            status, payload = response
        else:
            status, payload = 200, response
        return {"status_code": status, "ok": 200 <= status < 300,
                "content_type": "application/json", "response": payload,
                "duration_ms": 2.5, "request_host": hostname, "redirects_followed": False}


def _make_hub(tmp_path, template_id, provider_key, responses):
    token_data = {
        "google-calendar-readonly": {"access_token": "mock-access-token-123456", "refresh_token": "mock-refresh-token-123456",
            "token_type": "Bearer", "expires_in": 3600, "scope": "https://www.googleapis.com/auth/calendar.readonly"},
        "google-drive-metadata-readonly": {"access_token": "mock-access-token-123456", "refresh_token": "mock-refresh-token-123456",
            "token_type": "Bearer", "expires_in": 3600, "scope": "https://www.googleapis.com/auth/drive.metadata.readonly"},
        "microsoft-graph-calendar-readonly": {"access_token": "mock-access-token-123456", "refresh_token": "mock-refresh-token-123456",
            "token_type": "Bearer", "expires_in": 3600, "scope": "Calendars.Read"},
        "slack-user-profile-readonly": {"ok": True, "authed_user": {"access_token": "xoxp-" + "mock-user-token-123456",
            "token_type": "user", "scope": "users:read", "expires_in": 3600, "refresh_token": "xoxe-mock-refresh-token-123456"}},
    }[provider_key]
    token_transport = TokenTransport(token_data)
    api_transport = SequenceApiTransport(responses)
    hub = IntegrationHubService(tmp_path / f"{provider_key}.db", transport=api_transport, oauth_transport=token_transport)
    connector = register_template(hub, template_id)
    configure_provider(hub, connector["connector_id"], provider_key, token_transport)
    return hub, connector["connector_id"], api_transport, token_transport


EXEC = frozenset({"integration:execute"})


def test_google_calendar_sync_uses_persisted_encrypted_page_and_sync_tokens(tmp_path):
    hub, connector, transport, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [
        {"items": [{"id": "event-1", "summary": "Private meeting", "start": {"dateTime": "2026-12-11T10:00:00Z"}, "attendees": [{"email": "secret@example.test"}]}],
         "nextPageToken": "opaque-page-token-secret"},
        {"items": [{"id": "event-2", "summary": "Second event"}], "nextSyncToken": "opaque-sync-token-secret"},
        {"items": [{"id": "event-3"}], "nextSyncToken": "opaque-sync-token-next"},
    ])
    first = hub.sync_page("owner-a", connector, page_size=40, scopes=EXEC)
    assert first["has_more"] is True and first["sync_completed"] is False
    assert first["records"][0]["id"] == "event-1"
    assert "attendees" not in json.dumps(first)
    with sqlite3.connect(hub.database) as conn:
        encrypted = conn.execute("SELECT state_cipher FROM integration_sync_state WHERE connector_id=?", (connector,)).fetchone()[0]
    assert b"opaque-page-token-secret" not in encrypted
    second = hub.sync_page("owner-a", connector, page_size=40, scopes=EXEC)
    assert second["sync_completed"] is True
    assert hub.sync_status("owner-a", connector)["has_incremental_checkpoint"] is True
    third = hub.sync_page("owner-a", connector, page_size=40, scopes=EXEC)
    assert third["sync_completed"] is True
    assert transport.calls[-1]["query"]["syncToken"] == "opaque-sync-token-secret"
    assert "opaque-sync-token-secret" not in json.dumps(third)


def test_google_calendar_invalid_sync_token_requests_full_sync_without_exposing_error_body(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [
        {"items": [], "nextSyncToken": "initial-secret"},
        (410, {"error": {"message": "private provider error with token initial-secret"}}),
    ])
    hub.sync_page("owner-a", connector, scopes=EXEC)
    result = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert result["status"] == "full_sync_required"
    assert result["checkpoint_reset"] is True
    assert "initial-secret" not in json.dumps(result)
    assert hub.sync_status("owner-a", connector)["checkpoint_present"] is False


def test_drive_sync_baseline_then_change_feed_and_checkpoint_advance(tmp_path):
    hub, connector, transport, _ = _make_hub(tmp_path, "google-drive-metadata-readonly", "google-drive-metadata-readonly", [
        {"startPageToken": "drive-start-token"},
        {"files": [{"id": "file-1", "name": "Doc", "mimeType": "text/plain", "size": "private-size"}], "nextPageToken": "baseline-page-token"},
        {"files": [{"id": "file-2", "name": "Sheet"}]},
        {"changes": [{"fileId": "file-1", "removed": False, "file": {"id": "file-1", "name": "Doc", "mimeType": "text/plain"}}],
         "nextPageToken": "changes-page-token"},
        {"changes": [{"fileId": "file-3", "removed": True}], "newStartPageToken": "drive-new-start-token"},
    ])
    one = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert one["sync_mode"] == "incremental_changes" and one["record_count"] == 0
    assert one["has_more"] is True and one["sync_completed"] is False
    two = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert two["has_more"] is True
    assert "size" not in json.dumps(two["records"])
    three = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert three["sync_completed"] is True
    four = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert four["has_more"] is True and transport.calls[-1]["path"] == "/changes"
    five = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert five["sync_completed"] is True
    assert hub.sync_status("owner-a", connector)["has_incremental_checkpoint"] is True
    assert transport.calls[-1]["query"]["pageToken"] == "changes-page-token"


def test_graph_delta_nextlink_and_deltalink_are_pinned_and_encrypted(tmp_path):
    hub, connector, transport, _ = _make_hub(tmp_path, "microsoft-graph-calendar-readonly", "microsoft-graph-calendar-readonly", [
        {"value": [{"id": "graph-event-1", "subject": "Private", "body": {"content": "not returned"}}],
         "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/calendarView/delta?$skiptoken=secret-skip-token"},
        {"value": [{"id": "graph-event-2", "subject": "Second"}],
         "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/calendarView/delta?$deltatoken=secret-delta-token"},
        {"value": [{"id": "graph-event-3", "@removed": {"reason": "deleted"}}],
         "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/calendarView/delta?$deltatoken=secret-delta-token-2"},
    ])
    first = hub.sync_page("owner-a", connector, page_size=25, scopes=EXEC)
    assert first["has_more"] is True and "body" not in json.dumps(first)
    second = hub.sync_page("owner-a", connector, page_size=25, scopes=EXEC)
    assert second["sync_completed"] is True
    third = hub.sync_page("owner-a", connector, page_size=25, scopes=EXEC)
    assert transport.calls[0]["query"] == {"startDateTime": transport.calls[0]["query"]["startDateTime"],
        "endDateTime": transport.calls[0]["query"]["endDateTime"]}
    assert transport.calls[0]["headers"]["Prefer"] == "odata.maxpagesize=25"
    assert transport.calls[1]["query"]["$skiptoken"] == "secret-skip-token"
    assert transport.calls[2]["query"]["$deltatoken"] == "secret-delta-token"
    assert third["records"][0]["removed"]["reason"] == "deleted"
    with sqlite3.connect(hub.database) as conn:
        encrypted = conn.execute("SELECT state_cipher FROM integration_sync_state WHERE connector_id=?", (connector,)).fetchone()[0]
    assert b"secret-delta-token-2" not in encrypted
    assert "secret-delta-token" not in json.dumps(third)


def test_graph_rejects_external_delta_continuation_link(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "microsoft-graph-calendar-readonly", "microsoft-graph-calendar-readonly", [
        {"value": [], "@odata.nextLink": "https://evil.example/v1.0/me/calendarView/delta?$skiptoken=x"},
    ])
    with pytest.raises(Exception, match="outside the pinned"):
        hub.sync_page("owner-a", connector, scopes=EXEC)


def test_slack_cursor_pagination_is_bounded_and_not_mislabelled_incremental(tmp_path):
    hub, connector, transport, _ = _make_hub(tmp_path, "slack-user-profile-readonly", "slack-user-profile-readonly", [
        {"ok": True, "members": [{"id": "U1", "name": "alice", "email": "private@example.test",
            "profile": {"real_name": "Alice Private"}}], "response_metadata": {"next_cursor": "slack-secret-cursor"}},
        {"ok": True, "members": [{"id": "U2", "name": "bob", "profile": {"email": "private2@example.test"}}], "response_metadata": {"next_cursor": ""}},
    ])
    first = hub.sync_page("owner-a", connector, page_size=80, scopes=EXEC)
    assert first["has_more"] is True and first["incremental_supported"] is False
    assert "email" not in json.dumps(first["records"]) and "profile" not in json.dumps(first["records"])
    second = hub.sync_page("owner-a", connector, page_size=80, scopes=EXEC)
    assert second["sync_completed"] is True
    assert transport.calls[1]["query"]["cursor"] == "slack-secret-cursor"
    assert hub.sync_status("owner-a", connector)["has_incremental_checkpoint"] is False


def test_sync_requires_execute_and_rejects_oversized_page(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [])
    with pytest.raises(PermissionError):
        hub.sync_page("owner-a", connector, scopes=frozenset({"integration:read"}))
    with pytest.raises(ValueError, match="page_size"):
        hub.sync_page("owner-a", connector, page_size=201, scopes=EXEC)


def test_google_remote_revoke_confirms_then_deletes_tokens(tmp_path):
    hub, connector, _, token_transport = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [])
    token_transport.data = {"status": "ok"}
    result = hub.oauth_vault.revoke("owner-a", connector)
    assert result["provider_revocation"] == "revoked"
    assert result["local_tokens_deleted"] is True
    assert token_transport.calls[-1]["hostname"] == "oauth2.googleapis.com"
    assert token_transport.calls[-1]["path"] == "/revoke"
    assert token_transport.calls[-1]["fields"]["token"] == "mock-refresh-token-123456"
    assert hub.oauth_vault.status("owner-a", connector)["connected"] is False


def test_slack_remote_revoke_uses_auth_revoke_and_checks_application_success(tmp_path):
    hub, connector, _, token_transport = _make_hub(tmp_path, "slack-user-profile-readonly", "slack-user-profile-readonly", [])
    token_transport.data = {"ok": True, "revoked": True}
    result = hub.oauth_vault.revoke("owner-a", connector)
    assert result["provider_revoked"] is True
    call = token_transport.calls[-1]
    assert call["hostname"] == "slack.com" and call["path"] == "/auth.revoke"
    assert call["headers"]["Authorization"] == "Bearer xoxp-" + "mock-user-token-123456"


def test_google_remote_revoke_failure_keeps_encrypted_token_for_retry(tmp_path):
    hub, connector, _, token_transport = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [])
    class FailingTransport:
        def __call__(self, *args):
            return {"status_code": 503, "ok": False, "data": {"error": "temporarily_unavailable"}}
    hub.oauth_vault.transport = FailingTransport()
    result = hub.oauth_vault.revoke("owner-a", connector)
    assert result["provider_revocation"] == "failed"
    assert result["local_tokens_deleted"] is False
    assert hub.oauth_vault.status("owner-a", connector)["connected"] is True


def test_microsoft_revoke_is_explicitly_local_and_manual_provider_consent_removal(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "microsoft-graph-calendar-readonly", "microsoft-graph-calendar-readonly", [])
    result = hub.oauth_vault.revoke("owner-a", connector)
    assert result["provider_revocation"] == "manual_action_required"
    assert result["provider_revoked"] is False
    assert result["local_tokens_deleted"] is True
    assert hub.oauth_vault.status("owner-a", connector)["connected"] is False


def test_disconnect_clears_encrypted_sync_checkpoint(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [
        {"items": [], "nextSyncToken": "sync-checkpoint"},
    ])
    hub.sync_page("owner-a", connector, scopes=EXEC)
    assert hub.sync_status("owner-a", connector)["checkpoint_present"] is True
    hub.oauth_vault.disconnect("owner-a", connector)
    assert hub.sync_status("owner-a", connector)["checkpoint_present"] is False


def test_sync_lease_rejects_parallel_checkpoint_advance(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [])
    with hub._sync_lease("owner-a", connector):
        with pytest.raises(Exception, match="already running"):
            with hub._sync_lease("owner-a", connector):
                pass
    # The lease is released on both normal and exceptional paths.
    with hub._sync_lease("owner-a", connector):
        pass


def test_sync_state_is_owner_and_connector_scoped(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [
        {"items": [], "nextSyncToken": "owner-a-only-token"},
    ])
    hub.sync_page("owner-a", connector, scopes=EXEC)
    with sqlite3.connect(hub.database) as conn:
        rows = conn.execute("SELECT owner,connector_id,state_cipher FROM integration_sync_state").fetchall()
    assert len(rows) == 1 and rows[0][0] == "owner-a" and rows[0][1] == connector
    assert b"owner-a-only-token" not in rows[0][2]


def test_reconfigure_disconnect_and_revoke_do_not_clear_an_active_sync_lease(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-calendar-readonly", "google-calendar-readonly", [])
    vault = hub.oauth_vault
    preset = {item["provider_key"]: item for item in vault.provider_presets()}["google-calendar-readonly"]
    with hub._sync_lease("owner-a", connector):
        with pytest.raises(OAuthVaultError, match="synchronization is in progress"):
            vault.disconnect("owner-a", connector)
        with pytest.raises(OAuthVaultError, match="synchronization is in progress"):
            vault.revoke("owner-a", connector)
        from nodo_edge.integration_hub import IntegrationHubError
        with pytest.raises(IntegrationHubError, match="synchronization is in progress"):
            hub.set_enabled("owner-a", connector, False)
        with pytest.raises(OAuthVaultError, match="synchronization is in progress"):
            vault.configure("owner-a", connector,
                authorize_url=preset["authorize_url"], authorize_host=preset["authorize_host"],
                token_url=preset["token_url"], token_host=preset["token_host"],
                client_id="nodo-provider-client-123", client_secret="nodo-client-secret-123456",
                client_auth_method=preset["client_auth_method"], response_mode=preset["response_mode"],
                redirect_uri=f"https://app.example.com/api/integrations/{connector}/oauth/callback",
                scopes=list(preset["scopes"]), provider_key="google-calendar-readonly")
    assert vault.status("owner-a", connector)["connected"] is True
    # Lease is still removed by its owner after the protected operation exits.
    with hub._sync_lease("owner-a", connector):
        pass


def test_drive_expired_change_page_token_requests_full_sync(tmp_path):
    hub, connector, _, _ = _make_hub(tmp_path, "google-drive-metadata-readonly", "google-drive-metadata-readonly", [
        {"startPageToken": "drive-start-token"},
        {"files": []},
        (410, {"error": {"message": "expired page token must not be echoed"}}),
    ])
    hub.sync_page("owner-a", connector, scopes=EXEC)
    baseline = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert baseline["sync_completed"] is True
    expired = hub.sync_page("owner-a", connector, scopes=EXEC)
    assert expired["status"] == "full_sync_required"
    assert expired["checkpoint_reset"] is True
    assert hub.sync_status("owner-a", connector)["checkpoint_present"] is False
    assert "expired page token" not in json.dumps(expired)


def test_graph_continuation_rejects_malformed_port_without_raw_exception(tmp_path):
    from nodo_edge.integration_hub import IntegrationHubError
    with pytest.raises(IntegrationHubError, match="invalid port"):
        IntegrationHubService._graph_continuation(
            "https://graph.microsoft.com:bad/v1.0/me/calendarView/delta?$skiptoken=x")
