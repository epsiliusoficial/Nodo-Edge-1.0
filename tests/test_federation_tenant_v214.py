from __future__ import annotations

import base64
import sqlite3
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nodo_edge.federation import AgentFederation, FederationError


def _keypair():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private, base64.b64encode(public).decode("ascii")


def _v2(private, *, owner: str, agent_id: str, message_id: str):
    now = int(time.time())
    envelope = {
        "schema": "nodo.agent-federation.v2",
        "recipient_owner": owner,
        "agent_id": agent_id,
        "message_id": message_id,
        "message_type": "workflow.proposal",
        "issued_at": now,
        "expires_at": now + 120,
        "payload": {"title": "Review only", "steps": []},
    }
    envelope["signature"] = base64.b64encode(private.sign(AgentFederation.signing_payload(envelope))).decode("ascii")
    return envelope


def test_v2_envelopes_are_signed_for_a_specific_workspace_and_not_cross_deliverable(tmp_path):
    service = AgentFederation(tmp_path / "federation.db")
    private, public = _keypair()
    service.register_agent("agent_workspace_a", public, "Workspace A peer", ["workflow.proposal"], owner_id="workspace-a")

    envelope = _v2(private, owner="workspace-a", agent_id="agent_workspace_a", message_id="msg-workspace-a-001")
    accepted = service.accept_envelope(envelope)
    assert accepted["recipient_owner"] == "workspace-a"
    assert accepted["signature_verified"] is True
    assert accepted["auto_execution"] is False
    assert len(service.list_inbox(owner_id="workspace-a")) == 1
    assert service.list_inbox(owner_id="workspace-b") == []

    wrong_recipient = _v2(private, owner="workspace-b", agent_id="agent_workspace_a", message_id="msg-workspace-b-001")
    with pytest.raises(FederationError, match="unknown or revoked"):
        service.accept_envelope(wrong_recipient)

    assert service.mark_reviewed("msg-workspace-a-001", "accepted_for_review", owner_id="workspace-b") is False
    assert service.mark_reviewed("msg-workspace-a-001", "accepted_for_review", owner_id="workspace-a") is True
    assert service.revoke_agent("agent_workspace_a", owner_id="workspace-b") is False
    assert service.revoke_agent("agent_workspace_a", owner_id="workspace-a") is True


def test_v2_recipient_is_part_of_the_signature(tmp_path):
    service = AgentFederation(tmp_path / "federation.db")
    private, public = _keypair()
    service.register_agent("agent_signed_owner", public, "Signed peer", ["workflow.proposal"], owner_id="workspace-a")
    envelope = _v2(private, owner="workspace-a", agent_id="agent_signed_owner", message_id="msg-signed-owner-001")
    tampered = dict(envelope)
    tampered["recipient_owner"] = "workspace-b"
    assert AgentFederation.signing_payload(tampered) != AgentFederation.signing_payload(envelope)
    with pytest.raises(FederationError, match="unknown or revoked"):
        service.accept_envelope(tampered)


def test_workspace_agent_registration_does_not_allow_global_identity_takeover(tmp_path):
    service = AgentFederation(tmp_path / "federation.db")
    _, public = _keypair()
    service.register_agent("agent_globally_unique", public, "Workspace A", owner_id="workspace-a")
    with pytest.raises(FederationError, match="another workspace"):
        service.register_agent("agent_globally_unique", public, "Workspace B", owner_id="workspace-b")
    assert [item["agent_id"] for item in service.list_agents(owner_id="workspace-a")] == ["agent_globally_unique"]
    assert service.list_agents(owner_id="workspace-b") == []


def test_existing_v1_rows_migrate_into_local_admin_namespace(tmp_path):
    db = tmp_path / "legacy-federation.db"
    with sqlite3.connect(db) as conn:
        conn.executescript("""
            CREATE TABLE federated_agents (
                agent_id TEXT PRIMARY KEY, public_key_b64 TEXT NOT NULL, key_id TEXT NOT NULL,
                label TEXT NOT NULL, allowed_types_json TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, revoked_at TEXT
            );
            CREATE TABLE federation_inbox (
                message_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, message_type TEXT NOT NULL,
                issued_at INTEGER NOT NULL, received_at TEXT NOT NULL, payload_json TEXT NOT NULL,
                signature_verified INTEGER NOT NULL, review_status TEXT NOT NULL DEFAULT 'unreviewed'
            );
            CREATE TABLE federation_replay (message_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
        """)
    private, public = _keypair()
    raw = base64.b64decode(public)
    import hashlib, json
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO federated_agents VALUES(?,?,?,?,?,?,?,NULL)",
                     ("agent_legacy_peer", public, hashlib.sha256(raw).hexdigest(), "Legacy", json.dumps(["agent.hello"]), "trusted", "2026-01-01T00:00:00Z"))
        conn.execute("INSERT INTO federation_inbox VALUES(?,?,?,?,?,?,1,'unreviewed')",
                     ("legacy-message-001", "agent_legacy_peer", "agent.hello", int(time.time()), "2026-01-01T00:00:00Z", '{"hello":"old"}'))
    service = AgentFederation(db)
    assert service.get_agent("agent_legacy_peer") is not None
    assert service.get_agent("agent_legacy_peer", owner_id="workspace-a") is None
    assert service.list_inbox(owner_id="local-admin")[0]["message_id"] == "legacy-message-001"
    assert service.list_inbox(owner_id="workspace-a") == []


def test_federation_api_partitions_agents_and_inbox_by_workspace(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from nodo_edge import api
    from nodo_edge.security import Principal

    service = AgentFederation(tmp_path / "api-federation.db")
    monkeypatch.setattr(api, "federation", service)
    owner_a = Principal("community:a", frozenset({"federation:read", "federation:manage"}),
                        credential_id="community:a", account_id="a", auth_type="community_cookie", owner_id="workspace-a")
    owner_b = Principal("community:b", frozenset({"federation:read", "federation:manage"}),
                        credential_id="community:b", account_id="b", auth_type="community_cookie", owner_id="workspace-b")
    dependency = api.require_principal
    api.app.dependency_overrides[dependency] = lambda: owner_a
    client = TestClient(api.app)
    private, public = _keypair()
    try:
        registered = client.post("/api/federation/agents", json={
            "agent_id": "agent_api_workspace_a", "public_key_b64": public,
            "label": "Workspace A peer", "allowed_types": ["workflow.proposal"],
        })
        assert registered.status_code == 200, registered.text
        assert client.get("/api/federation/agents").json()["recipient_owner"] == "workspace-a"

        envelope = _v2(private, owner="workspace-a", agent_id="agent_api_workspace_a", message_id="msg-api-workspace-a-001")
        received = client.post("/api/federation/inbox", json=envelope)
        assert received.status_code == 200, received.text

        api.app.dependency_overrides[dependency] = lambda: owner_b
        assert client.get("/api/federation/agents").json()["agents"] == []
        assert client.get("/api/federation/inbox").json()["messages"] == []
        review = client.post("/api/federation/inbox/msg-api-workspace-a-001/review", json={"decision": "rejected"})
        assert review.status_code == 404
    finally:
        api.app.dependency_overrides.pop(dependency, None)


def test_local_identity_is_encrypted_and_signs_cross_installation_envelope(tmp_path):
    sender = AgentFederation(tmp_path / "sender.db", tmp_path / "sender-identity.key")
    receiver = AgentFederation(tmp_path / "receiver.db", tmp_path / "receiver-identity.key")
    identity = sender.create_local_identity(
        "sender-workspace", "Sender node", ["workflow.proposal", "agent.hello"]
    )
    assert identity["created_now"] is True
    assert identity["private_key_returned"] is False
    assert identity["private_key_encrypted_at_rest"] is True
    assert sender.create_local_identity("sender-workspace")["agent_id"] == identity["agent_id"]

    with sender._connect() as conn:
        row = conn.execute("SELECT private_ciphertext FROM federation_local_identities WHERE owner_id=?",
                           ("sender-workspace",)).fetchone()
    assert row is not None
    assert len(row["private_ciphertext"]) > 40
    assert identity["public_key_b64"].encode() not in bytes(row["private_ciphertext"])

    # The destination has to explicitly enroll this public identity in its own workspace.
    receiver.register_agent(
        identity["agent_id"], identity["public_key_b64"], identity["label"],
        identity["allowed_types"], owner_id="recipient-workspace",
    )
    envelope = sender.sign_envelope(
        "sender-workspace", "recipient-workspace", "workflow.proposal",
        {"proposal_id": "prop_123456", "title": "Review this workflow", "steps": [{"tool": "nodo_ai_math_verify"}]},
    )
    accepted = receiver.accept_envelope(envelope)
    assert accepted["accepted"] is True
    assert accepted["recipient_owner"] == "recipient-workspace"
    assert receiver.list_inbox(owner_id="recipient-workspace")[0]["agent_id"] == identity["agent_id"]
    with pytest.raises(FederationError, match="replay"):
        receiver.accept_envelope(envelope)


def test_local_federation_identity_refuses_secrets_and_unsupported_message_types(tmp_path):
    service = AgentFederation(tmp_path / "federation.db")
    service.create_local_identity("workspace-a", "Local agent", ["workflow.proposal"])
    with pytest.raises(FederationError, match="not allowed"):
        service.sign_envelope("workspace-a", "workspace-b", "context.proposal", {"title": "x"})
    with pytest.raises(FederationError, match="credential-like"):
        service.sign_envelope("workspace-a", "workspace-b", "workflow.proposal", {"api_key": "sk-example"})


def test_federation_identity_and_envelope_api_are_workspace_scoped(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from nodo_edge import api
    from nodo_edge.security import Principal

    service = AgentFederation(tmp_path / "api-federation.db", tmp_path / "api-federation.key")
    monkeypatch.setattr(api, "federation", service)
    owner_a = Principal("community:a", frozenset({"federation:read", "federation:manage"}),
                        credential_id="community:a", owner_id="workspace-a")
    owner_b = Principal("community:b", frozenset({"federation:read", "federation:manage"}),
                        credential_id="community:b", owner_id="workspace-b")
    dependency = api.require_principal
    api.app.dependency_overrides[dependency] = lambda: owner_a
    client = TestClient(api.app)
    try:
        created = client.post("/api/federation/identity", json={"label": "API agent", "allowed_types": ["workflow.proposal"]})
        assert created.status_code == 200, created.text
        identity = created.json()["identity"]
        assert identity["private_key_returned"] is False
        assert client.get("/api/federation/identity").json()["identity"]["agent_id"] == identity["agent_id"]
        outgoing = client.post("/api/federation/envelopes", json={
            "recipient_owner": "workspace-b", "message_type": "workflow.proposal",
            "payload": {"title": "Request review", "steps": []},
        })
        assert outgoing.status_code == 200, outgoing.text
        assert outgoing.json()["transport_performed"] is False
        assert outgoing.json()["auto_execution"] is False
        api.app.dependency_overrides[dependency] = lambda: owner_b
        assert client.get("/api/federation/identity").json()["identity"] is None
        assert client.get("/api/federation/agents").json()["agents"] == []
    finally:
        api.app.dependency_overrides.pop(dependency, None)
