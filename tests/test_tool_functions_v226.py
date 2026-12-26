"""Functional and per-owner checks for the tools that no other test executed.

Every call goes through ``ToolService.call``, the same path used by REST and MCP.
"""
import json
import struct
import urllib.request
import wave

import pytest

from nodo_edge import api
from nodo_edge.professional_ops import DOMAINS
from nodo_edge.security import Principal

TOOLS = api.tool_service
SCOPES = frozenset().union(*TOOLS.policy.TOOL_SCOPES.values())
ANA, BRUNO, CARLA = (Principal(f"cert-{n}", SCOPES, "cred_" + d * 16) for n, d in (("ana", "a"), ("bruno", "b"), ("carla", "c")))
SPEC = {"openapi": "3.0.3", "info": {"title": "Items", "version": "1"}, "servers": [{"url": "https://example.com"}],
        "paths": {"/items": {"get": {"operationId": "listItems", "responses": {"200": {"description": "ok"}}}}}}


def call(tool, who=ANA, /, **arguments):
    response = TOOLS.call(tool, arguments, who)
    assert response["ok"] is True, response
    return response["result"]


def refused(tool, who, /, **arguments):
    with pytest.raises((ValueError, PermissionError, LookupError)):
        TOOLS.call(tool, arguments, who)


def test_devices_twins_and_replay():
    api.simulator.tick()
    device = call("list_devices")[0]["id"]
    assert call("get_device_health", device_id=device)["device_id"] == device
    assert call("get_device_twin", device_id=device)
    assert call("detect_anomaly", device_id=device)
    assert all(s["simulated_only"] for s in call("list_simulation_scenarios"))
    for value in (20.0, 21.0, 22.0):
        api.store.add_mqtt_reading("cert-sensor", "nodo/cert-sensor/telemetry", {"temp": value}, "2026-01-01T00:00:00Z")
    assert call("replay_mqtt_history", device_id="cert-sensor", metric_key="temp", sample_count=3)
    refused("get_device_twin", ANA, device_id="no-existe")
    refused("replay_mqtt_history", ANA, device_id="cert-vacio", metric_key="temp", sample_count=3)


def test_agent_trust_only_counts_observed_work():
    card = call("nodo_trust_agent")
    assert card["confidence"] == "insufficient_evidence" and ANA.name not in json.dumps(card)
    assert call("nodo_trust_agent_leaderboard")["ranking"] == "observed_execution_only"
