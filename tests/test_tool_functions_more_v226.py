"""Functional checks of tools that only had their contract verified. See test_tool_functions_v226.py."""
import json
import uuid

from test_tool_functions_v226 import ANA, BRUNO, SPEC, TOOLS, refused

from nodo_edge import api

NEW = uuid.uuid4().hex[:8]


def call(tool, who=ANA, /, **arguments):
    """The full answer: large ones are shortened by default to save tokens."""
    response = TOOLS.call(tool, arguments, who, apply_ahorro=False)
    assert response["ok"] is True, response
    return response["result"]


def test_connections_that_are_not_configured_say_so():
    assert call("list_mqtt_devices")["connector"]["status"] == "not_configured"
    assert call("list_modbus_devices")["devices"] == []
    assert {"nodo-mqtt", "nodo-simulator"} <= {item["id"] for item in call("list_connectors")}
    assert call("dev_android_remote_status")["configured"] is False
    assert call("dev_android_environment")["build_ready"] in (True, False)
    status = call("dev_device_agent_status")
    assert status["reachable"] is False and status["token_exposed"] is False


def test_diagnostics_report_real_state_without_running_programs():
    checks = {item["id"]: item for item in call("get_runtime_diagnostics")["checks"]}
    assert checks["sqlite"]["integrity"] == "ok" and checks["storage"]["free_bytes"] > 0
    assert call("nodo_environment_capability_probe")["execution_boundary"]["executable_commands_run"] == 0


def find(value, field):
    if isinstance(value, dict):
        if field in value and "entry_key" in value:
            yield value
        for item in value.values():
            yield from find(item, field)
    elif isinstance(value, list):
        for item in value:
            yield from find(item, field)


