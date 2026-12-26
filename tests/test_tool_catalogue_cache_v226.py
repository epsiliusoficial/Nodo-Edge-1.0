"""The catalogue is described once and shared, so no caller may be able to spoil it for the next one."""
import json
import time

from fastapi.testclient import TestClient

from nodo_edge import api
from nodo_edge.tool_metadata import enrich_tool_definitions
from nodo_edge.tools import TOOL_DEFINITIONS


def test_shared_catalogue_equals_a_fresh_one_after_being_used():
    service = api.tool_service
    before = {item["name"]: item for item in service.definitions()}
    service.definitions()[0]["name"] = "spoiled"
    with TestClient(api.app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1") as client:
        headers = {"Authorization": f"Bearer {api.API_TOKEN}"}
        for path in ("/api/tools", "/api/tools?q=audit", "/api/tools/health", "/api/tools/status", "/api/capabilities"):
            client.get(path, headers=headers)
    fresh = {item["name"]: item for item in enrich_tool_definitions(TOOL_DEFINITIONS, service.policy.TOOL_SCOPES)}
    after = {item["name"]: item for item in service.definitions()}
    assert after.keys() == before.keys()
    assert all(json.dumps(after[name], sort_keys=True) == json.dumps(fresh[name], sort_keys=True) for name in after)


def test_listing_the_catalogue_is_quick_once_described():
    api.tool_service.definitions()
    started = time.perf_counter()
    for _ in range(20):
        api.tool_service.definitions()
    assert (time.perf_counter() - started) / 20 < 0.05  # rebuilding it took about 0.5 s
