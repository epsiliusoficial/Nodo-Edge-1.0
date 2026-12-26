from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nodo_edge.remote_mcp_client import (
    RemoteMCPClientError, RemoteMCPClientService, _validate_mcp_arguments, _validate_safe_pattern, _validate_schema_definition,
)


class MCPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls: list[dict] = []
    expected_api_key: str | None = None
    paginate = False
    bad_response_id = False
    input_schema = {"type": "object", "properties": {"text": {"type": "string"}},
                    "required": ["text"], "additionalProperties": False}

    def log_message(self, *_args):
        return

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(size))
        type(self).calls.append(payload)
        if type(self).expected_api_key:
            assert self.headers.get("X-API-Key") == type(self).expected_api_key
        assert self.headers.get("MCP-Protocol-Version") in (None, "2025-11-25")
        method = payload.get("method")
        if method == "notifications/initialized":
            body = b""
            self.send_response(202)
            self.send_header("Mcp-Session-Id", "session-test-123")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "nodo-test-mcp", "version": "1.0.0"}}
        elif method == "tools/list":
            assert self.headers.get("Mcp-Session-Id") == "session-test-123"
            cursor = payload.get("params", {}).get("cursor")
            if type(self).paginate and not cursor:
                result = {"tools": [{"name": "echo", "description": "Devuelve texto recibido",
                                     "inputSchema": type(self).input_schema}], "nextCursor": "page-2"}
            elif type(self).paginate and cursor == "page-2":
                result = {"tools": [{"name": "health", "description": "Estado del servidor",
                                     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}]}
            else:
                result = {"tools": [{"name": "echo", "description": "Devuelve texto recibido",
                                     "inputSchema": type(self).input_schema}]}
        elif method == "tools/call":
            assert self.headers.get("Mcp-Session-Id") == "session-test-123"
            result = {"content": [{"type": "text", "text": payload["params"]["arguments"]["text"]}], "isError": False}
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        response_id = payload.get("id") + 999 if type(self).bad_response_id else payload.get("id")
        body = json.dumps({"jsonrpc": "2.0", "id": response_id, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", "session-test-123")
        self.send_header("MCP-Protocol-Version", "2025-11-25")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def mcp_server():
    MCPHandler.calls = []
    MCPHandler.expected_api_key = None
    MCPHandler.paginate = False
    MCPHandler.bad_response_id = False
    MCPHandler.input_schema = {"type": "object", "properties": {"text": {"type": "string"}},
                               "required": ["text"], "additionalProperties": False}
    server = ThreadingHTTPServer(("127.0.0.1", 0), MCPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/mcp"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_real_streamable_http_handshake_discovery_and_confirmed_call(tmp_path, mcp_server):
    service = RemoteMCPClientService(tmp_path / "mcp.db")
    server = service.register("owner-a", slug="local-mcp", name="Servidor de prueba", endpoint_url=mcp_server)

    with pytest.raises(RemoteMCPClientError, match="confirmación explícita"):
        service.call_tool("owner-a", server["server_id"], "echo", {"text": "hola"}, confirm_execution=False)

    connected = service.test_connection("owner-a", server["server_id"])
    assert connected["real_connection"] is True
    assert connected["server"]["name"] == "nodo-test-mcp"
    assert connected["tool_count"] == 1
    assert [call["method"] for call in MCPHandler.calls[:3]] == ["initialize", "notifications/initialized", "tools/list"]

    called = service.call_tool("owner-a", server["server_id"], "echo", {"text": "hola mundo"}, confirm_execution=True)
    assert called["real_remote_execution"] is True
    assert called["result"]["content"][0]["text"] == "hola mundo"
    assert called["input_validation"]["valid"] is True
    assert called["input_validation"]["mode"] == "bounded-json-schema"
    assert len(called["input_validation"]["schema_sha256"]) == 64
    assert MCPHandler.calls[-1]["method"] == "tools/call"


def test_mcp_owner_isolation_and_no_plaintext_secret_storage(tmp_path, mcp_server, monkeypatch):
    secret_name = "NODO_INTEGRATION_SECRET_TEST_MCP"
    monkeypatch.setenv(secret_name, "never-persist-this-secret")
    MCPHandler.expected_api_key = "never-persist-this-secret"
    service = RemoteMCPClientService(tmp_path / "mcp.db")
    server = service.register("owner-a", slug="secured-mcp", name="Servidor protegido", endpoint_url=mcp_server,
                              auth_mode="api_key", auth_env_key=secret_name, auth_header="X-API-Key")
    with pytest.raises(RemoteMCPClientError, match="No se encontró"):
        service.get("owner-b", server["server_id"])
    service.test_connection("owner-a", server["server_id"])

    raw_db = (tmp_path / "mcp.db").read_bytes()
    assert b"never-persist-this-secret" not in raw_db
    assert secret_name.encode() in raw_db
    assert "never-persist-this-secret" not in json.dumps(service.get("owner-a", server["server_id"]))


def test_remote_http_and_ip_literal_are_rejected(tmp_path):
    service = RemoteMCPClientService(tmp_path / "mcp.db")
    with pytest.raises(RemoteMCPClientError, match="HTTP sin TLS"):
        service.register("owner", slug="bad-http", name="No", endpoint_url="http://example.com/mcp")
    with pytest.raises(RemoteMCPClientError, match="IP literal"):
        service.register("owner", slug="bad-ip", name="No", endpoint_url="https://8.8.8.8/mcp")
    with pytest.raises(RemoteMCPClientError, match="localhost/127.0.0.1/::1"):
        service.register("owner", slug="bad-private", name="No", endpoint_url="http://192.168.1.10:3000/mcp")


def test_missing_secret_is_clear_and_never_saved(tmp_path, monkeypatch, mcp_server):
    secret_name = "NODO_INTEGRATION_SECRET_MISSING_MCP"
    monkeypatch.delenv(secret_name, raising=False)
    service = RemoteMCPClientService(tmp_path / "mcp.db")
    server = service.register("owner", slug="missing-secret", name="MCP con secreto", endpoint_url=mcp_server,
                              auth_mode="bearer", auth_env_key=secret_name)
    with pytest.raises(RemoteMCPClientError, match=secret_name):
        service.test_connection("owner", server["server_id"])


def test_mcp_arguments_must_match_discovered_schema_before_remote_call(tmp_path, mcp_server):
    service = RemoteMCPClientService(tmp_path / "mcp-validation.db")
    server = service.register("owner", slug="schema", name="Schema test", endpoint_url=mcp_server)
    service.test_connection("owner", server["server_id"])
    calls_before = len(MCPHandler.calls)

    invalid_arguments = [
        {},
        {"text": 7},
        {"text": "hola", "extra": True},
    ]
    for arguments in invalid_arguments:
        with pytest.raises(RemoteMCPClientError, match="Argumentos MCP inválidos"):
            service.call_tool("owner", server["server_id"], "echo", arguments, confirm_execution=True)

    assert len(MCPHandler.calls) == calls_before
    result = service.call_tool("owner", server["server_id"], "echo", {"text": "válido"}, confirm_execution=True)
    assert result["real_remote_execution"] is True


def test_mcp_tools_list_cursor_pagination_is_fully_discovered(tmp_path, mcp_server):
    MCPHandler.paginate = True
    service = RemoteMCPClientService(tmp_path / "mcp-pages.db")
    server = service.register("owner", slug="pages", name="Paginado", endpoint_url=mcp_server)
    result = service.test_connection("owner", server["server_id"])
    assert result["tool_count"] == 2
    list_calls = [item for item in MCPHandler.calls if item.get("method") == "tools/list"]
    assert len(list_calls) == 2
    assert list_calls[0]["params"] == {}
    assert list_calls[1]["params"] == {"cursor": "page-2"}
    assert {item["name"] for item in result["tools"]} == {"echo", "health"}


def test_mcp_schema_with_unresolved_reference_is_rejected(tmp_path, mcp_server):
    MCPHandler.input_schema = {"type": "object", "$ref": "https://example.invalid/schema.json"}
    service = RemoteMCPClientService(tmp_path / "mcp-ref.db")
    server = service.register("owner", slug="ref", name="Ref rechazada", endpoint_url=mcp_server)
    with pytest.raises(RemoteMCPClientError, match="restricciones todavía no compatibles"):
        service.test_connection("owner", server["server_id"])


def test_json_rpc_response_id_must_match_request(tmp_path, mcp_server):
    MCPHandler.bad_response_id = True
    service = RemoteMCPClientService(tmp_path / "mcp-id.db")
    server = service.register("owner", slug="bad-id", name="ID inválido", endpoint_url=mcp_server)
    with pytest.raises(RemoteMCPClientError, match="identificador de solicitud"):
        service.test_connection("owner", server["server_id"])


def test_regex_subset_accepts_id_contracts_and_rejects_ambiguous_repetition():
    _validate_safe_pattern(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$", "package")
    _validate_safe_pattern(r"^[a-z]{2}(-[A-Z]{2})?$", "language")
    with pytest.raises(RemoteMCPClientError, match="repetición|repite un grupo"):
        _validate_safe_pattern(r"^(?:[a-z]+)+$", "unsafe")


def test_schema_required_properties_can_be_validated_through_additional_properties():
    schema = {"type": "object", "properties": {}, "required": ["runtime_key"],
              "additionalProperties": {"type": "string", "minLength": 1}}
    _validate_schema_definition(schema, root=True)
    assert _validate_mcp_arguments(schema, {"runtime_key": "value"}) == []
    assert _validate_mcp_arguments(schema, {"runtime_key": 12})
