from __future__ import annotations

import unittest
from unittest.mock import Mock

from nodo_edge.remote_mcp import LEGACY_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION, handle_http_message
from nodo_edge.remote_gateway import _loopback_url
from nodo_edge.security import Principal


class RemoteMcpHandlerTests(unittest.TestCase):
    def setUp(self):
        self.principal = Principal("agent:claude", frozenset({"tools:discover", "devices:read"}), "cred_test")
        self.tools = Mock()
        self.tools.definitions.return_value = [
            {"name": "list_devices", "description": "List", "inputSchema": {"type": "object", "properties": {}}},
        ]
        self.tools.call.return_value = {"devices": [{"id": "sensor-1"}]}

    def test_initialize_negotiates_legacy_protocol_used_by_claude(self):
        result = handle_http_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}}, self.principal, self.tools)
        self.assertEqual(MCP_PROTOCOL_VERSION, result["result"]["protocolVersion"])
        self.assertEqual("nodo-edge-remote-mcp", result["result"]["serverInfo"]["name"])
        self.assertIn("does not actuate", result["result"]["instructions"])

    def test_tools_list_is_scoped_to_delegated_principal(self):
        result = handle_http_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, self.principal, self.tools)
        self.assertEqual(["list_devices"], [item["name"] for item in result["result"]["tools"]])
        self.tools.definitions.assert_called_with(self.principal.scopes, self.principal.name, self.principal.credential_id)

    def test_tools_list_can_include_commands_owned_by_this_credential(self):
        dynamic = {"name": "superate_math_check_1234abcd", "description": "Owned command", "inputSchema": {"type": "object", "properties": {}}}
        self.tools.definitions.return_value = [dynamic]
        result = handle_http_message({"jsonrpc": "2.0", "id": 22, "method": "tools/list"}, self.principal, self.tools)
        self.assertEqual("superate_math_check_1234abcd", result["result"]["tools"][0]["name"])
        self.tools.definitions.assert_called_with(self.principal.scopes, self.principal.name, self.principal.credential_id)

    def test_tools_call_uses_delegated_principal(self):
        request = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_devices", "arguments": {}}}
        result = handle_http_message(request, self.principal, self.tools)
        self.assertFalse(result["result"]["isError"])
        self.assertEqual({"devices": [{"id": "sensor-1"}]}, result["result"]["structuredContent"]["result"])
        self.tools.call.assert_called_once_with("list_devices", {}, self.principal)

    def test_screenshot_tool_result_is_exposed_as_mcp_image_content(self):
        self.tools.call.return_value = {"tool": "dev_preview_capture", "ok": True, "result": {"screenshot_base64": "iVBORw0KGgoKdGVzdC1pbWFnZQ==", "screenshot_mime_type": "image/png", "capture_mode": "iterative"}}
        request = {"jsonrpc": "2.0", "id": 33, "method": "tools/call", "params": {"name": "dev_preview_capture", "arguments": {"project_id": "demo"}}}
        # tools/list is the authorization source; the mock advertises this tool for the delegated principal.
        self.tools.definitions.return_value = [{"name": "dev_preview_capture", "description": "Capture", "inputSchema": {"type": "object"}}]
        result = handle_http_message(request, self.principal, self.tools)
        blocks = result["result"]["content"]
        self.assertEqual("image", blocks[1]["type"])
        self.assertEqual("image/png", blocks[1]["mimeType"])
        self.assertNotIn("screenshot_base64", result["result"]["structuredContent"]["result"])

    def test_call_rejects_tool_outside_scoped_catalogue(self):
        request = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "delete_everything", "arguments": {}}}
        result = handle_http_message(request, self.principal, self.tools)
        self.assertEqual(-32003, result["error"]["code"])
        self.tools.call.assert_not_called()

    def test_notifications_return_no_response(self):
        result = handle_http_message({"jsonrpc": "2.0", "method": "notifications/initialized"}, self.principal, self.tools)
        self.assertIsNone(result)

    def test_unknown_protocol_header_rejected(self):
        result = handle_http_message({"jsonrpc": "2.0", "id": 5, "method": "ping"}, self.principal, self.tools, "2099-01-01")
        self.assertEqual(-32022, result["error"]["code"])

    def test_gateway_proxies_only_mcp_and_forwards_only_required_headers(self):
        import json
        from fastapi.testclient import TestClient
        from nodo_edge import remote_gateway

        class FakeResponse:
            status = 200
            headers = {"content-type": "application/json", "mcp-protocol-version": "2025-11-25"}
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _limit=-1): return self.body

        captured = {"calls": []}
        def fake_urlopen(request, timeout=0):
            body = json.loads(request.data.decode("utf-8"))
            captured["calls"].append({
                "url": request.full_url,
                "headers": dict(request.header_items()),
                "timeout": timeout,
                "body": body,
            })
            if body.get("method") == "ping":
                return FakeResponse(json.dumps({"jsonrpc": "2.0", "id": "nodo-gateway-auth-probe", "result": {}}).encode())
            return FakeResponse(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}).encode())

        client = TestClient(remote_gateway.app)
        with unittest.mock.patch("nodo_edge.remote_gateway.open_fixed", side_effect=fake_urlopen):
            response = client.post("/mcp", headers={
                "Authorization": "Bearer nodo_agent_opaque-test-token",
                "MCP-Protocol-Version": "2025-11-25",
                "X-Forwarded-For": "198.51.100.5",
            }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(200, response.status_code, response.text)
        self.assertEqual("application/json", response.headers.get("content-type"))
        self.assertEqual("2025-11-25", response.headers.get("mcp-protocol-version"))
        self.assertEqual(2, len(captured["calls"]), "gateway performs a small auth ping before forwarding the user request")
        probe, forwarded = captured["calls"]
        self.assertEqual("http://127.0.0.1:8765/mcp", probe["url"])
        self.assertEqual("ping", probe["body"]["method"])
        self.assertEqual("tools/list", forwarded["body"]["method"])
        self.assertIn("Authorization", probe["headers"])
        self.assertIn("Authorization", forwarded["headers"])
        self.assertNotIn("X-forwarded-for", forwarded["headers"])
        self.assertEqual(5, probe["timeout"])
        self.assertEqual(25, forwarded["timeout"])
        self.assertEqual(404, client.get("/admin").status_code)
        self.assertEqual(404, client.get("/docs").status_code)

    def test_gateway_rejects_unauthenticated_request_before_reading_body(self):
        import asyncio
        from starlette.requests import Request
        from nodo_edge import remote_gateway

        reads = 0
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
            "query_string": b"", "headers": [(b"content-type", b"application/json")],
            "client": ("127.0.0.1", 12345), "server": ("test", 80),
        }

        async def receive():
            nonlocal reads
            reads += 1
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def invoke():
            return await remote_gateway.proxy_mcp(Request(scope, receive))

        response = asyncio.run(invoke())
        self.assertEqual(401, response.status_code)
        self.assertEqual(0, reads, "unauthenticated traffic must be rejected before body consumption")

    def test_gateway_rejects_invalid_bearer_before_reading_user_body(self):
        import asyncio
        import io
        import urllib.error
        from unittest.mock import patch
        from starlette.requests import Request
        from nodo_edge import remote_gateway

        reads = 0
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
            "query_string": b"", "headers": [
                (b"content-type", b"application/json"),
                (b"authorization", b"Bearer nodo_agent_definitely-invalid"),
            ],
            "client": ("127.0.0.1", 12345), "server": ("test", 80),
        }

        async def receive():
            nonlocal reads
            reads += 1
            return {"type": "http.request", "body": b'{"jsonrpc":"2.0"}', "more_body": False}

        async def invoke():
            return await remote_gateway.proxy_mcp(Request(scope, receive))

        error = urllib.error.HTTPError(remote_gateway.UPSTREAM, 401, "unauthorized", {}, io.BytesIO(b"{}"))
        with patch("nodo_edge.remote_gateway.open_fixed", side_effect=error):
            response = asyncio.run(invoke())
        self.assertEqual(401, response.status_code)
        self.assertEqual(0, reads, "a revoked/invalid delegated credential must be rejected before reading the user body")
        self.assertEqual(0, remote_gateway._gateway_concurrency.active)

    def test_gateway_times_out_slow_request_body_and_releases_concurrency(self):
        import asyncio
        from unittest.mock import patch
        from starlette.requests import Request
        from nodo_edge import remote_gateway

        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
            "query_string": b"", "headers": [
                (b"content-type", b"application/json"),
                (b"authorization", b"Bearer nodo_agent_slow-client"),
            ],
            "client": ("127.0.0.1", 12345), "server": ("test", 80),
        }

        async def receive():
            # A slowloris-style client keeps sending tiny chunks but never finishes.
            await asyncio.sleep(0.015)
            return {"type": "http.request", "body": b"x", "more_body": True}

        async def invoke():
            return await remote_gateway.proxy_mcp(Request(scope, receive))

        with patch.object(remote_gateway, "_verify_delegated_bearer", return_value="valid"), patch.object(remote_gateway, "BODY_READ_TIMEOUT_SECONDS", 0.03):
            response = asyncio.run(invoke())
        self.assertEqual(408, response.status_code)
        self.assertEqual(0, remote_gateway._gateway_concurrency.active)

    def test_gateway_rejects_declared_oversized_body_before_streaming(self):
        import asyncio
        from starlette.requests import Request
        from nodo_edge import remote_gateway

        reads = 0
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
            "query_string": b"", "headers": [
                (b"content-type", b"application/json"),
                (b"authorization", b"Bearer nodo_agent_test"),
                (b"content-length", str(remote_gateway.MAX_BODY_BYTES + 1).encode("ascii")),
            ],
            "client": ("127.0.0.1", 12345), "server": ("test", 80),
        }

        async def receive():
            nonlocal reads
            reads += 1
            return {"type": "http.request", "body": b"x", "more_body": False}

        async def invoke():
            return await remote_gateway.proxy_mcp(Request(scope, receive))

        response = asyncio.run(invoke())
        self.assertEqual(413, response.status_code)
        self.assertEqual(0, reads, "declared oversized bodies must be rejected before streaming")
        self.assertEqual(0, remote_gateway._gateway_concurrency.active)

    def test_gateway_configuration_bounds_are_strict(self):
        from unittest.mock import patch
        from nodo_edge.remote_gateway import _bounded_int_env

        with patch.dict("os.environ", {"NODO_TEST_GATEWAY_LIMIT": "not-an-int"}):
            with self.assertRaisesRegex(RuntimeError, "must be an integer"):
                _bounded_int_env("NODO_TEST_GATEWAY_LIMIT", 10, 1, 20)
        with patch.dict("os.environ", {"NODO_TEST_GATEWAY_LIMIT": "21"}):
            with self.assertRaisesRegex(RuntimeError, "between 1 and 20"):
                _bounded_int_env("NODO_TEST_GATEWAY_LIMIT", 10, 1, 20)

    def test_gateway_credential_rate_limiter_and_concurrency_gate_are_bounded(self):
        from nodo_edge.remote_gateway import _ConcurrencyGate, _CredentialRateLimiter

        limiter = _CredentialRateLimiter(rate_per_minute=60, burst=2)
        credential = "Bearer nodo_agent_test"
        other_credential = "Bearer nodo_agent_other"
        self.assertTrue(limiter.allow(credential, now=100.0))
        self.assertTrue(limiter.allow(credential, now=100.0))
        self.assertFalse(limiter.allow(credential, now=100.0))
        self.assertTrue(limiter.allow(credential, now=101.0))
        self.assertTrue(limiter.allow(other_credential, now=100.0))

        gate = _ConcurrencyGate(maximum=1)
        self.assertTrue(gate.try_acquire())
        self.assertFalse(gate.try_acquire())
        gate.release()
        self.assertTrue(gate.try_acquire())
        gate.release()
        gate.release()  # Defensive release never drives the active counter negative.
        self.assertEqual(0, gate.active)

    def test_gateway_rate_limit_is_shared_between_worker_instances_without_persisting_bearer(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from nodo_edge.remote_gateway import _CredentialRateLimiter

        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "gateway-rate.db"
            worker_a = _CredentialRateLimiter(60, 2, database=database, namespace="test-credential")
            worker_b = _CredentialRateLimiter(60, 2, database=database, namespace="test-credential")
            bearer = "Bearer nodo_agent_secret_do_not_store"
            self.assertTrue(worker_a.allow(bearer, now=1_800_000_000.0))
            self.assertTrue(worker_b.allow(bearer, now=1_800_000_000.0))
            self.assertFalse(worker_a.allow(bearer, now=1_800_000_000.0))
            with sqlite3.connect(database) as connection:
                bucket_keys = [row[0] for row in connection.execute("SELECT bucket_key FROM request_rate_limit_buckets")]
            self.assertTrue(bucket_keys)
            self.assertNotIn(bearer, " ".join(bucket_keys))
            self.assertTrue(any(len(key.rsplit(":", 1)[-1]) == 64 for key in bucket_keys))

    def test_gateway_credential_rate_limit_is_shared_across_os_processes(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "gateway-rate-process.db"
            script = (
                "from nodo_edge.remote_gateway import _CredentialRateLimiter; "
                "import sys; limiter=_CredentialRateLimiter(1,1,database=sys.argv[1],namespace='gateway-process'); "
                "print('1' if limiter.allow('Bearer nodo_agent_process_test', now=1800000000.0) else '0')"
            )
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", script, str(database)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                for _ in range(2)
            ]
            results = []
            for process in processes:
                stdout, stderr = process.communicate(timeout=15)
                self.assertEqual(0, process.returncode, stderr)
                results.append(stdout.strip())
            self.assertEqual(["0", "1"], sorted(results))

    def test_gateway_rejects_missing_bearer_and_non_json(self):
        from fastapi.testclient import TestClient
        from nodo_edge.remote_gateway import app
        client = TestClient(app)
        self.assertEqual(415, client.post("/mcp", content=b"{}", headers={"Content-Type": "text/plain"}).status_code)
        self.assertEqual(401, client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code)
        self.assertEqual(405, client.get("/mcp").status_code)

    def test_gateway_upstream_must_be_loopback_mcp(self):
        self.assertEqual("http://127.0.0.1:8765/mcp", _loopback_url("http://127.0.0.1:8765"))
        self.assertEqual("http://localhost:8765/mcp", _loopback_url("http://localhost:8765/mcp"))
        with self.assertRaises(RuntimeError):
            _loopback_url("http://203.0.113.20:8765/mcp")
        with self.assertRaises(RuntimeError):
            _loopback_url("http://127.0.0.1:8765/admin")
        with self.assertRaises(RuntimeError):
            _loopback_url("https://127.0.0.1:8765/mcp")


if __name__ == "__main__":
    unittest.main()


def test_remote_mcp_supports_modern_discovery_and_legacy_initialize():
    from nodo_edge.remote_mcp import SUPPORTED_PROTOCOL_VERSIONS
    assert MCP_PROTOCOL_VERSION == "2026-07-28"
    assert LEGACY_PROTOCOL_VERSION == "2025-11-25"
    assert {MCP_PROTOCOL_VERSION, LEGACY_PROTOCOL_VERSION}.issubset(SUPPORTED_PROTOCOL_VERSIONS)
    discovered = handle_http_message(
        {"jsonrpc": "2.0", "id": 80, "method": "server/discover"},
        Principal("agent", frozenset({"tools:discover"}), "cred_test"), Mock(),
        MCP_PROTOCOL_VERSION,
    )
    assert discovered["result"]["supportedVersions"] == [MCP_PROTOCOL_VERSION]
    modern_page = handle_http_message(
        {"jsonrpc": "2.0", "id": 81, "method": "tools/list"},
        Principal("agent", frozenset({"tools:discover"}), "cred_test"),
        type("ToolService", (), {"definitions": lambda *_: [{"name": "list_devices", "description": "List", "inputSchema": {"type": "object"}}]})(),
        MCP_PROTOCOL_VERSION,
    )
    assert modern_page["result"]["resultType"] == "complete"
    assert modern_page["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "nodo-edge-remote-mcp"
    legacy = handle_http_message(
        {"jsonrpc": "2.0", "id": 82, "method": "initialize", "params": {"protocolVersion": LEGACY_PROTOCOL_VERSION}},
        Principal("agent", frozenset({"tools:discover"}), "cred_test"), Mock(),
        LEGACY_PROTOCOL_VERSION,
    )
    assert legacy["result"]["protocolVersion"] == LEGACY_PROTOCOL_VERSION
