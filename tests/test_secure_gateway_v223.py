"""Credentialed requests must not follow redirects or reach unexpected hosts."""
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from nodo_edge import net_policy, secure_gateway

SRC = Path(__file__).resolve().parents[1] / "src" / "nodo_edge"


def test_redirect_never_forwards_the_authorization_header():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(302)
            self.send_header("Location", "/robado")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/a",
                                         headers={"Authorization": "Bearer secreto"})
        with pytest.raises(urllib.error.HTTPError) as error:
            secure_gateway.open_fixed(request, timeout=3)
        assert error.value.code == 302
        assert seen == [("/a", "Bearer secreto")]
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("url", [
    "http://api.openai.com/v1", "https://evil.example/v1", "https://user:pw@api.openai.com/v1",
    "https://api.openai.com:8443/v1", "https://api.openai.com.evil.example/v1",
])
def test_unexpected_destinations_are_blocked(url):
    with pytest.raises(net_policy.EgressBlocked):
        secure_gateway.check_fixed_destination(url)


def test_no_module_bypasses_the_gateway_with_urlopen():
    offenders = [p.name for p in SRC.glob("*.py") if "urllib.request.urlopen(" in p.read_text(encoding="utf-8")]
    assert offenders == []


@pytest.mark.parametrize("address, public", [
    ("8.8.8.8", True), ("2606:4700:4700::1111", True), ("127.0.0.1", False), ("10.0.0.1", False),
    ("169.254.169.254", False), ("::ffff:127.0.0.1", False), ("::ffff:10.0.0.1", False),
    ("64:ff9b::a9fe:a9fe", False), ("fe80::1", False), ("fc00::1", False), ("::1", False),
])
def test_address_classification(address, public):
    assert net_policy.is_public_address(address) is public


def test_one_private_answer_among_many_blocks_the_host(monkeypatch):
    rows = [(2, 1, 6, "", ("8.8.8.8", 443)), (2, 1, 6, "", ("10.0.0.5", 443))]
    monkeypatch.setattr(net_policy.socket, "getaddrinfo", lambda *a, **k: rows)
    with pytest.raises(net_policy.EgressBlocked):
        net_policy.resolve_destination("mixto.example", 443)
