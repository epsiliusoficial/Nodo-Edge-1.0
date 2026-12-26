"""SecureNetworkGateway: one place for outbound requests that carry credentials.

``request`` is for destinations influenced by users (resolved, validated and pinned).
``open_fixed`` is for the few operator-fixed provider endpoints: it keeps the system
proxy, restricts the host and never follows a redirect.
"""
from __future__ import annotations

import logging
import urllib.request
from urllib.parse import urlsplit

from . import net_policy

logger = logging.getLogger("nodo_edge.egress")

FIXED_HOSTS = frozenset({
    "api.openai.com", "challenges.cloudflare.com",
    "api-m.paypal.com", "api-m.sandbox.paypal.com",
})
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError with the 3xx status


def _open(request: urllib.request.Request, timeout: float):
    handlers: list = [_NoRedirect()]
    if urlsplit(request.full_url).hostname in _LOOPBACK:
        handlers.append(urllib.request.ProxyHandler({}))  # credentials never leave the host
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def check_fixed_destination(url: str) -> str:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").casefold()
    if parsed.username or parsed.password:
        raise net_policy.EgressBlocked("La URL no puede incluir credenciales.")
    if parsed.scheme == "http" and host in _LOOPBACK:
        return host
    if parsed.scheme != "https" or host not in FIXED_HOSTS or (parsed.port or 443) != 443:
        raise net_policy.EgressBlocked("Destino fijo no autorizado.")
    return host


def open_fixed(request: urllib.request.Request, timeout: float):
    host = check_fixed_destination(request.full_url)
    logger.info("egress fixed method=%s host=%s", request.get_method(), host)
    return _open(request, timeout)


def request(url: str, **options) -> net_policy.Response:
    """Pinned HTTPS request for any non-fixed destination (see net_policy)."""
    return net_policy.https_request(url, **options)
