"""Central outbound-network policy shared by every NODO connector.

A destination is accepted only when *every* DNS answer is a public address, and
the connection is pinned to the validated IP so a later DNS change (rebinding)
cannot redirect it. Private peers must be listed explicitly in
``NODO_EGRESS_PRIVATE_ALLOW`` (comma separated ``host``, ``host:port``, IP or
CIDR). Redirects are never followed.
"""
from __future__ import annotations

import http.client
import ipaddress
import logging
import os
import socket
import ssl
import urllib.parse
from dataclasses import dataclass

logger = logging.getLogger("nodo_edge.egress")

ALLOW_ENV = "NODO_EGRESS_PRIVATE_ALLOW"
# Ports of unrelated infrastructure services that an HTTPS connector never needs.
BLOCKED_PORTS = frozenset({21, 22, 23, 25, 110, 143, 445, 2375, 2376, 3306, 3389, 5432, 6379, 11211, 27017})
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
# Never reachable, not even through the allowlist (cloud metadata lives here).
_NEVER = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"))
_DEPRECATED = ipaddress.ip_network("192.88.99.0/24")  # 6to4 relay anycast


class EgressBlocked(ValueError):
    """The destination is not allowed by the outbound policy."""


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _embedded(address: IPAddress) -> list[IPAddress]:
    """IPv4 addresses hidden inside IPv6 transition formats."""
    found: list[IPAddress] = [address]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            found.append(address.ipv4_mapped)
        if address.sixtofour:
            found.append(address.sixtofour)
        if address.teredo:
            found.extend(address.teredo)
        if any(address in network for network in _NAT64):
            found.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return found


def is_public_address(address: IPAddress | str) -> bool:
    if isinstance(address, str):
        address = ipaddress.ip_address(address.split("%", 1)[0])
    return all(
        item.is_global and not item.is_multicast and not item.is_reserved and not item.is_unspecified
        and not (item.version == 4 and item in _DEPRECATED)
        for item in _embedded(address)
    )


def _allow_entries(raw: str | None = None) -> list[str]:
    raw = os.environ.get(ALLOW_ENV, "") if raw is None else raw
    return [item.strip().casefold() for item in raw.split(",") if item.strip()]


def is_allowlisted(host: str, port: int, address: IPAddress | None = None) -> bool:
    host = host.casefold().strip("[]")
    for entry in _allow_entries():
        if entry in {host, f"{host}:{port}", f"[{host}]:{port}"}:
            return True
        if address is not None:
            if entry in {str(address), f"{address}:{port}", f"[{address}]:{port}"}:
                return True
            try:
                if "/" in entry and address in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _permitted(host: str, port: int, address: IPAddress) -> bool:
    if any(item in network for item in _embedded(address) for network in _NEVER if item.version == network.version):
        return False
    return is_public_address(address) or is_allowlisted(host, port, address)


def check_port(port: int) -> int:
    if not 1 <= port <= 65535 or port in BLOCKED_PORTS:
        raise EgressBlocked(f"Puerto de salida no permitido: {port}.")
    return port


def check_literal_host(host: str, port: int) -> None:
    """Cheap check without DNS: reject obviously internal destinations early."""
    name = host.casefold().rstrip(".").strip("[]")
    check_port(port)
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        if (name == "localhost" or name.endswith(".localhost")) and not is_allowlisted(name, port):
            raise EgressBlocked("El destino local no está autorizado.")
        # 127.1, 2130706433 or 0x7f000001 are IPv4 spellings, not host names.
        label = name.rsplit(".", 1)[-1]
        if label.isdigit() or label.startswith("0x"):
            raise EgressBlocked("El destino usa una dirección IP en formato no estándar.")
        return
    if not _permitted(name, port, address):
        raise EgressBlocked("La dirección de destino no es pública ni está autorizada.")


def resolve_destination(host: str, port: int) -> str:
    """Resolve ``host`` and return one IP, only if all answers are permitted."""
    check_literal_host(host, port)
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(row[4][0].split("%", 1)[0]) for row in rows]
    except (OSError, ValueError) as exc:
        raise EgressBlocked("No se pudo resolver el destino.") from exc
    if not addresses or not all(_permitted(host, port, address) for address in addresses):
        logger.warning("egress blocked host=%s port=%s", host, port)
        raise EgressBlocked("El destino resuelve a una dirección no permitida.")
    logger.info("egress allowed host=%s port=%s ip=%s", host, port, addresses[0])
    return str(addresses[0])


def reject_internal_resolution(host: str, port: int) -> None:
    """Pre-flight for clients that cannot pin (no rebinding protection).

    Blocks a host that currently resolves to a non-permitted address. Resolution
    failures are left to the HTTP client, which reports them.
    """
    if host.casefold() == "localhost" or host in {"127.0.0.1", "::1"}:
        return
    check_literal_host(host, port)
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(row[4][0].split("%", 1)[0]) for row in rows]
    except (OSError, ValueError):
        return
    if not all(_permitted(host, port, address) for address in addresses):
        raise EgressBlocked("El destino resuelve a una dirección no permitida.")


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS connection to a pre-validated IP; SNI and certificate use the host name."""

    def __init__(self, hostname: str, ip: str, port: int, timeout: float) -> None:
        super().__init__(hostname, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes


def https_request(
    url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
    body: bytes | None = None, timeout: float = 15.0, max_bytes: int = 1024 * 1024,
) -> Response:
    """One pinned HTTPS request. 3xx responses are returned, never followed."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise EgressBlocked("La conexión saliente requiere HTTPS sin credenciales en la URL.")
    port = parsed.port or 443
    ip = resolve_destination(parsed.hostname, port)
    connection = PinnedHTTPSConnection(parsed.hostname, ip, port, timeout)
    try:
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise EgressBlocked("La respuesta remota supera el límite permitido.")
        return Response(response.status, data)
    finally:
        connection.close()
