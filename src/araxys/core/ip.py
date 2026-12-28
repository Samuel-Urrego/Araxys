"""Shared client-IP extraction with trusted-proxy support.

Every middleware that extracts the client IP from a request should
use ``get_client_ip()`` so that ``X-Forwarded-For`` spoofing is
prevented by a configurable trusted-proxy list.

Usage::

    from araxys.core.ip import get_client_ip

    ip = get_client_ip(request, trusted_proxies=["10.0.0.0/8"])
"""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from starlette.requests import Request


_UNTRUSTED_REWRITTEN_PEER = "unknown"


def _parse_ip_candidate(
    raw: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an XFF/peer candidate, tolerating ``[ipv6]:port`` / ``ip:port``."""
    value = raw.strip()
    if not value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        pass
    # Bracketed IPv6 with optional port: [::1] or [::1]:1234
    if value.startswith("["):
        end = value.find("]")
        if end > 1:
            inner = value[1:end]
            rest = value[end + 1 :]
            if rest and not (rest.startswith(":") and rest[1:].isdigit()):
                return None
            try:
                return ipaddress.ip_address(inner)
            except ValueError:
                return None
        return None
    # IPv4:port (single colon, numeric port)
    if value.count(":") == 1:
        host, port = value.split(":", 1)
        if port.isdigit():
            try:
                return ipaddress.ip_address(host)
            except ValueError:
                return None
    return None


def _normalize_addr(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)


def _is_rewritten_client(
    request: Request,
    direct_norm: str,
    forwarded: str,
) -> bool:
    """Detect an ASGI server/proxy layer that already rewrote ``scope['client']``.

    Uvicorn's default ``ProxyHeadersMiddleware`` trusts loopback and replaces
    ``scope['client']`` with the value parsed from ``X-Forwarded-For`` before
    the application sees the request (losing the real peer).  When the
    operator has not configured trusted proxies we must not then accept that
    attacker-controlled value as the client IP.
    """
    client = request.client
    port = client[1] if client and len(client) > 1 else None
    # uvicorn parses XFF entries without a port as port 0.
    if port == 0:
        return True
    for raw in forwarded.split(","):
        addr = _parse_ip_candidate(raw)
        if addr is not None and _normalize_addr(addr) == direct_norm:
            return True
    return False


def get_client_ip(
    request: Request,
    trusted_proxies: list[str] | None = None,
    *,
    trust_proxy_headers: bool = False,
) -> str:
    """Extract the real client IP, respecting explicit proxy-trust config.

    Parameters
    ----------
    request:
        The incoming Starlette request.
    trusted_proxies:
        IP addresses or CIDR ranges of trusted reverse proxies.
        When set, ``X-Forwarded-For`` is only honoured when the
        **direct** client (``request.client.host``) belongs to one of
        the trusted ranges.  Empty/``None`` plus
        ``trust_proxy_headers=False`` means forwarding headers are
        **never** trusted (secure default).
    trust_proxy_headers:
        Explicit opt-in to parse forwarding headers even when
        ``trusted_proxies`` is empty (rightmost valid untrusted hop).
        Defaults to ``False``.

    Returns
    -------
    str
        The extracted IP (IPv4-mapped-IPv6 normalized to plain IPv4), or
        ``"unknown"`` if no trustworthy client identity can be determined.
    """
    direct_ip = _direct_client_ip(request)
    if not direct_ip:
        return "unknown"
    direct_norm = _normalize_ip(direct_ip)
    forwarded = request.headers.get("x-forwarded-for")
    proxies = list(trusted_proxies or [])
    trust_forwarding = bool(proxies) or trust_proxy_headers

    if not trust_forwarding:
        # Never use client-supplied forwarding headers by default.  Also
        # refuse a peer address that looks like an upstream ASGI proxy
        # middleware already rewrote it from XFF (e.g. uvicorn's default
        # proxy_headers=True on loopback): all such requests collapse to one
        # untrusted bucket instead of an attacker-chosen IP.
        if forwarded and _is_rewritten_client(
            request, direct_norm, forwarded
        ):
            return _UNTRUSTED_REWRITTEN_PEER
        return direct_norm

    if not forwarded:
        return direct_norm

    # If a trusted-proxy list is configured, only honour XFF when the direct
    # peer is one of those proxies (unless explicitly trust_proxy_headers).
    if proxies and not trust_proxy_headers:
        if not _is_trusted(direct_ip, proxies):
            return direct_norm
    elif proxies and not _is_trusted(direct_ip, proxies):
        # trust_proxy_headers=True explicitly opts in to parsing the chain
        # from any peer; continue below.
        pass

    # Reverse proxies append the peer they saw to the right of XFF
    # (nginx `$proxy_add_x_forwarded_for`, Envoy, cloud LBs).  Walk from
    # the right, skipping trusted proxy hops, and return the first
    # untrusted valid address.  Leftmost entries are attacker-supplied.
    for raw in reversed(forwarded.split(",")):
        addr = _parse_ip_candidate(raw)
        if addr is None:
            continue
        candidate_norm = _normalize_addr(addr)
        if proxies and _is_trusted(candidate_norm, proxies):
            continue
        return candidate_norm
    # Every hop was a trusted proxy or malformed — fall back to direct peer.
    return direct_norm


def _normalize_ip(ip: str) -> str:
    """Convert IPv4-mapped-IPv6 addresses (``::ffff:x.x.x.x``) to plain IPv4.

    This ensures that ``::ffff:192.168.1.1`` matches ``192.168.1.1/24``
    in IP access lists and rate-limit keys.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return ip


def _direct_client_ip(request: Request) -> str | None:
    """Return the IP of the host that connected directly to this server."""
    if request.client:
        return request.client.host
    return None


def _is_trusted(ip: str, allowed: list[str]) -> bool:
    """Return ``True`` if *ip* is within any of the *allowed* ranges.

    Supports CIDR notation (e.g. ``10.0.0.0/8``), exact IP addresses,
    and plain hostnames (e.g. ``testclient`` for test environments).
    """
    # Try exact hostname match first (useful for testing / container names).
    if ip in allowed:
        return True

    try:
        client = ipaddress.ip_address(ip)
    except ValueError:
        return False

    for entry in allowed:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if client in net:
            return True
    return False
