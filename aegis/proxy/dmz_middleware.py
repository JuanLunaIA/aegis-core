# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""aegis.proxy.dmz_middleware — DMZ-mode source-IP allowlist middleware.

When ``AEGIS_DMZ_ALLOWED_SOURCE_IPS`` is non-empty, every inbound request whose
client IP is **not** in the allowlist is rejected with ``403 Forbidden`` before
any authentication is attempted.  This implements the OT-sector DMZ requirement
(IEC 62443-3-3): the proxy only accepts traffic from explicitly enumerated source
networks.

Allowlist entries are parsed once at startup and may be:
- Exact IPv4 or IPv6 addresses: ``10.0.0.5``, ``::1``
- CIDR networks: ``10.0.0.0/24``, ``192.168.1.0/24``, ``fd00::/8``

Client IP resolution:
- Default: ``request.client.host`` (TCP connection peer address).
- When ``dmz_trust_proxy_headers=True``: reads the leftmost (originating) IP
  from ``X-Forwarded-For``, falling back to ``X-Real-IP``, then the TCP peer.
  Only enable this behind a trusted reverse proxy — in internet-facing scenarios
  it allows client IP spoofing.

The middleware emits a ``WARNING`` log on every rejected request and returns a
deliberately terse body to avoid leaking network topology to unauthenticated
callers.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)


def _resolve_client_ip(request: Request, trust_proxy: bool) -> str:
    """Extract the effective client IP from *request*.

    Parameters
    ----------
    request:
        The incoming HTTP request.
    trust_proxy:
        When True, read ``X-Forwarded-For`` / ``X-Real-IP`` before the TCP peer.

    Returns
    -------
    str
        An IP address string, or ``"unknown"`` when unavailable.
    """
    if trust_proxy:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            # Leftmost entry is the originating client IP
            candidate = xff.split(",")[0].strip()
            if candidate:
                return candidate
        xri = request.headers.get("x-real-ip", "").strip()
        if xri:
            return xri

    if request.client:
        return request.client.host
    return "unknown"


def _ip_in_networks(ip_str: str, networks: list[Any]) -> bool:
    """Return True if *ip_str* is contained in any network in *networks*."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


class DMZSourceIPMiddleware:
    """Middleware that enforces a source-IP allowlist in DMZ mode.

    Parameters
    ----------
    app:
        The wrapped ASGI application.
    allowed_networks:
        Pre-parsed list of :class:`ipaddress.IPv4Network` or
        :class:`ipaddress.IPv6Network` objects.  If empty, all IPs are allowed
        (DMZ mode disabled).
    trust_proxy_headers:
        Honour ``X-Forwarded-For`` / ``X-Real-IP`` for client IP resolution.
    """

    def __init__(
        self,
        app: ASGIApp,
        allowed_networks: list[Any],
        trust_proxy_headers: bool = False,
    ) -> None:
        self.app = app
        self._networks = allowed_networks
        self._trust_proxy = trust_proxy_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._networks:
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        client_ip = _resolve_client_ip(request, self._trust_proxy)

        if not _ip_in_networks(client_ip, self._networks):
            logger.warning(
                "DMZ: rejected request from %s — not in allowed source IP list",
                client_ip,
            )
            response = JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: source IP not in allowlist"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
