"""Fail-closed network boundary helpers for the local Mini-SIEM mode.

This module is intentionally framework-independent. It is NOT authentication.
Integrate it into every HTTP request and the Socket.IO handshake; do not treat
loopback checks as a substitute for user/session authorization.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit
from typing import Iterable


DEFAULT_ALLOWED_HOSTS = frozenset({"127.0.0.1:5000", "localhost:5000"})


def _is_loopback(remote_addr: str | None) -> bool:
    if not remote_addr:
        return False
    try:
        return ipaddress.ip_address(remote_addr).is_loopback
    except ValueError:
        return False


def _normalise_host(host: str | None) -> str | None:
    if not host or any(ch in host for ch in "\r\n/@\\"):
        return None
    try:
        parsed = urlsplit("//" + host)
        if parsed.username or parsed.password or not parsed.hostname:
            return None
        # Preserve explicit port and compare the complete authority.
        hostname = parsed.hostname.lower()
        port = parsed.port
        if ":" in hostname:  # IPv6 literal
            hostname = f"[{hostname}]"
        return f"{hostname}:{port}" if port is not None else hostname
    except ValueError:
        return None


def _origin_authority(origin: str | None) -> str | None:
    if not origin or origin == "null":
        return None
    try:
        parsed = urlsplit(origin)
        if parsed.scheme.lower() != "http" or not parsed.netloc:
            return None
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            return None
        return _normalise_host(parsed.netloc)
    except ValueError:
        return None


def is_allowed_local_request(
    remote_addr: str | None,
    host: str | None,
    origin: str | None = None,
    allowed_hosts: Iterable[str] = DEFAULT_ALLOWED_HOSTS,
    *,
    require_origin: bool = False,
) -> bool:
    """Return True only for loopback clients and an explicitly allowed Host.

    If Origin is supplied it must be an exact HTTP origin in the same allowlist.
    Socket.IO/browser handshakes should set require_origin=True.
    """
    if not _is_loopback(remote_addr):
        return False

    allowed = frozenset(
        normalised
        for item in allowed_hosts
        if (normalised := _normalise_host(item)) is not None
    )
    request_authority = _normalise_host(host)
    if not request_authority or request_authority not in allowed:
        return False

    if require_origin and not origin:
        return False
    if origin is not None:
        origin_authority = _origin_authority(origin)
        if not origin_authority or origin_authority not in allowed:
            return False
        if origin_authority != request_authority:
            return False

    return True
