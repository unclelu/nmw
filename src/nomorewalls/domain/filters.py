"""Poison-node filters, ported verbatim from nodefilter.py and fetch.isValidHost."""

import ipaddress

from nomorewalls.domain.constants import DEFAULT_UUID

__all__ = [
    "is_non_routable_server",
    "is_placeholder_uuid",
    "is_valid_host",
    "isValidHost",
]


def is_non_routable_server(server: str) -> bool:
    """True when `server` is an IP literal that is not globally reachable."""
    host = server.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # NOTE: `is_global` alone is not enough — CPython reports multicast as
    # globally reachable, so test it explicitly.
    return ip.is_multicast or not ip.is_global


def is_placeholder_uuid(uuid: str) -> bool:
    return uuid.strip().lower() == DEFAULT_UUID


def is_valid_host(host: str) -> bool:
    if ("[" in host) ^ ("]" in host):
        return False
    if "[" in host and "]" in host:
        if not host.startswith("["):
            return False
        if not host.endswith("]"):
            return False
        try:
            ip = ipaddress.ip_address(host[1:-1])
        except ValueError:
            return False
        else:
            if isinstance(ip, ipaddress.IPv4Address):
                return False
    return True


isValidHost = is_valid_host
