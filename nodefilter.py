"""Poison-node filters (Task 6).

Pure helpers so the gate tests never need network. fetch.Node.isfake
calls both; the legacy FAKE_IPS / FAKE_DOMAINS / port<20 checks stay
where they are.
"""

import ipaddress

# Must equal fetch.DEFAULT_UUID ('8'*8+'-8888'*3+'-'+'8'*12): the placeholder
# UUID used by both the intentional STOP_FAKE_NODES and the 127.0.0.53 poison.
ALL8_UUID = "88888888-8888-8888-8888-888888888888"


def is_non_routable_server(server: str) -> bool:
    """True when `server` is an IP literal that is not globally reachable.

    Covers loopback, private, reserved, multicast, unspecified (and
    link-local/documentation ranges via `is_global`). Domains return False
    here — FAKE_DOMAINS in fetch.py still handles those.
    """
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
    return uuid.strip().lower() == ALL8_UUID
