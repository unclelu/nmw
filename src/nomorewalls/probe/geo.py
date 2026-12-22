"""ServerGeoResolver: resolve server hostnames to GeoIP country codes."""

import ipaddress
import socket
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from nomorewalls.probe.attribution import normalize_country

__all__ = ["ServerGeoResolver", "normalize_country"]


class ServerGeoResolver:
    """Map server hosts to countries via a local GeoIP database.

    Successful lookups are memoized; failed/conflicting results are not
    cached so a later retry can succeed. ``available`` is False when the
    database cannot be opened, in which case every resolve returns None.
    """

    def __init__(
        self,
        db_path: str | Path,
        getaddrinfo: Callable[..., Any] = socket.getaddrinfo,
        reader_factory: Callable[[str], Any] | None = None,
        *,
        workers: int = 20,
        max_workers: int | None = None,
    ) -> None:
        self._getaddrinfo = getaddrinfo
        self._workers = max_workers if max_workers is not None else workers
        self._memo: dict[str, str] = {}
        self._memo_lock = threading.Lock()
        self._reader: Any = None
        self.available = False
        try:
            if reader_factory is None:
                import geoip2.database  # noqa: PLC0415 - lazy optional dependency

                reader_factory = geoip2.database.Reader
            self._reader = reader_factory(str(db_path))
        except Exception:
            self._reader = None
            return
        self.available = self._reader is not None

    def close(self) -> None:
        reader, self._reader = self._reader, None
        self.available = False
        close = getattr(reader, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def _lookup_country(self, ip: str) -> str | None:
        if self._reader is None:
            return None
        try:
            record = self._reader.country(ip)
            iso_code = record.country.iso_code
        except Exception:
            return None
        return normalize_country(iso_code)

    def _resolve_domain(self, host: str) -> list[str]:
        try:
            infos = self._getaddrinfo(host, None)
        except Exception:
            return []
        ips: list[str] = []
        seen: set[str] = set()
        for info in infos or []:
            try:
                sockaddr = info[4]
                ip = str(sockaddr[0])
            except Exception:
                continue
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
        return ips

    def resolve(self, server: str) -> str | None:
        if not self.available:
            return None
        host = server.strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1].strip()
        if not host:
            return None
        with self._memo_lock:
            cached = self._memo.get(host)
        if cached is not None:
            return cached
        try:
            ipaddress.ip_address(host)
        except ValueError:
            ips = self._resolve_domain(host)
        else:
            ips = [host]
        countries: set[str] = set()
        for ip in ips:
            code = self._lookup_country(ip)
            if code is not None:
                countries.add(code)
        result = next(iter(countries)) if len(countries) == 1 else None
        if result is not None:
            with self._memo_lock:
                self._memo[host] = result
        return result

    def resolve_many(self, servers: Sequence[str]) -> list[str | None]:
        if not servers:
            return []
        unique = list(dict.fromkeys(servers))
        if len(unique) == 1:
            return [self.resolve(unique[0])]
        workers = max(1, int(self._workers or 1))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            resolved = list(executor.map(self.resolve, unique))
        by_server = dict(zip(unique, resolved, strict=True))
        return [by_server[server] for server in servers]
