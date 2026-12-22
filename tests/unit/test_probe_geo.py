"""ServerGeoResolver tests with fake GeoIP reader / getaddrinfo (offline)."""

from types import SimpleNamespace

from nomorewalls.probe.attribution import normalize_country
from nomorewalls.probe.geo import ServerGeoResolver


class FakeReader:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def country(self, ip):
        self.calls.append(ip)
        if ip not in self.mapping:
            raise KeyError(ip)
        return SimpleNamespace(country=SimpleNamespace(iso_code=self.mapping[ip]))


def _resolver(mapping, getaddrinfo=None, **kwargs):
    reader = FakeReader(mapping)
    resolver = ServerGeoResolver(
        "unused.mmdb",
        getaddrinfo=getaddrinfo or _no_dns,
        reader_factory=lambda _path: reader,
        **kwargs,
    )
    return resolver, reader


def _no_dns(host, port, *args, **kwargs):
    raise OSError(f"unexpected dns for {host}")


def _addrinfo(*ips):
    def fake(host, port, *args, **kwargs):
        return [(None, None, None, None, (ip, port or 0)) for ip in ips]

    return fake


def test_normalize_country():
    assert normalize_country(None) is None
    assert normalize_country("uk") == "GB"
    assert normalize_country(" jp ") == "JP"
    assert normalize_country("") is None
    assert normalize_country("JPN") is None
    assert normalize_country("J1") is None


def test_resolve_ip_literal_direct():
    resolver, reader = _resolver({"203.0.113.1": "JP"})
    assert resolver.available is True
    assert resolver.resolve("203.0.113.1") == "JP"
    assert reader.calls == ["203.0.113.1"]


def test_resolve_domain_single_country():
    resolver, _reader = _resolver(
        {"203.0.113.1": "us", "203.0.113.2": "US"},
        getaddrinfo=_addrinfo("203.0.113.1", "203.0.113.2", "203.0.113.1"),
    )
    assert resolver.resolve("node.example.com") == "US"


def test_resolve_domain_conflicting_countries_is_none():
    resolver, _reader = _resolver(
        {"203.0.113.1": "JP", "203.0.113.2": "US"},
        getaddrinfo=_addrinfo("203.0.113.1", "203.0.113.2"),
    )
    assert resolver.resolve("multi.example.com") is None


def test_failed_lookup_not_memoized():
    resolver, reader = _resolver({})
    assert resolver.resolve("198.51.100.9") is None
    reader.mapping["198.51.100.9"] = "KR"
    assert resolver.resolve("198.51.100.9") == "KR"
    assert reader.calls == ["198.51.100.9", "198.51.100.9"]


def test_success_memoized_and_brackets_stripped():
    resolver, reader = _resolver({"203.0.113.7": "uk"})
    assert resolver.resolve("[203.0.113.7]") == "GB"
    assert resolver.resolve("203.0.113.7") == "GB"
    assert reader.calls == ["203.0.113.7"]


def test_unavailable_resolver_returns_none():
    def bad_factory(_path):
        raise OSError("missing db")

    resolver = ServerGeoResolver("nope.mmdb", reader_factory=bad_factory)
    assert resolver.available is False
    assert resolver.resolve("203.0.113.1") is None
    assert resolver.resolve_many(["a.example.com", "b.example.com"]) == [None, None]


def test_resolve_many_dedups_and_preserves_order():
    resolver, reader = _resolver(
        {"203.0.113.1": "JP", "203.0.113.2": "DE"},
        getaddrinfo=lambda host, port, *a, **k: _addrinfo(
            "203.0.113.1" if host == "a.example.com" else "203.0.113.2"
        )(host, port),
    )
    assert resolver.resolve_many([]) == []
    result = resolver.resolve_many(["b.example.com", "a.example.com", "b.example.com"])
    assert result == ["DE", "JP", "DE"]
    # Underlying lookups happen once per unique host.
    assert sorted(reader.calls) == ["203.0.113.1", "203.0.113.2"]
