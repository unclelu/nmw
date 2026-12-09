def test_config_defaults_match_design():
    from probe_exits import CONFIG
    assert CONFIG["CONCURRENCY"] == 20
    assert CONFIG["TIMEOUT_SEC"] == 8
    assert CONFIG["PROBE_ATTEMPTS"] == 1
    assert CONFIG["BASE_PORT"] == 18000
    assert CONFIG["TRACE_URL"] == "https://www.cloudflare.com/cdn-cgi/trace"
    assert CONFIG["INPUT_META"] == "list.meta.yml"
    assert CONFIG["OUTPUT_META"] == "list.verified.meta.yml"
    assert CONFIG["MIHOMO_VERSION"]  # 非空锁定值，禁止 latest

def test_parse_args_limit_and_dry_run():
    from probe_exits import parse_args
    a = parse_args(["--limit", "20", "--dry-run"])
    assert a.limit == 20 and a.dry_run is True

import pytest
from probe_exits import AttributionResolver, ProbeResult, normalize_country

@pytest.mark.parametrize("probe,server,exp_code,exp_src", [
    (ProbeResult(True, "1.2.3.4", "DE", ""), "US", "DE", "exit"),     # 中转：出口优先于服务器
    (ProbeResult(True, "1.2.3.4", "DE", ""), None, "DE", "exit"),
    (ProbeResult(False, None, None, "timeout"), "US", "US", "server"),
    (ProbeResult(False, None, None, "connect"), None, None, "unknown"),
])
def test_decide_full_table(probe, server, exp_code, exp_src):
    a = AttributionResolver.decide(probe, server)
    assert (a.country_code, a.source) == (exp_code, exp_src)

@pytest.mark.parametrize("raw,exp", [("UK", "GB"), (" uk ", "GB"), ("de", "DE"),
                                      ("USA", None), ("", None), (None, None), ("D1", None)])
def test_normalize_country(raw, exp):
    assert normalize_country(raw) == exp


# ── Task 3: ServerGeoResolver（假 reader + 假解析器注入，无网络/无真实 mmdb）──

class FakeReader:
    def __init__(self, table): self.table = table
    def country(self, ip):
        code = self.table[ip]  # KeyError 模拟 AddressNotFound，由实现层捕获
        class R: pass
        r = R(); r.country = R(); r.country.iso_code = code
        return r


def fake_gai(table, ips=None):
    """与真实 socket.getaddrinfo 同形的假解析器：五元组，sockaddr[0] 为 IP。

    ips 省略时返回 table 的全部 IP 键（单国表→单国、多国表→冲突）；
    ips 显式给出时返回该列表（可含不在 table 中的 IP，测单 IP 查库失败跳过）。
    """
    import socket

    def _gai(host, port=None, *args, **kwargs):
        addrs = list(ips) if ips is not None else list(table.keys())
        out = []
        for ip in addrs:
            if ":" in ip:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, 0, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)))
        return out

    return _gai


def _resolver(table, gai=None):
    from probe_exits import ServerGeoResolver
    return ServerGeoResolver("unused.mmdb",
        getaddrinfo=gai or fake_gai(table),
        reader_factory=lambda p: FakeReader(table))


class TestServerGeoResolver:
    def test_ip_literal_direct_and_ipv6_brackets(self):
        r = _resolver({"203.0.113.1": "DE", "2001:db8::1": "FR"})
        assert r.available is True
        assert r.resolve("203.0.113.1") == "DE"
        assert r.resolve("[2001:db8::1]") == "FR"
        assert r.resolve("2001:db8::1") == "FR"

    def test_domain_single_country(self):
        r = _resolver({"203.0.113.1": "DE", "203.0.113.2": "DE"})
        assert r.resolve("example.com") == "DE"
        assert r.available is True

    def test_domain_multi_country_conflict_returns_none(self):
        r = _resolver({"198.51.100.1": "DE", "203.0.113.9": "FR"})
        assert r.resolve("example.com") is None

    def test_domain_resolution_failure_returns_none(self):
        import socket
        def failing_gai(host, port=None, *args, **kwargs):
            raise socket.gaierror("name resolution failed")
        r = _resolver({"203.0.113.1": "DE"}, gai=failing_gai)
        assert r.resolve("no-such-host.example") is None
        assert r.available is True

    def test_broken_db_available_false_and_resolve_none(self):
        from probe_exits import ServerGeoResolver
        def broken_factory(path):
            raise RuntimeError("corrupt mmdb")
        r = ServerGeoResolver("unused.mmdb", reader_factory=broken_factory)
        assert r.available is False
        assert r.resolve("203.0.113.1") is None
        assert r.resolve("example.com") is None

    def test_missing_db_available_false(self):
        from probe_exits import ServerGeoResolver
        r = ServerGeoResolver("definitely-missing.mmdb")
        assert r.available is False
        assert r.resolve("203.0.113.1") is None

    def test_ip_not_in_db_returns_none_and_does_not_propagate(self):
        r = _resolver({"203.0.113.1": "DE"})
        assert r.resolve("192.0.2.99") is None
        # 域名的单个 IP 不在库中只跳过该 IP，其余同国 IP 仍给出国家
        gai = fake_gai({"203.0.113.1": "DE"}, ips=["192.0.2.99", "203.0.113.1"])
        assert _resolver({"203.0.113.1": "DE"}, gai=gai).resolve("example.com") == "DE"

    def test_reader_code_normalized_and_none_iso(self):
        assert _resolver({"203.0.113.1": "UK"}).resolve("203.0.113.1") == "GB"
        assert _resolver({"203.0.113.1": "de"}).resolve("203.0.113.1") == "DE"
        assert _resolver({"203.0.113.1": None}).resolve("203.0.113.1") is None
        assert _resolver({"203.0.113.1": "USA"}).resolve("203.0.113.1") is None

    def test_resolve_many_preserves_order(self):
        r = _resolver({"203.0.113.1": "DE", "198.51.100.1": "FR"})
        # 域名走假解析器拿到 DE+FR 两 IP → 冲突 None；列表顺序须与输入一致
        assert r.resolve_many(["203.0.113.1", "198.51.100.1", "example.com"]) == ["DE", "FR", None]
        assert r.resolve_many([]) == []
