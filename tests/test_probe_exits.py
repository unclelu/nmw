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


# ── Task 4: Naming 与 node_key（设计 §8）──

def _node(**kw):
    base = {"type": "ss", "server": "a.example.com", "port": 8388, "password": "p", "name": "x"}
    return {**base, **kw}

def test_templates():
    from probe_exits import Attribution, build_names
    nodes = [_node(server="b.example.com"), _node(server="a.example.com", password="q")]
    attrs = [Attribution("DE", "exit"), Attribution("DE", "server")]
    assert build_names(nodes, attrs) == ["🇩🇪 德国-002", "🇩🇪 德国-001·未测"]  # server 排序：a 在前得 001

def test_unknown_template_and_iso_fallback():
    from probe_exits import Attribution, build_names, display_name, flag_for
    # 未知归属：🌐 未知模板且带 ·未测；表外国家（NL）回退 ISO 码文本、exit 无后缀
    nodes = [_node(server="x.example.com"), _node(server="y.example.com")]
    attrs = [Attribution(None, "unknown"), Attribution("NL", "exit")]
    assert build_names(nodes, attrs) == ["🌐 未知-001·未测", "🇳🇱 NL-001"]
    # 同组共用一套序号：未知组第二个仍递增，编号与输入顺序无关验证在 test_order_independence
    nodes2 = [_node(server="x.example.com"), _node(server="w.example.com"), _node(server="y.example.com")]
    attrs2 = [Attribution(None, "unknown"), Attribution(None, "unknown"), Attribution("NL", "exit")]
    assert build_names(nodes2, attrs2) == ["🌐 未知-002·未测", "🌐 未知-001·未测", "🇳🇱 NL-001"]
    # 单元契约：None 的旗帜/显示名，表外码回退原文
    assert flag_for(None) == "🌐"
    assert display_name(None) == "未知"
    assert display_name("NL") == "NL"
    assert flag_for("NL") == "🇳🇱"

def test_order_independence():
    from probe_exits import Attribution, build_names, node_key
    nodes = [
        _node(server="b.example.com"),                              # DE exit
        _node(server="a.example.com", password="q"),                # DE server
        _node(server="c.example.com", port=9999),                   # DE exit（端口序在 server 序之后）
        _node(server="a.example.com", password="z", port=1234),     # US exit（独立国家组）
        _node(server="d.example.com"),                              # unknown
    ]
    attrs = [
        Attribution("DE", "exit"),
        Attribution("DE", "server"),
        Attribution("DE", "exit"),
        Attribution("US", "exit"),
        Attribution(None, "unknown"),
    ]
    names1 = build_names(nodes, attrs)
    by_key1 = {node_key(n): name for n, name in zip(nodes, names1)}
    # 乱序输入：节点与归属同序翻转，逐节点（以 node_key 对齐身份）输出名必须不变
    order = [4, 2, 0, 3, 1]
    nodes2 = [nodes[i] for i in order]
    attrs2 = [attrs[i] for i in order]
    names2 = build_names(nodes2, attrs2)
    assert names2 == [by_key1[node_key(n)] for n in nodes2]
    assert {node_key(n): name for n, name in zip(nodes2, names2)} == by_key1

def test_node_key_field_sensitivity():
    from probe_exits import node_key
    def vmess(**kw):
        base = {"type": "vmess", "server": "s.example.com", "port": 443, "uuid": "u1",
                "network": "ws", "ws-opts": {"path": "/a", "headers": {"Host": "h.example.com"}}}
        return {**base, **kw}
    # ws path 不同 → key 不同（同 Host、同 uuid）
    assert node_key(vmess()) != node_key(vmess(**{"ws-opts": {"path": "/b", "headers": {"Host": "h.example.com"}}}))
    # ws Host 不同 → key 不同
    assert node_key(vmess()) != node_key(vmess(**{"ws-opts": {"path": "/a", "headers": {"Host": "other.example.com"}}}))
    # grpc service-name 不同 → key 不同
    g1 = {"type": "vmess", "server": "s.example.com", "port": 443, "uuid": "u1",
          "network": "grpc", "grpc-opts": {"grpc-service-name": "svc-a"}}
    g2 = {**g1, "grpc-opts": {"grpc-service-name": "svc-b"}}
    assert node_key(g1) != node_key(g2)
    # ss plugin-opts path 不同 → key 不同
    s1 = _node(**{"plugin-opts": {"host": "h", "path": "/a"}})
    s2 = _node(**{"plugin-opts": {"host": "h", "path": "/b"}})
    assert node_key(s1) != node_key(s2)
    # 无关字段（如 name）不同 → key 相同；输出恒为 64 位 sha256 十六进制
    assert node_key(_node(name="x")) == node_key(_node(name="y"))
    k = node_key(_node())
    assert len(k) == 64 and all(c in "0123456789abcdef" for c in k)
    # 缺失 server/port 时仍可计算（不抛错、不用 url 兜底）
    assert node_key({"type": "ss", "password": "p"})
    assert node_key({"type": "ss", "password": "p"}) != node_key({"type": "ss", "password": "q"})

def test_tw_display_name():
    from probe_exits import CONFIG, display_name, flag_for
    assert display_name("TW") == "台湾"
    assert flag_for("TW") == "🇹🇼"
    # COUNTRY_NAMES 值只存中文名、不含旗帜；组装名必须为 🇹🇼 台湾，禁止 🇨🇳 台湾笔误
    assert CONFIG["COUNTRY_NAMES"]["TW"] == "台湾"
    assert f'{flag_for("TW")} {display_name("TW")}' == "🇹🇼 台湾"

def test_naming_length_mismatch_raises():
    import pytest
    from probe_exits import Attribution, build_names
    with pytest.raises(ValueError):
        build_names([_node()], [])
    with pytest.raises(ValueError):
        build_names([], [Attribution("DE", "exit")])


# ── Task 5: ProbeEngine 配置结构与 trace 解析（简报 Step 1 原样 + 控制器裁决补充）──

def test_mihomo_config_aliases_and_listeners():
    from probe_exits import build_mihomo_config
    cfg = build_mihomo_config([_node(name="orig"), _node(name="orig2", password="q")], 18000)
    assert [p["name"] for p in cfg["proxies"]] == ["probe-0000", "probe-0001"]
    assert [l["port"] for l in cfg["listeners"]] == [18000, 18001]
    assert all(l["proxy"] == l["name"] for l in cfg["listeners"])

def test_parse_trace_table():
    from probe_exits import parse_trace
    ok = parse_trace("fl=1\nip=203.0.113.7\nloc=DE\n")
    assert ok.ok and ok.exit_ip == "203.0.113.7" and ok.exit_country == "DE"
    assert parse_trace("ip=203.0.113.7\nloc=UK\n").exit_country == "GB"
    assert parse_trace("ip=203.0.113.7\n").reason == "parse"
    assert parse_trace("ip=203.0.113.7\nloc=USA\n").reason == "parse"
    assert parse_trace("loc=DE\n").reason == "parse"

def test_mihomo_config_deep_copy_and_loopback():
    import copy
    from probe_exits import build_mihomo_config
    orig = _node(name="orig", **{"plugin-opts": {"path": "/a"}})
    snapshot = copy.deepcopy(orig)
    cfg = build_mihomo_config([orig], 18000)
    assert orig == snapshot  # 调用方原 dict 的 name（及嵌套）不得被改
    cfg["proxies"][0]["plugin-opts"]["path"] = "/mutated"
    assert orig["plugin-opts"]["path"] == "/a"  # 嵌套亦深拷贝
    assert cfg.get("allow-lan") is False
    assert cfg["listeners"][0].get("listen") == "127.0.0.1"
    assert "tun" not in cfg  # 不含 TUN
    assert "external-controller" not in cfg  # 不配控制端口

def test_parse_trace_failure_fields_are_none():
    from probe_exits import parse_trace
    # §5.1「仅 ok 时有值」：parse 失败整体置 None，不半成功（ip 行在、loc 缺失亦然）
    for bad in ["ip=203.0.113.7\n", "ip=203.0.113.7\nloc=USA\n", "loc=DE\n", ""]:
        r = parse_trace(bad)
        assert r.ok is False and r.reason == "parse"
        assert r.exit_ip is None and r.exit_country is None

def test_probe_engine_empty_nodes_no_subprocess():
    from probe_exits import ProbeEngine
    # 空节点直接返回 []，不得启动子进程（注入 requester 亦不得被调用）
    def boom(url, port, timeout):
        raise AssertionError("requester 不应被调用")
    assert ProbeEngine(requester=boom).probe_all([]) == []


# ── Task 6: OutputBuilder A 节点集与 Clash 过滤（设计 §9.2 第 1 项，C2 回归基准）──

def test_placeholder_uuid_nodes_survive_meta_and_regress_clash():
    import yaml
    from probe_exits import filter_clash_indices
    meta = yaml.safe_load(open("list.meta.yml", encoding="utf-8"))
    clash = yaml.safe_load(open("list.yml", encoding="utf-8"))
    nodes = meta["proxies"]
    # Meta 零过滤：本任务不提供任何 meta 过滤路径；Clash 过滤须与现行 list.yml 名称集逐一一致
    kept = filter_clash_indices(nodes)
    assert [nodes[i]["name"] for i in kept] == [p["name"] for p in clash["proxies"]]
    assert len(kept) == 1285

def test_default_uuid_node_eligible_by_type_only():
    from fetch import DEFAULT_UUID
    from probe_exits import clash_eligible
    # fixture 取自现行 list.meta.yml 首个 uuid==DEFAULT_UUID 的 vmess 节点（整 dict 固化）
    vmess_placeholder = {
        "alterId": 0,
        "cipher": "auto",
        "name": "🇭🇰HK_1|3.4MB/s",
        "network": "ws",
        "port": 666,
        "server": "0:0:0:0:0:ffff:8d0b:9561",
        "servername": "",
        "skip-cert-verify": False,
        "tls": False,
        "type": "vmess",
        "uuid": "88888888-8888-8888-8888-888888888888",
        "ws-opts": {"path": "/tg@rootface"},
    }
    assert clash_eligible(vmess_placeholder) is True
    # 变异隔离：深拷贝后替换 uuid，不得改动原 fixture 对象
    assert vmess_placeholder["uuid"] == DEFAULT_UUID

def test_apply_names_deep_copy_and_length_mismatch():
    import pytest
    from probe_exits import apply_names
    nodes = [_node(name="orig", **{"plugin-opts": {"path": "/a"}}),
             _node(name="orig2", password="q")]
    out = apply_names(nodes, ["新名A", "新名B"])
    assert [n["name"] for n in out] == ["新名A", "新名B"]
    # 变异隔离：原节点 name（及嵌套结构）不变
    assert [n["name"] for n in nodes] == ["orig", "orig2"]
    out[0]["plugin-opts"]["path"] = "/mutated"
    assert nodes[0]["plugin-opts"]["path"] == "/a"
    with pytest.raises(ValueError):
        apply_names(nodes, ["only-one"])
    with pytest.raises(ValueError):
        apply_names([], ["x"])
