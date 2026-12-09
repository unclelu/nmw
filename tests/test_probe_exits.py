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


# ── Task 7: OutputBuilder B 分组三类重建与 §5.3 六条断言（设计 §9.2 第 2–3 项、§5.3、§15）──
# 合成小骨架（不读现行 list 文件）：含旧名 🇨🇳 台湾（功能组 + 🗺️ 成员）、
# 未测（server 源）节点、未知节点、表外码 NL 节点、uuid==DEFAULT_UUID 的完整 vmess 节点。
_REGION = "\U0001F5FA\uFE0F 选择地区"  # 🗺️ 选择地区（含变体选择符 U+FE0F，逐码点确切）
_OLD_TW = "\U0001F1E8\U0001F1F3 台湾"  # 🇨🇳 台湾（轨道 A 笔误旧名，fetch_config.yml:53）


def _t7_fixture():
    from fetch import DEFAULT_UUID
    from probe_exits import Attribution, build_names
    nodes = [
        {"name": "old-de-node", "type": "ss", "server": "de1.example.com",
         "port": 8388, "password": "pw-de", "cipher": "aes-128-gcm"},          # 0 DE exit
        {"name": "🇨🇳CN标注旧名", "type": "ss", "server": "us1.example.com",
         "port": 8389, "password": "pw-us", "cipher": "aes-128-gcm"},          # 1 US exit（旧标注 CN、实测 US）
        {"name": "old-cn-node", "type": "ss", "server": "cn1.example.com",
         "port": 8390, "password": "pw-cn", "cipher": "aes-128-gcm"},          # 2 CN server（未测）
        {"name": "old-tw-node", "type": "vmess", "server": "tw1.example.com",  # 3 TW exit，placeholder uuid 完整节点
         "port": 666, "uuid": DEFAULT_UUID, "alterId": 0, "cipher": "auto",
         "network": "ws", "tls": False, "skip-cert-verify": False,
         "servername": "", "ws-opts": {"path": "/tg@rootface"}},
        {"name": "old-nl-node", "type": "ss", "server": "nl1.example.com",
         "port": 8391, "password": "pw-nl", "cipher": "aes-128-gcm"},          # 4 NL exit（表外码，Clash 子集外）
        {"name": "old-unknown-node", "type": "ss", "server": "unknown1.example.com",
         "port": 8392, "password": "pw-unk", "cipher": "aes-128-gcm"},         # 5 unknown
    ]
    attrs = [
        Attribution("DE", "exit"), Attribution("US", "exit"), Attribution("CN", "server"),
        Attribution("TW", "exit"), Attribution("NL", "exit"), Attribution(None, "unknown"),
    ]
    names = build_names(nodes, attrs)
    entries = list(zip(nodes, attrs, names))
    old_names = [n["name"] for n in nodes]
    skeleton = [
        {"name": "🚀 选择代理", "type": "select",
         "proxies": ["♻ 自动选择", "🔰 延迟最低", "✅ 手动选择", _REGION, _OLD_TW, "🇯🇵 日本"]},
        {"name": "♻ 自动选择", "type": "fallback", "url": "https://www.google.com/",
         "interval": 300, "proxies": list(old_names)},
        {"name": "🔰 延迟最低", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": list(old_names)},
        {"name": "✅ 手动选择", "type": "select", "proxies": list(old_names)},
        {"name": "🌐 突破锁区", "type": "select", "proxies": ["DIRECT", "🚀 选择代理"]},
        {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["DIRECT", "🚀 选择代理"]},
        {"name": "⛔ 广告拦截", "type": "select", "proxies": ["REJECT", "DIRECT", "🚀 选择代理"]},
        {"name": _REGION, "type": "select", "proxies": ["🇯🇵 日本", _OLD_TW, "🇨🇳 中国", "🤖 AI"]},
        {"name": "🇯🇵 日本", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": ["dummy-jp"]},
        {"name": _OLD_TW, "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": ["old-tw-node"]},
        {"name": "🇨🇳 中国", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": ["old-cn-node"]},
        # 旧 AI 名单故意错误：含 CN/未知节点旧名、不含 US 节点旧名——按归属重算须纠正，不得名称映射
        {"name": "🤖 AI", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "custom-marker": "keep-me",
         "proxies": ["old-cn-node", "old-unknown-node"]},
    ]
    clash_idx = [0, 1, 2, 3, 5]  # NL 节点（4）仅 Meta：Clash 版无 NL 组
    return nodes, attrs, names, entries, skeleton, clash_idx


def _t7_rules():
    return [
        "IP-CIDR,1.2.3.0/24,🚀 选择代理,no-resolve",
        "GEOSITE,category-ads-all,⛔ 广告拦截",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "MATCH,🐟 漏网之鱼",
    ]


def _t7_cfgs():
    from probe_exits import apply_names, rebuild_groups
    nodes, attrs, names, entries, skeleton, clash_idx = _t7_fixture()
    meta_cfg = {
        "proxies": apply_names(nodes, names),
        "proxy-groups": rebuild_groups(skeleton, entries, list(range(len(nodes)))),
        "rules": _t7_rules(),
    }
    clash_cfg = {
        "proxies": apply_names([nodes[i] for i in clash_idx], [names[i] for i in clash_idx]),
        "proxy-groups": rebuild_groups(skeleton, entries, clash_idx),
        "rules": _t7_rules(),
    }
    return nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg


def _group(cfg, name):
    return next(g for g in cfg["proxy-groups"] if g["name"] == name)


def test_53_six_invariants_pass_on_fixture():
    import copy
    from probe_exits import assert_invariants, rebuild_groups
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    assert_invariants(meta_cfg, clash_cfg, entries, names, clash_idx)  # 六条全过，不抛
    # Meta 全集证据：uuid==DEFAULT_UUID 的完整节点新名在 Meta 版 proxies 且在归属组（不得被过滤丢弃）
    assert names[3] in [p["name"] for p in meta_cfg["proxies"]]
    assert names[3] in _group(meta_cfg, "🇹🇼 台湾")["proxies"]
    assert len(meta_cfg["proxies"]) == len(nodes) == 6
    assert len(clash_cfg["proxies"]) == len(clash_idx) == 5
    # 深拷贝：rebuild_groups 不得改动传入骨架
    snapshot = copy.deepcopy(skeleton)
    rebuild_groups(skeleton, entries, list(range(len(nodes))))
    assert skeleton == snapshot


def test_53_wrong_group_caught_by_invariant6():
    import copy
    import pytest
    from probe_exits import assert_invariants
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    bad = copy.deepcopy(meta_cfg)
    _group(bad, "🇩🇪 德国")["proxies"].remove(names[0])  # DE 节点新名移出 DE 组
    _group(bad, "🇺🇸 美国")["proxies"].append(names[0])  # 注入错组（US 组）→ 第 6 条须检出
    with pytest.raises(AssertionError) as ei:
        assert_invariants(bad, clash_cfg, entries, names, clash_idx)
    assert "第6条" in str(ei.value)


def test_tw_old_name_maps_via_code_not_flag():
    from probe_exits import OLD_DISP_TO_CODE
    assert OLD_DISP_TO_CODE[_OLD_TW] == "TW"
    assert len(OLD_DISP_TO_CODE) == 12
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    for cfg in (meta_cfg, clash_cfg):
        rocket = _group(cfg, "🚀 选择代理")["proxies"]
        assert "🇹🇼 台湾" in rocket and _OLD_TW not in rocket  # 经旧 disp→code→新 disp，不被删项
        assert "🇯🇵 日本" not in rocket  # 本版无 JP 组 → 删项
        assert _OLD_TW not in _group(cfg, _REGION)["proxies"]
        assert "🇹🇼 台湾" in _group(cfg, _REGION)["proxies"]
        assert _OLD_TW not in [g["name"] for g in cfg["proxy-groups"]]
        assert _group(cfg, "🇹🇼 台湾")["proxies"] == [names[3]]


def test_clash_single_country_all_meta_only():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    assert _group(meta_cfg, "🇳🇱 NL")["proxies"] == [names[4]]  # Meta 版有 NL 组
    assert "🇳🇱 NL" not in [g["name"] for g in clash_cfg["proxy-groups"]]  # Clash 版无组
    assert all(names[4] not in (g.get("proxies") or []) for g in clash_cfg["proxy-groups"])
    assert "🇳🇱 NL" not in _group(clash_cfg, _REGION)["proxies"]  # 🗺️ 重算不含该组
    assert "🇳🇱 NL" in _group(meta_cfg, _REGION)["proxies"]


def test_selector_direct_reject_passthrough():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    for cfg in (meta_cfg, clash_cfg):
        assert _group(cfg, "⛔ 广告拦截")["proxies"] == ["REJECT", "DIRECT", "🚀 选择代理"]
        assert _group(cfg, "🌐 突破锁区")["proxies"] == ["DIRECT", "🚀 选择代理"]
        assert _group(cfg, "🐟 漏网之鱼")["proxies"] == ["DIRECT", "🚀 选择代理"]


def test_ai_group_recomputed_by_attribution():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    # 实测 US（旧标注 CN）节点进 AI 组；CN（server）与未知不进；旧名单错误不随名称映射带入
    assert _group(meta_cfg, "🤖 AI")["proxies"] == [names[0], names[1], names[3], names[4]]
    assert names[2] not in _group(meta_cfg, "🤖 AI")["proxies"]
    assert names[5] not in _group(meta_cfg, "🤖 AI")["proxies"]
    # Clash 版与子集取交：meta-only 的 NL 节点剔除
    assert _group(clash_cfg, "🤖 AI")["proxies"] == [names[0], names[1], names[3]]
    # 骨架 AI 定义保留（含定型外字段深拷贝保留）
    assert _group(meta_cfg, "🤖 AI")["custom-marker"] == "keep-me"
    assert _group(meta_cfg, "🤖 AI")["type"] == "url-test"


def test_rule_target_parsing():
    from probe_exits import rule_target
    assert rule_target("IP-CIDR,1.2.3.0/24,DIRECT,no-resolve") == "DIRECT"
    assert rule_target("MATCH,🐟 漏网之鱼") == "🐟 漏网之鱼"
    assert rule_target("GEOSITE,category-ads-all,🚀 选择代理") == "🚀 选择代理"
    assert rule_target("IP-CIDR,10.0.0.0/8,⛔ 广告拦截,no-resolve") == "⛔ 广告拦截"
    assert rule_target("MATCH, 🚀 选择代理") == "🚀 选择代理"


def test_region_selector_recomputed_with_new_country():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    # NL 新组与未知组随重算入列：国家组（既有顺序→表外升序）→ 🌐 未知归属 → 🤖 AI
    assert _group(meta_cfg, _REGION)["proxies"] == [
        "🇺🇸 美国", "🇹🇼 台湾", "🇩🇪 德国", "🇨🇳 中国", "🇳🇱 NL", "🌐 未知归属", "🤖 AI"]
    assert _group(clash_cfg, _REGION)["proxies"] == [
        "🇺🇸 美国", "🇹🇼 台湾", "🇩🇪 德国", "🇨🇳 中国", "🌐 未知归属", "🤖 AI"]


def test_build_country_groups_order_params_and_membership():
    from probe_exits import build_country_groups
    nodes, attrs, names, entries, skeleton, clash_idx = _t7_fixture()
    groups = build_country_groups(entries)
    assert [g["name"] for g in groups] == [
        "🇺🇸 美国", "🇹🇼 台湾", "🇩🇪 德国", "🇨🇳 中国", "🇳🇱 NL", "🌐 未知归属", "🤖 AI"]
    for g in groups[:-1]:  # 国家组（含未知组）参数逐字
        assert {k: g[k] for k in ("type", "url", "interval", "tolerance")} == {
            "type": "url-test", "url": "https://www.google.com/", "interval": 300, "tolerance": 20}
    assert _group({"proxy-groups": groups}, "🇨🇳 中国")["proxies"] == [names[2]]  # 未测同组
    assert "🇯🇵 日本" not in [g["name"] for g in groups]  # 仅有节点的国家建组


def test_rebuild_groups_final_order_and_full_groups():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    assert [g["name"] for g in meta_cfg["proxy-groups"]] == [
        "🇺🇸 美国", "🇹🇼 台湾", "🇩🇪 德国", "🇨🇳 中国", "🇳🇱 NL", "🌐 未知归属", "🤖 AI",
        "🚀 选择代理", "♻ 自动选择", "🔰 延迟最低", "✅ 手动选择",
        "🌐 突破锁区", "🐟 漏网之鱼", "⛔ 广告拦截", _REGION]
    assert [g["name"] for g in clash_cfg["proxy-groups"]] == [
        "🇺🇸 美国", "🇹🇼 台湾", "🇩🇪 德国", "🇨🇳 中国", "🌐 未知归属", "🤖 AI",
        "🚀 选择代理", "♻ 自动选择", "🔰 延迟最低", "✅ 手动选择",
        "🌐 突破锁区", "🐟 漏网之鱼", "⛔ 广告拦截", _REGION]
    for full in ("♻ 自动选择", "🔰 延迟最低", "✅ 手动选择"):
        assert _group(meta_cfg, full)["proxies"] == names
        assert _group(clash_cfg, full)["proxies"] == [names[i] for i in clash_idx]
    assert _group(meta_cfg, "♻ 自动选择")["type"] == "fallback"  # 定义保留


def test_ai_empty_keeps_skeleton_with_reject():
    from probe_exits import build_country_groups, rebuild_groups
    nodes, attrs, names, entries, skeleton, clash_idx = _t7_fixture()
    only_cn_unknown = [entries[2], entries[5]]  # CN + 未知：AI 资格为空
    groups = rebuild_groups(skeleton, only_cn_unknown, [0, 1])
    ai = next(g for g in groups if g["name"] == "🤖 AI")
    assert ai["proxies"] == ["REJECT"]
    assert ai["type"] == "url-test" and ai["custom-marker"] == "keep-me"  # 骨架定义保留
    assert build_country_groups(only_cn_unknown)[-1]["proxies"] == ["REJECT"]


def test_53_other_invariants_carry_numbers():
    import copy
    import pytest
    from probe_exits import assert_invariants
    # 第 2 条：显示名重名
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    with pytest.raises(AssertionError) as ei:
        assert_invariants(meta_cfg, clash_cfg, entries, names[:-1] + [names[0]], clash_idx)
    assert "第2条" in str(ei.value)
    # 第 3 条：组内悬空成员
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    bad = copy.deepcopy(meta_cfg)
    _group(bad, "🚀 选择代理")["proxies"].append("不存在的组")
    with pytest.raises(AssertionError) as ei:
        assert_invariants(bad, clash_cfg, entries, names, clash_idx)
    assert "第3条" in str(ei.value)
    # 第 4 条：Clash 版含 Meta 版没有的节点身份（node_key）
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    bad_clash = copy.deepcopy(clash_cfg)
    alien = copy.deepcopy(meta_cfg["proxies"][4])
    alien["name"] = "fake-clash-only"
    alien["server"] = "zzz.example.com"
    alien["password"] = "different"
    bad_clash["proxies"].append(alien)
    with pytest.raises(AssertionError) as ei:
        assert_invariants(meta_cfg, bad_clash, entries, names, clash_idx)
    assert "第4条" in str(ei.value)
    # 第 5 条：rules 目标悬空
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    bad = copy.deepcopy(meta_cfg)
    bad["rules"] = bad["rules"] + ["MATCH,不存在的组"]
    with pytest.raises(AssertionError) as ei:
        assert_invariants(bad, clash_cfg, entries, names, clash_idx)
    assert "第5条" in str(ei.value)


# ── Task 8: OutputBuilder C 文本版分享链接与原子写出（设计 §9.2 第 4–5 项）──
# 三 fixture 取自现行 list.meta.yml proxies 中各 type 的首个节点（0 基下标见 task-8-report.md），
# 整 dict 字面量固化，避免依赖上游文件漂移。
ANYTLS_NODE = {'client-fingerprint': 'chrome', 'name': '🇭🇰 香港2|@ripaojiedian', 'password': '2902c46c8493', 'port': 443, 'server': 'ibsdsf.df6h451rh.xin', 'skip-cert-verify': True, 'sni': 'docs.microsoft.com', 'type': 'anytls', 'udp': True}
HTTP_NODE = {'name': '未命名 #471', 'password': 'None', 'port': 443, 'server': '172.64.69.89', 'tls': True, 'type': 'http'}
SS_NODE = {'cipher': 'aes-128-gcm', 'name': '🏳️ ShatakVPN 581802', 'password': 'Bwlqh7GcFB', 'port': 53758, 'server': '168.138.205.100', 'type': 'ss'}


def test_txt_drops_anytls_keeps_anonymous_http(tmp_path):
    import copy
    from probe_exits import to_share_links
    fixtures_before = copy.deepcopy([ANYTLS_NODE, HTTP_NODE, SS_NODE])
    links, dropped = to_share_links([ANYTLS_NODE, HTTP_NODE, SS_NODE])
    assert dropped == 1 and len(links) == 2  # anytls 必剔除；http 匿名链接保留
    # 匿名性锁定（设计 §6.3）：恰一条 http 匿名链接（无 # 锚名），另一条 ss:// 开头
    http_links = [link for link in links if link.startswith("http")]
    ss_links = [link for link in links if link.startswith("ss://")]
    assert len(http_links) == 1 and "#" not in http_links[0]
    assert len(ss_links) == 1
    # 深拷贝纪律：Node 构造就地改 dict，调用方 fixture 不得被改
    assert [ANYTLS_NODE, HTTP_NODE, SS_NODE] == fixtures_before


def test_build_txt_base64_roundtrip_and_empty():
    import base64
    from probe_exits import build_txt, to_share_links
    links, dropped = to_share_links([ANYTLS_NODE, HTTP_NODE, SS_NODE])
    text, dropped2 = build_txt([ANYTLS_NODE, HTTP_NODE, SS_NODE])
    assert dropped2 == dropped == 1
    assert not text.endswith("\n")  # 标准 base64 str，不加换行尾巴
    assert base64.b64decode(text).decode("utf-8") == "\n".join(links)
    # 空 links 得空串由本函数直接给出，不抛
    assert build_txt([ANYTLS_NODE]) == ("", 1)
    assert build_txt([]) == ("", 0)


def test_atomic_write_failure_leaves_originals(tmp_path, monkeypatch):
    from pathlib import Path
    from probe_exits import write_outputs_atomically
    p1, p2 = tmp_path/"a.yml", tmp_path/"b.txt"
    p1.write_text("old-a"); p2.write_text("old-b")
    # 令第二个临时文件写出抛错：实现用 Path.write_text，故 patch 该面、只对 b.txt.tmp 选择性失败
    orig_write_text = Path.write_text
    def flaky_write_text(self, data, *args, **kwargs):
        if str(self) == str(p2) + ".tmp":
            raise OSError("injected tmp write failure")
        return orig_write_text(self, data, *args, **kwargs)
    monkeypatch.setattr(Path, "write_text", flaky_write_text)
    with pytest.raises(OSError):
        write_outputs_atomically({str(p1): "new-a", str(p2): "new-b"})
    assert p1.read_text() == "old-a" and p2.read_text() == "old-b"
    assert not list(tmp_path.glob("*.tmp"))


def test_atomic_write_success_replaces_all_no_tmp_no_cr(tmp_path):
    from probe_exits import write_outputs_atomically
    p1, p2 = tmp_path/"a.yml", tmp_path/"b.txt"
    p1.write_text("old-a"); p2.write_text("old-b")
    write_outputs_atomically({str(p1): "new-a\nline2\n", str(p2): "new-b\n第二行\n"})
    assert p1.read_bytes().decode("utf-8") == "new-a\nline2\n"
    assert p2.read_bytes().decode("utf-8") == "new-b\n第二行\n"
    # newline="" 硬要求：写后字节不得出现 \r（Windows 文本模式翻译污染防线）
    assert b"\r" not in p1.read_bytes() and b"\r" not in p2.read_bytes()
    assert not list(tmp_path.glob("*.tmp"))
