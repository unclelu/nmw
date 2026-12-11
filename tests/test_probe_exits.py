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
    # 未知归属：🌐 未知模板且带 ·未测；表外国家（NL）显示名取全量中文名表、exit 无后缀
    nodes = [_node(server="x.example.com"), _node(server="y.example.com")]
    attrs = [Attribution(None, "unknown"), Attribution("NL", "exit")]
    assert build_names(nodes, attrs) == ["🌐 未知-001·未测", "🇳🇱 荷兰-001"]
    # 同组共用一套序号：未知组第二个仍递增，编号与输入顺序无关验证在 test_order_independence
    nodes2 = [_node(server="x.example.com"), _node(server="w.example.com"), _node(server="y.example.com")]
    attrs2 = [Attribution(None, "unknown"), Attribution(None, "unknown"), Attribution("NL", "exit")]
    assert build_names(nodes2, attrs2) == ["🌐 未知-002·未测", "🌐 未知-001·未测", "🇳🇱 荷兰-001"]
    # 单元契约：None 的旗帜/显示名；表外码走中文名表，无译名码（XX）回退码原文
    assert flag_for(None) == "🌐"
    assert display_name(None) == "未知"
    assert display_name("NL") == "荷兰"
    assert display_name("XX") == "XX"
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

def test_mihomo_config_drops_non_string_sni_and_servername():
    # 回归 2026-12-11: 输入 meta 里 sni=False (YAML 1.1 把 off 解析成 bool) 会让
    # mihomo 以 rc=1 整配置拒收; 拨测配置须防御性丢弃非字符串的字符串型字段,
    # 且不得改动调用方原 dict。
    from probe_exits import build_mihomo_config
    orig = _node(type="hysteria2", sni=False, servername=123, **{"client-fingerprint": "chrome"})
    cfg = build_mihomo_config([orig], 18000)
    proxy = cfg["proxies"][0]
    assert "sni" not in proxy
    assert "servername" not in proxy
    assert proxy["client-fingerprint"] == "chrome"
    assert orig["sni"] is False and orig["servername"] == 123  # 调用方原 dict 不变
    ok = _node(type="hysteria2", sni="example.com")
    assert build_mihomo_config([ok], 18000)["proxies"][0]["sni"] == "example.com"

def test_wait_ready_early_exit_includes_mihomo_output_tail(tmp_path):
    # mihomo 早退时 RuntimeError 须带其输出尾行 (此前 DEVNULL 吞掉, 只剩 rc=1 无法排障)
    from probe_exits import ProbeEngine
    log = tmp_path / "mihomo.log"
    log.write_text(
        'time="2026-12-12T00:36:28+08:00" level=error '
        'msg="proxy 244: \'sni\' expected type \'string\', got unconvertible type \'bool\'"\n',
        encoding="utf-8",
    )

    class DeadProc:
        def poll(self):
            return 1

    with pytest.raises(RuntimeError) as excinfo:
        ProbeEngine._wait_ready(DeadProc(), 18000, str(log))
    msg = str(excinfo.value)
    assert "rc=1" in msg
    assert "proxy 244" in msg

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

def test_filter_clash_indices_on_deterministic_mix():
    # 确定性回归锁（fetch 前门禁）：合成节点钉死过滤语义，不读已提交产物。
    # 上游订阅规模易变，但过滤行为（类型/回环/低端口）只能由代码决定，
    # 故期望值在此固化、与上游波动无关，永不需随产物刷新。
    from fetch import DEFAULT_UUID
    from probe_exits import filter_clash_indices
    nodes = [
        {"name": "ok-ss", "type": "ss", "server": "de1.example.com",
         "port": 8388, "password": "pw", "cipher": "aes-128-gcm"},
        {"name": "ok-vmess-placeholder", "type": "vmess", "server": "tw1.example.com",
         "port": 666, "uuid": DEFAULT_UUID, "alterId": 0, "cipher": "auto",
         "network": "ws", "tls": False, "skip-cert-verify": False,
         "servername": "", "ws-opts": {"path": "/tg@rootface"}},
        {"name": "bad-loopback", "type": "ss", "server": "127.0.0.1",
         "port": 8388, "password": "pw", "cipher": "aes-128-gcm"},
        {"name": "bad-lowport", "type": "ss", "server": "de2.example.com",
         "port": 10, "password": "pw", "cipher": "aes-128-gcm"},
        {"name": "bad-anytls", "type": "anytls", "server": "de3.example.com",
         "port": 443, "password": "pw"},
    ]
    assert filter_clash_indices(nodes) == [0, 1]  # placeholder uuid 节点存活，其余伪劣节点剔除
    assert nodes[1]["uuid"] == DEFAULT_UUID  # 判定不得改动原节点（深拷贝口径）


@pytest.mark.artifacts
def test_generated_pair_consistent():
    # 产物自洽检查（仅 fetch 后对刚生成的一对文件运行，见 fetch.yml）：
    # 不设精确计数期望——上游规模正常波动（历史 1285→87→84→75…）不得触发失败，
    # 否则测试读到的过期产物会锁死流水线（fetch 永远跑不到、无从刷新基线）。
    # 这里只保留结构性下限：低一个数量级的灾难地板（近乎全灭才触发），
    # 相对上一版的规模变化由 workflow 的「规模变化告警」步骤覆盖。
    import yaml
    from pathlib import Path
    from probe_exits import filter_clash_indices
    root = Path(__file__).resolve().parent.parent
    meta = yaml.safe_load(open(root / "list.meta.yml", encoding="utf-8"))
    clash = yaml.safe_load(open(root / "list.yml", encoding="utf-8"))
    nodes = meta["proxies"]
    kept = filter_clash_indices(nodes)
    assert [nodes[i]["name"] for i in kept] == [p["name"] for p in clash["proxies"]], (
        "Clash 版与 Meta 版不一致：产物对与现行过滤逻辑漂移，请重新运行 fetch.py 生成"
    )
    assert len(nodes) >= 10 and len(kept) >= 10  # 灾难地板，非规模钉子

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
_OTHER = "🌐 其他地区"  # 冷门国家合并组（节点数 < MIN_COUNTRY_GROUP_SIZE）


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
    assert names[3] in _group(meta_cfg, _OTHER)["proxies"]  # TW 仅 1 节点，合并入其他地区组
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
    _group(bad, _OTHER)["proxies"].remove(names[0])  # DE 节点新名移出合并组
    _group(bad, "🌐 未知归属")["proxies"].append(names[0])  # 注入未知组（错组）→ 第 6 条须检出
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
        # TW 仅 1 节点未达建组阈值：旧名经 disp→code 落到合并组（不按旗帜误配 CN），不被删项
        assert _OTHER in rocket and "🇹🇼 台湾" not in rocket and _OLD_TW not in rocket
        assert "🇯🇵 日本" not in rocket  # 本版无 JP 节点 → 删项
        assert _OLD_TW not in _group(cfg, _REGION)["proxies"]
        assert _OTHER in _group(cfg, _REGION)["proxies"]
        assert _OLD_TW not in [g["name"] for g in cfg["proxy-groups"]]
        assert names[3] in _group(cfg, _OTHER)["proxies"]  # TW 节点在合并组


def test_clash_single_country_all_meta_only():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    # NL 仅 1 节点未达阈值：Meta 版进合并组（无独立 NL 组）
    assert names[4] in _group(meta_cfg, _OTHER)["proxies"]
    assert "🇳🇱 NL" not in [g["name"] for g in meta_cfg["proxy-groups"]]
    assert "🇳🇱 NL" not in [g["name"] for g in clash_cfg["proxy-groups"]]  # Clash 版无组
    assert all(names[4] not in (g.get("proxies") or []) for g in clash_cfg["proxy-groups"])
    assert _OTHER in _group(meta_cfg, _REGION)["proxies"]
    assert _OTHER in _group(clash_cfg, _REGION)["proxies"]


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
    # 🤖 AI稳定：同成员 fallback 组（无 tolerance），成员顺位即优先级、出口粘性优先
    _stable = _group(meta_cfg, "🤖 AI稳定")
    assert _stable["proxies"] == [names[0], names[1], names[3], names[4]]
    assert _stable["type"] == "fallback" and "tolerance" not in _stable
    assert _group(clash_cfg, "🤖 AI稳定")["proxies"] == [names[0], names[1], names[3]]


def test_ai_excludes_restricted_countries():
    from probe_exits import Attribution, build_country_groups

    def ent(code, name):
        return ({}, Attribution(code, "exit" if code else "unknown"), name)

    # Beam 不可用清单 ∪ Meta Restricted Territories 并集中的样本（含既有 CN）全排除
    entries = [ent("BY", "by0"), ent("PK", "pk0"), ent("KH", "kh0"),
               ent("AO", "ao0"), ent("CN", "cn0"), ent("DE", "de0")]
    groups = build_country_groups(entries)
    assert _group({"proxy-groups": groups}, "🤖 AI")["proxies"] == ["de0"]


def test_rule_target_parsing():
    from probe_exits import rule_target
    assert rule_target("IP-CIDR,1.2.3.0/24,DIRECT,no-resolve") == "DIRECT"
    assert rule_target("MATCH,🐟 漏网之鱼") == "🐟 漏网之鱼"
    assert rule_target("GEOSITE,category-ads-all,🚀 选择代理") == "🚀 选择代理"
    assert rule_target("IP-CIDR,10.0.0.0/8,⛔ 广告拦截,no-resolve") == "⛔ 广告拦截"
    assert rule_target("MATCH, 🚀 选择代理") == "🚀 选择代理"


def test_region_selector_recomputed_with_new_country():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    # fixture 各国均仅 1 节点全部合并：下拉镜像列表顺序 🤖 AI → 🤖 AI稳定 → 🌐 其他地区 → 🌐 未知归属（两版同）
    assert _group(meta_cfg, _REGION)["proxies"] == ["🤖 AI", "🤖 AI稳定", _OTHER, "🌐 未知归属"]
    assert _group(clash_cfg, _REGION)["proxies"] == ["🤖 AI", "🤖 AI稳定", _OTHER, "🌐 未知归属"]


def test_build_country_groups_order_params_and_membership():
    from probe_exits import build_country_groups
    nodes, attrs, names, entries, skeleton, clash_idx = _t7_fixture()
    groups = build_country_groups(entries)
    # fixture 各国均仅 1 节点（< 阈值 3）→ 全部合并为 🌐 其他地区，无独立国家组
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", _OTHER, "🌐 未知归属"]
    # 合并组按码序（COUNTRY_NAMES 顺序→表外升序）拼接成员：US,TW,DE,CN,NL
    assert _group({"proxy-groups": groups}, _OTHER)["proxies"] == [
        names[1], names[3], names[0], names[2], names[4]]
    for g in groups[2:]:  # 国家组（含其他/未知组）参数逐字；AI稳定为 fallback 不在此列
        assert {k: g[k] for k in ("type", "url", "interval", "tolerance")} == {
            "type": "url-test", "url": "https://www.google.com/", "interval": 300, "tolerance": 20}
    assert names[2] in _group({"proxy-groups": groups}, _OTHER)["proxies"]  # 未测 CN 节点在合并组
    assert "🇯🇵 日本" not in [g["name"] for g in groups]  # 仅有节点的国家建组


def test_small_countries_merged_into_other_group():
    from probe_exits import Attribution, build_country_groups

    def ent(code, name):
        return ({}, Attribution(code, "exit" if code else "unknown"), name)

    entries = (
        [ent("US", f"us{i}") for i in range(3)]      # 达阈值单独建组
        + [ent("DE", f"de{i}") for i in range(2)]    # 冷门合并
        + [ent("NL", "nl0")]                         # 冷门合并（表外）
        + [ent("FR", f"fr{i}") for i in range(3)]    # 达阈值单独建组
        + [ent(None, "unk0")]
    )
    groups = build_country_groups(entries)
    assert [g["name"] for g in groups] == [
        "🤖 AI", "🤖 AI稳定", "🇺🇸 美国", "🇫🇷 法国", _OTHER, "🌐 未知归属"]
    assert _group({"proxy-groups": groups}, _OTHER)["proxies"] == ["de0", "de1", "nl0"]
    # 子集版仅剩 2 个 US 节点 → 跌破阈值落入合并组（按版分别判定）
    subset = [e for e in entries if e[2] in ("us0", "us1")]
    sgroups = build_country_groups(subset)
    assert [g["name"] for g in sgroups] == ["🤖 AI", "🤖 AI稳定", _OTHER]
    assert _group({"proxy-groups": sgroups}, _OTHER)["proxies"] == ["us0", "us1"]


def test_rebuild_groups_final_order_and_full_groups():
    nodes, attrs, names, entries, skeleton, clash_idx, meta_cfg, clash_cfg = _t7_cfgs()
    # 骨架里 _REGION 原在功能组末位：重建后强制移至 ✅ 手动选择之后；
    # 🤖 AI/🤖 AI稳定 前置于所有国家组（含其他/未知）之前（两版同）
    expected_order = [
        "🚀 选择代理", "♻ 自动选择", "🔰 延迟最低", "✅ 手动选择", _REGION,
        "🌐 突破锁区", "🐟 漏网之鱼", "⛔ 广告拦截",
        "🤖 AI", "🤖 AI稳定", _OTHER, "🌐 未知归属"]
    assert [g["name"] for g in meta_cfg["proxy-groups"]] == expected_order
    assert [g["name"] for g in clash_cfg["proxy-groups"]] == expected_order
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
    _stable = next(g for g in groups if g["name"] == "🤖 AI稳定")
    assert _stable["proxies"] == ["REJECT"] and _stable["type"] == "fallback"
    _gen = build_country_groups(only_cn_unknown)
    assert _gen[0]["name"] == "🤖 AI" and _gen[0]["proxies"] == ["REJECT"]
    assert _gen[1]["name"] == "🤖 AI稳定" and _gen[1]["proxies"] == ["REJECT"]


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


# ── Task 9: 主流程编排（六层串联 + 附录 C 对账 + dry-run，设计 §11）──
# 全程假对象：FakeEngine/FakeResolver 注入，禁止真拨测/真启 mihomo。
# 3 节点 fixture 落盘为 tmp_path 下 meta/clash 两份最小骨架（节点含 type/server/port/
# password/cipher 真实字段、旧式旗帜旧名；骨架含旧国家组 + 🗺️ + 🤖 + 含节点成员与
# DIRECT 的选择器 + rules，须能真正过 rebuild 六条；rules 取一条带 no-resolve 与
# 一条 MATCH，目标均为恒存在的 🚀/🐟 组，顺带锁 rule_target 编排面）。

class FakeEngine:
    """以预置 ProbeResult 列表实现 probe_all；长度须与入参节点一致，不一致在 fake 内抛错暴露编排错位。"""

    def __init__(self, results):
        self._results = list(results)

    def probe_all(self, nodes):
        if len(nodes) != len(self._results):
            raise AssertionError(
                f"FakeEngine 预置结果 {len(self._results)} 条 != 入参节点 {len(nodes)} 条"
            )
        return list(self._results)


class FakeResolver:
    """以预置国家码列表实现 resolve_many，并带 available 属性（对账 geoip= 行取此值）。"""

    def __init__(self, countries, available=True):
        self._countries = list(countries)
        self.available = available

    def resolve_many(self, servers):
        if len(servers) != len(self._countries):
            raise AssertionError(
                f"FakeResolver 预置国家码 {len(self._countries)} 条 != 入参 servers {len(servers)} 条"
            )
        if not self.available:
            return [None] * len(servers)
        return list(self._countries)


def _t9_nodes():
    return [
        {"name": "🇯🇵 日本-旧名001", "type": "ss", "server": "jp1.example.com",
         "port": 8388, "password": "pw-jp-old-secret", "cipher": "aes-128-gcm"},
        {"name": "🇺🇸 美国-旧名002", "type": "ss", "server": "us1.example.com",
         "port": 8389, "password": "pw-us-old-secret", "cipher": "aes-128-gcm"},
        {"name": "🇭🇰 香港-旧名003", "type": "ss", "server": "hk1.example.com",
         "port": 8390, "password": "pw-hk-old-secret", "cipher": "aes-128-gcm"},
    ]


def _t9_rules():
    return [
        "IP-CIDR,10.0.0.0/8,🚀 选择代理,no-resolve",
        "MATCH,🐟 漏网之鱼",
    ]


def _t9_write_inputs(tmp_path, nodes=None):
    import copy
    import yaml
    nodes = copy.deepcopy(nodes) if nodes is not None else _t9_nodes()
    old_names = [n["name"] for n in nodes]
    skeleton = [
        {"name": "🚀 选择代理", "type": "select",
         "proxies": [*old_names, "🇯🇵 日本", "♻ 自动选择", "DIRECT"]},
        {"name": "♻ 自动选择", "type": "fallback", "url": "https://www.google.com/",
         "interval": 300, "proxies": list(old_names)},
        {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["DIRECT", "🚀 选择代理"]},
        {"name": _REGION, "type": "select", "proxies": ["🇯🇵 日本", "🤖 AI"]},
        {"name": "🇯🇵 日本", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": ["dummy-jp"]},
        {"name": "🤖 AI", "type": "url-test", "url": "https://www.google.com/",
         "interval": 300, "tolerance": 20, "proxies": list(old_names)},
    ]

    def _cfg():
        return {
            "mixed-port": 7890,
            "allow-lan": False,
            "proxies": copy.deepcopy(nodes),
            "proxy-groups": copy.deepcopy(skeleton),
            "rules": _t9_rules(),
        }

    meta_path = tmp_path / "list.meta.yml"
    clash_path = tmp_path / "list.yml"
    meta_path.write_text(yaml.safe_dump(_cfg(), allow_unicode=True), encoding="utf-8")
    clash_path.write_text(yaml.safe_dump(_cfg(), allow_unicode=True), encoding="utf-8")
    return meta_path, clash_path


def _t9_outputs(tmp_path):
    from probe_exits import CONFIG
    return [tmp_path / CONFIG[k] for k in ("OUTPUT_META", "OUTPUT_CLASH", "OUTPUT_TXT")]


def test_main_end_to_end_with_fakes(tmp_path, capsys):
    # 3 节点 fixture：1 exit成功(中转，与server国不一致→mismatch+1)、1 失败走server、1 全失败走unknown
    import yaml
    from probe_exits import CONFIG, ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    engine = FakeEngine([
        ProbeResult(True, "203.0.113.7", "DE", ""),   # 出口 DE ≠ 服务器 JP → mismatch+1、归属 exit
        ProbeResult(False, None, None, "timeout"),     # 失败走服务器 US
        ProbeResult(False, None, None, "connect"),     # 服务器无国 → unknown
    ])
    resolver = FakeResolver(["JP", "US", None])
    rc = run_probe(str(meta_path), str(clash_path),
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "input=3 exit=1 server=1 unknown=1" in out and "mismatch=1" in out
    assert "txt_dropped=0" in out  # 3 个 ss 节点分享链接全成（含改名后锚名）
    assert "geoip=ok" in out
    assert "reason: timeout=1 connect=1 protocol=0 http=0 parse=0" in out
    assert "->" not in out  # 非 dry-run 不打逐节点映射摘要行
    assert "pw-jp-old-secret" not in out  # 禁打印任何凭据字段值
    for p in _t9_outputs(tmp_path):
        assert p.exists()
    assert not list(tmp_path.glob("*.tmp"))  # 原子写无临时文件残留
    # 写出内容：新名（旧名零残留）、骨架其余键与 rules 原样、🗺️/🤖 按归属重建
    meta_out = yaml.safe_load((tmp_path / CONFIG["OUTPUT_META"]).read_text(encoding="utf-8"))
    assert meta_out["mixed-port"] == 7890
    assert meta_out["rules"] == _t9_rules()
    new_names = [p["name"] for p in meta_out["proxies"]]
    assert new_names == ["🇩🇪 德国-001", "🇺🇸 美国-001·未测", "🌐 未知-001·未测"]
    assert all("旧名" not in n for n in new_names)
    # DE/US 各仅 1 节点均进合并组（按码序 US 在前、DE 在后），未知节点不进
    assert _group(meta_out, _OTHER)["proxies"] == ["🇺🇸 美国-001·未测", "🇩🇪 德国-001"]
    # AI 只收非 CN/HK/RU 且非未知的 DE(exit)/US(server) 两节点，骨架旧名单不随名映射
    assert _group(meta_out, "🤖 AI")["proxies"] == ["🇩🇪 德国-001", "🇺🇸 美国-001·未测"]
    # 🚀 选择器：节点旧名映射新名、🇯🇵 日本本版无 JP 组删项、♻/DIRECT 原样
    assert _group(meta_out, "🚀 选择代理")["proxies"] == [*new_names, "♻ 自动选择", "DIRECT"]
    # clash 版：3 个 ss 均 clash_eligible，子集=全集；两版骨架其余键一致保留
    clash_out = yaml.safe_load((tmp_path / CONFIG["OUTPUT_CLASH"]).read_text(encoding="utf-8"))
    assert [p["name"] for p in clash_out["proxies"]] == new_names
    assert clash_out["mixed-port"] == 7890 and clash_out["rules"] == _t9_rules()


def test_main_all_fail_still_generates(tmp_path, capsys):
    # Review Focus：exit=0 轮正常写出——全失败走 server/unknown 仍 rc=0、三件套齐全
    import yaml
    from probe_exits import CONFIG, ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    engine = FakeEngine([
        ProbeResult(False, None, None, "timeout"),
        ProbeResult(False, None, None, "connect"),
        ProbeResult(False, None, None, "parse"),
    ])
    resolver = FakeResolver(["JP", "US", None])
    rc = run_probe(str(meta_path), str(clash_path),
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "input=3 exit=0 server=2 unknown=1" in out
    assert "mismatch=0" in out
    assert "reason: timeout=1 connect=1 protocol=0 http=0 parse=1" in out
    for p in _t9_outputs(tmp_path):
        assert p.exists()
    meta_out = yaml.safe_load((tmp_path / CONFIG["OUTPUT_META"]).read_text(encoding="utf-8"))
    assert [p["name"] for p in meta_out["proxies"]] == [
        "🇯🇵 日本-001·未测", "🇺🇸 美国-001·未测", "🌐 未知-001·未测"]


def test_main_empty_input_refuses(tmp_path, capsys):
    # rc!=0 且三文件均不存在；对账行 input=0 全零、geoip 按 resolver.available
    from probe_exits import run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path, nodes=[])
    rc = run_probe(str(meta_path), str(clash_path),
                   probe_engine=FakeEngine([]), server_resolver=FakeResolver([]),
                   out_dir=tmp_path)
    assert rc == 1
    out = capsys.readouterr().out
    assert "input=0 exit=0 server=0 unknown=0" in out
    assert "txt_dropped=0" in out and "mismatch=0" in out and "geoip=ok" in out
    assert "reason: timeout=0 connect=0 protocol=0 http=0 parse=0" in out
    for p in _t9_outputs(tmp_path):
        assert not p.exists()


def test_main_dry_run_writes_nothing(tmp_path, capsys):
    # --dry-run：断言与对账照跑、目录无新文件；另逐节点打印 <旧名> -> <新名> [<source>] 且无凭据
    from probe_exits import ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    before = {p.name for p in tmp_path.iterdir()}
    engine = FakeEngine([
        ProbeResult(True, "203.0.113.7", "DE", ""),
        ProbeResult(False, None, None, "timeout"),
        ProbeResult(False, None, None, "connect"),
    ])
    resolver = FakeResolver(["JP", "US", None])
    rc = run_probe(str(meta_path), str(clash_path), dry_run=True,
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "input=3 exit=1 server=1 unknown=1" in out and "mismatch=1" in out
    assert "🇯🇵 日本-旧名001 -> 🇩🇪 德国-001 [exit]" in out
    assert "🇺🇸 美国-旧名002 -> 🇺🇸 美国-001·未测 [server]" in out
    assert "🇭🇰 香港-旧名003 -> 🌐 未知-001·未测 [unknown]" in out
    for secret in ("pw-jp-old-secret", "pw-us-old-secret", "pw-hk-old-secret"):
        assert secret not in out
    assert {p.name for p in tmp_path.iterdir()} == before  # 目录无新文件（含无 .tmp）
    for p in _t9_outputs(tmp_path):
        assert not p.exists()


def test_main_geoip_missing_falls_to_unknown(tmp_path, capsys):
    # geoip=missing 且 server 计数为 0、全落 unknown（exit 成功者仍走 exit、mismatch 无从计起为 0）
    import yaml
    from probe_exits import CONFIG, ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    engine = FakeEngine([
        ProbeResult(True, "203.0.113.7", "DE", ""),
        ProbeResult(False, None, None, "timeout"),
        ProbeResult(False, None, None, "connect"),
    ])
    resolver = FakeResolver([None, None, None], available=False)
    rc = run_probe(str(meta_path), str(clash_path),
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "input=3 exit=1 server=0 unknown=2" in out
    assert "geoip=missing" in out and "mismatch=0" in out
    meta_out = yaml.safe_load((tmp_path / CONFIG["OUTPUT_META"]).read_text(encoding="utf-8"))
    # 未知组内按 server 排序：hk1 < us1，故香港节点得 001、美国节点得 002（下标贯穿不靠旧名）
    assert [p["name"] for p in meta_out["proxies"]] == [
        "🇩🇪 德国-001", "🌐 未知-002·未测", "🌐 未知-001·未测"]


def test_main_limit_slices_first_n(tmp_path, capsys):
    # limit 只截取输入前 N 节点：3 节点输入 + limit=2 → input=2，Fake 长度错位即在 fake 内抛错
    # 本例另把 🚀 选择器成员收窄到切片内两节点旧名：⑤映射只认 entries（切片集）内旧名，
    # 切片外旧名会透传成悬空成员触第3条（真实文件 🚀 只含组名，故 --limit 冒烟不受影响）
    import yaml
    from probe_exits import ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    sliced_old = [n["name"] for n in _t9_nodes()[:2]]
    for path in (meta_path, clash_path):
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        _group(cfg, "🚀 选择代理")["proxies"] = [*sliced_old, "🇯🇵 日本", "♻ 自动选择", "DIRECT"]
        path.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    engine = FakeEngine([
        ProbeResult(True, "203.0.113.7", "DE", ""),
        ProbeResult(False, None, None, "timeout"),
    ])
    resolver = FakeResolver(["JP", "US"])
    rc = run_probe(str(meta_path), str(clash_path), limit=2,
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "input=2 exit=1 server=1 unknown=0" in out
    for p in _t9_outputs(tmp_path):
        assert p.exists()


def test_main_invariant_failure_refuses_write(tmp_path, capsys):
    # 断言失败（§5.3 第5条悬空规则目标）：stderr 含条号完整消息、仍打对账行、rc=1、不写文件
    import yaml
    from probe_exits import ProbeResult, run_probe
    meta_path, clash_path = _t9_write_inputs(tmp_path)
    cfg = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
    cfg["rules"] = [*cfg["rules"], "MATCH,不存在的组"]
    meta_path.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    engine = FakeEngine([
        ProbeResult(True, "203.0.113.7", "DE", ""),
        ProbeResult(False, None, None, "timeout"),
        ProbeResult(False, None, None, "connect"),
    ])
    resolver = FakeResolver(["JP", "US", None])
    rc = run_probe(str(meta_path), str(clash_path),
                   probe_engine=engine, server_resolver=resolver, out_dir=tmp_path)
    assert rc == 1
    captured = capsys.readouterr()
    assert "第5条" in captured.err and "不存在的组" in captured.err
    assert "input=3 exit=1 server=1 unknown=1" in captured.out  # 断言失败仍打印对账行
    for p in _t9_outputs(tmp_path):
        assert not p.exists()


def test_load_inputs_empty_document_raises_with_path(tmp_path):
    # load_inputs 空文档防御（Task 1 遗留收口）：safe_load 为 None（空文件/纯空 YAML）抛 ValueError 指明路径
    import pytest
    from probe_exits import load_inputs
    ok = tmp_path / "list.yml"
    ok.write_text("proxies: []\n", encoding="utf-8")
    for body in ("", "  \n# 仅注释\n"):
        empty = tmp_path / "empty.meta.yml"
        empty.write_text(body, encoding="utf-8")
        with pytest.raises(ValueError) as ei:
            load_inputs(str(empty), str(ok))
        assert str(empty) in str(ei.value)
    # clash 侧空文档同样抛错且指明 clash 路径
    empty_clash = tmp_path / "empty.yml"
    empty_clash.write_text("", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        load_inputs(str(ok), str(empty_clash))
    assert str(empty_clash) in str(ei.value)


def test_main_empty_yaml_file_returns_1(tmp_path, capsys):
    # main 捕获 load_inputs 的 ValueError：stderr 打印消息、返回 1（其余异常不扩捕获面）
    from probe_exits import main
    empty = tmp_path / "empty.meta.yml"
    empty.write_text("", encoding="utf-8")
    ok = tmp_path / "list.yml"
    ok.write_text("proxies: []\n", encoding="utf-8")
    rc = main(["--meta", str(empty), "--clash", str(ok)])
    assert rc == 1
    assert str(empty) in capsys.readouterr().err
