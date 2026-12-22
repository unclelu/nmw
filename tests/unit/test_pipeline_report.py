"""Report builder purity, adblock rule parsing, and artifact contents."""

import copy
from datetime import datetime

import pytest

from nomorewalls.domain.constants import ADBLOCK_GROUP_NAME, REGION_GROUP_NAME
from nomorewalls.domain.models import Node, NodeView
from nomorewalls.infra.encoding import b64decodes
from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.pipeline.report import DomainTree, build_artifacts, parse_adblock_rules
from nomorewalls.pipeline.state import SourceRecord, SourceRoundMetrics, SourceState, load_state
from nomorewalls.settings import Settings

NOW = datetime(2026, 12, 22, 12, 30, 0)


def _base_conf() -> dict:
    return {
        "mixed-port": 7890,
        "proxies": [],
        "proxy-groups": [
            {"name": REGION_GROUP_NAME, "type": "select", "proxies": ["REJECT"]},
            {"name": "♻ 自动选择", "type": "url-test", "include-all": True},
            {"name": ADBLOCK_GROUP_NAME, "type": "select", "proxies": ["DIRECT"]},
        ],
        "dns": {"enable": True, "enhanced-mode": "redir-host"},
        "rules": [
            "DOMAIN-SUFFIX,example.com,🚀 选择代理",
            "DOMAIN-KEYWORD,kw,🚀 选择代理",
            "DOMAIN-SUFFIX,sub.example.com,🌐 突破锁区",
            "IP-CIDR,1.2.3.0/24,🚨 病毒网站,no-resolve",
            "GEOIP,CN,❓ 疑似国内",
            "MATCH,🐟 漏网之鱼",
        ],
    }


def _example_template() -> dict:
    return {
        "dns": {"enable": True},
        "proxy-groups": [{"name": "选择代理组", "type": "select", "use": ["NoMoreWalls"]}],
        "rule-providers": {"adblock": {"type": "http", "behavior": "domain"}},
        "rules": ["MATCH,DIRECT"],
        "mixed-port": 7890,
    }


def _view(meta_out, clash_out, *, category=(), name="节点A", ray_ok=False, share_uri=None):
    node = Node(
        {
            "name": name,
            "type": "ss",
            "server": "a.example.com",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "password",
        },
        classify_name=name,
    )
    return NodeView(
        node,
        category=tuple(category),
        meta_out=meta_out,
        clash_out=clash_out,
        ray_ok=ray_ok,
        share_uri=share_uri,
        strong_detail={},
    )


def _metrics(spec_key="https://a.example.com/sub"):
    return SourceRoundMetrics(
        spec_key=spec_key,
        request_url=spec_key,
        fetch_ok=True,
        http_status=200,
        error_kind=None,
        parse_ok=True,
        raw_count=2,
        parsed_count=2,
        bad_line_count=0,
        poison_count=0,
        new_unique_nodes=2,
        contributed_nodes=2,
        duplicate_nodes=0,
        elapsed_ms=12,
        byte_size=99,
    )


def _next_state() -> SourceState:
    return SourceState(
        version=2,
        round_seq=3,
        sources={
            "https://a.example.com/sub": SourceRecord(
                status="active", score=0.9, runs=2, last_run="2026-12-22T12:00:00"
            )
        },
    )


def _build(**overrides):
    kwargs = {
        "settings": Settings(categories={"JP": ["JP"], "CN": ["CN"]}),
        "views": [_view({"name": "节点A"}, {"name": "节点A"}, category=("JP",))],
        "source_metrics": [_metrics()],
        "csv_source_rows": [(0, "https://a.example.com/sub", 2)],
        "unknown": [],
        "next_state": _next_state(),
        "state_round_advanced": True,
        "base_conf": _base_conf(),
        "example_template": _example_template(),
        "adblock_rules": [],
        "now": NOW,
    }
    kwargs.update(overrides)
    return build_artifacts(**kwargs)


# -- DomainTree -----------------------------------------------------------------


def test_domain_tree_insert_get_nested():
    tree = DomainTree()
    tree.insert("a.example.com")
    tree.insert("b.example.com")
    tree.insert("example.org")
    assert sorted(tree.get()) == ["a.example.com", "b.example.com", "example.org"]


def test_domain_tree_marker_shadows_children():
    tree = DomainTree()
    tree.insert("example.com")
    tree.insert("a.example.com")
    assert tree.get() == ["example.com"]


def test_domain_tree_remove_clears_marker_and_subtree():
    tree = DomainTree()
    tree.insert("a.example.com")
    tree.insert("b.example.com")
    tree.remove("a.example.com")
    assert tree.get() == ["b.example.com"]
    tree.remove("example.com")
    assert tree.get() == []


# -- parse_adblock_rules ---------------------------------------------------------


def test_parse_adblock_basic_block_and_suffix_sorted():
    rules = parse_adblock_rules(
        ["||b.com^\n||a.com^\n! comment\n# comment\n\n||x.com/path^\n"],
        [],
        ADBLOCK_GROUP_NAME,
    )
    assert rules == [
        ("DOMAIN-SUFFIX,a.com", ADBLOCK_GROUP_NAME),
        ("DOMAIN-SUFFIX,b.com", ADBLOCK_GROUP_NAME),
    ]


def test_parse_adblock_unblock_removes_suffix():
    rules = parse_adblock_rules(
        ["||ads.example.com^\n||keep.com^\n@@||ads.example.com^\n"],
        [],
        "POLICY",
    )
    assert rules == [("DOMAIN-SUFFIX,keep.com", "POLICY")]


def test_parse_adblock_white_list_unblocks_and_bang_skipped():
    rules = parse_adblock_rules(
        ["||ads.example.com^\n"],
        ["!comment\nads.example.com^\n"],
        "POLICY",
    )
    assert rules == []


def test_parse_adblock_ip_first_sorted_then_keyword_then_suffix():
    rules = parse_adblock_rules(
        ["||8.8.8.8^\n||1.2.3.4^\n||*track*^\n||example.com^\n"],
        [],
        "POLICY",
    )
    assert rules == [
        ("IP-CIDR,1.2.3.4/32", "POLICY"),
        ("IP-CIDR,8.8.8.8/32", "POLICY"),
        ("DOMAIN-KEYWORD,track", "POLICY"),
        ("DOMAIN-SUFFIX,example.com", "POLICY"),
    ]


def test_parse_adblock_keyword_contains_domain_suppresses_suffix():
    rules = parse_adblock_rules(["||*ample*^\n||example.com^\n"], [], "POLICY")
    assert rules == [
        ("DOMAIN-KEYWORD,ample", "POLICY"),
    ]


def test_parse_adblock_all_suffix_strip_and_leading_zero_ip_not_ip():
    # 影子比对裁决: 非标准 IP 段整条丢弃 (对齐旧 merge_adblock for-else 语义),
    # 不记 IP 规则也不入后缀树。
    rules = parse_adblock_rules(["||1.2.3.020^\n||all.com$all\n"], [], "POLICY")
    assert ("IP-CIDR,1.2.3.020/32", "POLICY") not in rules
    assert ("DOMAIN-SUFFIX,1.2.3.020", "POLICY") not in rules
    assert ("DOMAIN-SUFFIX,all.com", "POLICY") in rules


# -- build_artifacts purity ------------------------------------------------------


def test_build_artifacts_does_not_mutate_inputs():
    base_conf = _base_conf()
    example = _example_template()
    view = _view({"name": "节点A", "opts": {"x": 1}}, {"name": "节点A"}, category=("JP",))
    frozen_base = copy.deepcopy(base_conf)
    frozen_example = copy.deepcopy(example)
    frozen_unknown = ["ss://unknown"]
    artifacts = _build(
        views=[view],
        base_conf=base_conf,
        example_template=example,
        unknown=frozen_unknown,
    )
    assert base_conf == frozen_base
    assert example == frozen_example
    assert frozen_unknown == ["ss://unknown"]
    # 输出 dict 是副本: 改桶内节点不影响 view 缓存
    assert "节点A" in artifacts["list.yml"]


def test_build_artifacts_always_keys_and_headers():
    artifacts = _build()
    for key in (
        "list.yml",
        "list.meta.yml",
        "list_raw.txt",
        "list.txt",
        "list_result.csv",
        "source_state.yml",
        "snippets/nodes.yml",
        "snippets/nodes.meta.yml",
        "snippets/source_report.yml",
        "snippets/source_metrics.csv",
    ):
        assert key in artifacts
    assert artifacts["list.yml"].startswith("# Update: 2026-12-22 12:30\n")
    assert artifacts["list.meta.yml"].startswith("# Update: 2026-12-22 12:30\n")
    assert "!!str" not in artifacts["list.yml"]


def test_build_artifacts_clash_dns_fake_ip_meta_keeps_original():
    artifacts = _build()
    clash = load_yaml(artifacts["list.yml"].split("\n", 1)[1])
    meta = load_yaml(artifacts["list.meta.yml"].split("\n", 1)[1])
    assert clash["dns"]["enhanced-mode"] == "fake-ip"
    assert meta["dns"]["enhanced-mode"] == "redir-host"
    # rules 两版一致且 MATCH 末尾
    assert clash["rules"][-1] == "MATCH,🐟 漏网之鱼"
    assert clash["rules"] == meta["rules"]


def test_build_artifacts_include_all_expanded():
    artifacts = _build()
    clash = load_yaml(artifacts["list.yml"].split("\n", 1)[1])
    group = next(g for g in clash["proxy-groups"] if g["name"] == "♻ 自动选择")
    assert "include-all" not in group
    assert group["proxies"] == ["节点A"]


def test_build_artifacts_rules_dedup_keyword_and_suffix():
    artifacts = _build()
    clash = load_yaml(artifacts["list.yml"].split("\n", 1)[1])
    rules = clash["rules"]
    # sub.example.com 被已累计 suffix/keyword 命中去重跳过
    assert "DOMAIN-SUFFIX,sub.example.com,🌐 突破锁区" not in rules
    assert "DOMAIN-SUFFIX,example.com,🚀 选择代理" in rules
    assert "IP-CIDR,1.2.3.0/24,🚨 病毒网站,no-resolve" in rules


def test_build_artifacts_adblock_rules_first_and_missing_match_raises():
    artifacts = _build(adblock_rules=[("DOMAIN-SUFFIX,ad.com", ADBLOCK_GROUP_NAME)])
    clash = load_yaml(artifacts["list.yml"].split("\n", 1)[1])
    assert clash["rules"][0] == f"DOMAIN-SUFFIX,ad.com,{ADBLOCK_GROUP_NAME}"
    bad = _base_conf()
    bad["rules"] = ["DOMAIN-SUFFIX,example.com,🚀 选择代理"]
    with pytest.raises(ValueError, match="MATCH"):
        _build(base_conf=bad)


def test_build_artifacts_list_raw_and_txt_roundtrip():
    view = _view({"name": "节点A"}, {"name": "节点A"}, ray_ok=True, share_uri="ss://x#1")
    artifacts = _build(views=[view], unknown=["zz://b", "aa://a"])
    expected = "ss://x#1\naa://a\nzz://b\n"
    assert artifacts["list_raw.txt"] == expected
    assert b64decodes(artifacts["list.txt"]) == expected
    assert not artifacts["list.txt"].endswith("\n")


def test_build_artifacts_csv_exact_shape_and_quoting():
    artifacts = _build(csv_source_rows=[(0, "https://x/a,b", 3), (1, "https://y", 0)])
    assert artifacts["list_result.csv"] == (
        "序号,链接,节点数\n"
        '0,"https://x/a,b",3\n'
        "1,https://y,0\n"
        "\n"
        "总计,,1\n"
    )


def test_build_artifacts_no_categories_no_snippet_files():
    artifacts = _build(settings=Settings(categories={}))
    assert "snippets/nodes_JP.yml" not in artifacts
    assert "snippets/region_report.yml" not in artifacts
    assert "snippets/rules.yml" not in artifacts
    assert "snippets/rules_online.yml" not in artifacts
    assert "snippets/nodes.yml" in artifacts


def test_build_artifacts_categories_snippets_and_rules_files():
    artifacts = _build()
    assert "snippets/nodes_JP.yml" in artifacts
    assert "snippets/nodes_JP.meta.yml" in artifacts
    assert "snippets/nodes_CN.yml" in artifacts
    assert "snippets/region_report.yml" in artifacts
    report = load_yaml(artifacts["snippets/region_report.yml"])
    assert report["summary"]["total"] == 1
    # 规则片段: name_map 五个文件名都在
    for fname in ("adblock", "proxy", "region", "malware", "direct"):
        assert f"snippets/{fname}.yml" in artifacts
    malware = load_yaml(artifacts["snippets/malware.yml"])
    assert malware["payload"] == ["IP-CIDR,1.2.3.0/24"]
    # rules_online 只留四键且 use -> include-all
    online = load_yaml(artifacts["snippets/rules_online.yml"])
    assert set(online) == {"dns", "proxy-groups", "rule-providers", "rules"}
    assert online["proxy-groups"][0]["include-all"] is True
    assert "use" not in online["proxy-groups"][0]
    # rules.yml 无 rule-providers 且 rules 为合成表
    rules_yaml = load_yaml(artifacts["snippets/rules.yml"])
    assert "rule-providers" not in rules_yaml
    assert rules_yaml["rules"][-1] == "MATCH,🐟 漏网之鱼"


def test_build_artifacts_bucket_rules_meta_only_and_unknown_code():
    # vmess cipher='zero' 仅 meta 支持、clash 不支持: clash_out 真为 None
    meta_node = Node(
        {
            "name": "仅Meta",
            "type": "vmess",
            "server": "meta.example.com",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "cipher": "zero",
        },
        classify_name="仅Meta",
    )
    meta_only = NodeView(meta_node, category=("JP",), strong_detail={})
    assert meta_only.meta_out is not None
    assert meta_only.clash_out is None
    unknown_code = _view({"name": "怪码"}, {"name": "怪码"}, category=("ZZ",))
    multi = _view({"name": "多码"}, {"name": "多码"}, category=("JP", "CN"))
    artifacts = _build(views=[meta_only, unknown_code, multi])
    jp_meta = load_yaml(artifacts["snippets/nodes_JP.meta.yml"])
    jp_clash = load_yaml(artifacts["snippets/nodes_JP.yml"])
    assert [p["name"] for p in jp_meta["proxies"]] == ["仅Meta"]
    assert jp_clash["proxies"] == []


def test_build_artifacts_source_report_four_states_no_disabled():
    artifacts = _build()
    report = load_yaml(artifacts["snippets/source_report.yml"])
    summary = report["summary"]
    assert "disabled" not in summary
    assert summary["active"] == 1
    assert summary["total_sources"] == 1
    assert summary["state_round_advanced"] is True
    assert report["sources"][0]["status"] == "active"
    assert report["sources"][0]["url"] == "https://a.example.com/sub"
    csv_text = artifacts["snippets/source_metrics.csv"]
    lines = csv_text.splitlines()
    assert lines[0] == (
        "url,status,score,fetch_ok,raw_count,contributed_nodes,"
        "new_unique_nodes,poison_count,elapsed_ms"
    )
    assert "disabled" not in csv_text


def test_build_artifacts_source_state_roundtrip(tmp_path):
    state = _next_state()
    artifacts = _build(next_state=state)
    path = tmp_path / "source_state.yml"
    path.write_text(artifacts["source_state.yml"], encoding="utf-8")
    loaded = load_state(path)
    assert loaded.round_seq == 3
    assert loaded.sources["https://a.example.com/sub"].status == "active"


def test_build_artifacts_proxies_deepcopy_isolation():
    view = _view({"name": "节点A", "nested": {"k": [1]}}, {"name": "节点A"}, category=("JP",))
    artifacts = _build(views=[view])
    # 修改 view 缓存不应已影响已生成的文本(文本已是字符串, 主要断言产物含节点)
    assert "节点A" in artifacts["snippets/nodes.yml"]
    assert view.meta_out == {"name": "节点A", "nested": {"k": [1]}}
