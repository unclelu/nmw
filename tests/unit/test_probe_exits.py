"""Probe behavior tests migrated from the old tests/test_probe_exits.py.

Only cases not already covered by test_probe_report.py / test_probe_geo.py /
test_countries.py are ported here: the AttributionResolver.decide table,
build_names order-independence, Node.key field sensitivity, mihomo-config
deep-copy purity, parse_trace failure table, empty-engine fast path, the
clash filter mix (placeholder-UUID kept by type only), the Task7 six-node
fixture invariants 4/5/6 + rule_target + group ordering, txt literals,
fileio atomic-failure semantics (patching the internal helpers, per design
4.8 — mkstemp names are random), and Task9 run_probe scenarios asserted
against the *new* Chinese reconciliation format.
"""

import copy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from nomorewalls.domain.constants import (
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    DEFAULT_UUID,
    DIRECT_POLICY,
    REGION_GROUP_NAME,
    REJECT_POLICY,
)
from nomorewalls.domain.models import Node
from nomorewalls.infra import fileio as fileio_module
from nomorewalls.infra.fileio import PartialCommitError, commit_files_atomically
from nomorewalls.infra.yamlio import dump_yaml, load_yaml
from nomorewalls.probe.attribution import Attribution, AttributionResolver, ProbeResult
from nomorewalls.probe.engine import ProbeEngine, build_mihomo_config, parse_trace
from nomorewalls.probe.report import (
    OTHER_GROUP_NAME,
    UNKNOWN_GROUP_NAME,
    InvariantError,
    assert_invariants,
    build_country_groups,
    build_names,
    build_probe_configs,
    build_txt,
    clash_eligible,
    filter_clash_indices,
    rebuild_groups,
    rule_target,
    to_share_links,
)
from nomorewalls.probe.runner import load_inputs, run_probe
from nomorewalls.settings import Settings


def _ss(name: str, server: str, port: int = 443, **extra: Any) -> dict[str, Any]:
    node: dict[str, Any] = {
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": "aes-128-gcm",
        "password": "pw-" + name,
    }
    node.update(extra)
    return node


def _by_name(groups, name):
    return next(group for group in groups if group["name"] == name)


# --- AttributionResolver.decide table --------------------------------------


def test_decide_exit_wins_over_server():
    probe = ProbeResult(True, "203.0.113.1", "DE", "")
    assert AttributionResolver.decide(probe, "US") == Attribution("DE", "exit")


def test_decide_failed_probe_falls_back_to_server():
    probe = ProbeResult(False, None, None, "connect")
    assert AttributionResolver.decide(probe, "US") == Attribution("US", "server")


def test_decide_failed_and_no_server_is_unknown():
    probe = ProbeResult(False, None, None, "timeout")
    assert AttributionResolver.decide(probe, None) == Attribution(None, "unknown")


def test_decide_ok_without_exit_country_stays_exit_source():
    probe = ProbeResult(True, None, None, "")
    assert AttributionResolver.decide(probe, "US") == Attribution(None, "exit")


# --- build_names order independence ----------------------------------------


def test_build_names_independent_of_input_order():
    a = _ss("a", "a.example.com")
    b = _ss("b", "b.example.com")
    attrs = [Attribution("DE", "exit"), Attribution("DE", "exit")]
    forward = build_names([a, b], attrs)
    backward = build_names([b, a], list(reversed(attrs)))
    by_server_forward = {a["server"]: forward[0], b["server"]: forward[1]}
    by_server_backward = {b["server"]: backward[0], a["server"]: backward[1]}
    assert by_server_forward == by_server_backward
    # Server-sort assigns -001 to a.example.com regardless of input order.
    assert by_server_forward["a.example.com"].endswith("-001")
    assert by_server_forward["b.example.com"].endswith("-002")


def test_build_names_same_server_sorts_by_port():
    high = _ss("high", "same.example.com", port=8443)
    low = _ss("low", "same.example.com", port=443)
    attrs = [Attribution("JP", "exit"), Attribution("JP", "exit")]
    names = build_names([high, low], attrs)
    assert names[1].endswith("-001")  # port 443 first
    assert names[0].endswith("-002")


# --- Node.key field sensitivity --------------------------------------------


def _vless(name: str, **extra: Any) -> dict[str, Any]:
    node: dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": "v.example.com",
        "port": 443,
        "uuid": "22222222-2222-3333-4444-555555555555",
        "network": "tcp",
    }
    node.update(extra)
    return node


def test_node_key_ignores_name_only():
    assert Node(_ss("one", "a.example.com", password="pw")).key == Node(_ss("two", "a.example.com", password="pw")).key


def test_node_key_sensitive_to_identity_fields():
    base = _ss("x", "a.example.com")
    base["plugin-opts"] = {"mode": "websocket", "path": "/a"}
    changed_plugin = _ss("x", "a.example.com")
    changed_plugin["plugin-opts"] = {"mode": "websocket", "path": "/b"}
    assert Node(base).key != Node(changed_plugin).key

    ws_a = _vless("x", network="ws", **{"ws-opts": {"path": "/a"}})
    ws_b = _vless("x", network="ws", **{"ws-opts": {"path": "/b"}})
    assert Node(ws_a).key != Node(ws_b).key

    grpc_a = _vless("x", network="grpc", **{"grpc-opts": {"grpc-service-name": "svc-a"}})
    grpc_b = _vless("x", network="grpc", **{"grpc-opts": {"grpc-service-name": "svc-b"}})
    assert Node(grpc_a).key != Node(grpc_b).key


# --- mihomo config deep-copy purity ----------------------------------------


def test_build_mihomo_config_deep_copies_nested_and_no_tun():
    node = _vless(
        "old",
        network="ws",
        **{"ws-opts": {"path": "/x", "headers": {"Host": "h.example.com"}}},
    )
    snapshot = copy.deepcopy(node)
    config = build_mihomo_config([node], 18000)
    config["proxies"][0]["ws-opts"]["headers"]["Host"] = "mutated.example.com"
    config["proxies"][0]["ws-opts"]["path"] = "/mutated"
    assert node == snapshot  # original untouched, nested included
    assert "tun" not in config
    assert "external-controller" not in config
    assert config["allow-lan"] is False
    assert config["listeners"][0]["listen"] == "127.0.0.1"


# --- parse_trace failure table ---------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "ip=203.0.113.5\n",  # missing loc
        "ip=203.0.113.5\nloc=USA\n",  # 3-letter loc normalizes to None
        "ip=\nloc=JP\n",  # empty ip
        "loc=JP\n",  # missing ip
    ],
)
def test_parse_trace_failures_clear_fields(text):
    result = parse_trace(text)
    assert result.ok is False
    assert result.reason == "parse"
    assert result.exit_ip is None and result.exit_country is None


# --- ProbeEngine empty fast path -------------------------------------------


def test_probe_engine_empty_nodes_no_subprocess():
    spawned: list[Any] = []

    def bomb(*args, **kwargs):
        spawned.append(args)
        raise AssertionError("subprocess must not spawn for empty input")

    engine = ProbeEngine(Settings(), http_client=None, popen=bomb)
    assert engine.probe_all([]) == []
    assert spawned == []


def test_stop_logs_warning_when_terminate_fails(caplog):
    class BrokenProc:
        def poll(self):
            return None

        def terminate(self):
            raise RuntimeError("terminate refused")

    with caplog.at_level("WARNING"):
        ProbeEngine._stop(BrokenProc())
    assert "残留" in caplog.text
    assert "terminate refused" in caplog.text


def test_probe_config_independent_of_cwd(tmp_path, monkeypatch):
    node = _ss("cwd-node", "a.example.com")
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    monkeypatch.chdir(dir_a)
    first = build_mihomo_config([node], 18000)
    monkeypatch.chdir(dir_b)
    second = build_mihomo_config([node], 18000)
    assert first == second


# --- clash filter mix -------------------------------------------------------


def test_filter_clash_indices_deterministic_mix_and_purity():
    placeholder_vmess = {
        "name": "placeholder",
        "type": "vmess",
        "server": "vm.example.com",
        "port": 666,
        "uuid": DEFAULT_UUID,
        "cipher": "auto",
    }
    nodes = [
        _ss("ok-ss", "ok.example.com"),
        placeholder_vmess,
        _ss("loopback", "127.0.0.1"),
        _ss("lowport", "low.example.com", port=10),
        {"name": "anytls", "type": "anytls", "server": "a.example.com", "port": 443, "password": "x"},
    ]
    snapshot = copy.deepcopy(nodes)
    # Placeholder UUID alone never disqualifies: eligibility is by type/rules.
    assert clash_eligible(placeholder_vmess) is True
    assert filter_clash_indices(nodes) == [0, 1]
    assert nodes == snapshot


# --- Task7 six-node fixture -------------------------------------------------


def _t7_fixture():
    settings = Settings()
    nodes = [
        _ss("old-de", "de.example.com"),
        _ss("old-us", "us.example.com"),
        _ss("old-cn", "cn.example.com"),
        {
            "name": "old-tw",
            "type": "vmess",
            "server": "tw.example.com",
            "port": 443,
            "uuid": DEFAULT_UUID,
            "cipher": "auto",
        },
        _ss("old-nl", "nl.example.com"),
        _ss("old-zz", "zz.example.com"),
    ]
    attributions = [
        Attribution("DE", "exit"),
        Attribution("US", "exit"),
        Attribution("CN", "server"),
        Attribution("TW", "exit"),
        Attribution("NL", "exit"),
        Attribution(None, "unknown"),
    ]
    names = build_names(nodes, attributions)
    entries = list(zip(nodes, attributions, names, strict=True))
    clash_indices = filter_clash_indices(nodes)
    skeleton = [
        {"name": "🚀 节点选择", "type": "select", "proxies": ["🇹🇼 台湾", DIRECT_POLICY]},
        {"name": REGION_GROUP_NAME, "type": "select", "proxies": [DIRECT_POLICY]},
        {
            "name": AI_GROUP_NAME,
            "type": "url-test",
            "proxies": [REJECT_POLICY],
            "custom-marker": "keep-me",
            "url": "https://www.google.com/",
            "interval": 300,
            "tolerance": 20,
        },
    ]
    rules = [f"MATCH,{REGION_GROUP_NAME}"]
    meta = {"proxies": nodes, "proxy-groups": copy.deepcopy(skeleton), "rules": list(rules)}
    clash = {"proxies": nodes, "proxy-groups": copy.deepcopy(skeleton), "rules": list(rules)}
    return settings, nodes, attributions, names, entries, clash_indices, skeleton, meta, clash


def test_t7_six_invariants_pass_and_tw_merged_to_other():
    settings, _n, _a, names, entries, clash_indices, skeleton, meta, clash = _t7_fixture()
    snapshot = copy.deepcopy(skeleton)
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    assert_invariants(meta_out, clash_out, entries, names, clash_indices, settings)
    group_names = [g["name"] for g in meta_out["proxy-groups"]]
    assert "🇹🇼 台湾" not in group_names  # legacy group name never survives
    # All codes are singletons (< threshold 3): TW lands in OTHER, not 🇨🇳 台湾.
    tw_name = next(name for name in names if name.startswith("🇹🇼"))
    assert tw_name in _by_name(meta_out["proxy-groups"], OTHER_GROUP_NAME)["proxies"]
    assert skeleton == snapshot  # rebuild does not mutate the skeleton
    # Final order: functional groups, then AI, AI稳定， then country groups.
    assert group_names == [
        "🚀 节点选择",
        REGION_GROUP_NAME,
        AI_GROUP_NAME,
        AI_STABLE_GROUP_NAME,
        OTHER_GROUP_NAME,
        UNKNOWN_GROUP_NAME,
    ]
    # Region selector recomputed from the generated country groups.
    region = _by_name(meta_out["proxy-groups"], REGION_GROUP_NAME)
    assert region["proxies"] == [
        AI_GROUP_NAME,
        AI_STABLE_GROUP_NAME,
        OTHER_GROUP_NAME,
        UNKNOWN_GROUP_NAME,
    ]
    # Skeleton AI group keeps its custom fields, members recomputed.
    ai = _by_name(meta_out["proxy-groups"], AI_GROUP_NAME)
    assert ai["custom-marker"] == "keep-me"
    assert "🇨🇳 中国" not in " ".join(ai["proxies"])  # CN excluded from AI


def test_t7_wrong_country_group_caught_by_invariant6():
    settings, _n, _a, names, entries, clash_indices, _sk, meta, clash = _t7_fixture()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    broken = copy.deepcopy(meta_out)
    tw_name = next(name for name in names if name.startswith("🇹🇼"))
    _by_name(broken["proxy-groups"], OTHER_GROUP_NAME)["proxies"].remove(tw_name)
    _by_name(broken["proxy-groups"], UNKNOWN_GROUP_NAME)["proxies"].append(tw_name)
    with pytest.raises(InvariantError, match="第6条"):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings)


def test_t7_clash_alien_identity_caught_by_invariant4():
    settings, _n, _a, names, entries, clash_indices, _sk, meta, clash = _t7_fixture()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    broken = copy.deepcopy(clash_out)
    broken["proxies"][0] = {**broken["proxies"][0], "server": "alien.example.com"}
    with pytest.raises(InvariantError, match="第4条"):
        assert_invariants(meta_out, broken, entries, names, clash_indices, settings)


def test_t7_dangling_rule_target_caught_by_invariant5():
    settings, _n, _a, names, entries, clash_indices, _sk, meta, clash = _t7_fixture()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    broken = copy.deepcopy(meta_out)
    broken["rules"] = list(broken["rules"]) + ["MATCH,🗺️ 不存在组"]
    with pytest.raises(InvariantError, match="第5条"):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings)


def test_t7_ai_excludes_restricted_countries():
    settings = Settings()
    nodes = [_ss("old-de", "de.example.com"), _ss("old-by", "by.example.com"), _ss("old-pk", "pk.example.com")]
    attrs = [Attribution("DE", "exit"), Attribution("BY", "exit"), Attribution("PK", "server")]
    names = build_names(nodes, attrs)
    entries = list(zip(nodes, attrs, names, strict=True))
    groups = build_country_groups(entries, settings)
    ai_members = _by_name(groups, AI_GROUP_NAME)["proxies"]
    assert ai_members == [names[0]]  # only DE; BY/PK are AI-excluded codes


def test_t7_ai_empty_keeps_skeleton_with_reject():
    settings = Settings()
    nodes = [_ss("old-cn", "cn.example.com"), _ss("old-zz", "zz.example.com")]
    attrs = [Attribution("CN", "exit"), Attribution(None, "unknown")]
    names = build_names(nodes, attrs)
    entries = list(zip(nodes, attrs, names, strict=True))
    skeleton = [
        {
            "name": AI_GROUP_NAME,
            "type": "url-test",
            "proxies": ["custom-marker-member"],
            "custom-marker": "keep-me",
        }
    ]
    rebuilt = rebuild_groups(skeleton, entries, [0, 1], settings)
    ai = _by_name(rebuilt, AI_GROUP_NAME)
    assert ai["proxies"] == [REJECT_POLICY]  # CN excluded + unknown has no code
    assert ai["custom-marker"] == "keep-me"  # skeleton fields survive
    assert _by_name(rebuilt, AI_STABLE_GROUP_NAME)["proxies"] == [REJECT_POLICY]


def test_t7_all_singletons_group_order_and_other_ordering():
    settings = Settings()
    codes = ["US", "TW", "DE", "CN", "NL"]
    nodes = [_ss(f"old-{c.lower()}", f"{c.lower()}.example.com") for c in codes]
    attrs = [Attribution(code, "exit") for code in codes]
    names = build_names(nodes, attrs)
    entries = list(zip(nodes, attrs, names, strict=True))
    groups = build_country_groups(entries, settings)
    assert [g["name"] for g in groups] == [
        AI_GROUP_NAME,
        AI_STABLE_GROUP_NAME,
        OTHER_GROUP_NAME,
    ]
    # verified_priority order (JP,US,HK,TW,SG,CA,FR,GB,KR,DE,CN,RU) then sorted NL.
    name_by_code = dict(zip(codes, names, strict=True))
    other = _by_name(groups, OTHER_GROUP_NAME)
    assert other["proxies"] == [name_by_code[c] for c in ["US", "TW", "DE", "CN", "NL"]]
    assert other["type"] == "url-test"
    assert other["url"] == "https://www.google.com/"
    assert other["interval"] == 300 and other["tolerance"] == 20
    # AI keeps entry order minus excluded CN.
    assert _by_name(groups, AI_GROUP_NAME)["proxies"] == [name_by_code[c] for c in ["US", "TW", "DE", "NL"]]


def test_t7_rebuild_subset_only_generates_its_own_groups():
    settings, _n, _a, _names, entries, _idx, skeleton, _m, _c = _t7_fixture()
    nl_index = next(i for i, e in enumerate(entries) if e[1].country_code == "NL")
    rebuilt = rebuild_groups(skeleton, entries, [nl_index], settings)
    names = [g["name"] for g in rebuilt]
    assert OTHER_GROUP_NAME in names
    assert UNKNOWN_GROUP_NAME not in names
    assert "🇨🇳 台湾" not in names


# --- rule_target ------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("MATCH, 🚀 选择代理", "🚀 选择代理"),
        ("MATCH,🚀 选择代理", "🚀 选择代理"),
        ("DOMAIN-SUFFIX,example.com,🚀 节点选择", "🚀 节点选择"),
        ("IP-CIDR,1.2.3.0/24,DIRECT", DIRECT_POLICY),
        ("MATCH", ""),
        ("DOMAIN,example.com", ""),
    ],
)
def test_rule_target_cases(rule, expected):
    assert rule_target(rule) == expected


# --- txt literals -----------------------------------------------------------


def test_txt_drops_anytls_only_node():
    anytls = {"name": "a", "type": "anytls", "server": "x.example.com", "port": 443, "password": "x"}
    txt, dropped = build_txt([anytls])
    assert txt == ""
    assert len(dropped) == 1
    assert dropped[0][0] == "a"
    assert dropped[0][1]
    links, dropped2 = to_share_links([anytls])
    assert links == []
    assert dropped2 == dropped


def test_txt_http_anonymous_has_no_fragment_or_credentials():
    http_node = {"name": "h", "type": "http", "server": "h.example.com", "port": 8080}
    links, dropped = to_share_links([http_node])
    assert dropped == []
    assert links == ["http://h.example.com:8080"]
    assert "#" not in links[0] and "@" not in links[0]


# --- fileio atomicity (design 4.8: patch internal helper, not ".tmp") ------


def _leftover_tmps(directory: Path) -> list[Path]:
    return [p for p in directory.iterdir() if ".tmp" in p.name]


def test_atomic_commit_success_replaces_all_no_tmp_no_cr(tmp_path):
    p1 = tmp_path / "a.yml"
    p2 = tmp_path / "b.yml"
    p1.write_text("old-a\n", encoding="utf-8")
    p2.write_text("old-b\n", encoding="utf-8")
    commit_files_atomically({p1: "new-a\n", p2: b"new-b\n"})
    assert p1.read_text(encoding="utf-8") == "new-a\n"
    assert p2.read_text(encoding="utf-8") == "new-b\n"
    assert "\r" not in p1.read_text(encoding="utf-8")
    assert _leftover_tmps(tmp_path) == []


def test_atomic_commit_staging_failure_leaves_originals(tmp_path, monkeypatch):
    p1 = tmp_path / "a.yml"
    p2 = tmp_path / "b.yml"
    p1.write_text("old-a\n", encoding="utf-8")
    p2.write_text("old-b\n", encoding="utf-8")
    real_stage = fileio_module._stage_temp_file
    calls = {"n": 0}

    def flaky_stage(target, content):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full while staging")
        return real_stage(target, content)

    monkeypatch.setattr(fileio_module, "_stage_temp_file", flaky_stage)
    with pytest.raises(OSError, match="disk full"):
        commit_files_atomically({p1: "new-a\n", p2: "new-b\n"})
    assert p1.read_text(encoding="utf-8") == "old-a\n"
    assert p2.read_text(encoding="utf-8") == "old-b\n"
    assert _leftover_tmps(tmp_path) == []


def test_atomic_commit_replace_failure_leaves_originals(tmp_path, monkeypatch):
    p1 = tmp_path / "a.yml"
    p2 = tmp_path / "b.yml"
    p1.write_text("old-a\n", encoding="utf-8")
    p2.write_text("old-b\n", encoding="utf-8")

    def boom(tmp, target):
        raise OSError("replace denied")

    monkeypatch.setattr(fileio_module, "_replace_with_retry", boom)
    with pytest.raises(OSError, match="replace denied"):
        commit_files_atomically({p1: "new-a\n", p2: "new-b\n"})
    assert p1.read_text(encoding="utf-8") == "old-a\n"
    assert p2.read_text(encoding="utf-8") == "old-b\n"
    assert _leftover_tmps(tmp_path) == []


def test_atomic_commit_second_replace_failure_is_partial(tmp_path, monkeypatch):
    p1 = tmp_path / "a.yml"
    p2 = tmp_path / "b.yml"
    p1.write_text("old-a\n", encoding="utf-8")
    p2.write_text("old-b\n", encoding="utf-8")
    real_replace = fileio_module._replace_with_retry
    calls = {"n": 0}

    def flaky_replace(tmp, target):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("replace denied mid-commit")
        return real_replace(tmp, target)

    monkeypatch.setattr(fileio_module, "_replace_with_retry", flaky_replace)
    with pytest.raises(PartialCommitError, match="replace denied mid-commit") as ei:
        commit_files_atomically({p1: "new-a\n", p2: "new-b\n"})
    assert ei.value.replaced == [p1]
    assert ei.value.pending == [p2]
    assert isinstance(ei.value.original, OSError)
    assert p1.read_text(encoding="utf-8") == "new-a\n"
    assert p2.read_text(encoding="utf-8") == "old-b\n"
    assert _leftover_tmps(tmp_path) == []


# --- Task9 run_probe scenarios (new reconciliation format) ------------------


class FakeEnginePreset:
    """Preset-length engine double (length-checked, like the old FakeEngine)."""

    def __init__(self, results):
        self.results = list(results)
        self.calls: list[int] = []

    def probe_all(self, nodes):
        self.calls.append(len(nodes))
        assert len(nodes) == len(self.results), "preset/engine length mismatch"
        return list(self.results)


class FakeResolver:
    def __init__(self, mapping=None, available=True):
        self.mapping = dict(mapping or {})
        self.available = available

    def resolve_many(self, servers):
        return [self.mapping.get(str(s)) for s in servers]


def _clock():
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


def _skeleton():
    return [
        {"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": REGION_GROUP_NAME, "type": "select", "proxies": [DIRECT_POLICY]},
    ]


def _write_case(tmp_path: Path, nodes, *, skeleton=None, rules=None):
    groups = skeleton if skeleton is not None else _skeleton()
    rule_list = rules if rules is not None else [f"MATCH,{REGION_GROUP_NAME}"]
    meta = {"proxies": nodes, "proxy-groups": copy.deepcopy(groups), "rules": list(rule_list)}
    clash = {"proxies": nodes, "proxy-groups": copy.deepcopy(groups), "rules": list(rule_list)}
    meta_path = tmp_path / "list.meta.yml"
    clash_path = tmp_path / "list.yml"
    meta_path.write_text(dump_yaml(meta), encoding="utf-8", newline="\n")
    clash_path.write_text(dump_yaml(clash), encoding="utf-8", newline="\n")
    return meta_path, clash_path


def _t9_nodes():
    return [
        _ss("old-de-0", "de0.example.com", password="pw-de-secret-old"),
        _ss("old-us-0", "us0.example.com", password="pw-us-secret-old"),
        _ss("old-zz-0", "zz0.example.com", password="pw-zz-secret-old"),
    ]


def _t9_results():
    return [
        ProbeResult(True, "203.0.113.9", "DE", ""),
        ProbeResult(False, None, None, "connect"),
        ProbeResult(False, None, None, "timeout"),
    ]


def _t9_resolver():
    return FakeResolver({"de0.example.com": "US", "us0.example.com": "US", "zz0.example.com": None})


def test_run_probe_end_to_end_mismatch_and_secrets_hidden(tmp_path, capsys):
    meta_path, clash_path = _write_case(tmp_path, _t9_nodes())
    out_dir = tmp_path / "out"
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEnginePreset(_t9_results()),
        server_resolver=_t9_resolver(),
    )
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out
    assert "验证输入节点数: 3（出口归属 1，服务器归属 1，未知归属 1）" in out
    assert "txt 丢弃数: 0" in out
    assert "出口/服务器国家不一致数: 1" in out
    assert "GeoIP 数据库: ok" in out
    assert "connect=1" in out and "timeout=1" in out
    assert "->" not in out  # mapping lines are dry-run only
    for secret in ("pw-de-secret-old", "pw-us-secret-old", "pw-zz-secret-old"):
        assert secret not in out and secret not in captured.err

    meta_out = load_yaml((out_dir / "list.verified.meta.yml").read_text(encoding="utf-8"))
    names = {p["server"]: p["name"] for p in meta_out["proxies"]}
    assert names["de0.example.com"] == "🇩🇪 德国-001"
    assert names["us0.example.com"] == "🇺🇸 美国-001·未测"
    assert names["zz0.example.com"] == "🌐 未知-001·未测"
    # OTHER ordering follows verified_priority (US before DE).
    other = _by_name(meta_out["proxy-groups"], OTHER_GROUP_NAME)
    assert other["proxies"] == ["🇺🇸 美国-001·未测", "🇩🇪 德国-001"]
    ai = _by_name(meta_out["proxy-groups"], AI_GROUP_NAME)
    assert set(ai["proxies"]) == {"🇩🇪 德国-001", "🇺🇸 美国-001·未测"}
    assert (out_dir / "list.verified.yml").is_file()
    assert (out_dir / "list.verified.txt").is_file()


def test_run_probe_all_fail_still_generates(tmp_path):
    meta_path, clash_path = _write_case(tmp_path, _t9_nodes()[:2])
    out_dir = tmp_path / "out"
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEnginePreset(
            [ProbeResult(False, None, None, "timeout"), ProbeResult(False, None, None, "timeout")]
        ),
        server_resolver=FakeResolver({"de0.example.com": "DE", "us0.example.com": "US"}),
    )
    assert rc == 0
    meta_out = load_yaml((out_dir / "list.verified.meta.yml").read_text(encoding="utf-8"))
    assert all(p["name"].endswith("·未测") for p in meta_out["proxies"])


def test_run_probe_geoip_missing_unknown_numbering_by_server(tmp_path, capsys):
    nodes = [_ss("old-us", "us.example.com"), _ss("old-hk", "hk.example.com")]
    meta_path, clash_path = _write_case(tmp_path, nodes)
    out_dir = tmp_path / "out"
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEnginePreset(
            [ProbeResult(False, None, None, "connect"), ProbeResult(False, None, None, "connect")]
        ),
        server_resolver=FakeResolver({}, available=False),
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "GeoIP 数据库: missing" in out
    assert "未知归属 2" in out
    meta_out = load_yaml((out_dir / "list.verified.meta.yml").read_text(encoding="utf-8"))
    names = {p["server"]: p["name"] for p in meta_out["proxies"]}
    assert names["hk.example.com"] == "🌐 未知-001·未测"  # hk sorts before us
    assert names["us.example.com"] == "🌐 未知-002·未测"


def test_run_probe_limit_slices_first_n(tmp_path):
    meta_path, clash_path = _write_case(tmp_path, _t9_nodes())
    out_dir = tmp_path / "out"
    engine = FakeEnginePreset(_t9_results()[:2])
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        limit=2,
        probe_engine=engine,
        server_resolver=_t9_resolver(),
    )
    assert rc == 0
    assert engine.calls == [2]
    meta_out = load_yaml((out_dir / "list.verified.meta.yml").read_text(encoding="utf-8"))
    assert len(meta_out["proxies"]) == 2


def test_run_probe_dry_run_mapping_lines_and_no_secrets(tmp_path, capsys):
    meta_path, clash_path = _write_case(tmp_path, _t9_nodes())
    out_dir = tmp_path / "out"
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        dry_run=True,
        probe_engine=FakeEnginePreset(_t9_results()),
        server_resolver=_t9_resolver(),
    )
    assert rc == 0
    assert not out_dir.exists()
    out = capsys.readouterr().out
    assert "old-de-0 -> 🇩🇪 德国-001 [exit]" in out
    assert "old-us-0 -> 🇺🇸 美国-001·未测 [server]" in out
    assert "old-zz-0 -> 🌐 未知-001·未测 [unknown]" in out
    assert "pw-de-secret-old" not in out


def test_run_probe_dangling_rule_refuses_write(tmp_path, capsys):
    # Skeleton without the region group: MATCH target never resolves (§5.3 第5条）.
    skeleton = [{"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]}]
    meta_path, clash_path = _write_case(tmp_path, _t9_nodes(), skeleton=skeleton)
    out_dir = tmp_path / "out"
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEnginePreset(_t9_results()),
        server_resolver=_t9_resolver(),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert not out_dir.exists()
    assert "第5条" in captured.err
    assert "验证输入节点数: 3" in captured.out


def test_load_inputs_empty_and_comment_only_raise_with_path(tmp_path):
    ok_path = tmp_path / "list.yml"
    ok_path.write_text(dump_yaml({"proxies": []}), encoding="utf-8")
    empty_meta = tmp_path / "list.meta.yml"
    empty_meta.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="list\\.meta\\.yml"):
        load_inputs(empty_meta, ok_path)
    empty_meta.write_text("# only a comment\n", encoding="utf-8")
    with pytest.raises(ValueError, match="list\\.meta\\.yml"):
        load_inputs(empty_meta, ok_path)
    missing = tmp_path / "nope.meta.yml"
    with pytest.raises(ValueError, match="nope\\.meta\\.yml"):
        load_inputs(missing, ok_path)
