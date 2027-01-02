"""Probe report/engine/runner tests (offline fakes only)."""

import base64
import copy
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from nomorewalls.domain import countries
from nomorewalls.domain.constants import (
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    DEFAULT_UUID,
    DIRECT_POLICY,
    REGION_GROUP_NAME,
    REJECT_POLICY,
    SYNTHETIC_UUID,
)
from nomorewalls.infra.net import (
    HttpConnectError,
    HttpResponse,
    HttpStatusError,
    HttpTimeoutError,
)
from nomorewalls.infra.yamlio import dump_yaml, load_yaml
from nomorewalls.probe import engine as engine_module
from nomorewalls.probe import runner as runner_module
from nomorewalls.probe.attribution import Attribution, ProbeResult
from nomorewalls.probe.engine import ProbeEngine, _classify_reason, build_mihomo_config, parse_trace
from nomorewalls.probe.report import (
    OTHER_GROUP_NAME,
    UNKNOWN_GROUP_NAME,
    InvariantError,
    assert_invariants,
    build_country_groups,
    build_names,
    build_probe_artifacts,
    build_probe_configs,
    build_txt,
    filter_clash_indices,
    rebuild_groups,
    rename_nodes,
    to_share_links,
)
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


def _scenario():
    settings = Settings()
    nodes = [
        _ss("old-jp-c", "jp-c.example.com"),
        _ss("old-tw-b", "tw-b.example.com"),
        _ss("old-cn-a", "cn-a.example.com"),
        _ss("old-de-a", "de-a.example.com"),
        {
            "name": "old-jp-vless",
            "type": "vless",
            "server": "jp-dd.example.com",
            "port": 443,
            "uuid": "22222222-2222-3333-4444-555555555555",
            "network": "tcp",
            "tls": True,
        },
        _ss("old-jp-a", "jp-a.example.com"),
        _ss("old-tw-a", "tw-a.example.com"),
        _ss("old-cn-c", "cn-c.example.com"),
        _ss("old-zz-a", "zz-a.example.com"),
        _ss("old-jp-b", "jp-b.example.com"),
        _ss("old-tw-c", "tw-c.example.com"),
        _ss("old-cn-b", "cn-b.example.com"),
    ]
    attributions = [
        Attribution("JP", "exit"),
        Attribution("TW", "exit"),
        Attribution("CN", "exit"),
        Attribution("DE", "server"),
        Attribution("JP", "exit"),
        Attribution("JP", "exit"),
        Attribution("TW", "exit"),
        Attribution("CN", "exit"),
        Attribution(None, "unknown"),
        Attribution("JP", "exit"),
        Attribution("TW", "exit"),
        Attribution("CN", "exit"),
    ]
    names = build_names(nodes, attributions)
    entries = list(zip(nodes, attributions, names, strict=True))
    clash_indices = filter_clash_indices(nodes)
    region = REGION_GROUP_NAME
    meta_groups = [
        {"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": region, "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": "✅ 手动选择", "type": "select", "proxies": ["old-jp-a", DIRECT_POLICY]},
        {
            "name": AI_GROUP_NAME,
            "type": "url-test",
            "proxies": [REJECT_POLICY],
            "url": "https://www.google.com/",
            "interval": 300,
            "tolerance": 20,
        },
    ]
    clash_groups = [
        {"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": region, "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": "✅ 手动选择", "type": "select", "proxies": ["old-jp-a"]},
    ]
    rules = ["DOMAIN-SUFFIX,example.com,DIRECT", f"MATCH,{region}"]
    meta = {
        "mixed-port": 7890,
        "custom-meta": True,
        "proxies": nodes,
        "proxy-groups": meta_groups,
        "rules": rules,
    }
    clash = {
        "mixed-port": 7891,
        "custom-clash": True,
        "proxies": nodes,
        "proxy-groups": clash_groups,
        "rules": rules,
    }
    return settings, nodes, attributions, names, entries, clash_indices, meta, clash


def _by_name(groups, name):
    return next(group for group in groups if group["name"] == name)


# --- build_names / rename -------------------------------------------------


def test_build_names_buckets_prefixes_and_suffixes():
    _settings, nodes, _attrs, names, _entries, _idx, _meta, _clash = _scenario()
    by_old = dict(zip((n["name"] for n in nodes), names, strict=True))
    assert by_old["old-jp-a"] == "🇯🇵 日本-001"
    assert by_old["old-jp-b"] == "🇯🇵 日本-002"
    assert by_old["old-jp-c"] == "🇯🇵 日本-003"
    assert by_old["old-jp-vless"] == "🇯🇵 日本-004"
    # TW node names keep the 🇹🇼 flag prefix (group display is 🇨🇳 台湾).
    assert by_old["old-tw-a"] == "🇹🇼 台湾-001"
    assert by_old["old-tw-b"] == "🇹🇼 台湾-002"
    assert by_old["old-cn-a"] == "🇨🇳 中国-001"
    assert by_old["old-de-a"] == "🇩🇪 德国-001·未测"
    assert by_old["old-zz-a"] == "🌐 未知-001·未测"
    assert len(set(names)) == len(names)


def test_build_names_length_mismatch():
    with pytest.raises(ValueError, match="length mismatch"):
        build_names([_ss("a", "a.example.com")], [])


def test_rename_nodes_shallow_and_pure():
    node = _ss("old", "a.example.com")
    node["ws-opts"] = {"path": "/x"}
    renamed = rename_nodes([node], ["new"])
    assert renamed == [{**node, "name": "new"}]
    assert node["name"] == "old"
    assert renamed[0] is not node
    assert renamed[0]["ws-opts"] is node["ws-opts"]  # shallow top-level only
    with pytest.raises(ValueError, match="length mismatch"):
        rename_nodes([node], [])


def test_filter_clash_indices_excludes_vless():
    _s, nodes, _a, _n, _e, clash_indices, _m, _c = _scenario()
    assert [nodes[i]["name"] for i in clash_indices] == [n["name"] for n in nodes if n["type"] == "ss"]


# --- country groups -------------------------------------------------------


def test_build_country_groups_threshold_other_unknown_ai():
    settings, _nodes, _attrs, _names, entries, _idx, _meta, _clash = _scenario()
    groups = build_country_groups(entries, settings)
    assert [g["name"] for g in groups] == [
        AI_GROUP_NAME,
        AI_STABLE_GROUP_NAME,
        countries.group_name("JP"),
        countries.group_name("TW"),
        countries.group_name("CN"),
        OTHER_GROUP_NAME,
        UNKNOWN_GROUP_NAME,
    ]
    assert countries.group_name("TW") == "🇨🇳 台湾"
    assert countries.group_name("CN") == "🇨🇳 中国"
    ai_names = _by_name(groups, AI_GROUP_NAME)["proxies"]
    # CN excluded by probe_ai_excluded; unknown has no code; DE (server) kept.
    assert all("中国" not in name for name in ai_names)
    assert all("未知" not in name for name in ai_names)
    assert any("德国" in name for name in ai_names)
    jp = _by_name(groups, countries.group_name("JP"))
    assert jp["type"] == "url-test" and jp["tolerance"] == 20
    assert len(jp["proxies"]) == 4
    stable = _by_name(groups, AI_STABLE_GROUP_NAME)
    assert stable["type"] == "fallback" and "tolerance" not in stable
    assert stable["proxies"] == ai_names
    assert _by_name(groups, OTHER_GROUP_NAME)["proxies"] == ["🇩🇪 德国-001·未测"]


def test_build_country_groups_ai_reject_when_all_excluded():
    settings = Settings()
    entries = [
        (_ss("x", "cn.example.com"), Attribution("CN", "exit"), "🇨🇳 中国-001"),
        (_ss("y", "unk.example.com"), Attribution(None, "unknown"), "🌐 未知-001·未测"),
    ]
    groups = build_country_groups(entries, settings)
    assert _by_name(groups, AI_GROUP_NAME)["proxies"] == [REJECT_POLICY]


# --- rebuild_groups -------------------------------------------------------


def test_rebuild_groups_region_after_first_full_group():
    settings, _n, _a, _names, entries, _idx, meta, _c = _scenario()
    skeleton = [
        {"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": REGION_GROUP_NAME, "type": "select", "proxies": [DIRECT_POLICY]},
        {"name": "✅ 手动选择", "type": "select", "proxies": []},
        {"name": "\u267b 自动选择", "type": "url-test", "proxies": []},
    ]
    rebuilt = rebuild_groups(skeleton, entries, list(range(len(entries))), settings)
    names = [g["name"] for g in rebuilt]
    assert names.index(REGION_GROUP_NAME) == names.index("✅ 手动选择") + 1
    region = _by_name(rebuilt, REGION_GROUP_NAME)
    assert region["proxies"][:2] == [AI_GROUP_NAME, AI_STABLE_GROUP_NAME]
    assert _by_name(rebuilt, "\u267b 自动选择")["proxies"] == [e[2] for e in entries]
    assert "🇹🇼 台湾" not in names


def test_rebuild_groups_legacy_tw_remaps_to_other_when_small():
    settings = Settings()
    nodes = [_ss("old-tw", "tw.example.com"), _ss("old-jp-a", "jp-a.example.com")]
    attrs = [Attribution("TW", "exit"), Attribution("JP", "exit")]
    names = build_names(nodes, attrs)
    entries = list(zip(nodes, attrs, names, strict=True))
    skeleton = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": ["🇹🇼 台湾", "old-tw", "old-jp-a", DIRECT_POLICY],
        }
    ]
    snapshot = copy.deepcopy(skeleton)
    rebuilt = rebuild_groups(skeleton, entries, [0, 1], settings)
    functional = _by_name(rebuilt, "🚀 节点选择")
    assert functional["proxies"] == [OTHER_GROUP_NAME, names[0], names[1], DIRECT_POLICY]
    assert skeleton == snapshot  # inputs not mutated


def test_rebuild_groups_legacy_tw_remaps_to_group_when_built():
    settings, _n, _a, _names, entries, _idx, _m, _c = _scenario()
    skeleton = [{"name": "🚀 节点选择", "type": "select", "proxies": ["🇹🇼 台湾"]}]
    rebuilt = rebuild_groups(skeleton, entries, list(range(len(entries))), settings)
    assert _by_name(rebuilt, "🚀 节点选择")["proxies"] == [countries.group_name("TW")]


# --- assert_invariants ----------------------------------------------------


def test_assert_invariants_happy_path():
    settings, _n, _a, names, entries, clash_indices, meta, clash = _scenario()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    assert_invariants(meta_out, clash_out, entries, names, clash_indices, settings)
    # Top-level skeleton keys survive the shallow rebuild.
    assert meta_out["custom-meta"] is True
    assert clash_out["custom-clash"] is True
    assert "custom-clash" not in meta_out


def test_assert_invariants_duplicate_names_fails_rule2():
    settings, _n, _a, _names, entries, clash_indices, meta, clash = _scenario()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, list(_names), clash_indices, settings)
    bad_names = list(_names)
    bad_names[1] = bad_names[0]
    with pytest.raises(InvariantError, match="第2条"):
        assert_invariants(meta_out, clash_out, entries, bad_names, clash_indices, settings)


def test_assert_invariants_dangling_member_fails_rule3():
    settings, _n, _a, names, entries, clash_indices, meta, clash = _scenario()
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    broken = copy.deepcopy(meta_out)
    _by_name(broken["proxy-groups"], "🚀 节点选择")["proxies"].append("ghost-node")
    with pytest.raises(InvariantError, match="第3条"):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings)


# --- share links / txt ----------------------------------------------------


def test_to_share_links_and_build_txt():
    nodes = [
        _ss("ss one", "a.example.com"),
        {
            "name": "h",
            "type": "http",
            "server": "h.example.com",
            "port": 8080,
            "username": "u",
            "password": "p",
        },
        {"name": "bad", "type": "anytls", "server": "x.example.com", "port": 443, "password": "x"},
    ]
    links, dropped = to_share_links(nodes)
    assert len(dropped) == 1
    assert dropped[0][0] == "bad"
    assert dropped[0][1]
    assert len(links) == 2
    assert links[0].startswith("ss://")
    assert links[1] == "http://u:p@h.example.com:8080"
    txt, dropped2 = build_txt(nodes)
    assert dropped2 == dropped
    assert base64.b64decode(txt).decode("utf-8") == "\n".join(links)
    assert build_txt([]) == ("", [])


# --- artifacts ------------------------------------------------------------


def test_build_probe_artifacts():
    settings, _n, _a, names, entries, clash_indices, meta, clash = _scenario()
    artifacts = build_probe_artifacts(meta, clash, entries, names, clash_indices, settings)
    assert set(artifacts) == {
        "list.verified.meta.yml",
        "list.verified.yml",
        "list.verified.txt",
    }
    meta_out = load_yaml(artifacts["list.verified.meta.yml"])
    clash_out = load_yaml(artifacts["list.verified.yml"])
    assert isinstance(meta_out, dict) and isinstance(clash_out, dict)
    assert "🇹🇼 台湾" not in [g["name"] for g in meta_out["proxy-groups"]]
    assert countries.group_name("TW") in [g["name"] for g in meta_out["proxy-groups"]]
    assert meta_out["custom-meta"] is True and clash_out["custom-clash"] is True
    proxy_names = {p["name"] for p in meta_out["proxies"]}
    assert "🇹🇼 台湾-001" in proxy_names
    assert len(meta_out["proxies"]) == len(entries)
    assert len(clash_out["proxies"]) == len(clash_indices)
    assert "!!str" not in artifacts["list.verified.meta.yml"]
    assert artifacts["list.verified.txt"]


def test_probe_artifacts_prioritize_exit_verified_nodes():
    settings, _n, _a, names, entries, clash_indices, meta, clash = _scenario()
    artifacts = build_probe_artifacts(meta, clash, entries, names, clash_indices, settings)
    meta_out = load_yaml(artifacts["list.verified.meta.yml"])
    clash_out = load_yaml(artifacts["list.verified.yml"])

    # 稳定的出口优先：已确认出口的节点保持原相对顺序排前，
    # 服务器归属和未知归属保持原相对顺序排后。
    meta_exit_first = [0, 1, 2, 4, 5, 6, 7, 9, 10, 11, 3, 8]
    clash_exit_first = [0, 1, 2, 5, 6, 7, 9, 10, 11, 3, 8]
    expected_meta = [names[i] for i in meta_exit_first]
    expected_clash = [names[i] for i in clash_exit_first]

    assert [p["name"] for p in meta_out["proxies"]] == expected_meta
    assert [p["name"] for p in clash_out["proxies"]] == expected_clash
    assert _by_name(meta_out["proxy-groups"], "✅ 手动选择")["proxies"] == expected_meta
    assert _by_name(clash_out["proxy-groups"], "✅ 手动选择")["proxies"] == expected_clash
    assert _by_name(meta_out["proxy-groups"], AI_GROUP_NAME)["proxies"] == [names[i] for i in [0, 1, 4, 5, 6, 9, 10, 3]]
    assert _by_name(meta_out["proxy-groups"], countries.group_name("JP"))["proxies"] == [names[i] for i in [0, 4, 5, 9]]
    assert _by_name(clash_out["proxy-groups"], countries.group_name("JP"))["proxies"] == [names[i] for i in [0, 5, 9]]

    decoded = base64.b64decode(artifacts["list.verified.txt"]).decode("utf-8").splitlines()
    assert [unquote(line.split("#", 1)[1]) for line in decoded] == expected_meta


# --- engine ---------------------------------------------------------------


class FakeHttpClient:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def get(self, url, *, timeout=None, proxies=None, headers=None):
        self.calls.append({"url": url, "timeout": timeout, "proxies": proxies})
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _ok_response(loc="jp"):
    return HttpResponse(200, f"ip=203.0.113.5\nloc={loc}\n".encode(), {}, 1)


def test_build_mihomo_config_substitute_clean_alias_listener():
    node = {
        "name": "old",
        "type": "vmess",
        "server": "v.example.com",
        "port": 443,
        "uuid": DEFAULT_UUID,
        "sni": False,
        "servername": 123,
    }
    config = build_mihomo_config([node], 18000)
    assert config["allow-lan"] is False
    proxy = config["proxies"][0]
    assert proxy["uuid"] == SYNTHETIC_UUID
    assert "sni" not in proxy and "servername" not in proxy
    assert proxy["name"] == "probe-0000"
    assert config["listeners"] == [
        {
            "name": "probe-0000",
            "type": "socks",
            "port": 18000,
            "listen": "127.0.0.1",
            "proxy": "probe-0000",
        }
    ]
    assert node["uuid"] == DEFAULT_UUID and node["name"] == "old"


def test_parse_trace():
    assert parse_trace("ip=203.0.113.5\nloc=UK\n") == ProbeResult(True, "203.0.113.5", "GB", "")
    bad = parse_trace("nothing here")
    assert bad.ok is False and bad.reason == "parse" and bad.exit_ip is None


def test_classify_reason_five_values():
    assert _classify_reason(HttpTimeoutError("t")) == "timeout"
    assert _classify_reason(HttpStatusError(status_code=500, url="u")) == "http"
    assert _classify_reason(HttpConnectError("c")) == "connect"
    assert _classify_reason(TimeoutError()) == "timeout"
    assert _classify_reason(ConnectionError()) == "connect"
    assert _classify_reason(ValueError("bad trace")) == "parse"
    assert _classify_reason(RuntimeError("x")) == "protocol"


def test_probe_port_success_uses_scalar_timeout_and_socks_proxy():
    settings = Settings()
    client = FakeHttpClient([_ok_response("jp")])
    engine = ProbeEngine(settings, client)
    result = engine._probe_port(18000)
    assert result == ProbeResult(True, "203.0.113.5", "JP", "")
    call = client.calls[0]
    assert call["timeout"] == settings.probe_timeout
    assert call["proxies"] == {
        "http": "socks5h://127.0.0.1:18000",
        "https": "socks5h://127.0.0.1:18000",
    }


def test_probe_port_http_status_and_attempts_retry():
    settings = Settings(probe_attempts=2)
    client = FakeHttpClient([HttpResponse(500, b"err", {}, 1), HttpTimeoutError("t"), _ok_response("tw")])
    engine = ProbeEngine(settings, client)
    # First port burns both attempts (http then timeout) and reports last.
    result = engine._probe_port(18001)
    assert result.ok is False and result.reason == "timeout"
    assert engine._probe_port(18002).exit_country == "TW"


class FakeProc:
    def __init__(self, returncode=None):
        self._rc = returncode

    def poll(self):
        return self._rc


def test_wait_ready_all_ports(monkeypatch):
    seen = []

    def fake_connect(address, timeout=None):
        seen.append(address)
        return nullcontext()

    monkeypatch.setattr(engine_module.socket, "create_connection", fake_connect)
    ProbeEngine._wait_ready(FakeProc(), [18000, 18001], None, timeout_sec=1.0)
    assert seen == [("127.0.0.1", 18000), ("127.0.0.1", 18001)]


def test_wait_ready_process_exit_includes_log_tail(tmp_path, monkeypatch):
    log = tmp_path / "mihomo.log"
    log.write_text("fatal: bad config\n", encoding="utf-8")
    monkeypatch.setattr(engine_module.socket, "create_connection", lambda *a, **k: nullcontext())
    with pytest.raises(RuntimeError, match="fatal: bad config"):
        ProbeEngine._wait_ready(FakeProc(2), [18000], log, timeout_sec=1.0)


def test_wait_ready_timeout(monkeypatch):
    def refused(address, timeout=None):
        raise OSError("refused")

    monkeypatch.setattr(engine_module.socket, "create_connection", refused)
    with pytest.raises(RuntimeError, match="not ready"):
        ProbeEngine._wait_ready(FakeProc(), [18000], None, timeout_sec=0.05, poll_interval=0.01)


def test_mihomo_log_tail_seeks_last_64kb(tmp_path):
    log = tmp_path / "big.log"
    log.write_text("x" * 70000 + "TAIL-END", encoding="utf-8")
    tail = engine_module._mihomo_log_tail(log)
    assert len(tail) <= 2000
    assert tail.endswith("TAIL-END")


# --- run_probe ------------------------------------------------------------


class FakeEngine:
    def __init__(self, boom=False):
        self.boom = boom
        self.calls = []

    def probe_all(self, nodes):
        self.calls.append(len(nodes))
        if self.boom:
            raise RuntimeError("mihomo startup failed")
        results = []
        for node in nodes:
            server = str(node.get("server") or "")
            if server.startswith("tw-"):
                results.append(ProbeResult(True, "203.0.113.1", "TW", ""))
            elif server.startswith("cn-"):
                results.append(ProbeResult(True, "203.0.113.2", "CN", ""))
            elif server.startswith("jp-"):
                results.append(ProbeResult(True, "203.0.113.3", "JP", ""))
            else:
                results.append(ProbeResult(False, None, None, "connect"))
        return results


class FakeResolver:
    available = True

    def resolve_many(self, servers):
        return ["DE" if str(s).startswith("de-") else None for s in servers]


def _write_inputs(tmp_path: Path):
    settings, _n, _a, _names, _e, _idx, meta, clash = _scenario()
    input_dir = tmp_path / "input"
    input_dir.mkdir(parents=True, exist_ok=True)
    meta_path = input_dir / "list.meta.yml"
    clash_path = input_dir / "list.yml"
    meta_path.write_text(dump_yaml(meta), encoding="utf-8", newline="\n")
    clash_path.write_text(dump_yaml(clash), encoding="utf-8", newline="\n")
    return settings, meta_path, clash_path


def _clock():
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_run_probe_dry_run_writes_nothing(tmp_path, capsys):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "out"
    client = FakeHttpClient([])
    rc = runner_module.run_probe(
        settings,
        client,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        dry_run=True,
        probe_engine=FakeEngine(),
        server_resolver=FakeResolver(),
    )
    assert rc == 0
    assert not out_dir.exists()
    assert client.calls == []  # injected engine bypasses HttpClient
    out = capsys.readouterr().out
    assert "验证输入节点数: 12" in out
    assert "old-tw-a -> 🇹🇼 台湾-001 [exit]" in out
    assert "old-de-a ->" in out and "[server]" in out


def test_run_probe_real_write_three_files(tmp_path):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "out"
    rc = runner_module.run_probe(
        settings,
        FakeHttpClient([]),
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEngine(),
        server_resolver=FakeResolver(),
    )
    assert rc == 0
    assert sorted(p.name for p in out_dir.iterdir()) == [
        "list.verified.meta.yml",
        "list.verified.txt",
        "list.verified.yml",
    ]
    meta_out = load_yaml((out_dir / "list.verified.meta.yml").read_text(encoding="utf-8"))
    assert isinstance(meta_out, dict)
    assert len(meta_out["proxies"]) == 12
    assert "🇹🇼 台湾" not in [g["name"] for g in meta_out["proxy-groups"]]


def test_run_probe_empty_nodes_returns_1(tmp_path, capsys):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    meta_path.write_text(
        dump_yaml({"proxies": [], "proxy-groups": [], "rules": []}),
        encoding="utf-8",
        newline="\n",
    )
    out_dir = tmp_path / "out"
    rc = runner_module.run_probe(
        settings,
        FakeHttpClient([]),
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEngine(),
        server_resolver=FakeResolver(),
    )
    assert rc == 1
    assert not out_dir.exists()
    assert "验证输入节点数: 0" in capsys.readouterr().out


def test_run_probe_empty_file_returns_1(tmp_path, capsys):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    meta_path.write_text("", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = runner_module.run_probe(
        settings,
        FakeHttpClient([]),
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEngine(),
        server_resolver=FakeResolver(),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert not out_dir.exists()
    assert "list.meta.yml" in captured.err


def test_run_probe_assertion_failure_returns_1_no_write(tmp_path, capsys, monkeypatch):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "out"

    def boom(*args, **kwargs):
        raise AssertionError("§5.3 第2条违背: duplicate")

    monkeypatch.setattr(runner_module, "assert_invariants", boom)
    rc = runner_module.run_probe(
        settings,
        FakeHttpClient([]),
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=FakeEngine(),
        server_resolver=FakeResolver(),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert not out_dir.exists()
    assert "第2条" in captured.err
    assert "验证输入节点数: 12" in captured.out


def test_run_probe_engine_runtime_error_propagates(tmp_path):
    settings, meta_path, clash_path = _write_inputs(tmp_path)
    with pytest.raises(RuntimeError, match="mihomo startup failed"):
        runner_module.run_probe(
            settings,
            FakeHttpClient([]),
            _clock,
            meta_path=meta_path,
            clash_path=clash_path,
            out_dir=tmp_path / "out",
            probe_engine=FakeEngine(boom=True),
            server_resolver=FakeResolver(),
        )
