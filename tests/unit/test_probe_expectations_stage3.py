"""Stage 3 expectation-model tests: tamper detection, old-name mapping, D1.

The build records per-group member expectations while building; the
invariant check compares artifacts against that table instead of
recomputing expectations independently. Tampering with any group kind
(country / AI / AI-stable / region / functional) must raise
InvariantError, and duplicate group names must be rejected.
"""

import copy
from datetime import datetime, timezone
from typing import Any, Literal

import pytest

from nomorewalls.domain import countries
from nomorewalls.domain.constants import (
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    DIRECT_POLICY,
    REGION_GROUP_NAME,
    REJECT_POLICY,
)
from nomorewalls.infra.yamlio import dump_yaml
from nomorewalls.probe import runner as runner_module
from nomorewalls.probe.attribution import Attribution, ProbeResult
from nomorewalls.probe.report import (
    InvariantError,
    assert_invariants,
    build_names,
    build_probe_configs_with_expectations,
    filter_clash_indices,
    rebuild_groups,
)
from nomorewalls.settings import Settings


def _ss(name: str, server: str, **extra: Any) -> dict[str, Any]:
    node: dict[str, Any] = {
        "name": name,
        "type": "ss",
        "server": server,
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "pw-" + name,
    }
    node.update(extra)
    return node


def _scenario():
    settings = Settings()
    nodes = [
        _ss("old-jp-a", "jp-a.example.com"),
        _ss("old-jp-b", "jp-b.example.com"),
        _ss("old-jp-c", "jp-c.example.com"),
        _ss("old-cn-a", "cn-a.example.com"),
        _ss("old-cn-b", "cn-b.example.com"),
        _ss("old-cn-c", "cn-c.example.com"),
        _ss("old-zz-a", "zz-a.example.com"),
    ]
    attributions = [
        Attribution("JP", "exit"),
        Attribution("JP", "exit"),
        Attribution("JP", "exit"),
        Attribution("CN", "exit"),
        Attribution("CN", "exit"),
        Attribution("CN", "exit"),
        Attribution(None, "unknown"),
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
        "proxies": nodes,
        "proxy-groups": meta_groups,
        "rules": rules,
    }
    clash = {
        "mixed-port": 7891,
        "proxies": nodes,
        "proxy-groups": clash_groups,
        "rules": rules,
    }
    return settings, nodes, names, entries, clash_indices, meta, clash


def _build():
    settings, _nodes, names, entries, clash_indices, meta, clash = _scenario()
    meta_out, clash_out, expectations = build_probe_configs_with_expectations(
        meta, clash, entries, names, clash_indices, settings
    )
    return settings, names, entries, clash_indices, meta_out, clash_out, expectations


def _group(cfg: dict[str, Any], name: str) -> dict[str, Any]:
    return next(group for group in cfg["proxy-groups"] if group["name"] == name)


def test_normal_build_passes_expectation_check():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    # The expectation table covers all five group kinds for both versions.
    kinds = {(exp.version, exp.kind) for exp in expectations}
    for kind in ("country", "ai", "ai_stable", "region", "functional"):
        assert ("meta", kind) in kinds, kind
        assert ("clash", kind) in kinds, kind
    assert_invariants(meta_out, clash_out, entries, names, clash_indices, settings, expectations)


def test_tampered_country_group_member_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(meta_out)
    jp = _group(broken, countries.group_name("JP"))
    jp["proxies"] = jp["proxies"][:-1]
    with pytest.raises(InvariantError):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings, expectations)


def test_tampered_ai_group_member_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(meta_out)
    ai = _group(broken, AI_GROUP_NAME)
    # Add a CN node the builder excluded from AI (still resolves as a proxy).
    ai["proxies"] = [*ai["proxies"], _group(broken, countries.group_name("CN"))["proxies"][0]]
    with pytest.raises(InvariantError):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings, expectations)


def test_tampered_ai_stable_group_member_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(clash_out)
    stable = _group(broken, AI_STABLE_GROUP_NAME)
    stable["proxies"] = stable["proxies"][1:]
    with pytest.raises(InvariantError):
        assert_invariants(meta_out, broken, entries, names, clash_indices, settings, expectations)


def test_tampered_region_group_member_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(meta_out)
    region = _group(broken, REGION_GROUP_NAME)
    region["proxies"] = [p for p in region["proxies"] if p != countries.group_name("JP")]
    with pytest.raises(InvariantError):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings, expectations)


def test_tampered_functional_group_member_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(clash_out)
    manual = _group(broken, "✅ 手动选择")
    manual["proxies"] = manual["proxies"][:-1]
    with pytest.raises(InvariantError):
        assert_invariants(meta_out, broken, entries, names, clash_indices, settings, expectations)


def test_duplicate_group_name_fails():
    settings, names, entries, clash_indices, meta_out, clash_out, expectations = _build()
    broken = copy.deepcopy(meta_out)
    broken["proxy-groups"].append(copy.deepcopy(_group(broken, countries.group_name("JP"))))
    with pytest.raises(InvariantError):
        assert_invariants(broken, clash_out, entries, names, clash_indices, settings, expectations)


# --- old-name mapping (中20 repros) ------------------------------------------


def _entry(
    old_name: str,
    server: str,
    code: str | None,
    source: Literal["exit", "server", "unknown"],
    new_name: str,
):
    return (_ss(old_name, server), Attribution(code, source), new_name)


def test_rebuild_ambiguous_old_name_in_subset_is_dropped(caplog):
    settings = Settings()
    entries = [
        _entry("dup", "jp-a.example.com", "JP", "exit", "🇯🇵 日本-001"),
        _entry("dup", "cn-a.example.com", "CN", "exit", "🇨🇳 中国-001"),
    ]
    skeleton = [{"name": "🚀 节点选择", "type": "select", "proxies": ["dup", DIRECT_POLICY]}]
    rebuilt = rebuild_groups(skeleton, entries, [0, 1], settings)
    mapped = _group({"proxy-groups": rebuilt}, "🚀 节点选择")["proxies"]
    # Two in-subset nodes share the old name: the reference is ambiguous,
    # so the member is dropped rather than pointing at the first twin.
    assert mapped == [DIRECT_POLICY]
    assert "重名" in caplog.text


def test_rebuild_old_name_maps_to_in_subset_twin():
    settings = Settings()
    entries = [
        _entry("dup", "jp-a.example.com", "JP", "exit", "🇯🇵 日本-001"),
        _entry("dup", "cn-a.example.com", "CN", "exit", "🇨🇳 中国-001"),
    ]
    skeleton = [{"name": "🚀 节点选择", "type": "select", "proxies": ["dup", DIRECT_POLICY]}]
    rebuilt = rebuild_groups(skeleton, entries, [1], settings)
    mapped = _group({"proxy-groups": rebuilt}, "🚀 节点选择")["proxies"]
    # Only the CN twin is in this version; the reference must follow it,
    # not be dropped because the first full-set twin is out of subset.
    assert mapped == ["🇨🇳 中国-001", DIRECT_POLICY]


# --- D1: empty clash version is not published -------------------------------


class _FakeEngine:
    def probe_all(self, nodes):
        return [ProbeResult(True, "203.0.113.3", "JP", "") for _node in nodes]


class _FakeResolver:
    available = True

    def resolve_many(self, servers):
        return [None for _server in servers]


def _clock():
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_run_probe_empty_clash_not_published_and_stale_removed(tmp_path, capsys):
    settings = Settings()
    nodes = [
        {
            "name": f"old-jp-v{i}",
            "type": "vless",
            "server": f"jp-{i}.example.com",
            "port": 443,
            "uuid": "22222222-2222-3333-4444-555555555555",
            "network": "tcp",
            "tls": True,
        }
        for i in range(3)
    ]
    input_dir = tmp_path / "input"
    input_dir.mkdir(parents=True, exist_ok=True)
    meta_path = input_dir / "list.meta.yml"
    clash_path = input_dir / "list.yml"
    groups = [{"name": "🚀 节点选择", "type": "select", "proxies": [DIRECT_POLICY]}]
    meta_path.write_text(
        dump_yaml({"proxies": nodes, "proxy-groups": groups, "rules": ["MATCH,🚀 节点选择"]}),
        encoding="utf-8",
        newline="\n",
    )
    clash_path.write_text(
        dump_yaml({"proxies": nodes, "proxy-groups": groups, "rules": ["MATCH,🚀 节点选择"]}),
        encoding="utf-8",
        newline="\n",
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    stale = out_dir / "list.verified.yml"
    stale.write_text("stale from previous run\n", encoding="utf-8")

    rc = runner_module.run_probe(
        settings,
        object(),
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=out_dir,
        probe_engine=_FakeEngine(),
        server_resolver=_FakeResolver(),
    )
    assert rc == 0
    # Clash version has zero eligible nodes: not published, stale removed.
    assert not stale.exists()
    assert (out_dir / "list.verified.meta.yml").exists()
    assert (out_dir / "list.verified.txt").exists()
    assert "clash 产物节点数: 0" in capsys.readouterr().out
