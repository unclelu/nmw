"""产物自洽门禁：对已生成文件做一致性检查。

- Clash 文件的节点名必须等于 ``filter_clash_indices(meta)`` 的结果（同顺序），
  且不少于灾难下限 10 个，避免空文件/截断生成蒙混过关。
- 旧台湾组名 ``🇹🇼 台湾`` 不得出现在 Clash 文件里（独立台湾组必须叫
  ``🇨🇳 台湾``）。已提交的历史基线 meta 可能还带旧组名，所以禁令只管 Clash。
- 所有国家组的真实成员必须两两不交：内置策略 ``DIRECT``/``REJECT`` 不是
  节点，判定前统一排除。空国家组不再生成（生成侧规则），这里只做校验。
"""

from pathlib import Path

import pytest

from nomorewalls.domain import countries
from nomorewalls.domain.constants import BUILTIN_POLICIES, REJECT_POLICY
from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.probe.report import (
    OTHER_GROUP_NAME,
    UNKNOWN_GROUP_NAME,
    filter_clash_indices,
)

pytestmark = pytest.mark.artifacts

LEGACY_TW_GROUP = "🇹🇼 台湾"
DISASTER_FLOOR = 10


def _load(path: Path) -> dict:
    data = load_yaml(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} top-level is not a mapping"
    return data


def _country_group_names() -> set[str]:
    return (
        {countries.group_name(code) for code in countries.countries()}
        | set(countries.reverse_code_map())
        | {OTHER_GROUP_NAME, UNKNOWN_GROUP_NAME}
    )


def _assert_country_groups_disjoint(data: dict, label: str) -> None:
    names = _country_group_names()
    owner: dict[str, str] = {}
    for group in data.get("proxy-groups") or []:
        group_name = group.get("name")
        if group_name not in names:
            continue
        members = set(group.get("proxies") or []) - BUILTIN_POLICIES
        for member in members:
            assert member not in owner, f"{label}: 节点 {member!r} 同时出现在国家组 {owner[member]!r} 与 {group_name!r}"
            owner[member] = group_name


def _assert_pair(meta_path: Path, clash_path: Path) -> None:
    if not meta_path.is_file() or not clash_path.is_file():
        pytest.skip(f"generated pair missing: {meta_path.name}/{clash_path.name}")
    meta = _load(meta_path)
    clash = _load(clash_path)
    meta_proxies = list(meta.get("proxies") or [])
    clash_proxies = list(clash.get("proxies") or [])

    expected_names = [meta_proxies[i]["name"] for i in filter_clash_indices(meta_proxies)]
    actual_names = [p["name"] for p in clash_proxies]
    assert actual_names == expected_names, f"{clash_path.name} proxy names != filter_clash_indices({meta_path.name})"
    assert len(clash_proxies) >= DISASTER_FLOOR, (
        f"{clash_path.name} has only {len(clash_proxies)} proxies (< disaster floor)"
    )

    # 旧台湾组名不得出现在 Clash 文件里。
    clash_group_names = [g["name"] for g in clash.get("proxy-groups") or []]
    assert LEGACY_TW_GROUP not in clash_group_names

    for label, data in ((meta_path.name, meta), (clash_path.name, clash)):
        _assert_country_groups_disjoint(data, label)


def test_country_groups_disjoint_ignores_builtin_placeholders():
    # 两组同为拒绝占位不构成重叠：内置策略不是节点。
    data = {
        "proxy-groups": [
            {"name": countries.group_name("TW"), "proxies": [REJECT_POLICY]},
            {"name": countries.group_name("CN"), "proxies": [REJECT_POLICY]},
        ]
    }
    _assert_country_groups_disjoint(data, "synthetic.yml")


def test_country_groups_disjoint_rejects_shared_real_node():
    data = {
        "proxy-groups": [
            {"name": countries.group_name("TW"), "proxies": ["node-1"]},
            {"name": countries.group_name("CN"), "proxies": ["node-1"]},
        ]
    }
    with pytest.raises(AssertionError):
        _assert_country_groups_disjoint(data, "synthetic.yml")


def test_generated_pair_consistent(repo_root: Path):
    _assert_pair(repo_root / "list.meta.yml", repo_root / "list.yml")


def test_verified_pair_consistent(repo_root: Path):
    _assert_pair(repo_root / "list.verified.meta.yml", repo_root / "list.verified.yml")


def test_generated_artifacts_classified():
    """生成物归类断言(变体 B 的 fail-open 兜底)。

    以构建代码实际写出的输出键集为比对对象: 每个生成文件必须恰好属于
    「发布集」(根固定表 + snippets 固定件 + snippets 国家码动态件)或
    「排除集」(两份含源地址诊断报告)之一。新代码新增写出文件若忘了归类,
    本测试立刻变红, 不会静默漏发或误发。
    """
    from datetime import datetime

    from nomorewalls.domain.constants import REGION_GROUP_NAME as _REGION_NAME
    from nomorewalls.pipeline.report import build_artifacts
    from nomorewalls.pipeline.state import SourceState
    from nomorewalls.probe.report import OUTPUT_CLASH, OUTPUT_META, OUTPUT_TXT
    from nomorewalls.settings import Settings

    categories = {"JP": [], "US": []}
    settings = Settings(categories=categories)
    artifacts = build_artifacts(
        settings=settings,
        views=[],
        source_metrics=[],
        csv_source_rows=[],
        unknown=[],
        next_state=SourceState(version=2, round_seq=1, sources={}),
        state_round_advanced=True,
        base_conf={
            "proxies": [],
            "proxy-groups": [{"name": _REGION_NAME, "type": "select", "proxies": [REJECT_POLICY]}],
            "rules": ["MATCH,🚀 选择代理"],
        },
        example_template={},
        adblock_rules=[],
        now=datetime(2026, 12, 29, 12, 0, 0),
    )
    generated = set(artifacts) | {OUTPUT_META, OUTPUT_CLASH, OUTPUT_TXT}

    root_published = {
        "source_state.yml",
        "list.yml",
        "list.meta.yml",
        "list.txt",
        "list_raw.txt",
        "list_result.csv",
        OUTPUT_META,
        OUTPUT_CLASH,
        OUTPUT_TXT,
    }
    snippets_fixed = {
        "snippets/nodes.yml",
        "snippets/nodes.meta.yml",
        "snippets/region_report.yml",
        "snippets/rules.yml",
        "snippets/rules_online.yml",
    } | {f"snippets/{fname}.yml" for fname in settings.name_map.values()}
    snippets_dynamic = {f"snippets/nodes_{ctg}.yml" for ctg in categories} | {
        f"snippets/nodes_{ctg}.meta.yml" for ctg in categories
    }
    excluded = {"snippets/source_report.yml", "snippets/source_metrics.csv"}

    published = root_published | snippets_fixed | snippets_dynamic
    parts = (root_published, snippets_fixed, snippets_dynamic, excluded)
    assert sum(len(part) for part in parts) == len(set().union(*parts)), "归类集合之间重叠"
    assert generated == published | excluded, (
        f"生成文件未归类或归类过期: 未归类={sorted(generated - published - excluded)}, "
        f"多余登记={sorted((published | excluded) - generated)}"
    )
