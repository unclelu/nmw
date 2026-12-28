"""Category-group builder tests (v4), migrated from the old
``tests/test_grouping.py``.

Differences from the old payload shape, per design 4.5: buckets are plain
node-name lists keyed by *code* and display names come from an
``enabled_main_map`` (code -> display); ``all_names`` is deduplicated
for the AI groups. Keys are always codes, never display names.
"""

import copy

from nomorewalls.classify.grouping import (
    AI_EXCLUDE_CTGS,
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    build_category_groups,
    fallback_group,
    url_test_group,
)
from nomorewalls.domain import countries
from nomorewalls.domain.constants import REJECT_POLICY

BASE = {"name": "template", "type": "select", "proxies": [REJECT_POLICY]}
DISP = {"US": "🇺🇸 美国", "RU": "🇷🇺 俄罗斯", "CN": "🇨🇳 中国", "HK": "🇭🇰 香港"}


def _by_name(groups, name):
    return next(g for g in groups if g["name"] == name)


def test_same_input_same_output():
    payload = {"US": ["a", "b"], "RU": ["c"], "CN": []}
    names = ["a", "b", "c", "zzz-unclassified"]
    g1, s1 = build_category_groups(payload, DISP, BASE, names)
    g2, s2 = build_category_groups(copy.deepcopy(payload), dict(DISP), dict(BASE), list(names))
    assert g1 == g2 and s1 == s2


def test_nonempty_country_group_is_url_test():
    groups, _selects = build_category_groups({"US": ["a", "b"]}, DISP, BASE, ["a", "b"])
    us = _by_name(groups, "🇺🇸 美国")
    assert us["type"] == "url-test"
    assert us["url"] == "https://www.google.com/"
    assert us["interval"] == 300
    assert us["tolerance"] == 20
    assert us["proxies"] == ["a", "b"]


def test_empty_country_bucket_emits_no_group():
    groups, selects = build_category_groups({"CN": []}, DISP, BASE, [])
    # 空桶不发国家组：国家组只在有真实成员时存在，选择器列表同步省略
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定"]
    assert selects == ["🤖 AI", "🤖 AI稳定"]
    assert "🇨🇳 中国" not in [g["name"] for g in groups]


def test_empty_ai_group_still_reject_placeholder():
    groups, _selects = build_category_groups({"CN": []}, DISP, BASE, [])
    ai = _by_name(groups, "🤖 AI")
    assert ai["proxies"] == [REJECT_POLICY]  # AI 是功能组，无节点时仍以拒绝占位保留
    assert ai["type"] == "select"  # base template type kept
    assert "url" not in ai and "interval" not in ai and "tolerance" not in ai
    stable = _by_name(groups, "🤖 AI稳定")
    assert stable["proxies"] == [REJECT_POLICY]
    assert stable["type"] == "fallback" and stable["url"] == "https://www.google.com/"
    assert stable["interval"] == 300 and "tolerance" not in stable


def test_all_empty_country_buckets_emit_no_groups():
    # 台湾与中国同时为空时两组都不出现，不产生同为拒绝占位的成员重叠
    groups, selects = build_category_groups(
        {"TW": [], "CN": [], "US": ["us1"]},
        countries.enabled_main_map(),
        BASE,
        ["us1"],
    )
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", "🇺🇸 美国"]
    assert selects == ["🤖 AI", "🤖 AI稳定", "🇺🇸 美国"]
    assert countries.group_name("TW") not in selects
    assert countries.group_name("CN") not in selects


def test_empty_ai_group_strips_probe_keys_from_base():
    base = {"name": "template", "type": "select", "url": "https://x/", "interval": 1, "tolerance": 9, "proxies": []}
    groups, _selects = build_category_groups({"CN": []}, DISP, base, [])
    ai = _by_name(groups, "🤖 AI")
    assert ai["type"] == "select" and ai["proxies"] == [REJECT_POLICY]
    assert "url" not in ai and "interval" not in ai and "tolerance" not in ai


def test_ai_excludes_cn_hk_ru_dedups_and_keeps_unclassified():
    payload = {"US": ["us1"], "RU": ["ru1"], "CN": ["cn1"], "HK": ["hk1"]}
    all_names = ["us1", "ru1", "cn1", "hk1", "mystery", "us1", "mystery"]
    groups, selects = build_category_groups(payload, DISP, BASE, all_names)
    ai = _by_name(groups, "🤖 AI")
    assert ai["type"] == "url-test" and ai["tolerance"] == 20
    assert ai["url"] == "https://www.google.com/" and ai["interval"] == 300
    assert ai["proxies"] == ["us1", "mystery"]  # deduped, order preserved
    stable = _by_name(groups, "🤖 AI稳定")
    assert stable["type"] == "fallback" and "tolerance" not in stable
    assert stable["proxies"] == ["us1", "mystery"]
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", "🇺🇸 美国", "🇷🇺 俄罗斯", "🇨🇳 中国", "🇭🇰 香港"]
    assert selects == ["🤖 AI", "🤖 AI稳定", "🇺🇸 美国", "🇷🇺 俄罗斯", "🇨🇳 中国", "🇭🇰 香港"]
    assert AI_EXCLUDE_CTGS == ("CN", "HK", "RU")
    assert AI_GROUP_NAME == "🤖 AI"
    assert AI_STABLE_GROUP_NAME == "🤖 AI稳定"


def test_unknown_category_skipped_but_reaches_ai():
    groups, selects = build_category_groups({"XX": ["x"]}, DISP, BASE, ["x"])
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定"]
    assert selects == ["🤖 AI", "🤖 AI稳定"]
    assert groups[0]["proxies"] == ["x"]  # unclassified still reaches AI
    assert groups[1]["proxies"] == ["x"]  # AI稳定同成员


def test_enabled_code_absent_from_map_gets_no_group():
    groups, selects = build_category_groups({"US": ["a"]}, DISP, BASE, ["a"])
    assert "🇨🇳 中国" not in selects
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", "🇺🇸 美国"]


def test_country_group_order_follows_map_iteration():
    groups, selects = build_category_groups({"CN": ["c"], "US": ["u"]}, DISP, BASE, ["c", "u"])
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", "🇨🇳 中国", "🇺🇸 美国"]
    assert selects[2:] == ["🇨🇳 中国", "🇺🇸 美国"]


def test_ai_exclude_override():
    groups, _selects = build_category_groups(
        {"US": ["u"], "CN": ["c"]}, DISP, BASE, ["u", "c"], ai_exclude_ctgs=("US",)
    )
    assert _by_name(groups, "🤖 AI")["proxies"] == ["c"]


def test_inputs_not_mutated_or_aliased():
    payload = {"US": ["a"]}
    base = dict(BASE)
    groups, _selects = build_category_groups(payload, DISP, base, ["a"])
    groups[2]["proxies"].append("zzz")
    assert payload == {"US": ["a"]}
    assert base == BASE


def test_cn_tw_buckets_disjoint_with_real_enabled_map():
    # Both displays share the 🇨🇳 prefix (TW display is special-cased in
    # countries.py), but buckets are keyed by code and must stay disjoint.
    groups, selects = build_category_groups(
        {"CN": ["cn1"], "TW": ["tw1"]}, countries.enabled_main_map(), BASE, ["cn1", "tw1"]
    )
    cn = _by_name(groups, countries.group_name("CN"))
    tw = _by_name(groups, countries.group_name("TW"))
    assert cn["proxies"] == ["cn1"]
    assert tw["proxies"] == ["tw1"]
    assert countries.group_name("CN") == "🇨🇳 中国"
    assert countries.group_name("TW") == "🇨🇳 台湾"
    assert "CN" not in selects and "TW" not in selects  # selects hold displays, not codes
    assert countries.group_name("CN") in selects and countries.group_name("TW") in selects


def test_url_test_group_defaults_and_custom_url():
    group = url_test_group(BASE, "G", ["a"])
    assert group["type"] == "url-test"
    assert group["url"] == "https://www.google.com/"
    assert group["interval"] == 300 and group["tolerance"] == 20
    custom = url_test_group(BASE, "G", ["a"], url="https://example.com/probe", interval=60, tolerance=5)
    assert custom["url"] == "https://example.com/probe"
    assert custom["interval"] == 60 and custom["tolerance"] == 5


def test_fallback_group_has_no_tolerance():
    base = dict(BASE, tolerance=20)
    group = fallback_group(base, "F", ["a"])
    assert group["type"] == "fallback"
    assert group["url"] == "https://www.google.com/" and group["interval"] == 300
    assert "tolerance" not in group
    custom = fallback_group(BASE, "F", ["a"], url="https://example.com/probe")
    assert custom["url"] == "https://example.com/probe"
