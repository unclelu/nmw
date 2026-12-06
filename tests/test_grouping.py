"""Group-builder tests — Task 4 (expect FAIL until grouping.py lands)."""
import copy

from grouping import AI_EXCLUDE_CTGS, build_category_groups

BASE = {"name": "template", "type": "select", "proxies": ["REJECT"]}
DISP = {"US": "🇺🇸 美国", "RU": "🇷🇺 俄罗斯", "CN": "🇨🇳 中国"}


def test_same_input_same_output():
    payload = {
        "US": [{"name": "a"}, {"name": "b"}],
        "RU": [{"name": "c"}],
        "CN": [],
    }
    names = ["a", "b", "c", "zzz-unclassified"]
    g1, s1 = build_category_groups(payload, names, BASE, DISP)
    g2, s2 = build_category_groups(copy.deepcopy(payload), list(names), dict(BASE), dict(DISP))
    assert g1 == g2 and s1 == s2


def test_empty_payload_becomes_reject():
    groups, selects = build_category_groups({"CN": []}, [], BASE, DISP)
    assert groups[0]["proxies"] == ["REJECT"]
    assert groups[0]["name"] == "🇨🇳 中国"
    assert selects == ["🇨🇳 中国", "🤖 AI"]
    assert groups[-1]["proxies"] == ["REJECT"]  # AI with no nodes


def test_ai_excludes_cn_hk_ru_and_keeps_unclassified():
    payload = {
        "US": [{"name": "us1"}],
        "RU": [{"name": "ru1"}],
        "CN": [{"name": "cn1"}],
        "HK": [{"name": "hk1"}],
    }
    disp = dict(DISP, HK="🇭🇰 香港")
    groups, selects = build_category_groups(payload, ["us1", "ru1", "cn1", "hk1", "mystery"], BASE, disp)
    ai = groups[-1]
    assert ai["name"] == "🤖 AI"
    assert ai["proxies"] == ["us1", "mystery"]
    assert selects[-1] == "🤖 AI"
    assert AI_EXCLUDE_CTGS == ("CN", "HK", "RU")


def test_unknown_category_skipped():
    groups, selects = build_category_groups({"XX": [{"name": "x"}]}, ["x"], BASE, DISP)
    assert [g["name"] for g in groups] == ["🤖 AI"]
    assert selects == ["🤖 AI"]
    assert groups[0]["proxies"] == ["x"]  # unclassified still reaches AI
