"""Group-builder tests — Task 4 (expect FAIL until grouping.py lands)."""
import copy

from grouping import AI_EXCLUDE_CTGS, AI_STABLE_GROUP_NAME, build_category_groups

BASE = {"name": "template", "type": "select", "proxies": ["REJECT"]}
DISP = {"US": "🇺🇸 美国", "RU": "🇷🇺 俄罗斯", "CN": "🇨🇳 中国"}


def _by_name(groups, name):
    return next(g for g in groups if g["name"] == name)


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
    # AI 两组前置于所有国家组之前，下拉顺序与列表顺序镜像
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定", "🇨🇳 中国"]
    assert _by_name(groups, "🇨🇳 中国")["proxies"] == ["REJECT"]
    assert selects == ["🤖 AI", "🤖 AI稳定", "🇨🇳 中国"]
    assert _by_name(groups, "🤖 AI")["proxies"] == ["REJECT"]  # AI with no nodes
    assert _by_name(groups, "🤖 AI稳定")["proxies"] == ["REJECT"]


def test_ai_excludes_cn_hk_ru_and_keeps_unclassified():
    payload = {
        "US": [{"name": "us1"}],
        "RU": [{"name": "ru1"}],
        "CN": [{"name": "cn1"}],
        "HK": [{"name": "hk1"}],
    }
    disp = dict(DISP, HK="🇭🇰 香港")
    groups, selects = build_category_groups(payload, ["us1", "ru1", "cn1", "hk1", "mystery"], BASE, disp)
    ai = _by_name(groups, "🤖 AI")
    assert ai["type"] == "url-test" and ai["tolerance"] == 20
    assert ai["proxies"] == ["us1", "mystery"]
    # AI稳定：同成员 fallback 组（无 tolerance），紧随 AI、仍在所有国家组之前
    stable = _by_name(groups, "🤖 AI稳定")
    assert stable["type"] == "fallback" and "tolerance" not in stable
    assert stable["proxies"] == ["us1", "mystery"]
    assert [g["name"] for g in groups] == [
        "🤖 AI", "🤖 AI稳定", "🇺🇸 美国", "🇷🇺 俄罗斯", "🇨🇳 中国", "🇭🇰 香港"]
    assert selects[:2] == ["🤖 AI", "🤖 AI稳定"]
    assert AI_EXCLUDE_CTGS == ("CN", "HK", "RU")
    assert AI_STABLE_GROUP_NAME == "🤖 AI稳定"


def test_unknown_category_skipped():
    groups, selects = build_category_groups({"XX": [{"name": "x"}]}, ["x"], BASE, DISP)
    assert [g["name"] for g in groups] == ["🤖 AI", "🤖 AI稳定"]
    assert selects == ["🤖 AI", "🤖 AI稳定"]
    assert groups[0]["proxies"] == ["x"]  # unclassified still reaches AI
    assert groups[1]["proxies"] == ["x"]  # AI稳定同成员
