"""Region report + gate tests — Task 5 (expect FAIL until report lands)."""
import yaml

from classifier import build_region_report, classify


def load_categories():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    return cfg["categories"]


CATEGORIES = load_categories()
PINNED_CORPUS = [
    "🇷🇺 俄罗斯 | RUS #1",
    "🇷🇺RU_1|1.4MB/s",
    "🇺🇸 美国 | USA #1",
    "US_speednode_0027",
    "🇷🇺 #12",
]


def test_explain_single():
    chosen, detail = classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES, explain=True)
    assert chosen == ["RU"]
    assert detail["tier"] == "strong"


def test_explain_conflict():
    chosen, detail = classify("🇺🇸 俄罗斯中转", CATEGORIES, explain=True)
    assert chosen == []
    assert set(detail["conflict"]) >= {"US", "redir"}  # 俄 is fuzzy-only, 中转 is strong


def test_explain_none():
    chosen, detail = classify("PERU 01", CATEGORIES, explain=True)
    assert chosen == [] and detail["tier"] == "none"


def test_explain_fuzzy():
    chosen, detail = classify("台湾旅游 01", CATEGORIES, explain=True)
    assert chosen == ["TW"] and detail["tier"] == "fuzzy"


def test_report_shape():
    report = build_region_report(
        ["🇷🇺 俄罗斯 | RUS #1", "🇺🇸 俄罗斯中转", "PERU 01"], CATEGORIES
    )
    assert report["summary"] == {"total": 3, "single": 1, "conflict": 1, "none": 1}
    assert [n["name"] for n in report["nodes"]] == [
        "🇷🇺 俄罗斯 | RUS #1",
        "🇺🇸 俄罗斯中转",
        "PERU 01",
    ]
    assert [n["status"] for n in report["nodes"]] == ["single", "conflict", "none"]
    assert len(report["conflicts"]) == 1
    assert report["conflicts"][0]["name"] == "🇺🇸 俄罗斯中转"
    assert set(report["conflicts"][0]["matched"]) >= {"US", "redir"}
    assert report["unclassified"] == ["PERU 01"]


def test_gate_pinned_corpus_has_no_conflict_or_gap():
    """CI gate: genuine matcher regressions break this; new upstream
    naming variants cannot (they are not in the pinned corpus)."""
    report = build_region_report(PINNED_CORPUS, CATEGORIES)
    assert report["summary"] == {
        "total": 5,
        "single": 5,
        "conflict": 0,
        "none": 0,
    }
    by_name = {n["name"]: n["chosen"] for n in report["nodes"]}
    assert by_name["🇷🇺 俄罗斯 | RUS #1"] == ["RU"]
    assert by_name["US_speednode_0027"] == ["US"]
