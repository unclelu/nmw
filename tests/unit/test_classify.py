"""Region classifier + region report tests (v4), migrated from the old
``tests/test_classifier.py`` / ``tests/test_region_report.py``.

Fixed-expectation tables pin the design 4.5 boundary rules (token
boundaries, fullwidth keys, single-CJK demotion, OVERALL sentinel,
multi-strong detail order). ``build_region_report`` now consumes
``NodeView`` objects, so views are built through the real
``CompiledCategories`` + ``classify`` once, exactly like the pipeline.
"""

import json
from pathlib import Path

import pytest
import yaml

from nomorewalls.classify.engine import CompiledCategories, build_region_report, classify
from nomorewalls.domain.models import Node, NodeView

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_categories():
    cfg = yaml.safe_load((REPO_ROOT / "fetch_config.yml").read_text(encoding="utf-8"))
    return cfg["categories"]


CATEGORIES = _load_categories()
COMPILED = CompiledCategories(CATEGORIES)


def _node(name):
    return Node(
        {
            "name": name,
            "type": "ss",
            "server": "example.com",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "pw",
        }
    )


def _view(name, compiled=COMPILED):
    """A NodeView classified exactly once, as the pipeline would cache it.

    NodeView.strong_detail is annotated ``str | None`` in the base layer
    while the classifier produces the detail mapping; store it verbatim
    at runtime (frozen dataclass, hence object.__setattr__).
    """
    chosen, detail = classify(compiled, name)
    view = NodeView(_node(name), category=tuple(chosen), classify_name=name)
    object.__setattr__(view, "strong_detail", detail)
    return view


# --- Real fetch_config categories (migrated characterization cases) ---


def test_rus_name_matches_ru_only():
    chosen, detail = classify(COMPILED, "🇷🇺 俄罗斯 | RUS #1")
    assert chosen == ["RU"]
    assert detail == {"RU": ["🇷🇺"]}


def test_ru_underscore_name_matches_ru_only():
    chosen, detail = classify(COMPILED, "🇷🇺RU_1|1.4MB/s")
    assert chosen == ["RU"]
    assert detail == {"RU": ["🇷🇺", "RU"]}


def test_iso_code_needs_boundaries():
    chosen, detail = classify(COMPILED, "🇺🇸 美国 | USA #1")
    assert chosen == ["US"]
    assert detail == {"US": ["🇺🇸"]}  # US inside USA must not fire
    chosen, detail = classify(COMPILED, "US_speednode_0027")
    assert chosen == ["US"]
    assert detail == {"US": ["US"]}


def test_peru_does_not_match_ru():
    assert classify(COMPILED, "PERU 01") == ([], {})


def test_china_does_not_match_switzerland():
    chosen, detail = classify(COMPILED, "CHINA-telecom 01")
    assert chosen == ["CN"]
    assert detail == {"CN": ["China"]}  # CH inside CHINA must not fire


def test_flag_only_classifies():
    assert classify(COMPILED, "🇷🇺 #12") == (["RU"], {"RU": ["🇷🇺"]})


def test_dual_signal_is_conflict_with_detail():
    # 俄 is fuzzy-only (RU), 中转 is strong (redir), 🇺🇸 is strong (US):
    # strong conflict, detail in config order (redir precedes US).
    chosen, detail = classify(COMPILED, "🇺🇸 俄罗斯中转")
    assert chosen == []
    assert list(detail) == ["redir", "US"]
    assert detail == {"redir": ["中转"], "US": ["🇺🇸"]}


def test_fuzzy_single():
    assert classify(COMPILED, "台湾旅游 01") == (["TW"], {"TW": ["台"]})


# --- Fixed-expectation boundary table (design 4.5 four rules) ---

_CASES = [
    # RUS alone hits neither US (preceded by R) nor RU (followed by S);
    # the real-config RUS name fires RU via its flag instead.
    ({"US": ["US"], "RU": ["RU"]}, "RUS #1", [], {}),
    ({"US": ["US"], "RU": ["RU"]}, "RU #1", ["RU"], {"RU": ["RU"]}),
    # PERU must not hit RU (nor PE-no-boundary).
    ({"RU": ["RU"], "PE": ["PE"]}, "PERU 01", [], {}),
    # CHINA must not hit CH; full word China hits CN.
    ({"CN": ["China"], "CH": ["CH"]}, "CHINA-telecom", ["CN"], {"CN": ["China"]}),
    # Fullwidth keys fold through the same normalize() as names: ＵＳ -> US,
    # so a fullwidth key matches a halfwidth name (detail keeps the raw key).
    ({"US": ["ＵＳ"]}, "node ＵＳ x", ["US"], {"US": ["ＵＳ"]}),
    ({"US": ["ＵＳ"]}, "US node", ["US"], {"US": ["ＵＳ"]}),
    # Fullwidth name folds to US via the same normalize() for Latin keys.
    ({"US": ["US"]}, "ＵＳ node", ["US"], {"US": ["US"]}),
    # Single CJK in a strong tier is demoted to fuzzy: strong US wins.
    ({"JP": {"zh": ["日", "日本"]}, "US": {"en": ["US"]}}, "US 日", ["US"], {"US": ["US"]}),
    # Demoted single CJK still decides via fuzzy when nothing strong fired.
    ({"JP": {"zh": ["日", "日本"]}}, "今日 x", ["JP"], {"JP": ["日"]}),
    # Demoted keys are appended to the END of the fuzzy list.
    ({"TW": {"zh": ["美"], "fuzzy_zh": ["台"]}}, "美台 x", ["TW"], {"TW": ["台", "美"]}),
    # OVERALL sentinel key never matches anything.
    ({"OVERALL": ["OVERALL"], "US": ["US"]}, "OVERALL US", ["US"], {"US": ["US"]}),
    ({"OVERALL": ["OVERALL"]}, "OVERALL node", [], {}),
    # Multiple strong hits -> conflict (empty chosen), all hits in detail.
    ({"GB": ["GB"], "US": ["US"]}, "US GB relay", [], {"GB": ["GB"], "US": ["US"]}),
    # Fuzzy conflict likewise, with the fuzzy detail.
    (
        {"TW": {"fuzzy_zh": ["台"]}, "JP": {"fuzzy_zh": ["日"]}},
        "台日 x",
        [],
        {"TW": ["台"], "JP": ["日"]},
    ),
    # List form: single CJK is fuzzy, multi-char key is strong.
    ({"TW": ["台灣", "台"]}, "台 x", ["TW"], {"TW": ["台"]}),
    ({"TW": ["台灣", "台"]}, "台灣 x", ["TW"], {"TW": ["台灣"]}),
    # Latin key case is preserved in detail; matching folds case.
    ({"US": ["us"]}, "US-x", ["US"], {"US": ["us"]}),
    # Non-list tier values are skipped (old _split_tiers behavior).
    ({"US": {"iso": "US", "en": ["United States"]}}, "US x", [], {}),
]


@pytest.mark.parametrize(("categories", "name", "expected_chosen", "expected_detail"), _CASES)
def test_boundary_table(categories, name, expected_chosen, expected_detail):
    assert classify(CompiledCategories(categories), name) == (expected_chosen, expected_detail)


def test_multi_strong_detail_follows_config_order_not_name_order():
    compiled = CompiledCategories({"GB": ["GB"], "US": ["US"]})
    _chosen, detail = classify(compiled, "US first, GB second")
    assert list(detail) == ["GB", "US"]


def test_detail_keys_follow_config_order_not_name_order():
    compiled = CompiledCategories({"US": {"iso": ["US"], "en": ["United States"]}, "GB": ["GB"]})
    _chosen, detail = classify(compiled, "United States US GB")
    assert detail["US"] == ["US", "United States"]


def test_compiled_categories_keep_config_order():
    compiled = CompiledCategories({"GB": ["GB"], "US": ["US"], "OVERALL": ["OVERALL"]})
    assert compiled.codes == ("GB", "US", "OVERALL")
    assert len(compiled) == 3
    assert "US" in compiled and "JP" not in compiled


# --- build_region_report over NodeViews (migrated report cases) ---


def test_report_shape():
    names = ["🇷🇺 俄罗斯 | RUS #1", "🇺🇸 俄罗斯中转", "PERU 01"]
    report = build_region_report([_view(n) for n in names])
    assert report["summary"] == {"total": 3, "single": 1, "conflict": 1, "none": 1}
    assert [n["name"] for n in report["nodes"]] == names
    assert [n["status"] for n in report["nodes"]] == ["single", "conflict", "none"]
    assert [n["chosen"] for n in report["nodes"]] == [["RU"], [], []]
    assert report["conflicts"] == [
        {"name": "🇺🇸 俄罗斯中转", "matched": ["redir", "US"], "detail": {"redir": ["中转"], "US": ["🇺🇸"]}}
    ]
    assert report["unclassified"] == ["PERU 01"]


def test_report_pinned_corpus_has_no_conflict_or_gap():
    """CI gate: genuine matcher regressions break this; new upstream
    naming variants cannot (they are not in the pinned corpus)."""
    names = [
        "🇷🇺 俄罗斯 | RUS #1",
        "🇷🇺RU_1|1.4MB/s",
        "🇺🇸 美国 | USA #1",
        "US_speednode_0027",
        "🇷🇺 #12",
    ]
    report = build_region_report([_view(n) for n in names])
    assert report["summary"] == {"total": 5, "single": 5, "conflict": 0, "none": 0}
    assert {n["name"]: n["chosen"] for n in report["nodes"]} == {
        "🇷🇺 俄罗斯 | RUS #1": ["RU"],
        "🇷🇺RU_1|1.4MB/s": ["RU"],
        "🇺🇸 美国 | USA #1": ["US"],
        "US_speednode_0027": ["US"],
        "🇷🇺 #12": ["RU"],
    }
    assert report["conflicts"] == [] and report["unclassified"] == []


def test_report_fuzzy_conflict_view():
    compiled = CompiledCategories({"TW": {"fuzzy_zh": ["台"]}, "JP": {"fuzzy_zh": ["日"]}})
    report = build_region_report([_view("台日 x", compiled)])
    assert report["summary"] == {"total": 1, "single": 0, "conflict": 1, "none": 0}
    assert report["conflicts"] == [{"name": "台日 x", "matched": ["TW", "JP"], "detail": {"TW": ["台"], "JP": ["日"]}}]


def test_report_views_without_detail():
    single = NodeView(_node("🇹🇼 TW"), category=("TW",), classify_name="🇹🇼 TW")
    none = NodeView(_node("PERU 01"), category=(), classify_name="PERU 01")
    report = build_region_report([single, none])
    assert report["summary"] == {"total": 2, "single": 1, "conflict": 0, "none": 1}
    assert [n["status"] for n in report["nodes"]] == ["single", "none"]
    assert report["unclassified"] == ["PERU 01"]


def test_report_accepts_json_string_detail():
    # NodeView declares strong_detail as str|None; a JSON-encoded detail
    # must still reconstruct the conflict.
    view = NodeView(_node("US GB"), category=(), classify_name="US GB")
    object.__setattr__(view, "strong_detail", json.dumps({"GB": ["GB"], "US": ["US"]}))
    report = build_region_report([view])
    assert report["conflicts"][0]["matched"] == ["GB", "US"]
