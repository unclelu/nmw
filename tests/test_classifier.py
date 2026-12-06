"""Region classification tests — Task 1 characterization (locks current buggy behavior)."""
import yaml

from classifier import classify


def load_categories():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    return cfg["categories"]


CATEGORIES = load_categories()


def test_rus_name_fixed_matches_ru_only():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["RU"]


def test_ru_underscore_name_matches_ru_only():
    assert classify("🇷🇺RU_1|1.4MB/s", CATEGORIES) == ["RU"]


def test_no_overall_short_circuit_before_ru():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["RU"]  # scan no longer stops at TW


# --- Task 2: token-aware semantics (expected to FAIL on Task-1 implementation) ---

def test_rus_does_not_match_us():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["RU"]


def test_iso_code_needs_boundaries():
    assert "US" not in classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES)
    assert classify("🇺🇸 美国 | USA #1", CATEGORIES) == ["US"]
    assert classify("US_speednode_0027", CATEGORIES) == ["US"]


def test_peru_does_not_match_ru():
    assert classify("PERU 01", CATEGORIES) == []


def test_china_does_not_match_switzerland():
    assert classify("CHINA-telecom 01", CATEGORIES) == ["CN"]


def test_flag_only_classifies():
    assert classify("🇷🇺 #12", CATEGORIES) == ["RU"]


def test_dual_signal_is_conflict_not_silent_pick():
    assert classify("🇺🇸 俄罗斯中转", CATEGORIES) == []  # conflict -> unclassified, see Task 5 report
