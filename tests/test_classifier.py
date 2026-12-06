"""Region classification tests — Task 1 characterization (locks current buggy behavior)."""
import yaml

from classifier import classify


def load_categories():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    return cfg["categories"]


CATEGORIES = load_categories()


def test_rus_name_currently_matches_us_only():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["US"]


def test_ru_underscore_name_matches_ru_only():
    assert classify("🇷🇺RU_1|1.4MB/s", CATEGORIES) == ["RU"]


def test_tw_overall_blocks_ru_after_us():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["US"]  # documents premature break at TW
