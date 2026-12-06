"""Config schema tests — Task 3 (expect FAIL until migration lands)."""
import yaml

from classifier import classify
from migrate_categories import migrate


def load_categories():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    return cfg["categories"]


def test_migrate_splits_tiers():
    tiered = migrate({"US": ["US", "United States", "美", "🇺🇸", "OVERALL"]})
    us = tiered["US"]
    assert us["iso"] == ["US"]
    assert us["en"] == ["United States"]
    assert us["fuzzy_zh"] == ["美"]
    assert us["flags"] == ["🇺🇸"]
    assert all("OVERALL" not in v for v in us.values())


def test_migrate_fixes_gb_typo():
    tiered = migrate({"GB": ["GB", "United Kindom", "英国", "🇬🇧"]})
    assert tiered["GB"]["en"] == ["United Kingdom"]


def test_legacy_and_tiered_classify_same():
    legacy = load_categories()
    tiered = migrate(legacy)
    names = [
        "🇷🇺 俄罗斯 | RUS #1",
        "🇷🇺RU_1|1.4MB/s",
        "🇺🇸 美国 | USA #1",
        "US_speednode_0027",
        "PERU 01",
        "CHINA-telecom 01",
        "🇷🇺 #12",
        "🇺🇸 俄罗斯中转",
        "台湾旅游 01",
    ]
    for name in names:
        assert classify(name, tiered) == classify(name, legacy), name


def test_tier1_coverage():
    tiered = migrate(load_categories())
    for ctg, spec in tiered.items():
        tier1 = spec.get("flags", []) + spec.get("iso", []) + spec.get("en", [])
        assert tier1, f"{ctg} has no Tier-1 keys"


def test_no_duplicate_tier1_across_categories():
    tiered = migrate(load_categories())
    seen = {}
    for ctg, spec in tiered.items():
        for k in spec.get("flags", []) + spec.get("iso", []) + spec.get("en", []):
            norm = k.upper()
            assert norm not in seen, f"{k!r} shared by {seen.get(norm)} and {ctg}"
            seen[norm] = ctg
