"""Config schema tests rewritten for v4 (replaces old tests/test_config_schema.py).

The old suite exercised ``migrate_categories.migrate()`` (legacy list form ->
tiered split, GB "United Kindom" typo fix, OVERALL dropped). That migration
already happened in the shipped fetch_config.yml, so these tests pin the
*tiered* schema as committed: strong tiers per country, no OVERALL sentinel,
correct GB spelling, no cross-category duplicate strong keys, tiered and
legacy-list specs classifying identically through CompiledCategories, plus
the packaged countries.yml structural schema (250 entries).
"""

from pathlib import Path
from typing import Any

import yaml

from nomorewalls.classify.engine import CompiledCategories, classify
from nomorewalls.domain import countries

REPO_ROOT = Path(__file__).resolve().parents[2]
FETCH_CONFIG = yaml.safe_load(
    (REPO_ROOT / "fetch_config.yml").read_text(encoding="utf-8")
)
CATEGORIES: dict[str, Any] = FETCH_CONFIG["categories"]

STRONG_TIERS = ("flags", "iso", "en", "zh")


def _walk_strings(node: Any):
    if isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _walk_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_strings(item)
    elif isinstance(node, str):
        yield node


def test_every_country_category_has_strong_tiers():
    country_codes = [code for code in CATEGORIES if code.isupper()]
    assert country_codes, "expected at least one country category"
    for code in country_codes:
        spec = CATEGORIES[code]
        assert isinstance(spec, dict), code
        for tier in ("flags", "iso", "en"):
            values = spec.get(tier)
            assert isinstance(values, list) and values, (code, tier)
            assert all(isinstance(v, str) and v for v in values), (code, tier)


def test_redir_special_category_shape():
    redir = CATEGORIES["redir"]
    assert redir["en"] == ["Relay"]
    assert redir["zh"] == ["中转"]


def test_no_overall_sentinel_anywhere_in_categories():
    for text in _walk_strings(CATEGORIES):
        assert text != "OVERALL"


def test_gb_united_kingdom_spelling_fixed():
    gb_en = CATEGORIES["GB"]["en"]
    assert "United Kingdom" in gb_en
    assert all("Kindom" not in text for text in _walk_strings(CATEGORIES))


def test_no_duplicate_strong_keys_across_categories():
    seen: dict[str, str] = {}
    for code, spec in CATEGORIES.items():
        if not isinstance(spec, dict):
            continue
        for tier in STRONG_TIERS:
            for key in spec.get(tier) or []:
                folded = str(key).upper()
                assert folded not in seen, (
                    f"strong key {key!r} duplicated: {seen.get(folded)} vs {code} ({tier})"
                )
                seen[folded] = code


def test_tiered_and_legacy_list_specs_classify_identically():
    """Legacy list form (all tiers flattened) must match the tiered dict form."""
    legacy: dict[str, list[str]] = {}
    for code, spec in CATEGORIES.items():
        if isinstance(spec, dict):
            legacy[code] = [
                key
                for tier_keys in spec.values()
                if isinstance(tier_keys, list)
                for key in tier_keys
                if isinstance(key, str)
            ]
        else:
            legacy[code] = list(spec)
    tiered = CompiledCategories(CATEGORIES)
    legacy_compiled = CompiledCategories(legacy)
    names = [
        "🇺🇸 美国 | USA #1",
        "🇷🇺 俄罗斯 | RUS #1",
        "CHINA-telecom 01",
        "PERU 01",
        "US_speednode_0027",
        "🇯🇵 东京 | JP #1",
        "🇹🇼 台湾 | TW #1",
        "🇨🇳 中国 | CN #1",
        "relay-01 中转",
    ]
    for name in names:
        assert classify(tiered, name) == classify(legacy_compiled, name), name


def test_countries_yml_structural_schema_all_250():
    data = countries.countries()
    assert len(data) == 250
    for code, entry in data.items():
        assert len(code) == 2 and code == code.upper(), code
        assert set(entry) >= {"name_zh", "flag", "display", "enabled_in_main"}, code
        assert isinstance(entry["name_zh"], str) and entry["name_zh"], code
        assert isinstance(entry["flag"], str) and entry["flag"], code
        assert isinstance(entry["display"], str) and entry["display"], code
        assert isinstance(entry["enabled_in_main"], bool), code
        if code == "TW":
            # D8: TW group display deliberately uses the 🇨🇳 flag.
            assert entry["display"] == "🇨🇳 台湾"
            assert entry["flag"] != "🇨🇳"
        else:
            assert entry["display"] == f"{entry['flag']} {entry['name_zh']}", code


def test_enabled_main_map_values_unique_and_complete():
    enabled = countries.enabled_main_map()
    assert enabled  # non-empty
    assert len(set(enabled.values())) == len(enabled)  # displays are unique
    for code, display in enabled.items():
        assert display == countries.countries()[code]["display"]
