"""One-off migration: legacy category lists -> tiered dicts (Task 3).

Tier rules:
  flags    — contains a regional-indicator char (U+1F1E6–U+1F1FF)
  iso      — short Latin codes (len <= 3)
  en       — other Latin keys (full names like "United States", "Relay")
  zh       — multi-char CJK keys
  fuzzy_zh — single CJK chars (only consulted when no strong signal fires)
Dropped: the "OVERALL" sentinel (control flag, not a match key).
Fixed: GB "United Kindom" typo -> "United Kingdom" (legacy key matched
nothing, so this strictly increases GB recall).
"""

import re

TYPO_FIXES = {
    "United Kindom": "United Kingdom",
}

FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]")


def _is_latin(key: str) -> bool:
    return bool(re.search(r"[A-Za-z]", key))


def _is_single_cjk(key: str) -> bool:
    return len(key) == 1 and "\u4e00" <= key <= "\u9fff"


def migrate(legacy: dict) -> dict:
    tiered = {}
    for ctg, keys in legacy.items():
        if isinstance(keys, dict):
            tiered[ctg] = keys
            continue
        spec = {"flags": [], "iso": [], "en": [], "zh": [], "fuzzy_zh": []}
        for key in keys:
            if key == "OVERALL":
                continue
            key = TYPO_FIXES.get(key, key)
            if FLAG_RE.search(key):
                spec["flags"].append(key)
            elif _is_latin(key):
                if len(key) <= 3:
                    spec["iso"].append(key)
                else:
                    spec["en"].append(key)
            elif _is_single_cjk(key):
                spec["fuzzy_zh"].append(key)
            else:
                spec["zh"].append(key)
        tiered[ctg] = {k: v for k, v in spec.items() if v}
    return tiered


if __name__ == "__main__":
    import yaml

    for fn in ("fetch_config.yml",):
        with open(fn, encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        cfg["categories"] = migrate(cfg["categories"])
        with open(fn, "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True)
        print(f"migrated {fn}")
