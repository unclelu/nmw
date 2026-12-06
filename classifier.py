"""Region classifier with token-aware matching (Task 2+).

Replaces the naive `key in name` substring loop that misclassified
`RUS #1` as US (`US` is a substring of `RUS`) and let the `OVERALL`
sentinel cut the scan short before `RU` was ever checked.

Matching tiers (strong first):
  - flag emoji / multi-char CJK / English full names: exact `in`
  - Latin ISO codes and English words: word-boundary regex on the
    NFKC-upper-folded name, so `US` matches `US_1` but not `RUS`,
    `RU` matches `RU_1` but not `PERU`, `CH` matches neither `CHINA`.
Single CJK chars (台/美/日/...) are fuzzy: they only count when no
strong signal fired, and never outrank one.
Multiple strong signals (or multiple fuzzy) -> [] (conflict ->
unclassified; Task 5 reports the detail via `explain=True`).
"""

import re
import unicodedata

OVERALL_SENTINEL = "OVERALL"


def _is_latin_key(key: str) -> bool:
    return bool(re.search(r"[A-Za-z]", key))


def _is_single_cjk(key: str) -> bool:
    return len(key) == 1 and "\u4e00" <= key <= "\u9fff"


def normalize(name: str) -> str:
    return unicodedata.normalize("NFKC", name).upper()


def token_match(key: str, name: str, norm_name: str) -> bool:
    if key == OVERALL_SENTINEL:
        return False
    if _is_latin_key(key):
        pattern = r"(?<![A-Z0-9])" + re.escape(key.upper()) + r"(?![A-Z0-9])"
        return re.search(pattern, norm_name) is not None
    return key in name


def _split_tiers(keys) -> tuple:
    """Split a category spec into (strong_keys, fuzzy_keys).

    Accepts the legacy `List[str]` form (Task 1) and the tiered dict
    form (Task 3, e.g. {"flags": [...], "iso": [...], "fuzzy_zh": [...]}).
    """
    if isinstance(keys, dict):
        strong, fuzzy = [], []
        for tier_name, tier_keys in keys.items():
            if not isinstance(tier_keys, list):
                continue
            if "fuzzy" in str(tier_name).lower():
                fuzzy.extend(tier_keys)
            else:
                strong.extend(tier_keys)
        # Single CJK chars are always fuzzy, even if misplaced in a
        # strong tier by a hand-written config.
        demoted = [k for k in strong if _is_single_cjk(k)]
        if demoted:
            strong = [k for k in strong if k not in demoted]
            fuzzy.extend(demoted)
        return strong, fuzzy
    seq = [k for k in keys] if isinstance(keys, list) else []
    strong = [k for k in seq if k != OVERALL_SENTINEL and not _is_single_cjk(k)]
    fuzzy = [k for k in seq if _is_single_cjk(k)]
    return strong, fuzzy


def _match_list(name: str, norm_name: str, keys) -> bool:
    return any(token_match(k, name, norm_name) for k in keys)


def classify(name: str, categories: dict, explain: bool = False):
    """Return [ctg] for a clean single match, else [].

    With `explain=True` returns `(chosen_list, detail)` where detail maps
    each matched category to the list of keys that fired (for the Task 5
    conflict report). Default call shape is unchanged: a plain list.
    """
    norm_name = normalize(name)
    strong_hits = []
    strong_detail = {}
    fuzzy_hits = []
    fuzzy_detail = {}
    for ctg, keys in categories.items():
        strong_keys, fuzzy_keys = _split_tiers(keys)
        fired_strong = [k for k in strong_keys if token_match(k, name, norm_name)]
        if fired_strong:
            strong_hits.append(ctg)
            strong_detail[ctg] = fired_strong
    if len(strong_hits) == 1:
        result = strong_hits
        detail = {strong_hits[0]: strong_detail[strong_hits[0]], "tier": "strong"}
    elif len(strong_hits) > 1:
        result = []
        detail = {"conflict": strong_hits, "detail": strong_detail, "tier": "strong"}
    else:
        for ctg, keys in categories.items():
            _, fuzzy_keys = _split_tiers(keys)
            fired_fuzzy = [k for k in fuzzy_keys if token_match(k, name, norm_name)]
            if fired_fuzzy:
                fuzzy_hits.append(ctg)
                fuzzy_detail[ctg] = fired_fuzzy
        if len(fuzzy_hits) == 1:
            result = fuzzy_hits
            detail = {fuzzy_hits[0]: fuzzy_detail[fuzzy_hits[0]], "tier": "fuzzy"}
        elif len(fuzzy_hits) > 1:
            result = []
            detail = {"conflict": fuzzy_hits, "detail": fuzzy_detail, "tier": "fuzzy"}
        else:
            result = []
            detail = {"tier": "none"}
    if explain:
        return result, detail
    return result


def build_region_report(names, categories):
    """Build the classification report fetch.py writes to snippets/.

    Returns a yaml-safe dict: summary counts, per-node status
    (single/conflict/none), the conflict list with matched detail,
    and the unclassified (tier-none) names.
    """
    nodes = []
    conflicts = []
    unclassified = []
    for name in names:
        chosen, detail = classify(name, categories, explain=True)
        if chosen:
            status = "single"
        elif "conflict" in detail:
            status = "conflict"
        else:
            status = "none"
        nodes.append({"name": name, "chosen": chosen, "status": status})
        if status == "conflict":
            conflicts.append({"name": name, "matched": detail["conflict"], "detail": detail.get("detail", {})})
        elif status == "none":
            unclassified.append(name)
    summary = {
        "total": len(nodes),
        "single": sum(1 for n in nodes if n["status"] == "single"),
        "conflict": len(conflicts),
        "none": len(unclassified),
    }
    return {"summary": summary, "conflicts": conflicts, "unclassified": unclassified, "nodes": nodes}
