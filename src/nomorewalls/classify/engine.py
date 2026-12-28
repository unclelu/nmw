"""Region classification engine (v4): precompiled categories + single-pass classify.

Ported from the old ``classifier.py`` with the matching rules from the
remediation design 4.5, plus one deliberate change: fullwidth/halfwidth
folding now applies to keys through the *same* function used for names
(``normalize`` = NFKC + upper), instead of judging Latin-ness on the raw
key. Consequences and rules:

- A Latin key compiles to ``(?<![A-Z0-9])<re.escape(normalize(key))>(?![A-Z0-9])``
  and is searched on ``norm_name = normalize(name)``; this is what keeps
  ``US`` out of ``RUS`` and ``RU`` out of ``PERU``.
- A fullwidth key such as ``ＵＳ`` folds to ``US`` and therefore matches a
  halfwidth name (previously it was non-Latin and only matched raw
  fullwidth substrings). The detail report still names the original key.
- Non-Latin keys match as plain substrings of the raw name.
- The ``OVERALL`` sentinel key never matches.
- Blank category codes and blank match keys are dropped at compile time;
  duplicate keys within a tier are deduplicated by folded form (first
  occurrence wins), so a repeated single-CJK key cannot fire twice.
- ``_split_tiers`` is ported verbatim, including the single-CJK demotion
  quirk: single CJK chars found in a strong tier are removed from strong
  and appended to the *end* of fuzzy, preserving order.

``classify`` runs a single pass over the precompiled categories (strong
and fuzzy are both evaluated per category in that one sweep, with the old
precedence preserved: any strong hit outranks all fuzzy hits). It returns
``(chosen_list, detail)`` where ``chosen_list`` is identical to the old
``classify(name, categories)`` result and ``detail`` maps each hit
category of the *deciding* tier to the config keys that fired, in config
order (never through a ``set``). The deciding tier is the strong tier
whenever at least one strong hit exists, otherwise the fuzzy tier, so a
multi-entry ``detail`` with an empty ``chosen_list`` is exactly a
conflict — which is what ``build_region_report`` consumes from a
``NodeView`` (the field is named ``strong_detail`` on the view).
"""

import json
import logging
import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from nomorewalls.domain.models import NodeView

logger = logging.getLogger(__name__)

__all__ = [
    "OVERALL_SENTINEL",
    "CompiledCategories",
    "build_region_report",
    "classify",
    "normalize",
    "token_match",
]

OVERALL_SENTINEL = "OVERALL"


def _is_latin_key(folded_key: str) -> bool:
    # Judged on the folded key (NFKC + upper), the same form names are
    # normalized to — never on the raw key.
    return bool(re.search(r"[A-Z]", folded_key))


def _is_single_cjk(key: str) -> bool:
    return len(key) == 1 and "\u4e00" <= key <= "\u9fff"


def normalize(name: str) -> str:
    return unicodedata.normalize("NFKC", name).upper()


@dataclass(frozen=True, slots=True)
class _CompiledKey:
    """One config key precompiled for matching; exactly one matcher is set."""

    key: str
    pattern: re.Pattern[str] | None = None
    substring: str | None = None

    def matches(self, name: str, norm_name: str) -> bool:
        if self.pattern is not None:
            return self.pattern.search(norm_name) is not None
        if self.substring is not None:
            return self.substring in name
        return False


def _compile_key(key: str) -> _CompiledKey | None:
    """Precompile one key; the OVERALL sentinel compiles to nothing."""
    if key == OVERALL_SENTINEL:
        return None
    folded = normalize(key)
    if _is_latin_key(folded):
        pattern = r"(?<![A-Z0-9])" + re.escape(folded) + r"(?![A-Z0-9])"
        return _CompiledKey(key=key, pattern=re.compile(pattern))
    return _CompiledKey(key=key, substring=key)


def token_match(key: str, name: str, norm_name: str) -> bool:
    """Old single-key matcher (compat helper; ``classify`` uses precompiled keys)."""
    compiled = _compile_key(key)
    return compiled is not None and compiled.matches(name, norm_name)


def _split_tiers(keys: Any) -> tuple[list[str], list[str]]:
    """Split a category spec into (strong_keys, fuzzy_keys). Ported verbatim.

    Accepts the legacy ``List[str]`` form and the tiered dict form
    (e.g. ``{"flags": [...], "iso": [...], "fuzzy_zh": [...]}``); a tier
    whose name contains ``fuzzy`` (case-insensitive) is fuzzy, other list
    tiers are strong, and non-list tier values are skipped.
    """
    if isinstance(keys, dict):
        strong: list[str] = []
        fuzzy: list[str] = []
        for tier_name, tier_keys in keys.items():
            if not isinstance(tier_keys, list):
                continue
            str_keys = [k for k in tier_keys if isinstance(k, str) and k.strip()]
            if "fuzzy" in str(tier_name).lower():
                fuzzy.extend(str_keys)
            else:
                strong.extend(str_keys)
        # Single CJK chars are always fuzzy, even if misplaced in a
        # strong tier by a hand-written config. Verbatim old quirk:
        # `k not in demoted` drops every occurrence of a demoted char.
        demoted = [k for k in strong if _is_single_cjk(k)]
        if demoted:
            strong = [k for k in strong if k not in demoted]
            fuzzy.extend(demoted)
        return strong, fuzzy
    seq = [k for k in keys if isinstance(k, str) and k.strip()] if isinstance(keys, list) else []
    strong = [k for k in seq if k != OVERALL_SENTINEL and not _is_single_cjk(k)]
    fuzzy = [k for k in seq if _is_single_cjk(k)]
    return strong, fuzzy


def _dedupe_keys(keys: list[str]) -> list[str]:
    """Drop later duplicates by folded form; first occurrence (and its
    original spelling) wins. Without this a duplicated single-CJK key
    fired twice in the detail report."""
    seen: set[str] = set()
    kept: list[str] = []
    for key in keys:
        folded = normalize(key)
        if folded in seen:
            continue
        seen.add(folded)
        kept.append(key)
    return kept


class CompiledCategories:
    """``categories`` mapping precompiled once into (strong, fuzzy) matchers per code.

    Category iteration order is the mapping's own order, which is also the
    order hits appear in ``classify`` details.
    """

    def __init__(self, categories: Mapping[str, Any]) -> None:
        self._by_code: dict[str, tuple[tuple[_CompiledKey, ...], tuple[_CompiledKey, ...]]] = {}
        for ctg, keys in categories.items():
            code = str(ctg)
            if not code.strip():
                logger.warning("classify: blank category code %r dropped at compile time", ctg)
                continue
            strong_keys, fuzzy_keys = _split_tiers(keys)
            self._by_code[code] = (
                tuple(c for c in (_compile_key(k) for k in _dedupe_keys(strong_keys)) if c is not None),
                tuple(c for c in (_compile_key(k) for k in _dedupe_keys(fuzzy_keys)) if c is not None),
            )

    @property
    def codes(self) -> tuple[str, ...]:
        return tuple(self._by_code)

    def __contains__(self, ctg: object) -> bool:
        return ctg in self._by_code

    def __iter__(self) -> Iterator[str]:
        return iter(self._by_code)

    def __len__(self) -> int:
        return len(self._by_code)


def classify(compiled: CompiledCategories, name: str) -> tuple[list[str], dict[str, list[str]]]:
    """Single-pass classification. Returns ``(chosen_list, deciding_detail)``.

    ``chosen_list`` matches the old ``classify(name, categories)`` exactly:
    exactly one strong hit -> that category; more than one strong hit ->
    ``[]`` (conflict); no strong hit -> the fuzzy tier decides the same
    way. ``detail`` maps each hit category of the deciding tier to its
    fired keys in config order (empty when nothing hit).
    """
    norm_name = normalize(name)
    strong_hits: list[str] = []
    strong_detail: dict[str, list[str]] = {}
    fuzzy_hits: list[str] = []
    fuzzy_detail: dict[str, list[str]] = {}
    for ctg, (strong_entries, fuzzy_entries) in compiled._by_code.items():
        fired_strong = [entry.key for entry in strong_entries if entry.matches(name, norm_name)]
        if fired_strong:
            strong_hits.append(ctg)
            strong_detail[ctg] = fired_strong
        fired_fuzzy = [entry.key for entry in fuzzy_entries if entry.matches(name, norm_name)]
        if fired_fuzzy:
            fuzzy_hits.append(ctg)
            fuzzy_detail[ctg] = fired_fuzzy
    if len(strong_hits) == 1:
        return strong_hits, strong_detail
    if len(strong_hits) > 1:
        return [], strong_detail
    if len(fuzzy_hits) == 1:
        return fuzzy_hits, fuzzy_detail
    if len(fuzzy_hits) > 1:
        return [], fuzzy_detail
    return [], {}


def _coerce_detail(value: object) -> dict[str, list[str]]:
    """Normalize a NodeView ``strong_detail`` payload to ``{ctg: [keys]}``.

    The view declares the field ``str | None`` while the classifier
    produces a mapping; accept both (a JSON string is parsed, anything
    unparsable degrades to an empty detail rather than crashing).
    """
    data: object = value
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except ValueError:
            return {}
    if not isinstance(data, Mapping):
        return {}
    detail: dict[str, list[str]] = {}
    for ctg, keys in data.items():
        if isinstance(keys, str):
            detail[str(ctg)] = [keys]
        elif isinstance(keys, Sequence):
            detail[str(ctg)] = [str(k) for k in keys]
    return detail


def build_region_report(views: Sequence[NodeView]) -> dict[str, Any]:
    """Build the classification report from already-classified NodeViews.

    Reads ``view.classify_name`` / ``view.category`` / ``view.strong_detail``
    only — never re-classifies. Returns the same yaml-safe shape as the old
    ``build_region_report(names, categories)``: summary counts, per-node
    status (single/conflict/none), the conflict list with matched detail,
    and the unclassified (tier-none) names. A view with no chosen category
    and a multi-entry detail is a conflict; otherwise it is unclassified.
    """
    nodes: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unclassified: list[str] = []
    for view in views:
        name = view.classify_name
        chosen = list(view.category)
        detail = _coerce_detail(view.strong_detail)
        if chosen:
            status = "single"
        elif len(detail) >= 2:
            status = "conflict"
        else:
            status = "none"
        nodes.append({"name": name, "chosen": chosen, "status": status})
        if status == "conflict":
            conflicts.append({"name": name, "matched": list(detail), "detail": detail})
        elif status == "none":
            unclassified.append(name)
    summary = {
        "total": len(nodes),
        "single": sum(1 for n in nodes if n["status"] == "single"),
        "conflict": len(conflicts),
        "none": len(unclassified),
    }
    return {"summary": summary, "conflicts": conflicts, "unclassified": unclassified, "nodes": nodes}
