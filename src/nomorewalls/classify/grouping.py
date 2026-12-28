"""Category proxy-group builder (v4): AI groups + region groups.

Ported from the old ``grouping.py`` with the design 4.5 contract:

- ``url_test_group`` / ``fallback_group`` build one group dict from a base
  template. Defaults: google probe URL, 300s interval; ``tolerance=20``
  only for url-test (fallback member order is priority, so tolerance is
  actively removed there, even if the base template carried one).
- ``build_category_groups`` iterates ``ctg_nodes_map`` keys in order and
  emits a group only for codes present in ``enabled_main_map`` (code ->
  display name; buckets are always keyed by code, never by display name).
  A non-empty bucket becomes a url-test group; an empty bucket emits no
  group at all and is omitted from the selector list too. Country groups
  exist only when they hold real members.
- The two AI groups always lead: ``🤖 AI`` (url-test, or the same
  REJECT/select shape when empty) over ``all_names`` deduplicated via
  ``dict.fromkeys`` minus every member of the excluded buckets
  (default CN/HK/RU), then ``🤖 AI稳定`` (fallback) unconditionally over
  the same proxies.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from nomorewalls.domain.constants import AI_GROUP_NAME, AI_STABLE_GROUP_NAME, REJECT_POLICY
from nomorewalls.settings import DEFAULT_MAIN_AI_EXCLUDE_CTGS

__all__ = [
    "AI_EXCLUDE_CTGS",
    "AI_GROUP_NAME",
    "AI_STABLE_GROUP_NAME",
    "DEFAULT_GROUP_URL",
    "build_category_groups",
    "fallback_group",
    "url_test_group",
]

# 单点定义在 settings.DEFAULT_MAIN_AI_EXCLUDE_CTGS，此处仅引用做缺省值，
# 保证函数缺省与 Settings.main_ai_exclude_ctgs 缺省永远一致。
AI_EXCLUDE_CTGS = DEFAULT_MAIN_AI_EXCLUDE_CTGS
DEFAULT_GROUP_URL = "https://www.google.com/"

_TEST_ONLY_KEYS = ("url", "interval", "tolerance")


def url_test_group(
    base: Mapping[str, Any],
    name: str,
    proxies: Sequence[str],
    *,
    url: str = DEFAULT_GROUP_URL,
    interval: int = 300,
    tolerance: int = 20,
) -> dict[str, Any]:
    """One url-test group dict copied from ``base`` with probe settings applied."""
    group = dict(base)
    group["name"] = name
    group["type"] = "url-test"
    group["url"] = url
    group["interval"] = interval
    group["tolerance"] = tolerance
    group["proxies"] = list(proxies)
    return group


def fallback_group(
    base: Mapping[str, Any],
    name: str,
    proxies: Sequence[str],
    *,
    url: str = DEFAULT_GROUP_URL,
    interval: int = 300,
) -> dict[str, Any]:
    """One fallback group dict copied from ``base``; tolerance is never present."""
    group = dict(base)
    group["name"] = name
    group["type"] = "fallback"
    group["url"] = url
    group["interval"] = interval
    group.pop("tolerance", None)
    group["proxies"] = list(proxies)
    return group


def _empty_group(base: Mapping[str, Any], name: str) -> dict[str, Any]:
    """REJECT placeholder for the AI functional group when it has no nodes.

    Only functional groups that must always exist use this. Country groups
    never do: an empty country bucket simply emits no group (see
    ``build_category_groups``).
    """
    group = dict(base)
    for key in _TEST_ONLY_KEYS:
        group.pop(key, None)
    group["name"] = name
    group["proxies"] = [REJECT_POLICY]
    return group


def build_category_groups(
    ctg_nodes_map: Mapping[str, Sequence[str]],
    enabled_main_map: Mapping[str, str],
    ctg_base: Mapping[str, Any],
    all_names: Sequence[str],
    ai_exclude_ctgs: Sequence[str] = AI_EXCLUDE_CTGS,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Build AI groups + region groups. Returns ``(groups, select_names)``.

    ``groups`` are dicts to append to ``proxy-groups``; ``select_names``
    becomes the region selector's ``proxies`` (AI names first, then region
    display names, in order). Pure: inputs are never mutated.
    """
    country_groups: list[dict[str, Any]] = []
    country_names: list[str] = []
    for ctg, members in ctg_nodes_map.items():
        if ctg not in enabled_main_map:
            continue
        member_list = list(members)
        if not member_list:
            continue
        disp_name = enabled_main_map[ctg]
        group = url_test_group(ctg_base, disp_name, member_list)
        country_groups.append(group)
        country_names.append(disp_name)

    excluded: set[str] = set()
    for ctg in ai_exclude_ctgs:
        excluded.update(ctg_nodes_map.get(ctg, ()))
    ai_nodes = [n for n in dict.fromkeys(all_names) if n not in excluded]
    if ai_nodes:
        ai_group = url_test_group(ctg_base, AI_GROUP_NAME, ai_nodes)
    else:
        ai_group = _empty_group(ctg_base, AI_GROUP_NAME)
    stable_group = fallback_group(ctg_base, AI_STABLE_GROUP_NAME, ai_group["proxies"])

    groups = [ai_group, stable_group] + country_groups
    select_names = [AI_GROUP_NAME, AI_STABLE_GROUP_NAME] + country_names
    return groups, select_names
