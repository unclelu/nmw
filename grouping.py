"""Shared Clash/Meta category-group builder (Task 4).

Both render paths previously duplicated this logic line-for-line; any
future edit to one copy (e.g. the AI-group rule) silently diverged the
other. There is now exactly one implementation.
"""

AI_EXCLUDE_CTGS = ("CN", "HK", "RU")
AI_GROUP_NAME = "🤖 AI"
AI_STABLE_GROUP_NAME = "🤖 AI稳定"


def build_category_groups(ctg_nodes_map, all_names, ctg_base, ctg_disp):
    """Build AI groups + region groups. Returns (groups, select_names).

    Pure: never touches fetch.py globals. `groups` are the disp dicts to
    append to `proxy-groups`; `select_names` becomes the region selector's
    `proxies` (AI names first, then region names, in order).

    Output order mirrors probe_exits.py (unified layout): 🤖 AI (url-test)
    and 🤖 AI稳定 (fallback, same members, no tolerance) precede every
    country group. Both AI groups fall back to ["REJECT"] when empty.
    """
    country_groups = []
    select_names = []
    for ctg, payload in ctg_nodes_map.items():
        if ctg not in ctg_disp:
            continue
        disp = ctg_base.copy()
        disp["name"] = ctg_disp[ctg]
        if not payload:
            disp["proxies"] = ["REJECT"]
        else:
            disp["proxies"] = [_["name"] for _ in payload]
            disp["type"] = "url-test"
            disp["url"] = "https://www.google.com/"
            disp["interval"] = 300
            disp["tolerance"] = 20
        country_groups.append(disp)
        select_names.append(disp["name"])
    exclude = set()
    for ctg in AI_EXCLUDE_CTGS:
        exclude.update(_["name"] for _ in ctg_nodes_map.get(ctg, []))
    ai_nodes = [n for n in all_names if n not in exclude]
    ai_base = ctg_base.copy()
    ai_base["name"] = AI_GROUP_NAME
    if not ai_nodes:
        ai_base["proxies"] = ["REJECT"]
    else:
        ai_base["proxies"] = ai_nodes
        ai_base["type"] = "url-test"
        ai_base["url"] = "https://www.google.com/"
        ai_base["interval"] = 300
        ai_base["tolerance"] = 20
    stable = ctg_base.copy()
    stable["name"] = AI_STABLE_GROUP_NAME
    stable["proxies"] = list(ai_base["proxies"])
    stable["type"] = "fallback"
    stable["url"] = "https://www.google.com/"
    stable["interval"] = 300
    stable.pop("tolerance", None)  # fallback: member order is priority, no tolerance
    ai_groups = [ai_base, stable]
    groups = ai_groups + country_groups
    select_names = [g["name"] for g in ai_groups] + select_names
    return groups, select_names
