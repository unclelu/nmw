"""Shared Clash/Meta category-group builder (Task 4).

Both render paths previously duplicated this logic line-for-line; any
future edit to one copy (e.g. the AI-group rule) silently diverged the
other. There is now exactly one implementation.
"""

AI_EXCLUDE_CTGS = ("CN", "HK", "RU")
AI_GROUP_NAME = "🤖 AI"


def build_category_groups(ctg_nodes_map, all_names, ctg_base, ctg_disp):
    """Build region groups + AI group. Returns (groups, select_names).

    Pure: never touches fetch.py globals. `groups` are the disp dicts to
    append to `proxy-groups`; `select_names` becomes the trailing
    selector's `proxies` (region names + AI name, in order).
    """
    groups = []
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
        groups.append(disp)
        select_names.append(disp["name"])
    exclude = set()
    for ctg in AI_EXCLUDE_CTGS:
        exclude.update(_["name"] for _ in ctg_nodes_map.get(ctg, []))
    ai_nodes = [n for n in all_names if n not in exclude]
    disp = ctg_base.copy()
    disp["name"] = AI_GROUP_NAME
    if not ai_nodes:
        disp["proxies"] = ["REJECT"]
    else:
        disp["proxies"] = ai_nodes
        disp["type"] = "url-test"
        disp["url"] = "https://www.google.com/"
        disp["interval"] = 300
        disp["tolerance"] = 20
    groups.append(disp)
    select_names.append(disp["name"])
    return groups, select_names
