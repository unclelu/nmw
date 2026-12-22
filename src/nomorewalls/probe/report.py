"""Naming, grouping, invariants and artifacts for verified probe output."""

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from nomorewalls.classify.grouping import fallback_group, url_test_group
from nomorewalls.domain import countries
from nomorewalls.domain.capabilities import clash_eligible as _capabilities_clash_eligible
from nomorewalls.domain.constants import (
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    REGION_GROUP_NAME,
)
from nomorewalls.domain.identity import identity_key
from nomorewalls.infra.encoding import b64encodes
from nomorewalls.infra.yamlio import dump_yaml
from nomorewalls.probe.attribution import Attribution
from nomorewalls.protocols.registry import to_share_uri
from nomorewalls.settings import Settings

__all__ = [
    "AI_GROUP_NAME",
    "AI_STABLE_GROUP_NAME",
    "FULL_GROUP_PREFIXES",
    "OTHER_GROUP_NAME",
    "OUTPUT_CLASH",
    "OUTPUT_META",
    "OUTPUT_TXT",
    "REGION_GROUP_NAME",
    "UNKNOWN_GROUP_NAME",
    "assert_invariants",
    "build_country_groups",
    "build_names",
    "build_probe_artifacts",
    "build_probe_configs",
    "clash_eligible",
    "filter_clash_indices",
    "rebuild_groups",
    "rename_nodes",
    "rule_target",
    "to_share_links",
    "build_txt",
]

UNKNOWN_GROUP_NAME = "\U0001F310 未知归属"
OTHER_GROUP_NAME = "\U0001F310 其他地区"
FULL_GROUP_PREFIXES = ("\u267B", "\U0001F530", "\u2705")

OUTPUT_META = "list.verified.meta.yml"
OUTPUT_CLASH = "list.verified.yml"
OUTPUT_TXT = "list.verified.txt"

_AI_GROUP_NAME = AI_GROUP_NAME
_STABLE_GROUP_NAME = AI_STABLE_GROUP_NAME
_REGION_GROUP_NAME = REGION_GROUP_NAME
_UNKNOWN_GROUP_NAME = UNKNOWN_GROUP_NAME
_OTHER_GROUP_NAME = OTHER_GROUP_NAME
_FULL_GROUP_PREFIXES = FULL_GROUP_PREFIXES

Entry = tuple[Mapping[str, Any], Attribution, str]

_LEGACY_TW_GROUP_NAME = "\U0001F1F9\U0001F1FC 台湾"


def _opts(data: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = data.get(key)
    return value if isinstance(value, Mapping) else {}


def _sort_tiebreak_key(data: Mapping[str, Any]) -> str:
    """Stable sha256 tiebreak for %03d numbering only; never an identity."""
    ntype = data.get("type", "") or ""
    path = ""
    if ntype == "vmess":
        net = data.get("network", "") or ""
        path = net + ":"
        if not net:
            pass
        elif net == "ws":
            opts = _opts(data, "ws-opts")
            headers = opts.get("headers", {}) or {}
            host = headers.get("Host", "") if isinstance(headers, Mapping) else ""
            path += host or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "h2":
            opts = _opts(data, "h2-opts")
            path += ",".join(opts.get("host", []) or [])
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += _opts(data, "grpc-opts").get("grpc-service-name", "") or ""
    elif ntype == "ss":
        opts = _opts(data, "plugin-opts")
        path = opts.get("host", "") or ""
        path += "/" + (opts.get("path", "") or "")
    elif ntype == "ssr":
        path = data.get("obfs-param", "") or ""
    elif ntype == "trojan":
        path = (data.get("sni", "") or "") + ":"
        net = data.get("network", "") or ""
        if not net:
            pass
        elif net == "ws":
            opts = _opts(data, "ws-opts")
            headers = opts.get("headers", {}) or {}
            host = headers.get("Host", "") if isinstance(headers, Mapping) else ""
            path += host or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += _opts(data, "grpc-opts").get("grpc-service-name", "") or ""
    elif ntype == "vless":
        path = (data.get("sni", "") or "") + ":"
        net = data.get("network", "") or ""
        if not net:
            pass
        elif net == "ws":
            opts = _opts(data, "ws-opts")
            headers = opts.get("headers", {}) or {}
            host = headers.get("Host", "") if isinstance(headers, Mapping) else ""
            path += host or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += _opts(data, "grpc-opts").get("grpc-service-name", "") or ""
    elif ntype == "hysteria2":
        path = (data.get("sni", "") or "") + ":"
        path += (data.get("obfs-password", "") or "") + ":"
    path += "@" + ",".join(data.get("alpn", []) or []) + "@"
    path += str(data.get("password", "") or "") + str(data.get("uuid", "") or "")
    server = data.get("server", "") or ""
    port = data.get("port", "")
    if port is None:
        port = ""
    hashstr = f"{ntype}:{server}:{port}:{path}"
    return hashlib.sha256(hashstr.encode("utf-8")).hexdigest()


def build_names(
    nodes: Sequence[Mapping[str, Any]], attributions: Sequence[Attribution]
) -> list[str]:
    if len(nodes) != len(attributions):
        raise ValueError(
            f"nodes/attributions length mismatch: {len(nodes)} != {len(attributions)}"
        )
    order = sorted(
        range(len(nodes)),
        key=lambda i: (
            str(nodes[i].get("server") or "").lower(),
            nodes[i].get("port") or 0,
            str(nodes[i].get("type") or ""),
            _sort_tiebreak_key(nodes[i]),
        ),
    )
    buckets: dict[str | None, list[int]] = {}
    for idx in order:
        buckets.setdefault(attributions[idx].country_code, []).append(idx)
    counters: dict[str | None, int] = {}
    names: list[str] = [""] * len(nodes)
    for idx in order:
        attr = attributions[idx]
        code = attr.country_code
        counters[code] = counters.get(code, 0) + 1
        number = counters[code]
        if attr.source == "unknown" or code is None:
            names[idx] = f"\U0001F310 未知-{number:03d}\u00B7未测"
        elif attr.source == "exit":
            names[idx] = f"{countries.flag_for(code)} {countries.name_zh_for(code)}-{number:03d}"
        else:
            names[idx] = (
                f"{countries.flag_for(code)} {countries.name_zh_for(code)}-{number:03d}\u00B7未测"
            )
        if names[idx].endswith("-"):
            names[idx] = names[idx].rstrip("-")
    return names


def rename_nodes(
    nodes: Sequence[Mapping[str, Any]], new_names: Sequence[str]
) -> list[dict[str, Any]]:
    if len(nodes) != len(new_names):
        raise ValueError(f"nodes/names length mismatch: {len(nodes)} != {len(new_names)}")
    return [{**node, "name": new_names[i]} for i, node in enumerate(nodes)]


def clash_eligible(node: Mapping[str, Any]) -> bool:
    return bool(_capabilities_clash_eligible(node))


def filter_clash_indices(nodes: Sequence[Mapping[str, Any]]) -> list[int]:
    return [i for i, node in enumerate(nodes) if clash_eligible(node)]


def _threshold(settings: Any) -> int:
    return int(getattr(settings, "min_country_group_size", 3) or 3) if settings else 3


def _code_counts(entries: Sequence[Entry]) -> dict[str | None, int]:
    counts: dict[str | None, int] = {}
    for _node, attr, _name in entries:
        counts[attr.country_code] = counts.get(attr.country_code, 0) + 1
    return counts


def _disp_for_code(code: str | None, code_counts: Mapping[str | None, int], threshold: int) -> str:
    if code is None:
        return UNKNOWN_GROUP_NAME
    if code_counts.get(code, 0) >= threshold:
        return countries.group_name(code)
    return OTHER_GROUP_NAME


def build_country_groups(
    entries: Sequence[Entry], settings: Settings | Any
) -> list[dict[str, Any]]:
    threshold = _threshold(settings)
    excluded = set(getattr(settings, "probe_ai_excluded_countries", ()) or ())
    members: dict[str, list[str]] = {}
    for _node, attr, new_name in entries:
        if attr.country_code is not None:
            members.setdefault(attr.country_code, []).append(new_name)
    priority = countries.verified_priority()
    priority_set = set(priority)
    ordered = [code for code in priority if code in members] + sorted(
        code for code in members if code not in priority_set
    )
    country_groups: list[dict[str, Any]] = []
    small_names: list[str] = []
    for code in ordered:
        if len(members[code]) >= threshold:
            country_groups.append(url_test_group({}, countries.group_name(code), members[code]))
        else:
            small_names.extend(members[code])
    if small_names:
        country_groups.append(url_test_group({}, OTHER_GROUP_NAME, small_names))
    unknown_names = [name for _n, attr, name in entries if attr.country_code is None]
    if unknown_names:
        country_groups.append(url_test_group({}, UNKNOWN_GROUP_NAME, unknown_names))
    ai_members = [
        name
        for _n, attr, name in entries
        if attr.country_code is not None and attr.country_code not in excluded
    ] or ["REJECT"]
    ai_group = url_test_group({}, AI_GROUP_NAME, ai_members)
    ai_stable_group = fallback_group({}, AI_STABLE_GROUP_NAME, ai_members)
    return [ai_group, ai_stable_group, *country_groups]


def rebuild_groups(
    skeleton_groups: Sequence[Mapping[str, Any]],
    entries: Sequence[Entry],
    version_indices: Sequence[int],
    settings: Settings | Any,
) -> list[dict[str, Any]]:
    threshold = _threshold(settings)
    version_entries = [entries[i] for i in version_indices]
    version_index_set = set(version_indices)
    generated = build_country_groups(version_entries, settings)
    ai_generated = next(group for group in generated if group["name"] == AI_GROUP_NAME)
    ai_stable_generated = next(
        group for group in generated if group["name"] == AI_STABLE_GROUP_NAME
    )
    country_generated = [
        group
        for group in generated
        if group["name"] not in (AI_GROUP_NAME, AI_STABLE_GROUP_NAME)
    ]
    country_names = [str(group["name"]) for group in country_generated]
    country_name_set = set(country_names)
    counts = _code_counts(version_entries)
    small_codes = {
        code
        for code, count in counts.items()
        if code is not None and count < threshold
    }
    region_members = [AI_GROUP_NAME, AI_STABLE_GROUP_NAME, *country_names]
    version_new_names = [entry[2] for entry in version_entries]
    reverse = countries.reverse_code_map()
    old_name_index: dict[str, int] = {}
    for idx, entry in enumerate(entries):
        old_name = entry[0].get("name")
        if isinstance(old_name, str) and old_name not in old_name_index:
            old_name_index[old_name] = idx
    by_name: dict[Any, Mapping[str, Any]] = {
        group.get("name"): group for group in skeleton_groups
    }
    discard = set(reverse) | {UNKNOWN_GROUP_NAME, OTHER_GROUP_NAME, AI_GROUP_NAME, AI_STABLE_GROUP_NAME}
    functional: list[dict[str, Any]] = []
    for group in skeleton_groups:
        name = group.get("name")
        if isinstance(name, str) and name in discard:
            continue
        if name == REGION_GROUP_NAME:
            functional.append({**group, "proxies": list(region_members)})
        elif isinstance(name, str) and name.startswith(FULL_GROUP_PREFIXES):
            functional.append({**group, "proxies": list(version_new_names)})
        else:
            mapped: list[Any] = []
            for member in group.get("proxies") or []:
                if isinstance(member, str) and member in old_name_index:
                    idx = old_name_index[member]
                    if idx in version_index_set:
                        mapped.append(entries[idx][2])
                elif isinstance(member, str) and member in reverse:
                    code = reverse[member]
                    new_disp = countries.group_name(code)
                    if new_disp in country_name_set:
                        mapped.append(new_disp)
                    elif code in small_codes and OTHER_GROUP_NAME in country_name_set:
                        mapped.append(OTHER_GROUP_NAME)
                else:
                    mapped.append(member)
            functional.append({**group, "proxies": mapped})
    region_idx = next(
        (i for i, group in enumerate(functional) if group.get("name") == REGION_GROUP_NAME),
        None,
    )
    if region_idx is not None:
        region_group = functional.pop(region_idx)
        manual_idx = next(
            (
                i
                for i, group in enumerate(functional)
                if isinstance(group.get("name"), str) and group["name"].startswith("\u2705")
            ),
            None,
        )
        if manual_idx is not None:
            functional.insert(manual_idx + 1, region_group)
        else:
            functional.insert(region_idx, region_group)
    ai_skeleton = by_name.get(AI_GROUP_NAME)
    if ai_skeleton is not None:
        ai_group: dict[str, Any] = {**ai_skeleton, "proxies": list(ai_generated["proxies"])}
    else:
        ai_group = ai_generated
    return [*functional, ai_group, ai_stable_generated, *country_generated]


def rule_target(rule: str) -> str:
    fields = [field.strip() for field in str(rule).split(",")]
    if not fields:
        return ""
    if fields[0] == "MATCH" and len(fields) >= 2:
        return fields[1]
    return fields[2] if len(fields) >= 3 else ""


def assert_invariants(
    meta_cfg: Mapping[str, Any],
    clash_cfg: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any = None,
) -> None:
    threshold = _threshold(settings)
    # 1: source counts
    exit_count = sum(1 for _n, attr, _nm in entries if attr.source == "exit")
    server_count = sum(1 for _n, attr, _nm in entries if attr.source == "server")
    unknown_count = sum(1 for _n, attr, _nm in entries if attr.source == "unknown")
    assert exit_count + server_count + unknown_count == len(entries) == len(names), (
        "§5.3 第1条违背: exit+server+unknown != len(entries) 或 != len(names)"
    )
    # 2: names unique
    assert len(set(names)) == len(names), "§5.3 第2条违背: 重命名后节点名不唯一"
    versions: list[tuple[str, Mapping[str, Any], list[int]]] = [
        ("meta", meta_cfg, list(range(len(entries)))),
        ("clash", clash_cfg, list(clash_indices)),
    ]
    for label, cfg, _idxs in versions:
        proxies = list(cfg.get("proxies") or [])
        groups = list(cfg.get("proxy-groups") or [])
        proxy_names = {p.get("name") for p in proxies}
        group_names = {g.get("name") for g in groups}
        # 3: group members must resolve
        legal = proxy_names | group_names | {"DIRECT", "REJECT"}
        for group in groups:
            for member in group.get("proxies") or []:
                assert member in legal, (
                    f"§5.3 第3条违背: {label} 组 {group.get('name')} 成员 {member!r} "
                    "不属于本版本代理名/组名/DIRECT/REJECT"
                )
        # 5: rule targets must resolve
        legal_rules = group_names | {"DIRECT", "REJECT"}
        for rule in cfg.get("rules") or []:
            assert rule_target(str(rule)) in legal_rules, (
                f"§5.3 第5条违背: {label} 规则目标未解析: {rule!r}"
            )
    # 4: clash identity subset meta (by identity_key, never the tiebreak key)
    meta_identities = {
        identity_key(p) for p in (meta_cfg.get("proxies") or []) if isinstance(p, Mapping)
    }
    clash_identities = {
        identity_key(p) for p in (clash_cfg.get("proxies") or []) if isinstance(p, Mapping)
    }
    assert clash_identities <= meta_identities, "§5.3 第4条违背: clash 身份不属于 meta 身份集合"
    # 6: per-version country partitioning
    possible_country_names = (
        {countries.group_name(code) for code in countries.countries()}
        | {
            countries.group_name(code)
            for code in (attr.country_code for _n, attr, _nm in entries)
            if code is not None
        }
        | set(countries.reverse_code_map())
        | {UNKNOWN_GROUP_NAME, OTHER_GROUP_NAME}
    )
    for label, cfg, idxs in versions:
        version_entries = [entries[i] for i in idxs]
        expected_names = {entries[i][2] for i in idxs}
        proxies = list(cfg.get("proxies") or [])
        groups = list(cfg.get("proxy-groups") or [])
        assert len(proxies) == len(idxs), (
            f"§5.3 第6条违背: {label} 节点数 {len(proxies)} != 版本条目数 {len(idxs)}"
        )
        assert {p.get("name") for p in proxies} == expected_names, (
            f"§5.3 第6条违背: {label} 代理名集合与本版本新名不一致"
        )
        counts = _code_counts(version_entries)
        expected_country_groups = {
            _disp_for_code(code, counts, threshold) for code in counts
        }
        present_country_groups = {
            g.get("name") for g in groups if g.get("name") in possible_country_names
        }
        assert present_country_groups == expected_country_groups, (
            f"§5.3 第6条违背: {label} 国家组集合 {present_country_groups} "
            f"!= 期望 {expected_country_groups}"
        )
        by_name = {g.get("name"): g for g in groups}
        seen_names: set[Any] = set()
        for group_name in expected_country_groups:
            members = list(by_name[group_name].get("proxies") or [])
            expected_members: list[str] = []
            for _n, attr, new_name in version_entries:
                if _disp_for_code(attr.country_code, counts, threshold) == group_name:
                    expected_members.append(new_name)
            assert len(members) == len(expected_members) and set(members) == set(expected_members), (
                f"§5.3 第6条违背: {label} 国家组 {group_name} 成员与期望不一致"
            )
            assert seen_names.isdisjoint(members), (
                f"§5.3 第6条违背: {label} 国家组 {group_name} 与其他国家组成员重叠"
            )
            seen_names.update(members)
        assert seen_names == expected_names, (
            f"§5.3 第6条违背: {label} 国家组成员并集与本版本节点集合不一致"
        )
    # Extra: legacy TW display group name must never survive; TW/CN disjoint.
    for label, cfg, _idxs in versions:
        groups = list(cfg.get("proxy-groups") or [])
        group_names = {g.get("name") for g in groups}
        assert _LEGACY_TW_GROUP_NAME not in group_names, (
            f"§5.3 额外违背: {label} 不应含旧组名 {_LEGACY_TW_GROUP_NAME!r}"
        )
        by_name = {g.get("name"): g for g in groups}
        tw_group = by_name.get(countries.group_name("TW"))
        cn_group = by_name.get(countries.group_name("CN"))
        if tw_group is not None and cn_group is not None:
            overlap = set(tw_group.get("proxies") or []) & set(cn_group.get("proxies") or [])
            assert not overlap, (
                f"§5.3 额外违背: {label} 🇨🇳 台湾 与 🇨🇳 中国 组成员重叠"
            )


def to_share_links(nodes: Sequence[Mapping[str, Any]]) -> tuple[list[str], int]:
    links: list[str] = []
    dropped = 0
    for node in nodes:
        try:
            links.append(to_share_uri(node))
        except Exception:
            dropped += 1
    return links, dropped


def build_txt(nodes: Sequence[Mapping[str, Any]]) -> tuple[str, int]:
    links, dropped = to_share_links(nodes)
    if not links:
        return "", dropped
    return b64encodes("\n".join(links)), dropped


def build_probe_configs(
    meta: Mapping[str, Any],
    clash: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    meta_out: dict[str, Any] = {
        **meta,
        "proxies": rename_nodes([entry[0] for entry in entries], names),
        "proxy-groups": rebuild_groups(
            list(meta.get("proxy-groups") or []),
            entries,
            list(range(len(entries))),
            settings,
        ),
    }
    clash_entries = [entries[i] for i in clash_indices]
    clash_out: dict[str, Any] = {
        **clash,
        "proxies": rename_nodes(
            [entry[0] for entry in clash_entries],
            [names[i] for i in clash_indices],
        ),
        "proxy-groups": rebuild_groups(
            list(clash.get("proxy-groups") or []),
            entries,
            list(clash_indices),
            settings,
        ),
    }
    return meta_out, clash_out


def build_probe_artifacts(
    meta: Mapping[str, Any],
    clash: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any,
) -> dict[str, str]:
    meta_out, clash_out = build_probe_configs(
        meta, clash, entries, names, clash_indices, settings
    )
    txt_text, _dropped = build_txt(list(meta_out["proxies"]))
    return {
        OUTPUT_META: dump_yaml(meta_out),
        OUTPUT_CLASH: dump_yaml(clash_out),
        OUTPUT_TXT: txt_text,
    }
