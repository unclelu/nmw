"""Naming, grouping, invariants and artifacts for verified probe output."""

import hashlib
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from nomorewalls.classify.grouping import fallback_group, url_test_group
from nomorewalls.domain import countries
from nomorewalls.domain.capabilities import clash_eligible as _capabilities_clash_eligible
from nomorewalls.domain.constants import (
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    BUILTIN_POLICIES,
    REGION_GROUP_NAME,
    REJECT_POLICY,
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
    "GroupExpectation",
    "InvariantError",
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
    "build_probe_configs_with_expectations",
    "clash_eligible",
    "filter_clash_indices",
    "rebuild_groups",
    "rename_nodes",
    "rule_target",
    "to_share_links",
    "build_txt",
]

UNKNOWN_GROUP_NAME = "\U0001f310 未知归属"
OTHER_GROUP_NAME = "\U0001f310 其他地区"
FULL_GROUP_PREFIXES = ("\u267b", "\U0001f530", "\u2705")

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

logger = logging.getLogger(__name__)


class InvariantError(Exception):
    """A built artifact violated the recorded group expectations."""


@dataclass(frozen=True)
class GroupExpectation:
    """Members a group must contain, recorded while the group is built."""

    version: str
    name: str
    kind: str
    members: tuple[str, ...]


_LEGACY_TW_GROUP_NAME = "\U0001f1f9\U0001f1fc 台湾"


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


def build_names(nodes: Sequence[Mapping[str, Any]], attributions: Sequence[Attribution]) -> list[str]:
    if len(nodes) != len(attributions):
        raise ValueError(f"nodes/attributions length mismatch: {len(nodes)} != {len(attributions)}")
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
            names[idx] = f"\U0001f310 未知-{number:03d}\u00b7未测"
        elif attr.source == "exit":
            names[idx] = f"{countries.flag_for(code)} {countries.name_zh_for(code)}-{number:03d}"
        else:
            names[idx] = f"{countries.flag_for(code)} {countries.name_zh_for(code)}-{number:03d}\u00b7未测"
        if names[idx].endswith("-"):
            names[idx] = names[idx].rstrip("-")
    return names


def rename_nodes(nodes: Sequence[Mapping[str, Any]], new_names: Sequence[str]) -> list[dict[str, Any]]:
    if len(nodes) != len(new_names):
        raise ValueError(f"nodes/names length mismatch: {len(nodes)} != {len(new_names)}")
    return [{**node, "name": new_names[i]} for i, node in enumerate(nodes)]


def clash_eligible(node: Mapping[str, Any]) -> bool:
    return bool(_capabilities_clash_eligible(node))


def filter_clash_indices(nodes: Sequence[Mapping[str, Any]]) -> list[int]:
    return [i for i, node in enumerate(nodes) if clash_eligible(node)]


def _threshold(settings: Any) -> int:
    if not settings:
        return 3
    value = getattr(settings, "min_country_group_size", 3)
    return 3 if value is None else int(value)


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


def build_country_groups(entries: Sequence[Entry], settings: Settings | Any) -> list[dict[str, Any]]:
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
        name for _n, attr, name in entries if attr.country_code is not None and attr.country_code not in excluded
    ] or [REJECT_POLICY]
    ai_group = url_test_group({}, AI_GROUP_NAME, ai_members)
    ai_stable_group = fallback_group({}, AI_STABLE_GROUP_NAME, ai_members)
    return [ai_group, ai_stable_group, *country_groups]


def _rebuild_groups_with_expectations(
    skeleton_groups: Sequence[Mapping[str, Any]],
    entries: Sequence[Entry],
    version_indices: Sequence[int],
    settings: Settings | Any,
) -> tuple[list[dict[str, Any]], list[tuple[str, str, tuple[str, ...]]]]:
    threshold = _threshold(settings)
    version_entries = [entries[i] for i in version_indices]
    generated = build_country_groups(version_entries, settings)
    ai_generated = next(group for group in generated if group["name"] == AI_GROUP_NAME)
    ai_stable_generated = next(group for group in generated if group["name"] == AI_STABLE_GROUP_NAME)
    country_generated = [group for group in generated if group["name"] not in (AI_GROUP_NAME, AI_STABLE_GROUP_NAME)]
    country_names = [str(group["name"]) for group in country_generated]
    country_name_set = set(country_names)
    counts = _code_counts(version_entries)
    small_codes = {code for code, count in counts.items() if code is not None and count < threshold}
    region_members = [AI_GROUP_NAME, AI_STABLE_GROUP_NAME, *country_names]
    version_new_names = [entry[2] for entry in version_entries]
    expectations: list[tuple[str, str, tuple[str, ...]]] = []
    reverse = countries.reverse_code_map()
    # The old-name index only registers nodes inside this version subset.
    # Registering the full entry set instead made a same-named twin outside
    # the subset steal the mapping (or drop the member entirely), and made
    # two in-subset twins silently resolve to the first one. Ambiguous old
    # names are counted, warned about, and dropped from the index.
    old_name_index: dict[str, int] = {}
    ambiguous_old_names: dict[str, int] = {}
    for idx in version_indices:
        old_name = entries[idx][0].get("name")
        if not isinstance(old_name, str):
            continue
        if old_name in old_name_index:
            ambiguous_old_names[old_name] = ambiguous_old_names.get(old_name, 0) + 1
        else:
            old_name_index[old_name] = idx
    for old_name in ambiguous_old_names:
        old_name_index.pop(old_name, None)
    if ambiguous_old_names:
        logger.warning(
            "旧名映射重名 %d 组（%s），相关成员引用已丢弃",
            len(ambiguous_old_names),
            ambiguous_old_names,
        )
    by_name: dict[Any, Mapping[str, Any]] = {group.get("name"): group for group in skeleton_groups}
    discard = set(reverse) | {UNKNOWN_GROUP_NAME, OTHER_GROUP_NAME, AI_GROUP_NAME, AI_STABLE_GROUP_NAME}
    functional: list[dict[str, Any]] = []
    for group in skeleton_groups:
        name = group.get("name")
        if isinstance(name, str) and name in discard:
            continue
        if name == REGION_GROUP_NAME:
            functional.append({**group, "proxies": list(region_members)})
            expectations.append((REGION_GROUP_NAME, "region", tuple(region_members)))
        elif isinstance(name, str) and name.startswith(FULL_GROUP_PREFIXES):
            functional.append({**group, "proxies": list(version_new_names)})
            expectations.append((name, "functional", tuple(version_new_names)))
        else:
            mapped: list[Any] = []
            for member in group.get("proxies") or []:
                if isinstance(member, str) and member in ambiguous_old_names:
                    continue  # ambiguous old name: drop instead of guessing
                elif isinstance(member, str) and member in old_name_index:
                    mapped.append(entries[old_name_index[member]][2])
                elif isinstance(member, str) and member in reverse:
                    code = reverse[member]
                    new_disp = countries.group_name(code)
                    if new_disp in country_name_set:
                        mapped.append(new_disp)
                    elif code in small_codes and OTHER_GROUP_NAME in country_name_set:
                        mapped.append(OTHER_GROUP_NAME)
                else:
                    mapped.append(member)
            expectations.append(
                (
                    name if isinstance(name, str) else str(name),
                    "functional",
                    tuple(str(member) for member in mapped),
                )
            )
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
    expectations.append((AI_GROUP_NAME, "ai", tuple(str(p) for p in ai_group.get("proxies") or [])))
    expectations.append(
        (
            AI_STABLE_GROUP_NAME,
            "ai_stable",
            tuple(str(p) for p in ai_stable_generated.get("proxies") or []),
        )
    )
    for country_group in country_generated:
        expectations.append(
            (
                str(country_group.get("name")),
                "country",
                tuple(str(p) for p in country_group.get("proxies") or []),
            )
        )
    return [*functional, ai_group, ai_stable_generated, *country_generated], expectations


def rebuild_groups(
    skeleton_groups: Sequence[Mapping[str, Any]],
    entries: Sequence[Entry],
    version_indices: Sequence[int],
    settings: Settings | Any,
) -> list[dict[str, Any]]:
    groups, _expectations = _rebuild_groups_with_expectations(skeleton_groups, entries, version_indices, settings)
    return groups


def rule_target(rule: str) -> str:
    fields = [field.strip() for field in str(rule).split(",")]
    if not fields:
        return ""
    if fields[0] == "MATCH" and len(fields) >= 2:
        return fields[1]
    return fields[2] if len(fields) >= 3 else ""


def _check_group_expectations(
    label: str,
    groups: Sequence[Mapping[str, Any]],
    expectations: Sequence[GroupExpectation],
) -> None:
    seen: set[Any] = set()
    for group in groups:
        group_name = group.get("name")
        if group_name in seen:
            raise InvariantError(f"产物不变量违背: {label} 组名重复: {group_name!r}")
        seen.add(group_name)
    expected_names = {exp.name for exp in expectations}
    extra = sorted(str(name) for name in seen - expected_names)
    if extra:
        raise InvariantError(f"产物不变量违背: {label} 出现期望之外的组: {extra}")
    by_name: dict[Any, Mapping[str, Any]] = {group.get("name"): group for group in groups}
    for exp in expectations:
        group = by_name.get(exp.name)
        if group is None:
            raise InvariantError(f"产物不变量违背: {label} 缺少{exp.kind}组 {exp.name!r}")
        members = list(group.get("proxies") or [])
        if list(members) != list(exp.members):
            raise InvariantError(
                f"产物不变量违背: {label} {exp.kind}组 {exp.name!r} 成员与构建期望不一致: "
                f"期望 {sorted(exp.members)} 实际 {sorted(str(m) for m in members)}"
            )


def assert_invariants(
    meta_cfg: Mapping[str, Any],
    clash_cfg: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any = None,
    expectations: Sequence[GroupExpectation] | None = None,
) -> None:
    threshold = _threshold(settings)
    # 1: source counts
    exit_count = sum(1 for _n, attr, _nm in entries if attr.source == "exit")
    server_count = sum(1 for _n, attr, _nm in entries if attr.source == "server")
    unknown_count = sum(1 for _n, attr, _nm in entries if attr.source == "unknown")
    if exit_count + server_count + unknown_count != len(entries) or len(entries) != len(names):
        raise InvariantError("§5.3 第1条违背: exit+server+unknown != len(entries) 或 != len(names)")
    # 2: names unique
    if len(set(names)) != len(names):
        raise InvariantError("§5.3 第2条违背: 重命名后节点名不唯一")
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
        legal = proxy_names | group_names | BUILTIN_POLICIES
        for group in groups:
            for member in group.get("proxies") or []:
                if member not in legal:
                    raise InvariantError(
                        f"§5.3 第3条违背: {label} 组 {group.get('name')} 成员 {member!r} "
                        "不属于本版本代理名/组名/DIRECT/REJECT"
                    )
        # 5: rule targets must resolve
        legal_rules = group_names | BUILTIN_POLICIES
        for rule in cfg.get("rules") or []:
            if rule_target(str(rule)) not in legal_rules:
                raise InvariantError(f"§5.3 第5条违背: {label} 规则目标未解析: {rule!r}")
    # 4: clash identity subset meta (by identity_key, never the tiebreak key)
    meta_identities = {identity_key(p) for p in (meta_cfg.get("proxies") or []) if isinstance(p, Mapping)}
    clash_identities = {identity_key(p) for p in (clash_cfg.get("proxies") or []) if isinstance(p, Mapping)}
    if not clash_identities <= meta_identities:
        raise InvariantError("§5.3 第4条违背: clash 身份不属于 meta 身份集合")
    # 6: per-version country partitioning
    possible_country_names = (
        {countries.group_name(code) for code in countries.countries()}
        | {countries.group_name(code) for code in (attr.country_code for _n, attr, _nm in entries) if code is not None}
        | set(countries.reverse_code_map())
        | {UNKNOWN_GROUP_NAME, OTHER_GROUP_NAME}
    )
    for label, cfg, idxs in versions:
        version_entries = [entries[i] for i in idxs]
        expected_names = {entries[i][2] for i in idxs}
        proxies = list(cfg.get("proxies") or [])
        groups = list(cfg.get("proxy-groups") or [])
        if len(proxies) != len(idxs):
            raise InvariantError(f"§5.3 第6条违背: {label} 节点数 {len(proxies)} != 版本条目数 {len(idxs)}")
        if {p.get("name") for p in proxies} != expected_names:
            raise InvariantError(f"§5.3 第6条违背: {label} 代理名集合与本版本新名不一致")
        if expectations is not None:
            version_expectations = [exp for exp in expectations if exp.version == label]
            # An empty clash version is not published, so it carries no
            # group expectations to compare against.
            if version_expectations:
                _check_group_expectations(label, groups, version_expectations)
            continue
        counts = _code_counts(version_entries)
        expected_country_groups = {_disp_for_code(code, counts, threshold) for code in counts}
        present_country_groups = {g.get("name") for g in groups if g.get("name") in possible_country_names}
        if present_country_groups != expected_country_groups:
            raise InvariantError(
                f"§5.3 第6条违背: {label} 国家组集合 {present_country_groups} != 期望 {expected_country_groups}"
            )
        by_name = {g.get("name"): g for g in groups}
        seen_names: set[Any] = set()
        for group_name in expected_country_groups:
            members = list(by_name[group_name].get("proxies") or [])
            expected_members: list[str] = []
            for _n, attr, new_name in version_entries:
                if _disp_for_code(attr.country_code, counts, threshold) == group_name:
                    expected_members.append(new_name)
            if len(members) != len(expected_members) or set(members) != set(expected_members):
                raise InvariantError(f"§5.3 第6条违背: {label} 国家组 {group_name} 成员与期望不一致")
            if not seen_names.isdisjoint(members):
                raise InvariantError(f"§5.3 第6条违背: {label} 国家组 {group_name} 与其他国家组成员重叠")
            seen_names.update(members)
        if seen_names != expected_names:
            raise InvariantError(f"§5.3 第6条违背: {label} 国家组成员并集与本版本节点集合不一致")
    # 旧台湾组名不得残留。国家组两两不交已由上面第6条按真实成员保证，
    # 不再为某两个组单列专项检查。
    for label, cfg, _idxs in versions:
        groups = list(cfg.get("proxy-groups") or [])
        group_names = {g.get("name") for g in groups}
        if _LEGACY_TW_GROUP_NAME in group_names:
            raise InvariantError(f"§5.3 额外违背: {label} 不应含旧组名 {_LEGACY_TW_GROUP_NAME!r}")


def to_share_links(
    nodes: Sequence[Mapping[str, Any]],
) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (share links, drop detail) for nodes that cannot convert.

    Each drop detail item is ``(node name, failure reason)`` so the probe
    output can say exactly which node was lost and why.
    """
    links: list[str] = []
    dropped: list[tuple[str, str]] = []
    for node in nodes:
        try:
            links.append(to_share_uri(node))
        except Exception as exc:
            name = str(node.get("name") or "(无名节点)")
            dropped.append((name, f"{type(exc).__name__}: {exc}"))
    return links, dropped


def build_txt(
    nodes: Sequence[Mapping[str, Any]],
) -> tuple[str, list[tuple[str, str]]]:
    links, dropped = to_share_links(nodes)
    if not links:
        return "", dropped
    return b64encodes("\n".join(links)), dropped


def build_probe_configs_with_expectations(
    meta: Mapping[str, Any],
    clash: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any,
) -> tuple[dict[str, Any], dict[str, Any], list[GroupExpectation]]:
    def _build_one(
        skeleton_cfg: Mapping[str, Any],
        indices: Sequence[int],
        version: str,
    ) -> tuple[dict[str, Any], list[GroupExpectation]]:
        # 本地验证版把已确认出口的节点排在前面；其余节点保持原有相对顺序。
        ordered_indices = sorted(
            indices,
            key=lambda i: 0 if entries[i][1].source == "exit" else 1,
        )
        groups, raw_expectations = _rebuild_groups_with_expectations(
            list(skeleton_cfg.get("proxy-groups") or []),
            entries,
            ordered_indices,
            settings,
        )
        built: dict[str, Any] = {
            **skeleton_cfg,
            "proxies": rename_nodes(
                [entries[i][0] for i in ordered_indices],
                [names[i] for i in ordered_indices],
            ),
            "proxy-groups": groups,
        }
        # An empty clash version is not published (empty-clash semantics):
        # it carries no expectations, and the caller must not write it out.
        if version == "clash" and not indices:
            return built, []
        return built, [
            GroupExpectation(version, exp_name, exp_kind, exp_members)
            for exp_name, exp_kind, exp_members in raw_expectations
        ]

    meta_out, meta_expectations = _build_one(meta, list(range(len(entries))), "meta")
    clash_out, clash_expectations = _build_one(clash, list(clash_indices), "clash")
    return meta_out, clash_out, [*meta_expectations, *clash_expectations]


def build_probe_configs(
    meta: Mapping[str, Any],
    clash: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    meta_out, clash_out, _expectations = build_probe_configs_with_expectations(
        meta, clash, entries, names, clash_indices, settings
    )
    return meta_out, clash_out


def build_probe_artifacts(
    meta: Mapping[str, Any],
    clash: Mapping[str, Any],
    entries: Sequence[Entry],
    names: Sequence[str],
    clash_indices: Sequence[int],
    settings: Settings | Any,
) -> dict[str, str]:
    meta_out, clash_out = build_probe_configs(meta, clash, entries, names, clash_indices, settings)
    txt_text, _dropped = build_txt(list(meta_out["proxies"]))
    return {
        OUTPUT_META: dump_yaml(meta_out),
        OUTPUT_CLASH: dump_yaml(clash_out),
        OUTPUT_TXT: txt_text,
    }
