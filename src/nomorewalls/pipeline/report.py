"""报告构建纯函数与广告拦截规则解析（设计 4.6）。

:func:`build_artifacts` 不读时钟、不碰文件与网络、不修改任何入参，
把全部产物组装成 ``{相对路径: 文本}`` 交由 runner 一次落盘。
deepcopy 只出现于本文件的白名单②：复制 base_conf/example_template
骨架与输出 dict（节点视图的 meta_out/clash_out）。
"""

from __future__ import annotations

import copy
import logging
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from nomorewalls.classify.engine import build_region_report
from nomorewalls.classify.grouping import build_category_groups
from nomorewalls.domain.constants import REGION_GROUP_NAME
from nomorewalls.domain.countries import enabled_main_map
from nomorewalls.domain.models import NodeView
from nomorewalls.infra.encoding import b64encodes
from nomorewalls.infra.fileio import render_csv
from nomorewalls.infra.yamlio import dump_yaml
from nomorewalls.pipeline.state import SourceRoundMetrics, SourceState, dump_state
from nomorewalls.settings import Settings

logger = logging.getLogger(__name__)

__all__ = ["DomainTree", "build_artifacts", "parse_adblock_rules"]


class DomainTree:
    """按域名段倒序建树，``get`` 还原后缀域名单（平移旧 fetch.py）。"""

    def __init__(self) -> None:
        self.children: dict[str, DomainTree] = {}
        self.here: bool = False

    def insert(self, domain: str) -> None:
        segs = domain.split(".")
        segs.reverse()
        self._insert(segs)

    def _insert(self, segs: list[str]) -> None:
        if not segs:
            self.here = True
            return
        if segs[0] not in self.children:
            self.children[segs[0]] = DomainTree()
        child = self.children[segs[0]]
        del segs[0]
        child._insert(segs)

    def remove(self, domain: str) -> None:
        segs = domain.split(".")
        segs.reverse()
        self._remove(segs)

    def _remove(self, segs: list[str]) -> None:
        self.here = False
        if not segs:
            self.children.clear()
            return
        if segs[0] in self.children:
            child = self.children[segs[0]]
            del segs[0]
            child._remove(segs)

    def get(self) -> list[str]:
        ret: list[str] = []
        for name, child in self.children.items():
            if child.here:
                ret.append(name)
            else:
                ret.extend(unique + "." + name for unique in child.get())
        return ret


def _is_valid_ipv4(domain: str) -> bool:
    """四段全数字且每段非空、非 '0' 开头的多位（排除 '020' 类非标准段）。"""
    segs = domain.split(".")
    if len(segs) != 4 or not domain.replace(".", "").isdigit():
        return False
    return all(seg and not (seg[0] == "0" and seg != "0") for seg in segs)


def parse_adblock_rules(
    block_texts: Sequence[str],
    white_texts: Sequence[str],
    adblock_policy: str,
) -> list[tuple[str, str]]:
    """把 adblock 黑/白名单文本解析成有序 ``(rule_key, policy)`` 列表。

    逐行平移旧 ``merge_adblock``；输出确定性顺序（白名单 5）：
    IP 规则 sorted 先出，随后 sorted(domain_keys) 的 DOMAIN-KEYWORD，
    最后 sorted 域名树结果的 DOMAIN-SUFFIX（不被任何 domain_key 包含）。
    """
    blocked: set[str] = set()
    unblock: set[str] = set()
    for text in block_texts:
        for raw_line in text.strip().splitlines():
            line = raw_line.strip()
            if not line or line[0] in "!#":
                continue
            if line[:2] == "@@":
                unblock.add(line.split("^")[0].strip("@|^"))
            elif (
                line[:2] == "||"
                and "/" not in line
                and "?" not in line
                and (line[-1] == "^" or line.endswith("$all"))
            ):
                blocked.add(line.strip("al").strip("|^$"))
    for text in white_texts:
        for raw_line in text.strip().splitlines():
            line = raw_line.strip()
            # 注意: 白名单原逻辑只判 '!' 不判 '#'
            if not line or line[0] == "!":
                continue
            unblock.add(line.split("^")[0].strip("|^"))

    domain_keys: set[str] = set()
    ip_rules: list[str] = []
    domain_root = DomainTree()
    for domain in sorted(blocked):
        if "/" in domain:
            continue
        if "*" in domain:
            stripped = domain.strip("*")
            if "*" not in stripped:
                domain_keys.add(stripped)
            continue
        if _is_valid_ipv4(domain):
            ip_rules.append(f"IP-CIDR,{domain}/32")
        elif domain.replace(".", "").isdigit() and len(domain.split(".")) == 4:
            # 四段纯数字但非标准（如前导零 1.2.3.020）：旧 merge_adblock 的
            # for-else 整条丢弃，不入域名后缀树（影子比对裁决，对齐旧语义）。
            continue
        else:
            domain_root.insert(domain)
    for domain in unblock:
        domain_root.remove(domain)

    rules: list[tuple[str, str]] = [
        (rule_key, adblock_policy) for rule_key in dict.fromkeys(sorted(ip_rules))
    ]
    rules.extend(
        (f"DOMAIN-KEYWORD,{key}", adblock_policy) for key in sorted(domain_keys)
    )
    for domain in sorted(domain_root.get()):
        if any(key in domain for key in domain_keys):
            continue
        rules.append((f"DOMAIN-SUFFIX,{domain}", adblock_policy))
    return rules


def _group_by_name(groups: Sequence[Mapping[str, Any]], name: str) -> Mapping[str, Any]:
    for group in groups:
        if group.get("name") == name:
            return group
    raise ValueError(f"proxy-groups 中找不到组: {name}")


def _synthesize_rules(
    base_conf: Mapping[str, Any],
    adblock_rules: Sequence[tuple[str, str]],
) -> tuple[dict[str, str], list[str]]:
    """先填 adblock 规则，再单遍 config rules 合成最终规则表（平移旧主流程）。"""
    rules: dict[str, str] = {}
    for key, policy in adblock_rules:
        rules[key] = policy
    keywords: list[str] = []
    suffixes: list[str] = []
    match_rule: str | None = None
    for rule in base_conf.get("rules") or []:
        rule_text = str(rule)
        tmp = rule_text.strip().split(",")
        if len(tmp) == 2 and tmp[0] == "MATCH":
            match_rule = rule_text
            break
        if len(tmp) == 3:
            rtype, rargument, rpolicy = tmp
            if rtype == "DOMAIN-KEYWORD":
                keywords.append(rargument)
            elif rtype == "DOMAIN-SUFFIX":
                suffixes.append(rargument)
        elif len(tmp) == 4:
            rtype, rargument, rpolicy, rresolve = tmp
            rpolicy = rpolicy + "," + rresolve
        else:
            logger.warning("规则 %r 无法被解析，跳过", rule_text)
            continue
        for kwd in keywords:
            if kwd in rargument and kwd != rargument:
                break
        else:
            for sfx in suffixes:
                if ("." + rargument).endswith("." + sfx) and sfx != rargument:
                    break
            else:
                key = f"{rtype},{rargument}"
                if key not in rules:
                    rules[key] = rpolicy
    if match_rule is None:
        raise ValueError("构建产物失败: base_conf['rules'] 中缺少 MATCH 规则")
    rules_list = [f"{key},{value}" for key, value in rules.items()] + [match_rule]
    return rules, rules_list


def _source_report_rows(
    source_metrics: Sequence[SourceRoundMetrics],
    next_state: SourceState,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for metrics in source_metrics:
        record = next_state.sources.get(metrics.spec_key)
        rows.append(
            {
                "spec_key": metrics.spec_key,
                "url": metrics.request_url,
                "status": record.status if record is not None else "unknown",
                "score": record.score if record is not None else None,
                "fetch_ok": bool(metrics.fetch_ok),
                "raw_count": metrics.raw_count,
                "contributed_nodes": metrics.contributed_nodes,
                "new_unique_nodes": metrics.new_unique_nodes,
                "poison_count": metrics.poison_count,
                "elapsed_ms": metrics.elapsed_ms,
            }
        )
    return rows


def build_artifacts(
    *,
    settings: Settings,
    views: Sequence[NodeView],
    source_metrics: Sequence[SourceRoundMetrics],
    csv_source_rows: Sequence[tuple[int, str, int]],
    unknown: Sequence[str],
    next_state: SourceState,
    state_round_advanced: bool,
    base_conf: Mapping[str, Any],
    example_template: Mapping[str, Any],
    adblock_rules: Sequence[tuple[str, str]],
    now: datetime,
) -> dict[str, str]:
    """由纯数据组装全部产物文本（设计 4.6）。

    不读时钟/文件/网络，不修改入参。返回键为相对 ``output_dir`` 的
    POSIX 路径字符串。``state_round_advanced`` 为假时仍返回完整的
    ``source_state.yml``，由 runner 落盘前 pop 保证磁盘字节零改动。
    """
    rules, rules_list = _synthesize_rules(base_conf, adblock_rules)

    has_categories = bool(settings.categories)
    ctg_nodes: dict[str, list[Any]] = {}
    ctg_nodes_meta: dict[str, list[Any]] = {}
    if has_categories:
        ctg_nodes = {ctg: [] for ctg in settings.categories}
        ctg_nodes_meta = {ctg: [] for ctg in settings.categories}
        for view in views:
            if view.meta_out is None or len(view.category) != 1:
                continue
            ctg = view.category[0]
            if ctg not in ctg_nodes:
                logger.debug("分类码不在初始化键中，跳过分桶: %s", ctg)
                continue
            ctg_nodes_meta[ctg].append(copy.deepcopy(dict(view.meta_out)))
            if view.clash_out is not None:
                ctg_nodes[ctg].append(copy.deepcopy(dict(view.clash_out)))

    proxies = [copy.deepcopy(dict(v.clash_out)) for v in views if v.clash_out is not None]
    proxies_meta = [copy.deepcopy(dict(v.meta_out)) for v in views if v.meta_out is not None]
    names_clash = list(dict.fromkeys(p["name"] for p in proxies))
    names_meta = list(dict.fromkeys(p["name"] for p in proxies_meta))

    region_groups: list[dict[str, Any]] = []
    region_selects: list[str] = []
    meta_region_groups: list[dict[str, Any]] = []
    meta_region_selects: list[str] = []
    if has_categories:
        ctg_base = dict(_group_by_name(base_conf.get("proxy-groups") or [], REGION_GROUP_NAME))
        enabled = enabled_main_map()
        clash_map = {ctg: [p["name"] for p in bucket] for ctg, bucket in ctg_nodes.items()}
        meta_map = {ctg: [p["name"] for p in bucket] for ctg, bucket in ctg_nodes_meta.items()}
        region_groups, region_selects = build_category_groups(
            clash_map, enabled, ctg_base, names_clash, settings.main_ai_exclude_ctgs
        )
        meta_region_groups, meta_region_selects = build_category_groups(
            meta_map, enabled, ctg_base, names_meta, settings.main_ai_exclude_ctgs
        )

    def _build_conf(
        proxy_list: list[Any],
        names: list[str],
        category_groups: list[dict[str, Any]],
        category_selects: list[str],
        *,
        clash_dns: bool,
    ) -> dict[str, Any]:
        conf = copy.deepcopy(dict(base_conf))
        conf["proxies"] = proxy_list
        conf["rules"] = list(rules_list)
        for group in conf.get("proxy-groups") or []:
            if group.get("include-all"):
                del group["include-all"]
                group["proxies"] = list(names)
        if has_categories:
            region_group = _group_by_name(conf.get("proxy-groups") or [], REGION_GROUP_NAME)
            # _group_by_name 返回的映射来自 deepcopy 后的 conf，直接写入
            region_group["proxies"] = list(category_selects)  # type: ignore[index]
            conf["proxy-groups"].extend(copy.deepcopy(category_groups))
        if clash_dns:
            dns = conf.get("dns")
            if isinstance(dns, dict) and "enhanced-mode" in dns:
                dns["enhanced-mode"] = "fake-ip"
        return conf

    conf_clash = _build_conf(proxies, names_clash, region_groups, region_selects, clash_dns=True)
    conf_meta = _build_conf(
        proxies_meta, names_meta, meta_region_groups, meta_region_selects, clash_dns=False
    )

    header = now.strftime("# Update: %Y-%m-%d %H:%M\n")
    artifacts: dict[str, str] = {
        "list.yml": header + dump_yaml(conf_clash),
        "list.meta.yml": header + dump_yaml(conf_meta),
    }

    list_raw = "".join(
        view.share_uri + "\n"
        for view in views
        if view.ray_ok and view.share_uri is not None
    ) + "".join(item + "\n" for item in sorted(unknown))
    artifacts["list_raw.txt"] = list_raw
    artifacts["list.txt"] = b64encodes(list_raw)

    csv_rows: list[list[Any]] = [["序号", "链接", "节点数"]]
    csv_rows.extend([source_id, url, count] for source_id, url, count in csv_source_rows)
    csv_rows.append([])
    csv_rows.append(["总计", "", len(views)])
    artifacts["list_result.csv"] = render_csv(csv_rows)

    artifacts["source_state.yml"] = dump_state(next_state)
    artifacts["snippets/nodes.yml"] = dump_yaml({"proxies": proxies})
    artifacts["snippets/nodes.meta.yml"] = dump_yaml({"proxies": proxies_meta})

    if has_categories:
        for ctg in ctg_nodes:
            artifacts[f"snippets/nodes_{ctg}.yml"] = dump_yaml({"proxies": ctg_nodes[ctg]})
        for ctg in ctg_nodes_meta:
            artifacts[f"snippets/nodes_{ctg}.meta.yml"] = dump_yaml(
                {"proxies": ctg_nodes_meta[ctg]}
            )
        meta_views = [v for v in views if v.meta_out is not None]
        artifacts["snippets/region_report.yml"] = dump_yaml(build_region_report(meta_views))

        payloads: dict[str, list[str]] = {fname: [] for fname in settings.name_map.values()}
        for key, policy_value in rules.items():
            policy_prefix = policy_value.split(",")[0]
            if policy_prefix in settings.name_map:
                payloads.setdefault(settings.name_map[policy_prefix], []).append(key)
        for fname, payload in payloads.items():
            artifacts[f"snippets/{fname}.yml"] = dump_yaml({"payload": payload})

        template = copy.deepcopy(dict(example_template))
        rules_online = {
            key: template[key]
            for key in ("dns", "proxy-groups", "rule-providers", "rules")
            if key in template
        }
        for group in rules_online.get("proxy-groups") or []:
            if isinstance(group, dict) and "use" in group:
                del group["use"]
                group["include-all"] = True
        artifacts["snippets/rules_online.yml"] = dump_yaml(rules_online)

        rules_yaml = copy.deepcopy(rules_online)
        rules_yaml.pop("rule-providers", None)
        rules_yaml["rules"] = list(rules_list)
        artifacts["snippets/rules.yml"] = dump_yaml(rules_yaml)

    report_rows = _source_report_rows(source_metrics, next_state)
    summary = {
        "total_sources": len(report_rows),
        "active": sum(1 for row in report_rows if row["status"] == "active"),
        "probation": sum(1 for row in report_rows if row["status"] == "probation"),
        "candidate_remove": sum(1 for row in report_rows if row["status"] == "candidate_remove"),
        "quarantined": sum(1 for row in report_rows if row["status"] == "quarantined"),
        "round_seq": next_state.round_seq,
        "state_round_advanced": state_round_advanced,
    }
    artifacts["snippets/source_report.yml"] = dump_yaml(
        {"summary": summary, "sources": report_rows}
    )
    metrics_rows: list[list[Any]] = [
        [
            "url",
            "status",
            "score",
            "fetch_ok",
            "raw_count",
            "contributed_nodes",
            "new_unique_nodes",
            "poison_count",
            "elapsed_ms",
        ]
    ]
    metrics_rows.extend(
        [
            row["url"],
            row["status"],
            row["score"],
            row["fetch_ok"],
            row["raw_count"],
            row["contributed_nodes"],
            row["new_unique_nodes"],
            row["poison_count"],
            row["elapsed_ms"],
        ]
        for row in report_rows
    )
    artifacts["snippets/source_metrics.csv"] = render_csv(metrics_rows)
    return artifacts
