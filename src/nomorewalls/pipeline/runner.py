"""run_fetch 组合根（设计 4.1/4.4/4.6）。

承担全部网络与文件 IO 预取：读 config.yml/example.yml/sources.list 与
账本、（定向）解析源、抓取订阅、合并与状态机推进、抓 adblock 规则，
最后把纯数据交给 build_artifacts 并经 commit_files_atomically 落盘。
账本损坏（StateFileError）与构建异常向上抛出，由 cli 决定退出码。
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from nomorewalls.classify.engine import CompiledCategories, classify
from nomorewalls.domain.constants import ADBLOCK_GROUP_NAME
from nomorewalls.domain.models import NodeView
from nomorewalls.infra.fileio import commit_files_atomically
from nomorewalls.infra.net import HttpError, decode_subscription_bytes, normalize_local_url
from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.pipeline.fetcher import FetchFailure, FetchOk, fetch_all
from nomorewalls.pipeline.merge import MergeContext
from nomorewalls.pipeline.report import build_artifacts, parse_adblock_rules
from nomorewalls.pipeline.sources import (
    HttpGetter,
    SourceSpec,
    parse_source_lines,
    resolve_sources,
    resolve_sources_detailed,
)
from nomorewalls.pipeline.state import (
    SourceRoundMetrics,
    SourceState,
    decide_fetch,
    load_state,
    prune_stale_sources,
    record_outcome,
    record_skipped_round,
)
from nomorewalls.pipeline.subscription import (
    ItemParseResult,
    apply_source_filters,
    convert_items,
    parse_subscription,
)
from nomorewalls.settings import Settings, apply_special_period, convert_source_url

logger = logging.getLogger(__name__)

__all__ = ["run_fetch"]


def _load_mapping(path: Path, *, required: bool) -> dict[str, Any]:
    if not path.exists():
        if required:
            raise ValueError(f"缺少必需的配置文件: {path}")
        return {}
    loaded = load_yaml(path.read_text(encoding="utf-8"))
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: 顶层 YAML 必须是映射, got {type(loaded).__name__}")
    return loaded


def _adblock_policy(base_conf: Mapping[str, Any]) -> str:
    for group in base_conf.get("proxy-groups") or []:
        if isinstance(group, Mapping) and group.get("name") == ADBLOCK_GROUP_NAME:
            return str(group["name"])
    raise ValueError(f"proxy-groups 中找不到广告拦截组: {ADBLOCK_GROUP_NAME}")


def _fetch_adblock_texts(
    settings: Settings,
    http_client: HttpGetter,
    urls: tuple[str, ...],
) -> list[str]:
    texts: list[str] = []
    timeout = (settings.connect_timeout, settings.read_timeout)
    for url in urls:
        request_url = normalize_local_url(convert_source_url(url, settings.network_mode), settings.input_dir)
        try:
            response = http_client.get(request_url, timeout=timeout)
        except HttpError as exc:
            logger.warning("adblock 列表抓取失败，跳过: %s (%s)", url, exc)
            continue
        if response.status_code != 200:
            logger.warning("adblock 列表非 200，跳过: %s (status=%s)", url, response.status_code)
            continue
        texts.append(decode_subscription_bytes(response.content))
    return texts


def _write_github_summary(
    environ: Mapping[str, str],
    *,
    round_seq: int,
    advanced: bool,
    node_count: int,
    next_state: SourceState,
) -> None:
    """把 Markdown 摘要追加到 $GITHUB_STEP_SUMMARY；失败只记 warning。"""
    target = environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    counts = {"active": 0, "probation": 0, "candidate_remove": 0, "quarantined": 0}
    for record in next_state.sources.values():
        if record.status in counts:
            counts[record.status] += 1
    lines = [
        "## NoMoreWalls 抓取摘要",
        "",
        f"- 轮次: {round_seq}（{'已推进' if advanced else '未推进账本'}）",
        f"- 节点数: {node_count}",
        "- 源状态: " + ", ".join(f"{name}={count}" for name, count in counts.items()),
    ]
    if counts["candidate_remove"]:
        lines.append(f"- ⚠ candidate_remove 源 {counts['candidate_remove']} 个，建议人工从 sources.list 清理")
    text = "\n".join(lines) + "\n"
    try:
        with Path(target).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        logger.warning("写入 GITHUB_STEP_SUMMARY 失败，跳过: %s (%s)", target, exc)


def run_fetch(
    settings: Settings,
    http_client: HttpGetter,
    clock: Callable[[], datetime],
    environ: Mapping[str, str],
) -> int:
    """组合根：执行一轮抓取并落盘全部产物，成功返回 0。

    顺序：先 apply_special_period；读账本与配置；按 stop/fetch_sources/
    include_sources 决定参与源；fetch_all 抓取后逐源解析过滤与合并；
    finalize 投毒门后构造 NodeView；状态机推进（定向/不推进轮账本
    原样且落盘时 pop 掉 source_state.yml）；抓 adblock 并合成规则；
    build_artifacts 一次成文后 commit_files_atomically 落盘。
    """
    now = clock()
    settings = apply_special_period(settings, now.date())
    input_dir = settings.input_dir
    output_dir = settings.output_dir or input_dir

    base_conf = _load_mapping(input_dir / "config.yml", required=True)
    if settings.categories:
        example_template = _load_mapping(input_dir / "snippets" / "example.yml", required=True)
    else:
        example_template = {}
    prev_state = load_state(input_dir / "source_state.yml")

    fetching = False
    all_specs: list[SourceSpec] = []
    participation: dict[str, bool] = {}
    failed_airports: tuple[str, ...] = ()
    if not settings.stop and settings.fetch_sources:
        fetching = True
        if settings.include_sources:
            # 定向调试轮：只解析 include_sources 里指定的 URL，跳过账本过滤
            plan = parse_source_lines("\n".join(settings.include_sources), settings.network_mode)
            all_specs = resolve_sources(plan, http_client, settings)
            participation = {spec.spec_key: True for spec in all_specs}
        else:
            sources_path = input_dir / "sources.list"
            if sources_path.exists():
                plan = parse_source_lines(sources_path.read_text(encoding="utf-8"), settings.network_mode)
            else:
                logger.warning("sources.list 不存在，本轮无源可抓: %s", sources_path)
                if prev_state.sources:
                    # 源表缺失但账本非空：多半是挂载/同步事故，继续推进会
                    # 把整个账本剪空；响亮中止且不写任何产物。
                    logger.error(
                        "sources.list 缺失但账本有 %s 个源条目，中止本轮且不写入任何文件: %s",
                        len(prev_state.sources),
                        sources_path,
                    )
                    return 1
                plan = parse_source_lines("", settings.network_mode)
            resolved = resolve_sources_detailed(plan, http_client, settings)
            all_specs = resolved.specs
            failed_airports = resolved.failed_airports
            if not all_specs and prev_state.sources:
                # 源表文件存在但解析不出任何可抓源（多半被清空/写坏），且账本
                # 非空: 继续推进会写出一份空产物覆盖已发布 list.yml。镜像
                # 源表缺失保护，响亮中止且不写任何文件。
                logger.error(
                    "sources.list 存在但解析不出任何源，账本有 %s 个条目，中止本轮且不写入任何文件: %s",
                    len(prev_state.sources),
                    sources_path,
                )
                return 1
            for spec in all_specs:
                prev = prev_state.sources.get(spec.spec_key)
                participation[spec.spec_key] = decide_fetch(
                    prev,
                    round_seq=prev_state.round_seq,
                    quarantine_cooldown_rounds=settings.quarantine_cooldown_rounds,
                    include_quarantined=settings.include_quarantined,
                )
    to_fetch = [spec for spec in all_specs if participation.get(spec.spec_key, False)]

    outcomes = fetch_all(to_fetch, http_client, settings, clock=clock) if to_fetch else []

    merge_ctx = MergeContext(settings)
    csv_source_rows: list[tuple[int, str, int]] = []
    # 中间指标先记原始字段，合并 stats 在 finalize 后回填
    pending: list[dict[str, Any]] = []
    for source_id, outcome in enumerate(outcomes):
        spec = outcome.spec
        if isinstance(outcome, FetchOk):
            sub_result = parse_subscription(outcome.text)
            if sub_result.parse_ok:
                filtered, warning = apply_source_filters(sub_result.items, spec.fragment_cfg)
                if warning:
                    logger.warning("源 %s 过滤告警: %s", spec.spec_key, warning)
                converted = convert_items(filtered)
                csv_count = len(filtered)
            else:
                logger.warning("源 %s 整体解析失败: %s", spec.spec_key, sub_result.error)
                converted = ItemParseResult()
                csv_count = 0
            merge_ctx.add_parsed(source_id, converted)
            pending.append(
                {
                    "spec": spec,
                    "fetch_ok": outcome.fetch_ok,
                    "http_status": outcome.http_status,
                    "error_kind": None,
                    "parse_ok": sub_result.parse_ok and converted.parse_ok,
                    "raw_count": sub_result.raw_count,
                    "elapsed_ms": outcome.elapsed_ms,
                    "byte_size": outcome.byte_size,
                }
            )
        else:
            assert isinstance(outcome, FetchFailure)
            csv_count = 0
            merge_ctx.add_parsed(source_id, ItemParseResult())
            pending.append(
                {
                    "spec": spec,
                    "fetch_ok": False,
                    "http_status": outcome.http_status,
                    "error_kind": outcome.reason,
                    "parse_ok": False,
                    "raw_count": 0,
                    "elapsed_ms": outcome.elapsed_ms,
                    "byte_size": 0,
                }
            )
        csv_source_rows.append((source_id, spec.request_url, csv_count))

    merge_result = merge_ctx.finalize()
    stats_by_id = {stats.source_id: stats for stats in merge_result.stats}
    source_metrics: list[SourceRoundMetrics] = []
    for source_id, item in enumerate(pending):
        stats = stats_by_id.get(source_id)
        spec = item["spec"]
        source_metrics.append(
            SourceRoundMetrics(
                spec_key=spec.spec_key,
                request_url=spec.request_url,
                fetch_ok=item["fetch_ok"],
                http_status=item["http_status"],
                error_kind=item["error_kind"],
                parse_ok=item["parse_ok"],
                raw_count=item["raw_count"],
                parsed_count=stats.parsed_count if stats else 0,
                bad_line_count=stats.bad_line_count if stats else 0,
                poison_count=stats.poison_count if stats else 0,
                new_unique_nodes=stats.new_unique_nodes if stats else 0,
                contributed_nodes=stats.contributed_nodes if stats else 0,
                duplicate_nodes=stats.duplicate_nodes if stats else 0,
                elapsed_ms=item["elapsed_ms"],
                byte_size=item["byte_size"],
            )
        )

    compiled = CompiledCategories(settings.categories) if settings.categories else None
    views: list[NodeView] = []
    for node in merge_result.merged.values():
        if compiled is not None:
            chosen, detail = classify(compiled, node.classify_name)
            views.append(
                NodeView(
                    node,
                    settings,
                    category=tuple(chosen),
                    strong_detail=detail,
                )
            )
        else:
            views.append(NodeView(node, settings))

    # 状态机推进: 正常轮才推进并清理陈旧源; 定向/保护/不抓源轮账本原样;
    # 解析出零源时也不推进（防源表被清空导致账本被剪光）
    advanced = bool(fetching and not settings.include_sources and all_specs)
    if advanced:
        new_round = prev_state.round_seq + 1
        now_iso = now.isoformat()
        metrics_by_key = {m.spec_key: m for m in source_metrics}
        new_sources = {}
        for spec in all_specs:
            prev = prev_state.sources.get(spec.spec_key)
            if participation.get(spec.spec_key, False):
                new_sources[spec.spec_key] = record_outcome(
                    prev,
                    metrics_by_key[spec.spec_key],
                    round_seq=new_round,
                    now_iso=now_iso,
                    total_new=merge_result.total_new,
                )
            else:
                if prev is None:
                    raise ValueError(f"跳过轮次但账本中无此源条目: {spec.spec_key}")
                new_sources[spec.spec_key] = record_skipped_round(prev, round_seq=new_round)
        keep_keys = {spec.spec_key for spec in all_specs} | set(settings.include_sources)
        if failed_airports:
            # 账本没有机场归属字段，无法精确知道哪些条目来自失败机场的
            # 展开源；保守保留：本轮未出现的上轮条目一律原样带过一轮，
            # 下一轮若机场恢复正常仍不在册则照常剪除。
            rescued = [key for key in prev_state.sources if key not in keep_keys]
            for key in rescued:
                new_sources[key] = prev_state.sources[key]
            keep_keys |= set(rescued)
            logger.warning(
                "机场列表抓取失败 %s 个，本轮保留其展开源账本条目 %s 个不剪除",
                len(failed_airports),
                len(rescued),
            )
        next_state = prune_stale_sources(SourceState(version=2, round_seq=new_round, sources=new_sources), keep_keys)
    else:
        next_state = prev_state

    if settings.fetch_adblock:
        block_texts = _fetch_adblock_texts(settings, http_client, settings.abfurls)
        white_texts = _fetch_adblock_texts(settings, http_client, settings.abfwhite)
        adblock_rules = parse_adblock_rules(block_texts, white_texts, _adblock_policy(base_conf))
    else:
        adblock_rules = []

    artifacts = build_artifacts(
        settings=settings,
        views=views,
        source_metrics=source_metrics,
        csv_source_rows=csv_source_rows,
        unknown=sorted(merge_result.unknown),
        next_state=next_state,
        state_round_advanced=advanced,
        base_conf=base_conf,
        example_template=example_template,
        adblock_rules=adblock_rules,
        now=now,
    )
    if not advanced:
        # 不推进轮次: 磁盘上的 source_state.yml 字节级零改动
        artifacts.pop("source_state.yml", None)

    files = {output_dir.joinpath(*PurePosixPath(rel).parts): text for rel, text in artifacts.items()}
    commit_files_atomically(files)

    _write_github_summary(
        environ,
        round_seq=next_state.round_seq,
        advanced=advanced,
        node_count=len(views),
        next_state=next_state,
    )
    logger.info(
        "抓取完成: 节点=%d 源=%d 轮次=%d advanced=%s",
        len(views),
        len(source_metrics),
        next_state.round_seq,
        advanced,
    )
    return 0
