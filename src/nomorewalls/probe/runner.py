"""run_probe orchestration: load inputs, probe, name, group, write artifacts."""

import sys
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol

from nomorewalls.infra.fileio import commit_files_atomically
from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.probe.attribution import Attribution, AttributionResolver, ProbeResult
from nomorewalls.probe.engine import ProbeEngine
from nomorewalls.probe.geo import ServerGeoResolver
from nomorewalls.probe.report import (
    assert_invariants,
    build_names,
    build_probe_artifacts,
    build_txt,
    filter_clash_indices,
    rebuild_groups,
    rename_nodes,
)
from nomorewalls.settings import Settings

__all__ = ["format_reconciliation", "load_inputs", "run_probe"]

_REASON_KEYS = ("timeout", "connect", "protocol", "http", "parse")


class _ProbeEngineLike(Protocol):
    def probe_all(self, nodes: Sequence[Mapping[str, Any]]) -> Sequence[ProbeResult]: ...


class _ResolverLike(Protocol):
    available: bool

    def resolve_many(self, servers: Sequence[str]) -> Sequence[str | None]: ...


def _load_one(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"无法读取输入文件: {target}: {exc}") from exc
    try:
        loaded = load_yaml(text)
    except Exception as exc:
        raise ValueError(f"输入文件 YAML 解析失败: {target}: {exc}") from exc
    if loaded is None:
        raise ValueError(f"输入文件为空（空文件或纯空 YAML），无法加载: {target}")
    if not isinstance(loaded, Mapping):
        raise ValueError(
            f"输入文件顶层必须是映射: {target} (got {type(loaded).__name__})"
        )
    return dict(loaded)


def load_inputs(
    meta_path: str | Path, clash_path: str | Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    return _load_one(meta_path), _load_one(clash_path)


def format_reconciliation(
    probes: Sequence[ProbeResult],
    attributions: Sequence[Attribution],
    server_countries: Sequence[str | None],
    txt_dropped: int,
    geoip_available: bool,
) -> str:
    exit_count = sum(1 for attr in attributions if attr.source == "exit")
    server_count = sum(1 for attr in attributions if attr.source == "server")
    unknown_count = sum(1 for attr in attributions if attr.source == "unknown")
    mismatch = sum(
        1
        for probe, server_country in zip(probes, server_countries, strict=False)
        if probe.ok and server_country is not None and probe.exit_country != server_country
    )
    reason_counts = {key: 0 for key in _REASON_KEYS}
    for probe in probes:
        if probe.reason in reason_counts:
            reason_counts[probe.reason] += 1
    reasons = " ".join(f"{key}={reason_counts[key]}" for key in _REASON_KEYS)
    return "\n".join(
        [
            f"验证输入节点数: {len(attributions)}（出口归属 {exit_count}，"
            f"服务器归属 {server_count}，未知归属 {unknown_count}）",
            f"txt 丢弃数: {txt_dropped}",
            f"出口/服务器国家不一致数: {mismatch}",
            f"GeoIP 数据库: {'ok' if geoip_available else 'missing'}",
            f"探测失败原因: {reasons}",
        ]
    )


def run_probe(
    settings: Settings,
    http_client: Any,
    clock: Any,
    *,
    meta_path: str | Path,
    clash_path: str | Path,
    out_dir: str | Path,
    limit: int | None = None,
    dry_run: bool = False,
    probe_engine: _ProbeEngineLike | None = None,
    server_resolver: _ResolverLike | None = None,
) -> int:
    owns_resolver = server_resolver is None
    if server_resolver is not None:
        resolver: _ResolverLike = server_resolver
    else:
        geoip_path = Path(settings.geoip_db)
        if not geoip_path.is_absolute():
            candidate = Path(settings.input_dir) / geoip_path
            if candidate.exists():
                geoip_path = candidate
        resolver = ServerGeoResolver(geoip_path, workers=settings.probe_workers)
    engine: _ProbeEngineLike = (
        probe_engine if probe_engine is not None else ProbeEngine(settings, http_client, clock)
    )
    try:
        try:
            meta, clash = load_inputs(meta_path, clash_path)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            print(format_reconciliation([], [], [], 0, resolver.available))
            return 1
        nodes: list[Mapping[str, Any]] = list(meta.get("proxies") or [])
        sliced = nodes[:limit] if limit is not None else nodes
        if not sliced:
            print("输入节点为空，未生成 verified 产物", file=sys.stderr)
            print(format_reconciliation([], [], [], 0, resolver.available))
            return 1
        servers = [str(node.get("server") or "") for node in sliced]
        geo_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="probe-geo")
        geo_future = geo_executor.submit(resolver.resolve_many, servers)
        try:
            probes = list(engine.probe_all(sliced))
        except BaseException:
            geo_future.cancel()
            geo_executor.shutdown(wait=False)
            raise
        try:
            server_countries = list(geo_future.result())
        finally:
            geo_executor.shutdown(wait=True)
        attributions = [
            AttributionResolver.decide(probe, server_country)
            for probe, server_country in zip(probes, server_countries, strict=False)
        ]
        names = build_names(sliced, attributions)
        entries: list[tuple[Mapping[str, Any], Attribution, str]] = list(
            zip(sliced, attributions, names, strict=True)
        )
        clash_indices = filter_clash_indices(sliced)
        meta_out: dict[str, Any] = {
            **meta,
            "proxies": rename_nodes(sliced, names),
            "proxy-groups": rebuild_groups(
                list(meta.get("proxy-groups") or []),
                entries,
                list(range(len(sliced))),
                settings,
            ),
        }
        clash_out: dict[str, Any] = {
            **clash,
            "proxies": rename_nodes(
                [sliced[i] for i in clash_indices], [names[i] for i in clash_indices]
            ),
            "proxy-groups": rebuild_groups(
                list(clash.get("proxy-groups") or []),
                entries,
                list(clash_indices),
                settings,
            ),
        }
        _txt_text, txt_dropped = build_txt(list(meta_out["proxies"]))
        reconciliation = format_reconciliation(
            probes, attributions, server_countries, txt_dropped, resolver.available
        )
        try:
            assert_invariants(meta_out, clash_out, entries, names, clash_indices, settings)
        except AssertionError as exc:
            print(str(exc), file=sys.stderr)
            print(reconciliation)
            return 1
        if not dry_run:
            artifacts = build_probe_artifacts(meta, clash, entries, names, clash_indices, settings)
            commit_files_atomically(
                {Path(out_dir) / relative: content for relative, content in artifacts.items()}
            )
        print(reconciliation)
        if dry_run:
            for node, attr, new_name in entries:
                print(f"{node.get('name') or ''} -> {new_name} [{attr.source}]")
        return 0
    finally:
        _close_resolver = getattr(resolver, "close", None)
        if owns_resolver and callable(_close_resolver):
            _close_resolver()
