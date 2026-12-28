"""run_probe orchestration: load inputs, probe, name, group, write artifacts."""

import sys
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol

from nomorewalls.infra.fileio import commit_files_atomically
from nomorewalls.infra.yamlio import dump_yaml, load_yaml
from nomorewalls.probe.attribution import Attribution, AttributionResolver, ProbeResult
from nomorewalls.probe.engine import ProbeEngine
from nomorewalls.probe.geo import ServerGeoResolver
from nomorewalls.probe.report import (
    OUTPUT_CLASH,
    OUTPUT_META,
    OUTPUT_TXT,
    InvariantError,
    assert_invariants,
    build_names,
    build_probe_configs_with_expectations,
    build_txt,
    filter_clash_indices,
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
        raise ValueError(f"输入文件顶层必须是映射: {target} (got {type(loaded).__name__})")
    return dict(loaded)


def _validate_proxy_groups(cfg: Mapping[str, Any], label: str) -> None:
    """Skeleton proxy-groups must be a list of mappings.

    The rebuild path dereferences group mappings directly; a malformed
    skeleton should fail here with a readable reason (run_probe exit 1)
    instead of a stack trace deep in the build.
    """
    groups = cfg.get("proxy-groups")
    if groups is None:
        return
    if not isinstance(groups, list) or not all(isinstance(g, Mapping) for g in groups):
        raise ValueError(f"输入 proxy-groups 必须是映射列表: {label} (got {type(groups).__name__})")


def load_inputs(meta_path: str | Path, clash_path: str | Path) -> tuple[dict[str, Any], dict[str, Any]]:
    meta = _load_one(meta_path)
    clash = _load_one(clash_path)
    _validate_proxy_groups(meta, str(meta_path))
    _validate_proxy_groups(clash, str(clash_path))
    return meta, clash


def _extract_proxies(meta: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Validate the proxies shape of the meta input before any probing.

    Raises ValueError with a human-readable reason when proxies is not a
    list of mappings carrying a non-empty string ``server``; run_probe
    turns that into exit code 1 instead of a stack trace deep in probing.
    """
    raw = meta.get("proxies")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"输入 proxies 必须是列表, got {type(raw).__name__}: proxies={raw!r}")
    for index, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise ValueError(f"输入 proxies[{index}] 必须是映射, got {type(entry).__name__}: {entry!r}")
        server = entry.get("server")
        if not isinstance(server, str) or not server.strip():
            raise ValueError(f"输入 proxies[{index}] 缺少非空字符串 server: {entry!r}")
    return list(raw)


def format_reconciliation(
    probes: Sequence[ProbeResult],
    attributions: Sequence[Attribution],
    server_countries: Sequence[str | None],
    txt_dropped_detail: Sequence[tuple[str, str]],
    geoip_available: bool,
    clash_count: int | None = None,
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
    lines = [
        f"验证输入节点数: {len(attributions)}（出口归属 {exit_count}，"
        f"服务器归属 {server_count}，未知归属 {unknown_count}）",
        f"txt 丢弃数: {len(txt_dropped_detail)}",
        *(f"txt 丢弃明细: {name}（{reason}）" for name, reason in txt_dropped_detail),
        f"出口/服务器国家不一致数: {mismatch}",
        f"GeoIP 数据库: {'ok' if geoip_available else 'missing'}",
        f"探测失败原因: {reasons}",
    ]
    if clash_count is not None:
        lines.append(f"clash 产物节点数: {clash_count}")
    return "\n".join(lines)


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
    engine: _ProbeEngineLike = probe_engine if probe_engine is not None else ProbeEngine(settings, http_client, clock)
    try:
        try:
            meta, clash = load_inputs(meta_path, clash_path)
            nodes: list[Mapping[str, Any]] = _extract_proxies(meta)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            print(format_reconciliation([], [], [], [], resolver.available))
            return 1
        sliced = nodes[:limit] if limit is not None else nodes
        if not sliced:
            print("输入节点为空，未生成 verified 产物", file=sys.stderr)
            print(format_reconciliation([], [], [], [], resolver.available))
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
        entries: list[tuple[Mapping[str, Any], Attribution, str]] = list(zip(sliced, attributions, names, strict=True))
        clash_indices = filter_clash_indices(sliced)
        # Build once: the validated objects are the ones written out.
        meta_out, clash_out, expectations = build_probe_configs_with_expectations(
            meta, clash, entries, names, clash_indices, settings
        )
        _txt_text, txt_dropped_detail = build_txt(list(meta_out["proxies"]))
        reconciliation = format_reconciliation(
            probes,
            attributions,
            server_countries,
            txt_dropped_detail,
            resolver.available,
            clash_count=len(clash_indices),
        )
        try:
            assert_invariants(meta_out, clash_out, entries, names, clash_indices, settings, expectations)
        except (InvariantError, AssertionError) as exc:
            print(str(exc), file=sys.stderr)
            print(reconciliation)
            return 1
        if not dry_run:
            artifacts: dict[str, str] = {
                OUTPUT_META: dump_yaml(meta_out),
                OUTPUT_TXT: _txt_text,
            }
            # Empty-clash semantics: with zero clash-eligible nodes the
            # clash version is not published at all, and any stale file
            # from a previous run must be removed explicitly.
            clash_published = bool(clash_indices)
            if clash_published:
                artifacts[OUTPUT_CLASH] = dump_yaml(clash_out)
            commit_files_atomically({Path(out_dir) / relative: content for relative, content in artifacts.items()})
            if not clash_published:
                stale_clash = Path(out_dir) / OUTPUT_CLASH
                if stale_clash.exists():
                    try:
                        stale_clash.unlink()
                    except OSError as exc:
                        print(f"警告: 删除旧 verified 产物失败: {stale_clash}: {exc}", file=sys.stderr)
        print(reconciliation)
        if dry_run:
            for node, attr, new_name in entries:
                print(f"{node.get('name') or ''} -> {new_name} [{attr.source}]")
        return 0
    finally:
        _close_resolver = getattr(resolver, "close", None)
        if owns_resolver and callable(_close_resolver):
            _close_resolver()
