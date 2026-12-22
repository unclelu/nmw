"""CLI composition root: argparse -> Settings -> run_fetch/run_probe/check.

This module is the only place that creates the default HttpClient,
configures logging, reads the real ``os.environ`` and the system clock.
``main(argv)`` returns a process exit code instead of raising SystemExit
(argparse's own ``--help``/parse errors still exit via SystemExit).
"""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from nomorewalls.infra.net import HttpClient
from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.log import configure_logging
from nomorewalls.pipeline.runner import run_fetch
from nomorewalls.pipeline.state import StateFileError
from nomorewalls.probe.runner import run_probe
from nomorewalls.settings import Settings, load_settings

__all__ = ["build_parser", "check_artifacts", "main"]

logger = logging.getLogger(__name__)

CHECK_FILES = ("list.meta.yml", "list.yml")
DROP_THRESHOLD = 0.5


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nomorewalls", description="NoMoreWalls")
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch = subparsers.add_parser("fetch", help="抓取订阅并生成全部产物")
    fetch.add_argument("--source", action="append", default=None, metavar="URL",
                       help="定向调试源，可重复；非空时只抓这些源且账本不写回")
    fetch.add_argument("--include-quarantined", action="store_true",
                       help="本轮包含隔离中的源")
    fetch.add_argument("--debug-no-nodes", action="store_true", help="不抓取节点源")
    fetch.add_argument("--debug-no-adblock", action="store_true", help="不抓取 adblock 规则")
    fetch.add_argument("--input-dir", type=Path, default=None)
    fetch.add_argument("--output-dir", type=Path, default=None)

    probe = subparsers.add_parser("probe", help="拨测验证并生成 verified 三件套")
    probe.add_argument("--limit", type=int, default=None, help="只验证前 N 个节点")
    probe.add_argument("--dry-run", action="store_true", help="只打印对账与映射，不写文件")
    probe.add_argument("--meta", type=Path, default=None, help="输入 Meta 产物路径")
    probe.add_argument("--clash", type=Path, default=None, help="输入 Clash 产物路径")
    probe.add_argument("--input-dir", type=Path, default=None)
    probe.add_argument("--output-dir", type=Path, default=None)

    check = subparsers.add_parser("check", help="产物规模对比基线（只告警不阻断）")
    check.add_argument("--input-dir", type=Path, default=None)
    check.add_argument("--output-dir", type=Path, default=None)
    return parser


def _git_show_head(input_dir: Path, rel_path: str) -> str | None:
    """Return ``HEAD:<rel_path>`` text via git, or None when unavailable."""
    try:
        result = subprocess.run(
            ["git", "show", f"HEAD:{rel_path}"],
            cwd=str(input_dir),
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    # Decode explicitly: locale text mode (e.g. GBK on Chinese Windows) would
    # corrupt the UTF-8 YAML baseline and silently skip the comparison.
    return result.stdout.decode("utf-8", errors="replace")


def _count_proxies(text: str) -> int:
    try:
        loaded = load_yaml(text)
    except Exception as exc:  # yaml errors are not ValueError subclasses
        raise ValueError(f"YAML 解析失败: {exc}") from exc
    if not isinstance(loaded, Mapping):
        raise ValueError("top-level YAML is not a mapping")
    proxies = loaded.get("proxies")
    if not isinstance(proxies, Sequence) or isinstance(proxies, (str, bytes)):
        raise ValueError("'proxies' is not a list")
    return len(proxies)


def _append_summary(environ: Mapping[str, str], text: str) -> None:
    target = environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    try:
        with Path(target).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        logger.warning("写入 GITHUB_STEP_SUMMARY 失败，跳过: %s (%s)", target, exc)


def check_artifacts(
    settings: Settings,
    environ: Mapping[str, str] | None = None,
    *,
    baseline_texts: Mapping[str, str | None] | None = None,
) -> int:
    """Compare generated proxy counts against the committed (HEAD) baseline.

    Ported from the old fetch.yml scale-check heredoc. Missing or corrupt
    *generated* files (inputs to this check) are fatal: return 1 so a broken
    artifact is never published. A missing/corrupt baseline only warns and
    skips that file (matches the old workflow behaviour). A scale drop over
    50% only emits ``::warning::`` plus a step-summary entry and returns 0,
    so special-period (stop) artifacts with ~3 placeholder nodes still ship.
    """
    if environ is None:
        environ = os.environ
    input_dir = Path(settings.input_dir)
    output_dir = Path(settings.output_dir or input_dir)
    lines = ["节点规模（上一版 -> 本次）："]
    failed = False
    for rel in CHECK_FILES:
        target = output_dir / rel
        if not target.is_file():
            print(f"::error::{rel} 产物缺失，阻断发布: {target}", file=sys.stderr)
            failed = True
            continue
        try:
            new_text = target.read_text(encoding="utf-8")
            new_count = _count_proxies(new_text)
        except (OSError, ValueError) as exc:
            print(f"::error::{rel} 产物 YAML 损坏，阻断发布: {exc}", file=sys.stderr)
            failed = True
            continue
        baseline_text = (
            _git_show_head(input_dir, rel)
            if baseline_texts is None
            else baseline_texts.get(rel)
        )
        old_count: int | None = None
        if baseline_text is None:
            print(f"::warning::{rel} 无上一版基线（git show HEAD 失败），跳过规模对比")
        else:
            try:
                old_count = _count_proxies(baseline_text)
            except ValueError as exc:
                print(f"::warning::{rel} 上一版基线 YAML 损坏，跳过规模对比: {exc}")
        lines.append(f"- {rel}: {old_count if old_count is not None else '-'} -> {new_count}")
        if old_count and new_count < old_count * DROP_THRESHOLD:
            print(
                f"::warning::{rel} 节点数下降超过 50%: {old_count} -> {new_count}"
            )
    _append_summary(environ, "\n".join(lines) + "\n")
    return 1 if failed else 0


def _load_cli_settings(args: argparse.Namespace, overrides: dict[str, Any]) -> Settings:
    return load_settings(
        input_dir=args.input_dir,
        output_dir=args.output_dir,
        cli_overrides=overrides or None,
    )


def _clock() -> datetime:
    return datetime.now().astimezone()


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(logging.INFO)
    try:
        if args.command == "fetch":
            overrides: dict[str, Any] = {}
            if args.source:
                overrides["include_sources"] = tuple(args.source)
            if args.include_quarantined:
                overrides["include_quarantined"] = True
            if args.debug_no_nodes:
                overrides["fetch_sources"] = False
            if args.debug_no_adblock:
                overrides["fetch_adblock"] = False
            settings = _load_cli_settings(args, overrides)
            client = HttpClient(settings)
            try:
                return run_fetch(settings, client, _clock, os.environ)
            except StateFileError as exc:
                logger.error("状态账本损坏，终止抓取: %s", exc)
                return 1
            finally:
                client.close()
        if args.command == "probe":
            settings = _load_cli_settings(args, {})
            input_dir = Path(settings.input_dir)
            output_dir = Path(settings.output_dir or input_dir)
            meta_path = args.meta if args.meta is not None else output_dir / "list.meta.yml"
            clash_path = args.clash if args.clash is not None else output_dir / "list.yml"
            client = HttpClient(settings)
            try:
                return run_probe(
                    settings,
                    client,
                    _clock,
                    meta_path=meta_path,
                    clash_path=clash_path,
                    out_dir=output_dir,
                    limit=args.limit,
                    dry_run=args.dry_run,
                )
            except RuntimeError as exc:
                logger.error("拨测引擎启动/运行失败: %s", exc)
                return 1
            finally:
                client.close()
        if args.command == "check":
            settings = _load_cli_settings(args, {})
            return check_artifacts(settings, os.environ)
    except ValueError as exc:
        logger.error("配置错误: %s", exc)
        return 1
    parser.error(f"未知命令: {args.command}")
    return 2
