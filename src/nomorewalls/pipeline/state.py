"""Persistent per-source ledger (design 4.4): scoring and state transitions.

Pure functions only; file reading/writing is confined to
:func:`load_state` / :func:`dump_state` (the latter returns text, the
runner owns the actual write).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from nomorewalls.infra.yamlio import dump_yaml, load_yaml

logger = logging.getLogger(__name__)

SourceStatus = Literal["active", "probation", "candidate_remove", "quarantined"]
ErrorKind = Literal["timeout", "http_error", "network_error"]

_STATUSES: tuple[str, ...] = ("active", "probation", "candidate_remove", "quarantined")


class StateFileError(ValueError):
    """The on-disk ledger exists but is unreadable or structurally invalid."""

    def __init__(self, message: str, path: Path | None = None) -> None:
        super().__init__(message)
        self.path = path


@dataclass(frozen=True)
class SourceRoundMetrics:
    spec_key: str
    request_url: str
    fetch_ok: bool
    http_status: int | None
    error_kind: ErrorKind | None
    parse_ok: bool
    raw_count: int
    parsed_count: int
    bad_line_count: int
    poison_count: int
    new_unique_nodes: int
    contributed_nodes: int
    duplicate_nodes: int
    elapsed_ms: int
    byte_size: int


@dataclass(frozen=True)
class SourceRecord:
    status: SourceStatus = "probation"
    score: float = 0.0
    runs: int = 0
    quarantine_rounds: int = 0
    last_run: str = ""
    last_skip_round_seq: int | None = None
    history: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "history", tuple(dict(entry) for entry in self.history)
        )


@dataclass(frozen=True)
class SourceState:
    version: int = 2
    round_seq: int = 0
    sources: dict[str, SourceRecord] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "sources", dict(self.sources))


def empty_state() -> SourceState:
    return SourceState(version=2, round_seq=0, sources={})


def compute_score(metrics: SourceRoundMetrics, total_new: int) -> float:
    """Round score in [0, 0.95]; the safety+freshness floor is 0.30/0.65.

    Weights: availability(fetch_ok) .35, validity(parse_ok and raw>0) .25,
    safety(no poison) .25, freshness .5*.10=.05, contribution .05.
    """
    availability = 1.0 if metrics.fetch_ok else 0.0
    validity = 1.0 if (metrics.parse_ok and metrics.raw_count > 0) else 0.0
    safety = 0.0 if metrics.poison_count > 0 else 1.0
    freshness = 0.5
    contribution = (
        min(metrics.new_unique_nodes / total_new, 1.0) if total_new > 0 else 0.0
    )
    return round(
        0.35 * availability
        + 0.25 * validity
        + 0.25 * safety
        + 0.10 * freshness
        + 0.05 * contribution,
        4,
    )


def decide_fetch(
    prev: SourceRecord | None,
    *,
    round_seq: int,
    quarantine_cooldown_rounds: int,
    include_quarantined: bool,
) -> bool:
    """Whether a source participates in this round's fetching.

    ``round_seq`` is accepted for signature completeness; cooldown counting
    uses the persisted ``quarantine_rounds`` counter (incremented by
    :func:`record_skipped_round`), so a quarantined source is fetched again
    once ``quarantine_rounds >= quarantine_cooldown_rounds``.
    """
    _ = round_seq
    if prev is None:
        return True
    if include_quarantined:
        return True
    if prev.status == "quarantined":
        return prev.quarantine_rounds >= quarantine_cooldown_rounds
    return True


def record_skipped_round(
    prev: SourceRecord, *, round_seq: int
) -> SourceRecord:
    """Advance a quarantined source's cooldown counter for a skipped round."""
    assert prev.status == "quarantined", "record_skipped_round requires quarantined"
    return replace(
        prev,
        quarantine_rounds=prev.quarantine_rounds + 1,
        last_skip_round_seq=round_seq,
    )


def _no_contrib_5(history: tuple[dict[str, Any], ...]) -> bool:
    trailing: list[dict[str, Any]] = []
    for entry in reversed(history):
        if not entry.get("fetch_ok"):
            break
        trailing.append(entry)
        if len(trailing) == 5:
            break
    if len(trailing) < 5:
        return False
    return sum(int(entry.get("new_unique_nodes", 0) or 0) for entry in trailing) == 0


def record_outcome(
    prev: SourceRecord | None,
    metrics: SourceRoundMetrics,
    *,
    round_seq: int,
    now_iso: str,
    total_new: int,
) -> SourceRecord:
    """Apply the 10-rule mutually exclusive transition table (design 4.4).

    Order: poison -> quarantined; quarantined+fetch_ok -> probation;
    quarantined+fail -> quarantined; active GOOD -> active else probation;
    probation+fail -> probation; probation+fetch_ok+NO_CONTRIB_5 ->
    candidate_remove; probation GOOD -> active; probation rest -> probation;
    candidate GOOD and not NO_CONTRIB_5 -> probation; candidate rest ->
    candidate_remove.  ``prev=None`` counts as ``probation``.  GOOD means
    ``fetch_ok and parse_ok and raw_count > 0``.
    """
    score = compute_score(metrics, total_new)
    entry: dict[str, Any] = {
        "round_seq": round_seq,
        "fetch_ok": metrics.fetch_ok,
        "parse_ok": metrics.parse_ok,
        "raw_count": metrics.raw_count,
        "new_unique_nodes": metrics.new_unique_nodes,
        "poison_count": metrics.poison_count,
        "score": score,
    }
    prior_history = prev.history if prev is not None else ()
    full_history = (*prior_history, entry)
    no_contrib_5 = _no_contrib_5(full_history)
    good = metrics.fetch_ok and metrics.parse_ok and metrics.raw_count > 0
    prev_status: str = prev.status if prev is not None else "probation"
    if metrics.poison_count > 0:
        status: SourceStatus = "quarantined"
    elif prev_status == "quarantined" and metrics.fetch_ok:
        status = "probation"
    elif prev_status == "quarantined":
        status = "quarantined"
    elif prev_status == "active":
        status = "active" if good else "probation"
    elif prev_status == "probation" and not metrics.fetch_ok:
        status = "probation"
    elif prev_status == "probation" and metrics.fetch_ok and no_contrib_5:
        status = "candidate_remove"
    elif prev_status == "probation" and good:
        status = "active"
    elif prev_status == "probation":
        status = "probation"
    elif prev_status == "candidate_remove" and good and not no_contrib_5:
        status = "probation"
    else:
        status = "candidate_remove"
    return SourceRecord(
        status=status,
        score=score,
        runs=(prev.runs + 1) if prev is not None else 1,
        quarantine_rounds=0,
        last_run=now_iso,
        last_skip_round_seq=prev.last_skip_round_seq if prev is not None else None,
        history=full_history[-10:],
    )


def prune_stale_sources(
    state: SourceState, keep_keys: Iterable[str]
) -> SourceState:
    """Drop ledger entries outside ``keep_keys`` (normal advancing rounds only)."""
    keep = set(keep_keys)
    return SourceState(
        version=2,
        round_seq=state.round_seq,
        sources={key: rec for key, rec in state.sources.items() if key in keep},
    )


def _fail(message: str, path: Path) -> StateFileError:
    return StateFileError(f"{path}: {message}", path)


def _as_int(value: Any, field_name: str, path: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail(f"{field_name} 不是整数: {value!r}", path)
    return value


def _record_from_mapping(
    raw: Any, spec_key: str, path: Path
) -> SourceRecord:
    if not isinstance(raw, Mapping):
        raise _fail(f"源记录不是映射: {spec_key}", path)
    status_raw = raw.get("status")
    if status_raw == "disabled":
        logger.info("旧账本 disabled 状态已迁移为 probation: %s", spec_key)
        status: SourceStatus = "probation"
    elif isinstance(status_raw, str) and status_raw in _STATUSES:
        status = status_raw  # type: ignore[assignment]
    else:
        raise _fail(f"源状态非法: {spec_key} -> {status_raw!r}", path)
    score_raw = raw.get("score", 0.0)
    if isinstance(score_raw, bool) or not isinstance(score_raw, (int, float)):
        raise _fail(f"score 不是数值: {spec_key} -> {score_raw!r}", path)
    runs = _as_int(raw.get("runs", 0), f"runs({spec_key})", path)
    quarantine_rounds = _as_int(
        raw.get("quarantine_rounds", 0), f"quarantine_rounds({spec_key})", path
    )
    last_run_raw = raw.get("last_run", "")
    if not isinstance(last_run_raw, str):
        raise _fail(f"last_run 不是字符串: {spec_key} -> {last_run_raw!r}", path)
    last_skip_raw = raw.get("last_skip_round_seq", None)
    if last_skip_raw is not None:
        last_skip = _as_int(last_skip_raw, f"last_skip_round_seq({spec_key})", path)
    else:
        last_skip = None
    history_raw = raw.get("history", [])
    if not isinstance(history_raw, list):
        raise _fail(f"history 不是列表: {spec_key}", path)
    history: list[dict[str, Any]] = []
    for entry in history_raw:
        if not isinstance(entry, Mapping):
            raise _fail(f"history 条目不是映射: {spec_key}", path)
        history.append(dict(entry))
    return SourceRecord(
        status=status,
        score=float(score_raw),
        runs=runs,
        quarantine_rounds=quarantine_rounds,
        last_run=last_run_raw,
        last_skip_round_seq=last_skip,
        history=tuple(history[-10:]),
    )


def load_state(path: Path) -> SourceState:
    """Load the ledger; missing file -> empty state, corrupt file -> raise.

    An existing but corrupt/invalid file always raises
    :class:`StateFileError` (never silently resets to empty).  Version-1
    ledgers (or ledgers without ``round_seq``) migrate with
    ``round_seq=0`` and ``disabled -> probation``.
    """
    if not path.exists():
        return empty_state()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise _fail(f"读取账本失败: {exc}", path) from exc
    try:
        data = load_yaml(text)
    except Exception as exc:
        raise _fail(f"YAML 解析失败: {exc}", path) from exc
    if not isinstance(data, Mapping):
        raise _fail(f"顶层不是映射: {type(data).__name__}", path)
    sources_raw = data.get("sources")
    if not isinstance(sources_raw, Mapping):
        raise _fail("缺少 sources 映射", path)
    version_raw = data.get("version", 1)
    version = _as_int(version_raw, "version", path)
    if version not in (1, 2):
        raise _fail(f"不支持的账本版本: {version}", path)
    if "round_seq" in data:
        round_seq = _as_int(data["round_seq"], "round_seq", path)
    else:
        round_seq = 0
    sources: dict[str, SourceRecord] = {}
    for key, raw_record in sources_raw.items():
        if not isinstance(key, str):
            raise _fail(f"sources 键不是字符串: {key!r}", path)
        sources[key] = _record_from_mapping(raw_record, key, path)
    return SourceState(version=2, round_seq=round_seq, sources=sources)


def dump_state(state: SourceState) -> str:
    """Serialize the ledger to YAML text (version 2)."""
    data: dict[str, Any] = {
        "version": 2,
        "round_seq": state.round_seq,
        "sources": {
            key: {
                "status": record.status,
                "score": record.score,
                "runs": record.runs,
                "quarantine_rounds": record.quarantine_rounds,
                "last_run": record.last_run,
                "last_skip_round_seq": record.last_skip_round_seq,
                "history": [dict(entry) for entry in record.history],
            }
            for key, record in state.sources.items()
        },
    }
    return dump_yaml(data)
