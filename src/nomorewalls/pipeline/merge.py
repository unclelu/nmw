"""Deterministic merge of parsed sources (design 4.4 / 4.2).

Sources are merged strictly in caller-supplied order (the runner feeds
``sorted(spec_key)`` fetch order with ascending ``source_id``).  Per item:
build a provisional node, allocate its output name (occupying the name even
for duplicates), build the named node, insert or merge by identity key,
record provenance, then count poison (fake) nodes.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from nomorewalls.domain.capabilities import isfake
from nomorewalls.domain.constants import STOP_FAKE_NODES
from nomorewalls.domain.models import NameAllocator, Node
from nomorewalls.pipeline.subscription import ItemParseResult
from nomorewalls.settings import Settings

logger = logging.getLogger(__name__)


@dataclass
class SourceMergeStats:
    """Pre-poison-gate merge counters for one source (mutable accumulator)."""

    source_id: int
    contributed_nodes: int = 0
    new_unique_nodes: int = 0
    duplicate_nodes: int = 0
    poison_count: int = 0
    bad_line_count: int = 0
    unsupported_count: int = 0
    parsed_count: int = 0


@dataclass(frozen=True)
class MergeResult:
    merged: dict[tuple, Node]
    used: dict[tuple, dict[int, str]]
    unknown: set[str]
    total_new: int
    poisoned_source_ids: frozenset[int]
    stats: tuple[SourceMergeStats, ...]


class MergeContext:
    """In-progress merge state for one round (ordinary object, no globals)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.allocator = NameAllocator.from_settings(settings)
        self.merged: dict[tuple, Node] = {}
        self.used: dict[tuple, dict[int, str]] = {}
        self.unknown: set[str] = set()
        self.stats: dict[int, SourceMergeStats] = {}

    def _stats_for(self, source_id: int) -> SourceMergeStats:
        stats = self.stats.get(source_id)
        if stats is None:
            stats = SourceMergeStats(source_id=source_id)
            self.stats[source_id] = stats
        return stats

    def add_parsed(
        self, source_id: int, parsed: ItemParseResult
    ) -> SourceMergeStats:
        """Merge one source's converted items, carrying its error counts."""
        self.unknown.update(parsed.unknown)
        return self.add_items(
            source_id,
            parsed.items_data,
            unsupported_count=parsed.unsupported_count,
            bad_line_count=parsed.bad_line_count,
        )

    def add_items(
        self,
        source_id: int,
        items_data: Sequence[Mapping],
        *,
        unknown: Iterable[str] = (),
        unsupported_count: int = 0,
        bad_line_count: int = 0,
    ) -> SourceMergeStats:
        """Merge normalized data dicts for one source (core merge loop)."""
        self.unknown.update(unknown)
        stats = self._stats_for(source_id)
        stats.unsupported_count += unsupported_count
        stats.bad_line_count += bad_line_count
        for data in items_data:
            raw_name = str(data.get("name") or "未命名")
            try:
                provisional = Node(dict(data), classify_name=raw_name)
            except Exception as exc:
                logger.warning("节点构造失败，计为坏行: %r (%r)", dict(data), exc)
                stats.bad_line_count += 1
                continue
            output_name = self.allocator.format_name(provisional)
            try:
                node = Node({**dict(data), "name": output_name}, classify_name=raw_name)
            except Exception as exc:
                logger.warning("命名后节点构造失败，计为坏行: %r (%r)", dict(data), exc)
                stats.bad_line_count += 1
                continue
            stats.parsed_count += 1
            key = node.key
            if key in self.merged:
                self.merged[key] = self.merged[key].merge(node)
                stats.duplicate_nodes += 1
            else:
                self.merged[key] = node
                stats.new_unique_nodes += 1
            stats.contributed_nodes += 1
            self.used.setdefault(key, {})[source_id] = output_name
            if isfake(node.data, stop=self.settings.stop):
                stats.poison_count += 1
        return stats

    def finalize(self) -> MergeResult:
        """Apply poison gate, stop replacement, and ``name_show_src``.

        ``total_new`` and per-source stats are pre-gate values.  The poison
        gate deletes merged nodes whose contributing sources are a
        non-empty subset of poisoned sources.  Under ``settings.stop`` the
        merged dict is replaced by the fake-stop nodes (``used`` cleared,
        no ``name_show_src``).  Otherwise ``name_show_src`` rewrites the
        final nodes' ``data['name']`` with a sorted-source prefix.
        """
        total_new = sum(stats.new_unique_nodes for stats in self.stats.values())
        poisoned = frozenset(
            source_id
            for source_id, stats in self.stats.items()
            if stats.poison_count > 0
        )
        if poisoned:
            for key in list(self.merged):
                contributors = self.used.get(key, {})
                if contributors and set(contributors).issubset(poisoned):
                    del self.merged[key]
                    self.used.pop(key, None)
        if self.settings.stop:
            self.merged = {}
            for uri in STOP_FAKE_NODES:
                node = Node(uri)
                self.merged[node.key] = node
            self.used = {}
        elif self.settings.name_show_src:
            for key, node in list(self.merged.items()):
                if key in self.used:
                    prefix = ",".join(str(i) for i in sorted(self.used[key]))
                    renamed = Node(
                        {**dict(node.data), "name": prefix + "|" + str(node.data["name"])},
                        names=node.names,
                        classify_name=node.classify_name,
                    )
                    if renamed.key != key:
                        del self.merged[key]
                        self.merged[renamed.key] = renamed
                    else:
                        self.merged[key] = renamed
        return MergeResult(
            merged=self.merged,
            used=self.used,
            unknown=self.unknown,
            total_new=total_new,
            poisoned_source_ids=poisoned,
            stats=tuple(self.stats[sid] for sid in sorted(self.stats)),
        )


def build_merge(
    settings: Settings, entries: Iterable[tuple[int, ItemParseResult]]
) -> MergeResult:
    """One-shot convenience: merge ``(source_id, parsed)`` entries and finalize."""
    context = MergeContext(settings)
    for source_id, parsed in entries:
        context.add_parsed(source_id, parsed)
    return context.finalize()
