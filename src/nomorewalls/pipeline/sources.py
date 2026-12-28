"""Source list parsing and ``*`` airport expansion (design 4.4, 2.3).

Pure parsing lives here except :func:`resolve_sources`, which performs the
airport list fetches through an injected HTTP getter.  ``spec_key`` keeps the
fragment (ledger key), while ``request_url`` is the de-fragmented URL used
for HTTP requests.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol

from nomorewalls.infra.net import HttpError, HttpResponse, normalize_local_url
from nomorewalls.settings import NetworkMode, Settings, convert_source_url

logger = logging.getLogger(__name__)


class HttpGetter(Protocol):
    """Structural type for the injected HTTP client (``infra.net.HttpClient``)."""

    def get(
        self,
        url: str,
        *,
        timeout: tuple[float, float] = (6.0, 5.0),
        proxies: Any = None,
        headers: Any = None,
    ) -> HttpResponse: ...


def _split_fragment(url: str) -> tuple[str, dict[str, Any]]:
    """Split ``url`` into (request_url, fragment_cfg) per design 4.4.

    Only the last ``#`` segment is parsed (split on ``&`` then ``=`` once);
    segments without ``=`` are warned about and ignored.  ``max`` is coerced
    to ``int`` (invalid values warn and drop the key); ``ignore`` becomes a
    tuple of stripped non-empty tokens.
    """
    if "#" not in url:
        return url, {}
    segs = url.split("#")
    request_url = "#".join(segs[:-1])
    cfg: dict[str, Any] = {}
    for seg in segs[-1].split("&"):
        if "=" not in seg:
            logger.warning("忽略无 '=' 的 fragment 片段: %r (url=%s)", seg, url)
            continue
        key, value = seg.split("=", 1)
        cfg[key] = value
    if "max" in cfg:
        try:
            cfg["max"] = int(cfg["max"])
        except (TypeError, ValueError):
            logger.warning("fragment max 非整数，已删除该键: %r (url=%s)", cfg["max"], url)
            del cfg["max"]
    if "ignore" in cfg:
        raw_ignore = cfg["ignore"]
        if isinstance(raw_ignore, str):
            cfg["ignore"] = tuple(token.strip() for token in raw_ignore.split(",") if token.strip())
    return request_url, cfg


@dataclass(frozen=True)
class SourceSpec:
    """One fetchable source.

    ``spec_key`` is the ledger key: the canonical URL string including any
    ``#max=``/``#ignore=`` fragment (for ``+tag`` lines it is
    ``" ".join(tags + (url_template,))``).  ``request_url`` is the
    de-fragmented URL actually requested.  ``url_template`` is, for ``+tag``
    lines, the converted URL token including fragment but before ``+date``
    expansion; ``None`` for plain lines.  ``fragment_cfg`` is a read-only
    mapping parsed from the fragment.
    """

    spec_key: str
    request_url: str
    url_template: str | None = None
    tags: tuple[str, ...] = ()
    fragment_cfg: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "tags", tuple(self.tags))
        object.__setattr__(self, "fragment_cfg", MappingProxyType(dict(self.fragment_cfg)))

    def __hash__(self) -> int:
        return hash(self.spec_key)


@dataclass(frozen=True)
class SourcePlan:
    """Result of :func:`parse_source_lines` (file order, deduplicated)."""

    sources: tuple[SourceSpec, ...] = ()
    airport_specs: tuple[SourceSpec, ...] = ()


def _spec_from_url_token(url_token: str, *, tags: tuple[str, ...] = ()) -> SourceSpec:
    """Build a spec from a converted URL token (fragment still attached)."""
    request_url, cfg = _split_fragment(url_token)
    spec_key = " ".join((*tags, url_token)) if tags else url_token
    url_template = url_token if tags else None
    return SourceSpec(
        spec_key=spec_key,
        request_url=request_url,
        url_template=url_template,
        tags=tuple(tags),
        fragment_cfg=cfg,
    )


def parse_source_lines(text: str, mode: NetworkMode) -> SourcePlan:
    """Parse ``sources.list`` text into ordinary and airport specs.

    Only the whole text is stripped (``text.strip().splitlines()``); single
    lines are not stripped.  Exact ``EOF`` stops reading, empty lines and
    lines whose first character is ``#`` are skipped.  ``!``-prefixed lines
    are skipped entirely under ``LOCAL_BARE`` and otherwise have the ``!``
    removed.  ``*`` after the optional ``!`` marks an airport list URL.
    ``+``-prefixed lines split on whitespace: the last token is the URL
    template (converted via :func:`convert_source_url`) and the preceding
    tokens are stored as ``tags``.
    """
    ordinary: dict[str, SourceSpec] = {}
    airports: dict[str, SourceSpec] = {}
    for line in text.strip().splitlines():
        if line == "EOF":
            break
        if not line:
            continue
        if line[0] == "#":
            continue
        sub = line
        if sub[0] == "!":
            if mode is NetworkMode.LOCAL_BARE:
                continue
            sub = sub[1:]
            if not sub:
                continue
        is_airport = sub[0] == "*"
        if is_airport:
            sub = sub[1:]
            if not sub:
                continue
        if sub[0] == "+":
            tokens = sub.split()
            tags = tuple(tokens[:-1])
            url_token = convert_source_url(tokens[-1], mode)
            spec = _spec_from_url_token(url_token, tags=tags)
        else:
            spec = _spec_from_url_token(convert_source_url(sub, mode))
        target = airports if is_airport else ordinary
        target.setdefault(spec.spec_key, spec)
    return SourcePlan(sources=tuple(ordinary.values()), airport_specs=tuple(airports.values()))


def extract_star_urls(text: str, airport_url: str) -> list[str]:
    """Extract candidate URLs from an airport list body.

    The fragment mark (``#`` plus everything after the first ``#`` of
    ``airport_url``) is appended to every extracted line, mirroring the old
    ``extract`` behaviour.
    """
    mark = "#" + airport_url.split("#", 1)[1] if "#" in airport_url else ""
    result: list[str] = []
    for raw_line in text.strip().splitlines():
        line = raw_line.strip()
        if line.startswith("http"):
            result.append(line + mark)
    return result


@dataclass(frozen=True)
class ResolvedSources:
    """Result of :func:`resolve_sources_detailed`.

    ``specs`` is the merged fetchable list; ``failed_airports`` holds the
    ``spec_key`` of every airport (``*`` line) whose list fetch failed
    (transport error or non-200), so callers can protect ledger entries
    that may belong to the missing expansions.
    """

    specs: list[SourceSpec]
    failed_airports: tuple[str, ...] = ()


def resolve_sources_detailed(plan: SourcePlan, http_client: HttpGetter, settings: Settings) -> ResolvedSources:
    """Fetch airport specs and merge expansions into a sorted spec list.

    Airport specs are visited in ``sorted(spec_key)`` order.  Non-200
    responses and :class:`HttpError` failures warn, skip that airport,
    and record its ``spec_key`` in ``failed_airports``.  Expanded URLs
    are merged by ``spec_key`` *without* a second
    :func:`convert_source_url` call.  The final list is sorted by
    ``spec_key``.
    """
    by_key: dict[str, SourceSpec] = {spec.spec_key: spec for spec in plan.sources}
    failed: list[str] = []
    for spec in sorted(plan.airport_specs, key=lambda s: s.spec_key):
        url = normalize_local_url(spec.request_url, settings.input_dir)
        try:
            response = http_client.get(url, timeout=(settings.connect_timeout, settings.read_timeout))
        except HttpError as exc:
            logger.warning("机场列表抓取失败，跳过: %s (%s)", spec.spec_key, exc)
            failed.append(spec.spec_key)
            continue
        if response.status_code != 200:
            logger.warning("机场列表非 200，跳过: %s (status=%s)", spec.spec_key, response.status_code)
            failed.append(spec.spec_key)
            continue
        for expanded in extract_star_urls(response.text, spec.spec_key):
            expanded_spec = _spec_from_url_token(expanded)
            by_key.setdefault(expanded_spec.spec_key, expanded_spec)
    return ResolvedSources(
        specs=[by_key[key] for key in sorted(by_key)],
        failed_airports=tuple(failed),
    )


def resolve_sources(plan: SourcePlan, http_client: HttpGetter, settings: Settings) -> list[SourceSpec]:
    """Fetch airport specs and merge expansions into a sorted spec list.

    Airport specs are visited in ``sorted(spec_key)`` order.  Non-200
    responses and :class:`HttpError` failures warn and skip that airport.
    Expanded URLs are merged by ``spec_key`` *without* a second
    :func:`convert_source_url` call.  The final list is sorted by
    ``spec_key``.
    """
    return resolve_sources_detailed(plan, http_client, settings).specs


def sorted_specs(specs: Sequence[SourceSpec]) -> list[SourceSpec]:
    """Return specs sorted by ``spec_key`` (the canonical fetch order)."""
    return sorted(specs, key=lambda s: s.spec_key)
