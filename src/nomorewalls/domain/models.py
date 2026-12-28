"""Node, NameAllocator/format_name, and NodeView.

Ported from old fetch.py Node (188-919): ``fix`` becomes the pure codec
``normalize``; ``name`` rate ordering and ``format_name`` are kept verbatim
(minus the stray ``print``). Node is frozen: ``data`` is a deep copy owned by
the instance, ``names`` is a frozenset, ``classify_name`` keeps the raw
pre-format name, and ``key`` caches the identity tuple.
"""

import copy
import dataclasses
import re
from collections.abc import Iterable, Mapping
from typing import Any

from nomorewalls.domain import capabilities
from nomorewalls.domain.constants import BANNED_WORDS
from nomorewalls.domain.identity import identity_key
from nomorewalls.protocols.registry import normalize_data, parse_uri, to_share_uri

__all__ = [
    "NameAllocator",
    "Node",
    "NodeView",
    "format_name",
    "name_rate",
    "rate_name",
]

_RI_A = "\N{REGIONAL INDICATOR SYMBOL LETTER A}"
_RI_Z = "\N{REGIONAL INDICATOR SYMBOL LETTER Z}"
_RLM = "\N{RIGHT-TO-LEFT MARK}"
_LRM = "\N{LEFT-TO-RIGHT MARK}"


def name_rate(name: str, banned_words: Iterable[str] = BANNED_WORDS) -> int:
    """Old Node.name rate(): lower sorts first (sorted(...)[0] wins)."""
    rate = 0
    if name.startswith("@"):
        rate -= 5
    if any(_RI_A <= char <= _RI_Z for char in name):
        rate += 6
    if _RLM in name:
        rate -= 3
    lowered = name.lower()
    if any(word in lowered for word in banned_words):
        rate -= 100
    return rate


rate_name = name_rate


def _format_base(
    name: str,
    node_type: str,
    *,
    max_len: int = 30,
    name_show_type: bool = False,
    name_no_flags: bool = False,
    banned_words: Iterable[str] = BANNED_WORDS,
) -> str:
    codes = [ord(char) for char in name]
    for ch in "\N{MATHEMATICAL BOLD CAPITAL A}\N{MATHEMATICAL SANS-SERIF BOLD CAPITAL A}":
        codes = [code - ord(ch) + ord("A") if ord(ch) <= code < ord(ch) + 26 else code for code in codes]
    no_flag_trick = _RI_A * (1 if name_no_flags else 0)
    for ch in "\N{MATHEMATICAL BOLD SMALL A}\N{MATHEMATICAL SANS-SERIF BOLD SMALL A}" + no_flag_trick:
        codes = [code - ord(ch) + ord("a") if ord(ch) <= code < ord(ch) + 26 else code for code in codes]
    formatted = "".join(chr(code) for code in codes)
    formatted = formatted.replace(chr(10144), "->")
    # Banned words are plain text, not regexes: a word like "a+b" or "C++"
    # must match literally (and can never be a regex syntax error).
    for word in banned_words:
        text_word = str(word)
        if not text_word:
            continue
        formatted = re.sub(re.escape(text_word), "*" * len(text_word), formatted, flags=re.IGNORECASE)
    if len(formatted) > max_len:
        formatted = formatted[:max_len]
        if _RLM in formatted:
            formatted += _LRM
        formatted += "..."
    if name_show_type:
        if node_type in ("ss", "ssr", "vless", "tuic"):
            prefix = node_type.upper()
        elif node_type == "anytls":
            prefix = "AnyTLS"
        else:
            prefix = node_type.title()
        formatted = f"[{prefix}] " + formatted
    return formatted


class NameAllocator:
    """Formats names and de-duplicates them with ' #i' suffixes (old gNames)."""

    def __init__(
        self,
        *,
        name_show_type: bool = False,
        name_no_flags: bool = False,
        banned_words: Iterable[str] = BANNED_WORDS,
        taken: Iterable[str] | None = None,
    ) -> None:
        self.name_show_type = name_show_type
        self.name_no_flags = name_no_flags
        self.banned_words = tuple(banned_words)
        self.taken: set[str] = set(taken or ())

    @classmethod
    def from_settings(cls, settings: Any) -> "NameAllocator":
        return cls(
            name_show_type=bool(getattr(settings, "name_show_type", False)),
            name_no_flags=bool(getattr(settings, "name_no_flags", False)),
            banned_words=tuple(getattr(settings, "banned_words", BANNED_WORDS)),
        )

    def format_name(self, node: "Node", name: str | None = None) -> str:
        raw = name if name is not None else node.display_name
        formatted = _format_base(
            raw,
            node.type,
            name_show_type=self.name_show_type,
            name_no_flags=self.name_no_flags,
            banned_words=self.banned_words,
        )
        if formatted in self.taken:
            index = 0
            candidate = formatted
            while candidate in self.taken:
                index += 1
                candidate = f"{formatted} #{index}"
            formatted = candidate
        self.taken.add(formatted)
        return formatted

    allocate = format_name


def format_name(
    node_or_name: "Node | str",
    node_type: str = "",
    *,
    max_len: int = 30,
    name_show_type: bool = False,
    name_no_flags: bool = False,
    banned_words: Iterable[str] = BANNED_WORDS,
    taken: set[str] | None = None,
) -> str:
    """Pure formatting + dedup against `taken` (when given, registers the result)."""
    if isinstance(node_or_name, Node):
        raw = node_or_name.display_name
        resolved_type = node_type or node_or_name.type
    else:
        raw = node_or_name
        resolved_type = node_type
    formatted = _format_base(
        raw,
        resolved_type,
        max_len=max_len,
        name_show_type=name_show_type,
        name_no_flags=name_no_flags,
        banned_words=banned_words,
    )
    if taken is not None:
        if formatted in taken:
            index = 0
            candidate = formatted
            while candidate in taken:
                index += 1
                candidate = f"{formatted} #{index}"
            formatted = candidate
        taken.add(formatted)
    return formatted


@dataclasses.dataclass(frozen=True, init=False, eq=False)
class Node:
    """A proxy node. Construct from a data dict or a share URI string."""

    _data: dict[str, Any]
    _names: frozenset[str]
    _classify_name: str
    _key: tuple[Any, ...] = dataclasses.field(init=False, repr=False, compare=False)

    def __init__(
        self,
        data: Mapping[str, Any] | str,
        *,
        names: Iterable[str] | None = None,
        classify_name: str | None = None,
    ) -> None:
        raw: dict[str, Any]
        if isinstance(data, str):
            raw = parse_uri(data)
        elif isinstance(data, Mapping):
            raw = copy.deepcopy(dict(data))
        else:
            raise TypeError(f"Got {type(data)}")
        if "server" not in raw:
            raise ValueError("node data requires 'server'")
        normalized = normalize_data(raw)
        if "port" not in normalized:
            raise ValueError("node data requires 'port'")
        normalized["port"] = int(normalized["port"])
        object.__setattr__(self, "_data", normalized)
        display = str(normalized.get("name") or "未命名")
        object.__setattr__(self, "_names", frozenset(names) if names is not None else frozenset({display}))
        raw_name = raw.get("name")
        object.__setattr__(
            self,
            "_classify_name",
            classify_name if classify_name is not None else ("" if raw_name is None else str(raw_name)),
        )
        object.__setattr__(self, "_key", identity_key(normalized))

    @classmethod
    def from_data(cls, data: Mapping[str, Any]) -> "Node":
        return cls(data)

    @classmethod
    def from_uri(cls, uri: str) -> "Node":
        return cls(uri)

    @property
    def data(self) -> Mapping[str, Any]:
        """Deep copy of the owned data (Node is frozen; rename via a new Node).

        A shallowMappingProxy view let nested dicts (ws-opts, reality-opts)
        be mutated through the "read-only" accessor, corrupting the node.
        Returning a deepcopy keeps the frozen contract honest.
        """
        return copy.deepcopy(self._data)

    @property
    def type(self) -> str:
        return str(self._data.get("type", ""))

    @property
    def names(self) -> frozenset[str]:
        return self._names

    @property
    def classify_name(self) -> str:
        return self._classify_name

    @property
    def key(self) -> tuple[Any, ...]:
        return self._key

    @property
    def display_name(self) -> str:
        """Best display name: lowest rate() among observed names (old .name)."""
        candidates = self._names or {str(self._data.get("name") or "未命名")}
        return sorted(candidates, key=name_rate)[0]

    # Old attribute name kept as an alias for the best display name.
    name = display_name

    def merge(self, other: "Node") -> "Node":
        """Later wins for data (incl. name); classify_name stays self's."""
        merged_data = copy.deepcopy(self._data)
        merged_data.update(copy.deepcopy(other._data))
        merged = Node(
            merged_data,
            names=self._names | other._names,
            classify_name=self._classify_name,
        )
        return merged

    def format_name(self, allocator: NameAllocator | None = None, **kwargs: Any) -> str:
        if allocator is not None:
            return allocator.format_name(self)
        return format_name(self, **kwargs)

    @property
    def url(self) -> str:
        return to_share_uri(self._data)

    def __str__(self) -> str:
        return self.url

    def __hash__(self) -> int:
        return hash(self._key)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Node):
            return self._key == other._key
        return NotImplemented


@dataclasses.dataclass(frozen=True, init=False, eq=False)
class NodeView:
    """Cached capability/category view of a Node for pipeline stages."""

    node: Node
    classify_name: str = ""
    meta_out: Mapping[str, Any] | None = None
    clash_out: Mapping[str, Any] | None = None
    ray_ok: bool = False
    share_uri: str | None = None
    category: tuple[str, ...] = ()
    strong_detail: dict[str, Any] | None = None

    def __init__(
        self,
        node: Node,
        settings: Any = None,
        *,
        category: tuple[str, ...] = (),
        clash_out: Mapping[str, Any] | None = None,
        meta_out: Mapping[str, Any] | None = None,
        ray_ok: bool | None = None,
        share_uri: str | None = None,
        classify_name: str | None = None,
        strong_detail: dict[str, Any] | None = None,
    ) -> None:
        data = node.data
        stop = bool(getattr(settings, "stop", False)) if settings is not None else False
        object.__setattr__(self, "node", node)
        object.__setattr__(self, "classify_name", node.classify_name if classify_name is None else classify_name)
        object.__setattr__(
            self,
            "clash_out",
            capabilities.clash_output_for(data, stop=stop) if clash_out is None else clash_out,
        )
        object.__setattr__(
            self,
            "meta_out",
            capabilities.meta_output_for(data, stop=stop) if meta_out is None else meta_out,
        )
        object.__setattr__(
            self,
            "ray_ok",
            capabilities.supports_ray(data, stop=stop) if ray_ok is None else ray_ok,
        )
        if share_uri is None:
            try:
                resolved_uri: str | None = to_share_uri(data)
            except Exception:
                resolved_uri = None
        else:
            resolved_uri = share_uri
        object.__setattr__(self, "share_uri", resolved_uri)
        object.__setattr__(self, "category", tuple(category))
        object.__setattr__(self, "strong_detail", strong_detail)

    @property
    def data(self) -> Mapping[str, Any]:
        return self.node.data

    @property
    def type(self) -> str:
        return self.node.type

    @property
    def key(self) -> tuple[Any, ...]:
        return self.node.key
