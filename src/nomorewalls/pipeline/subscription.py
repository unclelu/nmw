"""Subscription body parsing and per-item protocol conversion (design 4.4).

:func:`parse_subscription` performs the structural whole-text parse
(Clash YAML / URI lines / base64).  Its ``parse_ok`` means only that the
structural parse succeeded; the runner combines it with the per-item
conversion result (``parsed_count > 0``) for the metrics ``parse_ok``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from nomorewalls.infra.encoding import b64decodes, b64decodes_safe
from nomorewalls.infra.yamlio import clean_string_fields, load_yaml
from nomorewalls.protocols.base import ProtocolParseError, UnsupportedProtocolError
from nomorewalls.protocols.registry import (
    codec_for_type,
    normalize_data,
    parse_uri,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SubscriptionParseResult:
    items: list[Any]
    parse_ok: bool
    raw_count: int
    error: str | None = None


@dataclass
class ItemParseResult:
    """Per-item conversion outcome for one source."""

    items_data: list[dict[str, Any]] = field(default_factory=list)
    unknown: set[str] = field(default_factory=set)
    unsupported_count: int = 0
    bad_line_count: int = 0

    @property
    def parsed_count(self) -> int:
        return len(self.items_data)

    @property
    def parse_ok(self) -> bool:
        return self.parsed_count > 0


def parse_subscription(text: str) -> SubscriptionParseResult:
    """Parse a subscription body into raw items (strings and/or dicts).

    Order (porting the old ``parse``): replace ``!<str>`` with ``!!str``;
    if ``proxies:`` appears, try YAML and require a mapping whose
    ``proxies`` value is a list, otherwise warn and fall back; if ``://``
    appears, take stripped lines; otherwise try standard base64 then
    URL-safe base64.  Total failure yields ``parse_ok=False`` with ``error``
    set to the base64 exception text; a successful fallback clears
    ``error`` to ``None``.  ``raw_count`` is the pre-filter item count.
    """
    cleaned = text.replace("!<str>", "!!str")
    items: list[Any] | None = None
    if "proxies:" in cleaned:
        try:
            loaded = load_yaml(cleaned)
        except Exception as exc:
            logger.warning("订阅 YAML 解析失败，回退逐行解析: %s", exc)
        else:
            if isinstance(loaded, Mapping) and isinstance(loaded.get("proxies"), list):
                items = list(loaded["proxies"])
            else:
                logger.warning("订阅 YAML 无 proxies 列表，回退逐行解析")
    if items is None and "://" in cleaned:
        items = cleaned.strip().splitlines()
    if items is None:
        stripped = cleaned.strip()
        try:
            decoded = b64decodes(stripped)
        except Exception as first_exc:
            try:
                decoded = b64decodes_safe(stripped)
            except Exception as second_exc:
                return SubscriptionParseResult(
                    items=[], parse_ok=False, raw_count=0, error=str(second_exc)
                )
            logger.warning("订阅按 URL-safe base64 解码成功（标准解码失败: %s）", first_exc)
        items = decoded.strip().splitlines() if decoded.strip() else []
    return SubscriptionParseResult(
        items=items, parse_ok=True, raw_count=len(items), error=None
    )


def apply_source_filters(
    items: Sequence[Any], cfg: Mapping[str, Any]
) -> tuple[list[Any], str | None]:
    """Apply fragment ``#max`` / ``#ignore`` filters (porting old parse).

    ``max`` uses a strict ``>`` comparison and empties the whole source
    (never truncates).  ``ignore`` dispatch is by the first element's type:
    strings are matched by exact scheme (text before the first ``://``),
    dicts by their ``type`` field.  Items whose own type does not match the
    first element's type are kept.  Returns ``(filtered, warning)``.
    """
    item_list = list(items)
    if "max" in cfg and len(item_list) > cfg["max"]:
        warning = (
            f"此订阅有 {len(item_list)} 个节点，最大限制为 {cfg['max']} 个，"
            "忽略此订阅。"
        )
        return [], warning
    if item_list and "ignore" in cfg:
        ignore = cfg["ignore"]
        first = item_list[0]
        if isinstance(first, str):
            filtered = [
                item
                for item in item_list
                if not isinstance(item, str)
                or item.split("://", 1)[0] not in ignore
            ]
            return filtered, None
        if isinstance(first, dict):
            filtered = [
                item
                for item in item_list
                if not isinstance(item, dict) or item.get("type", "") not in ignore
            ]
            return filtered, None
    return item_list, None


def _normalize_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    return clean_string_fields(normalize_data(dict(data)))


def convert_items(items: Sequence[Any]) -> ItemParseResult:
    """Convert raw subscription items to normalized node data dicts.

    Strings without ``://`` are skipped silently.  Unknown URI schemes add
    the original string to ``unknown`` and increment
    ``unsupported_count``; dicts with an unknown ``type`` increment
    ``unsupported_count`` only (dicts cannot go into the string set).
    :class:`ProtocolParseError` and other conversion failures (including
    non-string/non-dict items) increment ``bad_line_count``.
    """
    result = ItemParseResult()
    for item in items:
        if isinstance(item, str):
            if "://" not in item:
                continue
            try:
                data = parse_uri(item)
                normalized = _normalize_dict(data)
            except UnsupportedProtocolError:
                result.unknown.add(item)
                result.unsupported_count += 1
                continue
            except ProtocolParseError as exc:
                logger.warning("协议行解析失败: %s (%s)", item, exc)
                result.bad_line_count += 1
                continue
            except Exception as exc:
                logger.warning("协议行转换失败: %s (%r)", item, exc)
                result.bad_line_count += 1
                continue
            result.items_data.append(normalized)
        elif isinstance(item, dict):
            type_name = item.get("type", "")
            try:
                codec_for_type(str(type_name))
            except UnsupportedProtocolError:
                result.unsupported_count += 1
                continue
            except Exception as exc:
                logger.warning("订阅 dict 类型检查失败: %r (%r)", item, exc)
                result.bad_line_count += 1
                continue
            try:
                normalized = _normalize_dict(item)
            except Exception as exc:
                logger.warning("订阅 dict 转换失败: %r (%r)", item, exc)
                result.bad_line_count += 1
                continue
            result.items_data.append(normalized)
        else:
            logger.warning("订阅条目类型不支持，计为坏行: %r", item)
            result.bad_line_count += 1
    return result
