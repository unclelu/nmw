"""ProtocolCodec interface, parse errors, and shared normalization helpers."""

import copy
from collections.abc import Mapping
from typing import Any
from urllib.parse import ParseResult
from urllib.parse import urlparse as _std_urlparse

from nomorewalls.infra.yamlio import clean_string_fields

__all__ = [
    "NotANode",
    "ProtocolCodec",
    "ProtocolParseError",
    "UnsupportedProtocolError",
    "UnsupportedType",
    "clean_sni_value",
    "compat_urlparse",
    "compat_urlparse0",
    "normalize_common",
]


class ProtocolError(Exception):
    pass


class ProtocolParseError(ProtocolError):
    def __init__(self, message: str = "", *, uri: str = "") -> None:
        super().__init__(message)
        self.uri = uri


class UnsupportedProtocolError(ProtocolError):
    def __init__(self, uri_or_type: str = "") -> None:
        super().__init__(uri_or_type)
        self.uri = uri_or_type


UnsupportedType = UnsupportedProtocolError


class NotANode(ProtocolParseError):
    pass


def compat_urlparse0(url: str, scheme: str = "") -> ParseResult:
    # For non-standard node urls only (ported from old Node.urlparse0).
    if "#" in url:
        segs = url.split("#")
        fragment = segs[-1]
        url = "#".join(segs[:-1])
    else:
        fragment = ""
    scheme0, rest = url.split("://", 1)
    netloc, query = rest.split("?", 1)
    netloc = netloc.rstrip("/")
    return ParseResult(scheme0 or scheme, netloc, "", "", query, fragment)


def compat_urlparse(url: str, scheme: str = "", allow_fragments: bool = True) -> ParseResult:
    # Ported from old Node.urlparse.
    if allow_fragments and "#" in url:
        segs = url.split("#")
        fragment = segs[-1]
        url = "#".join(segs[:-1])
    else:
        fragment = None
    try:
        res = _std_urlparse(url, scheme, allow_fragments=False)
    except ValueError:
        res = compat_urlparse0(url, scheme)
    if res.netloc.endswith(":"):
        return compat_urlparse0(url, scheme)
    if fragment:
        res = res._replace(fragment=fragment)
    return res


def clean_sni_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    lowered = value.lower()
    if "google.com" in lowered:
        return "dl.google.com"
    if lowered.endswith("googleapis.com"):
        return "fonts.googleapis.com"
    return value


def normalize_common(data: Mapping[str, Any]) -> dict[str, Any]:
    """Pure common normalization: returns a new dict, never mutates the input."""
    normalized = clean_string_fields(copy.deepcopy(dict(data)))
    if not normalized.get("name"):
        normalized["name"] = "未命名"
    if "password" in normalized:
        normalized["password"] = str(normalized["password"])
    if "port" in normalized and normalized["port"] is not None:
        try:
            normalized["port"] = int(normalized["port"])
        except (TypeError, ValueError):
            pass
    for key in ("sni", "servername"):
        if key in normalized:
            normalized[key] = clean_sni_value(normalized[key])
    if normalized.get("type") in ("http", "socks5"):
        normalized = {k: v for k, v in normalized.items() if v not in ("", None)}
        if not normalized.get("name"):
            normalized["name"] = "未命名"
    return normalized


class ProtocolCodec:
    type_name: str = ""
    schemes: tuple[str, ...] = ()
    supports_share_uri: bool = True
    identity_field_names: tuple[str, ...] = ()

    def parse_uri(self, uri: str) -> dict[str, Any]:
        raise NotImplementedError

    def identity_fields(self, data: Mapping[str, Any]) -> tuple[Any, ...]:
        return tuple(data.get(field_name) for field_name in self.identity_field_names)

    def normalize(self, data: Mapping[str, Any]) -> dict[str, Any]:
        return normalize_common(data)

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        raise NotImplementedError
