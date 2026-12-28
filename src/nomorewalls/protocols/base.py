"""ProtocolCodec interface, parse errors, and shared normalization helpers."""

import copy
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import ParseResult, quote, unquote
from urllib.parse import urlparse as _std_urlparse

from nomorewalls.infra.yamlio import clean_string_fields

__all__ = [
    "NotANode",
    "ProtocolCodec",
    "ProtocolParseError",
    "UnsupportedProtocolError",
    "UnsupportedType",
    "build_query",
    "clean_sni_value",
    "compat_urlparse",
    "compat_urlparse0",
    "format_host",
    "nested_get",
    "normalize_common",
    "parse_query",
    "quote_query_value",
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
    netloc, _, query = rest.partition("?")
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


def parse_query(query: str) -> dict[str, str]:
    """Parse a raw query string: split on '&' FIRST, then unquote each side.

    Fragments without '=' are skipped. Splitting before unquoting keeps an
    encoded '&' (%26) inside a value from becoming a bogus separator.
    """
    params: dict[str, str] = {}
    if not query:
        return params
    for fragment in query.split("&"):
        if "=" not in fragment:
            continue
        key, value = fragment.split("=", 1)
        params[unquote(key)] = unquote(value)
    return params


def build_query(pairs: Iterable[tuple[str, Any]]) -> str:
    """Join (key, value) pairs with '&'; None values are skipped.

    Values are emitted verbatim (callers quote where the old format did).
    """
    return "&".join(f"{key}={value}" for key, value in pairs if value is not None)


def quote_query_value(value: Any) -> str | None:
    """Quote one query value for export; None stays None so build_query skips it.

    Default safe='/' keeps path-like values readable while neutralizing the
    structural characters (& = # ? %) that would otherwise inject extra
    parameters or truncate the value when the link is parsed again.
    """
    if value is None:
        return None
    return quote(str(value))


def format_host(server: Any) -> str:
    """Bracket an IPv6 literal for URL authority position.

    Hostnames and already-bracketed values are returned untouched.
    """
    text = str(server)
    if ":" in text and not text.startswith("["):
        return f"[{text}]"
    return text


def nested_get(data: Mapping[str, Any], *keys: str) -> Any:
    """Walk nested mappings; return None when any level is missing or not a mapping."""
    current: Any = data
    for key in keys:
        if not isinstance(current, Mapping) or key not in current:
            return None
        current = current[key]
    return current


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
    # Gate on the raw values first: clean_string_fields would silently drop a
    # non-string server, and a bad port used to survive normalization and
    # explode (or pass) far downstream. Bad lines are rejected here; callers
    # that convert bulk input (convert_items) already count raised lines.
    if "server" in data:
        server_value = data["server"]
        if not isinstance(server_value, str) or not server_value.strip():
            raise ValueError(f"normalize: server must be a non-empty string, got {server_value!r}")
    if "port" in data and data["port"] is not None:
        port_value = data["port"]
        if isinstance(port_value, bool):
            raise ValueError(f"normalize: port must be an integer in 1..65535, got {port_value!r}")
        if isinstance(port_value, float) and not port_value.is_integer():
            raise ValueError(f"normalize: port must be an integer in 1..65535, got {port_value!r}")
        try:
            port_int = int(port_value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"normalize: port must be an integer in 1..65535, got {port_value!r}") from exc
        if not 1 <= port_int <= 65535:
            raise ValueError(f"normalize: port must be an integer in 1..65535, got {port_value!r}")
    normalized = clean_string_fields(copy.deepcopy(dict(data)))
    if not normalized.get("name"):
        normalized["name"] = "未命名"
    if "password" in normalized:
        normalized["password"] = str(normalized["password"])
    if "port" in normalized and normalized["port"] is not None:
        normalized["port"] = int(normalized["port"])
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
