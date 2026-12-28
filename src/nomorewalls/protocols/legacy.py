"""Legacy http/https/socks5/socks codec, ported from old Node._load__legacy."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote
from urllib.parse import urlparse as _std_urlparse

from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    format_host,
    normalize_common,
)


class LegacyCodec(ProtocolCodec):
    type_name = "legacy"
    schemes = ("http", "https", "socks5", "socks")
    identity_field_names = ("type", "server", "port", "username", "password", "tls")

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = _std_urlparse(uri)
            scheme = uri.split("://", 1)[0] if "://" in uri else parsed.scheme
            data: dict[str, Any] = {
                "name": unquote(parsed.fragment or ""),
                "type": "socks5" if scheme.startswith("socks") else "http",
                "tls": parsed.scheme == "https",
                "server": parsed.hostname,
                "port": parsed.port,
                "username": unquote(parsed.username) if parsed.username is not None else None,
                "password": unquote(parsed.password) if parsed.password is not None else None,
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid legacy uri: {exc}", uri=uri) from exc
        return data

    def normalize(self, data: Mapping[str, Any]) -> dict[str, Any]:
        # parse_uri normalizes the https scheme to http + tls=True; do the
        # same for dict-origin nodes so both origins share one identity.
        copied = dict(data)
        if copied.get("type") == "https":
            copied["type"] = "http"
            copied["tls"] = True
        return normalize_common(copied)

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        data_type = str(data.get("type", "http"))
        tp = "https" if data_type == "http" and data.get("tls") else data_type
        part = ""
        username = data.get("username")
        if username:
            part += quote(str(username), safe="")
        password = data.get("password")
        if password:
            if part:
                part += ":"
            part += quote(str(password), safe="")
        if part:
            part += "@"
        if data.get("port"):
            host = f"{format_host(data['server'])}:{data['port']}"
        else:
            host = format_host(data["server"])
        return f"{tp}://{part}{host}"
