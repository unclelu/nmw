"""Legacy http/https/socks5/socks codec, ported from old Node._load__legacy."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote
from urllib.parse import urlparse as _std_urlparse

from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError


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
                "username": parsed.username,
                "password": parsed.password,
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid legacy uri: {exc}", uri=uri) from exc
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        data_type = str(data.get("type", "http"))
        tp = "https" if data_type == "http" and data.get("tls") else data_type
        part = ""
        if "username" in data:
            part += str(data["username"])
        if "password" in data:
            part += ":" + str(data["password"])
        if part:
            part += "@"
        return f"{tp}://{part}{data['server']}:{data['port']}"
