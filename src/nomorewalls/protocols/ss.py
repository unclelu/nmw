"""Shadowsocks codec, ported from old Node._load_ss / _url_ss.

Parse goes through compat_urlparse so SIP002 plugin queries, IPv6 servers
and plain method:password userinfo all work; the plugin is preserved as
``plugin`` / ``plugin-opts`` fields instead of being dropped.
"""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.infra.encoding import b64decodes_safe, b64encodes_safe
from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    compat_urlparse,
    format_host,
    parse_query,
)


class SsCodec(ProtocolCodec):
    type_name = "ss"
    schemes = ("ss",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "cipher",
        "password",
        "plugin",
        "plugin-opts",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = compat_urlparse(uri)
            username = unquote(parsed.username or "")
            if parsed.password is not None:
                info_text = f"{username}:{unquote(parsed.password)}"
            else:
                info_text = username
            if ":" not in info_text:
                try:
                    decoded = b64decodes_safe(info_text)
                except Exception:
                    pass
                else:
                    if decoded.isprintable():
                        info_text = decoded
            if ":" in info_text:
                cipher, passwd = info_text.split(":", 1)
            else:
                cipher = "none"
                passwd = info_text
            port = parsed.port
        except Exception as exc:
            raise ProtocolParseError(f"invalid ss uri: {exc}", uri=uri) from exc
        if port is None:
            raise ProtocolParseError("invalid ss uri: missing port", uri=uri)
        data: dict[str, Any] = {
            "name": unquote(parsed.fragment or ""),
            "server": parsed.hostname,
            "port": port,
            "type": "ss",
            "password": passwd,
            "cipher": cipher,
        }
        plugin_value = parse_query(parsed.query).get("plugin")
        if plugin_value:
            segments = plugin_value.split(";")
            data["plugin"] = segments[0]
            plugin_opts: dict[str, str] = {}
            for segment in segments[1:]:
                if "=" in segment:
                    opt_key, opt_value = segment.split("=", 1)
                    plugin_opts[opt_key] = opt_value
                elif segment:
                    plugin_opts[segment] = ""
            data["plugin-opts"] = plugin_opts
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = b64encodes_safe(str(data["cipher"]) + ":" + str(data["password"]))
        ret = f"ss://{passwd}@{format_host(data['server'])}:{data['port']}"
        if data.get("plugin"):
            value = str(data["plugin"])
            opts = data.get("plugin-opts")
            if isinstance(opts, Mapping):
                value += "".join(f";{key}={val}" for key, val in opts.items())
            ret += "/?plugin=" + quote(value, safe=";=")
        return ret + f"#{quote(str(data['name']))}"
