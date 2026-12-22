"""Shadowsocks codec, ported from old Node._load_ss / _url_ss."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.infra.encoding import b64decodes_safe, b64encodes_safe
from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError


class SsCodec(ProtocolCodec):
    type_name = "ss"
    schemes = ("ss",)
    identity_field_names = (
        "type", "server", "port", "cipher", "password", "plugin", "plugin-opts",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        dt = uri.split("://", 1)[1] if "://" in uri else uri
        info = dt.split("@")
        srvname = info.pop()
        if "#" in srvname:
            srv, name = srvname.split("#")
        else:
            srv = srvname
            name = ""
        segs = srv.split(":")
        port_text = segs[-1]
        server = ":".join(segs[:-1])
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ProtocolParseError(f"invalid ss port: {exc}", uri=uri) from exc
        info_text = unquote("@".join(info))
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
        return {
            "name": unquote(name),
            "server": server,
            "port": port,
            "type": "ss",
            "password": passwd,
            "cipher": cipher,
        }

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = b64encodes_safe(str(data["cipher"]) + ":" + str(data["password"]))
        return f"ss://{passwd}@{data['server']}:{data['port']}#{quote(str(data['name']))}"
