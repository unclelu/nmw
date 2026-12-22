"""ShadowsocksR codec, ported from old Node._load_ssr / _url_ssr."""

from collections.abc import Mapping
from typing import Any

from nomorewalls.infra.encoding import b64decodes_safe, b64encodes_safe
from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError


class SsrCodec(ProtocolCodec):
    type_name = "ssr"
    schemes = ("ssr",)
    identity_field_names = (
        "type", "server", "port", "protocol", "cipher", "obfs",
        "password", "obfs-param", "protocol-param",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        dt = uri.split("://", 1)[1] if "://" in uri else uri
        try:
            if "?" in uri:
                parts = dt.split(":")
            else:
                parts = b64decodes_safe(dt).split(":")
            passwd_enc, info = parts[-1].split("/?")
            passwd = b64decodes_safe(passwd_enc)
        except Exception as exc:
            raise ProtocolParseError(f"invalid ssr uri: {exc}", uri=uri) from exc
        data: dict[str, Any] = {
            "type": "ssr",
            "server": parts[0],
            "port": parts[1],
            "protocol": parts[2],
            "cipher": parts[3],
            "obfs": parts[4],
            "password": passwd,
            "name": "",
        }
        for kv in info.split("&"):
            pair = kv.split("=", 1)
            if len(pair) != 2:
                key, value = pair[0], ""
            else:
                key, value = pair
            if key == "remarks":
                data["name"] = value
            elif key == "group":
                data["group"] = value
            elif key == "obfsparam":
                data["obfs-param"] = value
            elif key == "protoparam":
                data["protocol-param"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        ret = (
            ":".join(str(data[key]) for key in ("server", "port", "protocol", "cipher", "obfs"))
            + b64encodes_safe(str(data["password"]))
            + f"remarks={b64encodes_safe(str(data['name']))}"
        )
        # Old code never emitted the "/?" separator: password b64 is directly
        # followed by "remarks=...". Preserve that byte-for-byte.
        for key, url_key in (
            ("obfs-param", "obfsparam"),
            ("protocol-param", "protoparam"),
            ("group", "group"),
        ):
            if key in data:
                ret += "&" + url_key + "=" + b64encodes_safe(str(data[key]))
        return "ssr://" + ret
