"""ShadowsocksR codec, ported from old Node._load_ssr / _url_ssr."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from nomorewalls.infra.encoding import b64decodes_safe, b64encodes_safe
from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, parse_query


class SsrCodec(ProtocolCodec):
    type_name = "ssr"
    schemes = ("ssr",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "protocol",
        "cipher",
        "obfs",
        "password",
        "obfs-param",
        "protocol-param",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        dt = uri.split("://", 1)[1] if "://" in uri else uri
        try:
            if "?" in uri:
                raw = dt
            else:
                raw = b64decodes_safe(dt)
            segments = raw.split(":")
            if len(segments) < 6:
                raise ValueError(f"expected at least 6 colon-separated fields, got {len(segments)}")
            # The last five fields are port/protocol/cipher/obfs/password;
            # everything before them is the server, which may itself
            # contain colons when it is an IPv6 literal.
            passwd_enc, info = segments[-1].split("/?", 1)
            passwd = b64decodes_safe(passwd_enc)
            port, protocol, cipher, obfs = segments[-5:-1]
            server = ":".join(segments[:-5])
        except Exception as exc:
            raise ProtocolParseError(f"invalid ssr uri: {exc}", uri=uri) from exc
        data: dict[str, Any] = {
            "type": "ssr",
            "server": server,
            "port": port,
            "protocol": protocol,
            "cipher": cipher,
            "obfs": obfs,
            "password": passwd,
            "name": "",
        }
        for key, value in parse_query(info).items():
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
        # name/obfs-param/protocol-param/group may be stored in their wire
        # (base64) form by parse_uri. Quote only the structural characters
        # (& # ? %) so base64 wire forms pass through while a decoded value
        # containing '&' cannot inject extra parameters on re-parse.
        ret = (
            ":".join(str(data[key]) for key in ("server", "port", "protocol", "cipher", "obfs"))
            + ":"
            + b64encodes_safe(str(data["password"]))
            + "/?"
            + f"remarks={quote(str(data['name']), safe='/+=')}"
        )
        for key, url_key in (
            ("obfs-param", "obfsparam"),
            ("protocol-param", "protoparam"),
            ("group", "group"),
        ):
            if key in data:
                ret += "&" + url_key + "=" + quote(str(data[key]), safe="/+=")
        return "ssr://" + ret
