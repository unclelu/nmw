"""Trojan codec, ported from old Node._load_trojan / _url_trojan."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, compat_urlparse


class TrojanCodec(ProtocolCodec):
    type_name = "trojan"
    schemes = ("trojan",)
    identity_field_names = (
        "type", "server", "port", "password", "sni", "network",
        "ws-opts", "grpc-opts", "alpn",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = compat_urlparse(uri)
            data: dict[str, Any] = {
                "name": unquote(parsed.fragment or ""),
                "server": parsed.hostname,
                "port": parsed.port,
                "type": "trojan",
                "password": unquote(parsed.username or ""),
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid trojan uri: {exc}", uri=uri) from exc
        if not parsed.query:
            return data
        for kv in parsed.query.split("&"):
            try:
                key, value = kv.split("=", 1)
            except ValueError:
                continue
            if key in ("allowInsecure", "insecure"):
                data["skip-cert-verify"] = value != "0"
            elif key == "sni":
                data["sni"] = value
            elif key == "alpn":
                data["alpn"] = unquote(value).split(",")
            elif key == "type":
                data["network"] = value
            elif key == "serviceName":
                data.setdefault("grpc-opts", {})["grpc-service-name"] = value
            elif key == "host":
                ws_opts = data.setdefault("ws-opts", {})
                ws_opts.setdefault("headers", {})["Host"] = value
            elif key == "path":
                data.setdefault("ws-opts", {})["path"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]))
        name = quote(str(data["name"]))
        ret = f"trojan://{passwd}@{data['server']}:{data['port']}?"
        if "skip-cert-verify" in data:
            ret += f"allowInsecure={int(data['skip-cert-verify'])}&"
        if "sni" in data:
            ret += f"sni={data['sni']}&"
        if "alpn" in data:
            ret += f"alpn={quote(','.join(data['alpn']))}&"
        if "network" in data:
            if data["network"] == "grpc":
                ret += f"type=grpc&serviceName={data['grpc-opts']['grpc-service-name']}"  # type: ignore[index]
            elif data["network"] == "ws":
                ret += "type=ws&"
                if "ws-opts" in data:
                    try:
                        ret += f"host={data['ws-opts']['headers']['Host']}&"  # type: ignore[index]
                    except KeyError:
                        pass
                    if "path" in data["ws-opts"]:  # type: ignore[operator]
                        ret += f"path={data['ws-opts']['path']}"  # type: ignore[index]
        ret = ret.rstrip("&") + "#" + name
        return ret
