"""VLESS codec, ported from old Node._load_vless / _url_vless."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, compat_urlparse


class VlessCodec(ProtocolCodec):
    type_name = "vless"
    schemes = ("vless",)
    identity_field_names = (
        "type", "server", "port", "uuid", "flow", "tls", "servername", "sni",
        "network", "ws-opts", "grpc-opts", "reality-opts", "alpn",
        "client-fingerprint", "encryption",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = compat_urlparse(uri)
            data: dict[str, Any] = {
                "name": unquote(parsed.fragment or ""),
                "server": parsed.hostname,
                "port": parsed.port,
                "type": "vless",
                "uuid": unquote(parsed.username or ""),
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid vless uri: {exc}", uri=uri) from exc
        data["tls"] = False
        if not parsed.query:
            return data
        for kv in unquote(parsed.query).split("&"):
            try:
                key, value = kv.split("=", 1)
            except ValueError:
                continue
            if key in ("allowInsecure", "insecure", "skip-cert-verify"):
                data["skip-cert-verify"] = value != "0"
            elif key == "sni":
                data["servername"] = value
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
            elif key == "flow":
                if value.endswith("-udp443"):
                    data["flow"] = value
                else:
                    data["flow"] = value + "!"
            elif key == "fp":
                data["client-fingerprint"] = value
            elif key == "security" and value == "tls":
                data["tls"] = True
            elif key == "pbk":
                data.setdefault("reality-opts", {})["public-key"] = value
                data["tls"] = True
            elif key == "sid":
                data.setdefault("reality-opts", {})["short-id"] = value
                data["tls"] = True
            elif key == "encryption":
                data["encryption"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["uuid"]))
        name = quote(str(data["name"]))
        ret = f"vless://{passwd}@{data['server']}:{data['port']}?"
        if "skip-cert-verify" in data:
            ret += f"allowInsecure={int(data['skip-cert-verify'])}&"
        if "servername" in data:
            ret += f"sni={data['servername']}&"
        if "alpn" in data:
            ret += f"alpn={quote(','.join(data['alpn']))}&"
        if "network" in data:
            if data["network"] == "grpc":
                ret += "type=grpc&"
                try:
                    ret += f"serviceName={data['grpc-opts']['grpc-service-name']}&"  # type: ignore[index]
                except KeyError:
                    pass
            elif data["network"] == "ws":
                ret += "type=ws&"
                if "ws-opts" in data:
                    try:
                        ret += f"host={data['ws-opts']['headers']['Host']}&"  # type: ignore[index]
                    except KeyError:
                        pass
                    if "path" in data["ws-opts"]:  # type: ignore[operator]
                        ret += f"path={data['ws-opts']['path']}"  # type: ignore[index]
        if "flow" in data:
            flow = str(data["flow"])
            if flow.endswith("!"):
                ret += f"flow={flow[:-1]}&"
            else:
                ret += f"flow={flow}-udp443&"
        if "client-fingerprint" in data:
            ret += f"fp={data['client-fingerprint']}&"
        if data.get("tls"):
            ret += "security=tls&"
        elif "reality-opts" in data:
            opts = data["reality-opts"]
            ret += (
                f"security=reality&pbk={opts.get('public-key', '')}"
                f"&sid={opts.get('short-id', '')}&"
            )
        ret = ret.rstrip("&") + "#" + name
        return ret
