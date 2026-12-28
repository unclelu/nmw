"""VLESS codec, ported from old Node._load_vless / _url_vless."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    build_query,
    compat_urlparse,
    format_host,
    nested_get,
    parse_query,
    quote_query_value,
)


class VlessCodec(ProtocolCodec):
    type_name = "vless"
    schemes = ("vless",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "uuid",
        "flow",
        "tls",
        "servername",
        "sni",
        "network",
        "ws-opts",
        "grpc-opts",
        "reality-opts",
        "alpn",
        "client-fingerprint",
        "encryption",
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
        for key, value in parse_query(parsed.query).items():
            if key in ("allowInsecure", "insecure", "skip-cert-verify"):
                data["skip-cert-verify"] = value != "0"
            elif key == "sni":
                data["servername"] = value
            elif key == "alpn":
                data["alpn"] = value.split(",")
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
        passwd = quote(str(data["uuid"]), safe="")
        name = quote(str(data["name"]))
        pairs: list[tuple[str, Any]] = []
        if "skip-cert-verify" in data:
            pairs.append(("allowInsecure", int(data["skip-cert-verify"])))
        if "servername" in data:
            pairs.append(("sni", quote_query_value(data["servername"])))
        if "alpn" in data:
            pairs.append(("alpn", quote(",".join(str(item) for item in data["alpn"]))))
        network = data.get("network")
        if network == "grpc":
            pairs.append(("type", "grpc"))
            pairs.append(("serviceName", quote_query_value(nested_get(data, "grpc-opts", "grpc-service-name"))))
        elif network == "ws":
            pairs.append(("type", "ws"))
            pairs.append(("host", quote_query_value(nested_get(data, "ws-opts", "headers", "Host"))))
            pairs.append(("path", quote_query_value(nested_get(data, "ws-opts", "path"))))
        elif network:
            pairs.append(("type", quote_query_value(network)))
        if "flow" in data:
            flow = str(data["flow"])
            pairs.append(("flow", quote_query_value(flow[:-1] if flow.endswith("!") else flow + "-udp443")))
        if "client-fingerprint" in data:
            pairs.append(("fp", quote_query_value(data["client-fingerprint"])))
        if "reality-opts" in data:
            pairs.append(("security", "reality"))
            pairs.append(("pbk", quote_query_value(nested_get(data, "reality-opts", "public-key"))))
            pairs.append(("sid", quote_query_value(nested_get(data, "reality-opts", "short-id"))))
        elif data.get("tls"):
            pairs.append(("security", "tls"))
        if "encryption" in data:
            pairs.append(("encryption", quote_query_value(data["encryption"])))
        query = build_query(pairs)
        return f"vless://{passwd}@{format_host(data['server'])}:{data['port']}?{query}#{name}"
