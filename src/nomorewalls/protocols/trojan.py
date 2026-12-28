"""Trojan codec, ported from old Node._load_trojan / _url_trojan."""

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


class TrojanCodec(ProtocolCodec):
    type_name = "trojan"
    schemes = ("trojan",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "password",
        "sni",
        "network",
        "ws-opts",
        "grpc-opts",
        "alpn",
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
        for key, value in parse_query(parsed.query).items():
            if key in ("allowInsecure", "insecure", "skip-cert-verify"):
                data["skip-cert-verify"] = value != "0"
            elif key == "sni":
                data["sni"] = value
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
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]), safe="")
        name = quote(str(data["name"]))
        pairs: list[tuple[str, Any]] = []
        if "skip-cert-verify" in data:
            pairs.append(("allowInsecure", int(data["skip-cert-verify"])))
        if "sni" in data:
            pairs.append(("sni", quote_query_value(data["sni"])))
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
        query = build_query(pairs)
        return f"trojan://{passwd}@{format_host(data['server'])}:{data['port']}?{query}#{name}"
