"""TUIC codec, ported from old Node._load_tuic / _url_tuic."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    build_query,
    compat_urlparse,
    format_host,
    parse_query,
    quote_query_value,
)


class TuicCodec(ProtocolCodec):
    type_name = "tuic"
    schemes = ("tuic",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "uuid",
        "password",
        "congestion-controller",
        "sni",
        "alpn",
        "udp-relay-mode",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = compat_urlparse(uri)
            data: dict[str, Any] = {
                "name": unquote(parsed.fragment or ""),
                "server": parsed.hostname,
                "type": "tuic",
                "uuid": unquote(parsed.username or ""),
                "password": unquote(parsed.password or ""),
                "port": parsed.port or 443,
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid tuic uri: {exc}", uri=uri) from exc
        if not parsed.query:
            return data
        for key, value in parse_query(parsed.query).items():
            if key == "allow_insecure":
                data["skip-cert-verify"] = value != "0"
            elif key == "alpn":
                data["alpn"] = value.split(",")
            elif key in ("sni", "udp_relay_mode"):
                data[key.replace("_", "-")] = value
            elif key == "fp":
                data["client-fingerprint"] = value
            elif key == "congestion_control":
                data["congestion-controller"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]), safe="")
        uuid = quote(str(data["uuid"]), safe="")
        name = quote(str(data["name"]))
        pairs: list[tuple[str, Any]] = []
        if "skip-cert-verify" in data:
            pairs.append(("allow_insecure", int(data["skip-cert-verify"])))
        if "alpn" in data:
            pairs.append(("alpn", quote(",".join(str(item) for item in data["alpn"]))))
        if "client-fingerprint" in data:
            pairs.append(("fp", quote_query_value(data["client-fingerprint"])))
        if "congestion-controller" in data:
            pairs.append(("congestion_control", quote_query_value(data["congestion-controller"])))
        for key in ("sni", "udp-relay-mode"):
            if key in data:
                pairs.append((key.replace("-", "_"), quote_query_value(data[key])))
        query = build_query(pairs)
        return f"tuic://{uuid}:{passwd}@{format_host(data['server'])}:{data['port']}?{query}#{name}"
