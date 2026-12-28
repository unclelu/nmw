"""Hysteria2 codec, ported from old Node._load_hysteria2 / _url_hysteria2."""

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


class Hysteria2Codec(ProtocolCodec):
    type_name = "hysteria2"
    schemes = ("hysteria2", "hy2")
    identity_field_names = (
        "type",
        "server",
        "port",
        "ports",
        "password",
        "sni",
        "obfs",
        "obfs-password",
        "alpn",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        try:
            parsed = compat_urlparse(uri)
        except Exception as exc:
            raise ProtocolParseError(f"invalid hysteria2 uri: {exc}", uri=uri) from exc
        data: dict[str, Any] = {
            "name": unquote(parsed.fragment or ""),
            "server": parsed.hostname,
            "type": "hysteria2",
            "password": unquote(parsed.username or ""),
        }
        hostinfo = parsed.netloc.rsplit("@", 1)[-1]
        if hostinfo.startswith("["):
            closing = hostinfo.find("]")
            tail = hostinfo[closing + 1 :] if closing != -1 else ""
            port_text = tail[1:] if tail.startswith(":") else ""
        elif ":" in hostinfo:
            port_text = hostinfo.split(":", 1)[1]
        else:
            port_text = ""
        if not port_text:
            data["port"] = 443
        elif "," in port_text:
            first_port, _, hop_ports = port_text.partition(",")
            if "-" in first_port:
                raise ProtocolParseError("invalid hysteria2 uri: port range form not supported", uri=uri)
            try:
                data["port"] = int(first_port)
            except ValueError as exc:
                raise ProtocolParseError(f"invalid hysteria2 port: {exc}", uri=uri) from exc
            data["ports"] = hop_ports
        elif "-" in port_text:
            raise ProtocolParseError("invalid hysteria2 uri: port range form not supported", uri=uri)
        else:
            try:
                data["port"] = int(port_text)
            except ValueError as exc:
                raise ProtocolParseError(f"invalid hysteria2 port: {exc}", uri=uri) from exc
        data["tls"] = False
        if not parsed.query:
            return data
        for key, value in parse_query(parsed.query).items():
            if key == "insecure":
                data["skip-cert-verify"] = value != "0"
            elif key == "alpn":
                data["alpn"] = value.split(",")
            elif key in ("sni", "obfs", "obfs-password"):
                data[key] = value
            elif key == "fp":
                data["client-fingerprint"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]), safe="")
        name = quote(str(data["name"]))
        ret = f"hysteria2://{passwd}@{format_host(data['server'])}:{data['port']}"
        if "ports" in data:
            ret += "," + str(data["ports"])
        pairs: list[tuple[str, Any]] = []
        if "skip-cert-verify" in data:
            pairs.append(("insecure", int(data["skip-cert-verify"])))
        if "alpn" in data:
            pairs.append(("alpn", quote(",".join(str(item) for item in data["alpn"]))))
        if "client-fingerprint" in data:
            pairs.append(("fp", quote_query_value(data["client-fingerprint"])))
        for key in ("sni", "obfs", "obfs-password"):
            if key in data:
                pairs.append((key, quote_query_value(data[key])))
        return ret + "?" + build_query(pairs) + "#" + name
