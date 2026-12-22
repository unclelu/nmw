"""Hysteria2 codec, ported from old Node._load_hysteria2 / _url_hysteria2."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, compat_urlparse


class Hysteria2Codec(ProtocolCodec):
    type_name = "hysteria2"
    schemes = ("hysteria2", "hy2")
    identity_field_names = (
        "type", "server", "port", "ports", "password", "sni", "obfs",
        "obfs-password", "alpn",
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
        if ":" in parsed.netloc:
            ports = parsed.netloc.split(":")[1]
            if "," in ports:
                _, data["ports"] = ports.split(",", 1)
                data["port"] = 443
            else:
                data["port"] = ports
            try:
                data["port"] = int(data["port"])
            except ValueError:
                data["port"] = 443
        else:
            data["port"] = 443
        data["tls"] = False
        if not parsed.query:
            return data
        key = ""
        value = ""
        for kv in parsed.query.split("&"):
            if "=" in kv:
                key, value = kv.split("=", 1)
            else:
                value += "&" + kv
            if key == "insecure":
                data["skip-cert-verify"] = value != "0"
            elif key == "alpn":
                data["alpn"] = unquote(value).split(",")
            elif key in ("sni", "obfs", "obfs-password"):
                data[key] = value
            elif key == "fp":
                data["client-fingerprint"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]))
        name = quote(str(data["name"]))
        ret = f"hysteria2://{passwd}@{data['server']}:{data['port']}"
        if "ports" in data:
            ret += "," + str(data["ports"])
        ret += "?"
        if "skip-cert-verify" in data:
            ret += f"insecure={int(data['skip-cert-verify'])}&"
        if "alpn" in data:
            ret += f"alpn={quote(','.join(data['alpn']))}&"
        if "client-fingerprint" in data:
            ret += f"fp={data['client-fingerprint']}&"
        for key in ("sni", "obfs", "obfs-password"):
            if key in data:
                ret += f"{key}={data[key]}&"
        ret = ret.rstrip("&") + "#" + name
        return ret
