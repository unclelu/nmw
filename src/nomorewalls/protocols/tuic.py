"""TUIC codec, ported from old Node._load_tuic / _url_tuic."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, compat_urlparse


class TuicCodec(ProtocolCodec):
    type_name = "tuic"
    schemes = ("tuic",)
    identity_field_names = (
        "type", "server", "port", "uuid", "password", "congestion-controller",
        "sni", "alpn", "udp-relay-mode",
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
                "port": parsed.port or 136,
            }
        except Exception as exc:
            raise ProtocolParseError(f"invalid tuic uri: {exc}", uri=uri) from exc
        if not parsed.query:
            return data
        key = ""
        value = ""
        for kv in parsed.query.split("&"):
            if "=" in kv:
                key, value = kv.split("=", 1)
            else:
                value += "&" + kv
            if key == "allow_insecure":
                data["skip-cert-verify"] = value != "0"
            elif key == "alpn":
                data["alpn"] = unquote(value).split(",")
            elif key in ("sni", "udp_relay_mode"):
                data[key.replace("_", "-")] = value
            elif key == "fp":
                data["client-fingerprint"] = value
            elif key == "congestion_control":
                data["congestion-controller"] = value
        return data

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        passwd = quote(str(data["password"]))
        uuid = quote(str(data["uuid"]))
        name = quote(str(data["name"]))
        ret = f"tuic://{uuid}:{passwd}@{data['server']}:{data['port']}?"
        if "skip-cert-verify" in data:
            ret += f"allow_insecure={int(data['skip-cert-verify'])}&"
        if "alpn" in data:
            ret += f"alpn={quote(','.join(data['alpn']))}&"
        if "client-fingerprint" in data:
            ret += f"fp={data['client-fingerprint']}&"
        if "congestion-controller" in data:
            ret += f"congestion_control={data['congestion-controller']}&"
        for key in ("sni", "udp-relay-mode"):
            if key in data:
                ret += f"{key.replace('-', '_')}={data[key]}&"
        ret = ret.rstrip("&") + "#" + name
        return ret
