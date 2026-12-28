"""VMess codec, ported from old Node._load_vmess / _url_vmess."""

import json
from collections.abc import Mapping
from typing import Any

from nomorewalls.domain.constants import CLASH2VMESS, VMESS2CLASH, VMESS_TEMPLATE
from nomorewalls.infra.encoding import b64decodes, b64encodes
from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    nested_get,
    normalize_common,
)


def _coerce_int(value: Any) -> Any:
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


class VmessCodec(ProtocolCodec):
    type_name = "vmess"
    schemes = ("vmess",)
    identity_field_names = (
        "type",
        "server",
        "port",
        "uuid",
        "alterId",
        "cipher",
        "network",
        "tls",
        "servername",
        "sni",
        "ws-opts",
        "h2-opts",
        "grpc-opts",
        "alpn",
        "client-fingerprint",
    )

    def parse_uri(self, uri: str) -> dict[str, Any]:
        dt = uri.split("://", 1)[1] if "://" in uri else uri
        template = dict(VMESS_TEMPLATE)
        try:
            template.update(json.loads(b64decodes(dt)))
        except Exception as exc:
            raise ProtocolParseError(f"invalid vmess uri: {exc}", uri=uri) from exc
        data: dict[str, Any] = {}
        for key, val in template.items():
            if key in VMESS2CLASH:
                data[VMESS2CLASH[key]] = val
        alpn_raw = data.get("alpn")
        if isinstance(alpn_raw, str):
            alpn_values = [part for part in alpn_raw.split(",") if part]
            if alpn_values:
                data["alpn"] = alpn_values
            else:
                data.pop("alpn", None)
        if data.get("client-fingerprint") == "":
            data.pop("client-fingerprint", None)
        data["tls"] = template["tls"] == "tls"
        data["alterId"] = int(data["alterId"])
        data["port"] = int(data["port"])
        if template["net"] == "ws":
            opts: dict[str, Any] = {}
            if template.get("path"):
                opts["path"] = template["path"]
            if template.get("host"):
                opts["headers"] = {"Host": template["host"]}
            data["ws-opts"] = opts
        elif template["net"] == "h2":
            opts = {}
            if template.get("path"):
                opts["path"] = template["path"]
            if template.get("host"):
                opts["host"] = template["host"].split(",")
            data["h2-opts"] = opts
        elif template["net"] == "grpc" and template.get("path"):
            data["grpc-opts"] = {"grpc-service-name": template["path"]}
        data["type"] = "vmess"
        return data

    def identity_fields(self, data: Mapping[str, Any]) -> tuple[Any, ...]:
        # Output keeps dict-origin alterId verbatim (old parity), but the
        # identity key coerces it to int so a dict-origin '0' and a
        # URI-origin 0 of the same node merge instead of duplicating.
        fields = tuple(data.get(field_name) for field_name in self.identity_field_names)
        try:
            position = self.identity_field_names.index("alterId")
            raw_alter = fields[position]
            if raw_alter is None:
                return fields
            try:
                coerced = int(raw_alter)
            except (TypeError, ValueError):
                return fields
            fields = fields[:position] + (coerced,) + fields[position + 1 :]
        except (TypeError, ValueError):
            pass
        return fields

    def normalize(self, data: Mapping[str, Any]) -> dict[str, Any]:
        # alterId coercion happens only on the URI path (parse_uri above,
        # mirroring old fetch.py); dict-origin values pass through unchanged
        # (e.g. alterId: '0' stays a string), exactly as the old code did.
        return normalize_common(data)

    def to_share_uri(self, data: Mapping[str, Any]) -> str:
        v = dict(VMESS_TEMPLATE)
        for key, val in data.items():
            if key in CLASH2VMESS:
                v[CLASH2VMESS[key]] = val
        # Dict-origin alterId/port may arrive as strings; the wire form
        # (and parse_uri's output) uses ints.
        v["aid"] = _coerce_int(v.get("aid"))
        v["port"] = _coerce_int(v.get("port"))
        if isinstance(v.get("alpn"), (list, tuple)):
            v["alpn"] = ",".join(str(item) for item in v["alpn"])
        if v["net"] == "ws":
            host = nested_get(data, "ws-opts", "headers", "Host")
            if host is not None:
                v["host"] = host
            path = nested_get(data, "ws-opts", "path")
            if path is not None:
                v["path"] = path
        elif v["net"] == "h2":
            host_values = nested_get(data, "h2-opts", "host")
            if isinstance(host_values, (list, tuple)):
                v["host"] = ",".join(str(item) for item in host_values)
            elif host_values is not None:
                v["host"] = host_values
            path = nested_get(data, "h2-opts", "path")
            if path is not None:
                v["path"] = path
        elif v["net"] == "grpc":
            service_name = nested_get(data, "grpc-opts", "grpc-service-name")
            if service_name is not None:
                v["path"] = service_name
        if data.get("tls"):
            v["tls"] = "tls"
        return "vmess://" + b64encodes(json.dumps(v, ensure_ascii=False))
