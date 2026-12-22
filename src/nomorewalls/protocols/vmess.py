"""VMess codec, ported from old Node._load_vmess / _url_vmess."""

import json
from collections.abc import Mapping
from typing import Any

from nomorewalls.domain.constants import CLASH2VMESS, VMESS2CLASH, VMESS_TEMPLATE
from nomorewalls.infra.encoding import b64decodes, b64encodes
from nomorewalls.protocols.base import ProtocolCodec, ProtocolParseError, normalize_common


class VmessCodec(ProtocolCodec):
    type_name = "vmess"
    schemes = ("vmess",)
    identity_field_names = (
        "type", "server", "port", "uuid", "alterId", "cipher", "network",
        "tls", "servername", "sni", "ws-opts", "h2-opts", "grpc-opts",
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
            fields = (
                fields[:position] + (coerced,) + fields[position + 1 :]
            )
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
        if v["net"] == "ws":
            if "ws-opts" in data:
                try:
                    v["host"] = data["ws-opts"]["headers"]["Host"]  # type: ignore[index]
                except KeyError:
                    pass
                if "path" in data["ws-opts"]:
                    v["path"] = data["ws-opts"]["path"]  # type: ignore[index]
        elif v["net"] == "h2":
            if "h2-opts" in data:
                if "host" in data["h2-opts"]:  # type: ignore[operator]
                    v["host"] = ",".join(data["h2-opts"]["host"])  # type: ignore[index]
                if "path" in data["h2-opts"]:  # type: ignore[operator]
                    v["path"] = data["h2-opts"]["path"]  # type: ignore[index]
        elif v["net"] == "grpc":
            if "grpc-opts" in data:
                if "grpc-service-name" in data["grpc-opts"]:  # type: ignore[operator]
                    v["path"] = data["grpc-opts"]["grpc-service-name"]  # type: ignore[index]
        if data.get("tls"):
            v["tls"] = "tls"
        return "vmess://" + b64encodes(json.dumps(v, ensure_ascii=False))
