"""Pure capability predicates: isfake / supports_clash / supports_meta / supports_ray.

Ported from old Node.isfake and Node.supports_clash/supports_meta/supports_ray
(fetch.py:649-919). The old code mutated ``data['tls']`` as a side effect;
here every function is pure and ``clash_output_for`` applies the same
set-tls rule to its own copy. Two old failure modes are fixed, not ported:
``isfake`` fails closed (uninspectable nodes are fake), and the Reality
gate validates the public-key string (43-char base64url of 32 bytes)
instead of comparing ``len(reality-opts dict) != 43``.
"""

import base64
import copy
import logging
from collections.abc import Mapping
from typing import Any

from nomorewalls.domain.constants import (
    BLOCKED_DOMAINS,
    CLASH_CIPHER_SS,
    CLASH_CIPHER_VMESS,
    CLASH_SSR_OBFS,
    CLASH_SSR_PROTOCOL,
    DEFAULT_UUID,
    FAKE_DOMAINS,
    FAKE_IPS,
    META_CIPHER_SS,
    META_CIPHER_VMESS,
    SYNTHETIC_UUID,
)
from nomorewalls.domain.filters import is_non_routable_server, is_placeholder_uuid, is_valid_host

logger = logging.getLogger(__name__)

__all__ = [
    "clash_config",
    "clash_eligible",
    "clash_output_for",
    "evaluate_capabilities",
    "is_fake",
    "isfake",
    "meta_output_for",
    "substitute_placeholder_uuid",
    "supports_clash",
    "supports_meta",
    "supports_ray",
    "supports_share_uri",
    "uuid_substitution_count",
]

# Short/ malformed uuids are silently replaced with DEFAULT_UUID in
# clash_config output; count every substitution so the practice is visible.
_UUID_SUBSTITUTIONS = 0


def uuid_substitution_count() -> int:
    """How many uuid values clash_config has replaced so far in this process."""
    return _UUID_SUBSTITUTIONS


def isfake(data: Mapping[str, Any], *, stop: bool = False) -> bool:
    """Port of old Node.isfake (pure: no SNI mutation; normalize() cleans SNI)."""
    if stop:
        return False
    try:
        server = data["server"]
        if not isinstance(server, str) or not is_valid_host(server):
            return True
        if server in FAKE_IPS:
            return True
        if is_non_routable_server(server):
            return True
        for domain in FAKE_DOMAINS + BLOCKED_DOMAINS:
            if server == domain.lstrip("."):
                return True
            if server.endswith(domain):
                return True
        if int(data["port"]) < 20:  # type: ignore[arg-type]
            return True
        if data.get("type") in ("vmess", "vless") and is_placeholder_uuid(str(data.get("uuid", ""))):
            return True
    except Exception:
        # Fail closed: a node that cannot even be inspected (missing server /
        # port, unparseable port, ...) is treated as fake, never waved through.
        logger.warning("无法验证的节点，fail-closed 判为假节点！", exc_info=True)
        return True
    return False


is_fake = isfake


def _evaluate(data: Mapping[str, Any], *, stop: bool = False) -> tuple[bool, bool, bool]:
    """(clash_ok, meta_ok, ray_ok) following the old supports_* order."""
    return (
        supports_clash(data, stop=stop),
        supports_meta(data, stop=stop),
        supports_ray(data, stop=stop),
    )


def evaluate_capabilities(data: Mapping[str, Any], *, stop: bool = False) -> tuple[bool, bool, bool]:
    return _evaluate(data, stop=stop)


def supports_clash(data: Mapping[str, Any], *, meta: bool = False, stop: bool = False) -> bool:
    """Port of old Node.supports_clash (pure; tls side-effects dropped)."""
    if isfake(data, stop=stop):
        return False
    if "obfs" in data and "obfs-password" not in data:
        return False
    supported_cipher: list[str] | None = None
    node_type = data.get("type")
    if meta:
        if node_type == "vmess":
            supported_cipher = META_CIPHER_VMESS
        elif node_type in ("ss", "ssr"):
            supported_cipher = META_CIPHER_SS
        elif node_type == "trojan":
            return True
        elif node_type == "vless":
            if "flow" in data and data["flow"] != "xtls-rprx-vision":
                return False
    else:
        if node_type == "vmess":
            supported_cipher = CLASH_CIPHER_VMESS
        elif node_type in ("ss", "ssr"):
            supported_cipher = CLASH_CIPHER_SS
        elif node_type == "trojan":
            return True
        else:
            return False
    if supported_cipher and "cipher" in data and data["cipher"] and data["cipher"] not in supported_cipher:
        return False
    if node_type == "ssr":
        if "obfs" in data and data["obfs"] not in CLASH_SSR_OBFS:
            return False
        if "protocol" in data and data["protocol"] not in CLASH_SSR_PROTOCOL:
            return False
    # Old code set tls=True here for network h2/grpc (side effect); the pure
    # equivalent is applied to the output copy in clash_output_for().
    if "plugin-opts" in data and isinstance(data["plugin-opts"], Mapping):
        if "mode" in data["plugin-opts"] and not data["plugin-opts"]["mode"]:
            return False
    if "reality-opts" in data:
        # Validate the public-key string itself: a Reality public key is a
        # 43-character base64url encoding of 32 bytes. (The old code compared
        # len(reality-opts dict) != 43 — a category error that rejected every
        # genuine Reality node and waved through a 43-entry bogus dict.)
        if not _reality_public_key_ok(data["reality-opts"]):
            return False
    return True


def _reality_public_key_ok(reality_opts: Any) -> bool:
    if not isinstance(reality_opts, Mapping):
        return False
    public_key = reality_opts.get("public-key")
    if not isinstance(public_key, str) or len(public_key) != 43:
        return False
    try:
        decoded = base64.urlsafe_b64decode(public_key + "=")
    except Exception:
        return False
    return len(decoded) == 32


def supports_meta(data: Mapping[str, Any], *, stop: bool = False) -> bool:
    return supports_clash(data, meta=True, stop=stop)


def supports_ray(data: Mapping[str, Any], *, stop: bool = False) -> bool:
    if isfake(data, stop=stop):
        return False
    if data.get("type") == "socks5" and data.get("tls"):
        return False
    return True


def supports_share_uri(data: Mapping[str, Any]) -> bool:
    from nomorewalls.protocols.registry import codec_for_type

    try:
        codec = codec_for_type(str(data.get("type", "")))
    except Exception:
        return False
    return bool(codec.supports_share_uri)


def clash_config(data: Mapping[str, Any]) -> dict[str, Any]:
    """Port of old Node.clash_data minus the '!!str ' prefixes (pure copy)."""
    ret: dict[str, Any] = copy.deepcopy(dict(data))
    if "server" in ret and isinstance(ret["server"], str) and ret["server"].startswith("["):
        ret["server"] = ret["server"][1:-1]
    if "uuid" in ret and isinstance(ret["uuid"], str) and len(ret["uuid"]) != len(DEFAULT_UUID):
        global _UUID_SUBSTITUTIONS
        _UUID_SUBSTITUTIONS += 1
        logger.warning(
            "uuid 长度异常（%d 字符），已替换为默认占位 uuid（累计第 %d 次）",
            len(ret["uuid"]),
            _UUID_SUBSTITUTIONS,
        )
        ret["uuid"] = DEFAULT_UUID
    if "group" in ret:
        del ret["group"]
    if "cipher" in ret and not ret["cipher"]:
        ret["cipher"] = "auto"
    if ret.get("type") == "vless" and "flow" in ret and isinstance(ret["flow"], str):
        if ret["flow"].endswith("-udp443"):
            ret["flow"] = ret["flow"][:-7]
        elif ret["flow"].endswith("!"):
            ret["flow"] = ret["flow"][:-1]
    if "alpn" in ret and isinstance(ret["alpn"], str):
        ret["alpn"] = ret["alpn"].replace(" ", "").split(",")
    return ret


def clash_eligible(data: Mapping[str, Any], *, stop: bool = False) -> bool:
    d = substitute_placeholder_uuid(data)
    return supports_clash(d, meta=False, stop=stop)


def clash_output_for(data: Mapping[str, Any], *, meta: bool = False, stop: bool = False) -> dict[str, Any] | None:
    """Clash/meta output dict for `data`, or None when unsupported."""
    if not supports_clash(data, meta=meta, stop=stop):
        return None
    out = clash_config(data)
    # Old side-effects, applied to this copy only: network h2/grpc or a
    # reality-opts block forces tls on. Trojan returns early in the old
    # supports_clash (both branches) before those side-effects, so trojan
    # nodes never get tls forced here (design §4.2: (True, False)).
    if data.get("type") != "trojan":
        if out.get("network") in ("h2", "grpc"):
            out["tls"] = True
        if "reality-opts" in out:
            out["tls"] = True
    return out


def meta_output_for(data: Mapping[str, Any], *, stop: bool = False) -> dict[str, Any] | None:
    return clash_output_for(data, meta=True, stop=stop)


def substitute_placeholder_uuid(data: Mapping[str, Any]) -> dict[str, Any]:
    """Copy of `data` with the placeholder DEFAULT_UUID replaced by SYNTHETIC_UUID."""
    ret: dict[str, Any] = copy.deepcopy(dict(data))
    uuid_value = ret.get("uuid")
    if isinstance(uuid_value, str) and is_placeholder_uuid(uuid_value):
        ret["uuid"] = SYNTHETIC_UUID
    return ret
