"""Pure capability predicates: isfake / supports_clash / supports_meta / supports_ray.

Ported from old Node.isfake and Node.supports_clash/supports_meta/supports_ray
(fetch.py:649-919). The old code mutated ``data['tls']`` as a side effect;
here every function is pure and ``clash_output_for`` applies the same
set-tls rule to its own copy. The ``len(reality-opts) != 43`` check at
fetch.py:902 is preserved verbatim (bug semantics included).
"""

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
]


def _is_stopped(settings: Any) -> bool:
    return bool(getattr(settings, "stop", False)) if settings is not None else False


def isfake(data: Mapping[str, Any], settings: Any = None) -> bool:
    """Port of old Node.isfake (pure: no SNI mutation; normalize() cleans SNI)."""
    if _is_stopped(settings):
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
        if data.get("type") in ("vmess", "vless") and is_placeholder_uuid(
            str(data.get("uuid", ""))
        ):
            return True
    except Exception:
        logger.warning("无法验证的节点！", exc_info=True)
        return False
    return False


is_fake = isfake


def _evaluate(data: Mapping[str, Any], settings: Any = None) -> tuple[bool, bool, bool]:
    """(clash_ok, meta_ok, ray_ok) following the old supports_* order."""
    return (
        supports_clash(data, settings=settings),
        supports_meta(data, settings=settings),
        supports_ray(data, settings=settings),
    )


def evaluate_capabilities(
    data: Mapping[str, Any], settings: Any = None
) -> tuple[bool, bool, bool]:
    return _evaluate(data, settings)


def supports_clash(data: Mapping[str, Any], meta: bool = False, settings: Any = None) -> bool:
    """Port of old Node.supports_clash (pure; tls side-effects dropped)."""
    if isfake(data, settings):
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
    if (
        supported_cipher
        and "cipher" in data
        and data["cipher"]
        and data["cipher"] not in supported_cipher
    ):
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
        reality_opts = data["reality-opts"]
        if reality_opts:
            # fetch.py:902 verbatim: len() of the dict, != 43. Bug preserved.
            if "public-key" in reality_opts and len(reality_opts) != 43:  # type: ignore[arg-type]
                return False
        else:
            return False
    return True


def supports_meta(data: Mapping[str, Any], settings: Any = None) -> bool:
    return supports_clash(data, meta=True, settings=settings)


def supports_ray(data: Mapping[str, Any], settings: Any = None) -> bool:
    if isfake(data, settings):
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


def clash_eligible(data: Mapping[str, Any], meta: bool = False, settings: Any = None) -> bool:
    return supports_clash(data, meta=meta, settings=settings)


def clash_output_for(
    data: Mapping[str, Any], meta: bool = False, settings: Any = None
) -> dict[str, Any] | None:
    """Clash/meta output dict for `data`, or None when unsupported."""
    if not supports_clash(data, meta=meta, settings=settings):
        return None
    out = clash_config(data)
    # Old side-effects, applied to this copy only: network h2/grpc or a
    # reality-opts block forces tls on.
    if out.get("network") in ("h2", "grpc"):
        out["tls"] = True
    if "reality-opts" in out:
        out["tls"] = True
    return out


def meta_output_for(data: Mapping[str, Any], settings: Any = None) -> dict[str, Any] | None:
    return clash_output_for(data, meta=True, settings=settings)


def substitute_placeholder_uuid(data: Mapping[str, Any]) -> dict[str, Any]:
    """Copy of `data` with the placeholder DEFAULT_UUID replaced by SYNTHETIC_UUID."""
    ret: dict[str, Any] = copy.deepcopy(dict(data))
    uuid_value = ret.get("uuid")
    if isinstance(uuid_value, str) and is_placeholder_uuid(uuid_value):
        ret["uuid"] = SYNTHETIC_UUID
    return ret
