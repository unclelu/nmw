"""Explicit codec registry: type/scheme -> codec. No getattr dispatch."""

from collections.abc import Mapping
from typing import Any

from nomorewalls.protocols.base import (
    ProtocolCodec,
    ProtocolParseError,
    UnsupportedProtocolError,
)
from nomorewalls.protocols.hysteria2 import Hysteria2Codec
from nomorewalls.protocols.legacy import LegacyCodec
from nomorewalls.protocols.ss import SsCodec
from nomorewalls.protocols.ssr import SsrCodec
from nomorewalls.protocols.trojan import TrojanCodec
from nomorewalls.protocols.tuic import TuicCodec
from nomorewalls.protocols.vless import VlessCodec
from nomorewalls.protocols.vmess import VmessCodec

__all__ = [
    "CODECS",
    "REGISTRY",
    "codec_for_scheme",
    "codec_for_type",
    "normalize_data",
    "parse_uri",
    "to_share_uri",
]

_CODECS: tuple[ProtocolCodec, ...] = (
    VmessCodec(),
    SsCodec(),
    SsrCodec(),
    TrojanCodec(),
    VlessCodec(),
    Hysteria2Codec(),
    TuicCodec(),
    LegacyCodec(),
)

CODECS: dict[str, ProtocolCodec] = {codec.type_name: codec for codec in _CODECS}
REGISTRY = CODECS

_BY_TYPE: dict[str, ProtocolCodec] = {}
_BY_SCHEME: dict[str, ProtocolCodec] = {}
for _codec in _CODECS:
    _BY_TYPE[_codec.type_name] = _codec
    for _scheme in _codec.schemes:
        _BY_SCHEME[_scheme] = _codec
# data types produced by the legacy codec
_BY_TYPE["http"] = _CODECS[-1]
_BY_TYPE["https"] = _CODECS[-1]
_BY_TYPE["socks5"] = _CODECS[-1]
_BY_TYPE["socks"] = _CODECS[-1]


def codec_for_type(type_name: str) -> ProtocolCodec:
    codec = _BY_TYPE.get(type_name)
    if codec is None:
        raise UnsupportedProtocolError(type_name)
    return codec


def codec_for_scheme(scheme: str) -> ProtocolCodec:
    codec = _BY_SCHEME.get(scheme)
    if codec is None:
        raise UnsupportedProtocolError(scheme)
    return codec


def _fixed_scheme(uri: str) -> str:
    if "://" not in uri:
        raise ProtocolParseError(f"missing scheme separator: {uri!r}", uri=uri)
    scheme = uri.split("://", 1)[0]
    if not scheme.isascii():
        scheme = "".join(char for char in scheme if char.isascii())
        uri = scheme + "://" + uri.split("://", 1)[1]
    if scheme == "hy2":
        scheme = "hysteria2"
    return scheme


def parse_uri(uri: str) -> dict[str, Any]:
    scheme = _fixed_scheme(uri)
    codec = _BY_SCHEME.get(scheme)
    if codec is None:
        raise UnsupportedProtocolError(uri)
    data = codec.parse_uri(uri)
    server = data.get("server")
    if isinstance(server, str) and ":" in server and not server.startswith("["):
        data["server"] = f"[{server}]"
    return data


def normalize_data(data: Mapping[str, Any]) -> dict[str, Any]:
    codec = _BY_TYPE.get(str(data.get("type", "")))
    if codec is None:
        from nomorewalls.protocols.base import normalize_common

        return normalize_common(data)
    return codec.normalize(data)


def to_share_uri(data: Mapping[str, Any]) -> str:
    return codec_for_type(str(data.get("type", ""))).to_share_uri(data)
