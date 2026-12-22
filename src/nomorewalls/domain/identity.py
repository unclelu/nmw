"""Node identity: stable key derived from the codec's identity fields."""

from collections.abc import Mapping
from typing import Any

from nomorewalls.protocols.base import UnsupportedProtocolError
from nomorewalls.protocols.registry import codec_for_type

__all__ = ["freeze_value", "identity_fields", "identity_key"]


def freeze_value(value: Any) -> Any:
    """Recursively freeze a value into a hashable form."""
    if isinstance(value, Mapping):
        return tuple(sorted((key, freeze_value(val)) for key, val in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(freeze_value(item) for item in value)
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


_GENERIC_IDENTITY_FIELDS = (
    "server",
    "port",
    "uuid",
    "password",
    "public-key",
    "private-key",
    "reserved",
)


def identity_fields(data: Mapping[str, Any]) -> tuple[Any, ...]:
    try:
        codec = codec_for_type(str(data.get("type", "")))
    except UnsupportedProtocolError:
        # Types without a codec (hysteria/anytls/wireguard dicts kept for the
        # meta list): fall back to generic identifying fields that are present.
        return tuple(
            data[field] for field in _GENERIC_IDENTITY_FIELDS if field in data
        )
    return codec.identity_fields(data)


def identity_key(data: Mapping[str, Any]) -> tuple[Any, ...]:
    """Hashable identity of a node dict: (type, frozen identity fields...)."""
    return (str(data.get("type", "")),) + tuple(
        freeze_value(value) for value in identity_fields(data)
    )
