"""YAML loading/dumping and poisoned-string-field cleaning (single implementation)."""

from collections.abc import Mapping
from typing import Any

import yaml

try:
    from yaml import CSafeLoader as _Loader
except ImportError:  # pragma: no cover - PyYAML built without libyaml
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

__all__ = ["clean_string_fields", "dump_yaml", "load_yaml"]

STRING_FIELDS = (
    "sni",
    "servername",
    "obfs",
    "obfs-password",
    "client-fingerprint",
    "fingerprint",
)


def load_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_Loader)


def dump_yaml(data: Any) -> str:
    return yaml.dump(data, Dumper=yaml.SafeDumper, allow_unicode=True)


def clean_string_fields(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy with non-string values dropped for string-only fields.

    Subscription YAML such as ``sni: off`` is parsed by YAML 1.1 as boolean
    ``False``; passing it through would make mihomo reject the whole config.
    This is the one implementation shared by Node normalization and probe
    mihomo-config building.
    """
    cleaned = dict(data)
    for key in STRING_FIELDS:
        if key in cleaned and not isinstance(cleaned[key], str):
            del cleaned[key]
    return cleaned
