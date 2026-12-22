"""Single interface to the packaged countries.yml (250 country codes).

Loaded lazily via importlib.resources; importing this module performs no IO.
"""

from collections.abc import Mapping
from functools import lru_cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any

from nomorewalls.infra.yamlio import load_yaml

__all__ = [
    "countries",
    "display_name",
    "enabled_main_map",
    "flag_for",
    "group_name",
    "name_zh_for",
    "node_label",
    "reverse_code_map",
    "verified_priority",
]


@lru_cache(maxsize=1)
def _load_data() -> Mapping[str, Any]:
    text = files("nomorewalls.domain").joinpath("countries.yml").read_text(encoding="utf-8")
    data = load_yaml(text)
    return MappingProxyType(data)


@lru_cache(maxsize=1)
def _countries() -> Mapping[str, Mapping[str, Any]]:
    raw = _load_data()["countries"]
    return MappingProxyType(
        {code: MappingProxyType(dict(entry)) for code, entry in raw.items()}
    )


def countries() -> Mapping[str, Mapping[str, Any]]:
    return _countries()


def verified_priority() -> tuple[str, ...]:
    return tuple(_load_data()["verified_priority"])


def flag_for(code: str | None) -> str:
    if code is None:
        return "🌐"
    entry = _countries().get(code)
    if entry is not None:
        return str(entry["flag"])
    if len(code) == 2 and all("A" <= char <= "Z" for char in code):
        return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)
    return "🌐"


def name_zh_for(code: str | None) -> str | None:
    if code is None:
        return None
    entry = _countries().get(code)
    if entry is not None:
        return str(entry["name_zh"])
    return code


def display_name(code: str | None) -> str:
    """Probe display name: Chinese name if known, else the code; None -> 未知."""
    if code is None:
        return "未知"
    name = name_zh_for(code)
    return name if name is not None else "未知"


def node_label(code: str | None) -> str:
    """Probe node-name prefix: flag + Chinese display name (TW stays 🇹🇼 台湾)."""
    return f"{flag_for(code)} {display_name(code)}"


def group_name(code: str) -> str:
    entry = _countries().get(code)
    if entry is not None:
        return str(entry["display"])
    return f"{flag_for(code)} {code}"


def enabled_main_map() -> dict[str, str]:
    return {
        code: str(entry["display"])
        for code, entry in _countries().items()
        if entry["enabled_in_main"]
    }


@lru_cache(maxsize=1)
def _reverse_code_map() -> Mapping[str, str]:
    mapping: dict[str, str] = {}
    for code, entry in _countries().items():
        mapping[str(entry["display"])] = code
    # Historical verified group name for Taiwan ('🇹🇼 台湾') must still resolve.
    for code in verified_priority():
        entry = _countries()[code]
        key = f"{entry['flag']} {entry['name_zh']}"
        mapping.setdefault(key, code)
    return MappingProxyType(mapping)


def reverse_code_map() -> Mapping[str, str]:
    return _reverse_code_map()


def __getattr__(name: str) -> Any:
    if name == "COUNTRIES":
        return _countries()
    if name == "VERIFIED_PRIORITY":
        return verified_priority()
    raise AttributeError(name)
