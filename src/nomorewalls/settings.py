"""Settings dataclass, load_settings(), convert_source_url, apply_special_period.

Importing this module reads no files and has no side effects.
"""

import dataclasses
import logging
from collections.abc import Mapping
from datetime import date
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from nomorewalls.domain.constants import BANNED_WORDS as _DEFAULT_BANNED_WORDS
from nomorewalls.domain.constants import DIRECT_POLICY
from nomorewalls.infra.yamlio import load_yaml

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_BANNED_WORDS",
    "DEFAULT_MAIN_AI_EXCLUDE_CTGS",
    "DEFAULT_NAME_MAP",
    "NetworkMode",
    "Settings",
    "apply_special_period",
    "convert_source_url",
    "load_settings",
]

DEFAULT_BANNED_WORDS: tuple[str, ...] = tuple(_DEFAULT_BANNED_WORDS)

DEFAULT_NAME_MAP: dict[str, str] = {
    "⛔ 广告拦截": "adblock",
    "🚀 选择代理": "proxy",
    "🌐 突破锁区": "region",
    "🚨 病毒网站": "malware",
    DIRECT_POLICY: "direct",
}

_DEFAULT_FETCH_CONFIG: dict[str, Any] = {
    "stop": False,
    "name_show_type": False,
    "name_no_flags": False,
    "name_show_src": False,
    "abfurls": [],
    "abfwhite": [],
    "name_map": dict(DEFAULT_NAME_MAP),
    "categories": {},
}

_PROBE_AI_EXCLUDED = (
    "AF",
    "AO",
    "BY",
    "CD",
    "CN",
    "CU",
    "EH",
    "ER",
    "ET",
    "GQ",
    "HK",
    "HT",
    "IQ",
    "IR",
    "KH",
    "KP",
    "LA",
    "LY",
    "MM",
    "MO",
    "NG",
    "NI",
    "PK",
    "RU",
    "SO",
    "SY",
    "TM",
    "UZ",
    "VE",
)

# 主管线 AI 组排除的国家码单点定义：classify.grouping 的缺省值引用这里，
# 禁止第二处再写字面量元组。
DEFAULT_MAIN_AI_EXCLUDE_CTGS = ("CN", "HK", "RU")


class NetworkMode(str, Enum):
    REMOTE = "remote"
    LOCAL_BARE = "local_bare"
    LOCAL_NO_PROXY = "local_no_proxy"
    LOCAL_PROXY = "local_proxy"


def convert_source_url(url: str, mode: NetworkMode) -> str:
    """Port of the old ``raw2fastly``: only LOCAL_BARE prefixes ghproxy."""
    if mode is not NetworkMode.LOCAL_BARE:
        return url
    if url.startswith("https://raw.githubusercontent.com/") or url.startswith("https://gist.githubusercontent.com/"):
        return "https://ghproxy.net/" + url
    return url


@dataclasses.dataclass(frozen=True)
class Settings:
    input_dir: Path = dataclasses.field(default_factory=Path.cwd)
    output_dir: Path | None = None

    stop: bool = False
    name_show_type: bool = False
    name_no_flags: bool = False
    name_show_src: bool = False
    abfurls: tuple[str, ...] = ()
    abfwhite: tuple[str, ...] = ()
    name_map: Mapping[str, str] = dataclasses.field(default_factory=lambda: MappingProxyType(dict(DEFAULT_NAME_MAP)))
    categories: Mapping[str, Any] = dataclasses.field(default_factory=lambda: MappingProxyType({}))
    banned_words: tuple[str, ...] = DEFAULT_BANNED_WORDS

    network_mode: NetworkMode = NetworkMode.REMOTE
    http_proxy: str | None = None
    connect_timeout: float = 6.0
    read_timeout: float = 5.0
    fetch_budget_seconds: float = 30.0
    fetch_workers: int = 16
    quarantine_cooldown_rounds: int = 8
    include_quarantined: bool = False
    include_sources: tuple[str, ...] = ()
    fetch_sources: bool = True
    fetch_adblock: bool = True

    mihomo_bin: str = "tools/bin/mihomo.exe"
    mihomo_version: str = "v1.19.34-windows-amd64"
    geoip_db: str = "tools/geoip/GeoLite2-Country.mmdb"
    probe_workers: int = 20
    probe_timeout: float = 8.0
    probe_attempts: int = 1
    trace_url: str = "https://www.cloudflare.com/cdn-cgi/trace"
    probe_base_port: int = 18000
    min_country_group_size: int = 3
    probe_ai_excluded_countries: tuple[str, ...] = _PROBE_AI_EXCLUDED
    main_ai_exclude_ctgs: tuple[str, ...] = DEFAULT_MAIN_AI_EXCLUDE_CTGS

    def __post_init__(self) -> None:
        object.__setattr__(self, "input_dir", Path(self.input_dir))
        output_dir = self.output_dir if self.output_dir is not None else self.input_dir
        object.__setattr__(self, "output_dir", Path(output_dir))
        for field_name in (
            "abfurls",
            "abfwhite",
            "banned_words",
            "include_sources",
            "probe_ai_excluded_countries",
            "main_ai_exclude_ctgs",
        ):
            value = getattr(self, field_name)
            # A bare string would otherwise explode into a tuple of
            # characters (one "url" per letter). Reject it loudly.
            if isinstance(value, (str, bytes)):
                raise ValueError(f"Settings.{field_name} must be a sequence of strings, not a bare string: {value!r}")
            object.__setattr__(self, field_name, tuple(getattr(self, field_name)))
        object.__setattr__(self, "name_map", MappingProxyType(dict(self.name_map)))
        object.__setattr__(self, "categories", MappingProxyType(dict(self.categories)))
        object.__setattr__(self, "connect_timeout", float(self.connect_timeout))
        object.__setattr__(self, "read_timeout", float(self.read_timeout))
        object.__setattr__(self, "fetch_budget_seconds", float(self.fetch_budget_seconds))
        object.__setattr__(self, "probe_timeout", float(self.probe_timeout))
        for field_name, (low, high) in _INT_RANGES.items():
            int_value = getattr(self, field_name)
            if isinstance(int_value, bool) or not isinstance(int_value, int):
                raise ValueError(f"Settings.{field_name} must be an int, got {type(int_value).__name__}")
            if not low <= int_value <= high:
                raise ValueError(f"Settings.{field_name} must be in {low}..{high}, got {int_value}")
        for field_name in _POSITIVE_FLOAT_FIELDS:
            float_value = float(getattr(self, field_name))
            if not float_value > 0:
                raise ValueError(f"Settings.{field_name} must be > 0, got {float_value}")


def _resolve(path: Path | None, default_name: str, input_dir: Path) -> Path:
    if path is None:
        return input_dir / default_name
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = input_dir / candidate
    return candidate


def _read_config_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    loaded = load_yaml(text)
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: top-level YAML must be a mapping, got {type(loaded).__name__}")
    return loaded


_BOOL_KEYS = ("stop", "name_show_type", "name_no_flags", "name_show_src")
_LIST_KEYS = (
    "abfurls",
    "abfwhite",
    "banned_words",
    "include_sources",
    "probe_ai_excluded_countries",
    "main_ai_exclude_ctgs",
)
_SETTING_FIELDS = {field.name for field in dataclasses.fields(Settings)}

# Numeric gates: workers/attempts must be >= 1, ports must be real ports,
# timeouts/budgets must be positive. YAML and CLI overrides go through the
# same checks so a typo fails at load time instead of mid-run.
_INT_RANGES: dict[str, tuple[int, int]] = {
    "fetch_workers": (1, 1024),
    "probe_workers": (1, 1024),
    "probe_attempts": (1, 100),
    "probe_base_port": (1, 65535),
    "quarantine_cooldown_rounds": (0, 100000),
    "min_country_group_size": (0, 100000),
}
_POSITIVE_FLOAT_FIELDS = (
    "connect_timeout",
    "read_timeout",
    "fetch_budget_seconds",
    "probe_timeout",
)


def _validate_value(key: str, value: Any, source: str) -> None:
    """Reject wrong-typed / out-of-range values for known Settings fields."""
    if key in _INT_RANGES:
        low, high = _INT_RANGES[key]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{source}: key {key!r} must be an int, got {type(value).__name__}")
        if not low <= value <= high:
            raise ValueError(f"{source}: key {key!r} must be in {low}..{high}, got {value}")
    elif key in _POSITIVE_FLOAT_FIELDS:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{source}: key {key!r} must be a number, got {type(value).__name__}")
        if not float(value) > 0:
            raise ValueError(f"{source}: key {key!r} must be > 0, got {value}")


def _validate_and_merge(merged: dict[str, Any], overrides: Mapping[str, Any], source_path: Path) -> None:
    for key, value in overrides.items():
        # Unknown keys are hard errors: silently dropping a misspelled key
        # (or a retired one such as categories_disp, whose display names now
        # live in the packaged countries.yml) hides config mistakes.
        if key not in _SETTING_FIELDS:
            raise ValueError(f"{source_path}: unknown key {key!r} (not a Settings field); fix or remove this line")
        if key in _BOOL_KEYS and not isinstance(value, bool):
            raise ValueError(f"{source_path}: key {key!r} must be a bool, got {type(value).__name__}")
        if key in _LIST_KEYS and not isinstance(value, (list, tuple)):
            raise ValueError(f"{source_path}: key {key!r} must be a list, got {type(value).__name__}")
        if key == "categories" and not isinstance(value, Mapping):
            raise ValueError(f"{source_path}: key 'categories' must be a mapping, got {type(value).__name__}")
        if key == "name_map" and not isinstance(value, Mapping):
            raise ValueError(f"{source_path}: key 'name_map' must be a mapping, got {type(value).__name__}")
        _validate_value(key, value, str(source_path))
        merged[key] = value


def _mode_from_proxy_file(proxy_path: Path) -> tuple[NetworkMode, str | None]:
    try:
        content = proxy_path.read_text(encoding="utf-8").strip()
    except OSError:
        return NetworkMode.REMOTE, None
    if not content:
        return NetworkMode.LOCAL_BARE, None
    if content == "NONE":
        return NetworkMode.LOCAL_NO_PROXY, None
    return NetworkMode.LOCAL_PROXY, content


def load_settings(
    config_path: Path | None = None,
    local_path: Path | None = None,
    proxy_file: Path | None = None,
    *,
    input_dir: Path | None = None,
    output_dir: Path | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
) -> Settings:
    base_dir = Path(input_dir) if input_dir is not None else Path.cwd()
    resolved_config = _resolve(config_path, "fetch_config.yml", base_dir)
    resolved_local = _resolve(local_path, "local_fetch_config.yml", base_dir)
    resolved_proxy = _resolve(proxy_file, "local_proxy.conf", base_dir)

    merged: dict[str, Any] = dict(_DEFAULT_FETCH_CONFIG)
    _validate_and_merge(merged, _read_config_file(resolved_config), resolved_config)
    _validate_and_merge(merged, _read_config_file(resolved_local), resolved_local)

    network_mode, http_proxy = _mode_from_proxy_file(resolved_proxy)

    kwargs: dict[str, Any] = {}
    for key, value in merged.items():
        if key in _SETTING_FIELDS:
            kwargs[key] = value
    kwargs["network_mode"] = network_mode
    kwargs["http_proxy"] = http_proxy
    kwargs["input_dir"] = base_dir
    if output_dir is not None:
        kwargs["output_dir"] = Path(output_dir)

    if cli_overrides:
        for key, value in cli_overrides.items():
            if value is None:
                continue
            if key not in _SETTING_FIELDS:
                raise ValueError(f"cli_overrides: unknown Settings field {key!r}")
            _validate_value(key, value, "cli_overrides")
            kwargs[key] = value

    return Settings(**kwargs)


def apply_special_period(settings: Settings, today: date) -> Settings:
    if settings.stop or ((today.month, today.day) in ((6, 4), (7, 1)) and settings.network_mode is NetworkMode.REMOTE):
        return dataclasses.replace(
            settings,
            stop=True,
            name_show_type=False,
            name_no_flags=False,
            name_show_src=False,
            banned_words=(),
            fetch_sources=False,
        )
    return settings
