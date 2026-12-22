"""Attribution decision: probe result + server country -> Attribution (pure)."""

from dataclasses import dataclass
from typing import Literal

__all__ = [
    "Attribution",
    "AttributionResolver",
    "ProbeResult",
    "normalize_country",
]

AttributionSource = Literal["exit", "server", "unknown"]


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    exit_ip: str | None
    exit_country: str | None
    reason: str


@dataclass(frozen=True)
class Attribution:
    country_code: str | None
    source: AttributionSource


_COUNTRY_ALIASES = {"UK": "GB"}


def normalize_country(code: str | None) -> str | None:
    """Normalize a country code: None -> None; strip+upper; alias map; non-2-letter -> None."""
    if code is None:
        return None
    normalized = code.strip().upper()
    if normalized in _COUNTRY_ALIASES:
        return _COUNTRY_ALIASES[normalized]
    if len(normalized) != 2 or not all("A" <= char <= "Z" for char in normalized):
        return None
    return normalized


class AttributionResolver:
    """Exit country wins, then server country, finally unknown (design 5.2 table)."""

    @staticmethod
    def decide(probe: ProbeResult, server_country: str | None) -> Attribution:
        if probe.ok:
            return Attribution(probe.exit_country, "exit")
        if server_country is not None:
            return Attribution(server_country, "server")
        return Attribution(None, "unknown")
