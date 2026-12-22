"""HttpClient: the only outbound HTTP exit of the project."""

import logging
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

import requests
from requests_file import FileAdapter

logger = logging.getLogger(__name__)

__all__ = [
    "USER_AGENT",
    "HttpClient",
    "HttpConnectError",
    "HttpError",
    "HttpRequestError",
    "HttpResponse",
    "HttpStatusError",
    "HttpTimeoutError",
    "decode_subscription_bytes",
    "normalize_local_url",
]

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) Clash-verge/v2.4.2 AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0"
)


class HttpError(Exception):
    """Base class for every error raised by HttpClient."""


class HttpTimeoutError(HttpError):
    pass


class HttpConnectError(HttpError):
    pass


class HttpStatusError(HttpError):
    def __init__(
        self,
        message: str = "",
        *,
        status_code: int | None = None,
        url: str = "",
    ) -> None:
        super().__init__(message or f"HTTP {status_code} for {url}")
        self.status_code = status_code
        self.url = url


class HttpRequestError(HttpError):
    pass


def normalize_local_url(url: str, input_dir: str | Path) -> str:
    if not url.startswith("file://"):
        return url
    if "/./" not in url:
        return url
    basedir = str(Path(input_dir).resolve()).replace(os.sep, "/")
    return url.replace("/./", "/" + basedir.lstrip("/") + "/")


def decode_subscription_bytes(content: bytes) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("utf-8", "ignore")


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    content: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    elapsed_ms: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def raise_for_status(self) -> None:
        if not 200 <= self.status_code < 300:
            raise HttpStatusError(status_code=self.status_code, url="")


def _validate_timeout(timeout: object) -> float | tuple[float, float]:
    if isinstance(timeout, bool):
        raise ValueError("timeout must not be a bool")
    if isinstance(timeout, (int, float)):
        if timeout <= 0:
            raise ValueError(f"timeout must be > 0, got {timeout!r}")
        return float(timeout)
    if isinstance(timeout, tuple):
        if len(timeout) != 2:
            raise ValueError(f"timeout tuple must have length 2, got {timeout!r}")
        values: list[float] = []
        for item in timeout:
            if isinstance(item, bool) or not isinstance(item, (int, float)):
                raise ValueError(f"timeout tuple items must be numbers, got {item!r}")
            if item <= 0:
                raise ValueError(f"timeout tuple items must be > 0, got {item!r}")
            values.append(float(item))
        return (values[0], values[1])
    raise ValueError(f"unsupported timeout value {timeout!r}")


class HttpClient:
    """Wraps a requests.Session: trust_env off, explicit proxy only, file:// support."""

    def __init__(self, settings: Any = None, *, session: Any = None) -> None:
        self._input_dir = Path.cwd()
        proxy: str | None = None
        if isinstance(settings, str):
            proxy = settings
        elif settings is not None:
            input_dir = getattr(settings, "input_dir", None)
            if input_dir is not None:
                self._input_dir = Path(input_dir)
            raw_proxy = getattr(settings, "http_proxy", None)
            if isinstance(raw_proxy, str) and raw_proxy and raw_proxy != "NONE":
                proxy = raw_proxy
        self.session = session if session is not None else requests.Session()
        self.session.trust_env = False
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.session.headers["User-Agent"] = USER_AGENT
        try:
            self.session.mount("file://", FileAdapter())
        except Exception:  # pragma: no cover - requests-file always installed in practice
            logger.warning("requests_file.FileAdapter unavailable; file:// not mounted", exc_info=True)

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get(
        self,
        url: str,
        *,
        timeout: float | tuple[float, float] = (6.0, 5.0),
        proxies: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        validated_timeout = _validate_timeout(timeout)
        normalized = normalize_local_url(url, self._input_dir)
        started = time.monotonic()
        try:
            response = self.session.get(
                normalized,
                timeout=validated_timeout,
                proxies=dict(proxies) if proxies is not None else None,
                headers=dict(headers) if headers is not None else None,
                stream=False,
            )
        except requests.exceptions.Timeout as exc:
            raise HttpTimeoutError(str(exc)) from exc
        except requests.exceptions.ConnectionError as exc:
            raise HttpConnectError(str(exc)) from exc
        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise HttpStatusError(str(exc), status_code=status, url=normalized) from exc
        except requests.exceptions.RequestException as exc:
            raise HttpRequestError(str(exc)) from exc
        elapsed_ms = int(round((time.monotonic() - started) * 1000))
        return HttpResponse(
            status_code=response.status_code,
            content=response.content,
            headers=dict(response.headers),
            elapsed_ms=elapsed_ms,
        )
