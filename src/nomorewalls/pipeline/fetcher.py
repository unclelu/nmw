"""Concurrent source fetching with a hard budget (design 4.4).

Every source produces an explicit :data:`FetchOutcome`: either
:class:`FetchOk` or :class:`FetchFailure`.  Workers touch only local state;
results are harvested strictly in input order.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import wait as futures_wait
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Literal

from nomorewalls.infra.net import (
    HttpError,
    HttpStatusError,
    HttpTimeoutError,
    decode_subscription_bytes,
    normalize_local_url,
)
from nomorewalls.pipeline.sources import HttpGetter, SourceSpec
from nomorewalls.settings import Settings

logger = logging.getLogger(__name__)

FetchReason = Literal["timeout", "http_error", "network_error"]


@dataclass(frozen=True)
class FetchOk:
    spec: SourceSpec
    text: str
    http_status: int
    elapsed_ms: int
    byte_size: int

    @property
    def fetch_ok(self) -> bool:
        """Initial fetch_ok value (200 with non-blank body), per design 4.4."""
        return bool(self.text.strip())


@dataclass(frozen=True)
class FetchFailure:
    spec: SourceSpec
    reason: FetchReason
    http_status: int | None
    detail: str
    elapsed_ms: int

    @property
    def fetch_ok(self) -> bool:
        return False


FetchOutcome = FetchOk | FetchFailure


_MAX_ATTEMPTS = 3
_BACKOFF_BASE_SECONDS = 0.5


def _retry_sleep(seconds: float) -> None:
    """Sleep between attempts (module-level so tests can stub it)."""
    time.sleep(seconds)


def _elapsed_ms(started: float) -> int:
    return int(round((time.monotonic() - started) * 1000))


def _clock_date(clock: Callable[[], datetime]) -> date:
    now: datetime | date = clock()
    if isinstance(now, datetime):
        return now.date()
    return now


def _generate_url(spec: SourceSpec, cursor: date) -> tuple[str, date]:
    """Apply leading ``+tag`` rules to ``spec.request_url``.

    Tags are consumed in order until the first non-``+`` token; ``+date``
    formats the URL with ``cursor`` and then decrements it by one day, so
    retries walk D, D-1, D-2 (the cursor persists across attempts).
    """
    url = spec.request_url
    for tag in spec.tags:
        if not tag.startswith("+"):
            break
        if tag == "+date":
            url = cursor.strftime(url)
            cursor = cursor - timedelta(days=1)
    return url, cursor


def fetch_one(
    spec: SourceSpec,
    http_client: HttpGetter,
    settings: Settings,
    *,
    clock: Callable[[], datetime],
) -> FetchOutcome:
    """Fetch one source with up to 3 attempts, symmetric across failures.

    Non-200 responses and transport errors share the same budget: the
    ``+date`` cursor walks D, D-1, D-2 across attempts and a short
    backoff (0.5s, then 1.0s) separates them.  When attempts run out the
    last failure wins: timeout maps to ``reason="timeout"``,
    :class:`HttpStatusError` (or a non-200 response) to ``"http_error"``
    with its status code, and any other :class:`HttpError` (or unexpected
    exception, for robustness) to ``"network_error"``.
    """
    started = time.monotonic()
    cursor = _clock_date(clock)
    last_reason: FetchReason = "network_error"
    last_status: int | None = None
    last_detail = ""
    for attempt in range(_MAX_ATTEMPTS):
        if attempt > 0:
            _retry_sleep(_BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)))
        url, cursor = _generate_url(spec, cursor)
        request_url = normalize_local_url(url, settings.input_dir)
        try:
            response = http_client.get(
                request_url,
                timeout=(settings.connect_timeout, settings.read_timeout),
            )
        except HttpTimeoutError as exc:
            last_reason, last_status, last_detail = "timeout", None, str(exc)
            continue
        except HttpStatusError as exc:
            last_reason, last_status, last_detail = (
                "http_error",
                exc.status_code,
                str(exc),
            )
            continue
        except HttpError as exc:
            last_reason, last_status, last_detail = "network_error", None, str(exc)
            continue
        except Exception as exc:  # defensive: every source gets an outcome
            logger.warning("抓取源时出现未预期异常: %s (%r)", spec.spec_key, exc)
            last_reason, last_status, last_detail = "network_error", None, repr(exc)
            continue
        if response.status_code == 200:
            text = decode_subscription_bytes(response.content)
            return FetchOk(
                spec,
                text,
                response.status_code,
                _elapsed_ms(started),
                len(text.encode("utf-8")),
            )
        last_reason, last_status, last_detail = (
            "http_error",
            response.status_code,
            f"HTTP {response.status_code}",
        )
    return FetchFailure(spec, last_reason, last_status, last_detail, _elapsed_ms(started))


def fetch_all(
    specs: Sequence[SourceSpec],
    http_client: HttpGetter,
    settings: Settings,
    *,
    clock: Callable[[], datetime],
) -> list[FetchOutcome]:
    """Fetch all specs concurrently, harvested in input order.

    A hard deadline of ``settings.fetch_budget_seconds`` bounds the wait;
    the executor is then shut down without waiting for blocked workers.
    Futures not done by the deadline become ``timeout`` failures.
    """
    spec_list = list(specs)
    if not spec_list:
        return []
    started = time.monotonic()
    executor = ThreadPoolExecutor(max_workers=max(1, settings.fetch_workers))
    futures = []
    done: set[Future[FetchOutcome]] = set()
    try:
        futures = [executor.submit(fetch_one, spec, http_client, settings, clock=clock) for spec in spec_list]
        remaining = max(0.0, settings.fetch_budget_seconds - (time.monotonic() - started))
        done, _pending = futures_wait(futures, timeout=remaining)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    outcomes: list[FetchOutcome] = []
    for spec, future in zip(spec_list, futures, strict=True):
        if future in done:
            try:
                outcomes.append(future.result())
                continue
            except Exception as exc:  # worker raised despite fetch_one guards
                logger.warning("抓取 worker 异常: %s (%r)", spec.spec_key, exc)
                outcomes.append(FetchFailure(spec, "network_error", None, repr(exc), _elapsed_ms(started)))
                continue
        future.cancel()
        outcomes.append(FetchFailure(spec, "timeout", None, "超过本轮抓取总预算", _elapsed_ms(started)))
    return outcomes
