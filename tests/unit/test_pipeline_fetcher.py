"""Pipeline fetcher behavior: fetch_one retries and fetch_all budget/order."""

import threading
import time
from datetime import datetime
from typing import Any

import pytest

from nomorewalls.infra.net import (
    HttpConnectError,
    HttpResponse,
    HttpStatusError,
    HttpTimeoutError,
    normalize_local_url,
)
from nomorewalls.pipeline import fetcher as fetcher_module
from nomorewalls.pipeline.fetcher import FetchFailure, FetchOk, fetch_all, fetch_one
from nomorewalls.pipeline.sources import parse_source_lines
from nomorewalls.settings import NetworkMode, Settings


def _response(status: int, content: bytes = b"ok") -> HttpResponse:
    return HttpResponse(status_code=status, content=content, headers={}, elapsed_ms=1)


def _text_response(status: int, text: str) -> HttpResponse:
    # HttpResponse.text decodes content loosely; feed matching bytes.
    return HttpResponse(
        status_code=status,
        content=text.encode("utf-8"),
        headers={},
        elapsed_ms=1,
    )


class FakeHttp:
    """Records calls; serves queued responses/exceptions per URL."""

    def __init__(self, routes: dict[str, object] | None = None, delay: float = 0.0):
        self.routes = routes or {}
        self.delay = delay
        self.calls: list[tuple[str, object]] = []
        self._lock = threading.Lock()

    def get(
        self,
        url: str,
        *,
        timeout: tuple[float, float] = (6.0, 5.0),
        proxies: Any = None,
        headers: Any = None,
    ) -> HttpResponse:
        with self._lock:
            self.calls.append((url, timeout))
            planned = self.routes.get(url)
            if isinstance(planned, list):
                item = planned.pop(0) if planned else _response(404)
            elif planned is None:
                item = _response(200)
            else:
                item = planned
        if self.delay:
            time.sleep(self.delay)
        if isinstance(item, BaseException):
            raise item
        assert isinstance(item, HttpResponse)
        return item

    @property
    def urls(self) -> list[str]:
        return [url for url, _ in self.calls]


FIXED_NOW = datetime(2026, 12, 22, 12, 0, 0)


def fixed_clock() -> datetime:
    return FIXED_NOW


@pytest.fixture(autouse=True)
def retry_delays(monkeypatch):
    """Stub the inter-attempt backoff sleep and record requested delays."""
    delays: list[float] = []
    monkeypatch.setattr(fetcher_module, "_retry_sleep", delays.append)
    return delays


# -- fetch_one ----------------------------------------------------------------


def _single_spec(line: str, mode: NetworkMode = NetworkMode.REMOTE):
    return parse_source_lines(line + "\n", mode).sources[0]


def test_fetch_one_ok_decodes_and_sizes():
    spec = _single_spec("https://a.example/sub")
    http = FakeHttp({"https://a.example/sub": _response(200, b"hello \xff world")})
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert outcome.text == "hello  world"
    assert outcome.byte_size == len(b"hello  world")
    assert outcome.http_status == 200
    assert outcome.fetch_ok is True
    assert isinstance(outcome.elapsed_ms, int)


def test_fetch_one_blank_body_is_ok_but_fetch_ok_false():
    spec = _single_spec("https://a.example/sub")
    http = FakeHttp({"https://a.example/sub": _response(200, b"  \n")})
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert outcome.fetch_ok is False


def test_fetch_one_normalizes_local_url_before_get(tmp_path):
    spec = _single_spec("file:///./sub.txt")
    http = FakeHttp()
    outcome = fetch_one(spec, http, Settings(input_dir=tmp_path), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert http.urls == [normalize_local_url("file:///./sub.txt", tmp_path)]
    assert http.urls[0].endswith("/sub.txt")


def test_fetch_one_plus_date_retries_walk_back_days():
    spec = _single_spec("+date https://a.example/%Y%m%d.txt")
    http = FakeHttp(
        {
            "https://a.example/20261222.txt": _response(500),
            "https://a.example/20261221.txt": _response(500),
            "https://a.example/20261220.txt": _response(500),
        }
    )
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert http.urls == [
        "https://a.example/20261222.txt",
        "https://a.example/20261221.txt",
        "https://a.example/20261220.txt",
    ]
    assert isinstance(outcome, FetchFailure)
    assert outcome.reason == "http_error"
    assert outcome.http_status == 500
    assert outcome.fetch_ok is False


def test_fetch_one_plus_date_second_attempt_succeeds():
    spec = _single_spec("+date https://a.example/%Y%m%d.txt")
    http = FakeHttp(
        {
            "https://a.example/20261222.txt": _response(404),
            "https://a.example/20261221.txt": _response(200, b"data"),
        }
    )
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert outcome.text == "data"
    assert len(http.calls) == 2


def test_fetch_one_plain_non200_retries_three_total():
    spec = _single_spec("https://a.example/sub")
    http = FakeHttp({"https://a.example/sub": [_response(500)] * 3})
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert len(http.calls) == 3
    assert isinstance(outcome, FetchFailure)
    assert outcome.reason == "http_error"
    assert outcome.http_status == 500


def test_fetch_one_timeout_retries_then_succeeds(retry_delays):
    spec = _single_spec("https://a.example/sub")
    http = FakeHttp(
        {
            "https://a.example/sub": [
                HttpTimeoutError("t1"),
                HttpTimeoutError("t2"),
                _response(200, b"data"),
            ]
        }
    )
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert outcome.text == "data"
    assert len(http.calls) == 3
    assert retry_delays == [0.5, 1.0]


def test_fetch_one_persistent_http_errors_retry_three_times(retry_delays):
    spec = _single_spec("https://a.example/sub")
    timeout_http = FakeHttp({"https://a.example/sub": HttpTimeoutError("timed out")})
    outcome = fetch_one(spec, timeout_http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchFailure)
    assert outcome.reason == "timeout"
    assert outcome.http_status is None
    assert len(timeout_http.calls) == 3

    status_http = FakeHttp(
        {"https://a.example/sub": HttpStatusError("HTTP 403", status_code=403, url="https://a.example/sub")}
    )
    outcome = fetch_one(spec, status_http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchFailure)
    assert outcome.reason == "http_error"
    assert outcome.http_status == 403
    assert len(status_http.calls) == 3

    connect_http = FakeHttp({"https://a.example/sub": HttpConnectError("refused")})
    outcome = fetch_one(spec, connect_http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchFailure)
    assert outcome.reason == "network_error"
    assert len(connect_http.calls) == 3

    # 三种持续失败各退避两次（0.5s、1.0s），末次尝试后不再睡眠
    assert retry_delays == [0.5, 1.0] * 3


def test_fetch_one_unexpected_exception_retries_as_network_error(retry_delays):
    spec = _single_spec("https://a.example/sub")
    http = FakeHttp({"https://a.example/sub": [RuntimeError("boom"), _response(200, b"ok")]})
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    assert outcome.text == "ok"
    assert len(http.calls) == 2
    assert retry_delays == [0.5]


def test_fetch_one_non_plus_tag_breaks_date_expansion():
    spec = _single_spec("+other plain https://a.example/%Y%m%d.txt")
    http = FakeHttp()
    outcome = fetch_one(spec, http, Settings(), clock=fixed_clock)
    assert isinstance(outcome, FetchOk)
    # 'plain' is not '+'-prefixed, iteration breaks before it; no +date tag.
    assert http.urls == ["https://a.example/%Y%m%d.txt"]


# -- fetch_all ----------------------------------------------------------------


def test_fetch_all_harvests_in_input_order():
    specs = [
        _single_spec("https://b.example/slow"),
        _single_spec("https://a.example/fast"),
    ]

    class OrderHttp:
        def get(self, url, *, timeout=(6.0, 5.0), proxies=None, headers=None):
            if "slow" in url:
                time.sleep(0.05)
            return _response(200, b"x")

    outcomes = fetch_all(specs, OrderHttp(), Settings(), clock=fixed_clock)
    assert [outcome.spec.spec_key for outcome in outcomes] == [
        "https://b.example/slow",
        "https://a.example/fast",
    ]
    assert all(isinstance(o, FetchOk) for o in outcomes)


def test_fetch_all_budget_timeout_marks_undone_and_returns_promptly():
    specs = [
        _single_spec("https://a.example/slow"),
        _single_spec("https://b.example/queued"),
    ]
    http = FakeHttp(delay=0.25)
    settings = Settings(fetch_workers=1, fetch_budget_seconds=0.05)
    started = time.monotonic()
    outcomes = fetch_all(specs, http, settings, clock=fixed_clock)
    elapsed = time.monotonic() - started
    assert elapsed < 0.22
    assert len(outcomes) == 2
    for outcome in outcomes:
        assert isinstance(outcome, FetchFailure)
        assert outcome.reason == "timeout"
    second = outcomes[1]
    assert isinstance(second, FetchFailure)
    assert second.detail == "超过本轮抓取总预算"


def test_fetch_all_empty():
    assert fetch_all([], FakeHttp(), Settings(), clock=fixed_clock) == []
