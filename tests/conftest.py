"""Shared test fixtures: REPO_ROOT, fake clock/http, network-disable guard."""

import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from nomorewalls.infra.net import HttpResponse

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


class FakeClock:
    """Callable returning a fixed (advanceable) aware datetime."""

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


class FakeHttpClient:
    """Offline HttpClient stand-in: serves canned responses by URL substring."""

    def __init__(self, responses: dict[str, HttpResponse | BaseException] | None = None) -> None:
        self.responses = dict(responses or {})
        self.calls: list[dict[str, object]] = []

    def get(self, url, *, timeout=None, proxies=None, headers=None):
        self.calls.append({"url": url, "timeout": timeout, "proxies": proxies, "headers": headers})
        for key, value in self.responses.items():
            if key in url:
                if isinstance(value, BaseException):
                    raise value
                return value
        raise AssertionError(f"FakeHttpClient: no canned response for {url!r}")

    def close(self) -> None:
        pass


class RecordedHttpClient:
    """Replay client backed by a recorded {(method-less) request URL: response} map.

    Keys are exact request URLs (fragment already stripped by the caller).
    A miss raises AssertionError so a replay test can never silently hit the
    real network (the socket guard also blocks it). Exceptions recorded in
    the map are re-raised, mirroring how they were recorded live.
    """

    def __init__(self, recording: dict[str, HttpResponse | BaseException] | None = None) -> None:
        self.recording = dict(recording or {})
        self.calls: list[dict[str, object]] = []

    def get(self, url, *, timeout=None, proxies=None, headers=None):
        self.calls.append({"url": url, "timeout": timeout, "proxies": proxies, "headers": headers})
        if url not in self.recording:
            raise AssertionError(f"RecordedHttpClient: no recorded response for {url!r}")
        planned = self.recording[url]
        if isinstance(planned, BaseException):
            raise planned
        return planned

    def close(self) -> None:
        pass


@pytest.fixture
def fake_http_client() -> FakeHttpClient:
    return FakeHttpClient()


@pytest.fixture(autouse=True)
def _disable_network(monkeypatch):
    """Block real outbound sockets in tests; fakes inject their own transports."""

    def _blocked(self, address):
        raise AssertionError(f"real network access is disabled in tests: {address!r}")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
