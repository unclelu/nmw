"""Pipeline sources parsing, airport resolution, and fetcher behavior."""

import threading
import time
from datetime import datetime
from typing import Any

from nomorewalls.infra.net import (
    HttpConnectError,
    HttpResponse,
)
from nomorewalls.pipeline.sources import (
    extract_star_urls,
    parse_source_lines,
    resolve_sources,
)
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


# -- parse_source_lines ------------------------------------------------------


def test_parse_skips_comments_blanks_and_stops_at_eof():
    plan = parse_source_lines(
        "# comment\n\nhttps://a.example/1\nEOF\nhttps://b.example/2\n",
        NetworkMode.REMOTE,
    )
    assert [s.spec_key for s in plan.sources] == ["https://a.example/1"]
    assert plan.airport_specs == ()


def test_parse_hash_only_at_position_zero_and_lines_not_stripped():
    plan = parse_source_lines(
        "https://first.example/0\n #not-a-comment\nhttps://a.example/1\n",
        NetworkMode.REMOTE,
    )
    keys = [s.spec_key for s in plan.sources]
    assert keys == [
        "https://first.example/0",
        " #not-a-comment",
        "https://a.example/1",
    ]


def test_parse_bang_lines_skipped_only_in_local_bare():
    text = "!https://a.example/1\nhttps://b.example/2\n"
    bare = parse_source_lines(text, NetworkMode.LOCAL_BARE)
    assert [s.spec_key for s in bare.sources] == ["https://b.example/2"]
    for mode in (
        NetworkMode.REMOTE,
        NetworkMode.LOCAL_NO_PROXY,
        NetworkMode.LOCAL_PROXY,
    ):
        plan = parse_source_lines(text, mode)
        assert [s.spec_key for s in plan.sources] == [
            "https://a.example/1",
            "https://b.example/2",
        ]


def test_parse_airport_star_and_dedup_preserving_order():
    plan = parse_source_lines(
        "*https://air.example/list\n"
        "https://a.example/1\n"
        "*https://air.example/list\n"
        "https://a.example/1\n"
        "!*https://air2.example/list\n",
        NetworkMode.REMOTE,
    )
    assert [s.spec_key for s in plan.airport_specs] == [
        "https://air.example/list",
        "https://air2.example/list",
    ]
    assert [s.spec_key for s in plan.sources] == ["https://a.example/1"]


def test_parse_plus_date_line_converts_url_token_only():
    plan = parse_source_lines(
        "+date https://raw.githubusercontent.com/u/r/%Y%m%d.txt#max=10\n",
        NetworkMode.LOCAL_BARE,
    )
    (spec,) = plan.sources
    converted = "https://ghproxy.net/https://raw.githubusercontent.com/u/r/%Y%m%d.txt"
    assert spec.tags == ("+date",)
    assert spec.url_template == converted + "#max=10"
    assert spec.spec_key == "+date " + converted + "#max=10"
    assert spec.request_url == converted
    assert dict(spec.fragment_cfg) == {"max": 10}


def test_parse_plain_remote_no_convert_and_bare_convert():
    url = "https://raw.githubusercontent.com/u/r/list.txt"
    remote = parse_source_lines(url + "\n", NetworkMode.REMOTE)
    assert remote.sources[0].spec_key == url
    assert remote.sources[0].url_template is None
    assert remote.sources[0].tags == ()
    bare = parse_source_lines(url + "\n", NetworkMode.LOCAL_BARE)
    assert bare.sources[0].spec_key == "https://ghproxy.net/" + url


def test_fragment_parsing_max_ignore_and_stripping():
    plan = parse_source_lines(
        "https://a.example/x#max=42&ignore=vmess, ss , ,trojan&\n",
        NetworkMode.REMOTE,
    )
    spec = plan.sources[0]
    assert spec.spec_key == "https://a.example/x#max=42&ignore=vmess, ss , ,trojan&"
    assert spec.request_url == "https://a.example/x"
    assert spec.fragment_cfg["max"] == 42
    assert spec.fragment_cfg["ignore"] == ("vmess", "ss", "trojan")


def test_fragment_bad_max_dropped_with_warning(caplog):
    with caplog.at_level("WARNING"):
        plan = parse_source_lines("https://a.example/x#max=soon&other=1\n", NetworkMode.REMOTE)
    spec = plan.sources[0]
    assert "max" not in spec.fragment_cfg
    assert spec.fragment_cfg["other"] == "1"
    assert any("max" in record.getMessage() for record in caplog.records)


def test_fragment_only_last_segment_parsed():
    plan = parse_source_lines("https://a.example/x#a#max=5\n", NetworkMode.REMOTE)
    spec = plan.sources[0]
    assert spec.request_url == "https://a.example/x#a"
    assert dict(spec.fragment_cfg) == {"max": 5}


def test_source_spec_hashable_by_spec_key():
    plan = parse_source_lines("https://a.example/x#max=1\n", NetworkMode.REMOTE)
    spec = plan.sources[0]
    assert hash(spec) == hash("https://a.example/x#max=1")
    assert {spec, spec} == {spec}


# -- extract_star_urls / resolve_sources --------------------------------------


def test_extract_star_urls_marks_and_strips():
    text = " https://a.example/1 \nnot-a-url\nhttps://b.example/2\n"
    assert extract_star_urls(text, "https://air.example/list#max=9") == [
        "https://a.example/1#max=9",
        "https://b.example/2#max=9",
    ]
    assert extract_star_urls(text, "https://air.example/list") == [
        "https://a.example/1",
        "https://b.example/2",
    ]


def test_resolve_sources_merges_sorted_without_second_convert():
    plan = parse_source_lines(
        "https://z.example/plain\n*https://air.example/list#max=3\nhttps://raw.githubusercontent.com/u/r/plain.txt\n",
        NetworkMode.LOCAL_BARE,
    )
    # Ordinary raw URL was ghproxy-converted at parse time; the expanded raw
    # URL from the airport list must NOT be converted again.
    body = "https://raw.githubusercontent.com/u/r/exp1.txt\nhttps://a.example/exp2\nhttps://z.example/plain\n"
    http = FakeHttp({"https://air.example/list": _text_response(200, body)})
    resolved = resolve_sources(plan, http, Settings())
    keys = [s.spec_key for s in resolved]
    assert keys == sorted(keys)
    assert "https://raw.githubusercontent.com/u/r/exp1.txt#max=3" in keys
    assert "https://a.example/exp2#max=3" in keys
    assert "https://z.example/plain" in keys
    ghproxy_plain = "https://ghproxy.net/https://raw.githubusercontent.com/u/r/plain.txt"
    assert ghproxy_plain in keys
    expanded = [s for s in resolved if s.spec_key.endswith("exp1.txt#max=3")][0]
    assert expanded.request_url == "https://raw.githubusercontent.com/u/r/exp1.txt"
    assert dict(expanded.fragment_cfg) == {"max": 3}


def test_resolve_sources_skips_non200_and_http_error_airports():
    plan = parse_source_lines(
        "*https://bad.example/list\n*https://err.example/list\nhttps://a.example/1\n",
        NetworkMode.REMOTE,
    )
    http = FakeHttp(
        {
            "https://bad.example/list": _response(503),
            "https://err.example/list": HttpConnectError("refused"),
        }
    )
    resolved = resolve_sources(plan, http, Settings())
    assert [s.spec_key for s in resolved] == ["https://a.example/1"]
    # airports visited in sorted order
    assert http.urls == ["https://bad.example/list", "https://err.example/list"]


def test_resolve_airport_fragment_mark_comes_from_spec_key():
    plan = parse_source_lines("*https://air.example/list#ignore=ss\n", NetworkMode.REMOTE)
    http = FakeHttp({"https://air.example/list": _text_response(200, "https://x.example/1\n")})
    resolved = resolve_sources(plan, http, Settings())
    assert resolved[0].spec_key == "https://x.example/1#ignore=ss"
    assert resolved[0].fragment_cfg["ignore"] == ("ss",)
