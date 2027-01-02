"""run_fetch orchestration with injected fake HTTP client and clock."""

import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from nomorewalls.domain.constants import (
    ADBLOCK_GROUP_NAME,
    DIRECT_POLICY,
    REGION_GROUP_NAME,
    REJECT_POLICY,
)
from nomorewalls.infra.net import HttpConnectError, HttpResponse
from nomorewalls.infra.yamlio import dump_yaml, load_yaml
from nomorewalls.pipeline.runner import run_fetch
from nomorewalls.pipeline.state import StateFileError, dump_state, empty_state
from nomorewalls.settings import Settings

FIXED_NOW = datetime(2026, 12, 22, 12, 0, 0)


def fixed_clock() -> datetime:
    return FIXED_NOW


@pytest.fixture(autouse=True)
def _skip_retry_backoff(monkeypatch):
    """Fetcher backoff sleeps are stubbed out; timing is covered in fetcher tests."""
    monkeypatch.setattr("nomorewalls.pipeline.fetcher._retry_sleep", lambda _seconds: None)


def _resp(status: int, text: str = "") -> HttpResponse:
    return HttpResponse(status_code=status, content=text.encode("utf-8"), headers={}, elapsed_ms=1)


class FakeHttp:
    """离线假 HTTP: 按 URL 查表, 未命中 404, 记录调用。"""

    def __init__(self, routes: dict[str, object] | None = None):
        self.routes = routes or {}
        self.calls: list[str] = []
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
            self.calls.append(url)
            planned = self.routes.get(url)
        if isinstance(planned, list):
            item = planned.pop(0) if planned else _resp(404)
        elif planned is None:
            item = _resp(404)
        else:
            item = planned
        if isinstance(item, BaseException):
            raise item
        assert isinstance(item, HttpResponse)
        return item


def _write_repo(root: Path, *, sources: str, rules_tail: str = "MATCH,🚀 选择代理") -> None:
    (root / "snippets").mkdir(parents=True, exist_ok=True)
    config = {
        "mixed-port": 7890,
        "proxies": [],
        "proxy-groups": [
            {"name": REGION_GROUP_NAME, "type": "select", "proxies": [REJECT_POLICY]},
            {"name": "♻ 自动选择", "type": "url-test", "include-all": True},
            {"name": ADBLOCK_GROUP_NAME, "type": "select", "proxies": [DIRECT_POLICY]},
        ],
        "dns": {"enable": True, "enhanced-mode": "redir-host"},
        "rules": [
            "DOMAIN-SUFFIX,example.com,🚀选择代理",
            "GEOIP,CN,❓ 疑似国内",
            rules_tail,
        ],
    }
    (root / "config.yml").write_text(dump_yaml(config), encoding="utf-8")
    example = {
        "dns": {"enable": True},
        "proxy-groups": [{"name": "选择代理组", "type": "select", "use": ["NoMoreWalls"]}],
        "rule-providers": {"adblock": {"type": "http", "behavior": "domain"}},
        "rules": ["MATCH,DIRECT"],
    }
    (root / "snippets" / "example.yml").write_text(dump_yaml(example), encoding="utf-8")
    (root / "sources.list").write_text(sources, encoding="utf-8")


def _sub_yaml(*nodes: dict) -> str:
    lines = ["proxies:"]
    for node in nodes:
        lines.append(f"  - name: {node['name']}")
        lines.append(f"    type: {node.get('type', 'ss')}")
        lines.append(f"    server: {node['server']}")
        lines.append(f"    port: {node.get('port', 8388)}")
        lines.append(f"    cipher: {node.get('cipher', 'aes-256-gcm')}")
        lines.append(f"    password: {node.get('password', 'password')}")
    return "\n".join(lines) + "\n"


def _settings(root: Path, **overrides) -> Settings:
    kwargs: dict = {
        "input_dir": root,
        "output_dir": root,
        "categories": {"JP": ["JP"], "CN": ["CN"]},
        "fetch_adblock": False,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def _read_list(root: Path) -> dict:
    text = (root / "list.yml").read_text(encoding="utf-8")
    return load_yaml(text.split("\n", 1)[1])


# -- 正常轮 ----------------------------------------------------------------------


def test_run_fetch_normal_round_writes_artifacts_and_advances(tmp_path):
    url_a = "https://a.example.com/sub"
    url_b = "https://b.example.com/sub"
    body_a = _sub_yaml({"name": "JP节点A", "server": "a.example.com"})
    body_b = _sub_yaml({"name": "普通节点B", "server": "b.example.com"})
    _write_repo(tmp_path, sources=f"{url_b}\n{url_a}\n")
    http = FakeHttp({url_a: _resp(200, body_a), url_b: _resp(200, body_b)})

    code = run_fetch(_settings(tmp_path), http, fixed_clock, {})

    assert code == 0
    # 排序后抓取: a 先于 b (spec_key 字典序)
    assert http.calls == [url_a, url_b]
    conf = _read_list(tmp_path)
    names = [p["name"] for p in conf["proxies"]]
    assert names == ["JP节点A", "普通节点B"]
    assert conf["dns"]["enhanced-mode"] == "fake-ip"
    # 账本推进
    state_text = (tmp_path / "source_state.yml").read_text(encoding="utf-8")
    state = load_yaml(state_text)
    assert state["round_seq"] == 1
    assert state["sources"][url_a]["runs"] == 1
    assert state["sources"][url_a]["status"] in ("active", "probation")
    # CSV 行结构
    csv_text = (tmp_path / "list_result.csv").read_text(encoding="utf-8")
    assert csv_text.splitlines()[1] == f"0,{url_a},1"
    assert csv_text.splitlines()[2] == f"1,{url_b},1"
    assert csv_text.endswith("总计,,2\n")
    # 分类产物
    assert (tmp_path / "snippets" / "nodes_JP.yml").exists()
    assert (tmp_path / "snippets" / "region_report.yml").exists()
    assert (tmp_path / "snippets" / "rules_online.yml").exists()


def test_run_fetch_poison_source_quarantined_and_nodes_gated(tmp_path):
    url_bad = "https://bad.example.com/sub"
    url_good = "https://good.example.com/sub"
    bad_body = _sub_yaml(
        {"name": "毒节点", "server": "0.0.0.0"},
        {"name": "JP好节点", "server": "good.example.com"},
    )
    # 毒源同一源内含假节点 -> 该源独家节点被投毒门剔除
    good_body = _sub_yaml({"name": "JP好节点", "server": "good.example.com"})
    _write_repo(tmp_path, sources=f"{url_bad}\n{url_good}\n")
    http = FakeHttp({url_bad: _resp(200, bad_body), url_good: _resp(200, good_body)})

    assert run_fetch(_settings(tmp_path), http, fixed_clock, {}) == 0
    conf = _read_list(tmp_path)
    names = [p["name"] for p in conf["proxies"]]
    assert len(names) == 1 and names[0].startswith("JP好节点")
    state = load_yaml((tmp_path / "source_state.yml").read_text(encoding="utf-8"))
    assert state["sources"][url_bad]["status"] == "quarantined"
    assert state["sources"][url_good]["status"] != "quarantined"


def test_run_fetch_fetch_failure_recorded_not_fatal(tmp_path):
    url = "https://down.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: HttpConnectError("connect failed")})

    assert run_fetch(_settings(tmp_path), http, fixed_clock, {}) == 0
    assert _read_list(tmp_path)["proxies"] == []
    state = load_yaml((tmp_path / "source_state.yml").read_text(encoding="utf-8"))
    assert state["round_seq"] == 1
    assert state["sources"][url]["runs"] == 1


# -- 跳过与定向 --------------------------------------------------------------------


def test_run_fetch_quarantined_skipped_and_cooldown_increments(tmp_path):
    url = "https://q.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    seeded = empty_state()
    from nomorewalls.pipeline.state import SourceRecord, SourceState

    seeded = SourceState(
        version=2,
        round_seq=5,
        sources={url: SourceRecord(status="quarantined", score=0.1, runs=3, quarantine_rounds=2)},
    )
    (tmp_path / "source_state.yml").write_text(dump_state(seeded), encoding="utf-8")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "q.example.com"}))})

    assert run_fetch(_settings(tmp_path, quarantine_cooldown_rounds=8), http, fixed_clock, {}) == 0
    assert http.calls == []
    state = load_yaml((tmp_path / "source_state.yml").read_text(encoding="utf-8"))
    assert state["round_seq"] == 6
    record = state["sources"][url]
    assert record["quarantine_rounds"] == 3
    assert record["runs"] == 3


def test_run_fetch_directed_mode_state_bytes_unchanged(tmp_path):
    url_a = "https://a.example.com/sub"
    url_b = "https://b.example.com/sub"
    _write_repo(tmp_path, sources=f"{url_a}\n{url_b}\n")
    body = _sub_yaml({"name": "JP节点", "server": "a.example.com"})
    http = FakeHttp({url_a: _resp(200, body), url_b: _resp(200, body)})
    seeded_text = dump_state(empty_state())
    (tmp_path / "source_state.yml").write_text(seeded_text, encoding="utf-8")

    settings = _settings(tmp_path, include_sources=(url_b,))
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    assert http.calls == [url_b]
    assert (tmp_path / "source_state.yml").read_text(encoding="utf-8") == seeded_text
    # 报告仍生成且注明未推进
    report = load_yaml((tmp_path / "snippets" / "source_report.yml").read_text(encoding="utf-8"))
    assert report["summary"]["state_round_advanced"] is False


def test_run_fetch_stop_mode_no_source_fetch_state_unchanged(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    seeded_text = dump_state(empty_state())
    (tmp_path / "source_state.yml").write_text(seeded_text, encoding="utf-8")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})

    settings = _settings(tmp_path, stop=True)
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    assert http.calls == []
    assert (tmp_path / "source_state.yml").read_text(encoding="utf-8") == seeded_text
    conf = _read_list(tmp_path)
    assert len(conf["proxies"]) == 3


def test_run_fetch_special_date_triggers_stop(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})
    july_first = datetime(2026, 7, 1, 9, 0, 0)

    assert run_fetch(_settings(tmp_path), http, lambda: july_first, {}) == 0
    assert http.calls == []
    assert len(_read_list(tmp_path)["proxies"]) == 3
    assert not (tmp_path / "source_state.yml").exists()


def test_run_fetch_debug_no_nodes_skips_fetch_and_state(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})

    settings = _settings(tmp_path, fetch_sources=False)
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    assert http.calls == []
    assert _read_list(tmp_path)["proxies"] == []
    assert not (tmp_path / "source_state.yml").exists()


# -- adblock ----------------------------------------------------------------------


def test_run_fetch_adblock_fetched_and_applied(tmp_path):
    url = "https://a.example.com/sub"
    abp_url = "https://example.com/abp.txt"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp(
        {
            url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"})),
            abp_url: _resp(200, "||ads.example.com^\n"),
        }
    )
    settings = _settings(tmp_path, fetch_adblock=True, abfurls=(abp_url,))
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    conf = _read_list(tmp_path)
    assert f"DOMAIN-SUFFIX,ads.example.com,{ADBLOCK_GROUP_NAME}" in conf["rules"]


def test_run_fetch_adblock_http_error_skipped(tmp_path):
    url = "https://a.example.com/sub"
    abp_url = "https://example.com/abp.txt"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp(
        {
            url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"})),
            abp_url: HttpConnectError("boom"),
        }
    )
    settings = _settings(tmp_path, fetch_adblock=True, abfurls=(abp_url,))
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    assert "ads.example.com" not in (tmp_path / "list.yml").read_text(encoding="utf-8")


# -- 错误与摘要 ---------------------------------------------------------------------


def test_run_fetch_corrupt_state_raises(tmp_path):
    _write_repo(tmp_path, sources="https://a.example.com/sub\n")
    (tmp_path / "source_state.yml").write_text("::: not-a-mapping: [", encoding="utf-8")
    http = FakeHttp()
    with pytest.raises(StateFileError):
        run_fetch(_settings(tmp_path), http, fixed_clock, {})


def test_run_fetch_missing_match_rule_raises(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(
        tmp_path,
        sources=f"{url}\n",
        rules_tail="DOMAIN-SUFFIX,x.com,DIRECT",
    )
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})
    with pytest.raises(ValueError, match="MATCH"):
        run_fetch(_settings(tmp_path), http, fixed_clock, {})


def test_run_fetch_github_summary_appended(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})
    summary_path = tmp_path / "summary.md"
    summary_path.write_text("PREV\n", encoding="utf-8")

    code = run_fetch(_settings(tmp_path), http, fixed_clock, {"GITHUB_STEP_SUMMARY": str(summary_path)})
    assert code == 0
    text = summary_path.read_text(encoding="utf-8")
    assert text.startswith("PREV\n")
    assert "JP节点" not in text
    assert "轮次" in text


def test_run_fetch_github_summary_unwritable_only_warns(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})
    bad_path = tmp_path / "nope" / "summary.md"

    code = run_fetch(_settings(tmp_path), http, fixed_clock, {"GITHUB_STEP_SUMMARY": str(bad_path)})
    assert code == 0
    assert (tmp_path / "list.yml").exists()


def test_run_fetch_no_categories_no_region_snippets(tmp_path):
    url = "https://a.example.com/sub"
    _write_repo(tmp_path, sources=f"{url}\n")
    http = FakeHttp({url: _resp(200, _sub_yaml({"name": "JP节点", "server": "a.example.com"}))})

    settings = _settings(tmp_path, categories={})
    assert run_fetch(settings, http, fixed_clock, {}) == 0
    assert not (tmp_path / "snippets" / "nodes_JP.yml").exists()
    assert not (tmp_path / "snippets" / "region_report.yml").exists()
    assert (tmp_path / "snippets" / "nodes.yml").exists()


# -- Stage5 resilience: 缺失/为空源表与机场失败不清空账本 -------------------------


def _seeded_round_one(tmp_path: Path, sources: str, routes: dict[str, object]) -> None:
    _write_repo(tmp_path, sources=sources)
    http = FakeHttp(routes)
    assert run_fetch(_settings(tmp_path), http, fixed_clock, {}) == 0


def test_missing_sources_list_aborts_round_and_preserves_ledger(tmp_path):
    url = "https://a.example.com/sub"
    body = _sub_yaml({"name": "JP节点", "server": "a.example.com"})
    _seeded_round_one(tmp_path, f"{url}\n", {url: _resp(200, body)})
    ledger_before = (tmp_path / "source_state.yml").read_bytes()

    (tmp_path / "sources.list").unlink()
    http2 = FakeHttp({url: _resp(200, body)})
    assert run_fetch(_settings(tmp_path), http2, fixed_clock, {}) == 1
    assert http2.calls == []
    assert (tmp_path / "source_state.yml").read_bytes() == ledger_before


def test_missing_sources_list_with_empty_ledger_proceeds(tmp_path):
    _write_repo(tmp_path, sources="https://a.example.com/sub\n")
    (tmp_path / "sources.list").unlink()

    assert run_fetch(_settings(tmp_path), FakeHttp({}), fixed_clock, {}) == 0
    assert (tmp_path / "list.yml").exists()
    assert not (tmp_path / "source_state.yml").exists()


def test_empty_sources_list_aborts_round_and_preserves_everything(tmp_path):
    url = "https://a.example.com/sub"
    body = _sub_yaml({"name": "JP节点", "server": "a.example.com"})
    _seeded_round_one(tmp_path, f"{url}\n", {url: _resp(200, body)})
    ledger_before = (tmp_path / "source_state.yml").read_bytes()
    list_before = (tmp_path / "list.yml").read_bytes()

    # 源表存在但解析不出任何源、且账本非空: 与源表缺失走同一保护,
    # 中止本轮且不写任何产物, 不能把已发布 list.yml 清空。
    (tmp_path / "sources.list").write_text("# nothing left\n", encoding="utf-8")
    assert run_fetch(_settings(tmp_path), FakeHttp({}), fixed_clock, {}) == 1
    assert (tmp_path / "source_state.yml").read_bytes() == ledger_before
    assert (tmp_path / "list.yml").read_bytes() == list_before


def test_failed_airport_keeps_its_expanded_ledger_entries(tmp_path):
    url_a = "https://a.example.com/sub"
    airport_url = "https://airport.example.com/list"
    url_c = "https://c.example.com/sub"
    body_a = _sub_yaml({"name": "JP节点A", "server": "a.example.com"})
    body_c = _sub_yaml({"name": "JP节点C", "server": "c.example.com"})
    _seeded_round_one(
        tmp_path,
        f"{url_a}\n*{airport_url}\n",
        {
            url_a: _resp(200, body_a),
            airport_url: _resp(200, f"{url_c}\n"),
            url_c: _resp(200, body_c),
        },
    )
    state1 = load_yaml((tmp_path / "source_state.yml").read_text(encoding="utf-8"))
    assert url_c in state1["sources"]

    http2 = FakeHttp(
        {
            url_a: _resp(200, body_a),
            airport_url: HttpConnectError("airport down"),
            url_c: _resp(200, body_c),
        }
    )
    assert run_fetch(_settings(tmp_path), http2, fixed_clock, {}) == 0
    state2 = load_yaml((tmp_path / "source_state.yml").read_text(encoding="utf-8"))
    assert state2["round_seq"] == 2
    assert url_c in state2["sources"]
    assert state2["sources"][url_a]["runs"] == 2
