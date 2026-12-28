"""Recorded replay: run_fetch over a fixed recording must be byte-stable.

The recording below is a tiny synthetic stand-in for a captured live fetch
(request URL -> response). Running the same recording twice must produce
byte-identical artifact trees; an unrecorded URL must fail loudly instead
of falling through to any real transport.
"""

from datetime import datetime
from pathlib import Path

import pytest

from nomorewalls.domain.constants import (
    ADBLOCK_GROUP_NAME,
    DIRECT_POLICY,
    REGION_GROUP_NAME,
    REJECT_POLICY,
)
from nomorewalls.infra.net import HttpResponse
from nomorewalls.infra.yamlio import dump_yaml
from nomorewalls.pipeline.runner import run_fetch
from nomorewalls.settings import Settings
from tests.conftest import RecordedHttpClient

FIXED_NOW = datetime(2026, 12, 22, 12, 0, 0)
URL_A = "https://a.example.com/sub"
URL_B = "https://b.example.com/sub"


def _resp(status: int, text: str = "") -> HttpResponse:
    return HttpResponse(status_code=status, content=text.encode("utf-8"), headers={}, elapsed_ms=1)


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


RECORDING: dict[str, HttpResponse] = {
    URL_A: _resp(
        200,
        _sub_yaml(
            {"name": "JP节点A", "server": "a.example.com"},
            {"name": "US节点A", "server": "us.example.com"},
        ),
    ),
    URL_B: _resp(200, _sub_yaml({"name": "普通节点B", "server": "b.example.com"})),
}


def _seed_repo(root: Path) -> None:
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
        "rules": ["GEOIP,CN,❓ 疑似国内", "MATCH,🐟 漏网之鱼"],
    }
    (root / "config.yml").write_text(dump_yaml(config), encoding="utf-8")
    example = {
        "dns": {"enable": True},
        "proxy-groups": [{"name": "选择代理组", "type": "select", "use": ["NoMoreWalls"]}],
        "rule-providers": {"adblock": {"type": "http", "behavior": "domain"}},
        "rules": ["MATCH,DIRECT"],
    }
    (root / "snippets" / "example.yml").write_text(dump_yaml(example), encoding="utf-8")
    (root / "sources.list").write_text(f"{URL_B}\n{URL_A}\n", encoding="utf-8")


def _settings(root: Path) -> Settings:
    return Settings(
        input_dir=root,
        output_dir=root,
        categories={"JP": ["JP"], "CN": ["CN"]},
        fetch_adblock=False,
    )


def _tree_bytes(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != "example.yml"
    }


def test_recorded_replay_two_runs_byte_identical(tmp_path):
    trees = []
    for label in ("run1", "run2"):
        root = tmp_path / label
        root.mkdir()
        _seed_repo(root)
        client = RecordedHttpClient(dict(RECORDING))
        assert run_fetch(_settings(root), client, lambda: FIXED_NOW, {}) == 0
        trees.append(_tree_bytes(root))
    assert trees[0] == trees[1]
    assert "list.yml" in trees[0]


def test_recorded_client_miss_raises():
    client = RecordedHttpClient({URL_A: _resp(200, "x")})
    with pytest.raises(AssertionError, match="no recorded response"):
        client.get("https://unrecorded.example.com/sub")
