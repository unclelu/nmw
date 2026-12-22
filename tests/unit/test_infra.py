import pytest
import requests
import yaml

from nomorewalls.infra.encoding import (
    b64decodes,
    b64decodes_safe,
    b64encodes,
    b64encodes_safe,
)
from nomorewalls.infra.fileio import atomic_write, commit_files_atomically, render_csv
from nomorewalls.infra.net import (
    USER_AGENT,
    HttpClient,
    HttpConnectError,
    HttpResponse,
    HttpStatusError,
    HttpTimeoutError,
    decode_subscription_bytes,
    normalize_local_url,
)
from nomorewalls.infra.yamlio import clean_string_fields, dump_yaml, load_yaml


def test_encoding_roundtrip():
    assert b64decodes(b64encodes("héllo")) == "héllo"
    assert b64decodes_safe(b64encodes_safe("héllo")) == "héllo"
    assert b64encodes("a") == "YQ=="


def test_yamlio_roundtrip_and_loader_guard():
    text = dump_yaml({"b": 1, "a": "中文"})
    assert load_yaml(text) == {"a": "中文", "b": 1}
    with pytest.raises(yaml.YAMLError):
        load_yaml("!!python/object:os.system ['echo hi']")


def test_clean_string_fields_drops_non_str():
    data = {"sni": False, "servername": "ok.example.com", "name": 3}
    assert clean_string_fields(data) == {"servername": "ok.example.com", "name": 3}


def test_fileio_atomic_and_commit(tmp_path):
    target = tmp_path / "sub" / "out.txt"
    atomic_write(target, "héllo")
    assert target.read_text(encoding="utf-8") == "héllo"
    first = tmp_path / "a.txt"
    second = tmp_path / "b.txt"
    commit_files_atomically({first: "1", second: "2"})
    assert first.read_text(encoding="utf-8") == "1"
    assert second.read_text(encoding="utf-8") == "2"
    assert not list(tmp_path.glob("*.tmp"))


def test_render_csv_lf_only():
    text = render_csv([("a", "b"), (1, 2)])
    assert text == "a,b\n1,2\n"
    assert "\r" not in text


def test_normalize_local_url(tmp_path):
    expected = "file:///" + str(tmp_path.resolve()).replace("\\", "/").lstrip("/") + "/x.txt"
    assert normalize_local_url("file:///./x.txt", tmp_path) == expected
    assert normalize_local_url("https://example.com/./x", "/base") == (
        "https://example.com/./x"
    )


def test_decode_subscription_bytes():
    assert decode_subscription_bytes("héllo".encode()) == "héllo"
    assert decode_subscription_bytes(b"\xff\xfeabc") == "abc"


class _FakeResponse:
    def __init__(self, status_code=200, content=b"ok", headers=None):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}


class _FakeSession:
    def __init__(self, outcome):
        self.headers = {}
        self.proxies = {}
        self.trust_env = True
        self.mounted = {}
        self.outcome = outcome
        self.calls = []

    def mount(self, prefix, adapter):
        self.mounted[prefix] = adapter

    def get(self, url, timeout=None, proxies=None, headers=None, stream=False):
        self.calls.append(
            {"url": url, "timeout": timeout, "proxies": proxies, "headers": headers, "stream": stream}
        )
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    def close(self):
        pass


def test_http_client_ok_and_defaults():
    session = _FakeSession(_FakeResponse(200, b"body", {"X": "1"}))
    client = HttpClient(session=session)
    assert session.trust_env is False
    assert session.headers["User-Agent"] == USER_AGENT
    assert "file://" in session.mounted
    response = client.get("https://example.com/x")
    assert response.status_code == 200
    assert response.content == b"body"
    assert response.text == "body"
    assert session.calls[0]["timeout"] == (6.0, 5.0)
    assert session.calls[0]["stream"] is False


def test_http_client_timeout_validation():
    client = HttpClient(session=_FakeSession(_FakeResponse()))
    for bad in (True, 0, -1, (1.0,), (1.0, 2.0, 3.0), (True, 1.0), "5"):
        with pytest.raises(ValueError):
            client.get("https://example.com", timeout=bad)  # type: ignore[arg-type]


def test_http_client_maps_timeout_before_connect():
    timeout_client = HttpClient(
        session=_FakeSession(requests.exceptions.ConnectTimeout("slow"))
    )
    with pytest.raises(HttpTimeoutError):
        timeout_client.get("https://example.com")
    connect_client = HttpClient(
        session=_FakeSession(requests.exceptions.ConnectionError("down"))
    )
    with pytest.raises(HttpConnectError):
        connect_client.get("https://example.com")


def test_http_response_raise_for_status():
    ok = HttpResponse(status_code=204, content=b"")
    ok.raise_for_status()
    bad = HttpResponse(status_code=404, content=b"nope")
    with pytest.raises(HttpStatusError) as excinfo:
        bad.raise_for_status()
    assert excinfo.value.status_code == 404


def test_pyproject_package_data_points_at_domain():
    from pathlib import Path

    import tomllib

    root = Path(__file__).resolve().parents[2]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    package_data = data["tool"]["setuptools"]["package-data"]
    assert package_data == {"nomorewalls.domain": ["countries.yml"]}
    assert (root / "src/nomorewalls/domain/countries.yml").is_file()
