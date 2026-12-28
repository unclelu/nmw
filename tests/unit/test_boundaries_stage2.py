"""Stage-2 boundary contracts (root cause B): every input gate rejects or
shapes bad input instead of letting it leak downstream.

Covers: node contract (port/server via normalize), capabilities fail-closed
and reality public-key validation, settings unknown-key/range/list checks,
category compile-time cleaning (blank keys, fullwidth folding, duplicate
keys), banned-word plain-text replacement, Node.data access deepcopy, and
the probe runner proxies shape check.
"""

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

import pytest

from nomorewalls.classify.engine import CompiledCategories, classify
from nomorewalls.domain import capabilities
from nomorewalls.domain.capabilities import clash_config, isfake, supports_meta
from nomorewalls.domain.constants import DEFAULT_UUID
from nomorewalls.domain.models import Node, format_name
from nomorewalls.probe.runner import run_probe
from nomorewalls.protocols.registry import normalize_data
from nomorewalls.settings import Settings, load_settings


def _node_dict(**overrides):
    data = {
        "name": "T",
        "type": "trojan",
        "server": "example.com",
        "port": 443,
        "password": "pw",
    }
    data.update(overrides)
    return data


# --- node contract: port / server ------------------------------------------


def test_node_string_port_is_normalized_to_int():
    node = Node(_node_dict(port="443"))
    assert node.data["port"] == 443
    assert isinstance(node.data["port"], int)


def test_node_unconvertible_port_rejected():
    with pytest.raises(ValueError):
        Node(_node_dict(port="abc"))


def test_node_port_zero_rejected():
    with pytest.raises(ValueError):
        Node(_node_dict(port=0))


def test_node_port_out_of_range_rejected():
    with pytest.raises(ValueError):
        Node(_node_dict(port=70000))


def test_node_missing_port_rejected():
    data = _node_dict()
    del data["port"]
    with pytest.raises(ValueError):
        Node(data)


def test_node_empty_server_rejected():
    with pytest.raises(ValueError):
        Node(_node_dict(server=""))


def test_node_non_string_server_rejected():
    with pytest.raises(ValueError):
        Node(_node_dict(server=12345))


def test_normalize_data_bad_port_raises():
    with pytest.raises(ValueError):
        normalize_data(_node_dict(port="not-a-port"))


def test_normalize_data_good_port_string_becomes_int():
    out = normalize_data(_node_dict(port="8443"))
    assert out["port"] == 8443


# --- capabilities fail-closed ----------------------------------------------


def test_isfake_missing_fields_is_fake():
    assert isfake({}) is True
    assert isfake({"server": "example.com"}) is True


def test_isfake_unconvertible_port_is_fake():
    assert isfake({"server": "example.com", "port": "abc"}) is True


def test_isfake_valid_node_passes():
    assert isfake(_node_dict()) is False


# --- reality public-key validation (对 public-key 字符串本身校验) -------------

_VALID_PK = "A" * 43  # 43-char base64 decoding to 32 bytes


def _vless(reality_opts):
    return {
        "name": "V",
        "type": "vless",
        "server": "example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "tls": True,
        "reality-opts": reality_opts,
    }


def test_reality_valid_public_key_supported():
    assert supports_meta(_vless({"public-key": _VALID_PK, "short-id": "ab"})) is True


def test_reality_short_public_key_rejected():
    assert supports_meta(_vless({"public-key": "abc", "short-id": "ab"})) is False


def test_reality_undecodable_public_key_rejected():
    assert supports_meta(_vless({"public-key": "!" * 43})) is False


def test_reality_forty_three_key_dict_false_positive_rejected():
    # The old len(dict) == 43 bug let a 43-entry dict pass; the public-key
    # itself is short here, so it must be rejected now.
    opts: dict[str, Any] = {f"k{i}": i for i in range(42)}
    opts["public-key"] = "abc"
    assert supports_meta(_vless(opts)) is False


def test_reality_non_mapping_opts_rejected():
    assert supports_meta(_vless(_VALID_PK)) is False


def test_reality_empty_opts_rejected():
    assert supports_meta(_vless({})) is False


def test_reality_missing_opts_key_rejected():
    assert supports_meta(_vless({"short-id": "ab"})) is False


# --- uuid substitution is counted and warned --------------------------------


def test_uuid_substitution_counted_and_warned(caplog):
    before = capabilities.uuid_substitution_count()
    with caplog.at_level(logging.WARNING, logger="nomorewalls.domain.capabilities"):
        out = clash_config(_node_dict(uuid="short"))
    assert out["uuid"] == DEFAULT_UUID
    assert capabilities.uuid_substitution_count() == before + 1
    assert "uuid" in caplog.text.lower()


def test_uuid_ok_shape_not_substituted():
    before = capabilities.uuid_substitution_count()
    out = clash_config(_node_dict(uuid="11111111-2222-3333-4444-555555555555"))
    assert out["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert capabilities.uuid_substitution_count() == before


# --- settings gates ----------------------------------------------------------


def _write(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")


def test_settings_unknown_key_raises(tmp_path):
    _write(tmp_path, "fetch_config.yml", "bogus_key: 1\n")
    with pytest.raises(ValueError, match="bogus_key"):
        load_settings(input_dir=tmp_path)


def test_settings_categories_disp_raises(tmp_path):
    _write(tmp_path, "fetch_config.yml", "categories_disp:\n  JP: 日本\n")
    with pytest.raises(ValueError, match="categories_disp"):
        load_settings(input_dir=tmp_path)


def test_settings_local_unknown_key_raises(tmp_path):
    _write(tmp_path, "local_fetch_config.yml", "none: 1\n")
    with pytest.raises(ValueError, match="none"):
        load_settings(input_dir=tmp_path)


def test_settings_bare_string_list_field_raises(tmp_path):
    _write(tmp_path, "fetch_config.yml", "abfurls: https://example.com/list.txt\n")
    with pytest.raises(ValueError, match="abfurls"):
        load_settings(input_dir=tmp_path)


def test_settings_bare_string_banned_words_raises(tmp_path):
    _write(tmp_path, "fetch_config.yml", "banned_words: solo\n")
    with pytest.raises(ValueError, match="banned_words"):
        load_settings(input_dir=tmp_path)


def test_settings_cli_int_range_validated(tmp_path):
    with pytest.raises(ValueError):
        load_settings(input_dir=tmp_path, cli_overrides={"fetch_workers": 0})
    with pytest.raises(ValueError):
        load_settings(input_dir=tmp_path, cli_overrides={"probe_base_port": 70000})
    with pytest.raises(ValueError):
        load_settings(input_dir=tmp_path, cli_overrides={"probe_attempts": 0})


def test_settings_cli_float_must_be_positive(tmp_path):
    with pytest.raises(ValueError):
        load_settings(input_dir=tmp_path, cli_overrides={"connect_timeout": 0})
    with pytest.raises(ValueError):
        load_settings(input_dir=tmp_path, cli_overrides={"connect_timeout": -1.0})


def test_settings_yaml_int_range_validated(tmp_path):
    _write(tmp_path, "fetch_config.yml", "fetch_workers: 0\n")
    with pytest.raises(ValueError, match="fetch_workers"):
        load_settings(input_dir=tmp_path)


def test_settings_direct_bare_string_list_raises():
    with pytest.raises(ValueError):
        Settings(abfurls="https://example.com/list.txt")  # type: ignore[arg-type]


def test_settings_valid_values_pass(tmp_path):
    _write(tmp_path, "fetch_config.yml", "fetch_workers: 4\nprobe_workers: 8\n")
    settings = load_settings(input_dir=tmp_path)
    assert settings.fetch_workers == 4
    assert settings.probe_workers == 8


# --- category compile-time cleaning -----------------------------------------


def test_categories_blank_keys_filtered():
    compiled = CompiledCategories({"US": ["", "   ", "US"]})
    chosen, _detail = classify(compiled, "US node")
    assert chosen == ["US"]


def test_categories_blank_code_filtered():
    compiled = CompiledCategories({"": ["US"], "US": ["US"]})
    assert "" not in compiled.codes
    chosen, _detail = classify(compiled, "US node")
    assert chosen == ["US"]


def test_categories_fullwidth_key_matches_halfwidth_name():
    compiled = CompiledCategories({"US": ["ＵＳ"]})
    chosen, detail = classify(compiled, "US node")
    assert chosen == ["US"]
    assert detail == {"US": ["ＵＳ"]}


def test_categories_duplicate_single_cjk_key_deduped():
    compiled = CompiledCategories({"JP": {"flags": [], "fuzzy_zh": ["日", "日"]}})
    chosen, detail = classify(compiled, "日 node")
    assert chosen == ["JP"]
    assert detail == {"JP": ["日"]}


# --- banned words are plain text, not regex ----------------------------------


def test_banned_word_regex_metachars_treated_literally():
    assert format_name("hello a+b world", banned_words=["a+b"]) == "hello *** world"
    assert format_name("hello aaab world", banned_words=["a+b"]) == "hello aaab world"


# --- Node.data access returns a deepcopy -------------------------------------


def test_node_data_nested_mutation_does_not_leak():
    node = Node(_node_dict(**{"ws-opts": {"path": "/ws", "headers": {"Host": "h.example"}}}))
    leaked = cast(dict[str, Any], node.data)
    leaked["ws-opts"]["path"] = "/evil"
    leaked["ws-opts"]["headers"]["Host"] = "evil.example"
    leaked["server"] = "evil.example"
    fresh = node.data
    assert fresh["ws-opts"]["path"] == "/ws"
    assert fresh["ws-opts"]["headers"]["Host"] == "h.example"
    assert fresh["server"] == "example.com"


def test_node_data_top_level_mutation_does_not_leak():
    node = Node(_node_dict())
    cast(dict[str, Any], node.data)["port"] = 1
    assert node.data["port"] == 443


# --- probe runner proxies shape ----------------------------------------------


class _NoopEngine:
    def probe_all(self, nodes):  # pragma: no cover - must never be called
        raise AssertionError("probe engine must not run on malformed input")


class _NoopResolver:
    available = False

    def resolve_many(self, servers):  # pragma: no cover - must never be called
        raise AssertionError("resolver must not run on malformed input")


def _clock():
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


def _run_with_meta_text(tmp_path, meta_text, capsys):
    meta_path = tmp_path / "list.meta.yml"
    clash_path = tmp_path / "list.yml"
    meta_path.write_text(meta_text, encoding="utf-8", newline="\n")
    clash_path.write_text("proxies: []\n", encoding="utf-8", newline="\n")
    rc = run_probe(
        Settings(),
        None,
        _clock,
        meta_path=meta_path,
        clash_path=clash_path,
        out_dir=tmp_path / "out",
        probe_engine=_NoopEngine(),
        server_resolver=_NoopResolver(),
    )
    captured = capsys.readouterr()
    return rc, captured


def test_runner_string_proxies_entries_return_1(tmp_path, capsys):
    rc, captured = _run_with_meta_text(tmp_path, 'proxies:\n  - "x"\n', capsys)
    assert rc == 1
    assert "Traceback" not in captured.out + captured.err


def test_runner_non_list_proxies_return_1(tmp_path, capsys):
    rc, captured = _run_with_meta_text(tmp_path, "proxies:\n  name: foo\n", capsys)
    assert rc == 1
    assert "Traceback" not in captured.out + captured.err
