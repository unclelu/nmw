from datetime import date
from pathlib import Path

import pytest

from nomorewalls.domain.constants import DIRECT_POLICY
from nomorewalls.settings import (
    NetworkMode,
    Settings,
    apply_special_period,
    convert_source_url,
    load_settings,
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_defaults():
    settings = Settings(input_dir=Path("somewhere"))
    assert settings.output_dir == Path("somewhere")
    assert settings.stop is False
    assert settings.network_mode is NetworkMode.REMOTE
    assert settings.http_proxy is None
    assert (settings.connect_timeout, settings.read_timeout) == (6.0, 5.0)
    assert settings.fetch_budget_seconds == 30.0
    assert settings.fetch_workers == 16
    assert settings.quarantine_cooldown_rounds == 8
    assert settings.include_quarantined is False
    assert settings.probe_workers == 20
    assert settings.probe_timeout == 8.0
    assert settings.probe_attempts == 1
    assert settings.probe_base_port == 18000
    assert settings.min_country_group_size == 3
    assert len(settings.probe_ai_excluded_countries) == 29
    assert settings.main_ai_exclude_ctgs == ("CN", "HK", "RU")
    assert settings.name_map[DIRECT_POLICY] == "direct"
    assert len(settings.banned_words) == 20
    with pytest.raises(AttributeError):
        settings.stop = True  # type: ignore[misc]


def test_convert_source_url_only_local_bare():
    url = "https://raw.githubusercontent.com/a/b"
    assert convert_source_url(url, NetworkMode.LOCAL_BARE) == ("https://ghproxy.net/" + url)
    gist = "https://gist.githubusercontent.com/a/b"
    assert convert_source_url(gist, NetworkMode.LOCAL_BARE) == ("https://ghproxy.net/" + gist)
    for mode in (NetworkMode.REMOTE, NetworkMode.LOCAL_NO_PROXY, NetworkMode.LOCAL_PROXY):
        assert convert_source_url(url, mode) == url


def test_load_settings_missing_files_remote(tmp_path):
    settings = load_settings(input_dir=tmp_path)
    assert settings.network_mode is NetworkMode.REMOTE
    assert settings.http_proxy is None


def test_load_settings_local_bare(tmp_path):
    _write(tmp_path / "local_proxy.conf", "\n")
    settings = load_settings(input_dir=tmp_path)
    assert settings.network_mode is NetworkMode.LOCAL_BARE


def test_load_settings_local_no_proxy_strict(tmp_path):
    _write(tmp_path / "local_proxy.conf", "NONE\n")
    _write(tmp_path / "local_fetch_config.yml", "name_show_type: true\n")
    settings = load_settings(input_dir=tmp_path)
    assert settings.network_mode is NetworkMode.LOCAL_NO_PROXY
    assert settings.http_proxy is None


def test_load_settings_local_proxy(tmp_path):
    _write(tmp_path / "local_proxy.conf", "http://127.0.0.1:7890\n")
    settings = load_settings(input_dir=tmp_path)
    assert settings.network_mode is NetworkMode.LOCAL_PROXY
    assert settings.http_proxy == "http://127.0.0.1:7890"


def test_load_settings_shallow_merge_and_local_wins(tmp_path):
    _write(
        tmp_path / "fetch_config.yml",
        "name_show_type: true\nstop: false\n",
    )
    _write(tmp_path / "local_fetch_config.yml", "name_show_type: false\n")
    settings = load_settings(input_dir=tmp_path)
    assert settings.name_show_type is False


def test_load_settings_invalid_categories_raises(tmp_path):
    _write(tmp_path / "fetch_config.yml", "categories: 42\n")
    with pytest.raises(ValueError, match="categories"):
        load_settings(input_dir=tmp_path)


def test_load_settings_empty_yaml_is_defaults(tmp_path):
    _write(tmp_path / "fetch_config.yml", "")
    settings = load_settings(input_dir=tmp_path)
    assert settings.stop is False


def test_cli_overrides_skip_none(tmp_path):
    settings = load_settings(input_dir=tmp_path, cli_overrides={"fetch_workers": 4, "stop": None})
    assert settings.fetch_workers == 4
    assert settings.stop is False


def test_apply_special_period_remote_only():
    base = Settings(input_dir=Path("somewhere"))
    stopped = apply_special_period(base, date(2025, 6, 4))
    assert stopped.stop is True
    assert stopped.banned_words == ()
    assert stopped.fetch_sources is False
    assert apply_special_period(base, date(2025, 7, 1)).stop is True
    assert apply_special_period(base, date(2025, 6, 5)).stop is False
    local = Settings(input_dir=Path("somewhere"), network_mode=NetworkMode.LOCAL_BARE)
    assert apply_special_period(local, date(2025, 6, 4)).stop is False
