"""CLI composition-root tests: argparse, dispatch, exit codes, check semantics.

run_fetch/run_probe/HttpClient/load_settings are monkeypatched in the cli
module namespace, so no network or repo files are touched.
"""

import os
from datetime import timezone
from pathlib import Path
from typing import Any

from nomorewalls import cli as cli_module
from nomorewalls.infra.yamlio import dump_yaml
from nomorewalls.pipeline.state import StateFileError
from nomorewalls.settings import Settings


class FakeHttpClient:
    def __init__(self, settings=None):
        self.settings = settings
        self.closed = False

    def close(self):
        self.closed = True


def _install(monkeypatch, tmp_path, *, fetch_impl=None, probe_impl=None, settings=None):
    """Patch cli collaborators; return (captured dict, fake client holder)."""
    captured: dict[str, Any] = {}
    holder: dict[str, FakeHttpClient] = {}
    resolved = settings or Settings(input_dir=tmp_path, output_dir=tmp_path / "out")

    def fake_load_settings(config_path=None, local_path=None, proxy_file=None, **kwargs):
        captured["load_kwargs"] = kwargs
        return resolved

    def fake_client_client(settings_arg=None):
        client = FakeHttpClient(settings_arg)
        holder["client"] = client
        return client

    def fake_run_fetch(settings_arg, http_client, clock, environ):
        captured["fetch"] = {
            "settings": settings_arg,
            "http_client": http_client,
            "clock": clock,
            "environ": environ,
            "now": clock(),
        }
        if fetch_impl is not None:
            return fetch_impl()
        return 0

    def fake_run_probe(settings_arg, http_client, clock, **kwargs):
        captured["probe"] = {
            "settings": settings_arg,
            "http_client": http_client,
            "clock": clock,
            **kwargs,
        }
        if probe_impl is not None:
            return probe_impl()
        return 0

    monkeypatch.setattr(cli_module, "load_settings", fake_load_settings)
    monkeypatch.setattr(cli_module, "HttpClient", fake_client_client)
    monkeypatch.setattr(cli_module, "run_fetch", fake_run_fetch)
    monkeypatch.setattr(cli_module, "run_probe", fake_run_probe)
    return captured, holder, resolved


# --- parser ---------------------------------------------------------------


def test_parser_fetch_flags_repeatable_source():
    args = cli_module.build_parser().parse_args(
        ["fetch", "--source", "a.json", "--source", "b.json", "--include-quarantined"]
    )
    assert args.command == "fetch"
    assert args.source == ["a.json", "b.json"]
    assert args.include_quarantined is True
    assert args.debug_no_nodes is False and args.debug_no_adblock is False


def test_parser_probe_and_check_flags():
    args = cli_module.build_parser().parse_args(
        ["probe", "--limit", "5", "--dry-run", "--meta", "m.yml", "--clash", "c.yml"]
    )
    assert args.command == "probe"
    assert args.limit == 5 and args.dry_run is True
    assert args.meta == Path("m.yml") and args.clash == Path("c.yml")
    check_args = cli_module.build_parser().parse_args(["check", "--output-dir", "o"])
    assert check_args.command == "check" and check_args.output_dir == Path("o")


# --- fetch dispatch -------------------------------------------------------


def test_main_fetch_passes_overrides_environ_clock(monkeypatch, tmp_path):
    captured, holder, settings = _install(monkeypatch, tmp_path)
    rc = cli_module.main(
        [
            "fetch",
            "--source", "a.json",
            "--source", "b.json",
            "--include-quarantined",
            "--debug-no-nodes",
            "--debug-no-adblock",
            "--input-dir", str(tmp_path),
        ]
    )
    assert rc == 0
    assert captured["load_kwargs"]["cli_overrides"] == {
        "include_sources": ("a.json", "b.json"),
        "include_quarantined": True,
        "fetch_sources": False,
        "fetch_adblock": False,
    }
    fetch = captured["fetch"]
    assert fetch["settings"] is settings
    assert fetch["http_client"] is holder["client"]
    assert fetch["environ"] is os.environ
    assert fetch["now"].tzinfo is not None and fetch["now"].utcoffset() is not None
    assert holder["client"].closed is True


def test_main_fetch_state_file_error_returns_1_and_closes(monkeypatch, tmp_path):
    def boom():
        raise StateFileError("corrupt ledger", tmp_path / "source_state.yml")

    _captured, holder, _settings = _install(monkeypatch, tmp_path, fetch_impl=boom)
    assert cli_module.main(["fetch"]) == 1
    assert holder["client"].closed is True


def test_main_config_value_error_returns_1(monkeypatch, tmp_path):
    def bad_load_settings(**_kwargs):
        raise ValueError("unknown cli override")

    monkeypatch.setattr(cli_module, "load_settings", bad_load_settings)
    assert cli_module.main(["fetch"]) == 1


# --- probe dispatch -------------------------------------------------------


def test_main_probe_defaults_and_flags(monkeypatch, tmp_path):
    captured, holder, settings = _install(monkeypatch, tmp_path)
    rc = cli_module.main(["probe", "--limit", "3", "--dry-run"])
    assert rc == 0
    probe = captured["probe"]
    assert settings.output_dir is not None
    output_dir = settings.output_dir
    assert probe["meta_path"] == output_dir / "list.meta.yml"
    assert probe["clash_path"] == output_dir / "list.yml"
    assert probe["out_dir"] == output_dir
    assert probe["limit"] == 3 and probe["dry_run"] is True
    assert holder["client"].closed is True


def test_main_probe_explicit_meta_clash(monkeypatch, tmp_path):
    captured, _holder, _settings = _install(monkeypatch, tmp_path)
    meta = tmp_path / "custom.meta.yml"
    clash = tmp_path / "custom.yml"
    assert cli_module.main(["probe", "--meta", str(meta), "--clash", str(clash)]) == 0
    assert captured["probe"]["meta_path"] == meta
    assert captured["probe"]["clash_path"] == clash


def test_main_probe_runtime_error_returns_1(monkeypatch, tmp_path):
    def boom():
        raise RuntimeError("mihomo startup failed")

    _captured, holder, _settings = _install(monkeypatch, tmp_path, probe_impl=boom)
    assert cli_module.main(["probe"]) == 1
    assert holder["client"].closed is True


# --- check_artifacts ------------------------------------------------------


def _proxies_yaml(count: int) -> str:
    return dump_yaml({"proxies": [{"name": f"n{i}", "type": "ss"} for i in range(count)]})


def _write_artifacts(output_dir: Path, meta_count: int, clash_count: int) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "list.meta.yml").write_text(_proxies_yaml(meta_count), encoding="utf-8")
    (output_dir / "list.yml").write_text(_proxies_yaml(clash_count), encoding="utf-8")


def _check_settings(tmp_path: Path) -> Settings:
    return Settings(input_dir=tmp_path, output_dir=tmp_path / "out")


def test_check_missing_generated_file_blocks(tmp_path, capsys):
    rc = cli_module.check_artifacts(_check_settings(tmp_path), environ={}, baseline_texts={})
    assert rc == 1
    err = capsys.readouterr().err
    assert "::error::" in err and "list.meta.yml" in err and "list.yml" in err


def test_check_corrupt_yaml_blocks(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "list.meta.yml").write_text("proxies: [unclosed\n", encoding="utf-8")
    (out / "list.yml").write_text(_proxies_yaml(3), encoding="utf-8")
    rc = cli_module.check_artifacts(_check_settings(tmp_path), environ={}, baseline_texts={})
    assert rc == 1
    assert "YAML 损坏" in capsys.readouterr().err


def test_check_drop_over_half_only_warns(tmp_path, capsys):
    _write_artifacts(tmp_path / "out", meta_count=1, clash_count=1)
    baseline = {"list.meta.yml": _proxies_yaml(4), "list.yml": _proxies_yaml(4)}
    summary = tmp_path / "summary.md"
    rc = cli_module.check_artifacts(
        _check_settings(tmp_path),
        environ={"GITHUB_STEP_SUMMARY": str(summary)},
        baseline_texts=baseline,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "::warning::" in out and "下降超过 50%" in out
    text = summary.read_text(encoding="utf-8")
    assert "节点规模（上一版 -> 本次）" in text
    assert "- list.meta.yml: 4 -> 1" in text
    assert "- list.yml: 4 -> 1" in text


def test_check_missing_baseline_only_warns(tmp_path, capsys):
    _write_artifacts(tmp_path / "out", meta_count=2, clash_count=2)
    rc = cli_module.check_artifacts(_check_settings(tmp_path), environ={}, baseline_texts={})
    assert rc == 0
    assert "无上一版基线" in capsys.readouterr().out


def test_check_corrupt_baseline_only_warns(tmp_path, capsys):
    _write_artifacts(tmp_path / "out", meta_count=2, clash_count=2)
    baseline = {"list.meta.yml": "proxies: [broken\n", "list.yml": _proxies_yaml(2)}
    rc = cli_module.check_artifacts(
        _check_settings(tmp_path), environ={}, baseline_texts=baseline
    )
    assert rc == 0
    assert "基线 YAML 损坏" in capsys.readouterr().out


def test_check_growth_is_quiet_success(tmp_path, capsys):
    _write_artifacts(tmp_path / "out", meta_count=5, clash_count=5)
    baseline = {"list.meta.yml": _proxies_yaml(2), "list.yml": _proxies_yaml(2)}
    rc = cli_module.check_artifacts(
        _check_settings(tmp_path), environ={}, baseline_texts=baseline
    )
    assert rc == 0
    assert "::warning::" not in capsys.readouterr().out


def test_main_check_dispatch(monkeypatch, tmp_path, capsys):
    _write_artifacts(tmp_path / "out", meta_count=2, clash_count=2)
    _captured, _holder, _settings = _install(monkeypatch, tmp_path)
    monkeypatch.setattr(
        cli_module, "_git_show_head", lambda _dir, _rel: _proxies_yaml(2)
    )
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    assert cli_module.main(["check"]) == 0
    assert "- list.meta.yml: 2 -> 2" in (tmp_path / "summary.md").read_text(encoding="utf-8")
    # sanity: the fake clock helper itself returns aware local time
    assert cli_module._clock().tzinfo is not None
    assert cli_module._clock().astimezone(timezone.utc) is not None
