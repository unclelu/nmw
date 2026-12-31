# -*- coding: utf-8 -*-
"""本地验证自动化副本（autorun.py）的离线测试。"""
from __future__ import annotations

import importlib.util
import logging
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AUTO_PATH = ROOT / "autorun.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("trigger_auto_under_test", AUTO_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert r.returncode == 0, f"git {args} failed: {r.stderr}"
    return r.stdout.strip()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _run_dict(run_id: int, created: str, status: str = "in_progress", conclusion=None, event: str = "workflow_dispatch"):
    return {"id": run_id, "created_at": created, "status": status, "conclusion": conclusion, "event": event}



class Repos:
    def __init__(self, bare: Path, seed: Path, dedicated: Path):
        self.bare = bare
        self.seed = seed
        self.dedicated = dedicated


def _build_repos(tmp_path: Path, *, verified_on_remote: bool = False) -> Repos:
    bare = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    dedicated = tmp_path / "nwclone"
    subprocess.run(["git", "init", "--bare", "-b", "master", str(bare)], check=True, capture_output=True)
    seed.mkdir()
    _git(seed, "init", "-b", "master")
    _git(seed, "config", "user.name", "Seed")
    _git(seed, "config", "user.email", "seed@example.com")
    _write(seed / "list.meta.yml", "skeleton v1\n")
    _write(seed / "list.txt", "nodes v1\n")
    _write(seed / "list.yml", "nodes: v1\n")
    for name in mod.VERIFIED_FILES:
        _write(seed / name, "verified v0 placeholder\n")
    _write(seed / ".gitignore", "tools/\n")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "seed skeleton v1")
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "origin", "master")
    if verified_on_remote:
        for name in mod.VERIFIED_FILES:
            _write(seed / name, f"{name} for skeleton v1\n")
        _git(seed, "add", "-A")
        _git(seed, "commit", "-m", "feat(verified): regenerate outputs")
        _git(seed, "push", "origin", "master")
    subprocess.run(["git", "clone", str(bare), str(dedicated)], check=True, capture_output=True)
    _git(dedicated, "config", "user.name", "Auto Verify")
    _git(dedicated, "config", "user.email", "auto@example.com")
    origin_url = _git(dedicated, "remote", "get-url", "origin")
    _write(dedicated / mod.MARKER_FILE, f"本地验证专用克隆，禁止人工改动\norigin: {origin_url}\n")
    _write(dedicated / "tools" / "bin" / "mihomo.exe", "fake-mihomo")
    _write(dedicated / "tools" / "geoip" / "GeoLite2-Country.mmdb", "fake-geoip")
    return Repos(bare, seed, dedicated)


def _advance_seed_skeleton(repos: Repos, version: str) -> None:
    _write(repos.seed / "list.meta.yml", f"skeleton {version}\n")
    _git(repos.seed, "add", "-A")
    _git(repos.seed, "commit", "-m", f"skeleton {version}")
    _git(repos.seed, "push", "origin", "master")


def _make_fake_probe(calls: list, repos: Repos | None = None, *, advance_on_first: str | None = None):
    def fake_execute_probe(repo_dir):
        calls.append(1)
        if advance_on_first is not None and len(calls) == 1 and repos is not None:
            _advance_seed_skeleton(repos, advance_on_first)
        skeleton = Path(repo_dir, "list.meta.yml").read_text(encoding="utf-8").strip()
        for name in mod.VERIFIED_FILES:
            _write(Path(repo_dir, name), f"{name} for {skeleton}\n")
        output = "验证输入节点数: 3（出口归属 1，服务器归属 1，未知归属 1）\nGeoIP 数据库: ok"
        return mod.ProbeOutcome(returncode=0, output=output, unknown_count=mod.parse_unknown_count(output), timed_out=False)

    return fake_execute_probe


def _patch_round_api(monkeypatch, probe) -> None:
    monkeypatch.setattr(mod, "trigger_workflow", lambda token: True)
    monkeypatch.setattr(mod, "wait_for_run", lambda *a, **k: "success")
    monkeypatch.setattr(mod, "execute_probe", probe)


# 纯函数与零参数

def test_parse_unknown_count_from_reconciliation_line():
    line = "验证输入节点数: 520（出口归属 400，服务器归属 100，未知归属 20）"
    assert mod.parse_unknown_count(line) == 20

def test_parse_unknown_count_missing_returns_none():
    assert mod.parse_unknown_count("nothing here") is None

def test_parse_github_time_zulu():
    dt = mod.parse_github_time("2026-01-01T08:00:00Z")
    assert dt.hour == 8 and dt.utcoffset().total_seconds() == 0

def test_auto_script_has_no_cli_parameters():
    src = AUTO_PATH.read_text(encoding="utf-8")
    for flag in ("add_argument", "parse_args", "--repo-dir", "--no-verify", "--force-probe", "--proxy", "--once", "--workflow", "--interval-hours"):
        assert flag not in src, flag

def test_seconds_until_due_cases():
    assert mod._seconds_until_due(None, 1000.0) == 0.0
    assert mod._seconds_until_due(1000.0 - mod.INTERVAL_SECONDS - 5, 1000.0) == 0.0
    assert mod._seconds_until_due(1000.0, 1000.0) == mod.INTERVAL_SECONDS

def test_next_wake_anchors_to_last_dispatch_after_restart():
    # 重启场景：本轮启动时刻已经漂移，唤醒时刻应对齐上次派发+间隔（到期时刻）。
    now = 100_000.0
    last_dispatch = now - 900.0
    round_start = now - 18.0
    assert mod._next_wake_ts(round_start, last_dispatch, now) == last_dispatch + mod.INTERVAL_SECONDS


def test_next_wake_after_dispatch_round_anchors_to_dispatch():
    now = 100_000.0
    assert mod._next_wake_ts(now - 30.0, now - 5.0, now) == (now - 5.0) + mod.INTERVAL_SECONDS


def test_next_wake_without_anchor_falls_back_to_round_start():
    now = 100_000.0
    assert mod._next_wake_ts(now - 10.0, None, now) == (now - 10.0) + mod.INTERVAL_SECONDS


def test_next_wake_overdue_anchor_does_not_busy_loop():
    # 派发失败不记锚点、上次派发已过期时到期时刻已过，回退本轮启动+间隔而非立即重试。
    now = 100_000.0
    overdue = now - mod.INTERVAL_SECONDS - 60.0
    assert mod._next_wake_ts(now - 10.0, overdue, now) == (now - 10.0) + mod.INTERVAL_SECONDS


def test_dispatch_state_roundtrip(tmp_path, monkeypatch):
    p = tmp_path / "state.txt"
    monkeypatch.setattr(mod, "STATE_PATH", p)
    assert mod._load_last_dispatch_at() is None
    mod._save_last_dispatch_at(123.5)
    assert mod._load_last_dispatch_at() == 123.5

def test_get_token_prefers_hardcoded(monkeypatch):
    monkeypatch.setattr(mod, "HARDCODED_TOKEN", "test-hardcoded-token")
    monkeypatch.setenv("GITHUB_PAT", "env-token")
    assert mod.get_token() == "test-hardcoded-token"
    monkeypatch.setattr(mod, "HARDCODED_TOKEN", "")
    assert mod.get_token() == "env-token"

def test_normalize_remote_url():
    assert mod.normalize_remote_url("https://github.com/x/y.git/") == mod.normalize_remote_url("https://github.com/x/y")


# 专用克隆 git 辅助

def test_identity_check_match_and_mismatch(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    ok, reason = mod.verify_clone_identity(repos.dedicated)
    assert ok, reason
    _write(repos.dedicated / mod.MARKER_FILE, "origin: https://example.invalid/other.git\n")
    ok, reason = mod.verify_clone_identity(repos.dedicated)
    assert not ok and "标记" in reason or "远端" in reason

def test_workspace_issues_clean_dirty_and_stray(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    assert mod.workspace_issues(repos.dedicated) == []
    _write(repos.dedicated / "list.txt", "dirty\n")
    issues = mod.workspace_issues(repos.dedicated)
    assert any("list.txt" in i for i in issues)

def test_prepare_restores_dirty_verified_files_and_continues(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)
    for name in mod.VERIFIED_FILES:
        _write(repos.dedicated / name, "interrupted round leftover\n")
    result = mod.prepare_clone(repos.dedicated)
    assert result.status == "already_verified"
    assert mod.workspace_issues(repos.dedicated) == []

def test_skeleton_and_last_verified_blob(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)
    blob = mod.skeleton_blob(repos.dedicated, "HEAD")
    assert blob
    assert mod.last_verified_parent_blob(repos.dedicated) == blob

def test_reset_preserves_untracked_assets(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    for name in mod.VERIFIED_FILES:
        _write(repos.dedicated / name, "local verified change\n")
    _git(repos.dedicated, "add", "--", *mod.VERIFIED_FILES)
    _git(repos.dedicated, "commit", "-m", "local verified only")
    assert len(mod.ahead_commits(repos.dedicated)) == 1
    mod.reset_to_remote(repos.dedicated)
    assert mod.ahead_commits(repos.dedicated) == []
    assert (repos.dedicated / "tools" / "bin" / "mihomo.exe").exists()
    assert (repos.dedicated / mod.MARKER_FILE).exists()

def test_prepare_redundant_local_commit_discarded(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)
    for name in mod.VERIFIED_FILES:
        _write(repos.dedicated / name, "duplicate verified\n")
    _git(repos.dedicated, "add", "--", *mod.VERIFIED_FILES)
    _git(repos.dedicated, "commit", "-m", "duplicate verified")
    result = mod.prepare_clone(repos.dedicated)
    assert result.status == "redundant_done"
    assert mod.ahead_commits(repos.dedicated) == []

def test_prepare_existing_commit_ready_to_push(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)
    _advance_seed_skeleton(repos, "v2")
    _git(repos.dedicated, "fetch", "origin", "master")
    _git(repos.dedicated, "reset", "--hard", "origin/master")
    _write(repos.dedicated / mod.MARKER_FILE, (repos.dedicated / mod.MARKER_FILE).read_text(encoding="utf-8"))
    for name in mod.VERIFIED_FILES:
        _write(repos.dedicated / name, f"{name} for skeleton v2\n")
    _git(repos.dedicated, "add", "--", *mod.VERIFIED_FILES)
    _git(repos.dedicated, "commit", "-m", "pending verified")
    result = mod.prepare_clone(repos.dedicated)
    assert result.status == "existing_commit"


# 等待抓取运行

def test_wait_for_run_detects_skeleton_change(monkeypatch):
    clock = FakeClock()
    sequence = iter(["blob-old", "blob-old", "blob-new"])
    monkeypatch.setattr(mod, "fetch_remote_skeleton", lambda repo_dir: next(sequence))
    outcome = mod.wait_for_run(
        old_skeleton_blob="blob-old", repo_dir=Path("unused"), deadline_seconds=100000, poll_seconds=45,
        monotonic=clock.monotonic, sleep=clock.sleep)
    assert outcome == "skeleton_changed"

def test_wait_for_run_tolerates_fetch_failure_then_detects(monkeypatch):
    clock = FakeClock()
    sequence = iter([None, "blob-old", "blob-new"])
    monkeypatch.setattr(mod, "fetch_remote_skeleton", lambda repo_dir: next(sequence))
    outcome = mod.wait_for_run(
        old_skeleton_blob="blob-old", repo_dir=Path("unused"), deadline_seconds=100000, poll_seconds=45,
        monotonic=clock.monotonic, sleep=clock.sleep)
    assert outcome == "skeleton_changed"

def test_wait_for_run_timeout(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(mod, "fetch_remote_skeleton", lambda repo_dir: "blob-old")
    outcome = mod.wait_for_run(
        old_skeleton_blob="blob-old", repo_dir=Path("unused"), deadline_seconds=90, poll_seconds=45,
        monotonic=clock.monotonic, sleep=clock.sleep)
    assert outcome == "timeout"


# 子进程终止与端口

def test_kill_process_tree_terminates_child():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert mod.kill_process_tree(proc.pid)
        proc.wait(timeout=10)
        assert proc.poll() is not None
    finally:
        if proc.poll() is None:
            proc.kill()

def test_execute_probe_timeout_kills_child(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "_probe_command", lambda: [sys.executable, "-c", "import time; time.sleep(30)"])
    monkeypatch.setattr(mod, "PROBE_TIMEOUT_SECONDS", 1)
    start = time.monotonic()
    outcome = mod.execute_probe(tmp_path)
    assert outcome.timed_out
    assert time.monotonic() - start < 15

def test_ports_in_use_detects_bound_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    try:
        assert port in mod.ports_in_use(base=port, count=1)
    finally:
        sock.close()


# 整轮编排（离线：假验证执行器与假接口，真实本地裸仓）

def test_full_round_pushes_verified_for_new_skeleton(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls))
    code = mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated)
    assert code == 0
    assert len(calls) == 1
    bare_tip_files = subprocess.run(["git", "-C", str(repos.bare), "show", "HEAD:list.verified.txt"], capture_output=True, text=True, encoding="utf-8").stdout
    assert "skeleton v1" in bare_tip_files

def test_full_round_skips_when_already_verified(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)
    def forbidden_probe(repo_dir):
        raise AssertionError("probe must not run when skeleton already verified")
    _patch_round_api(monkeypatch, forbidden_probe)
    assert mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated) == 0

def test_full_round_dirty_clone_stops(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    _write(repos.dedicated / "list.txt", "dirty\n")
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls))
    assert mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated) == 3
    assert calls == []

def test_full_round_wrong_marker_stops_before_touching_clone(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    _write(repos.dedicated / mod.MARKER_FILE, "origin: https://example.invalid/wrong.git\n")
    head_before = _git(repos.dedicated, "rev-parse", "HEAD")
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls))
    assert mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated) == 3
    assert _git(repos.dedicated, "rev-parse", "HEAD") == head_before
    assert calls == []

def test_full_round_expired_skeleton_reverified_once(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls, repos, advance_on_first="v2"))
    code = mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated)
    assert code == 0
    assert len(calls) == 2
    bare_tip = subprocess.run(["git", "-C", str(repos.bare), "show", "HEAD:list.verified.txt"], capture_output=True, text=True, encoding="utf-8").stdout
    assert "skeleton v2" in bare_tip

def test_full_round_geoip_missing_warns_but_pushes(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    (repos.dedicated / "tools" / "geoip" / "GeoLite2-Country.mmdb").unlink()
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls))
    with caplog.at_level(logging.WARNING):
        code = mod.run_one_round(mod.RoundState(), repo_dir=repos.dedicated)
    assert code == 0
    assert "GeoIP" in caplog.text

def test_main_lock_conflict_returns_3(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "LOG_PATH", tmp_path / "trigger.log")
    monkeypatch.setattr(mod, "LOCK_PATH", tmp_path / "trigger.lock")
    handle = mod.acquire_single_instance_lock()
    assert handle is not None
    try:
        assert mod.main() == 3
    finally:
        mod.release_single_instance_lock(handle)

def test_setup_logging_creates_rotating_file(tmp_path, monkeypatch):
    log_path = tmp_path / "trigger.log"
    mod.setup_logging(log_path)
    mod.logger.warning("sample warning")
    for handler in mod.logger.handlers:
        handler.flush()
    assert "sample warning" in log_path.read_text(encoding="utf-8")


def test_describe_error_text_translates_common_network_errors():
    assert "连接被中途掐断" in mod._describe_error_text(
        "<urlopen error EOF occurred in violation of protocol (_ssl.c:997)>")
    assert "TLS 握手失败" in mod._describe_error_text(
        "schannel: failed to receive handshake, SSL/TLS connection failed")
    assert "拒绝连接" in mod._describe_error_text("Connection refused")
    assert "域名解析失败" in mod._describe_error_text("Could not resolve host: github.com")
    assert mod._describe_error_text("some totally different problem") == ""


def test_run_git_failure_message_is_chinese(monkeypatch):
    fake = subprocess.CompletedProcess(
        args=["git"], returncode=128, stdout="",
        stderr="fatal: unable to access 'https://github.com/unclelu/nmw.git/': "
               "schannel: failed to receive handshake, SSL/TLS connection failed",
    )
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **kw: fake)
    with pytest.raises(mod.GitCommandError) as excinfo:
        mod.run_git(["fetch", "origin", "master"], "d:/nwm/repo", network=False)
    message = str(excinfo.value)
    assert "返回码 128" in message
    assert "TLS 握手失败" in message


def test_fetch_remote_retries_transient_failures(tmp_path, monkeypatch):
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] < 3:
            raise mod.GitCommandError("git fetch 失败（返回码 128）: TLS 握手失败")

    monkeypatch.setattr(mod, "run_git", flaky)
    monkeypatch.setattr(mod.time, "sleep", lambda seconds: None)
    assert mod.fetch_remote(tmp_path) is True
    assert calls["n"] == 3


def test_fetch_remote_gives_up_after_three_tries(tmp_path, monkeypatch):
    calls = {"n": 0}

    def always_fail(*args, **kwargs):
        calls["n"] += 1
        raise mod.GitCommandError("git fetch 失败（返回码 128）: TLS 握手失败")

    monkeypatch.setattr(mod, "run_git", always_fail)
    monkeypatch.setattr(mod.time, "sleep", lambda seconds: None)
    assert mod.fetch_remote(tmp_path) is False
    assert calls["n"] == 3


def test_full_round_without_dispatch_still_verifies_locally(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path)
    calls = []
    _patch_round_api(monkeypatch, _make_fake_probe(calls))
    triggered = {"n": 0}

    def counting_trigger(token):
        triggered["n"] += 1
        return True

    def forbidden_wait(*args, **kwargs):
        raise AssertionError("must not wait when dispatch is skipped")

    monkeypatch.setattr(mod, "trigger_workflow", counting_trigger)
    monkeypatch.setattr(mod, "wait_for_run", forbidden_wait)
    state = mod.RoundState()
    code = mod.run_one_round(state, repo_dir=repos.dedicated, allow_dispatch=False)
    assert code == 0
    assert triggered["n"] == 0
    assert len(calls) == 1
    assert state.last_dispatch_at is None


def test_full_round_dispatch_success_records_dispatch_time(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)

    def forbidden_probe(repo_dir):
        raise AssertionError("probe must not run when skeleton already verified")

    _patch_round_api(monkeypatch, forbidden_probe)
    state = mod.RoundState()
    assert mod.run_one_round(state, repo_dir=repos.dedicated) == 0
    assert state.last_dispatch_at is not None
    assert abs(state.last_dispatch_at - time.time()) < 60


def test_full_round_dispatch_failure_does_not_record_anchor(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_PROXY", "")
    repos = _build_repos(tmp_path, verified_on_remote=True)

    def forbidden_probe(repo_dir):
        raise AssertionError("probe must not run when skeleton already verified")

    _patch_round_api(monkeypatch, forbidden_probe)
    monkeypatch.setattr(mod, "trigger_workflow", lambda token: False)
    state = mod.RoundState()
    assert mod.run_one_round(state, repo_dir=repos.dedicated) == 0
    assert state.last_dispatch_at is None
    assert state.dispatch_failures == 1


def _run_main_first_round(monkeypatch, tmp_path, last_dispatch_ts):
    monkeypatch.setattr(mod, "LOG_PATH", tmp_path / "trigger.log")
    monkeypatch.setattr(mod, "LOCK_PATH", tmp_path / "trigger.lock")
    monkeypatch.setattr(mod, "STATE_PATH", tmp_path / "state.txt")
    if last_dispatch_ts is not None:
        mod._save_last_dispatch_at(last_dispatch_ts)
    monkeypatch.setattr(mod, "get_token", lambda: "fake-token")
    seen = {}

    def fake_round(state=None, allow_dispatch=True):
        seen["allow_dispatch"] = allow_dispatch
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "run_one_round", fake_round)
    assert mod.main() == 0
    return seen


def test_main_recent_dispatch_runs_local_round_without_dispatch(tmp_path, monkeypatch):
    seen = _run_main_first_round(monkeypatch, tmp_path, time.time())
    assert seen["allow_dispatch"] is False


def test_main_old_dispatch_runs_normal_round(tmp_path, monkeypatch):
    seen = _run_main_first_round(monkeypatch, tmp_path, 0.0)
    assert seen["allow_dispatch"] is True
