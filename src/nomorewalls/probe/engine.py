"""Probe engine: mihomo subprocess listeners + trace requests via HttpClient."""

import logging
import socket
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from nomorewalls.domain.capabilities import substitute_placeholder_uuid
from nomorewalls.infra.net import (
    HttpConnectError,
    HttpRequestError,
    HttpStatusError,
    HttpTimeoutError,
)
from nomorewalls.infra.yamlio import clean_string_fields, dump_yaml
from nomorewalls.probe.attribution import ProbeResult, normalize_country
from nomorewalls.settings import Settings

__all__ = [
    "ProbeEngine",
    "ProbeResult",
    "build_mihomo_config",
    "classify_reason",
    "parse_trace",
]

READY_TIMEOUT_SEC = 30.0
_LOG_TAIL_BYTES = 64 * 1024
_LOG_TAIL_CHARS = 2000

logger = logging.getLogger(__name__)

Requester = Callable[[str, int, float], str]


def _mihomo_log_tail(log_path: str | Path | None, limit: int = _LOG_TAIL_CHARS) -> str:
    """Return the last ``limit`` chars read from the log tail (last 64 KB)."""
    if not log_path:
        return ""
    try:
        path = Path(log_path)
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - _LOG_TAIL_BYTES))
            text = handle.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text[-limit:] if text else ""


def build_mihomo_config(nodes: Sequence[Mapping[str, Any]], base_port: int) -> dict[str, Any]:
    """Build a fresh mihomo config dict aliasing nodes to probe-NNNN listeners."""
    proxies: list[dict[str, Any]] = []
    listeners: list[dict[str, Any]] = []
    for index, node in enumerate(nodes):
        alias = f"probe-{index:04d}"
        copied = clean_string_fields(substitute_placeholder_uuid(node))
        copied["name"] = alias
        proxies.append(copied)
        listeners.append(
            {
                "name": alias,
                "type": "socks",
                "port": base_port + index,
                "listen": "127.0.0.1",
                "proxy": alias,
            }
        )
    return {"allow-lan": False, "proxies": proxies, "listeners": listeners}


def parse_trace(text: str) -> ProbeResult:
    ip: str | None = None
    country: str | None = None
    ok = False
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        value = value.strip()
        if key == "ip" and value:
            ip = value
        elif key == "loc":
            country = normalize_country(value or None)
    if ip is not None and country is not None:
        ok = True
    else:
        ip, country = None, None
    return ProbeResult(ok, ip, country, "" if ok else "parse")


def _classify_reason(exc: BaseException) -> str:
    if isinstance(exc, HttpTimeoutError):
        return "timeout"
    if isinstance(exc, HttpStatusError):
        return "http"
    if isinstance(exc, HttpConnectError):
        return "connect"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionError):
        return "connect"
    if isinstance(exc, ValueError):
        return "parse"
    return "protocol"


classify_reason = _classify_reason


class ProbeEngine:
    """Spawn mihomo with one socks listener per node and probe each via trace."""

    def __init__(
        self,
        settings: Settings | None = None,
        http_client: Any | None = None,
        clock: Callable[[], Any] | None = None,
        *,
        requester: Requester | None = None,
        popen: Callable[..., Any] | None = None,
    ) -> None:
        self.settings = settings if settings is not None else Settings()
        self.http_client = http_client
        self.clock = clock
        self._requester = requester
        self._popen = popen if popen is not None else subprocess.Popen

    def _resolve_mihomo_bin(self) -> str:
        raw = str(self.settings.mihomo_bin)
        path = Path(raw)
        if path.is_absolute():
            return raw
        candidate = Path(self.settings.input_dir) / path
        return str(candidate) if candidate.exists() else raw

    def _probe_port(self, port: int) -> ProbeResult:
        timeout = float(getattr(self.settings, "probe_timeout", 8.0))
        attempts = int(getattr(self.settings, "probe_attempts", 1) or 1)
        trace_url = str(getattr(self.settings, "trace_url", ""))
        last = ProbeResult(False, None, None, "protocol")
        for _ in range(max(1, attempts)):
            try:
                if self._requester is not None:
                    text = self._requester(trace_url, port, timeout)
                else:
                    if self.http_client is None:
                        raise HttpRequestError("ProbeEngine requires an HttpClient")
                    proxy = f"socks5h://127.0.0.1:{port}"
                    response = self.http_client.get(
                        trace_url,
                        timeout=timeout,
                        proxies={"http": proxy, "https": proxy},
                    )
                    response.raise_for_status()
                    text = str(response.text)
            except Exception as exc:
                last = ProbeResult(False, None, None, _classify_reason(exc))
                continue
            last = parse_trace(text)
            if last.ok:
                return last
        return last

    @staticmethod
    def _wait_ready(
        proc: Any,
        ports: int | Sequence[int],
        log_path: str | Path | None = None,
        *,
        timeout_sec: float = READY_TIMEOUT_SEC,
        poll_interval: float = 0.1,
        connect_timeout: float = 0.5,
    ) -> None:
        port_list = [ports] if isinstance(ports, int) else list(ports)
        pending = list(port_list)
        deadline = time.monotonic() + timeout_sec
        while pending:
            returncode = proc.poll()
            if returncode is not None:
                raise RuntimeError(
                    "mihomo startup failed: process exited "
                    f"rc={returncode} before listeners ready: {_mihomo_log_tail(log_path)}"
                )
            still: list[int] = []
            for port in pending:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=connect_timeout):
                        pass
                except OSError:
                    still.append(port)
            pending = still
            if not pending:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"mihomo not ready: listener ports {pending} "
                    f"not accepting within {timeout_sec}s: {_mihomo_log_tail(log_path)}"
                )
            time.sleep(poll_interval)

    @staticmethod
    def _stop(proc: Any) -> None:
        # Best-effort shutdown: never raise into probe_all, but failures are
        # logged instead of swallowed so a leaked mihomo process is visible.
        try:
            if proc.poll() is not None:
                return
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                proc.wait(timeout=5)
        except Exception as exc:
            logger.warning("停止 mihomo 子进程失败（进程可能残留）: %r", exc)

    def probe_all(self, nodes: Sequence[Mapping[str, Any]]) -> list[ProbeResult]:
        if not nodes:
            return []
        base_port = int(getattr(self.settings, "probe_base_port", 18000))
        config = build_mihomo_config(nodes, base_port)
        ports = [base_port + index for index in range(len(nodes))]
        # 所有路径均由系统临时目录派生（绝对路径），全程不调用 os.chdir，
        # 因此调用方的工作目录不影响探针结果。
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config_path = tmp_path / "config.yml"
            config_path.write_text(dump_yaml(config), encoding="utf-8", newline="\n")
            log_path = tmp_path / "mihomo.log"
            with log_path.open("wb") as log_handle:
                proc = self._popen(
                    [self._resolve_mihomo_bin(), "-f", str(config_path)],
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                )
                try:
                    self._wait_ready(proc, ports, log_path)
                    workers = max(1, int(getattr(self.settings, "probe_workers", 20) or 1))
                    with ThreadPoolExecutor(max_workers=workers) as executor:
                        return list(executor.map(self._probe_port, ports))
                finally:
                    self._stop(proc)
