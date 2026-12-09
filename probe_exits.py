"""本地实测版节点列表（probe_exits）：按真实出口归属重命名节点。

设计见 docs/local-verified-exit-design.md。本文件按六层单文件组织：
① CONFIG ② 服务器解析 ③ 探测引擎 ④ 归属决策 ⑤ 命名 ⑥ 输出构建。
本任务仅落地 ① 的 CONFIG 区、CLI 解析与输入加载骨架，main 仅打印
input 计数；后续任务逐层补全。
"""

import argparse
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

import yaml

# ── ① 配置层 CONFIG（设计 §10，键与默认值逐字对应设计表）──
CONFIG = {
    "INPUT_META": "list.meta.yml",
    "INPUT_CLASH": "list.yml",
    "OUTPUT_META": "list.verified.meta.yml",
    "OUTPUT_CLASH": "list.verified.yml",
    "OUTPUT_TXT": "list.verified.txt",
    "MIHOMO_BIN": "tools/bin/mihomo.exe",
    # 锁定具体版本（含架构），禁止 latest；升级须走阶段 1 样本复验。
    "MIHOMO_VERSION": "v1.19.34-windows-amd64",
    "GEOIP_DB": "tools/geoip/GeoLite2-Country.mmdb",
    "CONCURRENCY": 20,
    "TIMEOUT_SEC": 8,
    "PROBE_ATTEMPTS": 1,
    "TRACE_URL": "https://www.cloudflare.com/cdn-cgi/trace",
    "BASE_PORT": 18000,
    # 12 国占位（源：fetch_config.yml categories_disp，TW 旗帜已按 §8.2
    # 校对为 🇹🇼，不沿用轨道 A 的 🇨🇳 台湾笔误）；Task 4 补全并校对。
    "COUNTRY_NAMES": {
        "JP": "🇯🇵 日本",
        "US": "🇺🇸 美国",
        "HK": "🇭🇰 香港",
        "TW": "🇹🇼 台湾",
        "SG": "🇸🇬 新加坡",
        "CA": "🇨🇦 加拿大",
        "FR": "🇫🇷 法国",
        "GB": "🇬🇧 英国",
        "KR": "🇰🇷 韩国",
        "DE": "🇩🇪 德国",
        "CN": "🇨🇳 中国",
        "RU": "🇷🇺 俄罗斯",
    },
}

# ── ② 服务器解析层 ServerGeoResolver（设计 §7）：server → 服务器国家码 ──


class ServerGeoResolver:
    """由 `server` 字段得到服务器国家码：IP 字面量直查，域名解析全部 A/AAAA 后查库。

    库缺失/损坏/geoip2 缺包时 `available=False`，`resolve` 恒返回 None（不中断整轮）。
    单 IP 查库失败（真实 `AddressNotFoundError`、假 reader 的 `KeyError`）只跳过该 IP；
    域名解析失败返回 None；结果码一律过 `normalize_country`。
    """

    def __init__(self, db_path: str, getaddrinfo=socket.getaddrinfo, reader_factory=None):
        self._getaddrinfo = getaddrinfo
        self._reader = None
        self.available = False
        try:
            if reader_factory is not None:
                self._reader = reader_factory(db_path)
            else:
                # geoip2 延迟导入：缺包时仅令 available=False，import 本模块不得崩溃。
                from geoip2.database import Reader

                self._reader = Reader(db_path)
        except Exception:
            self._reader = None
            self.available = False
            return
        self.available = self._reader is not None

    def _lookup_country(self, ip: str) -> str | None:
        """查单个 IP 的国家码；查库抛错 / iso_code 为空或非法均计无结果（None）。"""
        try:
            iso_code = self._reader.country(ip).country.iso_code
        except Exception:
            return None
        return normalize_country(iso_code)

    def resolve(self, server: str) -> str | None:
        """解析单个 server：国家集合大小为 1 返回该国，0 或多国冲突返回 None。"""
        if not self.available:
            return None
        host = server.strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            ipaddress.ip_address(host)
        except ValueError:
            ips = self._resolve_domain(host)
        else:
            ips = [host]
        countries = set()
        for ip in ips:
            code = self._lookup_country(ip)
            if code is not None:
                countries.add(code)
        if len(countries) == 1:
            return next(iter(countries))
        return None

    def _resolve_domain(self, host: str) -> list[str]:
        """域名 → 全部 A/AAAA 的 IP 列表（保序去重）；解析本身失败返回空列表。"""
        try:
            infos = self._getaddrinfo(host, None)
        except Exception:
            return []
        ips: list[str] = []
        for info in infos or []:
            try:
                ip = info[4][0]
            except Exception:
                continue
            if ip not in ips:
                ips.append(ip)
        return ips

    def resolve_many(self, servers: list[str]) -> list[str | None]:
        """并发解析多 server，保序返回，线程数上限为 CONFIG["CONCURRENCY"]。"""
        if not servers:
            return []
        with ThreadPoolExecutor(max_workers=CONFIG["CONCURRENCY"]) as executor:
            return list(executor.map(self.resolve, servers))


# ── ④ 归属决策层（设计 §5）：纯函数，无 I/O、无时间依赖 ──


@dataclass
class ProbeResult:
    ok: bool
    exit_ip: str | None
    exit_country: str | None
    reason: str


@dataclass
class Attribution:
    country_code: str | None
    source: Literal["exit", "server", "unknown"]


# 附录 A 别名表：trace 与 GeoIP 两路共用此一规范化函数，禁止两处各写别名。
_COUNTRY_ALIASES = {"UK": "GB"}


def normalize_country(code: str | None) -> str | None:
    """规范化国家码：None→None；strip+upper；别名映射；非二字 A-Z→None。"""
    if code is None:
        return None
    normalized = code.strip().upper()
    if normalized in _COUNTRY_ALIASES:
        return _COUNTRY_ALIASES[normalized]
    if len(normalized) != 2 or not all("A" <= ch <= "Z" for ch in normalized):
        return None
    return normalized


class AttributionResolver:
    """按设计 §5.2 全表决策归属：exit 优先，其次 server，最后 unknown。"""

    @staticmethod
    def decide(probe: ProbeResult, server_country: str | None) -> Attribution:
        # §5.1 约定 exit_country 已由生产者规范化，此处原样取值、不回退。
        if probe.ok:
            return Attribution(probe.exit_country, "exit")
        if server_country is not None:
            return Attribution(server_country, "server")
        return Attribution(None, "unknown")


def load_inputs(meta_path: str, clash_path: str) -> tuple[dict, dict]:
    """读取轨道 A 产出的 list.meta.yml 与 list.yml，返回 (meta, clash)。"""
    with open(meta_path, encoding="utf-8") as f:
        meta = yaml.safe_load(f)
    with open(clash_path, encoding="utf-8") as f:
        clash = yaml.safe_load(f)
    return meta, clash


def parse_args(argv) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="本地实测版节点列表：按真实出口归属重命名节点（骨架阶段仅打印 input 计数）"
    )
    parser.add_argument(
        "--limit", type=int, default=None,
        help="仅处理前 N 个节点（默认全量）",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="只打印映射与对账、不写文件",
    )
    parser.add_argument(
        "--meta", default=CONFIG["INPUT_META"],
        help=f"Meta 输入路径覆盖（默认 {CONFIG['INPUT_META']}）",
    )
    parser.add_argument(
        "--clash", default=CONFIG["INPUT_CLASH"],
        help=f"Clash 输入路径覆盖（默认 {CONFIG['INPUT_CLASH']}）",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    meta, _clash = load_inputs(args.meta, args.clash)
    print(f"input={len(meta.get('proxies') or [])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
