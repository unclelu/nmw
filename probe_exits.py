"""本地实测版节点列表（probe_exits）：按真实出口归属重命名节点。

设计见 docs/local-verified-exit-design.md。本文件按六层单文件组织：
① CONFIG ② 服务器解析 ③ 探测引擎 ④ 归属决策 ⑤ 命名 ⑥ 输出构建。
本任务仅落地 ① 的 CONFIG 区、CLI 解析与输入加载骨架，main 仅打印
input 计数；后续任务逐层补全。
"""

# Task 5 毒化样本验证结论（2026-12-09，mihomo v1.19.34，本机实测）：
# 样本：list.meta.yml 各 type 首样本 ss/vmess/vless/trojan/hysteria2/http/anytls/hysteria
#   + 本地构造 ssr 样本 1 个（现行产物无 ssr，字段经 mihomo -t 预检）；逐样本与整组同跑
#   ProbeEngine.probe_all，并以 mihomo -t -f 对每份配置做加载自检。
# 逐样本结果：hysteria2 ok→FR、anytls ok→HK；ss/vmess/vless/trojan/http/hysteria/ssr
#   均 ok=False reason=connect（节点已死/伪造样本无真实服务端，属预期内单节点失败）；
#   -t 逐样本 rc=0、整组（9 节点）rc=0。
# 整组结果：9 节点同配一次跑完，逐位结果与逐样本单独跑完全一致（FR/HK 两例仍 ok，其余
#   connect），无整配置拒绝、无邻位污染。
# 判定：单节点失败兜底成立——坏节点仅拖垮自身一条 listener，不拒整配置（设计 §6.1 假设成立）。

import argparse
import copy
import hashlib
import ipaddress
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

import requests
import yaml

from fetch import DEFAULT_UUID, Node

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
    # 12 国中文名（源：fetch_config.yml categories_disp 第 49–61 行，顺序一致；
    # 值只存中文名、不含旗帜，旗帜由 flag_for 算；TW 只存「台湾」→ 组装名
    # 🇹🇼 台湾，不沿用轨道 A 配置中 🇨🇳 台湾的笔误，见设计 §8.2）。
    "COUNTRY_NAMES": {
        "JP": "日本",
        "US": "美国",
        "HK": "香港",
        "TW": "台湾",
        "SG": "新加坡",
        "CA": "加拿大",
        "FR": "法国",
        "GB": "英国",
        "KR": "韩国",
        "DE": "德国",
        "CN": "中国",
        "RU": "俄罗斯",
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


# ── ③ 探测引擎层 ProbeEngine（设计 §6.1/§6.3）：单实例 mihomo 多 listener + trace 解析 ──
# Task 5 毒化样本验证结论见文件头登记（模块 docstring 之下）。

# 就绪轮询总时限（秒）：mihomo 加载数千节点也应在数秒内监听；超时抛 RuntimeError 指明阶段。
_MIHOMO_READY_TIMEOUT_SEC = 30


def build_mihomo_config(nodes: list[dict], base_port: int) -> dict:
    """构造单实例多 listener 拨测配置（设计 §6.1）。

    proxies 为输入节点深拷贝并改名为内部别名 probe-{i:04d}（调用方原 dict 不得被改）；
    listeners 每条 {name: 别名, type: socks, port: base_port+i, listen: 127.0.0.1,
    proxy: 别名}。实测（mihomo v1.19.34）：缺 listen 时运行时绑 0.0.0.0，故 listen
    为回环硬约束的实测必需键；顶层 allow-lan: false 一并置入作纵深防御。
    不含 TUN、不配控制端口、不开 LAN。
    """
    proxies = []
    listeners = []
    for i, node in enumerate(nodes):
        alias = f"probe-{i:04d}"
        copied = copy.deepcopy(node)
        copied["name"] = alias
        proxies.append(copied)
        listeners.append({
            "name": alias,
            "type": "socks",
            "port": base_port + i,
            "listen": "127.0.0.1",
            "proxy": alias,
        })
    return {"allow-lan": False, "proxies": proxies, "listeners": listeners}


def parse_trace(text: str) -> "ProbeResult":
    """解析 cloudflare trace 文本（ip=/loc= 两行）→ ProbeResult（设计 §6.3）。

    loc 缺失、或过 normalize_country 后为 None（非二字码/别名外非法码）→ 整体
    parse 失败；ip 缺失/为空同样 parse 失败。失败时 exit_ip/exit_country 均置
    None、reason="parse"（§5.1「仅 ok 时有值」，不半成功）。成功时 exit_country
    已规范化为二字码，exit_ip 为 ip 行原文（strip）。
    """
    fields = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    exit_ip = fields.get("ip") or None
    country = normalize_country(fields.get("loc"))
    if exit_ip is None or country is None:
        return ProbeResult(False, None, None, "parse")
    return ProbeResult(True, exit_ip, country, "")


def _default_requester(url: str, port: int, timeout: float) -> str:
    """默认拨测请求：经本机 socks5h listener 走代理取 trace 文本；HTTP 错误状态抛 HTTPError 供归类。"""
    proxy = f"socks5h://127.0.0.1:{port}"
    resp = requests.get(url, proxies={"http": proxy, "https": proxy}, timeout=timeout)
    resp.raise_for_status()
    return resp.text


def _classify_reason(exc: BaseException) -> str:
    """单节点异常 → reason（只允许 timeout/connect/http/protocol/parse 五值）。

    顺序要紧：requests.Timeout 先于 ConnectionError 判定——ConnectTimeout 同时是
    两者子类，须归 timeout。未归类的请求异常归 protocol。
    """
    if isinstance(exc, requests.Timeout):
        return "timeout"
    if isinstance(exc, requests.HTTPError):
        return "http"
    if isinstance(exc, requests.ConnectionError):
        return "connect"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionError):
        return "connect"
    if isinstance(exc, ValueError):
        return "parse"
    return "protocol"


class ProbeEngine:
    """单实例 mihomo 多 listener 并发拨测（设计 §6.1）。

    requester(url, port, timeout) -> str 可注入（单测/验证可用假请求器，默认 _default_requester）。
    """

    def __init__(self, requester=None):
        self._requester = requester if requester is not None else _default_requester

    def probe_all(self, nodes: list[dict]) -> list["ProbeResult"]:
        """对 nodes 逐个拨测并保序返回 ProbeResult 列表（与输入同序）。

        空节点直接返回 [] 不启子进程；临时目录写配置 → 子进程启 mihomo →
        轮询回环 listener 就绪（超时/子进程早退整轮抛 RuntimeError 并指明阶段）→
        线程池并发逐 listener 请求；finally 终止子进程并删临时目录。
        """
        if not nodes:
            return []
        base_port = CONFIG["BASE_PORT"]
        cfg = build_mihomo_config(nodes, base_port)
        with tempfile.TemporaryDirectory() as td:
            cfg_path = f"{td}/config.yml"
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(cfg, f, allow_unicode=True)
            proc = subprocess.Popen(
                [CONFIG["MIHOMO_BIN"], "-f", cfg_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                self._wait_ready(proc, base_port)
                with ThreadPoolExecutor(max_workers=CONFIG["CONCURRENCY"]) as executor:
                    return list(executor.map(
                        lambda i: self._probe_port(base_port + i), range(len(nodes))
                    ))
            finally:
                self._stop(proc)

    @staticmethod
    def _wait_ready(proc: subprocess.Popen, port: int) -> None:
        """轮询连接回环 listener 端口直至可接受连接；子进程早退或超时抛 RuntimeError 指明阶段。"""
        deadline = time.monotonic() + _MIHOMO_READY_TIMEOUT_SEC
        while True:
            rc = proc.poll()
            if rc is not None:
                raise RuntimeError(
                    f"mihomo startup failed: process exited rc={rc} before listener ready"
                )
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"mihomo not ready: listener port {port} not accepting "
                        f"within {_MIHOMO_READY_TIMEOUT_SEC}s"
                    )
                time.sleep(0.1)

    @staticmethod
    def _stop(proc: subprocess.Popen) -> None:
        """终止子进程：terminate→wait，超时 kill→wait；已退出则直接收尸。"""
        if proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass

    def _probe_port(self, port: int) -> "ProbeResult":
        """单 listener 按 PROBE_ATTEMPTS 次尝试拨测：首次 ok 即停；用尽时 reason 取最后一次归类。"""
        attempts = CONFIG["PROBE_ATTEMPTS"] or 1
        last = ProbeResult(False, None, None, "protocol")
        for _ in range(attempts):
            try:
                text = self._requester(CONFIG["TRACE_URL"], port, CONFIG["TIMEOUT_SEC"])
            except Exception as exc:  # 单节点失败不中断整轮，按类型归类（见 _classify_reason）
                last = ProbeResult(False, None, None, _classify_reason(exc))
                continue
            last = parse_trace(text)
            if last.ok:
                return last
        return last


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


# ── ⑤ 命名层（设计 §8）：模板、旗帜算法、显示名表、运行内规范键 node_key ──
# 国家码规范化在归属产生时已完成（设计 §8.2），本层不再修正大小写等。
def flag_for(code: str | None) -> str:
    """ISO 二字码 → 区域指示符旗帜（U+1F1E6 起偏移，不维护手工旗帜表）；None→🌐。"""
    if code is None:
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def display_name(code: str | None) -> str:
    """显示名：表内取中文名、表外取 ISO 码文本、None→未知。"""
    if code is None:
        return "未知"
    return CONFIG["COUNTRY_NAMES"].get(code, code)


def node_key(node: dict) -> str:
    """运行内规范键（设计 §8.3）：逐类型按 fetch.py Node.__hash__ 的 path/hashstr
    构造拼规范字符串，取 sha256 十六进制（唯一差别：不用内置 hash()）。

    缺失字段按 fetch 的 .get 默认值跳过（opts 类为 {}、字符串类为 ""、alpn 为 []）；
    server/port 缺失时以空串参与，保证键恒可计算，不学 fetch 异常回退到 url 哈希。
    """
    data = node
    ntype = data.get("type", "")
    path = ""
    if ntype == "vmess":
        net: str = data.get("network", "") or ""
        path = net + ":"
        if not net: pass
        elif net == "ws":
            opts = data.get("ws-opts", {}) or {}
            path += (opts.get("headers", {}) or {}).get("Host", "") or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "h2":
            opts = data.get("h2-opts", {}) or {}
            path += ",".join(opts.get("host", []) or [])
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += (data.get("grpc-opts", {}) or {}).get("grpc-service-name", "") or ""
    elif ntype == "ss":
        opts = data.get("plugin-opts", {}) or {}
        path = opts.get("host", "") or ""
        path += "/" + (opts.get("path", "") or "")
    elif ntype == "ssr":
        path = data.get("obfs-param", "") or ""
    elif ntype == "trojan":
        path = (data.get("sni", "") or "") + ":"
        net = data.get("network", "") or ""
        if not net: pass
        elif net == "ws":
            opts = data.get("ws-opts", {}) or {}
            path += (opts.get("headers", {}) or {}).get("Host", "") or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += (data.get("grpc-opts", {}) or {}).get("grpc-service-name", "") or ""
    elif ntype == "vless":
        path = (data.get("sni", "") or "") + ":"
        net = data.get("network", "") or ""
        if not net: pass
        elif net == "ws":
            opts = data.get("ws-opts", {}) or {}
            path += (opts.get("headers", {}) or {}).get("Host", "") or ""
            path += "/" + (opts.get("path", "") or "")
        elif net == "grpc":
            path += (data.get("grpc-opts", {}) or {}).get("grpc-service-name", "") or ""
    elif ntype == "hysteria2":
        path = (data.get("sni", "") or "") + ":"
        path += (data.get("obfs-password", "") or "") + ":"
    path += "@" + ",".join(data.get("alpn", []) or []) + "@" \
        + str(data.get("password", "") or "") + str(data.get("uuid", "") or "")
    server = data.get("server", "") or ""
    port = data.get("port", "")
    if port is None:
        port = ""
    hashstr = f"{ntype}:{server}:{port}:{path}"
    return hashlib.sha256(hashstr.encode("utf-8")).hexdigest()


def build_names(nodes: list[dict], attributions: list[Attribution]) -> list[str]:
    """在 Meta 全集上生成一次显示名表（设计 §8.1）：按 country_code 分组、组内排序键
    (server.lower(), port, type, node_key)，序号 f"{n:03d}" 从 1 起、同一国家组
    实测/未测共用一套；输出与输入节点同序。长度不一致立即抛错，禁止静默截断。
    """
    if len(nodes) != len(attributions):
        raise ValueError(
            f"nodes 与 attributions 长度不一致: {len(nodes)} != {len(attributions)}"
        )
    groups: dict[str | None, list[int]] = {}
    for idx, attr in enumerate(attributions):
        groups.setdefault(attr.country_code, []).append(idx)
    names: list[str] = [""] * len(nodes)
    for code, idxs in groups.items():
        ordered = sorted(
            idxs,
            key=lambda i: (
                str(nodes[i].get("server") or "").lower(),
                nodes[i].get("port") or 0,
                nodes[i].get("type") or "",
                node_key(nodes[i]),
            ),
        )
        for n, idx in enumerate(ordered, start=1):
            attr = attributions[idx]
            if attr.source == "unknown" or code is None:
                names[idx] = f"🌐 未知-{n:03d}·未测"
            elif attr.source == "exit":
                names[idx] = f"{flag_for(code)} {display_name(code)}-{n:03d}"
            else:  # source == "server"：服务器兜底，加 ·未测 后缀
                names[idx] = f"{flag_for(code)} {display_name(code)}-{n:03d}·未测"
    return names


# ── ⑥ 输出构建层 OutputBuilder A（设计 §9.2 第 1 项）：节点集与 Clash 过滤 ──
# Meta 路径不提供任何过滤函数：全集直通由 Task 7 组装时保证。

# 合成合法 uuid：仅供 clash_eligible 在副本上替换 placeholder uuid 后判定轨道 A 口径，不落盘。
SYNTHETIC_UUID = "11111111-2222-3333-4444-555555555555"


def clash_eligible(node: dict) -> bool:
    """轨道 A（Clash 版）节点是否可用（设计 §9.2 第 1 项，C2 回归基准）。

    实现钉死：先 deepcopy，在副本上把 uuid==DEFAULT_UUID 替换为 SYNTHETIC_UUID，
    再以 Node(副本).supports_clash(meta=False) 判定——即只豁免 placeholder-uuid
    一项，其余 isfake 条件（回环/私有/不可路由、假 IP/假域名、port<20 等）与
    supports_clash 的 type/cipher 口径均保持轨道 A 原样。Node 构造会别名并改动
    传入 dict（fix/supports_clash 就地写 port/tls 等），故深拷贝在先、绝不改原对象。
    """
    d = copy.deepcopy(node)
    if d.get("uuid") == DEFAULT_UUID:
        d["uuid"] = SYNTHETIC_UUID
    return Node(d).supports_clash(meta=False)


def filter_clash_indices(nodes: list[dict]) -> list[int]:
    """返回 nodes 中 clash_eligible 为真者的原下标子集（保序）。Meta 路径无对应过滤。"""
    return [i for i, node in enumerate(nodes) if clash_eligible(node)]


def apply_names(nodes: list[dict], names: list[str]) -> list[dict]:
    """深拷贝 nodes 后逐个替换 name 为 names 同序元素，不改原对象。

    长度不一致立即抛 ValueError（与 build_names 的快速失败口径一致）。
    """
    if len(nodes) != len(names):
        raise ValueError(
            f"nodes 与 names 长度不一致: {len(nodes)} != {len(names)}"
        )
    copied = copy.deepcopy(nodes)
    for node_copy, name in zip(copied, names):
        node_copy["name"] = name
    return copied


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
