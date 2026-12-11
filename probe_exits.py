"""本地实测版节点列表（probe_exits）：按真实出口归属重命名节点。

设计见 docs/local-verified-exit-design.md。本文件按六层单文件组织：
① CONFIG ② 服务器解析 ③ 探测引擎 ④ 归属决策 ⑤ 命名 ⑥ 输出构建
⑥ 输出构建含 OutputBuilder A/B/C 三段。六层已全部落地，run_probe 串联
加载→服务器解析→拨测→归属决策→命名→分组重建与六条断言→原子写出→
附录 C 对账打印（--dry-run 跳过写出、只打印对账与逐节点映射摘要）；
main 为 CLI 入口，退出码即 run_probe 返回值。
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
import base64
import copy
import hashlib
import ipaddress
import os
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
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
    # 冷门国家合并阈值：某版内节点数不足此值的国家不单独建组，合并为 🌐 其他地区组
    # （按 Meta/Clash 各版节点集分别判定；未知归属仍独立成组）。
    "MIN_COUNTRY_GROUP_SIZE": 3,
    # 🤖 AI 组排除国家（ISO 码）：OpenCode Go 页 Beam Contributor 明文不可用清单 ∪
    # Meta 地理使用政策 Restricted Territories（Muse Spark/Ember 同政策，2026-12-09 查，
    # 见 docs 设计 §9.2）；乌克兰仅 Crimea/Donetsk/Luhansk 地区受限、无从按国家码区分，不整国排除。
    "AI_EXCLUDED_COUNTRIES": [
        "AF", "AO", "BY", "CD", "CN", "CU", "EH", "ER", "ET", "GQ",
        "HK", "HT", "IQ", "IR", "KH", "KP", "LA", "LY", "MM", "MO",
        "NG", "NI", "PK", "RU", "SO", "SY", "TM", "UZ", "VE",
    ],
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
    "COUNTRY_NAMES_ZH": {
        # 表外国家/地区中文名全表（源：mledoze/countries 数据集 zho 译名）；
        # 显示名回退链：COUNTRY_NAMES（12 国，兼组排序序位）→ 本表 → ISO 码本身；
        # 本表只供显示，不影响组排序（仍 COUNTRY_NAMES 序位 + 表外码升序）。
        "AD": "安道尔",
        "AE": "阿拉伯联合酋长国",
        "AF": "阿富汗",
        "AG": "安提瓜和巴布达",
        "AI": "安圭拉",
        "AL": "阿尔巴尼亚",
        "AM": "亚美尼亚",
        "AO": "安哥拉",
        "AQ": "南极洲",
        "AR": "阿根廷",
        "AS": "美属萨摩亚",
        "AT": "奥地利",
        "AU": "澳大利亚",
        "AW": "阿鲁巴",
        "AX": "奥兰群岛",
        "AZ": "阿塞拜疆",
        "BA": "波斯尼亚和黑塞哥维那",
        "BB": "巴巴多斯",
        "BD": "孟加拉国",
        "BE": "比利时",
        "BF": "布基纳法索",
        "BG": "保加利亚",
        "BH": "巴林",
        "BI": "布隆迪",
        "BJ": "贝宁",
        "BL": "圣巴泰勒米",
        "BM": "百慕大",
        "BN": "文莱",
        "BO": "玻利维亚",
        "BQ": "荷蘭加勒比區",
        "BR": "巴西",
        "BS": "巴哈马",
        "BT": "不丹",
        "BV": "布维岛",
        "BW": "博茨瓦纳",
        "BY": "白俄罗斯",
        "BZ": "伯利兹",
        "CC": "科科斯",
        "CD": "民主刚果",
        "CF": "中非共和国",
        "CG": "刚果",
        "CH": "瑞士",
        "CI": "科特迪瓦",
        "CK": "库克群岛",
        "CL": "智利",
        "CM": "喀麦隆",
        "CO": "哥伦比亚",
        "CR": "哥斯达黎加",
        "CU": "古巴",
        "CV": "佛得角",
        "CW": "库拉索",
        "CX": "圣诞岛",
        "CY": "塞浦路斯",
        "CZ": "捷克",
        "DJ": "吉布提",
        "DK": "丹麦",
        "DM": "多米尼加",
        "DO": "多明尼加",
        "DZ": "阿尔及利亚",
        "EC": "厄瓜多尔",
        "EE": "爱沙尼亚",
        "EG": "埃及",
        "EH": "西撒哈拉",
        "ER": "厄立特里亚",
        "ES": "西班牙",
        "ET": "埃塞俄比亚",
        "FI": "芬兰",
        "FJ": "斐济",
        "FK": "福克兰群岛",
        "FM": "密克罗尼西亚",
        "FO": "法罗群岛",
        "GA": "加蓬",
        "GD": "格林纳达",
        "GE": "格鲁吉亚",
        "GF": "法属圭亚那",
        "GG": "根西岛",
        "GH": "加纳",
        "GI": "直布罗陀",
        "GL": "格陵兰",
        "GM": "冈比亚",
        "GN": "几内亚",
        "GP": "瓜德罗普岛",
        "GQ": "赤道几内亚",
        "GR": "希腊",
        "GS": "南乔治亚",
        "GT": "危地马拉",
        "GU": "关岛",
        "GW": "几内亚比绍",
        "GY": "圭亚那",
        "HM": "赫德岛和麦当劳群岛",
        "HN": "洪都拉斯",
        "HR": "克罗地亚",
        "HT": "海地",
        "HU": "匈牙利",
        "ID": "印度尼西亚",
        "IE": "爱尔兰",
        "IL": "以色列",
        "IM": "马恩岛",
        "IN": "印度",
        "IO": "英属印度洋领地",
        "IQ": "伊拉克",
        "IR": "伊朗",
        "IS": "冰岛",
        "IT": "意大利",
        "JE": "泽西岛",
        "JM": "牙买加",
        "JO": "约旦",
        "KE": "肯尼亚",
        "KG": "吉尔吉斯斯坦",
        "KH": "柬埔寨",
        "KI": "基里巴斯",
        "KM": "科摩罗",
        "KN": "圣基茨和尼维斯",
        "KP": "朝鲜",
        "KW": "科威特",
        "KY": "开曼群岛",
        "KZ": "哈萨克斯坦",
        "LA": "老挝",
        "LB": "黎巴嫩",
        "LC": "圣卢西亚",
        "LI": "列支敦士登",
        "LK": "斯里兰卡",
        "LR": "利比里亚",
        "LS": "莱索托",
        "LT": "立陶宛",
        "LU": "卢森堡",
        "LV": "拉脱维亚",
        "LY": "利比亚",
        "MA": "摩洛哥",
        "MC": "摩纳哥",
        "MD": "摩尔多瓦",
        "ME": "黑山",
        "MF": "圣马丁",
        "MG": "马达加斯加",
        "MH": "马绍尔群岛",
        "MK": "北馬其頓",
        "ML": "马里",
        "MM": "缅甸",
        "MN": "蒙古",
        "MO": "澳门",
        "MP": "北马里亚纳群岛",
        "MQ": "马提尼克",
        "MR": "毛里塔尼亚",
        "MS": "蒙特塞拉特",
        "MT": "马耳他",
        "MU": "毛里求斯",
        "MV": "马尔代夫",
        "MW": "马拉维",
        "MX": "墨西哥",
        "MY": "马来西亚",
        "MZ": "莫桑比克",
        "NA": "纳米比亚",
        "NC": "新喀里多尼亚",
        "NE": "尼日尔",
        "NF": "诺福克岛",
        "NG": "尼日利亚",
        "NI": "尼加拉瓜",
        "NL": "荷兰",
        "NO": "挪威",
        "NP": "尼泊尔",
        "NR": "瑙鲁",
        "NU": "纽埃",
        "NZ": "新西兰",
        "OM": "阿曼",
        "PA": "巴拿马",
        "PE": "秘鲁",
        "PF": "法属波利尼西亚",
        "PG": "巴布亚新几内亚",
        "PH": "菲律宾",
        "PK": "巴基斯坦",
        "PL": "波兰",
        "PM": "圣皮埃尔和密克隆",
        "PN": "皮特凯恩群岛",
        "PR": "波多黎各",
        "PS": "巴勒斯坦",
        "PT": "葡萄牙",
        "PW": "帕劳",
        "PY": "巴拉圭",
        "QA": "卡塔尔",
        "RE": "留尼旺岛",
        "RO": "罗马尼亚",
        "RS": "塞尔维亚",
        "RW": "卢旺达",
        "SA": "沙特阿拉伯",
        "SB": "所罗门群岛",
        "SC": "塞舌尔",
        "SD": "苏丹",
        "SE": "瑞典",
        "SH": "圣赫勒拿、阿森松和特里斯坦-达库尼亚",
        "SI": "斯洛文尼亚",
        "SJ": "斯瓦尔巴特",
        "SK": "斯洛伐克",
        "SL": "塞拉利昂",
        "SM": "圣马力诺",
        "SN": "塞内加尔",
        "SO": "索马里",
        "SR": "苏里南",
        "SS": "南苏丹",
        "ST": "圣多美和普林西比",
        "SV": "萨尔瓦多",
        "SX": "圣马丁岛",
        "SY": "叙利亚",
        "SZ": "斯威士兰",
        "TC": "特克斯和凯科斯群岛",
        "TD": "乍得",
        "TF": "法国南部和南极土地",
        "TG": "多哥",
        "TH": "泰国",
        "TJ": "塔吉克斯坦",
        "TK": "托克劳",
        "TL": "东帝汶",
        "TM": "土库曼斯坦",
        "TN": "突尼斯",
        "TO": "汤加",
        "TR": "土耳其",
        "TT": "特立尼达和多巴哥",
        "TV": "图瓦卢",
        "TZ": "坦桑尼亚",
        "UA": "乌克兰",
        "UG": "乌干达",
        "UM": "美国本土外小岛屿",
        "UY": "乌拉圭",
        "UZ": "乌兹别克斯坦",
        "VA": "梵蒂冈",
        "VC": "圣文森特和格林纳丁斯",
        "VE": "委内瑞拉",
        "VG": "英属维尔京群岛",
        "VI": "美属维尔京群岛",
        "VN": "越南",
        "VU": "瓦努阿图",
        "WF": "瓦利斯和富图纳群岛",
        "WS": "萨摩亚",
        "XK": "科索沃",
        "YE": "也门",
        "YT": "马约特",
        "ZA": "南非",
        "ZM": "赞比亚",
        "ZW": "津巴布韦",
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

# mihomo 要求字符串值的代理字段：输入 meta 里非字符串值（如 YAML 1.1 把未加引号的
# `sni: off` 解析成 bool False）会让整份拨测配置被拒收。build_mihomo_config 防御性
# 丢弃这类字段（口径与 fetch.Node.fix 一致），只动深拷贝、不改调用方原 dict/产物。
_MIHOMO_STRING_FIELDS = (
    "sni", "servername", "obfs", "obfs-password",
    "client-fingerprint", "fingerprint",
)

# mihomo 早退/超时时 RuntimeError 附带的输出尾行字符上限（只要最后一两行错误）。
_MIHOMO_LOG_TAIL_CHARS = 2000


def _mihomo_log_tail(log_path, limit: int = _MIHOMO_LOG_TAIL_CHARS) -> str:
    """读 mihomo 日志文件尾部文本（空/不可读返回 ""）；仅供启动失败时附入报错信息。"""
    if not log_path:
        return ""
    try:
        with open(log_path, "rb") as f:
            text = f.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text[-limit:] if text else ""


def build_mihomo_config(nodes: list[dict], base_port: int) -> dict:
    """构造单实例多 listener 拨测配置（设计 §6.1）。

    proxies 为输入节点深拷贝并改名为内部别名 probe-{i:04d}（调用方原 dict 不得被改）；
    listeners 每条 {name: 别名, type: socks, port: base_port+i, listen: 127.0.0.1,
    proxy: 别名}。实测（mihomo v1.19.34）：缺 listen 时运行时绑 0.0.0.0，故 listen
    为回环硬约束的实测必需键；顶层 allow-lan: false 一并置入作纵深防御。
    不含 TUN、不配控制端口、不开 LAN。

    防御清洗：copied 里 _MIHOMO_STRING_FIELDS 的非字符串值直接丢弃（见该常量注释），
    避免单个被 YAML 1.1 毒化的节点拖垮整份拨测配置；调用方原 dict 不受影响。
    """
    proxies = []
    listeners = []
    for i, node in enumerate(nodes):
        alias = f"probe-{i:04d}"
        copied = copy.deepcopy(node)
        copied["name"] = alias
        for k in _MIHOMO_STRING_FIELDS:
            if k in copied and not isinstance(copied[k], str):
                del copied[k]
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
            # mihomo 输出落临时日志文件而非 DEVNULL/管道：管道在长跑拨测期间可能被
            # 日志灌满阻塞子进程，落盘则无此问题；启动失败时尾行附入 RuntimeError。
            log_path = f"{td}/mihomo.log"
            with open(log_path, "wb") as log_fh:
                proc = subprocess.Popen(
                    [CONFIG["MIHOMO_BIN"], "-f", cfg_path],
                    stdout=log_fh, stderr=subprocess.STDOUT,
                )
                try:
                    self._wait_ready(proc, base_port, log_path)
                    with ThreadPoolExecutor(max_workers=CONFIG["CONCURRENCY"]) as executor:
                        return list(executor.map(
                            lambda i: self._probe_port(base_port + i), range(len(nodes))
                        ))
                finally:
                    self._stop(proc)

    @staticmethod
    def _wait_ready(proc: subprocess.Popen, port: int, log_path=None) -> None:
        """轮询连接回环 listener 端口直至可接受连接；子进程早退或超时抛 RuntimeError 指明阶段。

        log_path 非空时，报错信息附 mihomo 日志尾行——此前输出被 DEVNULL 吞掉、
        只剩 rc，整份配置为何被拒无从排障（2026-12-11 sni:false 事故）。
        """
        deadline = time.monotonic() + _MIHOMO_READY_TIMEOUT_SEC
        while True:
            rc = proc.poll()
            if rc is not None:
                msg = f"mihomo startup failed: process exited rc={rc} before listener ready"
                tail = _mihomo_log_tail(log_path)
                if tail:
                    msg += f"; mihomo output tail: {tail}"
                raise RuntimeError(msg)
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return
            except OSError:
                if time.monotonic() >= deadline:
                    msg = (
                        f"mihomo not ready: listener port {port} not accepting "
                        f"within {_MIHOMO_READY_TIMEOUT_SEC}s"
                    )
                    tail = _mihomo_log_tail(log_path)
                    if tail:
                        msg += f"; mihomo output tail: {tail}"
                    raise RuntimeError(msg)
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
    """显示名：中文优先（12 国表 → 全量中文名表），无译名回退 ISO 码文本、None→未知。"""
    if code is None:
        return "未知"
    if code in CONFIG["COUNTRY_NAMES"]:
        return CONFIG["COUNTRY_NAMES"][code]
    return CONFIG["COUNTRY_NAMES_ZH"].get(code, code)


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


# ── ⑥ 输出构建层 OutputBuilder B（设计 §9.2 第 2–3 项、§5.3）：分组三类重建与六条断言 ──
# 组名常量一律以 Unicode 码点书写确切值（🗺️ 含变体选择符 U+FE0F），禁止凭字形重打漂移；
# 与现行 list.meta.yml 的 23 组逐名核对一致（见 task-7-report.md 分类表）。

_AI_GROUP_NAME = "\U0001F916 AI"                    # 🤖 AI（url-test，延迟最优）
_AI_STABLE_GROUP_NAME = "\U0001F916 AI稳定"          # 🤖 AI稳定（fallback，出口粘性）
_REGION_GROUP_NAME = "\U0001F5FA\uFE0F 选择地区"     # 🗺️ 选择地区
_UNKNOWN_GROUP_NAME = "\U0001F310 未知归属"          # 🌐 未知归属
_OTHER_GROUP_NAME = "\U0001F310 其他地区"            # 🌐 其他地区（冷门国家合并组）
# ♻ 自动选择 / 🔰 延迟最低 / ✅ 手动选择 三个全量组名前缀（现行文件原样码点，无变体选择符）。
_FULL_GROUP_PREFIXES = ("\u267B", "\U0001F530", "\u2705")

# 旧 disp 全名 → country_code：抄自 fetch_config.yml:49-61 categories_disp（含
# 🇨🇳 台湾→TW 的轨道 A 笔误；旗帜逐字用 \U 转义，台湾项为 CN 旗 U+1F1E8 U+1F1F3）。
OLD_DISP_TO_CODE = {
    "\U0001F1EF\U0001F1F5 日本": "JP",  # 🇯🇵 日本
    "\U0001F1FA\U0001F1F8 美国": "US",  # 🇺🇸 美国
    "\U0001F1ED\U0001F1F0 香港": "HK",  # 🇭🇰 香港
    "\U0001F1E8\U0001F1F3 台湾": "TW",  # 🇨🇳 台湾（旧名笔误，码点同 🇨🇳 中国）
    "\U0001F1F8\U0001F1EC 新加坡": "SG",  # 🇸🇬 新加坡
    "\U0001F1E8\U0001F1E6 加拿大": "CA",  # 🇨🇦 加拿大
    "\U0001F1EB\U0001F1F7 法国": "FR",  # 🇫🇷 法国
    "\U0001F1EC\U0001F1E7 英国": "GB",  # 🇬🇧 英国
    "\U0001F1F0\U0001F1F7 韩国": "KR",  # 🇰🇷 韩国
    "\U0001F1E9\U0001F1EA 德国": "DE",  # 🇩🇪 德国
    "\U0001F1E8\U0001F1F3 中国": "CN",  # 🇨🇳 中国
    "\U0001F1F7\U0001F1FA 俄罗斯": "RU",  # 🇷🇺 俄罗斯
}
# 新 disp 全名 → country_code（由 flag_for/display_name 组装；与旧名仅 TW 不同），
# 供识别「已是新名」的国家组骨架并同样按归属丢弃重建。
_NEW_DISP_TO_CODE = {
    f"{flag_for(code)} {display_name(code)}": code for code in CONFIG["COUNTRY_NAMES"]
}

_COUNTRY_GROUP_URL = "https://www.google.com/"


def rule_target(rule: str) -> str:
    """Clash 规则 → 目标组名/内置目标（设计 §5.3 第 5 条口径）。

    MATCH 取第 2 字段、其余规则取第 3 字段，忽略第 4 字段（如 no-resolve 后缀）；
    字段两侧空白剥除；字段不足时返回空串（由调用方断言判为悬空目标）。
    """
    fields = [f.strip() for f in str(rule).split(",")]
    if fields and fields[0] == "MATCH":
        return fields[1] if len(fields) > 1 else ""
    return fields[2] if len(fields) > 2 else ""


def _country_group_name(code: str | None) -> str:
    """国家组名：{旗帜} {显示名}；未知归属定名为 🌐 未知归属（非「🌐 未知」简称）。"""
    if code is None:
        return _UNKNOWN_GROUP_NAME
    return f"{flag_for(code)} {display_name(code)}"


def _url_test_group(name: str, proxies: list[str]) -> dict:
    """国家组/AI 组定义（参数与 grouping.py 口径逐字一致）。"""
    return {
        "name": name,
        "type": "url-test",
        "url": _COUNTRY_GROUP_URL,
        "interval": 300,
        "tolerance": 20,
        "proxies": list(proxies),
    }


def _fallback_group(name: str, proxies: list[str]) -> dict:
    """fallback 组定义（与 url-test 同 url/interval，但无 tolerance；成员顺位即优先级）。"""
    return {
        "name": name,
        "type": "fallback",
        "url": _COUNTRY_GROUP_URL,
        "interval": 300,
        "proxies": list(proxies),
    }


def _ai_members(entries) -> list[str]:
    """AI 组成员：本版 entries 中归属不在 AI 排除集且非未知者之新名（保序）。

    排除集见 CONFIG["AI_EXCLUDED_COUNTRIES"]（Beam 不可用清单 ∪ Meta Restricted Territories）。
    """
    excluded = set(CONFIG["AI_EXCLUDED_COUNTRIES"])
    return [
        new_name
        for _node, attr, new_name in entries
        if attr.country_code is not None and attr.country_code not in excluded
    ]


def _disp_for_code(code, code_counts) -> str:
    """节点归属码 → 期望国家组名（§5.3 第 6 条口径与建组共用）。

    达标（本版节点数 ≥ MIN_COUNTRY_GROUP_SIZE）用本国组名；未达标的冷门国家
    进 🌐 其他地区合并组；未知（None）进 🌐 未知归属组。
    """
    if code is None:
        return _UNKNOWN_GROUP_NAME
    if code_counts.get(code, 0) >= CONFIG["MIN_COUNTRY_GROUP_SIZE"]:
        return _country_group_name(code)
    return _OTHER_GROUP_NAME


def build_country_groups(entries) -> list[dict]:
    """按归属新建 AI 组 + 国家组 + 其他地区组 + 未知组（设计 §9.2 第 3 项国家组/AI 口径）。

    entries 为 (node, Attribution, new_name) 元组序列（调用方已按版本子集过滤）。
    节点数达阈值的国家单独建组（实测/未测同组），不足阈值的冷门国家合并为
    🌐 其他地区组（仅有此类节点时建，成员按码序拼接）；组顺序 = 🤖 AI（url-test）→
    🤖 AI稳定（fallback，同成员）→ COUNTRY_NAMES 既有 disp 顺序的达标国家 →
    表外 ISO 达标码升序 → 🌐 其他地区 → 🌐 未知归属（存在才建），
    与轨道 A（grouping.py）统一后的布局一致（AI 两组前置于所有国家组之前）；
    AI 为空时两组员置 ["REJECT"]。
    """
    members: dict[str | None, list[str]] = {}
    for _node, attr, new_name in entries:
        members.setdefault(attr.country_code, []).append(new_name)
    threshold = CONFIG["MIN_COUNTRY_GROUP_SIZE"]
    ordered_codes = [
        code for code in CONFIG["COUNTRY_NAMES"] if code in members
    ] + sorted(
        code for code in members
        if code is not None and code not in CONFIG["COUNTRY_NAMES"]
    )
    country_groups = [
        _url_test_group(_country_group_name(code), members[code])
        for code in ordered_codes
        if len(members[code]) >= threshold
    ]
    small_members = [
        name
        for code in ordered_codes
        if len(members[code]) < threshold
        for name in members[code]
    ]
    if small_members:
        country_groups.append(_url_test_group(_OTHER_GROUP_NAME, small_members))
    if None in members:
        country_groups.append(_url_test_group(_UNKNOWN_GROUP_NAME, members[None]))
    ai_members = _ai_members(entries) or ["REJECT"]
    ai_groups = [
        _url_test_group(_AI_GROUP_NAME, ai_members),
        _fallback_group(_AI_STABLE_GROUP_NAME, ai_members),
    ]
    return ai_groups + country_groups


def rebuild_groups(skeleton_groups: list[dict], entries, version_indices: list[int]) -> list[dict]:
    """三类重建骨架 proxy-groups（设计 §9.2 第 2–3 项），不改动传入骨架（深拷贝后改成员）。

    分类一律按名定位、禁止位置索引：
    ① 旧国家组名（OLD_DISP_TO_CODE 键集，新名国家组与 🌐 未知归属同理）→ 丢弃定义、按归属新建；
    ② 🗺️ 选择地区 → 成员直接重算（🤖 AI + 🤖 AI稳定 + 本版国家组名（含 🌐 其他地区）
       + 未知组（存在时）），且组位置强制落在 ✅ 手动选择之后（不依赖骨架旧位置，
       与轨道 A 模板统一后布局一致）；
    ③ 🤖 AI → 按归属重算成员，保留骨架定义（类型等），为空时成员 ["REJECT"]；
       🤖 AI稳定骨架无此组 → 按生成定义（fallback）置位，成员同 AI；
    ④ ♻/🔰/✅ 起头组 → 定义保留、成员 = 本版全部节点新名（Meta 全集 / Clash 子集）；
    ⑤ 其余功能组 → 定义保留、成员逐项映射：节点名→新名（Clash 只留子集），旧国家组名按
       旧 disp→code→新 disp 替换（经 flag_for/display_name 组装，本版无该组则删项），
       组名与 DIRECT/REJECT 原样。
    输出顺序：功能组（保留骨架相对顺序，但 🗺️ 选择地区强制移至 ✅ 手动选择之后）→
    🤖 AI → 🤖 AI稳定 → 国家组（含其他地区/未知组），
    与轨道 A 统一后布局一致（🚀 选择代理居首、AI 两组前置于所有国家组之前）。
    """
    copied = copy.deepcopy(skeleton_groups or [])
    version_entries = [entries[i] for i in version_indices]
    version_index_set = set(version_indices)
    generated = build_country_groups(version_entries)
    ai_generated = next(g for g in generated if g["name"] == _AI_GROUP_NAME)
    ai_stable_generated = next(g for g in generated if g["name"] == _AI_STABLE_GROUP_NAME)
    country_generated = [
        g for g in generated
        if g["name"] not in (_AI_GROUP_NAME, _AI_STABLE_GROUP_NAME)
    ]
    country_names = [g["name"] for g in country_generated]
    country_name_set = set(country_names)
    _code_counts: dict[str | None, int] = {}
    for _n, _a, _new in version_entries:
        _code_counts[_a.country_code] = _code_counts.get(_a.country_code, 0) + 1
    small_codes = {
        c for c, n in _code_counts.items()
        if c is not None and n < CONFIG["MIN_COUNTRY_GROUP_SIZE"]
    }
    region_members = [_AI_GROUP_NAME, _AI_STABLE_GROUP_NAME] + country_names
    version_new_names = [entry[2] for entry in version_entries]
    old_name_index: dict[str, int] = {}
    for idx, entry in enumerate(entries):
        old_name = entry[0].get("name") if isinstance(entry[0], dict) else None
        if old_name is not None and old_name not in old_name_index:
            old_name_index[old_name] = idx
    by_name = {g.get("name"): g for g in copied}
    functional_groups: list[dict] = []
    for group in copied:
        name = group.get("name")
        if (
            name in OLD_DISP_TO_CODE
            or name in _NEW_DISP_TO_CODE
            or name in (_UNKNOWN_GROUP_NAME, _OTHER_GROUP_NAME, _AI_GROUP_NAME, _AI_STABLE_GROUP_NAME)
        ):
            continue  # ① 国家/未知组丢弃重建；③ AI 单独置位（见下）
        if name == _REGION_GROUP_NAME:
            group["proxies"] = list(region_members)  # ② 直接重算，不映射旧成员
        elif isinstance(name, str) and name.startswith(_FULL_GROUP_PREFIXES):
            group["proxies"] = list(version_new_names)  # ④ 全量组取本版节点集
        else:  # ⑤ 逐项映射
            mapped: list[str] = []
            for member in group.get("proxies") or []:
                if member in old_name_index:
                    idx = old_name_index[member]
                    if idx in version_index_set:
                        mapped.append(entries[idx][2])
                elif member in OLD_DISP_TO_CODE:
                    code = OLD_DISP_TO_CODE[member]
                    new_disp = _country_group_name(code)
                    if new_disp in country_name_set:
                        mapped.append(new_disp)
                    elif code in small_codes and _OTHER_GROUP_NAME in country_name_set:
                        mapped.append(_OTHER_GROUP_NAME)  # 冷门国家已合并，引用落到合并组
                elif member == _UNKNOWN_GROUP_NAME or member in _NEW_DISP_TO_CODE:
                    if member in country_name_set:
                        mapped.append(member)
                else:
                    mapped.append(member)  # 组名 / DIRECT / REJECT 原样
            group["proxies"] = mapped
        functional_groups.append(group)
    # 🗺️ 选择地区强制落在 ✅ 手动选择之后：旧骨架（轨道 A 改版前生成的
    # list.*.yml）里它在功能组末位，不强制移位则验证板会残留旧布局。
    region_idx = next(
        (i for i, g in enumerate(functional_groups) if g.get("name") == _REGION_GROUP_NAME),
        None,
    )
    if region_idx is not None:
        region_group = functional_groups.pop(region_idx)
        manual_idx = next(
            (i for i, g in enumerate(functional_groups)
             if (g.get("name") or "").startswith(_FULL_GROUP_PREFIXES[2])),
            None,
        )
        if manual_idx is None:
            functional_groups.insert(region_idx, region_group)  # 无手动选择组则原位放回
        else:
            functional_groups.insert(manual_idx + 1, region_group)
    ai_group = by_name.get(_AI_GROUP_NAME)
    if ai_group is not None:
        ai_group["proxies"] = list(ai_generated["proxies"])  # ③ 定义保留、只换成员
    else:
        ai_group = ai_generated
    return functional_groups + [ai_group, ai_stable_generated] + country_generated


def assert_invariants(meta_cfg, clash_cfg, entries, names, clash_indices) -> None:
    """§5.3 六条不变量按编号顺序断言（只读不改），失败抛 AssertionError 且消息含条号。"""
    # 第 1 条：输入节点数 = exit + server + unknown 之和，且与 names 列表同长。
    counts = {"exit": 0, "server": 0, "unknown": 0}
    for _node, attr, _new in entries:
        if attr.source not in counts:
            raise AssertionError(f"§5.3 第1条违背: 归属来源非法 source={attr.source!r}")
        counts[attr.source] += 1
    counted = counts["exit"] + counts["server"] + counts["unknown"]
    if counted != len(entries) or len(names) != len(entries):
        raise AssertionError(
            f"§5.3 第1条违背: exit+server+unknown={counted} entries={len(entries)} names={len(names)}"
        )
    # 第 2 条：生成的显示名全部唯一（对 names 列表判）。
    if len(set(names)) != len(names):
        raise AssertionError("§5.3 第2条违背: 显示名存在重名")
    versions = [
        ("Meta", meta_cfg, list(range(len(entries)))),
        ("Clash", clash_cfg, list(clash_indices)),
    ]
    # 第 3 条：每版成员合法集 = 本版节点名 ∪ 本版组名 ∪ {DIRECT, REJECT}，无悬空引用。
    for label, cfg, _idxs in versions:
        legal = (
            {p.get("name") for p in cfg.get("proxies") or []}
            | {g.get("name") for g in cfg.get("proxy-groups") or []}
            | {"DIRECT", "REJECT"}
        )
        for group in cfg.get("proxy-groups") or []:
            for member in group.get("proxies") or []:
                if member not in legal:
                    raise AssertionError(
                        f"§5.3 第3条违背: {label}版组 {group.get('name')!r} 成员 {member!r} 不在合法集"
                    )
    # 第 4 条：Clash 版节点集 ⊆ Meta 版节点集，按 node_key 身份（不按显示名）。
    meta_keys = {node_key(p) for p in meta_cfg.get("proxies") or []}
    clash_keys = {node_key(p) for p in clash_cfg.get("proxies") or []}
    if not clash_keys <= meta_keys:
        raise AssertionError("§5.3 第4条违背: Clash版节点键集不是 Meta版子集")
    # 第 5 条：rules 每条目标都存在于重建后组名集合或 {DIRECT, REJECT}。
    for label, cfg, _idxs in versions:
        targets = {g.get("name") for g in cfg.get("proxy-groups") or []} | {"DIRECT", "REJECT"}
        for rule in cfg.get("rules") or []:
            if rule_target(rule) not in targets:
                raise AssertionError(
                    f"§5.3 第5条违背: {label}版规则 {rule!r} 目标 {rule_target(rule)!r} 无组承接"
                )
    # 第 6 条：两版产物完整性与分组分区——节点数恰为本版期望数、每 entry 新名恰在归属组
    # 出现一次、各国家组互斥、并集为半版节点集、组内成员集与归属期望集逐组相等。
    possible_country_names = (
        {_country_group_name(attr.country_code) for _n, attr, _new in entries}
        | set(OLD_DISP_TO_CODE)
        | set(_NEW_DISP_TO_CODE)
        | {_UNKNOWN_GROUP_NAME, _OTHER_GROUP_NAME}
    )
    for label, cfg, idxs in versions:
        proxies = cfg.get("proxies") or []
        if len(proxies) != len(idxs):
            raise AssertionError(
                f"§5.3 第6条违背: {label}版节点数 {len(proxies)} != 期望 {len(idxs)}"
            )
        expected_names = [entries[i][2] for i in idxs]
        if {p.get("name") for p in proxies} != set(expected_names):
            raise AssertionError(f"§5.3 第6条违背: {label}版 proxies 新名集与期望不一致")
        version_counts: dict[str | None, int] = {}
        for i in idxs:
            c = entries[i][1].country_code
            version_counts[c] = version_counts.get(c, 0) + 1
        expected_by_group: dict[str, list[str]] = {}
        for i in idxs:
            disp = _disp_for_code(entries[i][1].country_code, version_counts)
            expected_by_group.setdefault(disp, []).append(entries[i][2])
        groups_by_name = {g.get("name"): g for g in cfg.get("proxy-groups") or []}
        cfg_country_names = {n for n in groups_by_name if n in possible_country_names}
        if cfg_country_names != set(expected_by_group):
            raise AssertionError(
                f"§5.3 第6条违背: {label}版国家组集合 {sorted(cfg_country_names)} != 期望 {sorted(expected_by_group)}"
            )
        seen: list[str] = []
        for disp, exp_members in expected_by_group.items():
            actual = list(groups_by_name[disp].get("proxies") or [])
            if len(actual) != len(exp_members) or set(actual) != set(exp_members):
                raise AssertionError(
                    f"§5.3 第6条违背: {label}版国家组 {disp!r} 成员与归属期望集不一致 "
                    f"actual={actual!r} expected={exp_members!r}"
                )
            seen.extend(actual)
        if len(seen) != len(set(seen)):
            raise AssertionError(f"§5.3 第6条违背: {label}版国家组互斥被破坏（同一新名跨组重复）")
        if set(seen) != set(expected_names):
            raise AssertionError(f"§5.3 第6条违背: {label}版国家组并集 != 本版节点集")


# ── ⑥ 输出构建层 OutputBuilder C（设计 §9.2 第 4–5 项）：文本版分享链接与原子写出 ──


def to_share_links(nodes: list[dict]) -> tuple[list[str], int]:
    """逐节点 Node(copy.deepcopy(node)).url 生成分享链接（设计 §9.2 第 4 项）。

    Node 构造会就地改 dict，故必须深拷贝（Task 6 同一纪律）。任何异常
    （UnsupportedType 或其它）一律宽捕获计 dropped 并跳过该节点——anytls/
    hysteria 必被剔除、http 得匿名链接均为预期行为（设计 §6.3）。
    """
    links: list[str] = []
    dropped = 0
    for node in nodes:
        try:
            links.append(Node(copy.deepcopy(node)).url)
        except Exception:
            dropped += 1
    return links, dropped


def build_txt(nodes: list[dict]) -> tuple[str, int]:
    """文本版正文（设计 §9.2 第 4 项）：links 以 "\\n" 连接、utf-8 后标准 base64 回 str。

    不加换行尾巴；空 links 得空串（由上层处置，本函数不抛）。
    """
    links, dropped = to_share_links(nodes)
    if not links:
        return "", dropped
    joined = "\n".join(links)
    return base64.b64encode(joined.encode("utf-8")).decode("ascii"), dropped


def write_outputs_atomically(outputs: dict[str, str]) -> None:
    """全部正式文件同目录写临时名后逐个 os.replace（设计 §9.2 第 5 项）。

    两阶段语义：先把全部 outputs 写同目录临时文件 ``{正式路径}.tmp``
    （保证 os.replace 同卷原子），全部写成功后才逐个替换。任一临时写失败：
    清理已写临时文件（missing_ok 容忍）、正式文件不触碰、原样抛错。
    replace 阶段失败直接向上抛错，不回滚已替换文件（跨文件不一致由
    Task 10 发布前 blob 核对兜底）。写出编码一律 utf-8，且 newline=""
    禁止换行翻译（Windows 文本模式会把 \\n 转 \\r\\n 污染产物字节）。
    """
    tmp_paths = {path: f"{path}.tmp" for path in outputs}
    try:
        for path, content in outputs.items():
            Path(tmp_paths[path]).write_text(
                content, encoding="utf-8", newline=""
            )
    except Exception:
        for tmp in tmp_paths.values():
            Path(tmp).unlink(missing_ok=True)
        raise
    for path, tmp in tmp_paths.items():
        os.replace(tmp, path)


def load_inputs(meta_path: str, clash_path: str) -> tuple[dict, dict]:
    """读取轨道 A 产出的 list.meta.yml 与 list.yml，返回 (meta, clash)。

    safe_load 结果为 None（空文件/纯空 YAML）抛 ValueError 并在消息中指明
    路径，防止上层对 None 调 .get 时以难定位的 AttributeError 崩溃。
    """
    with open(meta_path, encoding="utf-8") as f:
        meta = yaml.safe_load(f)
    if meta is None:
        raise ValueError(f"输入文件为空（空文件或纯空 YAML），无法加载: {meta_path}")
    with open(clash_path, encoding="utf-8") as f:
        clash = yaml.safe_load(f)
    if clash is None:
        raise ValueError(f"输入文件为空（空文件或纯空 YAML），无法加载: {clash_path}")
    return meta, clash


def parse_args(argv) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="本地实测版节点列表：按真实出口归属重命名节点"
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


# ── 主流程编排层（设计 §11 脚本边界与附录 C）：六层串联 + 对账输出 + dry-run ──

# 附录 C reason 行五键恒显顺序（零填充），与设计逐字一致。
_REASON_KEYS = ("timeout", "connect", "protocol", "http", "parse")


def format_reconciliation(probes, attributions, server_countries, txt_dropped, geoip_available) -> str:
    """附录 C 五线对账串（逐字形状，reason 五键恒显、零填充）。

    exit/server/unknown 按 attributions.source 计数；mismatch 只计 ok 且
    server 非 None 且 exit_country != server_country 者；reason 只计失败
    探测（ok=False）的五键归类；geoip 取 resolver.available 的 ok/missing。
    """
    counts = {"exit": 0, "server": 0, "unknown": 0}
    for attr in attributions:
        if attr.source in counts:
            counts[attr.source] += 1
    mismatch = 0
    for probe, server_country in zip(probes, server_countries):
        if probe.ok and server_country is not None and probe.exit_country != server_country:
            mismatch += 1
    reasons = {key: 0 for key in _REASON_KEYS}
    for probe in probes:
        if not probe.ok and probe.reason in reasons:
            reasons[probe.reason] += 1
    return "\n".join([
        f"input={len(attributions)} exit={counts['exit']} "
        f"server={counts['server']} unknown={counts['unknown']}",
        f"txt_dropped={txt_dropped}",
        f"mismatch={mismatch}",
        f"geoip={'ok' if geoip_available else 'missing'}",
        "reason: " + " ".join(f"{key}={reasons[key]}" for key in _REASON_KEYS),
    ])


def _yaml_text(cfg) -> str:
    """yaml 写出文本形状与轨道 A 一致以利对照（fetch.py:1724 现行形状，sort_keys 不另加参数）。"""
    return yaml.dump(cfg, allow_unicode=True).replace("!!str ", "")


def run_probe(meta_path, clash_path, *, limit=None, dry_run=False, probe_engine=None,
              server_resolver=None, out_dir=".") -> int:
    """六层串联主流程并返回进程退出码（设计 §11/附录 C）。

    编排顺序钉死：取 resolver/engine（注入或默认）→ load_inputs → meta
    nodes 按 limit 截取前 N → 输入为 0 时打印全零对账行返回 1 不写文件 →
    resolve_many → probe_all → 逐节点 decide → build_names →
    entries=[(node, attr, new_name)]（下标贯穿，禁以显示名作键）→
    filter_clash_indices → 两版 cfg 构建（meta 全集/clash 子集，各自骨架
    其余键与 rules 原样保留）→ assert_invariants → 非 dry_run 时原子写出
    三件套 → 打印对账行（dry_run 在对账行之外另逐节点打印映射摘要行）。

    错误分层：AssertionError（六条断言）在本函数内捕获，向 stderr 打印含
    条号的完整消息、仍打印对账行、返回 1、不写文件；ProbeEngine 的
    RuntimeError（启子进程/就绪失败）不捕获、整轮冒泡（此时必然未写文件，
    符合设计 §12 整轮快速失败）。
    """
    resolver = server_resolver if server_resolver is not None else ServerGeoResolver(CONFIG["GEOIP_DB"])
    engine = probe_engine if probe_engine is not None else ProbeEngine()
    meta, clash = load_inputs(meta_path, clash_path)
    nodes = list(meta.get("proxies") or [])
    sliced = nodes[:limit] if limit is not None else nodes
    if not sliced:
        print(format_reconciliation([], [], [], 0, resolver.available))
        return 1
    server_countries = resolver.resolve_many(
        [str(node.get("server") or "") for node in sliced]
    )
    probes = engine.probe_all(sliced)
    attributions = [
        AttributionResolver.decide(probe, server_country)
        for probe, server_country in zip(probes, server_countries)
    ]
    names = build_names(sliced, attributions)
    entries = list(zip(sliced, attributions, names))
    clash_indices = filter_clash_indices(sliced)
    meta_out = copy.deepcopy(meta)
    meta_out["proxies"] = apply_names(sliced, names)
    meta_out["proxy-groups"] = rebuild_groups(
        meta.get("proxy-groups") or [], entries, list(range(len(sliced)))
    )
    clash_out = copy.deepcopy(clash)
    clash_out["proxies"] = apply_names(
        [sliced[i] for i in clash_indices], [names[i] for i in clash_indices]
    )
    clash_out["proxy-groups"] = rebuild_groups(
        clash.get("proxy-groups") or [], entries, clash_indices
    )
    txt_text, txt_dropped = build_txt(meta_out["proxies"])
    reconciliation = format_reconciliation(
        probes, attributions, server_countries, txt_dropped, resolver.available
    )
    try:
        assert_invariants(meta_out, clash_out, entries, names, clash_indices)
    except AssertionError as exc:
        print(str(exc), file=sys.stderr)
        print(reconciliation)
        return 1
    if not dry_run:
        out = Path(out_dir)
        write_outputs_atomically({
            str(out / CONFIG["OUTPUT_META"]): _yaml_text(meta_out),
            str(out / CONFIG["OUTPUT_CLASH"]): _yaml_text(clash_out),
            str(out / CONFIG["OUTPUT_TXT"]): txt_text,
        })
    print(reconciliation)
    if dry_run:
        for node, attr, new_name in entries:
            # 旧名指输入节点原 name；禁打印任何凭据字段值（password/uuid 等）
            print(f"{node.get('name') or ''} -> {new_name} [{attr.source}]")
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        return run_probe(args.meta, args.clash, limit=args.limit, dry_run=args.dry_run)
    except ValueError as exc:
        # 仅收口 load_inputs 空文档等 ValueError 面：stderr 打印消息、返回 1（其余异常不扩捕获面）
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
