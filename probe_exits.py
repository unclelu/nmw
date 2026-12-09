"""本地实测版节点列表（probe_exits）：按真实出口归属重命名节点。

设计见 docs/local-verified-exit-design.md。本文件按六层单文件组织：
① CONFIG ② 服务器解析 ③ 探测引擎 ④ 归属决策 ⑤ 命名 ⑥ 输出构建。
本任务仅落地 ① 的 CONFIG 区、CLI 解析与输入加载骨架，main 仅打印
input 计数；后续任务逐层补全。
"""

import argparse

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
