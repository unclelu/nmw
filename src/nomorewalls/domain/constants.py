"""Single source of domain constants ported verbatim from the old fetch.py."""

from nomorewalls.infra.policies import BUILTIN_POLICIES as BUILTIN_POLICIES
from nomorewalls.infra.policies import DIRECT_POLICY as DIRECT_POLICY
from nomorewalls.infra.policies import REJECT_POLICY as REJECT_POLICY

DEFAULT_UUID = "88888888-8888-8888-8888-888888888888"
SYNTHETIC_UUID = "11111111-2222-3333-4444-555555555555"

FAKE_IPS = ["8.8.8.8", "8.8.4.4", "4.2.2.2", "4.2.2.1", "114.114.114.114", "127.0.0.1", "0.0.0.0"]

FAKE_DOMAINS = [".google.com", ".github.com"]

BLOCKED_DOMAINS = [".cloudfront.net"]

BANNED_WORDS = [
    "法轮",
    "轮子",
    "轮",
    "练",
    "气",
    "功",
    "使劲",
    "劲",
    "努力",
    "加油",
    "女",
    "权",
    "运动",
    "新闻",
    "翻墙",
    "自由",
    "ongtaiwan",
    "lvin999",
    "newpac",
    "fanqiang",
]

CLASH_CIPHER_VMESS = ["auto", "aes-128-gcm", "chacha20-poly1305", "none"]

CLASH_CIPHER_SS = [
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
]

CLASH_SSR_OBFS = ["plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"]

CLASH_SSR_PROTOCOL = ["origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"]

META_CIPHER_VMESS = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"]

META_CIPHER_SS = [
    "aes-128-ctr",
    "aes-128-cfb",
    "aes-128-gcm",
    "aes-128-ccm",
    "aes-128-gcm-siv",
    "aes-192-ctr",
    "aes-192-cfb",
    "aes-192-gcm",
    "aes-192-ccm",
    "aes-256-ctr",
    "aes-256-cfb",
    "aes-256-gcm",
    "aes-256-ccm",
    "aes-256-gcm-siv",
    "chacha20-ietf",
    "chacha20",
    "chacha20-ietf-poly1305",
    "chacha8-ietf-poly1305",
    "xchacha20",
    "xchacha20-ietf-poly1305",
    "xchacha8-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "lea-128-gcm",
    "lea-192-gcm",
    "lea-256-gcm",
    "rabbit128-poly1305",
    "aegis-128l",
    "aegis-256",
    "aez-384",
    "deoxys-ii-256-128",
    "rc4-md5",
    "none",
]

STOP_FAKE_NODES = (
    "vmess://ew0KICAidiI6ICIyIiwNCiAgInBzIjogIlx1NjU0Rlx1NjExRlx1NjVGNlx1NjcxRlx1RkYwQ1x1NjZGNFx1NjVCMFx1NjY4Mlx1NTA1QyIsDQogICJhZGQiOiAiMC4wLjAuMCIsDQogICJwb3J0IjogIjEiLA0KICAiaWQiOiAiODg4ODg4ODgtODg4OC04ODg4LTg4ODgtODg4ODg4ODg4ODg4IiwNCiAgImFpZCI6ICIwIiwNCiAgInNjeSI6ICJhdXRvIiwNCiAgIm5ldCI6ICJ0Y3AiLA0KICAidHlwZSI6ICJub25lIiwNCiAgImhvc3QiOiAiIiwNCiAgInBhdGgiOiAiIiwNCiAgInRscyI6ICIiLA0KICAic25pIjogIndlYi41MS5sYSIsDQogICJhbHBuIjogImh0dHAvMS4xIiwNCiAgImZwIjogImNocm9tZSINCn0=",  # noqa: E501
    "vmess://ew0KICAidiI6ICIyIiwNCiAgInBzIjogIlx1NTk4Mlx1NjcwOVx1OTcwMFx1ODk4MVx1RkYwQ1x1ODFFQVx1ODg0Q1x1NjQyRFx1NUVGQSIsDQogICJhZGQiOiAiMC4wLjAuMCIsDQogICJwb3J0IjogIjIiLA0KICAiaWQiOiAiODg4ODg4ODgtODg4OC04ODg4LTg4ODgtODg4ODg4ODg4ODg4IiwNCiAgImFpZCI6ICIwIiwNCiAgInNjeSI6ICJhdXRvIiwNCiAgIm5ldCI6ICJ0Y3AiLA0KICAidHlwZSI6ICJub25lIiwNCiAgImhvc3QiOiAiIiwNCiAgInBhdGgiOiAiIiwNCiAgInRscyI6ICIiLA0KICAic25pIjogIndlYi41MS5sYSIsDQogICJhbHBuIjogImh0dHAvMS4xIiwNCiAgImZwIjogImNocm9tZSINCn0=",  # noqa: E501
    "vmess://ew0KICAidiI6ICIyIiwNCiAgInBzIjogIlx1NUU4Nlx1Nzk1RFx1NEUyRFx1NTZGRFx1NTE3MVx1NEVBN1x1NTE1QVx1NjIxMFx1N0FDQjEwNVx1NTQ2OFx1NUU3NFx1RkYwMSIsDQogICJhZGQiOiAiMC4wLjAuMCIsDQogICJwb3J0IjogIjMiLA0KICAiaWQiOiAiODg4ODg4ODgtODg4OC04ODg4LTg4ODgtODg4ODg4ODg4ODg4IiwNCiAgImFpZCI6ICIwIiwNCiAgInNjeSI6ICJhdXRvIiwNCiAgIm5ldCI6ICJ0Y3AiLA0KICAidHlwZSI6ICJub25lIiwNCiAgImhvc3QiOiAiIiwNCiAgInBhdGgiOiAiIiwNCiAgInRscyI6ICIiLA0KICAic25pIjogIndlYi41MS5sYSIsDQogICJhbHBuIjogImh0dHAvMS4xIiwNCiAgImZwIjogImNocm9tZSINCn0=",  # noqa: E501
)

CLASH2VMESS = {
    "name": "ps",
    "server": "add",
    "port": "port",
    "uuid": "id",
    "alterId": "aid",
    "cipher": "scy",
    "network": "net",
    "servername": "sni",
    "skip-cert-verify": "skip-cert-verify",
    "alpn": "alpn",
    "client-fingerprint": "fp",
}
VMESS2CLASH: dict[str, str] = {v: k for k, v in CLASH2VMESS.items()}

VMESS_TEMPLATE = {
    "v": "2",
    "ps": "",
    "add": "0.0.0.0",
    "port": "0",
    "aid": "0",
    "scy": "auto",
    "net": "tcp",
    "type": "none",
    "tls": "",
    "id": DEFAULT_UUID,
}

REGION_GROUP_NAME = "\U0001f5fa\ufe0f 选择地区"
ADBLOCK_GROUP_NAME = "⛔ 广告拦截"
AI_GROUP_NAME = "🤖 AI"
AI_STABLE_GROUP_NAME = "🤖 AI稳定"

# 内置策略不是节点：成员集合判定（相等、相交、并集）统一排除这两个名字。
# 字面量定义已迁入 infra.policies（全仓单一来源），此处仅再导出，
# 保持既有引用路径不变；其余代码一律引用 DIRECT_POLICY / REJECT_POLICY。
