"""Golden tests: new codecs must match old fetch.Node byte-for-byte.

Expected data/url values below were produced by the old ``fetch.Node``
(parse then ``.url``) for the same input URIs. Node normalization (port int,
empty name, http/socks5 empty-drop) is part of the expected ``data``.

Stage-1 codec fixes intentionally changed four vectors: trojan query values
are now decoded on parse (path %2Fws -> /ws), vless exports its tcp network
and its reality credentials instead of dropping them, and ssr export emits
the "/?" separator with name/params in their stored wire form (no
double-encoding). See the stage-1 acceptance list in
docs/结构修复方案-2026-12-29.md.
"""

import pytest

from nomorewalls.domain.models import Node
from nomorewalls.protocols.registry import parse_uri, to_share_uri

VECTORS = [
    (
        "vmess://eyJ2IjogIjIiLCAicHMiOiAiVk0gTm9kZSIsICJhZGQiOiAiZXhhbXBsZS5jb20iLCAicG9ydCI6ICI0NDMiLCAiaWQiOiAiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwgImFpZCI6ICIwIiwgInNjeSI6ICJhdXRvIiwgIm5ldCI6ICJ3cyIsICJ0eXBlIjogIm5vbmUiLCAiaG9zdCI6ICJjZG4uZXhhbXBsZS5jb20iLCAicGF0aCI6ICIvd3MiLCAidGxzIjogInRscyIsICJzbmkiOiAiZXhhbXBsZS5jb20ifQ==",
        {
            "name": "VM Node",
            "server": "example.com",
            "port": 443,
            "alterId": 0,
            "cipher": "auto",
            "network": "ws",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "servername": "example.com",
            "tls": True,
            "ws-opts": {"path": "/ws", "headers": {"Host": "cdn.example.com"}},
            "type": "vmess",
        },
        "vmess://eyJ2IjogIjIiLCAicHMiOiAiVk0gTm9kZSIsICJhZGQiOiAiZXhhbXBsZS5jb20iLCAicG9ydCI6IDQ0MywgImFpZCI6IDAsICJzY3kiOiAiYXV0byIsICJuZXQiOiAid3MiLCAidHlwZSI6ICJub25lIiwgInRscyI6ICJ0bHMiLCAiaWQiOiAiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwgInNuaSI6ICJleGFtcGxlLmNvbSIsICJob3N0IjogImNkbi5leGFtcGxlLmNvbSIsICJwYXRoIjogIi93cyJ9",
    ),
    (
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#My%20Node",
        {
            "name": "My Node",
            "server": "example.com",
            "port": 8388,
            "type": "ss",
            "password": "password",
            "cipher": "aes-256-gcm",
        },
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#My%20Node",
    ),
    (
        "ssr://ZXhhbXBsZS5jb206ODM4ODpvcmlnaW46YWVzLTEyOC1jZmI6cGxhaW46Y0dGemMzZHZjbVEvP3JlbWFya3M9VTFOU0lFNXZaR1Umb2Jmc3BhcmFtPWIySm1jM1poYkEmcHJvdG9wYXJhbT1jSEp2ZEc5MllXdyZncm91cD1iWGxuY205MWNB",
        {
            "type": "ssr",
            "server": "example.com",
            "port": 8388,
            "protocol": "origin",
            "cipher": "aes-128-cfb",
            "obfs": "plain",
            "password": "password",
            "name": "U1NSIE5vZGU",
            "obfs-param": "b2Jmc3ZhbA",
            "protocol-param": "cHJvdG92YWw",
            "group": "bXlncm91cA",
        },
        "ssr://example.com:8388:origin:aes-128-cfb:plain:cGFzc3dvcmQ=/?remarks=U1NSIE5vZGU&obfsparam=b2Jmc3ZhbA&protoparam=cHJvdG92YWw&group=bXlncm91cA",
    ),
    (
        "trojan://pass%20word@example.com:443?allowInsecure=1&sni=example.com&alpn=h2%2Chttp%2F1.1&type=ws&host=cdn.example.com&path=%2Fws#Trojan%20Node",
        {
            "name": "Trojan Node",
            "server": "example.com",
            "port": 443,
            "type": "trojan",
            "password": "pass word",
            "skip-cert-verify": True,
            "sni": "example.com",
            "alpn": ["h2", "http/1.1"],
            "network": "ws",
            "ws-opts": {"headers": {"Host": "cdn.example.com"}, "path": "/ws"},
        },
        "trojan://pass%20word@example.com:443?allowInsecure=1&sni=example.com&alpn=h2%2Chttp/1.1&type=ws&host=cdn.example.com&path=/ws#Trojan%20Node",
    ),
    (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&flow=xtls-rprx-vision&fp=chrome&type=tcp#VLESS%20Node",
        {
            "name": "VLESS Node",
            "server": "example.com",
            "port": 443,
            "type": "vless",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": True,
            "servername": "example.com",
            "flow": "xtls-rprx-vision!",
            "client-fingerprint": "chrome",
            "network": "tcp",
        },
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?sni=example.com&type=tcp&flow=xtls-rprx-vision&fp=chrome&security=tls#VLESS%20Node",
    ),
    (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=pubkey123&sid=abcd&type=grpc&serviceName=myservice#Reality%20Node",
        {
            "name": "Reality Node",
            "server": "example.com",
            "port": 443,
            "type": "vless",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": True,
            "reality-opts": {"public-key": "pubkey123", "short-id": "abcd"},
            "network": "grpc",
            "grpc-opts": {"grpc-service-name": "myservice"},
        },
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=grpc&serviceName=myservice&security=reality&pbk=pubkey123&sid=abcd#Reality%20Node",
    ),
    (
        "hysteria2://pass@example.com:443?insecure=1&sni=example.com&alpn=h3&obfs=salamander&obfs-password=secret#Hy2%20Node",
        {
            "name": "Hy2 Node",
            "server": "example.com",
            "type": "hysteria2",
            "password": "pass",
            "port": 443,
            "tls": False,
            "skip-cert-verify": True,
            "sni": "example.com",
            "alpn": ["h3"],
            "obfs": "salamander",
            "obfs-password": "secret",
        },
        "hysteria2://pass@example.com:443?insecure=1&alpn=h3&sni=example.com&obfs=salamander&obfs-password=secret#Hy2%20Node",
    ),
    (
        "tuic://11111111-2222-3333-4444-555555555555:tpass@example.com:8443?allow_insecure=1&alpn=h3&congestion_control=bbr&sni=example.com#TUIC%20Node",
        {
            "name": "TUIC Node",
            "server": "example.com",
            "type": "tuic",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "tpass",
            "port": 8443,
            "skip-cert-verify": True,
            "alpn": ["h3"],
            "congestion-controller": "bbr",
            "sni": "example.com",
        },
        "tuic://11111111-2222-3333-4444-555555555555:tpass@example.com:8443?allow_insecure=1&alpn=h3&congestion_control=bbr&sni=example.com#TUIC%20Node",
    ),
    (
        "socks5://user:pw@example.com:1080",
        {
            "name": "未命名",
            "type": "socks5",
            "tls": False,
            "server": "example.com",
            "port": 1080,
            "username": "user",
            "password": "pw",
        },
        "socks5://user:pw@example.com:1080",
    ),
    (
        "https://user:pw@example.com:8443",
        {
            "name": "未命名",
            "type": "http",
            "tls": True,
            "server": "example.com",
            "port": 8443,
            "username": "user",
            "password": "pw",
        },
        "https://user:pw@example.com:8443",
    ),
    (
        "hy2://pass@example.com:443?insecure=0#Hy2Short",
        {
            "name": "Hy2Short",
            "server": "example.com",
            "type": "hysteria2",
            "password": "pass",
            "port": 443,
            "tls": False,
            "skip-cert-verify": False,
        },
        "hysteria2://pass@example.com:443?insecure=0#Hy2Short",
    ),
]


@pytest.mark.parametrize(("uri", "expected_data", "expected_url"), VECTORS)
def test_golden_parse_and_share_uri(uri, expected_data, expected_url):
    node = Node(uri)
    assert node.data == expected_data
    assert node.url == expected_url
    assert to_share_uri(node.data) == expected_url


def test_golden_raw_parse_ssr_port_stays_string():
    raw = parse_uri(VECTORS[2][0])
    assert raw["port"] == "8388"
    assert raw["name"] == "U1NSIE5vZGU"
