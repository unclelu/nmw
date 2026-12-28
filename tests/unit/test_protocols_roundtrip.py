"""Stage-1 codec round-trip tests (plan: docs/结构修复方案-2026-12-29.md, root cause A).

Every codec: parse -> export -> re-parse must keep identity fields.
Field-level assertions guard the cases a round-trip alone cannot see
(first parse already dropping a field makes both identities empty-equal).
"""

import pytest

from nomorewalls.domain.constants import DEFAULT_UUID
from nomorewalls.infra.encoding import b64decodes, b64encodes_safe
from nomorewalls.protocols.base import (
    ProtocolParseError,
    build_query,
    compat_urlparse0,
    parse_query,
)
from nomorewalls.protocols.registry import codec_for_type, parse_uri, to_share_uri

UUID = "11111111-2222-3333-4444-555555555555"


def roundtrip_identity(uri: str):
    first = parse_uri(uri)
    codec = codec_for_type(str(first["type"]))
    second = parse_uri(to_share_uri(first))
    return codec.identity_fields(first), codec.identity_fields(second)


# ---------------------------------------------------------------------------
# Shared query helpers (base.py)
# ---------------------------------------------------------------------------


def test_parse_query_splits_before_unquoting():
    # %26 inside a value must not become a separator (injection/split fix).
    assert parse_query("path=%2Fa%26b%3Dc&k=v%20x") == {"path": "/a&b=c", "k": "v x"}


def test_parse_query_skips_bare_fragments_without_equals():
    assert parse_query("a=1&bare&b=2") == {"a": "1", "b": "2"}


def test_build_query_joins_with_ampersand_and_skips_none():
    assert build_query([("a", "1"), ("b", None), ("c", "x&y")]) == "a=1&c=x&y"


def test_compat_urlparse0_without_query_returns_empty_query():
    res = compat_urlparse0("ss://abc@example.com:8388")
    assert res.query == ""


def test_b64decodes_accepts_urlsafe_alphabet():
    payload = "subjectsÿþý?>>"
    encoded = b64encodes_safe(payload)
    assert "-" in encoded or "_" in encoded  # fixture really is urlsafe-only
    assert b64decodes(encoded) == payload


# ---------------------------------------------------------------------------
# ss: plugin field preserved, IPv6 server
# ---------------------------------------------------------------------------

SS_PLUGIN_URI = (
    "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388/"
    "?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#My%20Node"
)


def test_ss_plugin_maps_to_fields():
    data = parse_uri(SS_PLUGIN_URI)
    assert data["plugin"] == "obfs-local"
    assert data["plugin-opts"] == {"obfs": "http", "obfs-host": "cdn.example.com"}


def test_ss_plugin_roundtrip_identity():
    assert roundtrip_identity(SS_PLUGIN_URI)[0] == roundtrip_identity(SS_PLUGIN_URI)[1]


def test_ss_ipv6_server_roundtrip():
    uri = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@[2001:db8::1]:8388#V6"
    first, second = roundtrip_identity(uri)
    assert first == second
    assert first[1] == "[2001:db8::1]"


# ---------------------------------------------------------------------------
# vless: reality round-trip (export must not drop pbk/sid), tcp identity
# ---------------------------------------------------------------------------

VLESS_REALITY_URI = (
    f"vless://{UUID}@example.com:443?security=reality&pbk=pubkey123&sid=abcd"
    "&type=grpc&serviceName=myservice#Reality%20Node"
)


def test_vless_reality_roundtrip_keeps_reality_opts():
    first, second = roundtrip_identity(VLESS_REALITY_URI)
    assert first == second
    assert parse_uri(VLESS_REALITY_URI)["reality-opts"] == {
        "public-key": "pubkey123",
        "short-id": "abcd",
    }


def test_vless_tcp_roundtrip_identity():
    uri = (
        f"vless://{UUID}@example.com:443?security=tls&sni=example.com"
        "&flow=xtls-rprx-vision&fp=chrome&type=tcp#VLESS%20Node"
    )
    first, second = roundtrip_identity(uri)
    assert first == second


def test_vless_ws_path_without_host_roundtrip():
    uri = f"vless://{UUID}@example.com:443?security=tls&type=ws&path=%2Fws#WS"
    first, second = roundtrip_identity(uri)
    assert first == second


# ---------------------------------------------------------------------------
# trojan: skip-cert-verify alias key, grpc without serviceName must not crash
# ---------------------------------------------------------------------------


def test_trojan_skip_cert_verify_alias_key():
    uri = "trojan://pass@example.com:443?skip-cert-verify=1#T"
    assert parse_uri(uri)["skip-cert-verify"] is True


def test_trojan_grpc_without_service_name_exports_without_crash():
    data = {
        "type": "trojan",
        "name": "T",
        "server": "example.com",
        "port": 443,
        "password": "pass",
        "network": "grpc",
    }
    uri = to_share_uri(data)
    assert "serviceName" not in uri


# ---------------------------------------------------------------------------
# hysteria2: port-range form is a bad line, not a silent 443
# ---------------------------------------------------------------------------


def test_hysteria2_port_range_is_rejected():
    with pytest.raises(ProtocolParseError):
        parse_uri("hysteria2://pass@example.com:443-500#Range")


def test_hysteria2_comma_ports_still_parse():
    data = parse_uri("hysteria2://pass@example.com:443,600-700#Hop")
    assert data["port"] == 443
    assert data["ports"] == "600-700"


# ---------------------------------------------------------------------------
# vmess: urlsafe payload, alpn/fp preserved
# ---------------------------------------------------------------------------

VMESS_URLSAFE_PAYLOAD = (
    "eyJ2IjogIjIiLCAicHMiOiAiw7_DvsO9LXN1YmplY3RzPz8iLCAiYWRkIjogImV4YW1wbGUuY29t"
    "IiwgInBvcnQiOiAiNDQzIiwgImlkIjogIjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1"
    "NSIsICJhaWQiOiAiMCIsICJzY3kiOiAiYXV0byIsICJuZXQiOiAidGNwIiwgInR5cGUiOiAibm9uZSIs"
    "ICJ0bHMiOiAiIiwgInNuaSI6ICIiLCAiYWxwbiI6ICJoMixodHRwLzEuMSIsICJmcCI6ICJjaHJvbWUifQ=="
)


def test_vmess_urlsafe_payload_parses():
    data = parse_uri(f"vmess://{VMESS_URLSAFE_PAYLOAD}")
    assert data["server"] == "example.com"
    assert data["uuid"] == UUID


def test_vmess_alpn_and_fingerprint_preserved():
    data = parse_uri(f"vmess://{VMESS_URLSAFE_PAYLOAD}")
    assert data["alpn"] == ["h2", "http/1.1"]
    assert data["client-fingerprint"] == "chrome"
    first, second = roundtrip_identity(f"vmess://{VMESS_URLSAFE_PAYLOAD}")
    assert first == second


# ---------------------------------------------------------------------------
# legacy: percent-encoded credentials decoded on parse, quoted on export;
# None credentials/port never exported as the literal text "None"
# ---------------------------------------------------------------------------


def test_legacy_percent_credentials_decoded():
    data = parse_uri("socks5://us%40er:p%3Ass%2Fword@example.com:1080")
    assert data["username"] == "us@er"
    assert data["password"] == "p:ss/word"


def test_legacy_percent_credentials_roundtrip():
    first, second = roundtrip_identity("socks5://us%40er:p%3Ass%2Fword@example.com:1080")
    assert first == second


def test_legacy_none_credentials_not_exported_as_text():
    data = {
        "type": "http",
        "name": "x",
        "server": "example.com",
        "port": 80,
        "username": None,
        "password": None,
        "tls": False,
    }
    assert "None" not in to_share_uri(data)


def test_legacy_none_port_not_exported_as_text():
    data = {
        "type": "socks5",
        "name": "x",
        "server": "example.com",
        "port": None,
        "username": "u",
        "password": "p",
        "tls": False,
    }
    uri = to_share_uri(data)
    assert "None" not in uri
    assert uri.startswith("socks5://u:p@example.com")


# ---------------------------------------------------------------------------
# ssr / tuic round-trips
# ---------------------------------------------------------------------------


def test_ssr_roundtrip_identity():
    uri = (
        "ssr://ZXhhbXBsZS5jb206ODM4ODpvcmlnaW46YWVzLTEyOC1jZmI6cGxhaW46Y0dGemMzZHZjbVEv"
        "P3JlbWFya3M9VTFOU0lFNXZaR1Umb2Jmc3BhcmFtPWIySm1jM1poYkEmcHJvdG9wYXJhbT1jSEp2"
        "ZEc5MllXdyZncm91cD1iWGxuY205MWNB"
    )
    first, second = roundtrip_identity(uri)
    assert first == second


def test_tuic_roundtrip_identity():
    uri = (
        f"tuic://{UUID}:tpass@example.com:8443?allow_insecure=1&alpn=h3"
        "&congestion_control=bbr&sni=example.com#TUIC%20Node"
    )
    first, second = roundtrip_identity(uri)
    assert first == second


def test_default_uuid_import_sanity():
    # guard against accidental constant renames used above
    assert DEFAULT_UUID


# ---------------------------------------------------------------------------
# Hostile values: characters that are URL-structure syntax (& = # ? / @ :)
# inside field values must survive export -> parse unchanged, not inject
# extra query parameters or split the authority apart.
# ---------------------------------------------------------------------------


def test_trojan_hostile_values_roundtrip():
    data = {
        "type": "trojan",
        "name": "n#me?x",
        "server": "srv.example.com",
        "port": 443,
        "password": "p@ss/w:rd",
        "sni": "a&b=c.example.com",
        "network": "ws",
        "ws-opts": {"path": "/x?a=1&injected=evil", "headers": {"Host": "h.example.com&z=9"}},
    }
    back = parse_uri(to_share_uri(data))
    assert back["password"] == "p@ss/w:rd"
    assert back["server"] == "srv.example.com"
    assert back["port"] == 443
    assert back["sni"] == "a&b=c.example.com"
    assert back["ws-opts"]["path"] == "/x?a=1&injected=evil"
    assert back["ws-opts"]["headers"]["Host"] == "h.example.com&z=9"
    assert back["name"] == "n#me?x"


def test_trojan_grpc_service_name_with_ampersand_roundtrip():
    data = {
        "type": "trojan",
        "name": "g",
        "server": "srv.example.com",
        "port": 443,
        "password": "pw",
        "network": "grpc",
        "grpc-opts": {"grpc-service-name": "svc&admin=1"},
    }
    back = parse_uri(to_share_uri(data))
    assert back["grpc-opts"]["grpc-service-name"] == "svc&admin=1"


def test_vless_hostile_values_roundtrip():
    data = {
        "type": "vless",
        "name": "v",
        "server": "srv.example.com",
        "port": 443,
        "uuid": UUID,
        "servername": "s&x=1.example.com",
        "client-fingerprint": "chrome&fp=1",
        "network": "ws",
        "ws-opts": {"path": "/p&injected=1", "headers": {"Host": "h.example.com"}},
        "reality-opts": {"public-key": "PUB&KEY=1", "short-id": "ab&c=1"},
    }
    back = parse_uri(to_share_uri(data))
    assert back["servername"] == "s&x=1.example.com"
    assert back["client-fingerprint"] == "chrome&fp=1"
    assert back["ws-opts"]["path"] == "/p&injected=1"
    assert back["reality-opts"] == {"public-key": "PUB&KEY=1", "short-id": "ab&c=1"}


def test_hysteria2_hostile_values_roundtrip():
    data = {
        "type": "hysteria2",
        "name": "hy",
        "server": "srv.example.com",
        "port": 443,
        "password": "p/a:ss",
        "sni": "s&x=1",
        "obfs": "salamander",
        "obfs-password": "o&b=1",
        "client-fingerprint": "firefox&x=1",
    }
    back = parse_uri(to_share_uri(data))
    assert back["password"] == "p/a:ss"
    assert back["sni"] == "s&x=1"
    assert back["obfs-password"] == "o&b=1"
    assert back["client-fingerprint"] == "firefox&x=1"


def test_tuic_hostile_values_roundtrip():
    data = {
        "type": "tuic",
        "name": "tu",
        "server": "srv.example.com",
        "port": 443,
        "uuid": "u/u",
        "password": "p:a",
        "sni": "s&x=1",
        "congestion-controller": "bbr&x=1",
        "udp-relay-mode": "native",
        "client-fingerprint": "chrome&x=1",
    }
    back = parse_uri(to_share_uri(data))
    assert back["uuid"] == "u/u"
    assert back["password"] == "p:a"
    assert back["sni"] == "s&x=1"
    assert back["congestion-controller"] == "bbr&x=1"
    assert back["client-fingerprint"] == "chrome&x=1"


def test_trojan_ipv6_server_export_is_bracketed():
    data = {
        "type": "trojan",
        "name": "v6",
        "server": "::1",
        "port": 443,
        "password": "pw",
    }
    uri = to_share_uri(data)
    assert "@[::1]:443" in uri
    # 解析侧既有约定: IPv6 server 以方括号形式存储(见 SS 用例)。
    assert parse_uri(uri)["server"] == "[::1]"


def test_ssr_ipv6_server_roundtrip():
    data = {
        "type": "ssr",
        "name": "r",
        "server": "::1",
        "port": 8388,
        "protocol": "auth_sha1_v4",
        "cipher": "aes-128-cfb",
        "obfs": "plain",
        "password": "pw",
    }
    back = parse_uri(to_share_uri(data))
    assert back["server"] == "[::1]"  # 解析侧方括号约定, 同上
    assert back["port"] == "8388"
    assert back["protocol"] == "auth_sha1_v4"
    assert back["cipher"] == "aes-128-cfb"
    assert back["obfs"] == "plain"


def test_ssr_name_with_ampersand_roundtrip():
    data = {
        "type": "ssr",
        "name": "a&b=c",
        "server": "srv.example.com",
        "port": 8388,
        "protocol": "origin",
        "cipher": "aes-128-cfb",
        "obfs": "plain",
        "password": "pw",
    }
    back = parse_uri(to_share_uri(data))
    assert back["name"] == "a&b=c"


def test_vmess_alterid_string_exports_as_int():
    import json as _json

    data = {
        "type": "vmess",
        "name": "vm",
        "server": "srv.example.com",
        "port": 443,
        "uuid": UUID,
        "alterId": "0",
        "cipher": "auto",
        "tls": False,
    }
    payload = _json.loads(b64decodes(to_share_uri(data).split("://", 1)[1]))
    assert payload["aid"] == 0


def test_tuic_missing_port_defaults_to_443():
    data = parse_uri(f"tuic://{UUID}:pw@srv.example.com#T")
    assert data["port"] == 443


def test_legacy_normalize_https_type_becomes_http_with_tls():
    from nomorewalls.protocols.legacy import LegacyCodec

    normalized = LegacyCodec().normalize(
        {"type": "https", "server": "srv.example.com", "port": 443, "username": "u", "password": "p"}
    )
    assert normalized["type"] == "http"
    assert normalized["tls"] is True


def test_normalize_rejects_fractional_float_port():
    from nomorewalls.protocols.base import normalize_common

    with pytest.raises(ValueError, match="port"):
        normalize_common({"server": "srv.example.com", "port": 443.9})
    assert normalize_common({"server": "srv.example.com", "port": 443.0})["port"] == 443
