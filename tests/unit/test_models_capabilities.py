from typing import Any, cast

import pytest

from nomorewalls.domain.capabilities import (
    clash_config,
    clash_output_for,
    isfake,
    substitute_placeholder_uuid,
    supports_clash,
    supports_meta,
    supports_ray,
)
from nomorewalls.domain.constants import DEFAULT_UUID, STOP_FAKE_NODES, SYNTHETIC_UUID
from nomorewalls.domain.filters import (
    is_non_routable_server,
    is_placeholder_uuid,
    is_valid_host,
)
from nomorewalls.domain.models import NameAllocator, Node, NodeView, format_name, name_rate


def _ss(**overrides):
    data = {
        "name": "Node A",
        "type": "ss",
        "server": "example.com",
        "port": 8388,
        "cipher": "aes-256-gcm",
        "password": "pw",
    }
    data.update(overrides)
    return data


def test_node_normalize_and_identity():
    node = Node(_ss(port="8388", password=12345, sni=False))
    assert node.data["port"] == 8388
    assert node.data["password"] == "12345"
    assert "sni" not in node.data
    assert node.classify_name == "Node A"
    assert node.names == frozenset({"Node A"})
    assert node.key == Node(_ss(password="12345")).key


def test_node_merge_later_wins_classify_stays():
    first = Node(_ss(name="First"))
    second = Node(_ss(name="Second", password="other"))
    merged = first.merge(second)
    assert merged.data["name"] == "Second"
    assert merged.data["password"] == "other"
    assert merged.classify_name == "First"
    assert merged.names == frozenset({"First", "Second"})


def test_name_rate_ordering():
    assert name_rate("@bad") < name_rate("plain")
    assert name_rate("🇯🇵 JP") > name_rate("plain")


def test_format_name_banned_and_show_type():
    node = Node(_ss(name="hello 翻墙 world"))
    formatted = format_name(node, banned_words=("翻墙",))
    assert "翻墙" not in formatted
    assert "**" in formatted
    typed = format_name(node, name_show_type=True, banned_words=())
    assert typed.startswith("[SS] ")


def test_name_allocator_dedup():
    allocator = NameAllocator(banned_words=())
    first = Node(_ss(name="Dup"))
    second = Node(_ss(name="Dup", server="other.example.com"))
    assert allocator.format_name(first) == "Dup"
    assert allocator.format_name(second) == "Dup #1"


def test_filters():
    assert is_non_routable_server("127.0.0.1") is True
    assert is_non_routable_server("8.8.8.8") is False
    assert is_non_routable_server("example.com") is False
    assert is_placeholder_uuid(" " + DEFAULT_UUID.upper() + " ") is True
    assert is_valid_host("[::1]") is True
    assert is_valid_host("[1.2.3.4]") is False


def test_isfake_rules():
    assert isfake(_ss()) is False
    assert isfake(_ss(server="8.8.8.8")) is True
    assert isfake(_ss(server="127.0.0.1")) is True
    assert isfake(_ss(server="www.google.com")) is True
    assert isfake(_ss(port=10)) is True
    vmess = {
        "name": "V",
        "type": "vmess",
        "server": "example.com",
        "port": 443,
        "uuid": DEFAULT_UUID,
        "alterId": 0,
        "cipher": "auto",
        "network": "tcp",
        "tls": False,
    }
    assert isfake(vmess) is True
    assert isfake(_ss(server="8.8.8.8"), stop=True) is False


def test_supports_clash_cipher_and_types():
    assert supports_clash(_ss()) is True
    assert supports_clash(_ss(cipher="unknown-cipher")) is False
    assert supports_clash(_ss(cipher="unknown-cipher"), meta=True) is False
    assert supports_clash(_ss(cipher="2022-blake3-aes-256-gcm"), meta=True) is True
    trojan = {"name": "T", "type": "trojan", "server": "example.com", "port": 443, "password": "p"}
    assert supports_clash(trojan) is True
    assert supports_meta(trojan) is True
    hysteria2 = {
        "name": "H",
        "type": "hysteria2",
        "server": "example.com",
        "port": 443,
        "password": "p",
    }
    assert supports_clash(hysteria2) is False


def test_supports_reality_public_key_validation():
    vless = {
        "name": "V",
        "type": "vless",
        "server": "example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "tls": True,
        "reality-opts": {"public-key": "abc", "short-id": "ab"},
    }
    # Non-meta vless is always False (type gate). The reality gate itself is
    # exercised via meta: the public-key string must be 43-char base64url.
    assert supports_clash(vless) is False
    assert supports_meta(vless) is False
    assert supports_meta(dict(vless, **{"reality-opts": {}})) is False
    assert supports_meta(dict(vless, **{"reality-opts": {"public-key": "A" * 43, "short-id": "ab"}})) is True
    # A 43-entry dict with a short public-key must not pass (old len() bug).
    bogus: dict[str, Any] = {f"k{i}": i for i in range(42)}
    bogus["public-key"] = "abc"
    assert supports_meta(dict(vless, **{"reality-opts": bogus})) is False


def test_supports_ssr_obfs_protocol():
    ssr = {
        "name": "S",
        "type": "ssr",
        "server": "example.com",
        "port": 8388,
        "protocol": "origin",
        "cipher": "aes-256-gcm",
        "obfs": "plain",
        "obfs-password": "pw",
        "password": "pw",
    }
    assert supports_clash(ssr) is True
    assert supports_clash(dict(ssr, obfs="bogus")) is False


def test_supports_ray_socks5_tls():
    socks = {
        "name": "S",
        "type": "socks5",
        "server": "example.com",
        "port": 1080,
        "tls": True,
    }
    assert supports_ray(socks) is False
    assert supports_ray(dict(socks, tls=False)) is True


def test_clash_config_no_str_prefix_and_uuid_fix():
    data = _ss(password="12345", uuid="short")
    out = clash_config(data)
    assert out["password"] == "12345"
    assert out["uuid"] == DEFAULT_UUID
    assert clash_output_for(_ss(cipher="bogus-cipher")) is None


def test_substitute_placeholder_uuid():
    data = {"type": "vless", "uuid": DEFAULT_UUID}
    assert substitute_placeholder_uuid(data)["uuid"] == SYNTHETIC_UUID
    assert data["uuid"] == DEFAULT_UUID


# --- migrated from tests/test_poison_gate.py (deduped, new APIs) ---

POISON_URL = "vmess://eyJ2IjogIjIiLCJwcyI6ICJcdTk2MzJcdTgzMDNcdTU4ODNcdTU5MTZcdTUyQkZcdTUyOUJcdTZFMTdcdTkwMEYiLCJhZGQiOiAiMTI3LjAuMC41MyIsInBvcnQiOiAiODAiLCJpZCI6ICI4ODg4ODg4OC04ODg4LTg4ODgtODg4ODg4ODg4ODg4IiwNCiAgImFpZCI6ICIwIiwNCiAgInNjeSI6ICJhdXRvIiwNCiAgIm5ldCI6ICJ0Y3AiLA0KICAidHlwZSI6ICJub25lIiwNCiAgImhvc3QiOiAiIiwNCiAgInBhdGgiOiAiIiwNCiAgInRscyI6ICIiLA0KICAic25pIjogIndlYi41MS5sYSIsDQogICJhbHBuIjogImh0dHAvMS4xIiwNCiAgImZwIjogImNocm9tZSINCn0="  # noqa: E501


def test_full_poison_vmess_url_is_fake():
    node = Node(POISON_URL)
    assert node.data["server"] == "127.0.0.53"
    assert isfake(node.data) is True


def test_loopback_variants_rejected():
    assert is_non_routable_server("127.0.0.53") is True
    assert is_non_routable_server("::1") is True
    vmess = {
        "name": "probe",
        "type": "vmess",
        "server": "127.0.0.53",
        "port": 80,
        "uuid": DEFAULT_UUID,
    }
    assert isfake(vmess) is True


@pytest.mark.parametrize(
    "server",
    ["10.0.0.1", "192.168.1.1", "172.16.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "::", "169.254.1.1"],
)
def test_non_routable_ranges_rejected(server):
    assert is_non_routable_server(server) is True


@pytest.mark.parametrize("server", ["1.2.3.4", "ru1.meowcat.me"])
def test_routable_servers_pass(server):
    assert is_non_routable_server(server) is False
    vmess = {
        "name": "probe",
        "type": "vmess",
        "server": server,
        "port": 443,
        "uuid": "a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d",
    }
    assert isfake(vmess) is False


def test_placeholder_uuid_rejected_for_vmess_vless():
    assert is_placeholder_uuid(DEFAULT_UUID) is True
    assert is_placeholder_uuid("a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d") is False
    for ntype in ("vmess", "vless"):
        data = {
            "name": "probe",
            "type": ntype,
            "server": "1.2.3.4",
            "port": 443,
            "uuid": DEFAULT_UUID,
        }
        assert isfake(data) is True


def test_stop_fake_nodes_still_rejected():
    node = Node(STOP_FAKE_NODES[0])  # tuple form in new constants
    assert node.data["server"] == "0.0.0.0"
    assert isfake(node.data) is True


def test_node_drops_non_string_string_fields_keeps_strings():
    node = Node(
        {
            "type": "vless",
            "name": "probe",
            "server": "1.2.3.4",
            "port": 443,
            "uuid": "a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d",
            "servername": True,
            "fingerprint": 123,
            "sni": "example.com",
            "client-fingerprint": "chrome",
        }
    )
    assert "servername" not in node.data
    assert "fingerprint" not in node.data
    assert node.data["sni"] == "example.com"
    assert node.data["client-fingerprint"] == "chrome"


def test_node_view_caches():
    node = Node(_ss())
    view = NodeView(node)
    assert view.classify_name == "Node A"
    assert view.clash_out is not None
    assert view.meta_out is not None
    assert view.ray_ok is True
    assert view.share_uri == node.url
    assert view.category == ()


def test_trojan_never_gets_forced_tls():
    trojan = {
        "name": "T",
        "type": "trojan",
        "server": "example.com",
        "port": 443,
        "password": "pw",
        "network": "grpc",
    }
    out = clash_output_for(trojan, meta=False)
    assert out is not None
    assert "tls" not in out
    reality = {
        "name": "T2",
        "type": "trojan",
        "server": "example.com",
        "port": 443,
        "password": "pw",
        "reality-opts": {"public-key": "k" * 43},
    }
    out2 = clash_output_for(reality, meta=False)
    assert out2 is not None
    assert "tls" not in out2


def test_node_data_mutation_does_not_leak():
    # .data hands out a deepcopy: mutating the returned mapping (even
    # nested dicts) must never corrupt the frozen node's own data.
    node = Node(_ss())
    leaked = cast(dict[str, Any], node.data)
    leaked["password"] = "mutated"
    assert node.data["password"] == "pw"


def test_wireguard_private_key_distinguishes_identity():
    from nomorewalls.domain.identity import identity_key

    base = {
        "type": "wireguard",
        "server": "example.com",
        "port": 51820,
        "public-key": "PUB",
        "private-key": "PRIV1",
    }
    other = dict(base, **{"private-key": "PRIV2"})
    assert identity_key(base) != identity_key(other)
    assert identity_key(base) == identity_key(dict(base))


def test_vmess_alterid_str_int_same_identity_output_untouched():
    from nomorewalls.domain.identity import identity_key

    base = {
        "type": "vmess",
        "server": "example.com",
        "port": 443,
        "uuid": "a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d",
        "alterId": "0",
        "cipher": "auto",
    }
    as_int = dict(base, alterId=0)
    assert identity_key(base) == identity_key(as_int)
    assert base["alterId"] == "0"
