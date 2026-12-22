from nomorewalls.domain.capabilities import (
    clash_config,
    clash_output_for,
    isfake,
    substitute_placeholder_uuid,
    supports_clash,
    supports_meta,
    supports_ray,
)
from nomorewalls.domain.constants import DEFAULT_UUID, SYNTHETIC_UUID
from nomorewalls.domain.filters import (
    is_non_routable_server,
    is_placeholder_uuid,
    is_valid_host,
)
from nomorewalls.domain.models import NameAllocator, Node, NodeView, format_name, name_rate
from nomorewalls.settings import Settings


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
        "name": "V", "type": "vmess", "server": "example.com", "port": 443,
        "uuid": DEFAULT_UUID, "alterId": 0, "cipher": "auto", "network": "tcp",
        "tls": False,
    }
    assert isfake(vmess) is True
    stopped = Settings(stop=True)
    assert isfake(_ss(server="8.8.8.8"), settings=stopped) is False


def test_supports_clash_cipher_and_types():
    assert supports_clash(_ss()) is True
    assert supports_clash(_ss(cipher="unknown-cipher")) is False
    assert supports_clash(_ss(cipher="unknown-cipher"), meta=True) is False
    assert supports_clash(_ss(cipher="2022-blake3-aes-256-gcm"), meta=True) is True
    trojan = {"name": "T", "type": "trojan", "server": "example.com", "port": 443, "password": "p"}
    assert supports_clash(trojan) is True
    assert supports_meta(trojan) is True
    hysteria2 = {
        "name": "H", "type": "hysteria2", "server": "example.com", "port": 443,
        "password": "p",
    }
    assert supports_clash(hysteria2) is False


def test_supports_reality_len43_bug_preserved():
    vless = {
        "name": "V", "type": "vless", "server": "example.com", "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555", "tls": True,
        "reality-opts": {"public-key": "abc", "short-id": "ab"},
    }
    # old fetch.py:902 compares len(dict) != 43 -> always False here.
    assert supports_clash(vless) is False
    assert supports_clash(dict(vless, **{"reality-opts": {}})) is False


def test_supports_ssr_obfs_protocol():
    ssr = {
        "name": "S", "type": "ssr", "server": "example.com", "port": 8388,
        "protocol": "origin", "cipher": "aes-256-gcm", "obfs": "plain",
        "obfs-password": "pw", "password": "pw",
    }
    assert supports_clash(ssr) is True
    assert supports_clash(dict(ssr, obfs="bogus")) is False


def test_supports_ray_socks5_tls():
    socks = {
        "name": "S", "type": "socks5", "server": "example.com", "port": 1080,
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


def test_node_view_caches():
    node = Node(_ss())
    view = NodeView(node)
    assert view.classify_name == "Node A"
    assert view.clash_out is not None
    assert view.meta_out is not None
    assert view.ray_ok is True
    assert view.share_uri == node.url
    assert view.category == ()
