"""Poison-node gate tests — Task 6 (expect FAIL until nodefilter lands)."""
import pytest

from nodefilter import is_non_routable_server, is_placeholder_uuid

POISON_URL = (
    "vmess://eyJ2IjogIjIiLCJwcyI6ICJcdTk2MzJcdTgzMDNcdTU4ODNcdTU5MTZcdTUyQkZcdTUyOUJcdTZFMTdcdTkwMEYiLCJhZGQiOiAiMTI3LjAuMC41MyIsInBvcnQiOiAiODAiLCJpZCI6ICI4ODg4ODg4OC04ODg4LTg4ODgtODg4OC04ODg4ODg4ODg4ODgiLCJhaWQiOiAiMCIsInNjeSI6ICJhdXRvIiwibmV0IjogInRjcCIsInR5cGUiOiAibm9uZSIsImhvc3QiOiAiIiwicGF0aCI6ICIiLCJ0bHMiOiAiIiwiZnAiOiAiY2hyb21lIn0="
)
PLACEHOLDER_UUID = "88888888-8888-8888-8888-888888888888"


def make_node(server="1.2.3.4", port=443, uuid="a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d", ntype="vmess"):
    from fetch import Node

    return Node({"type": ntype, "name": "probe", "server": server, "port": port, "uuid": uuid})


def test_full_poison_vmess_url_is_fake():
    from fetch import Node

    node = Node(POISON_URL)
    assert node.data["server"] == "127.0.0.53"
    assert node.isfake is True


def test_loopback_variants_rejected():
    assert is_non_routable_server("127.0.0.53") is True
    assert is_non_routable_server("127.0.0.1") is True
    assert is_non_routable_server("::1") is True
    assert make_node(server="127.0.0.53", port=80, uuid=PLACEHOLDER_UUID).isfake is True


@pytest.mark.parametrize(
    "server",
    ["10.0.0.1", "192.168.1.1", "172.16.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "::", "169.254.1.1"],
)
def test_non_routable_ranges_rejected(server):
    assert is_non_routable_server(server) is True


@pytest.mark.parametrize("server", ["1.2.3.4", "ru1.meowcat.me"])
def test_routable_servers_pass(server):
    assert is_non_routable_server(server) is False
    assert make_node(server=server).isfake is False


def test_placeholder_uuid_rejected_for_vmess_vless():
    assert is_placeholder_uuid(PLACEHOLDER_UUID) is True
    assert is_placeholder_uuid("a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d") is False
    assert make_node(server="1.2.3.4", uuid=PLACEHOLDER_UUID, ntype="vmess").isfake is True
    assert make_node(server="1.2.3.4", uuid=PLACEHOLDER_UUID, ntype="vless").isfake is True


def test_stop_fake_nodes_still_rejected():
    from fetch import STOP_FAKE_NODES, Node

    node = Node(STOP_FAKE_NODES.split()[0])
    assert node.data["server"] == "0.0.0.0"
    assert node.isfake is True


def test_node_fix_drops_bool_sni_from_yaml_subscription():
    # 回归 2026-12-11 sni:false 污染: Clash 订阅 YAML 里未加引号的 `sni: off`
    # 经 yaml.full_load (YAML 1.1) 解析为布尔 False, mihomo 整配置拒收
    # ("'sni' expected type 'string', got unconvertible type 'bool'")。
    from fetch import Node

    node = Node({
        "type": "hysteria2", "name": "probe", "server": "128.254.186.146",
        "port": 13337, "password": "p", "sni": False, "skip-cert-verify": True,
    })
    assert "sni" not in node.data


def test_node_fix_drops_non_string_string_fields_keeps_strings():
    from fetch import Node

    node = Node({
        "type": "vless", "name": "probe", "server": "1.2.3.4", "port": 443,
        "uuid": "a09f5c3e-8b5b-4f2e-9c1d-7e6f5a4b3c2d",
        "servername": True, "fingerprint": 123,
        "sni": "example.com", "client-fingerprint": "chrome",
    })
    assert "servername" not in node.data
    assert "fingerprint" not in node.data
    assert node.data["sni"] == "example.com"
    assert node.data["client-fingerprint"] == "chrome"
