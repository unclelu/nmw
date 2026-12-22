"""Subscription parsing/filtering, item conversion, and merge behavior."""

import base64

from nomorewalls.pipeline.merge import MergeContext
from nomorewalls.pipeline.subscription import (
    apply_source_filters,
    convert_items,
    parse_subscription,
)
from nomorewalls.settings import Settings

SS_URI = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#My%20Node"


def ss_dict(
    name: str,
    server: str = "example.com",
    password: str = "password",
    port: int = 8388,
) -> dict:
    return {
        "name": name,
        "server": server,
        "port": port,
        "type": "ss",
        "password": password,
        "cipher": "aes-256-gcm",
    }


# -- parse_subscription --------------------------------------------------------


def test_parse_yaml_proxies_with_bang_str_replacement():
    text = (
        "proxies:\n"
        "  - name: Node1\n"
        "    type: ss\n"
        "    server: example.com\n"
        "    port: 8388\n"
        "    cipher: aes-256-gcm\n"
        "    password: !<str> 12345\n"
    )
    result = parse_subscription(text)
    assert result.parse_ok is True
    assert result.raw_count == 1
    assert result.error is None
    assert result.items[0]["password"] == "12345"
    assert isinstance(result.items[0]["password"], str)


def test_parse_uri_lines_branch():
    result = parse_subscription(SS_URI + "\n")
    assert result.parse_ok is True
    assert result.items == [SS_URI]
    assert result.raw_count == 1


def test_parse_yaml_failure_falls_back_to_lines(caplog):
    text = "proxies: [unclosed\n" + SS_URI + "\n"
    with caplog.at_level("WARNING"):
        result = parse_subscription(text)
    assert result.parse_ok is True
    assert result.error is None
    assert result.items == ["proxies: [unclosed", SS_URI]


def test_parse_yaml_without_proxies_list_falls_back():
    text = "proxies: notalist\n" + SS_URI + "\n"
    result = parse_subscription(text)
    assert result.parse_ok is True
    assert result.items[0] == "proxies: notalist"
    assert SS_URI in result.items


def test_parse_base64_standard_branch():
    payload = base64.b64encode((SS_URI + "\n").encode("utf-8")).decode("ascii")
    result = parse_subscription(payload)
    assert result.parse_ok is True
    assert result.items == [SS_URI]


def test_parse_base64_urlsafe_fallback():
    raw = "ss://x#ÿþ".encode()
    payload = base64.urlsafe_b64encode(raw).decode("ascii")
    assert "-" in payload or "_" in payload
    result = parse_subscription(payload)
    assert result.parse_ok is True
    assert result.items == ["ss://x#ÿþ"]


def test_parse_base64_total_failure():
    result = parse_subscription("!!!not-b64!!!")
    assert result.parse_ok is False
    assert result.items == []
    assert result.raw_count == 0
    assert result.error


def test_parse_empty_text_is_structurally_empty():
    result = parse_subscription("")
    assert result.parse_ok is True
    assert result.items == []
    assert result.raw_count == 0


# -- apply_source_filters -------------------------------------------------------


def test_filters_max_strict_greater_empties_whole_source():
    items = [SS_URI, SS_URI, SS_URI]
    kept, warning = apply_source_filters(items, {"max": 3})
    assert kept == items
    assert warning is None
    emptied, warning = apply_source_filters(items, {"max": 2})
    assert emptied == []
    assert warning is not None
    assert "3" in warning and "2" in warning


def test_filters_ignore_str_by_exact_scheme():
    items = ["vmess://a", "vmessx://b", "ss://c", "plain-no-scheme"]
    filtered, warning = apply_source_filters(items, {"ignore": ("vmess",)})
    assert warning is None
    assert filtered == ["vmessx://b", "ss://c", "plain-no-scheme"]


def test_filters_ignore_dict_by_type():
    items = [
        {"type": "vmess", "name": "a"},
        {"type": "ss", "name": "b"},
        {"name": "no-type"},
    ]
    filtered, _ = apply_source_filters(items, {"ignore": ("vmess",)})
    assert filtered == items[1:]


def test_filters_ignore_other_first_type_unchanged():
    items = [123, "ss://c"]
    filtered, warning = apply_source_filters(items, {"ignore": ("ss",)})
    assert filtered == items
    assert warning is None


def test_filters_no_cfg_returns_copy():
    items = [SS_URI]
    filtered, warning = apply_source_filters(items, {})
    assert filtered == items
    assert filtered is not items
    assert warning is None


# -- convert_items ---------------------------------------------------------------


def test_convert_valid_uri_and_dict():
    uri_result = convert_items([SS_URI])
    assert uri_result.parsed_count == 1
    data = uri_result.items_data[0]
    assert data["name"] == "My Node"
    assert data["port"] == 8388
    assert data["password"] == "password"
    assert uri_result.bad_line_count == 0
    assert uri_result.unsupported_count == 0

    dict_result = convert_items([ss_dict("Dict Node")])
    assert dict_result.parsed_count == 1
    assert dict_result.items_data[0]["name"] == "Dict Node"


def test_convert_dict_drops_nonstring_sni():
    item = ss_dict("N")
    item["sni"] = 12345
    result = convert_items([item])
    assert result.parsed_count == 1
    assert "sni" not in result.items_data[0]


def test_convert_unknown_uri_scheme_goes_to_unknown_set():
    result = convert_items(["foo://bar"])
    assert result.unknown == {"foo://bar"}
    assert result.unsupported_count == 1
    assert result.parsed_count == 0
    assert result.bad_line_count == 0


def test_convert_unknown_dict_type_kept_for_meta_passthrough():
    # 影子比对裁决: 无 codec 的 dict 类型 (hysteria/anytls/wireguard 等)
    # 在 meta 路径放行 (设计 4.2), 不丢弃; 准入由能力检查决定。
    result = convert_items(
        [{"name": "X", "type": "unknownproto", "server": "e.example", "port": 1}]
    )
    assert result.unsupported_count == 0
    assert result.unknown == set()
    assert result.parsed_count == 1
    assert result.items_data[0]["type"] == "unknownproto"


def test_convert_unknown_dict_types_distinct_identity():
    from nomorewalls.domain.identity import identity_key

    result = convert_items([
        {"name": "A", "type": "anytls", "server": "a.example", "port": 443, "password": "p1"},
        {"name": "B", "type": "anytls", "server": "b.example", "port": 443, "password": "p1"},
    ])
    assert result.parsed_count == 2
    keys = [identity_key(d) for d in result.items_data]
    assert keys[0] != keys[1]


def test_convert_vmess_dict_alterid_passes_through():
    # 旧语义: dict 路径 alterId 不强制 int ('0' 保持字符串), 仅 URI 路径 int()。
    result = convert_items([{
        "name": "V", "type": "vmess", "server": "v.example", "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555", "alterId": "0",
        "cipher": "auto", "network": "tcp",
    }])
    assert result.items_data[0]["alterId"] == "0"


def test_convert_str_without_scheme_separator_skipped_silently():
    result = convert_items(["just-a-name", ""])
    assert result.parsed_count == 0
    assert result.bad_line_count == 0
    assert result.unsupported_count == 0
    assert result.unknown == set()


def test_convert_bad_vmess_counts_bad_line():
    result = convert_items(["vmess://not-valid-json"])
    assert result.bad_line_count == 1
    assert result.parsed_count == 0


def test_convert_non_str_dict_items_count_bad():
    result = convert_items([123, None])
    assert result.bad_line_count == 2
    assert result.parsed_count == 0


# -- merge -------------------------------------------------------------------------


def _node_by_server(result, server: str):
    for node in result.merged.values():
        if node.data.get("server") == server:
            return node
    raise AssertionError(f"no merged node for {server}")


def test_merge_new_duplicate_counts_and_later_wins():
    ctx = MergeContext(Settings())
    ctx.add_items(0, [ss_dict("First", password="pw1")])
    ctx.add_items(1, [ss_dict("Second", password="pw1")])  # same identity
    result = ctx.finalize()
    assert len(result.merged) == 1
    node = next(iter(result.merged.values()))
    assert node.data["name"] == "Second"  # later wins
    assert node.classify_name == "First"  # classify stays with first
    stats0, stats1 = result.stats
    assert (stats0.new_unique_nodes, stats0.duplicate_nodes) == (1, 0)
    assert (stats1.new_unique_nodes, stats1.duplicate_nodes) == (0, 1)
    assert stats0.contributed_nodes == 1
    assert stats1.contributed_nodes == 1
    assert result.total_new == 1
    key = node.key
    assert set(result.used[key]) == {0, 1}


def test_merge_duplicate_still_occupies_allocator_name():
    ctx = MergeContext(Settings())
    ctx.add_items(
        0,
        [
            ss_dict("Dup", server="a.example.com"),
            ss_dict("Dup", server="a.example.com"),  # duplicate identity
            ss_dict("Dup", server="b.example.com"),  # distinct node
        ],
    )
    result = ctx.finalize()
    assert _node_by_server(result, "a.example.com").data["name"] == "Dup #1"
    assert _node_by_server(result, "b.example.com").data["name"] == "Dup #2"


def test_merge_poison_gate_removes_only_pure_poison_nodes():
    ctx = MergeContext(Settings())
    ctx.add_items(
        0,
        [
            ss_dict("Fake", server="8.8.8.8"),
            ss_dict("Shared", server="shared.example.com"),
        ],
    )
    ctx.add_items(
        1,
        [
            ss_dict("Shared", server="shared.example.com"),
            ss_dict("Clean", server="clean.example.com"),
        ],
    )
    result = ctx.finalize()
    servers = {node.data["server"] for node in result.merged.values()}
    assert servers == {"shared.example.com", "clean.example.com"}
    # total_new/stats are pre-gate values
    assert result.total_new == 3
    assert result.poisoned_source_ids == frozenset({0})
    stats0, _stats1 = result.stats
    assert stats0.poison_count == 1
    assert stats0.new_unique_nodes == 2


def test_merge_all_poisoned_empties_merged():
    ctx = MergeContext(Settings())
    ctx.add_items(0, [ss_dict("Fake", server="8.8.8.8")])
    result = ctx.finalize()
    assert result.merged == {}
    assert result.total_new == 1


def test_merge_name_show_src_prefixes_sorted_source_ids():
    ctx = MergeContext(Settings(name_show_src=True))
    ctx.add_items(0, [ss_dict("Node0", server="x.example.com")])
    ctx.add_items(1, [ss_dict("Other", server="other.example.com")])
    ctx.add_items(2, [ss_dict("Node2", server="x.example.com")])
    result = ctx.finalize()
    node = _node_by_server(result, "x.example.com")
    assert node.data["name"] == "0,2|Node2"
    assert node.classify_name == "Node0"
    other = _node_by_server(result, "other.example.com")
    assert other.data["name"] == "1|Other"


def test_merge_stop_replaces_with_fake_nodes_and_skips_name_show_src():
    ctx = MergeContext(Settings(stop=True, name_show_src=True))
    ctx.add_items(0, [ss_dict("Real", server="8.8.8.8")])
    result = ctx.finalize()
    assert len(result.merged) == 3
    ports = {node.data["port"] for node in result.merged.values()}
    assert ports == {1, 2, 3}
    assert all("|" not in str(node.data["name"]) for node in result.merged.values())
    assert result.used == {}


def test_merge_bad_node_missing_server_counts_bad():
    parsed = convert_items(
        [{"name": "NoServer", "type": "ss", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"}]
    )
    ctx = MergeContext(Settings())
    stats = ctx.add_parsed(0, parsed)
    result = ctx.finalize()
    assert result.merged == {}
    assert stats.bad_line_count >= 1
    assert stats.contributed_nodes == 0


def test_merge_unknown_union_from_parsed():
    parsed = convert_items(["foo://bar", SS_URI])
    ctx = MergeContext(Settings())
    stats = ctx.add_parsed(0, parsed)
    result = ctx.finalize()
    assert result.unknown == {"foo://bar"}
    assert stats.unsupported_count == 1
    assert stats.contributed_nodes == 1
    assert stats.parsed_count == 1


def test_end_to_end_yaml_parse_filter_convert_merge():
    text = (
        "proxies:\n"
        "  - name: A\n"
        "    type: ss\n"
        "    server: a.example.com\n"
        "    port: 8388\n"
        "    cipher: aes-256-gcm\n"
        "    password: pw\n"
        "  - name: B\n"
        "    type: ss\n"
        "    server: b.example.com\n"
        "    port: 8388\n"
        "    cipher: aes-256-gcm\n"
        "    password: pw\n"
    )
    parsed_sub = parse_subscription(text)
    assert parsed_sub.raw_count == 2
    filtered, warning = apply_source_filters(parsed_sub.items, {"max": 10})
    assert warning is None
    assert len(filtered) == 2
    converted = convert_items(filtered)
    assert converted.parsed_count == 2
    ctx = MergeContext(Settings())
    stats = ctx.add_parsed(0, converted)
    result = ctx.finalize()
    assert stats.contributed_nodes == 2
    assert stats.new_unique_nodes == 2
    assert len(result.merged) == 2
