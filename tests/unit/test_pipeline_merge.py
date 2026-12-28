"""Pipeline merge behavior: MergeContext counting, poison gate, naming."""

from nomorewalls.pipeline.merge import MergeContext
from nomorewalls.pipeline.subscription import convert_items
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
