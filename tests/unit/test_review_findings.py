"""复核确认成立项的回归测试: 阈值 0 被吞、探针畸形骨架、期望成员顺序。"""

from types import SimpleNamespace

import pytest

from nomorewalls.probe.report import (
    GroupExpectation,
    InvariantError,
    _check_group_expectations,
    _threshold,
)
from nomorewalls.probe.runner import load_inputs


def test_threshold_zero_is_respected_not_swallowed():
    assert _threshold(SimpleNamespace(min_country_group_size=0)) == 0
    assert _threshold(SimpleNamespace(min_country_group_size=2)) == 2
    assert _threshold(SimpleNamespace(min_country_group_size=None)) == 3


def test_load_inputs_rejects_malformed_proxy_groups(tmp_path):
    meta = tmp_path / "meta.yml"
    meta.write_text("proxies:\n  - name: n\n    server: s.example.com\nproxy-groups: broken\n", encoding="utf-8")
    clash = tmp_path / "clash.yml"
    clash.write_text("proxy-groups:\n  - name: g\n", encoding="utf-8")
    with pytest.raises(ValueError, match="proxy-groups"):
        load_inputs(meta, clash)


def test_load_inputs_rejects_non_mapping_group_entry(tmp_path):
    meta = tmp_path / "meta.yml"
    meta.write_text("proxies:\n  - name: n\n    server: s.example.com\n", encoding="utf-8")
    clash = tmp_path / "clash.yml"
    clash.write_text("proxy-groups:\n  - just-a-string\n", encoding="utf-8")
    with pytest.raises(ValueError, match="proxy-groups"):
        load_inputs(meta, clash)


def test_group_expectation_check_locks_member_order():
    groups = [{"name": "G", "proxies": ["b", "a"]}]
    expectations = [GroupExpectation("meta", "G", "country", ("a", "b"))]
    with pytest.raises(InvariantError):
        _check_group_expectations("meta", groups, expectations)
