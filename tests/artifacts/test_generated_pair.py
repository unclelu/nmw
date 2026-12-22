"""Artifacts gate (design 4.8): consistency checks over *generated* files.

Migrated from the old ``tests/test_probe_exits.py::test_generated_pair_consistent``
(@artifacts) plus the D8 conditional Taiwan assertions:

- Clash proxy names must equal ``filter_clash_indices(meta)`` names, in order
  (the clash file is exactly the meta file minus clash-ineligible nodes),
  with a >=10 disaster floor so an empty/truncated generation fails loudly.
- D8: in Clash files an independent Taiwan group must be ``🇨🇳 台湾`` —
  never the legacy ``🇹🇼 台湾`` group name — and, when both Taiwan and China
  groups exist, their members must be disjoint. Below the group-size
  threshold Taiwan nodes simply live in ``🌐 其他地区`` (asserted in the
  synthetic unit tests; here we only check the conditional form).
  The committed baseline ``list.meta.yml`` predates v4 and still carries a
  legacy ``🇹🇼 台湾`` meta group, so the legacy-name ban applies to Clash
  files; the disjointness condition applies wherever ``🇨🇳 台湾`` appears.
"""

from pathlib import Path

import pytest

from nomorewalls.infra.yamlio import load_yaml
from nomorewalls.probe.report import filter_clash_indices

pytestmark = pytest.mark.artifacts

LEGACY_TW_GROUP = "🇹🇼 台湾"
TW_GROUP = "🇨🇳 台湾"
CN_GROUP = "🇨🇳 中国"
DISASTER_FLOOR = 10


def _load(path: Path) -> dict:
    data = load_yaml(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} top-level is not a mapping"
    return data


def _group(data: dict, name: str):
    for group in data.get("proxy-groups") or []:
        if group.get("name") == name:
            return group
    return None


def _assert_pair(meta_path: Path, clash_path: Path) -> None:
    if not meta_path.is_file() or not clash_path.is_file():
        pytest.skip(f"generated pair missing: {meta_path.name}/{clash_path.name}")
    meta = _load(meta_path)
    clash = _load(clash_path)
    meta_proxies = list(meta.get("proxies") or [])
    clash_proxies = list(clash.get("proxies") or [])

    expected_names = [meta_proxies[i]["name"] for i in filter_clash_indices(meta_proxies)]
    actual_names = [p["name"] for p in clash_proxies]
    assert actual_names == expected_names, (
        f"{clash_path.name} proxy names != filter_clash_indices({meta_path.name})"
    )
    assert len(clash_proxies) >= DISASTER_FLOOR, (
        f"{clash_path.name} has only {len(clash_proxies)} proxies (< disaster floor)"
    )

    # D8 conditional: legacy TW group name must never appear in a Clash file.
    clash_group_names = [g["name"] for g in clash.get("proxy-groups") or []]
    assert LEGACY_TW_GROUP not in clash_group_names

    # D8 conditional disjointness wherever the 🇨🇳 台湾 group exists.
    for label, data in ((meta_path.name, meta), (clash_path.name, clash)):
        tw_group = _group(data, TW_GROUP)
        cn_group = _group(data, CN_GROUP)
        if tw_group is not None and cn_group is not None:
            overlap = set(tw_group.get("proxies") or []) & set(cn_group.get("proxies") or [])
            assert not overlap, f"{label}: {TW_GROUP} and {CN_GROUP} members overlap: {overlap}"


def test_generated_pair_consistent(repo_root: Path):
    _assert_pair(repo_root / "list.meta.yml", repo_root / "list.yml")


def test_verified_pair_consistent(repo_root: Path):
    _assert_pair(
        repo_root / "list.verified.meta.yml", repo_root / "list.verified.yml"
    )
