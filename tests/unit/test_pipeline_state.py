"""Pipeline ledger state: scoring, fetch decisions, transitions, persistence."""

import pytest

from nomorewalls.pipeline.state import (
    SourceRecord,
    SourceRoundMetrics,
    SourceState,
    StateFileError,
    compute_score,
    decide_fetch,
    dump_state,
    load_state,
    prune_stale_sources,
    record_outcome,
    record_skipped_round,
)


def make_metrics(**overrides) -> SourceRoundMetrics:
    base = {
        "spec_key": "https://a.example/x",
        "request_url": "https://a.example/x",
        "fetch_ok": True,
        "http_status": 200,
        "error_kind": None,
        "parse_ok": True,
        "raw_count": 10,
        "parsed_count": 5,
        "bad_line_count": 0,
        "poison_count": 0,
        "new_unique_nodes": 5,
        "contributed_nodes": 5,
        "duplicate_nodes": 0,
        "elapsed_ms": 12,
        "byte_size": 100,
    }
    base.update(overrides)
    return SourceRoundMetrics(**base)


def hist_entry(round_seq: int, fetch_ok: bool = True, new_unique: int = 0) -> dict:
    return {
        "round_seq": round_seq,
        "fetch_ok": fetch_ok,
        "parse_ok": True,
        "raw_count": 10,
        "new_unique_nodes": new_unique,
        "poison_count": 0,
        "score": 0.9,
    }


NOW = "2026-12-22T00:00:00+00:00"


# -- compute_score -------------------------------------------------------------


def test_compute_score_floor_when_no_validity_or_contribution():
    # fetch ok (.35) + safety (.25) + freshness (.05) = .65 despite raw=0.
    score = compute_score(make_metrics(raw_count=0, new_unique_nodes=0), 0)
    assert score == 0.65


def test_compute_score_perfect_is_095():
    score = compute_score(make_metrics(new_unique_nodes=10), 10)
    assert score == 0.95


def test_compute_score_poison_removes_safety():
    score = compute_score(make_metrics(poison_count=2, new_unique_nodes=10), 10)
    assert score == 0.70


def test_compute_score_fetch_failure_keeps_safety_and_freshness():
    score = compute_score(
        make_metrics(
            fetch_ok=False,
            parse_ok=False,
            raw_count=0,
            http_status=None,
            error_kind="timeout",
            new_unique_nodes=0,
        ),
        0,
    )
    assert score == 0.30


def test_compute_score_partial_contribution_capped():
    score = compute_score(make_metrics(new_unique_nodes=1), 4)
    assert score == pytest.approx(0.35 + 0.25 + 0.25 + 0.05 + 0.05 * 0.25)
    capped = compute_score(make_metrics(new_unique_nodes=99), 4)
    assert capped == 0.95


# -- decide_fetch ---------------------------------------------------------------


def test_decide_fetch_matrix():
    assert decide_fetch(None, round_seq=1, quarantine_cooldown_rounds=8, include_quarantined=False) is True
    for status in ("active", "probation", "candidate_remove"):
        rec = SourceRecord(status=status)  # type: ignore[arg-type]
        assert decide_fetch(rec, round_seq=1, quarantine_cooldown_rounds=8, include_quarantined=False) is True
    quarantined = SourceRecord(status="quarantined", quarantine_rounds=3)
    assert decide_fetch(quarantined, round_seq=9, quarantine_cooldown_rounds=8, include_quarantined=False) is False
    assert decide_fetch(quarantined, round_seq=9, quarantine_cooldown_rounds=3, include_quarantined=False) is True
    assert decide_fetch(quarantined, round_seq=9, quarantine_cooldown_rounds=8, include_quarantined=True) is True


# -- record_skipped_round ---------------------------------------------------------


def test_record_skipped_round_advances_only_cooldown():
    prev = SourceRecord(
        status="quarantined",
        score=0.3,
        runs=4,
        quarantine_rounds=2,
        last_run="T0",
        history=(hist_entry(1),),
    )
    nxt = record_skipped_round(prev, round_seq=7)
    assert nxt.quarantine_rounds == 3
    assert nxt.last_skip_round_seq == 7
    assert nxt.runs == 4
    assert nxt.last_run == "T0"
    assert nxt.history == prev.history
    assert prev.quarantine_rounds == 2  # original untouched


def test_record_skipped_round_requires_quarantined():
    with pytest.raises(AssertionError):
        record_skipped_round(SourceRecord(status="active"), round_seq=1)  # type: ignore[arg-type]


# -- record_outcome transition table --------------------------------------------


def outcome(prev, **metrics_overrides):
    return record_outcome(
        prev, make_metrics(**metrics_overrides), round_seq=42, now_iso=NOW, total_new=10
    )


def test_outcome_poison_quarantines_from_active():
    prev = SourceRecord(status="active", runs=3, quarantine_rounds=0, last_run="T0")
    nxt = outcome(prev, poison_count=1)
    assert nxt.status == "quarantined"
    assert nxt.quarantine_rounds == 0
    assert nxt.runs == 4
    assert nxt.last_run == NOW
    assert nxt.history[-1]["poison_count"] == 1


def test_outcome_quarantined_fetch_ok_goes_probation_even_if_parse_bad():
    prev = SourceRecord(status="quarantined", quarantine_rounds=8)
    nxt = outcome(prev, parse_ok=False, raw_count=0)
    assert nxt.status == "probation"
    assert nxt.quarantine_rounds == 0


def test_outcome_quarantined_fetch_fail_stays_quarantined_resets_rounds():
    prev = SourceRecord(status="quarantined", quarantine_rounds=8)
    nxt = outcome(prev, fetch_ok=False, http_status=None, error_kind="timeout")
    assert nxt.status == "quarantined"
    assert nxt.quarantine_rounds == 0


def test_outcome_active_good_stays_active_bad_goes_probation():
    prev = SourceRecord(status="active")
    assert outcome(prev).status == "active"
    assert outcome(prev, parse_ok=False).status == "probation"
    assert outcome(prev, fetch_ok=False, http_status=None, error_kind="network_error").status == "probation"


def test_outcome_new_source_fetch_fail_is_probation():
    nxt = outcome(None, fetch_ok=False, http_status=None, error_kind="timeout")
    assert nxt.status == "probation"
    assert nxt.runs == 1


def test_outcome_probation_fetch_fail_stays_probation():
    prev = SourceRecord(status="probation")
    nxt = outcome(prev, fetch_ok=False, http_status=None, error_kind="timeout")
    assert nxt.status == "probation"


def test_outcome_probation_no_contrib_5_goes_candidate():
    history = tuple(hist_entry(i) for i in range(1, 5))  # 4x fetch_ok new=0
    prev = SourceRecord(status="probation", history=history)
    nxt = outcome(prev, new_unique_nodes=0)
    assert nxt.status == "candidate_remove"


def test_outcome_probation_good_goes_active():
    history = tuple(hist_entry(i) for i in range(1, 5))
    prev = SourceRecord(status="probation", history=history)
    nxt = outcome(prev, new_unique_nodes=2)
    assert nxt.status == "active"


def test_outcome_probation_rest_stays_probation():
    prev = SourceRecord(status="probation")
    nxt = outcome(prev, parse_ok=False, raw_count=3)
    assert nxt.status == "probation"


def test_outcome_candidate_good_not_no_contrib_goes_probation():
    prev = SourceRecord(status="candidate_remove")
    nxt = outcome(prev, new_unique_nodes=1)
    assert nxt.status == "probation"


def test_outcome_candidate_good_but_no_contrib_stays_candidate():
    history = tuple(hist_entry(i) for i in range(1, 5))
    prev = SourceRecord(status="candidate_remove", history=history)
    nxt = outcome(prev, new_unique_nodes=0)
    assert nxt.status == "candidate_remove"


def test_outcome_candidate_fail_stays_candidate():
    prev = SourceRecord(status="candidate_remove")
    nxt = outcome(prev, fetch_ok=False, http_status=None, error_kind="timeout")
    assert nxt.status == "candidate_remove"


def test_no_contrib_5_requires_trailing_consecutive_fetch_ok():
    # fetch_ok sequence T T F T T + current T -> trailing run is only 3.
    history = (
        hist_entry(1),
        hist_entry(2),
        hist_entry(3, fetch_ok=False),
        hist_entry(4),
        hist_entry(5),
    )
    prev = SourceRecord(status="probation", history=history)
    nxt = outcome(prev, new_unique_nodes=0, parse_ok=False)
    assert nxt.status == "probation"


def test_no_contrib_5_blocked_by_positive_contribution_in_window():
    history = (
        hist_entry(1),
        hist_entry(2),
        hist_entry(3, new_unique=4),
        hist_entry(4),
        hist_entry(5),
    )
    prev = SourceRecord(status="probation", history=history)
    nxt = record_outcome(
        prev,
        make_metrics(new_unique_nodes=0),
        round_seq=6,
        now_iso=NOW,
        total_new=10,
    )
    # trailing window [2..6] includes new_unique=4 -> not NO_CONTRIB_5;
    # current round is GOOD -> probation+GOOD -> active.
    assert nxt.status == "active"


def test_outcome_history_entry_fields_and_cap_10():
    history = tuple(hist_entry(i) for i in range(1, 11))
    prev = SourceRecord(status="probation", history=history, runs=10)
    nxt = outcome(prev)
    assert len(nxt.history) == 10
    assert [e["round_seq"] for e in nxt.history] == [*range(2, 11), 42]
    last = nxt.history[-1]
    assert set(last) == {
        "round_seq",
        "fetch_ok",
        "parse_ok",
        "raw_count",
        "new_unique_nodes",
        "poison_count",
        "score",
    }
    assert last["score"] == nxt.score == compute_score(make_metrics(), 10)
    assert len(prev.history) == 10 and prev.history[-1]["round_seq"] == 10


def test_outcome_preserves_last_skip_round_seq():
    prev = SourceRecord(status="quarantined", quarantine_rounds=8, last_skip_round_seq=3)
    nxt = outcome(prev)
    assert nxt.last_skip_round_seq == 3


def test_recovery_within_two_rounds_from_candidate():
    prev: SourceRecord | None = SourceRecord(status="candidate_remove")
    rounds = 0
    while prev is not None and prev.status != "active" and rounds < 10:
        prev = record_outcome(prev, make_metrics(), round_seq=rounds + 1, now_iso=NOW, total_new=5)
        rounds += 1
    assert prev is not None and prev.status == "active"
    assert rounds <= 2


def test_recovery_within_k_plus_2_rounds_from_quarantined():
    cooldown = 3
    prev: SourceRecord | None = SourceRecord(status="quarantined", quarantine_rounds=0)
    rounds = 0
    seq = 0
    while prev is not None and prev.status != "active" and rounds < 20:
        seq += 1
        rounds += 1
        if decide_fetch(prev, round_seq=seq, quarantine_cooldown_rounds=cooldown, include_quarantined=False):
            prev = record_outcome(prev, make_metrics(), round_seq=seq, now_iso=NOW, total_new=5)
        else:
            prev = record_skipped_round(prev, round_seq=seq)
    assert prev is not None and prev.status == "active"
    assert rounds <= cooldown + 2


# -- persistence ------------------------------------------------------------------


def test_load_missing_file_is_empty_state(tmp_path):
    state = load_state(tmp_path / "source_state.yml")
    assert state.version == 2
    assert state.round_seq == 0
    assert state.sources == {}


def test_dump_load_round_trip(tmp_path):
    record = SourceRecord(
        status="probation",
        score=0.75,
        runs=3,
        quarantine_rounds=2,
        last_run=NOW,
        last_skip_round_seq=5,
        history=(hist_entry(4), hist_entry(5)),
    )
    original = SourceState(
        version=2,
        round_seq=9,
        sources={"https://a.example/x#max=2": record},
    )
    text = dump_state(original)
    assert "version: 2" in text
    assert "round_seq: 9" in text
    path = tmp_path / "source_state.yml"
    path.write_text(text, encoding="utf-8")
    loaded = load_state(path)
    assert loaded.version == 2
    assert loaded.round_seq == 9
    assert loaded.sources == original.sources


@pytest.mark.parametrize(
    "content",
    [
        "{unclosed: [",
        "- a\n- b\n",
        "version: 2\n",
        "version: 2\nsources: [1, 2]\n",
        "version: 'x'\nsources: {}\n",
        "version: 3\nsources: {}\n",
        "version: 2\nsources:\n  https://a.example/x:\n    status: bogus\n",
        "version: 2\nsources:\n  https://a.example/x:\n    status: active\n    history: 5\n",
        "",
    ],
)
def test_load_corrupt_raises_state_file_error(tmp_path, content):
    path = tmp_path / "source_state.yml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(StateFileError):
        load_state(path)
    with pytest.raises(ValueError):
        load_state(path)


def test_load_v1_migration(tmp_path):
    history_lines = "".join(
        f"    - {{round_seq: {i}, fetch_ok: true, new_unique_nodes: 0}}\n"
        for i in range(1, 13)
    )
    content = (
        "version: 1\n"
        "sources:\n"
        "  'https://a.example/x#max=1':\n"
        "    status: disabled\n"
        "    score: 0.5\n"
        "    runs: 7\n"
        "    last_run: '2026-01-01T00:00:00'\n"
        "    enabled: true\n"
        "    history:\n"
        + history_lines
    )
    path = tmp_path / "source_state.yml"
    path.write_text(content, encoding="utf-8")
    state = load_state(path)
    assert state.version == 2
    assert state.round_seq == 0
    record = state.sources["https://a.example/x#max=1"]
    assert record.status == "probation"
    assert record.quarantine_rounds == 0
    assert record.runs == 7
    assert record.score == 0.5
    assert len(record.history) == 10
    assert record.history[0]["round_seq"] == 3


def test_load_v1_without_version_key(tmp_path):
    content = (
        "sources:\n"
        "  https://a.example/x:\n"
        "    status: active\n"
        "    score: 0.9\n"
        "    runs: 2\n"
        "    last_run: '2026-01-01T00:00:00'\n"
    )
    path = tmp_path / "source_state.yml"
    path.write_text(content, encoding="utf-8")
    state = load_state(path)
    assert state.round_seq == 0
    assert state.sources["https://a.example/x"].status == "active"


# -- prune_stale_sources ------------------------------------------------------------


def test_prune_stale_sources_keeps_only_listed_preserving_round_seq():
    state = SourceState(
        version=2,
        round_seq=11,
        sources={
            "https://keep.example/a": SourceRecord(status="active"),
            "https://stale.example/b": SourceRecord(status="probation"),
        },
    )
    pruned = prune_stale_sources(state, {"https://keep.example/a"})
    assert pruned.round_seq == 11
    assert list(pruned.sources) == ["https://keep.example/a"]
    assert len(state.sources) == 2  # original untouched
