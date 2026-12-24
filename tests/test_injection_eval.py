"""Tests for the injection evaluation's scoring logic."""

import numpy as np
import pandas as pd

from src.enrichment.as_relationships import ASRelationships
from src.evaluation.injection import inject_into_files
from src.evaluation.injection_eval import (
    HYBRID_NB, coverage, event_suite, pick_leak, summarise, top_k_mask, wilson, METHODS,
)
from src.labeling.synthetic import AnomalyInjector


def test_wilson_interval_is_sensible_at_the_extremes():
    lo, hi = wilson(0, 5)
    assert lo == 0 and 0.4 < hi < 0.5
    lo, hi = wilson(5, 5)
    assert 0.5 < lo < 0.6 and hi == 1
    assert wilson(0, 0) == (0.0, 1.0)


def test_top_k_never_selects_rows_without_a_score():
    assert top_k_mask(np.array([0.0, 0.9, 0.0, 0.5, 0.7]), 2).tolist() == [False, True, False, False, True]
    assert top_k_mask(np.array([0.0, 0.9, 0.0]), 3).sum() == 1


def test_coverage_counts_prefixes_not_rows():
    pairs = pd.DataFrame({"prefix": ["a", "a", "b", "c"]})
    assert coverage(pairs, pd.Series([False, True, False, False])) == 1 / 3


def test_truth_names_its_spec_when_an_event_produced_nothing(tmp_path):
    t0 = pd.Timestamp("2026-08-03", tz="UTC")
    files = []
    for f in range(4):
        path = tmp_path / f"updates.20260803.00{f * 5:02d}_clean.parquet"
        pd.DataFrame([{
            "timestamp": t0 + pd.Timedelta(minutes=5 * f, seconds=i), "prefix": "192.0.2.0/24",
            "prefix_length": 24, "origin_as": "10", "as_path": "7 100 10", "as_path_length": 3,
            "update_type": "A", "collector": "rrc00", "peer_as": "7", "peer_ip": "10.0.0.1",
            "is_ipv6": False} for i in range(200)]).to_parquet(path)
        files.append(path)
    impossible = {"type": "route_leak", "leaker_asn": 300, "provider_asn": 999, "via_asn": 200}
    _, truth = inject_into_files(files, [{"type": "hijack"}, impossible, {"type": "flap"}], 1, tmp_path / "out")
    assert truth["type"].tolist() == ["hijack", "flap"]
    assert truth["spec"].tolist() == [0, 2]


def test_policy_leak_breaks_valley_free_and_keeps_the_origin():
    # 100 and 200 are both providers of 300; 100 is a provider of origin 10.
    rels = ASRelationships([(100, 300, -1), (200, 300, -1), (100, 10, -1)])
    t = pd.Timestamp("2026-08-03", tz="UTC")
    df = pd.DataFrame([{
        "timestamp": t + pd.Timedelta(seconds=i), "prefix": f"192.0.{i}.0/24", "prefix_length": 24,
        "origin_as": "10", "as_path": "7 100 10", "as_path_length": 3, "update_type": "A",
        "collector": "rrc00", "peer_as": "7", "peer_ip": "10.0.0.1", "is_ipv6": False,
    } for i in range(200)])
    leak = pick_leak(rels, df, np.random.default_rng(1))
    assert leak == {"provider_asn": 100, "leaker_asn": 300, "via_asn": 200}
    dirty, _ = AnomalyInjector(1).inject(df, [{"type": "route_leak", "n_prefixes": 5, **leak}])
    bad = dirty[dirty["is_synthetic"]]
    assert len(bad) == 5 and set(bad["origin_as"]) == {"10"}
    assert {rels.check_path(p).leak_asn for p in bad["as_path"]} == {300}
    assert {rels.check_path(p).bogon_asn for p in bad["as_path"]} == {None}


def test_summary_counts_detected_events():
    op = "Hybrid, no private-ASN rule|low"
    ev = [{"type": "hijack", "size": "3 peers", "collector_detected": False, "detected": {op: hit},
           "alert_type": "hijack"} for hit in (True, True, False, False)]
    s = summarise([{"events": ev, "average_precision": dict.fromkeys(METHODS, 0.1),
                    "average_precision_by_type": {"x": 0.1}, "prevalence": 0.01,
                    "background_alerts_per_hour": {op: 5.0}, "background_incidents_per_hour": {f"{HYBRID_NB}|low": 2.0}}])
    assert s["overall"][op]["detected"] == 2 and s["overall"][op]["rate"] == 0.5
    assert s["type_named_correctly"]["hijack"]["events"] == 2


def test_suite_leaves_room_for_one_event_per_file():
    assert len(event_suite()) <= 27       # 30 files minus the 10% warm-up
