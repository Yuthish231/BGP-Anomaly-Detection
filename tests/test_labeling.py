"""
tests/test_labeling.py
=======================
Unit tests for the ground-truth construction modules.

Network access
--------------
Tests that would download ROA archives are marked ``integration`` and are
excluded by the default ``-m "not integration"`` run. Everything here uses
hand-built VRP sets so the validation LOGIC is tested without depending on
a remote archive being reachable.
"""

import sys
from pathlib import Path

import pytest
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.labeling.rpki import (
    RPKIValidator, VALID, INVALID, NOT_FOUND,
    INVALID_ORIGIN, INVALID_LENGTH,
)
from src.labeling.synthetic import (
    AnomalyInjector, label_windows, ANOMALY_TYPES, default_event_suite,
)
from src.labeling.incidents import (
    KNOWN_BGP_EVENTS, list_events, events_overlapping, recommended_starter_events,
)


# ---------------------------------------------------------------------------
# RPKI validation
# ---------------------------------------------------------------------------

@pytest.fixture
def validator():
    """A small hand-built VRP set covering the interesting cases."""
    return RPKIValidator([
        ("192.0.2.0/24", 64500, 24),      # exact match only
        ("198.51.100.0/22", 64501, 24),   # maxLength allows more-specifics
        ("2001:db8::/32", 64502, 48),     # IPv6 with maxLength
    ])


class TestRPKIValidation:

    def test_exact_match_is_valid(self, validator):
        assert validator.validate("192.0.2.0/24", 64500) == VALID

    def test_wrong_origin_is_invalid(self, validator):
        state, reason = validator.validate_detailed("192.0.2.0/24", 64999)
        assert state == INVALID
        assert reason == INVALID_ORIGIN

    def test_uncovered_prefix_is_not_found(self, validator):
        assert validator.validate("203.0.113.0/24", 64500) == NOT_FOUND

    def test_more_specific_within_maxlength_is_valid(self, validator):
        """A /24 inside a /22 ROA with maxLength 24 is authorised."""
        assert validator.validate("198.51.100.0/24", 64501) == VALID

    def test_more_specific_beyond_maxlength_is_invalid(self, validator):
        """
        A /25 exceeds the ROA's maxLength of 24 even with the right origin.
        This is the misconfiguration-shaped invalid, and must be reported
        with a different reason from a wrong-origin invalid.
        """
        state, reason = validator.validate_detailed("198.51.100.0/25", 64501)
        assert state == INVALID
        assert reason == INVALID_LENGTH

    def test_covering_roa_matches_less_specific_announcement(self, validator):
        """A /22 announcement is covered by its own /22 ROA."""
        assert validator.validate("198.51.100.0/22", 64501) == VALID

    def test_ipv6_is_validated(self, validator):
        assert validator.validate("2001:db8:1::/48", 64502) == VALID
        assert validator.validate("2001:db8:1::/48", 64999) == INVALID

    def test_asn_accepts_string_and_as_prefix(self, validator):
        assert validator.validate("192.0.2.0/24", "64500") == VALID
        assert validator.validate("192.0.2.0/24", "AS64500") == VALID

    def test_malformed_prefix_returns_not_found(self, validator):
        assert validator.validate("not-a-prefix", 64500) == NOT_FOUND

    def test_dataframe_leaves_withdrawals_unscored(self, validator):
        """A withdrawal has no origin AS, so it cannot be origin-invalid."""
        df = pd.DataFrame([
            {"prefix": "192.0.2.0/24", "origin_as": "64500", "update_type": "A"},
            {"prefix": "192.0.2.0/24", "origin_as": "", "update_type": "W"},
            {"prefix": "192.0.2.0/24", "origin_as": "64999", "update_type": "A"},
        ])
        out = validator.validate_dataframe(df)
        assert out.loc[0, "rpki_status"] == VALID
        assert out.loc[1, "rpki_status"] == "unknown"
        assert out.loc[2, "rpki_status"] == INVALID


# ---------------------------------------------------------------------------
# Synthetic injection
# ---------------------------------------------------------------------------

@pytest.fixture
def background():
    """Small but structurally realistic background traffic."""
    rows = []
    base = pd.Timestamp("2026-08-03 00:00:00", tz="UTC")
    for i in range(300):
        rows.append({
            "timestamp": base + pd.Timedelta(seconds=i),
            "prefix": f"10.{i % 8}.0.0/22",
            "prefix_length": 22,
            "origin_as": str(64600 + (i % 8)),
            "as_path": f"6450{i % 4} 6460{i % 8}",
            "as_path_length": 2,
            "update_type": "A",
            "collector": "rrc00",
            "peer_as": str(64500 + (i % 4)),
            "peer_ip": f"10.0.0.{i % 4}",
            "is_ipv6": False,
        })
    return pd.DataFrame(rows)


class TestAnomalyInjection:

    def test_hijack_uses_a_foreign_origin(self, background):
        inj = AnomalyInjector(random_seed=1)
        dirty, truth = inj.inject(background, [{"type": "hijack", "n_peers": 2}])
        assert len(truth) == 1
        ev = truth.iloc[0]
        injected = dirty[dirty["is_synthetic"]]
        assert not injected.empty
        # The attacker must differ from the legitimate origin, otherwise
        # nothing anomalous has actually been created.
        assert injected["origin_as"].unique().tolist() == [str(ev["attacker_asn"])]
        assert str(ev["attacker_asn"]) != ev["victim_origin_as"]

    def test_route_leak_preserves_the_origin_as(self, background):
        """
        The defining property of a leak: the origin is legitimate and only
        the path changes. If injection changed the origin, the event would
        be a hijack and would be trivially caught by MOAS features.
        """
        inj = AnomalyInjector(random_seed=2)
        dirty, truth = inj.inject(background, [{"type": "route_leak", "n_prefixes": 20}])
        injected = dirty[dirty["is_synthetic"]]
        assert not injected.empty
        leaker = str(truth.iloc[0]["leaker_asn"])
        for _, row in injected.iterrows():
            path = row["as_path"].split()
            assert leaker in path
            # The leaker sits mid-path, never at the origin.
            assert path[-1] != leaker
            assert path[-1] == row["origin_as"]

    def test_flap_alternates_announce_and_withdraw(self, background):
        inj = AnomalyInjector(random_seed=3)
        dirty, _ = inj.inject(background, [{"type": "flap", "n_flaps": 10, "n_peers": 1}])
        injected = dirty[dirty["is_synthetic"]].sort_values("timestamp")
        types = injected["update_type"].tolist()
        assert "A" in types and "W" in types

    def test_outage_ends_with_every_peer_withdrawing(self, background):
        inj = AnomalyInjector(random_seed=4)
        dirty, _ = inj.inject(background, [{"type": "outage"}])
        injected = dirty[dirty["is_synthetic"]]
        assert not injected.empty
        final = injected.sort_values("timestamp", kind="stable").groupby(["prefix", "peer_ip"]).last()
        assert set(final["update_type"]) == {"W"}
        assert injected.groupby("prefix")["peer_ip"].nunique().eq(background["peer_ip"].nunique()).all()
        assert (injected["update_type"] == "A").mean() == 0.75        # path hunting comes first

    def test_injected_file_can_be_read_by_the_feature_extractor(self, background, tmp_path):
        from src.features.extractor import BGPFeatureExtractor

        background["timestamp"] = background["timestamp"].astype("datetime64[ms, UTC]")
        dirty, _ = AnomalyInjector(random_seed=1).inject(background, [{"type": "hijack"}])
        path = tmp_path / "injected.parquet"
        dirty.to_parquet(path, index=False)
        assert dirty["timestamp"].dtype == background["timestamp"].dtype
        assert len(BGPFeatureExtractor(window_minutes=1).extract(str(path)))

    def test_injection_is_reproducible(self, background):
        """Same seed, same input, same output — required for reproducibility."""
        spec = [{"type": "hijack", "n_peers": 3}]
        a, ta = AnomalyInjector(random_seed=7).inject(background, spec)
        b, tb = AnomalyInjector(random_seed=7).inject(background, spec)
        assert len(a) == len(b)
        assert ta.iloc[0]["attacker_asn"] == tb.iloc[0]["attacker_asn"]
        assert ta.iloc[0]["start"] == tb.iloc[0]["start"]

    def test_every_declared_type_can_be_injected(self, background):
        inj = AnomalyInjector(random_seed=5)
        dirty, truth = inj.inject(
            background, [{"type": t} for t in ANOMALY_TYPES]
        )
        produced = set(truth["type"])
        missing = set(ANOMALY_TYPES) - produced
        assert not missing, f"types produced no records: {missing}"

    def test_truth_lists_every_leaked_prefix(self, background):
        """A truncated list would score correct detections as false positives."""
        many = pd.concat([background.assign(prefix=f"10.{b}.0.0/22") for b in range(80)],
                         ignore_index=True)
        dirty, truth = AnomalyInjector(random_seed=2).inject(
            many, [{"type": "route_leak", "n_prefixes": 2000}])
        injected = set(dirty.loc[dirty["is_synthetic"], "prefix"])
        assert len(injected) > 50
        assert set(truth.iloc[0]["prefixes"]) == injected

    def test_default_suite_is_valid(self):
        for spec in default_event_suite():
            assert spec["type"] in ANOMALY_TYPES

    def test_window_labels_mark_overlapping_windows(self):
        features = pd.DataFrame({
            "window_start": pd.to_datetime([
                "2026-08-03 00:00", "2026-08-03 00:01", "2026-08-03 00:02",
            ], utc=True),
            "window_end": pd.to_datetime([
                "2026-08-03 00:01", "2026-08-03 00:02", "2026-08-03 00:03",
            ], utc=True),
        })
        truth = pd.DataFrame([{
            "type": "hijack",
            "start": pd.Timestamp("2026-08-03 00:01:10", tz="UTC"),
            "end": pd.Timestamp("2026-08-03 00:01:50", tz="UTC"),
            "prefixes": ["10.0.0.0/22"],
        }])
        labels = label_windows(features, truth)
        assert labels.tolist() == [0, 1, 0]


# ---------------------------------------------------------------------------
# Incident catalogue
# ---------------------------------------------------------------------------

class TestIncidentCatalogue:

    def test_every_entry_is_well_formed(self):
        required = {"start", "end", "type", "description", "confidence", "source"}
        for name, ev in KNOWN_BGP_EVENTS.items():
            assert required <= set(ev), f"{name} missing {required - set(ev)}"
            assert ev["end"] > ev["start"], f"{name} has a non-positive duration"
            assert ev["confidence"] in ("low", "medium", "high")

    def test_filtering_by_type_and_confidence(self):
        hijacks = list_events(incident_type="hijack")
        assert hijacks and all(e["type"] == "hijack" for e in hijacks.values())
        high = list_events(min_confidence="high")
        assert all(e["confidence"] == "high" for e in high.values())

    def test_overlap_query(self):
        ev = KNOWN_BGP_EVENTS["facebook_outage_2021"]
        hits = events_overlapping(ev["start"], ev["end"])
        assert "facebook_outage_2021" in hits

    def test_starter_events_all_exist_and_span_multiple_types(self):
        starters = recommended_starter_events()
        assert all(name in KNOWN_BGP_EVENTS for name in starters)
        # The starter set must exercise different feature families, not
        # three variants of the same signal.
        types = {KNOWN_BGP_EVENTS[n]["type"] for n in starters}
        assert len(types) >= 3
