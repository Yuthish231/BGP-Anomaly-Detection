"""
tests/test_features.py
=======================
Unit tests for the BGP Feature Extractor.
"""

import sys
from pathlib import Path
import pytest
import pandas as pd
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.features.extractor import BGPFeatureExtractor


@pytest.fixture
def extractor():
    return BGPFeatureExtractor(window_minutes=5)


@pytest.fixture
def sample_bgp_records():
    """Minimal cleaned BGP DataFrame for testing."""
    return pd.DataFrame([
        # Normal announcement
        {
            "timestamp":      pd.Timestamp("2024-01-01 00:00:00", tz="UTC"),
            "prefix":         "1.2.3.0/24",
            "prefix_length":  24,
            "origin_as":      "64500",
            "as_path":        "1234 5678 64500",
            "as_path_length": 3,
            "update_type":    "A",
            "collector":      "rrc00",
            "peer_as":        "1234",
            "peer_ip":        "10.0.0.1",
            "is_ipv6":        False,
        },
        # Withdrawal
        {
            "timestamp":      pd.Timestamp("2024-01-01 00:01:00", tz="UTC"),
            "prefix":         "1.2.3.0/24",
            "prefix_length":  24,
            "origin_as":      "",
            "as_path":        "",
            "as_path_length": 0,
            "update_type":    "W",
            "collector":      "rrc00",
            "peer_as":        "1234",
            "peer_ip":        "10.0.0.1",
            "is_ipv6":        False,
        },
        # Announcement with different origin (suspicious)
        {
            "timestamp":      pd.Timestamp("2024-01-01 00:02:00", tz="UTC"),
            "prefix":         "1.2.3.0/24",
            "prefix_length":  24,
            "origin_as":      "99999",   # Changed origin!
            "as_path":        "7777 99999",
            "as_path_length": 2,
            "update_type":    "A",
            "collector":      "rrc00",
            "peer_as":        "7777",
            "peer_ip":        "10.0.0.2",
            "is_ipv6":        False,
        },
    ])


class TestStaticFeatureFunctions:
    """Test individual static feature functions."""

    def test_extract_as_path_length(self):
        assert BGPFeatureExtractor.extract_as_path_length("1234 5678 9999") == 3
        assert BGPFeatureExtractor.extract_as_path_length("") == 0
        assert BGPFeatureExtractor.extract_as_path_length(None) == 0

    def test_extract_origin_as(self):
        assert BGPFeatureExtractor.extract_origin_as("1234 5678 9999") == "9999"
        assert BGPFeatureExtractor.extract_origin_as("") == ""
        assert BGPFeatureExtractor.extract_origin_as(None) == ""

    def test_extract_unique_as_count(self):
        assert BGPFeatureExtractor.extract_unique_as_count("1 2 3 2 1") == 3
        assert BGPFeatureExtractor.extract_unique_as_count("") == 0

    def test_extract_has_as_loop_no_loop(self):
        """Simple path — no loop."""
        assert BGPFeatureExtractor.extract_has_as_loop("1234 5678 9999") is False

    def test_extract_has_as_loop_with_prepending(self):
        """AS prepending should NOT be detected as a loop."""
        assert BGPFeatureExtractor.extract_has_as_loop("64500 64500 64500 9999") is False

    def test_extract_has_as_loop_true_loop(self):
        """Non-consecutive repeated AS — real loop."""
        assert BGPFeatureExtractor.extract_has_as_loop("1234 5678 1234") is True

    def test_calculate_origin_changes_detected(self, sample_bgp_records):
        """Origin change between two announcements of same prefix."""
        announces = sample_bgp_records[sample_bgp_records["update_type"] == "A"]
        changes = BGPFeatureExtractor.calculate_origin_changes(announces)
        # prefix 1.2.3.0/24 appeared with origin 64500 and 99999 → change
        assert changes == 1

    def test_calculate_origin_changes_no_change(self):
        """Same origin → no change."""
        df = pd.DataFrame([
            {"prefix": "10.0.0.0/8", "origin_as": "65000", "update_type": "A"},
            {"prefix": "10.0.0.0/8", "origin_as": "65000", "update_type": "A"},
        ])
        assert BGPFeatureExtractor.calculate_origin_changes(df) == 0

    def test_calculate_withdrawal_count(self, sample_bgp_records):
        assert BGPFeatureExtractor.calculate_withdrawal_count(sample_bgp_records) == 1

    def test_calculate_announcement_count(self, sample_bgp_records):
        assert BGPFeatureExtractor.calculate_announcement_count(sample_bgp_records) == 2


class TestWindowFeatureExtraction:
    """Test time-window feature extraction."""

    def test_extract_returns_dataframe(self, extractor, sample_bgp_records):
        result = extractor.extract(sample_bgp_records)
        assert isinstance(result, pd.DataFrame)

    def test_extract_has_expected_columns(self, extractor, sample_bgp_records):
        result = extractor.extract(sample_bgp_records)
        for col in ["announcement_count", "withdrawal_count", "origin_change_count"]:
            assert col in result.columns, f"Missing column: {col}"

    def test_empty_df_returns_empty(self, extractor):
        empty = pd.DataFrame()
        result = extractor.extract(empty)
        assert result.empty

    def test_origin_change_captured_in_window(self, extractor, sample_bgp_records):
        """The suspicious origin change in sample data should appear in features."""
        result = extractor.extract(sample_bgp_records)
        # At least one window should have origin_change_count > 0
        assert result["origin_change_count"].sum() > 0


# ---------------------------------------------------------------------------
# Regression tests for the reworked feature pipeline
# ---------------------------------------------------------------------------

@pytest.fixture
def mixed_family_records():
    """
    Records exercising the behaviours the original extractor got wrong or
    did not compute at all: IPv6, withdrawals, MOAS, prepending, AS-path
    novelty and the announce/withdraw update taxonomy.
    """
    base = pd.Timestamp("2026-08-03 00:00:00", tz="UTC")

    def rec(sec, prefix, plen, origin, path, utype, peer="1", v6=False):
        return {
            "timestamp": base + pd.Timedelta(seconds=sec),
            "prefix": prefix, "prefix_length": plen,
            "origin_as": origin, "as_path": path,
            "as_path_length": len(path.split()) if path else 0,
            "update_type": utype, "collector": "rrc00",
            "peer_as": peer, "peer_ip": f"10.0.0.{peer}", "is_ipv6": v6,
        }

    return pd.DataFrame([
        # Same prefix, two different origins -> MOAS conflict
        rec(1, "1.2.3.0/24", 24, "64500", "100 200 64500", "A", "1"),
        rec(2, "1.2.3.0/24", 24, "64999", "100 300 64999", "A", "2"),
        # Announce then withdraw from the same peer -> A->W flip
        rec(3, "1.2.4.0/24", 24, "64500", "100 200 64500", "A", "1"),
        rec(4, "1.2.4.0/24", 24, "", "", "W", "1"),
        # IPv6 /48: NOT a host route and NOT "very specific"
        rec(5, "2001:db8::/48", 48, "64501", "100 64501", "A", "1", v6=True),
        # IPv4 /32 host route, and heavy prepending
        rec(6, "1.2.5.1/32", 32, "64502", "100 64502 64502 64502", "A", "1"),
    ])


class TestReworkedFeatures:

    def test_ipv6_prefix_is_not_treated_as_a_host_route(self, mixed_family_records):
        """
        A /48 IPv6 prefix is an ordinary allocation. The original code
        compared prefix_length against IPv4 thresholds unconditionally,
        which would classify almost every IPv6 prefix as 'very specific'.
        """
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        row = out.iloc[0]
        # Only the IPv4 /32 counts as a host route or as very specific.
        assert row["host_route_count"] == 1
        assert row["very_specific_count"] == 1
        assert row["ipv6_update_count"] == 1

    def test_withdrawals_are_counted(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        assert out.iloc[0]["withdrawal_count"] == 1
        assert out.iloc[0]["withdrawal_ratio"] > 0

    def test_moas_conflict_is_detected(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        # 1.2.3.0/24 was announced by two different origin ASes.
        assert out.iloc[0]["origin_change_count"] == 1

    def test_announce_withdraw_flip_is_detected(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        assert out.iloc[0]["aw_flip_count"] == 1

    def test_prepending_is_measured_and_is_not_a_loop(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        assert out.iloc[0]["max_prepend_count"] == 2   # 64502 repeated 3x
        assert out.iloc[0]["as_loop_count"] == 0       # prepending is not a loop

    def test_prefix_level_rows_name_the_prefix(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False,
                                 min_updates_per_prefix=1)
        out = ex.extract_prefix_level(mixed_family_records)
        assert "prefix" in out.columns
        moas = out[out["is_moas"]]
        assert len(moas) == 1
        assert moas.iloc[0]["prefix"] == "1.2.3.0/24"
        assert moas.iloc[0]["unique_peer_count"] == 2

    def test_new_as_edges_are_counted(self, mixed_family_records):
        ex = BGPFeatureExtractor(window_minutes=5, drop_warmup=False)
        out = ex.extract(mixed_family_records)
        # 10 adjacencies are traversed in total, but only 7 are DISTINCT
        # (100>200 and 200>64500 each appear twice, and 64502>64502 appears
        # twice within the prepended path). Novelty counts first occurrences,
        # so it must be strictly less than the traversal count here.
        assert out.iloc[0]["as_edge_count"] == 10
        assert out.iloc[0]["new_as_edge_count"] == 7


class TestStaticHelpers:

    def test_prepend_count(self):
        assert BGPFeatureExtractor.extract_prepend_count("1 2 2 2 3") == 2
        assert BGPFeatureExtractor.extract_prepend_count("1 2 3") == 0
        assert BGPFeatureExtractor.extract_prepend_count("") == 0

    def test_as_edges(self):
        assert BGPFeatureExtractor.extract_as_edges("1 2 3") == ["1>2", "2>3"]
        assert BGPFeatureExtractor.extract_as_edges("1") == []
        assert BGPFeatureExtractor.extract_as_edges("") == []
