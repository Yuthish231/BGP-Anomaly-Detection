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
