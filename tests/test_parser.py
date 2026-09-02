"""
tests/test_parser.py
=====================
Unit tests for the BGP MRT parser.

We test the parser logic on synthetic/mock data to avoid requiring
a real MRT file in CI. Integration tests against real files are
separate (marked with @pytest.mark.integration).
"""

import sys
from pathlib import Path
import pytest
import pandas as pd

# Ensure project root on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.parsing.bgp_parser import BGPParser


class TestBGPParser:
    """Unit tests for BGPParser helper methods."""

    def setup_method(self):
        self.parser = BGPParser(collector_id="rrc00_test")

    # ------------------------------------------------------------------
    # _extract_as_path
    # ------------------------------------------------------------------

    def test_extract_as_path_normal(self):
        """Standard AS_SEQUENCE path."""
        path_attrs = [{
            "type":  {"value": 2},   # AS_PATH
            "value": [
                {"type": {"value": 2}, "value": [1234, 5678, 9999]},  # AS_SEQUENCE
            ],
        }]
        as_path, origin = self.parser._extract_as_path(path_attrs)
        assert as_path == "1234 5678 9999"
        assert origin  == "9999"

    def test_extract_as_path_empty_attrs(self):
        """No path attributes returns empty strings."""
        as_path, origin = self.parser._extract_as_path([])
        assert as_path == ""
        assert origin  == ""

    def test_extract_as_path_single_hop(self):
        """Single-AS path (iBGP reflection scenario)."""
        path_attrs = [{
            "type":  {"value": 2},
            "value": [
                {"type": {"value": 2}, "value": [65000]},
            ],
        }]
        as_path, origin = self.parser._extract_as_path(path_attrs)
        assert as_path == "65000"
        assert origin  == "65000"

    # ------------------------------------------------------------------
    # _parse_prefix
    # ------------------------------------------------------------------

    def test_parse_prefix_ipv4(self):
        """Valid IPv4 prefix."""
        prefix, length = self.parser._parse_prefix({"prefix": "192.0.2.0", "length": 24})
        assert prefix == "192.0.2.0/24"
        assert length == 24

    def test_parse_prefix_ipv6(self):
        """Valid IPv6 prefix."""
        prefix, length = self.parser._parse_prefix({"prefix": "2001:db8::", "length": 32})
        assert prefix == "2001:db8::/32"
        assert length == 32

    def test_parse_prefix_missing_prefix_key(self):
        """Dict without 'prefix' key returns (None, 0) — the length is ignored when prefix is absent."""
        prefix, length = self.parser._parse_prefix({"length": 24})
        assert prefix is None
        assert length == 0  # _parse_prefix returns 0 when prefix key is None

    def test_parse_prefix_not_dict(self):
        """Non-dict input returns None."""
        prefix, length = self.parser._parse_prefix("bad_input")
        assert prefix is None
        assert length == 0

    # ------------------------------------------------------------------
    # _cast_types
    # ------------------------------------------------------------------

    def test_cast_types_produces_correct_dtypes(self):
        """DataFrame types are correct after casting."""
        raw = pd.DataFrame([{
            "timestamp":      pd.Timestamp("2024-01-01 00:00:00", tz="UTC"),
            "prefix":         "1.2.3.0/24",
            "prefix_length":  "24",
            "origin_as":      "64500",
            "as_path":        "1234 5678 64500",
            "as_path_length": "3",
            "update_type":    "A",
            "collector":      "rrc00",
            "peer_as":        "1234",
            "peer_ip":        "10.0.0.1",
        }])
        raw["is_ipv6"] = False
        result = self.parser._cast_types(raw)
        # Any integer width is acceptable. The parser narrows to int16
        # because prefix_length can never exceed 128 and the pipeline holds
        # hundreds of millions of rows.
        assert pd.api.types.is_integer_dtype(result["prefix_length"])
        assert pd.api.types.is_integer_dtype(result["as_path_length"])
        assert str(result["update_type"].dtype) == "category"


class TestMultiprotocolAndWithdrawals:
    """
    Regression tests for the two silent data-loss bugs in the original
    mrtparse backend: withdrawals read from the wrong key, and IPv6
    (carried in MP_REACH_NLRI / MP_UNREACH_NLRI) never read at all.
    """

    def setup_method(self):
        self.parser = BGPParser(collector_id="rrc00", backend="mrtparse")

    @staticmethod
    def _entry(bgp_message):
        class _Entry:
            pass
        e = _Entry()
        e.data = {"timestamp": {1700000000: "..."}, "peer_ip": "10.0.0.1",
                  "peer_as": "64500", "bgp_message": bgp_message}
        return e

    def test_ipv4_withdrawals_are_parsed(self):
        """
        mrtparse names the key 'withdrawn_routes'. The original code read
        'withdrawn', so every withdrawal was silently dropped.
        """
        entry = self._entry({
            "type": {2: "UPDATE"},
            "path_attributes": [],
            "nlri": [],
            "withdrawn_routes": [{"prefix": "192.0.2.0", "length": 24}],
        })
        records = list(self.parser._extract_from_entry(entry))
        assert len(records) == 1
        assert records[0]["update_type"] == "W"
        assert records[0]["prefix"] == "192.0.2.0/24"
        # Withdrawals must still carry peer identity — feature extraction
        # groups flap transitions by (prefix, peer).
        assert records[0]["peer_as"] == "64500"
        assert records[0]["peer_ip"] == "10.0.0.1"

    def test_ipv6_announcements_via_mp_reach(self):
        """IPv6 arrives in MP_REACH_NLRI (attribute 14), never in nlri."""
        entry = self._entry({
            "type": {2: "UPDATE"},
            "path_attributes": [
                {"type": {2: "AS_PATH"},
                 "value": [{"type": {2: "AS_SEQUENCE"}, "value": [64500, 64501]}]},
                {"type": {14: "MP_REACH_NLRI"},
                 "value": {"nlri": [{"prefix": "2001:db8::", "length": 32}]}},
            ],
            "nlri": [],
            "withdrawn_routes": [],
        })
        records = list(self.parser._extract_from_entry(entry))
        assert len(records) == 1
        assert records[0]["prefix"] == "2001:db8::/32"
        assert records[0]["update_type"] == "A"
        assert records[0]["is_ipv6"] is True
        assert records[0]["origin_as"] == "64501"

    def test_ipv6_withdrawals_via_mp_unreach(self):
        """IPv6 withdrawals arrive in MP_UNREACH_NLRI (attribute 15)."""
        entry = self._entry({
            "type": {2: "UPDATE"},
            "path_attributes": [
                {"type": {15: "MP_UNREACH_NLRI"},
                 "value": {"withdrawn_routes": [{"prefix": "2001:db8::", "length": 48}]}},
            ],
            "nlri": [],
            "withdrawn_routes": [],
        })
        records = list(self.parser._extract_from_entry(entry))
        assert len(records) == 1
        assert records[0]["update_type"] == "W"
        assert records[0]["is_ipv6"] is True
