"""Tests for pipeline helpers."""

from datetime import datetime, timedelta, timezone

from src.pipeline import _utc_date


def test_data_date_is_utc_whatever_the_local_timezone():
    # 20:15 UTC on 3 August, as DuckDB returns it on a machine set to UTC+05:30.
    ist = timezone(timedelta(hours=5, minutes=30))
    assert _utc_date(datetime(2026, 8, 4, 1, 45, tzinfo=ist)) == "2026-08-03"
    assert _utc_date(datetime(2026, 8, 3, 20, 15, tzinfo=timezone.utc)) == "2026-08-03"
