"""Tests for scoring detection against a documented outage."""

import pandas as pd

from src.evaluation.outage_eval import down_prefixes, score

START = pd.Timestamp("2021-10-04 15:39", tz="UTC")


def _records(tmp_path):
    rows = []

    def add(minute, prefix, peer, kind):
        rows.append({"timestamp": START + pd.Timedelta(minutes=minute), "prefix": prefix,
                     "peer_ip": f"10.0.0.{peer}", "update_type": kind,
                     "origin_as": "32934" if kind == "A" else ""})
    for peer in range(6):
        add(-60, "192.0.2.0/24", peer, "A")          # goes down and stays down
        add(5, "192.0.2.0/24", peer, "W")
        add(-60, "198.51.100.0/24", peer, "A")       # flaps but comes back
        add(5, "198.51.100.0/24", peer, "W")
        add(6, "198.51.100.0/24", peer, "A")
    add(5, "203.0.113.0/24", 1, "W")                 # another network's prefix
    path = tmp_path / "updates.x_clean.parquet"
    pd.DataFrame(rows).to_parquet(path)
    return [str(path)]


def test_only_prefixes_that_stay_withdrawn_are_down(tmp_path):
    down = down_prefixes(_records(tmp_path), [32934], START)
    assert down["prefix"].tolist() == ["192.0.2.0/24"]
    assert down.iloc[0]["peers_down"] == 6


def test_score_separates_detection_from_usefulness(tmp_path):
    down = down_prefixes(_records(tmp_path), [32934], START)
    alerts = pd.DataFrame([
        {"window_start": START + pd.Timedelta(minutes=m), "prefix": p, "alert_type": "outage",
         "severity_score": 0.3, "incident_key": "k"}
        for m, p in ((-20, "192.0.2.0/24"), (8, "192.0.2.0/24"), (8, "203.0.113.0/24"))])
    incidents = pd.DataFrame([
        {"incident_key": "other", "incident_type": "hijack", "severity": "high", "start_time": START,
         "end_time": START, "n_prefixes": 1, "asns": ["1"], "summary": "x"},
        {"incident_key": "k", "incident_type": "outage", "severity": "low", "start_time": START,
         "end_time": START, "n_prefixes": 2, "asns": [], "summary": "Withdrawal burst"}])
    r = score(down, alerts, incidents, None, [32934], START)
    assert (r["prefixes_alerted"], r["medium_or_higher"]) == (1, 0)
    assert r["first_alert"].startswith("2021-10-04 15:47")      # the earlier alert is not credited
    assert r["incidents_holding_alerts"][0]["rank"] == 2
    assert r["incidents_holding_alerts"][0]["names_victim"] is False
