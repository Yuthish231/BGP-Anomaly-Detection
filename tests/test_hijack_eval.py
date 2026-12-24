"""Tests for scoring detection against a documented hijack."""

import pandas as pd

from src.evaluation.hijack_eval import hijacked_prefixes, score

T0 = pd.Timestamp("2018-04-24 11:05", tz="UTC")
P = "205.251.192.0/24"


def _truth(tmp_path):
    rows = [{"timestamp": T0 + pd.Timedelta(seconds=s), "prefix": p, "peer_ip": peer, "update_type": "A", "origin_as": o}
            for s, p, peer, o in ((50, P, "a", "10297"), (90, P, "b", "10297"),
                                  (0, P, "c", "16509"),                       # the owner, not the attacker
                                  (0, "209.190.0.0/17", "d", "10297"))]       # the attacker's own block
    path = tmp_path / "updates.x_clean.parquet"
    pd.DataFrame(rows).to_parquet(path)
    return hijacked_prefixes([str(path)], [P, "205.251.193.0/24"], [10297])


def test_truth_counts_only_the_attackers_announcements_of_listed_prefixes(tmp_path):
    t = _truth(tmp_path)
    assert t["prefix"].tolist() == [P]
    assert (t.iloc[0]["peers"], t.iloc[0]["peers_total"]) == (2, 4)


def test_only_a_hijack_alert_naming_the_attacker_counts(tmp_path):
    def alert(kind, asn, value, minute=0):
        return {"window_start": T0 + pd.Timedelta(minutes=minute), "prefix": P, "alert_type": kind,
                "offending_asn": asn, "severity_score": value, "incident_key": kind + asn, "components": {"x": value}}
    alerts = pd.DataFrame([alert("ml_anomaly", "", 0.9), alert("hijack", "1", 0.9),
                           alert("hijack", "10297", 0.9, minute=-30), alert("hijack", "10297", 0.3)])
    incidents = pd.DataFrame([{"incident_key": k, "incident_type": "hijack", "severity": "low", "start_time": T0,
                               "end_time": T0, "n_prefixes": 1, "summary": k} for k in ("hijack1", "hijack10297")])
    r = score(_truth(tmp_path), alerts, incidents, [10297])
    assert (r["prefixes_alerted"], r["medium_or_higher"], r["best_score"]) == (1, 0, 0.3)
    assert [i["rank"] for i in r["incidents_holding_alerts"]] == [2]
