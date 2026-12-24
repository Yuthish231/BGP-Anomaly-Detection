"""
src/evaluation/outage_eval.py
=============================
Score the detection results against a documented outage.

Ground truth comes from the records, not from the detector: a prefix the
victim AS originated counts as down when, CHECK_MINUTES after the documented
start, at least DOWN_SHARE of the peers that carry it last said "withdrawn".

An alert on a down prefix is a detection. Whether an analyst could have USED
it is a separate question, so the summary also reports severity, delay, the
rank of the incident holding the alerts and whether the victim is named.

Usage (point the data directories at the event first, see docs/evaluation.md)
-----
    python -m src.evaluation.outage_eval --event facebook_outage_2021
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from src import duckdb_util
from src.config import DATA_FEATURES_DIR, DATA_PROCESSED_DIR, DATA_RESULTS_DIR, PROJECT_ROOT

CHECK_MINUTES = 30
DOWN_SHARE = 0.8
MIN_PEERS = 5


def down_prefixes(source, asns: list[int], start: pd.Timestamp) -> pd.DataFrame:
    """Prefixes of ``asns`` that most peers had lost CHECK_MINUTES after ``start``."""
    check = start + pd.Timedelta(minutes=CHECK_MINUTES)
    origins = ", ".join(f"'{int(a)}'" for a in asns)
    with duckdb_util.connect(on_disk=False) as con:
        return con.execute(f"""
            WITH r AS (SELECT * FROM {duckdb_util.parquet_relation(source)}),
                 own AS (SELECT DISTINCT prefix FROM r
                         WHERE update_type = 'A' AND CAST(origin_as AS VARCHAR) IN ({origins})),
                 state AS (
                     SELECT prefix, peer_ip,
                            arg_max(update_type, (timestamp, file_row_number)) AS last_type,
                            min(timestamp) FILTER (WHERE update_type = 'W'
                                AND timestamp >= TIMESTAMPTZ '{start.isoformat()}') AS withdrawn_at
                     FROM r SEMI JOIN own USING (prefix)
                     WHERE timestamp < TIMESTAMPTZ '{check.isoformat()}'
                     GROUP BY 1, 2)
            SELECT prefix, count(*) AS peers,
                   count(*) FILTER (WHERE last_type = 'W') AS peers_down,
                   min(withdrawn_at) AS first_withdrawal,
                   median(withdrawn_at) AS median_withdrawal
            FROM state GROUP BY 1
            HAVING count(*) >= {MIN_PEERS}
               AND count(*) FILTER (WHERE last_type = 'W') >= {DOWN_SHARE} * count(*)
            ORDER BY peers_down DESC, prefix""").df()


def score(down: pd.DataFrame, alerts: pd.DataFrame, incidents: pd.DataFrame,
          collector: pd.DataFrame | None, asns: list[int], start: pd.Timestamp) -> dict:
    """What the detector said about the down prefixes in the first CHECK_MINUTES."""
    end = start + pd.Timedelta(minutes=CHECK_MINUTES)
    t = pd.to_datetime(alerts["window_start"], utc=True)
    hit = alerts[alerts["prefix"].isin(set(down["prefix"])) & t.between(start, end)]
    first = pd.to_datetime(hit["window_start"], utc=True).min() if len(hit) else None

    def n_at(level):
        return int(hit.loc[hit["severity_score"] >= level, "prefix"].nunique())

    held = hit["incident_key"].value_counts()
    ranked = incidents.reset_index(drop=True)
    names = {str(a) for a in asns}
    holders = [{
        "rank": int(i) + 1, "type": r["incident_type"], "severity": r["severity"],
        "start": str(r["start_time"]), "end": str(r["end_time"]), "prefixes": int(r["n_prefixes"]),
        "alerts_on_down_prefixes": int(held[r["incident_key"]]),
        "names_victim": bool(names & {str(a) for a in r["asns"]}) or any(f"AS{a} " in r["summary"] for a in names),
    } for i, r in ranked[ranked["incident_key"].isin(held.index)].iterrows()]

    out = {
        "down_prefixes": len(down),
        "first_withdrawal": str(down["first_withdrawal"].min()) if len(down) else None,
        "prefixes_alerted": n_at(0.0), "medium_or_higher": n_at(0.45), "high_or_higher": n_at(0.65),
        "first_alert": str(first) if first is not None else None,
        "alert_types": hit["alert_type"].value_counts().to_dict(),
        "incidents_total": len(incidents), "incidents_holding_alerts": holders,
    }
    if collector is not None:
        w = pd.to_datetime(collector["window_start"], utc=True)
        near = collector[w.between(start, end)]
        out["collector_windows_flagged"] = [
            str(x) for x in w[near.index[near["classification"] != "normal"]]]
    return out


def main() -> None:
    from src.labeling.incidents import KNOWN_BGP_EVENTS

    ap = argparse.ArgumentParser(description="Score detection against a documented outage.")
    ap.add_argument("--event", default="facebook_outage_2021")
    ap.add_argument("--out", default=None, help="Default: runs/outage_eval_<event>.json")
    args = ap.parse_args()

    event = KNOWN_BGP_EVENTS[args.event]
    start, asns = pd.Timestamp(event["start"]), event["victim_asns"]
    files = [str(f) for f in sorted(DATA_PROCESSED_DIR.glob("updates.*_clean.parquet"))]
    down = down_prefixes(files, asns, start)
    result = {
        "event": args.event, "start": str(start), "check_minutes": CHECK_MINUTES,
        "down_share": DOWN_SHARE, "files": [Path(files[0]).name, Path(files[-1]).name],
        **score(down, pd.read_parquet(DATA_RESULTS_DIR / "alerts.parquet"),
                pd.read_parquet(DATA_RESULTS_DIR / "incidents.parquet"),
                pd.read_parquet(DATA_FEATURES_DIR / "anomaly_results.parquet"), asns, start),
        "prefixes": down.astype(str).to_dict("records"),
    }
    out = Path(args.out) if args.out else PROJECT_ROOT / "runs" / f"outage_eval_{args.event}.json"
    out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "prefixes"}, indent=1))


if __name__ == "__main__":
    main()
