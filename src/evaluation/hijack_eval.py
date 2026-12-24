"""
src/evaluation/hijack_eval.py
=============================
Score the detection results against a documented hijack.

Ground truth comes from the records: the prefixes listed for the event that
the offending AS really announced, when it first did so, and how many of the
collector's peers saw it. A detection is a hijack or RPKI alert that names the
offending AS on one of those prefixes; other alerts on them are only counted.

Usage (point the data directories at the event first, see docs/evaluation.md)
-----
    python -m src.evaluation.hijack_eval --event amazon_route53_hijack_2018
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from src import duckdb_util
from src.config import DATA_PROCESSED_DIR, DATA_RESULTS_DIR, PROJECT_ROOT

HIJACK_TYPES = {"hijack", "rpki_invalid"}


def hijacked_prefixes(source, prefixes: list[str], asns: list[int]) -> pd.DataFrame:
    """The listed prefixes as announced by the offending ASes."""
    pfx = ", ".join(f"'{p}'" for p in prefixes)
    origins = ", ".join(f"'{int(a)}'" for a in asns)
    with duckdb_util.connect(on_disk=False) as con:
        return con.execute(f"""
            SELECT prefix, count(DISTINCT peer_ip) AS peers, min(timestamp) AS first_seen,
                   max(timestamp) AS last_seen,
                   (SELECT count(DISTINCT peer_ip) FROM {duckdb_util.parquet_relation(source)}) AS peers_total
            FROM {duckdb_util.parquet_relation(source)}
            WHERE update_type = 'A' AND prefix IN ({pfx})
              AND CAST(origin_as AS VARCHAR) IN ({origins})
            GROUP BY 1 ORDER BY 1""").df()


def score(truth: pd.DataFrame, alerts: pd.DataFrame, incidents: pd.DataFrame, asns: list[int]) -> dict:
    names = {str(a) for a in asns}
    start = pd.to_datetime(truth["first_seen"], utc=True).min().floor("min")
    end = pd.to_datetime(truth["last_seen"], utc=True).max()
    t = pd.to_datetime(alerts["window_start"], utc=True)
    on = alerts[alerts["prefix"].isin(set(truth["prefix"])) & t.between(start, end)]
    hit = on[on["alert_type"].isin(HIJACK_TYPES) & on["offending_asn"].astype(str).isin(names)]
    ranked = incidents.reset_index(drop=True)
    held = hit["incident_key"].value_counts()

    def n_at(level):
        return int(hit.loc[hit["severity_score"] >= level, "prefix"].nunique())

    return {
        "hijacked_prefixes": len(truth),
        "first_announcement": str(pd.to_datetime(truth["first_seen"], utc=True).min()),
        "peers_that_saw_it": int(truth["peers"].max()), "peers_total": int(truth["peers_total"].max()),
        "prefixes_alerted": n_at(0.0), "medium_or_higher": n_at(0.45), "high_or_higher": n_at(0.65),
        "first_alert": str(pd.to_datetime(hit["window_start"], utc=True).min()) if len(hit) else None,
        "best_score": float(hit["severity_score"].max()) if len(hit) else None,
        "components": hit.sort_values("severity_score").iloc[-1]["components"] if len(hit) else None,
        "all_alert_types_on_prefixes": on["alert_type"].value_counts().to_dict(),
        "incidents_total": len(ranked),
        "incidents_holding_alerts": [{
            "rank": int(i) + 1, "type": r["incident_type"], "severity": r["severity"],
            "start": str(r["start_time"]), "end": str(r["end_time"]), "prefixes": int(r["n_prefixes"]),
            "summary": r["summary"],
        } for i, r in ranked[ranked["incident_key"].isin(held.index)].iterrows()],
    }


def main() -> None:
    from src.labeling.incidents import KNOWN_BGP_EVENTS

    ap = argparse.ArgumentParser(description="Score detection against a documented hijack.")
    ap.add_argument("--event", default="amazon_route53_hijack_2018")
    ap.add_argument("--out", default=None, help="Default: runs/hijack_eval_<event>.json")
    args = ap.parse_args()

    event = KNOWN_BGP_EVENTS[args.event]
    files = [str(f) for f in sorted(DATA_PROCESSED_DIR.glob("updates.*_clean.parquet"))]
    truth = hijacked_prefixes(files, event["victim_prefixes"], event["offending_asns"])
    if truth.empty:
        raise SystemExit("None of the listed prefixes was announced by the offending AS in this data.")
    result = {
        "event": args.event, "files": [Path(files[0]).name, Path(files[-1]).name],
        **score(truth, pd.read_parquet(DATA_RESULTS_DIR / "alerts.parquet"),
                pd.read_parquet(DATA_RESULTS_DIR / "incidents.parquet"), event["offending_asns"]),
        "prefixes": truth.astype(str).to_dict("records"),
    }
    if result["components"]:
        result["components"] = {k: v for k, v in result["components"].items() if v is not None}
    out = Path(args.out) if args.out else PROJECT_ROOT / "runs" / f"hijack_eval_{args.event}.json"
    out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "prefixes"}, indent=1))


if __name__ == "__main__":
    main()
