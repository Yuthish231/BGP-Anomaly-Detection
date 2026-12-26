"""
src/storage/export_site.py
==========================
Export the dashboard database as static files for the hosted dashboard.

GitHub Pages serves files only: there is no Python and no database. This
writes everything the dashboard reads as small gzipped JSON files, which
``frontend/src/hostedApi.js`` queries in the browser:

    responses.json.gz     ready-made answers for the overview, graph and models
    incidents.json.gz     every incident, for the list, filters and lookups
    detail/NNN.json.gz    full incidents with their alerts, by incident id
    prefix/NNN.json.gz    alerts by prefix, for the prefix lookup
    as_prefixes.json.gz   prefixes in alerts, by AS

Analyst notes are free text written by a person, so they are never exported.

Run from the project root:
    python -m src.storage.export_site
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
from collections import defaultdict
from pathlib import Path, PureWindowsPath

from fastapi.encoders import jsonable_encoder
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.routes import incidents as incident_routes
from backend.routes import overview
from backend.schemas import AlertOut, IncidentOut
from src.config import PROJECT_ROOT
from src.storage.db import Alert, Incident, get_sessionmaker

DEFAULT_OUT = PROJECT_ROOT / "frontend" / "hosted" / "data"

# hostedApi.js reads the shard count from responses.json.gz.
SHARDS = 128
MAX_ALERTS = 500          # same limit as the API's incident and prefix views
MAX_AS_ALERTS = 200       # same limit as the API's AS view

GRAPH_SEVERITIES = ("critical", "high", "medium")
GRAPH_LIMITS = (40, 80, 160, 300)

LIST_COLUMNS = (
    "id", "source", "incident_type", "severity", "severity_score", "start_time",
    "end_time", "n_alerts", "n_prefixes", "prefixes", "offending_asn", "asns",
    "max_peers", "summary", "status",
)
PREFIX_ALERT_FIELDS = (
    "id", "incident_id", "window_start", "alert_type", "severity",
    "offending_asn", "origins", "reasons",
)


def prefix_shard(prefix: str, shards: int = SHARDS) -> int:
    """Shard of a prefix. hostedApi.js has the same function; keep them equal."""
    h = 0
    for ch in prefix:
        h = (h * 31 + ord(ch)) % 65521
    return h % shards


def without_folders(value):
    """Cut Windows paths to their file name: run files record local folders."""
    if isinstance(value, dict):
        return {k: without_folders(v) for k, v in value.items()}
    if isinstance(value, list):
        return [without_folders(v) for v in value]
    if isinstance(value, str) and re.match(r"[A-Za-z]:\\", value):
        return PureWindowsPath(value).name
    return value


def _write(path: Path, payload) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    # mtime=0: unchanged data gives unchanged files, so Git sees no difference.
    data = gzip.compress(raw, compresslevel=9, mtime=0)
    path.write_bytes(data)
    return len(data)


def _responses(db: Session) -> dict:
    """Answers of the API routes whose parameters are fixed by the dashboard."""
    out = {
        "/api/statistics": overview.statistics(db),
        "/api/activity": overview.activity(limit=2000, db=db),
        "/api/activity/alerts": overview.alert_timeline(db),
        "/api/incidents-timeline": overview.incidents_timeline(db),
        "/api/top/asns?limit=8&min_severity=medium":
            overview.top_asns(limit=8, min_severity="medium", db=db),
        "/api/incidents?limit=6&min_severity=high": incident_routes.list_incidents(
            type=None, severity=None, min_severity="high", status=None, asn=None,
            source=None, q=None, sort="severity", limit=6, offset=0, db=db),
        "/api/models": overview.models(),
        "/api/models/comparison": overview.comparison(),
        "/api/runs": overview.runs(db),
    }
    for sev in GRAPH_SEVERITIES:
        for limit in GRAPH_LIMITS:
            out[f"/api/graph?limit={limit}&min_severity={sev}"] = overview.as_graph(
                min_severity=sev, limit=limit, db=db)
    for item in out["/api/incidents?limit=6&min_severity=high"].items:
        item.analyst_note = None
    return without_folders(jsonable_encoder(out))


def export(out_dir: Path, db: Session) -> dict:
    """Write the static data set to ``out_dir``, replacing what was there."""
    responses = _responses(db)

    rows: list[list] = []
    details: dict[int, dict] = defaultdict(dict)
    by_id: dict[int, dict] = {}
    for inc in db.scalars(select(Incident).order_by(Incident.id)):
        d = IncidentOut.model_validate(inc).model_dump(mode="json")
        d["analyst_note"] = None
        rows.append([d[c] for c in LIST_COLUMNS])
        by_id[inc.id] = d | {"alerts": []}
        details[inc.id % SHARDS][str(inc.id)] = by_id[inc.id]

    prefixes: dict[int, dict] = defaultdict(lambda: defaultdict(list))
    as_alerts: dict[str, list] = defaultdict(list)
    n_alerts = 0
    stmt = select(Alert).order_by(Alert.window_start, Alert.severity_score.desc(), Alert.id)
    for alert in db.scalars(stmt.execution_options(yield_per=5000)):
        a = AlertOut.model_validate(alert).model_dump(mode="json")
        n_alerts += 1
        owner = by_id.get(alert.incident_id)
        if owner is not None and len(owner["alerts"]) < MAX_ALERTS:
            owner["alerts"].append(a)
        seen = prefixes[prefix_shard(alert.prefix)][alert.prefix]
        if len(seen) < MAX_ALERTS:
            seen.append({k: a[k] for k in PREFIX_ALERT_FIELDS})
        if alert.offending_asn:
            as_alerts[alert.offending_asn].append(alert.prefix)

    for old in out_dir.glob("**/*.json.gz"):
        old.unlink()
    size = _write(out_dir / "responses.json.gz", {"shards": SHARDS, "responses": responses})
    size += _write(out_dir / "incidents.json.gz", {"columns": LIST_COLUMNS, "rows": rows})
    # The API shows the prefixes of the 200 newest alerts of an AS.
    size += _write(out_dir / "as_prefixes.json.gz",
                   {asn: sorted(set(p[-MAX_AS_ALERTS:])) for asn, p in sorted(as_alerts.items())})
    for i in range(SHARDS):
        size += _write(out_dir / "detail" / f"{i:03d}.json.gz", details.get(i, {}))
        size += _write(out_dir / "prefix" / f"{i:03d}.json.gz", prefixes.get(i, {}))
    return {"incidents": len(rows), "alerts": n_alerts, "bytes": size}


def main() -> None:
    ap = argparse.ArgumentParser(description="Export the dashboard data for static hosting")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    with get_sessionmaker()() as db:
        s = export(args.out, db)
    print(f"{s['incidents']:,} incidents and {s['alerts']:,} alerts -> {args.out} "
          f"({s['bytes'] / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
