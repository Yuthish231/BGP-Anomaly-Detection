"""
src/storage/publish.py
======================
Load pipeline results (incidents, alerts, collector activity) into the
application database.

Re-publishing replaces earlier *batch* results, so the database always
reflects the latest analysis, but analyst triage (status and note) is carried
over to any incident with the same key. Incident keys are derived from the
grouping key and start time, so the same event on the same data keeps its
key across runs. Streaming results are left untouched.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime

import numpy as np
import pandas as pd
from sqlalchemy import delete, select

from src.storage.db import Alert, Incident, PipelineRun, WindowStat, get_sessionmaker

logger = logging.getLogger(__name__)


def _py(v):
    """Convert numpy/pandas scalars and containers into JSON-safe Python."""
    if v is None:
        return None
    if isinstance(v, (list, tuple, np.ndarray)):
        return [_py(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _py(x) for k, x in v.items()}
    if isinstance(v, pd.Timestamp):
        return v.to_pydatetime()
    if isinstance(v, np.integer):
        return int(v)
    if isinstance(v, np.floating):
        return None if np.isnan(v) else float(v)
    if isinstance(v, float) and np.isnan(v):
        return None
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    return v


def _annotation(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            return None
    return _py(v)


def _components(v):
    # Parquet stores a dict column as a struct of the union of all keys,
    # so a round-trip fills every absent component with null.
    v = _py(v)
    return {k: x for k, x in v.items() if x is not None} if isinstance(v, dict) else None


def _str_or_none(v):
    v = _py(v)
    return None if v is None else str(v)


def publish(
    incidents: pd.DataFrame,
    alerts: pd.DataFrame,
    collector_results: pd.DataFrame | None = None,
    manifest: dict | None = None,
    collector: str | None = None,
    window: str | None = None,
    url: str | None = None,
) -> dict:
    Session = get_sessionmaker(url)
    with Session.begin() as s:
        triage = {
            key: (status, note)
            for key, status, note in s.execute(
                select(Incident.incident_key, Incident.status, Incident.analyst_note)
                .where(Incident.source == "batch")
            )
            if status != "open" or note
        }
        s.execute(delete(Alert).where(Alert.source == "batch"))
        s.execute(delete(Incident).where(Incident.source == "batch"))
        s.execute(delete(WindowStat))

        def _ts(key):
            v = (manifest or {}).get(key)
            return pd.Timestamp(v).to_pydatetime() if v else None

        run = PipelineRun(
            started_at=_ts("started_utc"), finished_at=_ts("finished_utc"),
            collector=collector, window=window,
            n_incidents=len(incidents) if incidents is not None else 0,
            n_alerts=len(alerts) if alerts is not None else 0,
            manifest=_py(manifest) if manifest else None,
        )
        s.add(run)
        s.flush()

        id_by_key: dict[str, int] = {}
        if incidents is not None and len(incidents):
            for r in incidents.to_dict("records"):
                status, note = triage.get(r["incident_key"], ("open", None))
                inc = Incident(
                    incident_key=r["incident_key"], run_id=run.id, source="batch",
                    incident_type=r["incident_type"], severity=r["severity"],
                    severity_score=float(r["severity_score"]),
                    start_time=_py(r["start_time"]), end_time=_py(r.get("end_time")),
                    peak_window=_py(r.get("peak_window")),
                    n_alerts=int(r["n_alerts"]), n_prefixes=int(r["n_prefixes"]),
                    prefixes=_py(r.get("prefixes")), offending_asn=_str_or_none(r.get("offending_asn")),
                    asns=_py(r.get("asns")), max_peers=int(_py(r.get("max_peers")) or 0),
                    summary=r.get("summary") or "", reasons=_py(r.get("reasons")),
                    example_path=_py(r.get("example_path")),
                    path_annotation=_annotation(r.get("path_annotation")),
                    status=status, analyst_note=note,
                )
                s.add(inc)
                s.flush()
                id_by_key[inc.incident_key] = inc.id

        if alerts is not None and len(alerts):
            s.add_all([
                Alert(
                    incident_id=id_by_key.get(r.get("incident_key")), run_id=run.id, source="batch",
                    window_start=_py(r["window_start"]), prefix=r["prefix"],
                    alert_type=r["alert_type"], severity=r["severity"],
                    severity_score=float(r["severity_score"]),
                    ml_score=_py(r.get("ml_score")), ml_percentile=_py(r.get("ml_percentile")),
                    offending_asn=_str_or_none(r.get("offending_asn")),
                    origins=_py(r.get("origins")), prior_origins=_py(r.get("prior_origins")),
                    n_peers=int(_py(r.get("n_peers")) or 0),
                    reasons=_py(r.get("reasons")), components=_components(r.get("components")),
                    example_path=_py(r.get("example_path")),
                    path_annotation=_annotation(r.get("path_annotation")),
                    explanation=_py(r.get("explanation")),
                )
                for r in alerts.to_dict("records")
            ])

        n_windows = 0
        if collector_results is not None and len(collector_results):
            g = lambda r, c: _py(r.get(c))  # noqa: E731
            rows = [
                WindowStat(
                    run_id=run.id, collector=collector,
                    window_start=_py(r["window_start"]),
                    announcements=int(g(r, "announcement_count") or 0),
                    withdrawals=int(g(r, "withdrawal_count") or 0),
                    total_updates=int(g(r, "total_update_count") or 0),
                    unique_prefixes=int(g(r, "unique_prefix_count") or 0),
                    unique_origins=int(g(r, "unique_origin_as_count") or 0),
                    ipv6_ratio=g(r, "ipv6_ratio"),
                    anomaly_score=g(r, "anomaly_score"),
                    classification=g(r, "classification"),
                )
                for r in collector_results.to_dict("records")
            ]
            s.add_all(rows)
            n_windows = len(rows)

        result = {
            "run_id": run.id,
            "incidents": len(id_by_key),
            "alerts": 0 if alerts is None else len(alerts),
            "windows": n_windows,
            "triage_carried_over": sum(1 for k in id_by_key if k in triage),
        }
    logger.info("Published: %s", result)
    return result
