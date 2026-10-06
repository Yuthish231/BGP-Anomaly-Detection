"""Dashboard statistics, activity, network lookups, models and runs."""

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from backend.deps import get_db
from backend.schemas import as_utc, AlertOut, IncidentOut, WindowStatOut
from src.config import MODELS_DIR, RUNS_DIR
from src.storage.db import Alert, Incident, PipelineRun, WindowStat

router = APIRouter(prefix="/api", tags=["overview"])


def _counts(db: Session, column) -> dict[str, int]:
    return {k: v for k, v in db.execute(select(column, func.count()).group_by(column)).all()}


@router.get("/statistics")
def statistics(db: Session = Depends(get_db)):
    run = db.scalar(select(PipelineRun).order_by(PipelineRun.id.desc()).limit(1))
    span = db.execute(select(func.min(WindowStat.window_start), func.max(WindowStat.window_start))).one()
    return {
        "incidents": db.scalar(select(func.count(Incident.id))) or 0,
        "open_incidents": db.scalar(select(func.count(Incident.id)).where(Incident.status == "open")) or 0,
        "alerts": db.scalar(select(func.count(Alert.id))) or 0,
        "windows": db.scalar(select(func.count(WindowStat.id))) or 0,
        "updates_processed": int(db.scalar(select(func.sum(WindowStat.total_updates))) or 0),
        "incidents_by_type": _counts(db, Incident.incident_type),
        "incidents_by_severity": _counts(db, Incident.severity),
        "incidents_by_status": _counts(db, Incident.status),
        "alerts_by_type": _counts(db, Alert.alert_type),
        "time_range": {"start": as_utc(span[0]), "end": as_utc(span[1])},
        "latest_run": None if run is None else {
            "id": run.id, "started_at": as_utc(run.started_at), "finished_at": as_utc(run.finished_at),
            "collector": run.collector, "window": run.window,
            "n_incidents": run.n_incidents, "n_alerts": run.n_alerts,
        },
    }


@router.get("/activity", response_model=list[WindowStatOut])
def activity(limit: int = Query(default=2000, ge=1, le=20000), db: Session = Depends(get_db)):
    rows = db.scalars(select(WindowStat).order_by(WindowStat.window_start.desc()).limit(limit)).all()
    return [WindowStatOut.model_validate(r) for r in reversed(rows)]


@router.get("/activity/alerts")
def alert_timeline(db: Session = Depends(get_db)):
    """Alert counts per window and severity, for the timeline chart."""
    rows = db.execute(
        select(Alert.window_start, Alert.severity, func.count())
        .group_by(Alert.window_start, Alert.severity)
        .order_by(Alert.window_start)
    ).all()
    out: dict = {}
    for ts, sev, n in rows:
        iso = as_utc(ts).isoformat()
        out.setdefault(iso, {"window_start": iso})[sev] = n
    return list(out.values())


@router.get("/prefixes/{prefix:path}")
def prefix_view(prefix: str, db: Session = Depends(get_db)):
    alerts = db.scalars(select(Alert).where(Alert.prefix == prefix)
                        .order_by(Alert.window_start).limit(500)).all()
    inc_ids = {a.incident_id for a in alerts if a.incident_id}
    incidents = db.scalars(select(Incident).where(
        or_(Incident.id.in_(inc_ids), cast(Incident.prefixes, String).contains(f'"{prefix}"'))
    ).order_by(Incident.severity_score.desc())).all()
    origins = sorted({o for a in alerts for o in (a.origins or [])})
    if not alerts and not incidents:
        raise HTTPException(404, "No alerts or incidents for this prefix")
    return {
        "prefix": prefix,
        "origins_seen": origins,
        "incidents": [IncidentOut.model_validate(i) for i in incidents],
        "alerts": [AlertOut.model_validate(a) for a in alerts],
    }


@router.get("/as/{asn}")
def as_view(asn: str, db: Session = Depends(get_db)):
    asn = asn.upper().removeprefix("AS")
    if not asn.isdigit():
        raise HTTPException(400, "ASN must be numeric")
    as_offender = db.scalars(select(Incident).where(Incident.offending_asn == asn)
                             .order_by(Incident.severity_score.desc())).all()
    involved = db.scalars(select(Incident).where(
        Incident.offending_asn != asn, cast(Incident.asns, String).contains(f'"{asn}"')
    ).order_by(Incident.severity_score.desc()).limit(200)).all()
    alerts = db.scalars(select(Alert).where(Alert.offending_asn == asn)
                        .order_by(Alert.window_start.desc()).limit(200)).all()
    return {
        "asn": asn,
        "as_offender": [IncidentOut.model_validate(i) for i in as_offender],
        "involved": [IncidentOut.model_validate(i) for i in involved],
        "alerts": [AlertOut.model_validate(a) for a in alerts],
        "prefixes": sorted({a.prefix for a in alerts}),
    }


@router.get("/models")
def models():
    out = []
    for p in sorted(MODELS_DIR.glob("*.metadata.json")):
        try:
            meta = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        meta["name"] = p.name.removesuffix(".metadata.json")
        out.append(meta)
    return out


@router.get("/models/comparison")
def comparison():
    files = sorted(RUNS_DIR.glob("comparison_*.json"))
    if not files:
        return None
    data = json.loads(files[-1].read_text(encoding="utf-8"))
    data["file"] = files[-1].name
    return data


@router.get("/runs")
def runs(db: Session = Depends(get_db)):
    rows = db.scalars(select(PipelineRun).order_by(PipelineRun.id.desc()).limit(50)).all()
    return [{
        "id": r.id, "started_at": as_utc(r.started_at), "finished_at": as_utc(r.finished_at),
        "collector": r.collector, "window": r.window,
        "n_incidents": r.n_incidents, "n_alerts": r.n_alerts,
        "stages": [{k: s.get(k) for k in ("stage", "status", "seconds")}
                   for s in (r.manifest or {}).get("stages", [])],
    } for r in rows]
