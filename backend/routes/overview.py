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
        "incidents_by_type_severity": [
            {"type": t, "severity": s, "count": n}
            for t, s, n in db.execute(
                select(Incident.incident_type, Incident.severity, func.count())
                .group_by(Incident.incident_type, Incident.severity)
            ).all()
        ],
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


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _at_least(severity: str) -> list[str]:
    floor = SEVERITY_RANK.get(severity, 0)
    return [s for s, r in SEVERITY_RANK.items() if r >= floor]


@router.get("/top/asns")
def top_asns(
    limit: int = Query(default=10, ge=1, le=50),
    min_severity: str = Query(default="low", pattern="^(critical|high|medium|low|info)$"),
    db: Session = Depends(get_db),
):
    """Offending ASes ranked by number of incidents, with their worst severity."""
    rows = db.execute(
        select(Incident.offending_asn, Incident.incident_type, Incident.severity,
               Incident.severity_score, Incident.n_prefixes)
        .where(Incident.offending_asn.is_not(None),
               Incident.severity.in_(_at_least(min_severity)))
    ).all()
    agg: dict[str, dict] = {}
    for asn, itype, sev, score, n_pref in rows:
        a = agg.setdefault(asn, {"asn": asn, "incidents": 0, "prefixes": 0,
                                 "max_score": 0.0, "severity": "info", "types": {}})
        a["incidents"] += 1
        a["prefixes"] += n_pref or 0
        if score > a["max_score"]:
            a["max_score"], a["severity"] = round(score, 4), sev
        a["types"][itype] = a["types"].get(itype, 0) + 1
    ranked = sorted(agg.values(), key=lambda a: (-a["incidents"], -a["max_score"]))
    return ranked[:limit]


@router.get("/graph")
def as_graph(
    min_severity: str = Query(default="high", pattern="^(critical|high|medium|low)$"),
    limit: int = Query(default=80, ge=1, le=400),
    db: Session = Depends(get_db),
):
    """
    AS-level graph of serious incidents: an edge joins each offending AS to
    the ASes whose prefixes it affected (previous origins for a hijack,
    route origins for a leak).
    """
    incidents = db.scalars(
        select(Incident)
        .where(Incident.offending_asn.is_not(None), Incident.severity.in_(_at_least(min_severity)))
        .order_by(Incident.severity_score.desc()).limit(limit)
    ).all()
    nodes: dict[str, dict] = {}
    links: dict[tuple[str, str], dict] = {}

    def node(asn: str, role: str) -> dict:
        n = nodes.setdefault(asn, {"id": asn, "offender": 0, "affected": 0, "max_score": 0.0})
        n[role] += 1
        return n

    for inc in incidents:
        off = node(inc.offending_asn, "offender")
        off["max_score"] = max(off["max_score"], round(inc.severity_score, 4))
        targets = [a for a in (inc.asns or []) if a != inc.offending_asn][:8]
        for t in targets:
            node(t, "affected")
            link = links.setdefault((inc.offending_asn, t), {
                "source": inc.offending_asn, "target": t, "count": 0,
                "type": inc.incident_type, "severity": inc.severity, "incident_id": inc.id})
            link["count"] += 1
    return {"nodes": list(nodes.values()), "links": list(links.values()),
            "incidents": len(incidents)}


@router.get("/incidents-timeline")
def incidents_timeline(db: Session = Depends(get_db)):
    """Incidents started per hour, by severity."""
    rows = db.execute(select(Incident.start_time, Incident.severity)).all()
    out: dict[str, dict] = {}
    for ts, sev in rows:
        hour = as_utc(ts).replace(minute=0, second=0, microsecond=0).isoformat()
        bucket = out.setdefault(hour, {"hour": hour})
        bucket[sev] = bucket.get(sev, 0) + 1
    return [out[k] for k in sorted(out)]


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
