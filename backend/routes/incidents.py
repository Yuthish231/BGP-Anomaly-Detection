"""Incidents, alerts and analyst triage."""

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session, selectinload

from backend.deps import get_db
from backend.schemas import as_utc, AlertOut, IncidentDetail, IncidentOut, IncidentUpdate, Page
from src.storage.db import Alert, Incident

router = APIRouter(prefix="/api", tags=["incidents"])

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _incident_filters(stmt, type_, severity, status, asn, q, min_severity):
    if type_:
        stmt = stmt.where(Incident.incident_type == type_)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if min_severity:
        allowed = [s for s, r in SEVERITY_RANK.items() if r >= SEVERITY_RANK.get(min_severity, 0)]
        stmt = stmt.where(Incident.severity.in_(allowed))
    if status:
        stmt = stmt.where(Incident.status == status)
    if asn:
        asn = asn.upper().removeprefix("AS")
        stmt = stmt.where(or_(Incident.offending_asn == asn,
                              cast(Incident.asns, String).contains(f'"{asn}"')))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Incident.summary.ilike(like),
                              cast(Incident.prefixes, String).ilike(like)))
    return stmt


@router.get("/incidents", response_model=Page)
def list_incidents(
    type: str | None = None,
    severity: str | None = None,
    min_severity: str | None = None,
    status: str | None = None,
    asn: str | None = None,
    source: str | None = Query(default=None, pattern="^(batch|stream)$"),
    q: str | None = Query(default=None, max_length=100),
    sort: str = Query(default="severity", pattern="^(severity|time)$"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    base = _incident_filters(select(Incident), type, severity, status, asn, q, min_severity)
    if source:
        base = base.where(Incident.source == source)
    total = db.scalar(select(func.count()).select_from(base.subquery()))
    order = ([Incident.severity_score.desc(), Incident.start_time.desc()] if sort == "severity"
             else [Incident.start_time.desc()])
    rows = db.scalars(base.order_by(*order).limit(limit).offset(offset)).all()
    return Page(total=total or 0, items=[IncidentOut.model_validate(r) for r in rows])


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.scalar(select(Incident).options(selectinload(Incident.alerts))
                    .where(Incident.id == incident_id))
    if inc is None:
        raise HTTPException(404, "Incident not found")
    detail = IncidentOut.model_validate(inc).model_dump()
    alerts = sorted(inc.alerts, key=lambda a: (a.window_start, -a.severity_score))[:500]
    return IncidentDetail(**detail, alerts=[AlertOut.model_validate(a) for a in alerts])


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(incident_id: int, body: IncidentUpdate, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    if body.status is not None:
        inc.status = body.status
    if body.analyst_note is not None:
        inc.analyst_note = body.analyst_note
    db.commit()
    db.refresh(inc)
    return IncidentOut.model_validate(inc)


@router.get("/anomalies", response_model=Page)
def list_alerts(
    type: str | None = None,
    severity: str | None = None,
    prefix: str | None = Query(default=None, max_length=64),
    asn: str | None = None,
    min_score: float = Query(default=0, ge=0, le=1),
    source: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(Alert).where(Alert.severity_score >= min_score)
    if type:
        stmt = stmt.where(Alert.alert_type == type)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if prefix:
        stmt = stmt.where(Alert.prefix == prefix)
    if asn:
        stmt = stmt.where(Alert.offending_asn == asn.upper().removeprefix("AS"))
    if source:
        stmt = stmt.where(Alert.source == source)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Alert.window_start.desc(), Alert.severity_score.desc())
                      .limit(limit).offset(offset)).all()
    return Page(total=total or 0, items=[AlertOut.model_validate(r) for r in rows])


@router.get("/feedback/export")
def export_feedback(format: str = Query(default="json", pattern="^(json|csv)$"),
                    db: Session = Depends(get_db)):
    """
    Analyst verdicts as labelled data: every alert of an incident marked
    ``confirmed`` (label 1) or ``false_positive`` (label 0). This is a fourth,
    human-in-the-loop ground-truth source for src/models/supervised.py.
    """
    rows = db.execute(
        select(Alert.window_start, Alert.prefix, Alert.alert_type, Alert.severity_score,
               Incident.id, Incident.incident_type, Incident.status)
        .join(Incident, Alert.incident_id == Incident.id)
        .where(Incident.status.in_(["confirmed", "false_positive"]))
        .order_by(Alert.window_start)
    ).all()
    records = [{
        "window_start": as_utc(r[0]).isoformat(), "prefix": r[1], "alert_type": r[2],
        "severity_score": r[3], "incident_id": r[4], "incident_type": r[5],
        "label": 1 if r[6] == "confirmed" else 0,
    } for r in rows]
    if format == "json":
        return {"n": len(records), "labels": records}
    buf = io.StringIO()
    fields = ["window_start", "prefix", "alert_type", "severity_score",
              "incident_id", "incident_type", "label"]
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    w.writerows(records)
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=analyst_labels.csv"})
