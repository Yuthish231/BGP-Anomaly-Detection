"""Pydantic response/request models for the API."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def as_utc(v: datetime | None) -> datetime | None:
    """SQLite drops tzinfo; everything stored is UTC, so say so on the wire."""
    if v is not None and v.tzinfo is None:
        return v.replace(tzinfo=timezone.utc)
    return v


UTC = Annotated[datetime, AfterValidator(as_utc)]

Status = Literal["open", "investigating", "confirmed", "false_positive", "resolved"]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None
    source: str
    window_start: UTC
    prefix: str
    alert_type: str
    severity: str
    severity_score: float
    ml_score: float | None
    ml_percentile: float | None
    offending_asn: str | None
    origins: list[str] | None
    prior_origins: list[str] | None
    n_peers: int
    reasons: list[str] | None
    components: dict[str, float] | None
    example_path: str | None
    path_annotation: list[Any] | None
    explanation: str | None


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_key: str
    source: str
    incident_type: str
    severity: str
    severity_score: float
    start_time: UTC
    end_time: UTC | None
    peak_window: UTC | None
    n_alerts: int
    n_prefixes: int
    prefixes: list[str] | None
    offending_asn: str | None
    asns: list[str] | None
    max_peers: int
    summary: str
    reasons: list[str] | None
    example_path: str | None
    path_annotation: list[Any] | None
    status: str
    analyst_note: str | None
    updated_at: UTC | None


class IncidentDetail(IncidentOut):
    alerts: list[AlertOut]


class IncidentUpdate(BaseModel):
    status: Status | None = None
    analyst_note: str | None = Field(default=None, max_length=4000)


class Page(BaseModel):
    total: int
    items: list[Any]


class WindowStatOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    window_start: UTC
    announcements: int
    withdrawals: int
    total_updates: int
    unique_prefixes: int
    unique_origins: int
    ipv6_ratio: float | None
    anomaly_score: float | None
    classification: str | None


class RealtimeStart(BaseModel):
    mode: Literal["live", "replay"] = "replay"
    duration_s: float = Field(default=300, gt=0, le=6 * 3600)
    host: str | None = Field(default=None, pattern=r"^rrc\d{2}$")
    window_s: int = Field(default=60, ge=5, le=3600)
    threshold: float | None = Field(default=None, gt=0, le=1)
