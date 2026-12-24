"""API and storage tests against a temporary SQLite database."""

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from src.detection.correlator import correlate
from src.detection.fusion import fuse
from src.storage.db import get_sessionmaker
from src.storage.publish import publish


def _evidence():
    ts = pd.Timestamp("2026-08-03T00:05:00Z")
    rows = [{"window_start": ts, "prefix": "192.0.2.0/24", "n_peers": 12,
             "origins": ["10", "666"], "new_origins": ["666"], "prior_origins": ["10"],
             "new_origin_peers": 12, "rpki_invalid_origins": ["666"], "new_leakers": [],
             "bogon_asns": [], "hijack_example_path": "4 3 666"}]
    for i in range(3):
        rows.append({"window_start": ts, "prefix": f"198.51.{i}.0/24", "n_peers": 5,
                     "origins": ["10"], "new_origins": [], "prior_origins": [],
                     "new_origin_peers": 0, "rpki_invalid_origins": [], "new_leakers": ["2"],
                     "new_leak_peers": 5, "bogon_asns": [], "leak_example_path": "4 3 2 1 10"})
    return pd.DataFrame(rows)


@pytest.fixture
def client(tmp_path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    incidents, alerts = correlate(fuse(_evidence()))
    collector = pd.DataFrame([{
        "window_start": pd.Timestamp("2026-08-03T00:05:00Z"), "announcement_count": 900,
        "withdrawal_count": 100, "total_update_count": 1000, "unique_prefix_count": 50,
        "unique_origin_as_count": 20, "anomaly_score": 0.1, "classification": "normal",
    }])
    publish(incidents, alerts, collector, url=url)

    import backend.deps as deps
    monkeypatch.setattr(deps, "_Session", get_sessionmaker(url))
    from backend.main import app
    c = TestClient(app)
    c.db_url = url
    c.frames = (incidents, alerts, collector)
    return c


def test_statistics(client):
    s = client.get("/api/statistics").json()
    assert s["incidents"] == 2 and s["alerts"] == 4 and s["updates_processed"] == 1000
    assert s["incidents_by_type"] == {"hijack": 1, "route_leak": 1}


def test_incident_list_filters_and_detail(client):
    page = client.get("/api/incidents").json()
    assert page["total"] == 2
    assert page["items"][0]["incident_type"] == "hijack"          # highest severity first
    assert page["items"][0]["start_time"].endswith("Z")
    assert client.get("/api/incidents", params={"type": "route_leak"}).json()["total"] == 1
    assert client.get("/api/incidents", params={"asn": "AS666"}).json()["total"] == 1
    assert client.get("/api/incidents", params={"q": "198.51.1.0"}).json()["total"] == 1
    assert client.get("/api/incidents", params={"source": "batch"}).json()["total"] == 2
    assert client.get("/api/incidents", params={"source": "stream"}).json()["total"] == 0

    leak_id = client.get("/api/incidents", params={"type": "route_leak"}).json()["items"][0]["id"]
    detail = client.get(f"/api/incidents/{leak_id}").json()
    assert len(detail["alerts"]) == 3 and detail["offending_asn"] == "2"
    assert client.get("/api/incidents/9999").status_code == 404


def test_triage_survives_republish_and_feeds_labels(client):
    hid = client.get("/api/incidents", params={"type": "hijack"}).json()["items"][0]["id"]
    r = client.patch(f"/api/incidents/{hid}", json={"status": "confirmed", "analyst_note": "verified"})
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    assert client.patch(f"/api/incidents/{hid}", json={"status": "nope"}).status_code == 422

    labels = client.get("/api/feedback/export").json()
    assert labels["n"] == 1 and labels["labels"][0]["label"] == 1

    incidents, alerts, collector = client.frames
    out = publish(incidents, alerts, collector, url=client.db_url)
    assert out["triage_carried_over"] == 1
    again = client.get("/api/incidents", params={"type": "hijack"}).json()["items"][0]
    assert again["status"] == "confirmed" and again["analyst_note"] == "verified"


def test_prefix_and_as_views(client):
    p = client.get("/api/prefixes/192.0.2.0/24").json()
    assert p["origins_seen"] == ["10", "666"] and len(p["incidents"]) == 1
    assert client.get("/api/prefixes/10.0.0.0/8").status_code == 404
    a = client.get("/api/as/AS2").json()
    assert len(a["as_offender"]) == 1 and len(a["prefixes"]) == 3
    assert client.get("/api/as/abc").status_code == 400


def test_activity_and_realtime_validation(client):
    act = client.get("/api/activity").json()
    assert act[0]["total_updates"] == 1000
    assert client.post("/api/realtime/start", json={"mode": "live", "host": "rrc00; rm -rf"}).status_code == 422
    assert client.get("/api/realtime/status").json()["running"] is False
