"""
Background realtime worker: RIS Live (or a replay of stored data) ->
StreamingDetector (Half-Space Trees) + per-update rule checks -> database.

One worker per API process. Stream alerts are written with source="stream"
so batch re-publishing never deletes them, and consecutive alerts of the
same type within INCIDENT_GAP_MINUTES extend one open stream incident
rather than creating a new incident per window.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from datetime import datetime, timezone

import pandas as pd
from sqlalchemy import select

from src.config import DATA_PROCESSED_DIR, HST_THRESHOLD, INCIDENT_GAP_MINUTES
from src.detection.fusion import COLLECTOR_WIDE
from src.enrichment.as_relationships import _parse_path, is_bogon_asn
from src.storage.db import Alert, Incident, get_sessionmaker

logger = logging.getLogger(__name__)

HST_SEVERITY_SCORE = {"high": 0.7, "medium": 0.5, "low": 0.3}
BOGON_DEDUP_SECONDS = 600
REPLAY_COLUMNS = ["timestamp", "prefix", "prefix_length", "origin_as", "as_path",
                  "as_path_length", "update_type", "collector", "peer_as", "peer_ip", "is_ipv6"]


def _aware(dt: datetime | None) -> datetime | None:
    # SQLite returns naive datetimes; everything stored is UTC.
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class RealtimeService:
    def __init__(self):
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._state: dict = {"running": False}

    # ------------------------------------------------------------------

    def status(self) -> dict:
        with self._lock:
            return dict(self._state)

    def start(self, cfg) -> dict:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise RuntimeError("Realtime worker already running")
            self._stop.clear()
            self._state = {
                "running": True, "mode": cfg.mode, "host": cfg.host,
                "window_s": cfg.window_s, "duration_s": cfg.duration_s,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "records": 0, "windows": 0, "alerts": 0, "rule_alerts": 0,
                "last_record_time": None, "records_per_s": 0.0,
                "learning": True, "error": None,
            }
            self._thread = threading.Thread(target=self._run, args=(cfg,), daemon=True,
                                            name="realtime-worker")
            self._thread.start()
        return self.status()

    def stop(self) -> dict:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        with self._lock:
            self._state["running"] = False
        return self.status()

    # ------------------------------------------------------------------

    def _records(self, cfg):
        if cfg.mode == "live":
            from src.realtime.streaming_detector import RISLiveClient
            yield from RISLiveClient(host=cfg.host).stream(duration_s=cfg.duration_s)
            return
        files = sorted(p for p in DATA_PROCESSED_DIR.glob("updates.*_clean.parquet"))
        if not files:
            raise FileNotFoundError("No cleaned Parquet files to replay.")
        deadline = time.time() + cfg.duration_s
        for f in files:
            df = pd.read_parquet(f, columns=REPLAY_COLUMNS).sort_values("timestamp")
            # Chunked: converting a whole 5-minute file up front stalled
            # the worker for ~15 s before the first record.
            for i in range(0, len(df), 20_000):
                for rec in df.iloc[i:i + 20_000].to_dict("records"):
                    if time.time() > deadline or self._stop.is_set():
                        return
                    yield rec

    def _run(self, cfg) -> None:
        from src.realtime.streaming_detector import StreamingDetector

        Session = get_sessionmaker()
        detector = StreamingDetector(window_seconds=cfg.window_s,
                                     threshold=cfg.threshold or HST_THRESHOLD)
        seen_bogons: dict[tuple[int, str], float] = {}
        t0 = time.time()
        n = 0
        try:
            for rec in self._records(cfg):
                if self._stop.is_set():
                    break
                n += 1
                if rec.get("update_type") == "A":
                    self._check_bogon(rec, seen_bogons, Session)
                alert = detector.process(rec)
                if alert:
                    self._persist_hst(alert, Session)
                if n % 2000 == 0:
                    self._progress(n, detector, rec, t0)
            final = detector.flush()
            if final:
                self._persist_hst(final, Session)
        except Exception as exc:
            logger.exception("Realtime worker failed")
            with self._lock:
                self._state["error"] = str(exc)[:300]
        finally:
            with self._lock:
                self._state["running"] = False
                self._state["finished_at"] = datetime.now(timezone.utc).isoformat()
            self._progress(n, detector, None, t0)

    def _progress(self, n, detector, rec, t0) -> None:
        with self._lock:
            self._state["records"] = n
            self._state["windows"] = detector.windows_seen
            self._state["records_per_s"] = round(n / max(time.time() - t0, 1e-6), 1)
            # Half-Space Trees scores ~0 until its reference window fills:
            # report that as "learning", never as "nothing anomalous".
            self._state["learning"] = detector.windows_seen < detector.hst_window
            self._state["hst_reference_windows"] = detector.hst_window
            if rec is not None:
                self._state["last_record_time"] = str(rec.get("timestamp"))

    # ------------------------------------------------------------------

    def _check_bogon(self, rec, seen, Session) -> None:
        hops = _parse_path(rec.get("as_path", ""))
        bogon = next((a for a in hops if is_bogon_asn(a)), None)
        if bogon is None:
            return
        key = (bogon, rec["prefix"])
        now = pd.Timestamp(rec["timestamp"]).timestamp()
        if now - seen.get(key, -1e18) < BOGON_DEDUP_SECONDS:
            return
        seen[key] = now
        ts = pd.Timestamp(rec["timestamp"]).to_pydatetime()
        self._write(Session, ts, rec["prefix"], "bogon_path", "high", 0.7, str(bogon),
                    [f"private/reserved AS{bogon} in AS path", f"peer AS{rec.get('peer_as')}"],
                    rec.get("as_path"), f"Private/reserved AS{bogon} seen in live AS paths",
                    origins=[str(rec.get("origin_as", ""))])
        with self._lock:
            self._state["rule_alerts"] = self._state.get("rule_alerts", 0) + 1

    def _persist_hst(self, alert: dict, Session) -> None:
        ts = pd.Timestamp(alert["window_start"]).to_pydatetime()
        drivers = ", ".join(f"{k} ({z:+.1f} SD)" for k, z in alert.get("top_drivers", []))
        reasons = [f"Half-Space Trees score {alert['score']:.3f}",
                   f"indicator: {alert['indicator']}"]
        if drivers:
            reasons.append(f"drivers: {drivers}")
        self._write(Session, ts, COLLECTOR_WIDE, "stream_anomaly", alert["severity"],
                    HST_SEVERITY_SCORE.get(alert["severity"], 0.3), None, reasons, None,
                    "Streaming detector: collector-wide behaviour deviated from the online baseline",
                    explanation=drivers or None)
        with self._lock:
            self._state["alerts"] = self._state.get("alerts", 0) + 1

    def _write(self, Session, ts, prefix, alert_type, severity, score, asn, reasons,
               path, summary, origins=None, explanation=None) -> None:
        gap = pd.Timedelta(minutes=INCIDENT_GAP_MINUTES).to_pytimedelta()
        with Session.begin() as s:
            stmt = select(Incident).where(Incident.source == "stream",
                                          Incident.incident_type == alert_type,
                                          Incident.end_time >= ts - gap)
            if asn:
                stmt = stmt.where(Incident.offending_asn == asn)
            inc = s.scalars(stmt.order_by(Incident.end_time.desc()).limit(1)).first()
            if inc is None:
                key = hashlib.sha1(f"stream|{alert_type}|{asn}|{ts.isoformat()}".encode()).hexdigest()[:16]
                inc = Incident(incident_key=key, source="stream", incident_type=alert_type,
                               severity=severity, severity_score=score, start_time=ts,
                               end_time=ts, peak_window=ts, n_alerts=0, n_prefixes=0,
                               prefixes=[], offending_asn=asn, asns=[asn] if asn else [],
                               max_peers=0, summary=summary, reasons=reasons,
                               example_path=path, status="open")
                s.add(inc)
                s.flush()
            inc.n_alerts += 1
            inc.end_time = max(_aware(inc.end_time) or ts, ts)
            if score > inc.severity_score:
                inc.severity_score, inc.severity, inc.peak_window = score, severity, ts
            if prefix != COLLECTOR_WIDE and prefix not in (inc.prefixes or []):
                inc.prefixes = (inc.prefixes or []) + [prefix]
                inc.n_prefixes = len(inc.prefixes)
            s.add(Alert(incident_id=inc.id, source="stream", window_start=ts, prefix=prefix,
                        alert_type=alert_type, severity=severity, severity_score=score,
                        offending_asn=asn, origins=origins or [], n_peers=0, reasons=reasons,
                        components={alert_type: score}, example_path=path,
                        explanation=explanation))


realtime = RealtimeService()
