"""
src/realtime/streaming_detector.py
===================================
Phase 5 — Streaming BGP Anomaly Detection

The problem this solves
-----------------------
The project plan describes real-time detection as "apply the trained model
to live BGP updates", and separately notes two things that make that
harder than it sounds:

  1. "Many useful features require recent history. Therefore, the real-time
     pipeline must maintain state for prefixes and recent routing updates."
  2. "Concept drift can change what is considered normal."

A frozen Isolation Forest addresses neither. It has no memory between
calls, so all the windowed state must be rebuilt around it; and being a
batch learner, it encodes whatever "normal" meant on its training day and
never updates. BGP normal is not stationary: the table grows, peers come
and go, traffic engineering changes. A model trained in August and run in
December is measuring the wrong distribution.

Design
------
Two cooperating pieces:

  StreamingWindowState  Maintains the rolling state that windowed features
                        need — per-prefix update history, origin sets, the
                        set of AS adjacencies seen so far — with bounded
                        memory. This is the "must maintain state" the plan
                        identifies, made concrete.

  StreamingDetector     River Half-Space Trees. The online analogue of
                        Isolation Forest: an ensemble of random half-space
                        partitions scored over a sliding window, updated
                        one observation at a time in constant time and
                        constant memory. Because it learns continuously, it
                        tracks drift instead of being invalidated by it.

Feature parity is deliberate. The streaming path computes the SAME
collector-level features as the offline SQL pipeline, from the same
definitions in ``BGPFeatureExtractor``. The project's key design principle
is that historical and live data flow through one processing and feature
pipeline; if the two diverged, an offline evaluation would say nothing
about live behaviour.

Bounded memory
--------------
Naive state grows without limit: the global table has ~1M IPv4 prefixes and
the set of AS adjacencies keeps expanding. Two bounds are applied:

  - Per-prefix state is held in an LRU map capped at ``max_prefixes``.
  - The AS-adjacency set is capped and evicted in insertion order.

Eviction has a real consequence worth stating: an evicted AS edge will be
reported as "new" if it reappears later. The cap therefore trades a slow
false-positive drip against unbounded growth. Set it as high as memory
allows; the default suits a laptop, not a production collector.

Live source
-----------
RIPE RIS Live (https://ris-live.ripe.net/v1/ws/) is a public WebSocket
feed of BGP updates in JSON, requiring no registration. ``RISLiveClient``
wraps it and converts each message into the project's record schema, so the
same detector consumes live and replayed data identically.

Usage
-----
    from src.realtime.streaming_detector import StreamingDetector

    det = StreamingDetector(window_seconds=60)
    for record in stream:
        alert = det.process(record)
        if alert:
            print(alert)

From the command line:
    python -m src.realtime.streaming_detector --replay data/processed/x_clean.parquet
    python -m src.realtime.streaming_detector --live --duration 300
"""

import sys
import json
import logging
import argparse
from pathlib import Path
from collections import OrderedDict, deque, Counter
from datetime import datetime, timezone

import numpy as np
import pandas as pd

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DEFAULT_COLLECTOR,
    HST_N_TREES,
    HST_HEIGHT,
    HST_WINDOW_SIZE,
    HST_THRESHOLD,
    RANDOM_SEED,
    LOG_LEVEL,
)
from src.features.extractor import BGPFeatureExtractor

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

RIS_LIVE_WS = "wss://ris-live.ripe.net/v1/ws/"


class StreamingWindowState:
    """
    Rolling state needed to compute windowed features from a live stream.

    Parameters
    ----------
    window_seconds : Length of the aggregation window.
    max_prefixes   : Cap on per-prefix state entries (LRU eviction).
    max_edges      : Cap on remembered AS adjacencies (FIFO eviction).
    """

    def __init__(
        self,
        window_seconds: int = 60,
        max_prefixes: int = 200_000,
        max_edges: int = 2_000_000,
    ):
        self.window_seconds = window_seconds
        self.max_prefixes = max_prefixes
        self.max_edges = max_edges

        self.window_start: pd.Timestamp | None = None
        self._buffer: list[dict] = []

        # Long-lived cross-window memory. This is what makes novelty
        # features possible at all in a streaming setting — without it,
        # "first time seen" would mean "first time in this window", which
        # is a completely different and far less useful signal.
        self._prefix_origins: OrderedDict[str, set] = OrderedDict()
        self._seen_edges: OrderedDict[str, None] = OrderedDict()
        self._last_update: OrderedDict[str, tuple] = OrderedDict()

    # ------------------------------------------------------------------

    def add(self, record: dict) -> list[dict] | None:
        """
        Add one record. Returns the completed window's records when the
        record crosses a window boundary, otherwise None.
        """
        ts = record["timestamp"]
        if not isinstance(ts, pd.Timestamp):
            ts = pd.Timestamp(ts)
        if ts.tzinfo is None:
            ts = ts.tz_localize("UTC")

        # Integer bucketing: Timestamp.floor() per record was ~70% of the
        # detector's runtime (about 3.5k records/s, slower than the live feed).
        sec = ts.value // 1_000_000_000
        bucket_s = sec - sec % self.window_seconds
        if self.window_start is None:
            self._bucket_s = bucket_s
            self.window_start = pd.Timestamp(bucket_s, unit="s", tz="UTC")

        completed = None
        if bucket_s > self._bucket_s:
            completed = self._buffer
            self._buffer = []
            self._bucket_s = bucket_s
            self.window_start = pd.Timestamp(bucket_s, unit="s", tz="UTC")

        record = dict(record)
        record["timestamp"] = ts
        self._annotate(record)
        self._buffer.append(record)
        return completed

    def _annotate(self, record: dict) -> None:
        """
        Attach cross-window novelty and transition flags to a record.

        Done here rather than in the aggregation step because these flags
        depend on state that only exists in the stream, not in the window.
        """
        prefix = record.get("prefix", "")
        origin = str(record.get("origin_as", "") or "")
        as_path = str(record.get("as_path", "") or "")
        peer_ip = str(record.get("peer_ip", "") or "")
        utype = record.get("update_type", "A")

        # --- new (prefix, origin) pair -------------------------------
        is_new_origin = False
        if utype == "A" and origin:
            origins = self._prefix_origins.get(prefix)
            if origins is None:
                origins = set()
                self._prefix_origins[prefix] = origins
                self._evict(self._prefix_origins, self.max_prefixes)
            else:
                self._prefix_origins.move_to_end(prefix)
            if origin not in origins:
                is_new_origin = True
                origins.add(origin)
        record["new_prefix_origin"] = is_new_origin

        # --- new AS adjacency ----------------------------------------
        new_edges = 0
        edges = BGPFeatureExtractor.extract_as_edges(as_path)
        for edge in edges:
            if edge not in self._seen_edges:
                self._seen_edges[edge] = None
                new_edges += 1
                self._evict(self._seen_edges, self.max_edges)
        record["as_edge_count"] = len(edges)
        record["new_as_edge_count"] = new_edges

        # --- update taxonomy, per (prefix, peer) ---------------------
        key = (prefix, peer_ip)
        prev = self._last_update.get(key)
        record["aadup"] = bool(prev and prev[0] == "A" and utype == "A" and prev[1] == as_path)
        record["aadiff"] = bool(prev and prev[0] == "A" and utype == "A" and prev[1] != as_path)
        record["awflip"] = bool(prev and prev[0] == "A" and utype == "W")
        record["waflip"] = bool(prev and prev[0] == "W" and utype == "A")
        self._last_update[key] = (utype, as_path)
        self._last_update.move_to_end(key)
        self._evict(self._last_update, self.max_prefixes)

    @staticmethod
    def _evict(store: OrderedDict, cap: int) -> None:
        while len(store) > cap:
            store.popitem(last=False)

    def memory_summary(self) -> dict:
        return {
            "tracked_prefixes": len(self._prefix_origins),
            "tracked_edges": len(self._seen_edges),
            "tracked_prefix_peers": len(self._last_update),
            "buffered_records": len(self._buffer),
        }


def aggregate_window(records: list[dict], window_seconds: int) -> dict:
    """
    Collapse one window's annotated records into a feature vector.

    Mirrors the collector-level SQL aggregation. Kept as a plain function so
    it can be unit-tested against the SQL output on the same input, which is
    the only way to be confident the offline and online paths agree.
    """
    if not records:
        return {}

    n = len(records)
    ann = [r for r in records if r.get("update_type") == "A"]
    wdr = [r for r in records if r.get("update_type") == "W"]
    n_ann, n_wdr = len(ann), len(wdr)

    path_lens = [len(str(r.get("as_path", "")).split()) for r in ann if r.get("as_path")]
    prepends = [BGPFeatureExtractor.extract_prepend_count(str(r.get("as_path", ""))) for r in ann]
    loops = sum(
        1 for r in records
        if BGPFeatureExtractor.extract_has_as_loop(str(r.get("as_path", "")))
    )

    prefixes = [r.get("prefix", "") for r in records]
    origins = [str(r.get("origin_as", "")) for r in ann if r.get("origin_as")]
    peers = [str(r.get("peer_as", "")) for r in records]

    def _entropy(values: list) -> float:
        if not values:
            return 0.0
        counts = np.array(list(Counter(values).values()), dtype=float)
        p = counts / counts.sum()
        return float(-(p * np.log2(p)).sum())

    # MOAS: prefixes with more than one origin AS inside this window
    per_prefix_origins: dict[str, set] = {}
    per_prefix_paths: dict[str, set] = {}
    for r in ann:
        per_prefix_origins.setdefault(r.get("prefix", ""), set()).add(str(r.get("origin_as", "")))
        per_prefix_paths.setdefault(r.get("prefix", ""), set()).add(str(r.get("as_path", "")))

    times = sorted(pd.Timestamp(r["timestamp"]) for r in records)
    span_s = (times[-1] - times[0]).total_seconds() if len(times) > 1 else 0.0

    is_v6 = sum(1 for r in records if ":" in str(r.get("prefix", "")))
    plens = [int(r.get("prefix_length", 0)) for r in records]
    very_specific = sum(
        1 for r in records
        if (int(r.get("prefix_length", 0)) >= 49 if ":" in str(r.get("prefix", ""))
            else int(r.get("prefix_length", 0)) >= 25)
    )
    host_routes = sum(
        1 for r in records
        if (int(r.get("prefix_length", 0)) == 128 if ":" in str(r.get("prefix", ""))
            else int(r.get("prefix_length", 0)) == 32)
    )

    return {
        "window_start": times[0].floor(f"{window_seconds}s"),
        "announcement_count": n_ann,
        "withdrawal_count": n_wdr,
        "total_update_count": n,
        "withdrawal_ratio": n_wdr / n if n else 0.0,
        "ipv6_update_count": is_v6,
        "ipv6_ratio": is_v6 / n if n else 0.0,
        "unique_prefix_count": len(set(prefixes)),
        "unique_origin_as_count": len(set(origins)),
        "unique_peer_count": len(set(peers)),
        "unique_as_path_count": len({str(r.get("as_path", "")) for r in ann}),
        "prefix_entropy": _entropy(prefixes),
        "origin_as_entropy": _entropy(origins),
        "peer_entropy": _entropy(peers),
        "avg_as_path_length": float(np.mean(path_lens)) if path_lens else 0.0,
        "max_as_path_length": int(max(path_lens)) if path_lens else 0,
        "min_as_path_length": int(min(path_lens)) if path_lens else 0,
        "std_as_path_length": float(np.std(path_lens)) if len(path_lens) > 1 else 0.0,
        "avg_unique_as_count": float(np.mean(
            [BGPFeatureExtractor.extract_unique_as_count(str(r.get("as_path", ""))) for r in ann]
        )) if ann else 0.0,
        "avg_prepend_count": float(np.mean(prepends)) if prepends else 0.0,
        "max_prepend_count": int(max(prepends)) if prepends else 0,
        "as_loop_count": loops,
        "host_route_count": host_routes,
        "very_specific_count": very_specific,
        "avg_prefix_length": float(np.mean(plens)) if plens else 0.0,
        "dup_announcement_count": sum(1 for r in records if r.get("aadup")),
        "path_change_count": sum(1 for r in records if r.get("aadiff")),
        "aw_flip_count": sum(1 for r in records if r.get("awflip")),
        "wa_flip_count": sum(1 for r in records if r.get("waflip")),
        "new_prefix_origin_count": sum(1 for r in records if r.get("new_prefix_origin")),
        "origin_change_count": sum(1 for s in per_prefix_origins.values() if len(s) > 1),
        "multipath_prefix_count": sum(1 for s in per_prefix_paths.values() if len(s) > 1),
        "as_edge_count": sum(int(r.get("as_edge_count", 0)) for r in records),
        "new_as_edge_count": sum(int(r.get("new_as_edge_count", 0)) for r in records),
        "avg_inter_update_s": span_s / (n - 1) if n > 1 else 0.0,
        "updates_per_second": n / window_seconds,
    }


class StreamingDetector:
    """
    Online BGP anomaly detector built on River Half-Space Trees.

    Parameters
    ----------
    window_seconds : Aggregation window for the feature vector.
    threshold      : Score above which a window is reported. HST scores are
                     already in [0, 1], so unlike Isolation Forest's
                     decision_function this threshold IS comparable across
                     datasets.
    warmup_windows : Windows to learn from before any alert is emitted. HST
                     has seen nothing initially and would otherwise call the
                     first few windows anomalous purely out of ignorance.
    """

    def __init__(
        self,
        window_seconds: int = 60,
        n_trees: int = HST_N_TREES,
        height: int = HST_HEIGHT,
        hst_window: int = HST_WINDOW_SIZE,
        threshold: float = HST_THRESHOLD,
        warmup_windows: int = 10,
        seed: int = RANDOM_SEED,
    ):
        from river import anomaly, preprocessing, compose

        self.window_seconds = window_seconds
        self.threshold = threshold
        self.warmup_windows = warmup_windows
        self.state = StreamingWindowState(window_seconds=window_seconds)

        # MinMax scaling is required: Half-Space Trees partitions a bounded
        # unit hypercube, so unscaled counts in the tens of thousands would
        # collapse every split to one side.
        self.model = compose.Pipeline(
            preprocessing.MinMaxScaler(),
            anomaly.HalfSpaceTrees(
                n_trees=n_trees, height=height,
                window_size=hst_window, seed=seed,
            ),
        )

        self.hst_window = hst_window
        self.windows_seen = 0
        self.alerts: list[dict] = []
        self._recent_scores: deque = deque(maxlen=1000)

    # ------------------------------------------------------------------

    def process(self, record: dict) -> dict | None:
        """
        Feed one BGP record. Returns an alert dict when a completed window
        scores above the threshold, otherwise None.
        """
        completed = self.state.add(record)
        if completed is None:
            return None
        return self._score_window(completed)

    def flush(self) -> dict | None:
        """Score whatever is currently buffered. Call at end of stream."""
        if not self.state._buffer:
            return None
        buffered = self.state._buffer
        self.state._buffer = []
        return self._score_window(buffered)

    def _score_window(self, records: list[dict]) -> dict | None:
        features = aggregate_window(records, self.window_seconds)
        if not features:
            return None

        x = {k: float(v) for k, v in features.items() if k != "window_start"}

        # Score before learning: prequential evaluation, so a window never
        # contributes to the baseline it is judged against.
        score = float(self.model.score_one(x))
        self.model.learn_one(x)
        self.windows_seen += 1
        self._recent_scores.append(score)

        if self.windows_seen <= self.warmup_windows:
            return None
        if score < self.threshold:
            return None

        alert = {
            "window_start": features["window_start"],
            "score": round(score, 4),
            "severity": self._severity(score),
            "indicator": self._indicator(features),
            "features": features,
            "top_drivers": self._top_drivers(features),
        }
        self.alerts.append(alert)
        return alert

    def _severity(self, score: float) -> str:
        if score >= 0.98:
            return "high"
        if score >= 0.95:
            return "medium"
        return "low"

    @staticmethod
    def _indicator(f: dict) -> str:
        """
        Heuristic mapping from feature pattern to suspected anomaly class.

        Stated as an INDICATOR, never as a confirmed attack — the project's
        stated principle is that a statistical anomaly is not evidence of
        malice, and nothing here establishes intent.
        """
        tags = []
        if f.get("origin_change_count", 0) > 0 or f.get("new_prefix_origin_count", 0) > 5:
            tags.append("possible prefix hijack (MOAS / new origin)")
        if f.get("new_as_edge_count", 0) > 50:
            tags.append("possible route leak (unseen AS adjacencies)")
        if f.get("withdrawal_ratio", 0) > 0.5:
            tags.append("withdrawal burst (possible outage)")
        if f.get("aw_flip_count", 0) > 100:
            tags.append("route flapping")
        if f.get("very_specific_count", 0) > 100:
            tags.append("deaggregation / more-specific burst")
        if f.get("as_loop_count", 0) > 0:
            tags.append("AS_PATH loop")
        return "; ".join(tags) if tags else "unclassified deviation"

    def _top_drivers(self, features: dict, k: int = 3) -> list[tuple[str, float]]:
        """
        Report which features are furthest from their running mean.

        SHAP is not usable here — the offline explainer needs a fitted tree
        ensemble and a background dataset, neither of which exists mid-
        stream. A running z-score is the honest streaming substitute.
        """
        if not hasattr(self, "_running"):
            self._running: dict[str, list] = {}
        drivers = []
        for k_, v in features.items():
            if k_ == "window_start":
                continue
            hist = self._running.setdefault(k_, [])
            if len(hist) >= 20:
                mu, sd = float(np.mean(hist)), float(np.std(hist)) or 1.0
                drivers.append((k_, (float(v) - mu) / sd))
            hist.append(float(v))
            if len(hist) > 500:
                hist.pop(0)
        drivers.sort(key=lambda t: -abs(t[1]))
        return [(name, round(z, 2)) for name, z in drivers[:k]]

    def summary(self) -> dict:
        return {
            "windows_processed": self.windows_seen,
            "alerts": len(self.alerts),
            "alert_rate_pct": round(100 * len(self.alerts) / max(self.windows_seen, 1), 2),
            "score_mean": round(float(np.mean(self._recent_scores)), 4) if self._recent_scores else 0.0,
            "score_max": round(float(max(self._recent_scores)), 4) if self._recent_scores else 0.0,
            **self.state.memory_summary(),
        }


class RISLiveClient:
    """
    Minimal RIPE RIS Live WebSocket client.

    Converts each live message into the project's record schema, so the
    streaming detector consumes live and historical data identically.

    Requires ``websocket-client``:  pip install websocket-client
    """

    def __init__(self, collector: str = DEFAULT_COLLECTOR, host: str | None = None):
        self.collector = collector
        self.host = host

    def stream(self, duration_s: float | None = None):
        """Yield BGP records from the live feed until duration elapses."""
        try:
            import websocket
        except ImportError:
            raise ImportError(
                "websocket-client is required for the live feed. "
                "Run: pip install websocket-client"
            )

        import time

        ws = websocket.create_connection(RIS_LIVE_WS, timeout=30)
        params = {"moreSpecific": True, "socketOptions": {"includeRaw": False}}
        if self.host:
            params["host"] = self.host
        ws.send(json.dumps({"type": "ris_subscribe", "data": params}))
        logger.info("Subscribed to RIS Live (host=%s)", self.host or "all")

        started = time.time()
        try:
            while duration_s is None or (time.time() - started) < duration_s:
                raw = ws.recv()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if msg.get("type") != "ris_message":
                    continue
                yield from self._to_records(msg.get("data", {}))
        finally:
            ws.close()

    def _to_records(self, data: dict):
        """Expand one RIS Live message into per-prefix records."""
        ts = pd.Timestamp(float(data.get("timestamp", 0)), unit="s", tz="UTC")
        peer_ip = data.get("peer", "")
        peer_as = str(data.get("peer_asn", ""))
        collector = data.get("host", self.collector)
        path = data.get("path", []) or []
        # RIS Live represents AS_SETs as nested lists; flatten to the first
        # member, matching how the offline parser handles them.
        flat = [str(p[0]) if isinstance(p, list) and p else str(p) for p in path]
        as_path = " ".join(flat)
        origin = flat[-1] if flat else ""

        for prefix in data.get("announcements", []) or []:
            for p in prefix.get("prefixes", []):
                yield self._record(ts, p, origin, as_path, "A", collector, peer_as, peer_ip)
        for p in data.get("withdrawals", []) or []:
            yield self._record(ts, p, "", "", "W", collector, peer_as, peer_ip)

    @staticmethod
    def _record(ts, prefix, origin, as_path, utype, collector, peer_as, peer_ip) -> dict:
        try:
            plen = int(str(prefix).split("/")[1])
        except (IndexError, ValueError):
            plen = 0
        return {
            "timestamp": ts,
            "prefix": prefix,
            "prefix_length": plen,
            "origin_as": origin,
            "as_path": as_path,
            "as_path_length": len(as_path.split()) if as_path else 0,
            "update_type": utype,
            "collector": collector,
            "peer_as": peer_as,
            "peer_ip": peer_ip,
            "is_ipv6": ":" in str(prefix),
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.realtime.streaming_detector",
        description="Streaming BGP anomaly detection (Half-Space Trees).",
    )
    ap.add_argument("--replay", default=None,
                    help="Replay a cleaned Parquet file through the streaming detector.")
    ap.add_argument("--live", action="store_true", help="Connect to RIPE RIS Live.")
    ap.add_argument("--duration", type=float, default=120, help="Seconds to stay connected (--live).")
    ap.add_argument("--host", default=None, help="RIS Live collector filter, e.g. rrc00.")
    ap.add_argument("--window", type=int, default=60, help="Window size in seconds.")
    ap.add_argument("--threshold", type=float, default=HST_THRESHOLD)
    ap.add_argument("--limit", type=int, default=None, help="Max records to replay.")
    args = ap.parse_args()

    if not args.replay and not args.live:
        ap.error("Pass --replay <parquet> or --live.")

    detector = StreamingDetector(window_seconds=args.window, threshold=args.threshold)

    print("\n" + "=" * 70)
    print("  Streaming BGP Anomaly Detector — Half-Space Trees")
    print("=" * 70)
    print(f"  Window    : {args.window}s")
    print(f"  Threshold : {args.threshold}")
    print(f"  Mode      : {'live RIS' if args.live else 'replay'}")
    print()

    n = 0
    if args.replay:
        df = pd.read_parquet(args.replay)
        if args.limit:
            df = df.head(args.limit)
        df = df.sort_values("timestamp")
        print(f"  Replaying {len(df):,} records from {Path(args.replay).name}\n")
        for record in df.to_dict("records"):
            n += 1
            alert = detector.process(record)
            if alert:
                _print_alert(alert)
        final = detector.flush()
        if final:
            _print_alert(final)
    else:
        client = RISLiveClient(host=args.host)
        print(f"  Streaming for {args.duration:.0f}s. Ctrl+C to stop early.\n")
        try:
            for record in client.stream(duration_s=args.duration):
                n += 1
                alert = detector.process(record)
                if alert:
                    _print_alert(alert)
        except KeyboardInterrupt:
            print("\n  Interrupted.")
        final = detector.flush()
        if final:
            _print_alert(final)

    print()
    print("  --- Summary " + "-" * 44)
    print(f"  Records processed : {n:,}")
    summary = detector.summary()
    for k, v in summary.items():
        print(f"  {k:<22}: {v}")

    # Half-Space Trees scores 0 until its reference window is populated.
    # Silence at this point means "not enough data yet", not "nothing wrong",
    # and the two must not be confused.
    if summary["windows_processed"] < detector.hst_window:
        print()
        print(f"  [!] Only {summary['windows_processed']} windows were scored, but Half-Space")
        print(f"      Trees needs ~{detector.hst_window} to populate its reference window. Scores")
        print( "      near zero here mean 'still learning', NOT 'no anomalies'.")
        need_s = detector.hst_window * detector.window_seconds
        print(f"      At a {detector.window_seconds}s window that is ~{need_s / 3600:.1f} hours of data.")
        print( "      Fix: python -m src.ingestion.bgp_loader --hours 24")
    print("=" * 70)


def _print_alert(alert: dict) -> None:
    print(f"  [ALERT] {alert['window_start']}  score={alert['score']}  "
          f"severity={alert['severity']}")
    print(f"          indicator : {alert['indicator']}")
    drivers = ", ".join(f"{n}({z:+.1f} SD)" for n, z in alert["top_drivers"])
    if drivers:
        print(f"          drivers   : {drivers}")


if __name__ == "__main__":
    main()
