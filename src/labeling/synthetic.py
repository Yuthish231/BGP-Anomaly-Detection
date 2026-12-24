"""
src/labeling/synthetic.py
==========================
Synthetic BGP Anomaly Injection

Purpose
-------
Produce exact ground truth by injecting controlled, realistic anomalies
into genuine background BGP traffic.

Why this is needed
------------------
The project plan says that when labels are limited one should "not fabricate
accuracy" and instead inspect score distributions and temporal clustering.
That is sound advice against inventing labels, but taken alone it leaves the
dissertation with no quantitative evaluation at all — no precision, no
recall, no way to say whether Isolation Forest beats a simple threshold.
"The score distribution looks bimodal" is not a result.

Injection resolves this without fabricating anything, because the labels are
not guessed — they are constructed. Every injected record is known, so
precision and recall are exact by definition. The trade-off is honest and
must be stated plainly:

  WHAT INJECTION MEASURES:  sensitivity to a KNOWN anomaly shape, as a
                            function of its magnitude. It answers "how big
                            does a hijack have to be before this detector
                            notices?" — a genuinely useful, quantitative,
                            reproducible result.

  WHAT IT DOES NOT MEASURE: performance on real attacks. Injected events
                            are as realistic as the generator, and a
                            detector tuned on them can overfit the
                            generator's idiosyncrasies.

So injection is one leg of a tripod, alongside the incident catalogue
(realistic, sparse) and RPKI (dense, noisy). Report all three; do not claim
a single headline accuracy number from injection alone.

Design
------
Anomalies are injected into CLEANED RECORDS, before feature extraction, not
into the feature matrix. This matters: injecting into features would
require guessing what a hijack does to each of 37 columns, which bakes the
answer into the question. Injecting records instead lets the real feature
pipeline decide what the event looks like — including second-order effects
on entropy, novelty and inter-arrival timing that would never be guessed
correctly by hand.

Anomaly types
-------------
  hijack         A foreign AS originates a victim's prefix. Optionally as a
                 more-specific sub-prefix, which is the variant that
                 actually attracts traffic because BGP always prefers the
                 longer match. This is the YouTube/Pakistan Telecom shape.

  subprefix_hijack
                 Explicit more-specific hijack: victim announces /22, the
                 attacker announces the /24 inside it.

  route_leak     An AS re-announces routes it learned from one peer to
                 another, inserting itself into the path. The ORIGIN AS IS
                 UNCHANGED, so origin-based features stay silent by design
                 — this is the Google/MainOne shape, and the case that
                 proves whether path-novelty features earn their place.

  flap           A prefix is rapidly announced and withdrawn. Tests the
                 update-taxonomy and inter-arrival features.

  burst          A large volume of announcements in a short interval,
                 the worm/instability shape.

  outage         Mass withdrawal of an AS's prefixes with no replacement.
                 The Facebook-2021 shape, and undetectable at all by the
                 original pipeline, which dropped every withdrawal.

Usage
-----
    from src.labeling.synthetic import AnomalyInjector

    inj = AnomalyInjector(random_seed=42)
    dirty, truth = inj.inject(clean_df, [
        {"type": "hijack", "n_peers": 20, "duration_s": 120},
        {"type": "route_leak", "n_prefixes": 300},
        {"type": "flap", "n_flaps": 60},
    ])

From the command line:
    python -m src.labeling.synthetic --input data/processed/x_clean.parquet
"""

import sys
import logging
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import DATA_PROCESSED_DIR, RANDOM_SEED, LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

ANOMALY_TYPES = (
    "hijack",
    "subprefix_hijack",
    "route_leak",
    "flap",
    "burst",
    "outage",
)

# AS numbers reserved for documentation and private use (RFC 5398, RFC 6996).
# Injected attackers use these so a synthetic event can never be confused
# with a real AS if the data is shared or accidentally analysed as genuine.
SYNTHETIC_ASNS = list(range(64496, 64512))     # RFC 5398 documentation range
SYNTHETIC_LEAKER_ASNS = list(range(65001, 65021))  # RFC 6996 private range


class AnomalyInjector:
    """
    Inject labelled synthetic anomalies into real cleaned BGP records.

    Parameters
    ----------
    random_seed : Fixed for reproducibility. The same seed and the same
                  input produce byte-identical output, which the project's
                  reproducibility requirements demand.
    """

    def __init__(self, random_seed: int = RANDOM_SEED):
        self.random_seed = random_seed
        self.rng = np.random.default_rng(random_seed)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def inject(
        self,
        df: pd.DataFrame,
        events: list[dict],
    ) -> tuple[pd.DataFrame, pd.DataFrame]:
        """
        Inject a list of event specifications into a record DataFrame.

        Parameters
        ----------
        df     : Cleaned BGP records.
        events : List of dicts, each with a "type" key from ANOMALY_TYPES
                 plus type-specific options. A "at" key (timestamp) pins the
                 event; otherwise a random time inside the data span is used.

        Returns
        -------
        (records, truth)
          records : df plus injected rows, sorted by timestamp, with an
                    ``is_synthetic`` column marking injected records.
          truth   : one row per event, giving its type, time span, and the
                    prefixes and ASes involved. This is the ground truth
                    against which detections are scored.
        """
        if df.empty:
            raise ValueError("Cannot inject into an empty DataFrame.")

        base = df.copy()
        base["is_synthetic"] = False

        injected_frames: list[pd.DataFrame] = []
        truth_rows: list[dict] = []

        for i, spec in enumerate(events):
            etype = spec.get("type")
            if etype not in ANOMALY_TYPES:
                raise ValueError(f"Unknown anomaly type {etype!r}; use one of {ANOMALY_TYPES}")
            handler = getattr(self, f"_inject_{etype}")
            rows, truth = handler(base, spec)
            if rows.empty:
                logger.warning("Event %d (%s) produced no records — skipped.", i, etype)
                continue
            rows["is_synthetic"] = True
            injected_frames.append(rows)
            truth_rows.append({"event_id": i, **truth})
            logger.info(
                "Injected %s: %d records over %s .. %s",
                etype, len(rows), truth["start"], truth["end"],
            )

        combined = pd.concat([base, *injected_frames], ignore_index=True)
        # Stable sort: real records keep their MRT order within a second,
        # which the feature extractor uses to order same-second updates.
        combined = combined.sort_values("timestamp", kind="stable").reset_index(drop=True)
        # Keep the source resolution. Concatenation widens it to nanoseconds,
        # which DuckDB 2 reads as a type without timestamp arithmetic.
        combined["timestamp"] = combined["timestamp"].astype(df["timestamp"].dtype)
        truth_df = pd.DataFrame(truth_rows)

        logger.info(
            "Injection complete: %d base + %d synthetic = %d records; %d events.",
            len(base), len(combined) - len(base), len(combined), len(truth_df),
        )
        return combined, truth_df

    # ------------------------------------------------------------------
    # Event generators
    # ------------------------------------------------------------------

    def _inject_hijack(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """
        A foreign AS originates a prefix it does not hold.

        The attacker's path is deliberately SHORT. A hijacker is typically
        one or two hops from the peers that accept the route, which is the
        whole reason the hijack wins BGP best-path selection against the
        legitimate, more distant origin. Generating a long attacker path
        would produce an event that no router would prefer and that the
        detector should arguably ignore.
        """
        victim = self._pick_prefix(df, spec.get("prefix"))
        attacker = int(spec.get("attacker_asn", self.rng.choice(SYNTHETIC_ASNS)))
        n_peers = int(spec.get("n_peers", 20))
        duration_s = float(spec.get("duration_s", 300))
        rate = float(spec.get("announcements_per_peer", 3))

        start = self._pick_time(df, spec.get("at"), duration_s)
        peers = self._pick_peers(df, n_peers)

        rows = []
        for _, peer in peers.iterrows():
            for _ in range(int(rate)):
                offset = self.rng.uniform(0, duration_s)
                upstream = int(self.rng.choice(SYNTHETIC_LEAKER_ASNS))
                path = f"{peer['peer_as']} {upstream} {attacker}"
                rows.append(self._record(
                    timestamp=start + pd.Timedelta(seconds=offset),
                    prefix=victim["prefix"],
                    prefix_length=victim["prefix_length"],
                    origin_as=str(attacker),
                    as_path=path,
                    update_type="A",
                    peer=peer,
                    is_ipv6=victim["is_ipv6"],
                ))

        truth = {
            "type": "hijack",
            "start": start,
            "end": start + pd.Timedelta(seconds=duration_s),
            "prefixes": [victim["prefix"]],
            "attacker_asn": attacker,
            "victim_origin_as": victim["origin_as"],
            "n_peers": len(peers),
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    def _inject_subprefix_hijack(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """
        More-specific hijack: announce a /24 carved out of the victim's block.

        This is the variant that actually diverts traffic, because longest
        prefix match beats every other consideration in BGP. IPv4 only —
        the equivalent IPv6 deaggregation behaves differently in practice
        and modelling it convincingly is out of scope.
        """
        import ipaddress

        candidates = df[(~df["is_ipv6"]) & (df["prefix_length"] <= 22) & (df["update_type"] == "A")]
        if candidates.empty:
            logger.warning("No IPv4 prefix shorter than /23 available to sub-hijack.")
            return pd.DataFrame(), {}

        victim = candidates.iloc[int(self.rng.integers(len(candidates)))]
        net = ipaddress.ip_network(victim["prefix"], strict=False)
        subnets = list(net.subnets(new_prefix=24))
        if not subnets:
            return pd.DataFrame(), {}
        sub = str(subnets[int(self.rng.integers(len(subnets)))])

        attacker = int(spec.get("attacker_asn", self.rng.choice(SYNTHETIC_ASNS)))
        n_peers = int(spec.get("n_peers", 25))
        duration_s = float(spec.get("duration_s", 300))
        start = self._pick_time(df, spec.get("at"), duration_s)
        peers = self._pick_peers(df, n_peers)

        rows = []
        for _, peer in peers.iterrows():
            for _ in range(int(spec.get("announcements_per_peer", 2))):
                offset = self.rng.uniform(0, duration_s)
                rows.append(self._record(
                    timestamp=start + pd.Timedelta(seconds=offset),
                    prefix=sub,
                    prefix_length=24,
                    origin_as=str(attacker),
                    as_path=f"{peer['peer_as']} {attacker}",
                    update_type="A",
                    peer=peer,
                    is_ipv6=False,
                ))

        truth = {
            "type": "subprefix_hijack",
            "start": start,
            "end": start + pd.Timedelta(seconds=duration_s),
            "prefixes": [sub],
            "covering_prefix": victim["prefix"],
            "attacker_asn": attacker,
            "victim_origin_as": victim["origin_as"],
            "n_peers": len(peers),
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    def _inject_route_leak(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """
        An AS re-announces routes it should not have propagated.

        Implementation detail that matters: the leaker AS is INSERTED into
        the middle of an existing path, leaving the origin AS untouched.
        That is what makes a leak a leak. Consequently:

          - origin_change_count and MOAS features WILL NOT FIRE
          - new_as_edge_count SHOULD fire, because the leaker creates AS
            adjacencies that never existed
          - avg_as_path_length rises by one hop

        This event is therefore the discriminating test for whether the
        path-novelty features are worth their cost. If a detector catches
        the injected hijacks but misses the injected leaks, that is a
        finding about the feature set, not a bug.

        A reserved leaker ASN has no known business relationships, so the
        valley-free check cannot judge it. Passing ``provider_asn`` and
        ``via_asn`` (two real providers of a real ``leaker_asn``) builds a
        policy-violating path instead: routes heard from the first provider
        are passed to the second. Use it only on throwaway data, because the
        injected ASNs are then real networks.
        """
        leaker = int(spec.get("leaker_asn", self.rng.choice(SYNTHETIC_LEAKER_ASNS)))
        n_prefixes = int(spec.get("n_prefixes", 500))
        duration_s = float(spec.get("duration_s", 300))
        start = self._pick_time(df, spec.get("at"), duration_s)

        announces = df[(df["update_type"] == "A") & (df["as_path"].str.len() > 0)]
        provider, via = spec.get("provider_asn"), spec.get("via_asn")
        if provider is not None:
            padded = " " + announces["as_path"].astype(str) + " "
            announces = announces[padded.str.contains(f" {provider} ", regex=False)
                                  & ~padded.str.contains(f" {leaker} ", regex=False)
                                  & ~padded.str.contains(f" {via} ", regex=False)
                                  ].drop_duplicates("prefix")
        if announces.empty:
            return pd.DataFrame(), {}
        sample = announces.sample(
            n=min(n_prefixes, len(announces)),
            random_state=self.random_seed,
        )
        peers = self._pick_peers(df, int(spec.get("n_peers", 10)))

        rows = []
        for _, rec in sample.iterrows():
            parts = str(rec["as_path"]).split()
            if len(parts) < 2:
                continue
            peer = peers.iloc[int(self.rng.integers(len(peers)))]
            # Insert the leaker directly after the receiving peer, so the
            # path reads: peer -> leaker -> (original upstream chain) -> origin
            if provider is not None:
                tail = parts[parts.index(str(provider)):]
                leaked_path = " ".join([str(peer["peer_as"]), str(via), str(leaker), *tail])
            else:
                leaked_path = " ".join([str(peer["peer_as"]), str(leaker), *parts[1:]])
            rows.append(self._record(
                timestamp=start + pd.Timedelta(seconds=self.rng.uniform(0, duration_s)),
                prefix=rec["prefix"],
                prefix_length=rec["prefix_length"],
                origin_as=rec["origin_as"],          # UNCHANGED — this is the point
                as_path=leaked_path,
                update_type="A",
                peer=peer,
                is_ipv6=rec["is_ipv6"],
            ))

        truth = {
            "type": "route_leak",
            "start": start,
            "end": start + pd.Timedelta(seconds=duration_s),
            "prefixes": sorted(sample["prefix"].unique().tolist()),
            "n_prefixes": int(sample["prefix"].nunique()),
            "leaker_asn": leaker,
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    def _inject_flap(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """Rapid announce/withdraw alternation on a single prefix."""
        victim = self._pick_prefix(df, spec.get("prefix"))
        n_flaps = int(spec.get("n_flaps", 50))
        interval_s = float(spec.get("interval_s", 2.0))
        start = self._pick_time(df, spec.get("at"), n_flaps * interval_s)
        peers = self._pick_peers(df, int(spec.get("n_peers", 5)))

        rows = []
        for i in range(n_flaps):
            for _, peer in peers.iterrows():
                t = start + pd.Timedelta(seconds=i * interval_s)
                is_ann = (i % 2 == 0)
                rows.append(self._record(
                    timestamp=t,
                    prefix=victim["prefix"],
                    prefix_length=victim["prefix_length"],
                    origin_as=victim["origin_as"] if is_ann else "",
                    as_path=victim["as_path"] if is_ann else "",
                    update_type="A" if is_ann else "W",
                    peer=peer,
                    is_ipv6=victim["is_ipv6"],
                ))

        truth = {
            "type": "flap",
            "start": start,
            "end": start + pd.Timedelta(seconds=n_flaps * interval_s),
            "prefixes": [victim["prefix"]],
            "n_flaps": n_flaps,
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    def _inject_burst(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """A short, intense surge of announcements across many prefixes."""
        n_records = int(spec.get("n_records", 20000))
        duration_s = float(spec.get("duration_s", 60))
        start = self._pick_time(df, spec.get("at"), duration_s)

        announces = df[df["update_type"] == "A"]
        if announces.empty:
            return pd.DataFrame(), {}
        sample = announces.sample(n=n_records, replace=True, random_state=self.random_seed)

        rows = []
        for _, rec in sample.iterrows():
            rows.append(self._record(
                timestamp=start + pd.Timedelta(seconds=self.rng.uniform(0, duration_s)),
                prefix=rec["prefix"],
                prefix_length=rec["prefix_length"],
                origin_as=rec["origin_as"],
                as_path=rec["as_path"],
                update_type="A",
                peer=rec,
                is_ipv6=rec["is_ipv6"],
            ))

        truth = {
            "type": "burst",
            "start": start,
            "end": start + pd.Timedelta(seconds=duration_s),
            "prefixes": [],
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    def _inject_outage(self, df: pd.DataFrame, spec: dict) -> tuple[pd.DataFrame, dict]:
        """
        Mass withdrawal of one AS's prefixes — the Facebook-2021 shape.

        Every collector peer loses up to ``max_prefixes`` prefixes of a chosen
        AS. Before it withdraws, a peer announces ``path_hunting`` ever longer
        backup paths, as routers do. Earlier versions withdrew without path
        hunting and only from peers seen announcing the prefix in the same
        file, which made injected outages look unlike the real ones.
        """
        announces = df[(df["update_type"] == "A") & (df["origin_as"] != "")]
        if announces.empty:
            return pd.DataFrame(), {}

        counts = announces["origin_as"].value_counts()
        eligible = counts[(counts >= int(spec.get("min_prefixes", 20)))]
        if eligible.empty:
            eligible = counts
        victim_as = str(spec.get("victim_asn") or eligible.index[
            int(self.rng.integers(min(len(eligible), 50)))
        ])

        victim_rows = announces[announces["origin_as"] == victim_as]
        duration_s = float(spec.get("duration_s", 120))
        start = self._pick_time(df, spec.get("at"), duration_s)

        hunting = int(spec.get("path_hunting", 3))
        lost = victim_rows.drop_duplicates("prefix").head(int(spec.get("max_prefixes", 40)))
        peers = {v6: df[df["is_ipv6"] == v6].drop_duplicates("peer_ip")[["peer_as", "peer_ip", "collector"]]
                 for v6 in lost["is_ipv6"].unique()}
        transit = announces["as_path"].astype(str).str.split().str[1].dropna().unique()
        rows = []
        for _, rec in lost.iterrows():
            for _, peer in peers[rec["is_ipv6"]].iterrows():
                times = np.sort(self.rng.uniform(0, duration_s, hunting + 1))
                detour = [str(a) for a in self.rng.choice(transit, hunting)] if len(transit) else []
                for k, offset in enumerate(times):
                    last = k == hunting
                    path = "" if last else " ".join([str(peer["peer_as"]), *detour[:k + 1], victim_as])
                    rows.append(self._record(
                        timestamp=start + pd.Timedelta(seconds=float(offset)),
                        prefix=rec["prefix"],
                        prefix_length=rec["prefix_length"],
                        origin_as="" if last else victim_as,
                        as_path=path,
                        update_type="W" if last else "A",
                        peer=peer,
                        is_ipv6=rec["is_ipv6"],
                    ))

        truth = {
            "type": "outage",
            "start": start,
            "end": start + pd.Timedelta(seconds=duration_s),
            "prefixes": sorted(lost["prefix"].tolist()),
            "n_prefixes": len(lost),
            "victim_asn": victim_as,
            "n_records": len(rows),
        }
        return pd.DataFrame(rows), truth

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _pick_prefix(self, df: pd.DataFrame, prefix: str | None) -> pd.Series:
        """Choose a victim prefix, preferring one that is actively announced."""
        announces = df[df["update_type"] == "A"]
        if prefix:
            match = announces[announces["prefix"] == prefix]
            if match.empty:
                raise ValueError(f"Prefix {prefix} not present in the data.")
            return match.iloc[0]
        if announces.empty:
            raise ValueError("No announcements available to pick a victim prefix from.")
        return announces.iloc[int(self.rng.integers(len(announces)))]

    def _pick_peers(self, df: pd.DataFrame, n: int) -> pd.DataFrame:
        """
        Choose distinct collector peers to carry the injected updates.

        Using real peers keeps peer-diversity features meaningful: a hijack
        that only one peer reports looks very different from one that
        propagated to twenty, and that distinction is a real detection
        signal we do not want to destroy by inventing peers.
        """
        peers = df.drop_duplicates(subset=["peer_ip"])[["peer_as", "peer_ip", "collector"]]
        if peers.empty:
            raise ValueError("No peers available in the data.")
        n = min(n, len(peers))
        return peers.sample(n=n, random_state=self.random_seed)

    def _pick_time(self, df: pd.DataFrame, at, duration_s: float) -> pd.Timestamp:
        """
        Choose a start time inside the data span, leaving room for duration.

        Events are kept away from the extreme edges so that each one has
        normal traffic on both sides. An anomaly in the very first window
        has no baseline before it, which makes it unfairly hard to detect
        and unfairly easy to dismiss as a warm-up artefact.
        """
        if at is not None:
            return pd.Timestamp(at, tz="UTC")
        t_min = pd.Timestamp(df["timestamp"].min())
        t_max = pd.Timestamp(df["timestamp"].max())
        span = (t_max - t_min).total_seconds()
        usable = max(span - duration_s, 0)
        margin = min(0.1 * span, 60)
        offset = margin + self.rng.uniform(0, max(usable - 2 * margin, 0))
        return t_min + pd.Timedelta(seconds=offset)

    @staticmethod
    def _record(
        timestamp, prefix, prefix_length, origin_as, as_path,
        update_type, peer, is_ipv6,
    ) -> dict:
        """Build one record row matching the parser's core schema."""
        return {
            "timestamp": pd.Timestamp(timestamp),
            "prefix": prefix,
            "prefix_length": int(prefix_length),
            "origin_as": str(origin_as),
            "as_path": str(as_path),
            "as_path_length": len(str(as_path).split()) if as_path else 0,
            "update_type": update_type,
            "collector": peer.get("collector", "synthetic") if hasattr(peer, "get") else "synthetic",
            "peer_as": str(peer["peer_as"]),
            "peer_ip": str(peer["peer_ip"]),
            "is_ipv6": bool(is_ipv6),
        }


# ---------------------------------------------------------------------------
# Window labelling
# ---------------------------------------------------------------------------

def label_windows(
    features_df: pd.DataFrame,
    truth_df: pd.DataFrame,
    window_col: str = "window_start",
    window_end_col: str = "window_end",
) -> pd.Series:
    """
    Mark feature windows that overlap an injected event.

    A window is positive if its [start, end) interval intersects any event
    interval. Partial overlap counts: an event that straddles a boundary
    genuinely affects both windows, and requiring full containment would
    label a real, detectable disturbance as negative.
    """
    labels = pd.Series(0, index=features_df.index, dtype=int)
    if truth_df.empty:
        return labels

    w_start = pd.to_datetime(features_df[window_col], utc=True)
    w_end = (
        pd.to_datetime(features_df[window_end_col], utc=True)
        if window_end_col in features_df.columns
        else w_start
    )
    for _, ev in truth_df.iterrows():
        ev_start = pd.Timestamp(ev["start"], tz="UTC") if pd.Timestamp(ev["start"]).tzinfo is None else pd.Timestamp(ev["start"])
        ev_end = pd.Timestamp(ev["end"], tz="UTC") if pd.Timestamp(ev["end"]).tzinfo is None else pd.Timestamp(ev["end"])
        labels |= ((w_start < ev_end) & (w_end > ev_start)).astype(int)
    return labels


def label_prefix_windows(
    features_df: pd.DataFrame,
    truth_df: pd.DataFrame,
) -> pd.Series:
    """
    Mark prefix-level windows that overlap an injected event AND involve one
    of that event's prefixes.

    Requiring the prefix to match is what makes prefix-level evaluation
    meaningful. Without it, every prefix active during a hijack would be
    labelled positive and a detector could score perfectly by flagging
    everything in the time range.
    """
    labels = pd.Series(0, index=features_df.index, dtype=int)
    if truth_df.empty or "prefix" not in features_df.columns:
        return labels

    w_start = pd.to_datetime(features_df["window_start"], utc=True)
    w_end = pd.to_datetime(features_df["window_end"], utc=True)

    for _, ev in truth_df.iterrows():
        prefixes = ev["prefixes"] if "prefixes" in ev.index else None
        # Parquet round-trips the list column as a numpy array, so a plain
        # truthiness test raises. Check length explicitly.
        if prefixes is None or len(prefixes) == 0:
            continue
        prefixes = list(prefixes)
        ev_start = pd.Timestamp(ev["start"])
        ev_end = pd.Timestamp(ev["end"])
        if ev_start.tzinfo is None:
            ev_start = ev_start.tz_localize("UTC")
        if ev_end.tzinfo is None:
            ev_end = ev_end.tz_localize("UTC")
        hit = (
            (w_start < ev_end)
            & (w_end > ev_start)
            & features_df["prefix"].isin(prefixes)
        )
        labels |= hit.astype(int)
    return labels


def default_event_suite() -> list[dict]:
    """
    A balanced default set covering every anomaly type.

    Deliberately spans a range of magnitudes. A suite of only large events
    would report a flattering detection rate that says nothing about the
    subtle cases that matter operationally.
    """
    return [
        {"type": "hijack", "n_peers": 30, "duration_s": 180},              # loud
        {"type": "hijack", "n_peers": 3, "duration_s": 120},               # quiet
        {"type": "subprefix_hijack", "n_peers": 20, "duration_s": 180},
        {"type": "route_leak", "n_prefixes": 800, "duration_s": 240},      # loud
        {"type": "route_leak", "n_prefixes": 50, "duration_s": 120},       # quiet
        {"type": "flap", "n_flaps": 80, "interval_s": 1.5},
        {"type": "burst", "n_records": 25000, "duration_s": 60},
        {"type": "outage", "duration_s": 120},
    ]


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.labeling.synthetic",
        description="Inject labelled synthetic anomalies into cleaned BGP records.",
    )
    ap.add_argument("--input", default=None, help="Cleaned Parquet file of BGP records.")
    ap.add_argument("--output", default=None, help="Where to write the injected records.")
    ap.add_argument("--seed", type=int, default=RANDOM_SEED)
    args = ap.parse_args()

    if args.input:
        source = Path(args.input)
    else:
        candidates = sorted(DATA_PROCESSED_DIR.glob("*_clean.parquet"))
        if not candidates:
            print("\n[!] No cleaned Parquet files found. Run the cleaner first.\n")
            sys.exit(1)
        source = candidates[0]

    df = pd.read_parquet(source)

    print("\n" + "=" * 66)
    print("  Synthetic Anomaly Injection")
    print("=" * 66)
    print(f"  Input   : {source.name}")
    print(f"  Records : {len(df):,}")
    print(f"  Seed    : {args.seed}")
    print()

    injector = AnomalyInjector(random_seed=args.seed)
    dirty, truth = injector.inject(df, default_event_suite())

    print(f"  [OK] Injected records : {int(dirty['is_synthetic'].sum()):,}")
    print(f"  [OK] Total records    : {len(dirty):,}")
    print()
    print("  Events:")
    for _, ev in truth.iterrows():
        print(f"    {ev['type']:<18} {ev['start']} .. {ev['end']}  ({ev['n_records']:,} records)")

    out = Path(args.output) if args.output else source.with_name(source.stem + "_injected.parquet")
    dirty.to_parquet(out, index=False, compression="snappy")
    truth_out = out.with_name(out.stem + "_truth.parquet")
    truth.to_parquet(truth_out, index=False)

    print(f"\n  [OK] Records : {out}")
    print(f"  [OK] Truth   : {truth_out}")
    print("\n  Reminder: injection measures sensitivity to a KNOWN anomaly shape.")
    print("  Report it alongside the incident catalogue and RPKI, never alone.")
    print("=" * 66)


if __name__ == "__main__":
    main()
