"""
src/evaluation/injection_eval.py
================================
Injection evaluation: how many known, artificial events does the system catch?

For each slice of the day the whole detection chain runs twice, once on the
real data and once on the same data with events injected. An event counts as
detected only if an alert appears BECAUSE of it: the alert must be present in
the injected run and absent, for the same (window, prefix), in the clean run.
Without that control, background alerts that happen to fall on an event would
be credited to the detector.

Design choices that affect how the numbers may be read
------------------------------------------------------
* Injected attackers use reserved ASNs, which the private-ASN rule catches by
  construction. Every hybrid result is therefore also reported WITHOUT that
  rule, and the version without it is the headline.
* Leaks come in two forms. "route_leak" uses a reserved ASN that CAIDA does
  not know, so the valley-free check cannot fire. "policy_leak" passes routes
  between two real providers of a real network, so it can. The second form is
  an upper bound: it assumes CAIDA has the relationships right.
* Ground truth is taken from the injected records themselves, not from the
  event summary, so every affected (window, prefix) is labelled.
* Background rows count as negatives although some may be genuine anomalies.
  Average precision is therefore a lower bound.
* An event touching many prefixes counts as detected when at least
  MIN_COVERAGE of them raise an attributable alert, so that one lucky prefix
  out of 800 is not a detection.

Usage
-----
    python -m src.evaluation.injection_eval
    python -m src.evaluation.injection_eval --hours 0,5,10,15,20 --files 30
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from src.config import DATA_PROCESSED_DIR, DATA_RESULTS_DIR, RUNS_DIR

logger = logging.getLogger(__name__)

KEY = ["window_start", "prefix"]
MIN_COVERAGE = 0.10
THRESHOLDS = {"low": 0.25, "medium": 0.45, "high": 0.65}
BUDGETS_PER_HOUR = (100, 1000)

HYBRID = "Hybrid (all rules)"
HYBRID_NB = "Hybrid, no private-ASN rule"
RULES_NB = "Rules only, no private-ASN rule"
# The system before the latest change, scored on the same events so that the
# effect can be measured. In runs/injection_eval_20261224T195615Z.json this was
# the version without the sub-prefix rule and leak-size scoring; it is now the
# version with the old outage rule.
PREVIOUS_NB = "Previous version, no private-ASN rule"
IFOREST = "Isolation Forest"
THRESHOLD = "Threshold (p99)"
EWMA = "EWMA z-score"
METHODS = [HYBRID, HYBRID_NB, PREVIOUS_NB, RULES_NB, IFOREST, THRESHOLD, EWMA]
FUSED = (HYBRID, HYBRID_NB, PREVIOUS_NB, RULES_NB)

# Alert types that name the injected event correctly.
CORRECT_TYPE = {
    "hijack": {"hijack", "rpki_invalid"},
    "subprefix_hijack": {"hijack", "rpki_invalid"},
    "route_leak": {"route_leak"},
    "policy_leak": {"route_leak"},
    "flap": {"flapping"},
    "outage": {"outage"},
}


def event_suite() -> list[dict]:
    """Twenty-four events per slice, from barely visible to loud."""
    return (
        [{"type": "hijack", "n_peers": n, "duration_s": 120, "size": f"{n} peers"} for n in (1, 3, 10, 30)]
        + [{"type": "subprefix_hijack", "n_peers": n, "duration_s": 120, "size": f"{n} peers"}
           for n in (3, 10, 25)]
        + [{"type": "route_leak", "n_prefixes": n, "duration_s": 120, "size": f"{n} prefixes"}
           for n in (10, 50, 200, 800)]
        + [{"type": "route_leak", "label": "policy_leak", "n_prefixes": n, "duration_s": 120,
            "size": f"{n} prefixes"} for n in (10, 50, 200, 800)]
        + [{"type": "flap", "n_flaps": n, "interval_s": 1.5, "size": f"{n} flips"} for n in (10, 30, 80)]
        + [{"type": "outage", "duration_s": 120, "size": "one AS"} for _ in range(3)]
        + [{"type": "burst", "n_records": n, "duration_s": 60, "size": f"{n:,} updates"}
           for n in (25_000, 50_000, 100_000)]
    )


# ---------------------------------------------------------------------------
# Pure scoring helpers
# ---------------------------------------------------------------------------

def _minute(s: pd.Series) -> pd.Series:
    return pd.to_datetime(s, utc=True).dt.floor("min").astype("datetime64[ns, UTC]")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% confidence interval for a proportion; sensible for small n."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def top_k_mask(scores: np.ndarray, k: int, seed: int = 0) -> np.ndarray:
    """The k highest scores, with ties broken at random and zero never selected."""
    order = np.lexsort((np.random.default_rng(seed).random(len(scores)), -scores))[:k]
    mask = np.zeros(len(scores), dtype=bool)
    mask[order] = True
    return mask & (scores > 0)


def coverage(pairs: pd.DataFrame, hits: pd.Series) -> float:
    """Share of an event's prefixes with at least one attributable alert."""
    return float(hits.groupby(pairs["prefix"].to_numpy()).any().mean()) if len(pairs) else 0.0


# ---------------------------------------------------------------------------
# Running the detection chain on a list of files
# ---------------------------------------------------------------------------

def run_chain(files: list[Path], work: Path, rels, rpki) -> dict:
    """Features, both Isolation Forests, rule evidence and fusion, as in the pipeline."""
    from src.detection import build_prefix_evidence, correlate, fuse
    from src.detection.fusion import load_ml_candidates
    from src.features.extractor import BGPFeatureExtractor, PREFIX_FEATURES
    from src.models.comparison import EWMABaseline, ThresholdBaseline
    from src.models.isolation_forest import IsolationForestDetector, score_prefix_file

    work.mkdir(parents=True, exist_ok=True)
    source = [str(f) for f in files]
    c_path, p_path, r_path = (work / n for n in ("collector.parquet", "prefix.parquet", "scored.parquet"))
    BGPFeatureExtractor(window_minutes=1).extract_to_parquet(source, c_path, p_path)

    cdf = pd.read_parquet(c_path)
    collector = IsolationForestDetector().fit_predict(cdf)
    collector["window_start"] = _minute(collector["window_start"])

    score_prefix_file(p_path, r_path, work / "iforest.pkl", max_explain=1)
    evidence = build_prefix_evidence(source, 1, rels, rpki)
    ml = load_ml_candidates(r_path)

    ev_nb = evidence.copy()
    ev_nb["bogon_asns"] = [[] for _ in range(len(ev_nb))]
    ev_prev = ev_nb.drop(columns=[c for c in ev_nb.columns if c.startswith("outage_")])
    fused = {
        HYBRID: fuse(evidence, ml, rels, min_score=0.0),
        HYBRID_NB: fuse(ev_nb, ml, rels, min_score=0.0),
        PREVIOUS_NB: fuse(ev_prev, ml, rels, min_score=0.0),
        # Outage and flapping rules read feature columns carried by the ML
        # rows, so the rows stay and only the ML percentile is blanked.
        RULES_NB: fuse(ev_nb, ml.assign(ml_percentile=np.nan), rels, min_score=0.0),
    }
    for a in fused.values():
        a["window_start"] = _minute(a["window_start"])

    feats = pd.read_parquet(r_path, columns=[*KEY, "anomaly_score", *PREFIX_FEATURES])
    feats["window_start"] = _minute(feats["window_start"])
    feats = feats.sort_values(KEY, kind="stable").reset_index(drop=True)
    X = feats[PREFIX_FEATURES].apply(pd.to_numeric, errors="coerce").replace(
        [np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(float)
    scores = feats[KEY].copy()
    # Shift to positive so that 0 always means "no score".
    scores[IFOREST] = 1.0 - feats["anomaly_score"].to_numpy()
    scores[THRESHOLD] = ThresholdBaseline().fit(X).score(X)
    scores[EWMA] = EWMABaseline().score(X)
    del X, feats
    for name, a in fused.items():
        scores = scores.merge(a[[*KEY, "severity_score"]].rename(columns={"severity_score": name}),
                              on=KEY, how="outer")
    scores = scores.fillna({m: 0.0 for m in METHODS})

    incidents = {}
    for name in (HYBRID_NB, PREVIOUS_NB):
        a = fused[name]
        inc, _ = correlate(a[a["severity_score"] >= THRESHOLDS["low"]].reset_index(drop=True))
        for sev, n in (inc["severity"].value_counts().items() if len(inc) else ()):
            incidents[f"{name}|{sev}"] = int(n)
    return {"scores": scores, "collector": collector, "fused": fused, "incidents": incidents}


def pick_leak(rels, sample: pd.DataFrame, rng: np.random.Generator) -> dict:
    """
    A plausible leak: a real network with two providers, one of them busy.

    The provider is drawn from the 20 networks that carry the most prefixes
    in ``sample``, so that even the largest event has enough routes to leak.
    """
    from src.enrichment.as_relationships import DOWN

    ann = sample.loc[sample["update_type"] == "A", ["prefix", "as_path"]].drop_duplicates("prefix")
    # Skip the collector peer (first hop) and the origin (last hop).
    transit = ann["as_path"].astype(str).str.split().str[1:-1].explode().dropna().value_counts()
    providers: dict[int, list[int]] = {}
    for (a, b), rel in rels._rel.items():
        if rel == DOWN:
            providers.setdefault(b, []).append(a)
    for provider in rng.permutation([int(a) for a in transit.index[:20]]):
        leakers = sorted(c for c, ps in providers.items() if provider in ps and len(ps) >= 2)
        if leakers:
            leaker = int(rng.choice(leakers))
            via = int(rng.choice(sorted(p for p in providers[leaker] if p != provider)))
            return {"provider_asn": int(provider), "leaker_asn": leaker, "via_asn": via}
    raise ValueError("No network with two known providers found.")


# ---------------------------------------------------------------------------
# One slice
# ---------------------------------------------------------------------------

def evaluate_slice(files: list[Path], seed: int, work: Path, rels, rpki,
                   suite: list[dict] | None = None) -> dict:
    """Inject, run both chains and score every event."""
    from sklearn.metrics import average_precision_score

    from src.evaluation.injection import inject_into_files

    rng = np.random.default_rng(seed)
    sample = pd.read_parquet(files[len(files) // 2], columns=["prefix", "as_path", "update_type"])
    suite = [{**spec, **pick_leak(rels, sample, rng)} if spec.get("label") == "policy_leak" else spec
             for spec in (suite or event_suite())]
    del sample
    hours = len(files) / 12
    t0 = time.perf_counter()
    inj_files, truth = inject_into_files(files, suite, seed, work / "injected")
    clean = run_chain(files, work / "clean", rels, rpki)
    dirty = run_chain(inj_files, work / "dirty", rels, rpki)

    # inject_into_files assigns events to the sorted target files in order.
    specs = [suite[i] for i in truth["spec"]]
    truth["type"] = [s.get("label", s["type"]) for s in specs]
    pairs = []
    for ev in truth.itertuples():
        path = work / "injected" / f"{Path(ev.file).stem}_inj{seed}.parquet"
        rec = pd.read_parquet(path, columns=["timestamp", "prefix", "is_synthetic"],
                              filters=[("is_synthetic", "==", True)])
        p = pd.DataFrame({"window_start": _minute(rec["timestamp"]), "prefix": rec["prefix"].astype(str)})
        pairs.append(p.drop_duplicates().assign(event_id=ev.event_id, type=ev.type))
    pairs = pd.concat(pairs, ignore_index=True)

    scores = dirty["scores"].merge(pairs, on=KEY, how="outer")
    scores = scores.merge(clean["scores"], on=KEY, how="left", suffixes=("", "|clean"))
    num = [*METHODS, *(f"{m}|clean" for m in METHODS)]
    scores[num] = scores[num].fillna(0.0)

    hits: dict[tuple[str, str], np.ndarray] = {}
    for m in METHODS:
        if m in FUSED:
            for level, t in THRESHOLDS.items():
                hits[m, level] = ((scores[m] >= t) & (scores[f"{m}|clean"] < t)).to_numpy()
        for b in BUDGETS_PER_HOUR:
            k = int(b * hours)
            cut = clean["scores"][m].nlargest(k).min()
            before = scores[f"{m}|clean"].to_numpy()
            hits[m, f"top{b}"] = (top_k_mask(scores[m].to_numpy(), k, seed)
                                  & ~((before > 0) & (before >= cut)))

    flagged = {n: set(r["collector"].loc[r["collector"]["classification"] != "normal", "window_start"])
               for n, r in (("clean", clean), ("dirty", dirty))}
    events = []
    for ev, spec in zip(truth.itertuples(), specs):
        idx = np.flatnonzero((scores["event_id"] == ev.event_id).to_numpy())
        own = scores.iloc[idx]
        windows = set(own["window_start"])
        row = {"type": ev.type, "size": spec["size"], "n_prefixes": int(own["prefix"].nunique()),
               "collector_detected": bool((windows & flagged["dirty"]) - flagged["clean"]),
               "coverage": {}, "detected": {}}
        if ev.type != "burst":
            for (m, level), h in hits.items():
                c = coverage(own, pd.Series(h[idx]))
                row["coverage"][f"{m}|{level}"] = round(c, 4)
                row["detected"][f"{m}|{level}"] = c >= MIN_COVERAGE
            best = own.loc[own[HYBRID_NB].idxmax()]
            row["best_score"] = round(float(best[HYBRID_NB]), 4)
            a = dirty["fused"][HYBRID_NB]
            a = a[(a["window_start"] == best["window_start"]) & (a["prefix"] == best["prefix"])]
            row["alert_type"] = a.iloc[0]["alert_type"] if len(a) else None
            row["components"] = a.iloc[0]["components"] if len(a) else {}
        events.append(row)

    # Row-level ranking. Burst rows are collector-wide noise, neither
    # positive nor negative at prefix level.
    y_type = scores["type"]
    rows = (y_type != "burst").to_numpy()
    y = y_type.notna().to_numpy()
    ap, ap_type = {}, {}
    for m in METHODS:
        s = scores[m].to_numpy()
        ap[m] = float(average_precision_score(y[rows], s[rows]))
        for t in CORRECT_TYPE:
            sel = (y_type == t).to_numpy() | ~y
            ap_type[f"{m}|{t}"] = float(average_precision_score(y[sel], s[sel]))

    base = clean["fused"]
    result = {
        "seed": seed, "first_file": files[0].name, "last_file": files[-1].name, "hours": hours,
        "prefix_windows": int(len(dirty["scores"])), "positive_rows": int((y & rows).sum()),
        "prevalence": float(y[rows].mean()), "events": events,
        "average_precision": ap, "average_precision_by_type": ap_type,
        "background_alerts_per_hour": {
            f"{m}|{level}": round(float((base[m]["severity_score"] >= t).sum() / hours), 1)
            for m in FUSED for level, t in THRESHOLDS.items()},
        "background_incidents_per_hour": {k: round(v / hours, 1) for k, v in clean["incidents"].items()},
        "seconds": round(time.perf_counter() - t0, 1),
    }
    logger.info("Slice %s done in %.0f s", files[0].name, result["seconds"])
    return result


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def _rate(flags) -> dict:
    flags = list(flags)
    k, n = int(sum(flags)), len(flags)
    lo, hi = wilson(k, n)
    return {"detected": k, "events": n, "rate": round(k / n, 3) if n else None,
            "ci95": [round(lo, 3), round(hi, 3)]}


def summarise(slices: list[dict]) -> dict:
    events = [e for s in slices for e in s["events"]]
    prefix_events = [e for e in events if e["type"] != "burst"]
    ops = list(prefix_events[0]["detected"]) if prefix_events else []
    types = [t for t in CORRECT_TYPE if any(e["type"] == t for e in prefix_events)]

    def by_size(t):
        sizes = dict.fromkeys(e["size"] for e in events if e["type"] == t)
        return {z: [e for e in events if e["type"] == t and e["size"] == z] for z in sizes}

    head = f"{HYBRID_NB}|low"
    found = [e for e in prefix_events if e["detected"].get(head)]
    return {
        "overall": {op: _rate(e["detected"][op] for e in prefix_events) for op in ops},
        "by_type": {t: {op: _rate(e["detected"][op] for e in prefix_events if e["type"] == t)
                        for op in ops} for t in types},
        "by_size": {t: {z: {op: _rate(e["detected"][op] for e in es) for op in ops if op.startswith(("Hybrid", "Previous"))}
                        for z, es in by_size(t).items()} for t in types},
        "type_named_correctly": {t: _rate(e["alert_type"] in CORRECT_TYPE[t] for e in found if e["type"] == t)
                                 for t in types},
        "collector_level": {t: _rate(e["collector_detected"] for e in events if e["type"] == t)
                            for t in [*types, "burst"]},
        "burst_by_size": {z: _rate(e["collector_detected"] for e in es) for z, es in by_size("burst").items()},
        "average_precision": {m: {"mean": float(np.mean([s["average_precision"][m] for s in slices])),
                                  "min": float(min(s["average_precision"][m] for s in slices)),
                                  "max": float(max(s["average_precision"][m] for s in slices))}
                              for m in METHODS},
        "average_precision_by_type": {k: float(np.mean([s["average_precision_by_type"][k] for s in slices]))
                                      for k in slices[0]["average_precision_by_type"]},
        "mean_prevalence": float(np.mean([s["prevalence"] for s in slices])),
        "background_alerts_per_hour": {k: round(float(np.mean([s["background_alerts_per_hour"][k]
                                                               for s in slices])), 1)
                                       for k in slices[0]["background_alerts_per_hour"]},
        "background_incidents_per_hour": {
            k: round(float(np.mean([s["background_incidents_per_hour"].get(k, 0.0) for s in slices])), 1)
            for k in (f"{m}|{sev}" for m in (HYBRID_NB, PREVIOUS_NB)
                      for sev in ("critical", "high", "medium", "low"))},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Evaluate detection on injected events.")
    ap.add_argument("--hours", default="0,5,10,15,20", help="Start (UTC) of each slice, as H or HH:MM.")
    ap.add_argument("--files", type=int, default=30, help="5-minute files per slice (30 = 2.5 h).")
    ap.add_argument("--seed", type=int, default=1, help="Seed of the first slice; later slices add 1.")
    ap.add_argument("--quick", action="store_true", help="One event per type; checks the script only.")
    ap.add_argument("--keep", action="store_true", help="Keep intermediate files.")
    args = ap.parse_args()

    from src.enrichment.as_relationships import ASRelationships
    from src.labeling.rpki import RPKIValidator

    files = sorted(DATA_PROCESSED_DIR.glob("updates.*_clean.parquet"))
    if not files:
        raise SystemExit("No cleaned files found. Run the pipeline first.")
    day = files[0].name.split(".")[1]
    date = f"{day[:4]}-{day[4:6]}-{day[6:8]}"
    rels, rpki = ASRelationships.for_date(date), RPKIValidator.for_date(date)

    suite = event_suite()
    if args.quick:
        suite = list({e.get("label", e["type"]): e for e in suite}.values())

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = DATA_RESULTS_DIR / "evaluation" / stamp
    slices = []
    for i, at in enumerate(args.hours.split(",")):
        hour, _, minute = at.strip().partition(":")
        at = f"{int(hour):02d}{minute or '00'}"
        start = next(j for j, f in enumerate(files) if f.name.split(".")[2][:4] >= at)
        chunk = files[start:start + args.files]
        work = root / f"h{at}"
        slices.append(evaluate_slice(chunk, args.seed + i, work, rels, rpki, suite))
        print(f"  slice {at} done in {slices[-1]['seconds']:.0f}s", flush=True)
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)

    out = {"created_utc": datetime.now(timezone.utc).isoformat(), "data_date": date,
           "min_coverage": MIN_COVERAGE, "thresholds": THRESHOLDS,
           "as_relationships": rels.as_of, "rpki": rpki.as_of,
           "summary": summarise(slices), "slices": slices}
    path = (root if args.quick else RUNS_DIR) / f"injection_eval_{stamp}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print(f"  results: {path}")


if __name__ == "__main__":
    main()
