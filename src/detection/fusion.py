"""
src/detection/fusion.py
=======================
Hybrid alert scoring: ML anomaly score + protocol-level evidence.

Why fuse
--------
The two halves fail in opposite ways. Isolation Forest flags anything
statistically unusual — including benign traffic engineering — so on its own
it drowns an analyst in false positives. The rule checks in ``evidence.py``
are precise but blind to anything they were not written for. Systems that
work in practice (ARTEMIS, BGPalerter, Cloudflare Radar) are rule-led with
statistical support; this module follows that design.

Scoring
-------
Each evidence item contributes a strength in [0, 1]; they combine by
noisy-OR,  ``score = 1 - prod(1 - s_i)``,  so independent evidence
accumulates, no single weak signal reaches "critical", and the result stays
in [0, 1]. Strengths are scaled by *visibility* — how many collector peers
saw the offending route — because an event seen by one peer is far more
likely to be a local artefact than one seen by twenty.

The weights below are hand-set priors, not learned values. They are stated
here so they can be reported and varied in a sensitivity analysis; analyst
feedback captured by the dashboard (incident status) is the intended source
for learning them later.
"""

from __future__ import annotations

import json
import logging

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

WEIGHTS = {
    "hijack_rpki_invalid": 0.90,   # new origin that RPKI says is unauthorised
    "hijack_new_origin":   0.55,   # new origin for an already-routed prefix
    "hijack_related":      0.25,   # new origin is a customer/provider/peer of the old one
    "subprefix_rpki_invalid": 0.80,  # new block inside another AS's, not authorised by RPKI
    "subprefix_new_origin":   0.50,  # the same, but RPKI has no record to check
    "rpki_invalid":        0.35,   # wrong-origin invalid, but not new: often a stale ROA
    "route_leak":          0.60,   # new / spiking valley-free violation
    "bogon_path":          0.70,   # private or reserved ASN in a public path
    "outage":              0.80,   # prefix lost by most peers, scaled by outage_strength
    "flapping":            0.30,   # announce/withdraw flips far above the norm
    "ml":                  0.45,   # Isolation Forest, top-percentile only
    "collector_anomalous":  0.55,  # collector-wide window in the lowest 1% of scores
    "collector_suspicious": 0.30,  # collector-wide window in the lowest 5%
}

# Only the most extreme ML scores contribute. Below this percentile the ML
# component is zero; at the 100th it is 1.
ML_PERCENTILE_FLOOR = 0.99

# Flapping threshold: the larger of this floor and the dataset's 99.9th
# percentile of flips per prefix-window. On real rrc00 data a fixed "4 flips"
# matched 10% of all prefix-windows; the 99.9th percentile was 69.
FLAP_MIN_FLIPS = 20
FLAP_QUANTILE = 0.999

# Rule used when no rule evidence is available: nearly all updates of a
# prefix-window are withdrawals. It misses real outages (docs/evaluation.md).
LEGACY_OUTAGE_WEIGHT = 0.30

SEVERITY_BANDS = [(0.85, "critical"), (0.65, "high"), (0.45, "medium"), (0.25, "low")]
MIN_ALERT_SCORE = 0.25
COLLECTOR_WIDE = "(collector-wide)"

TYPE_OF = {
    "hijack_rpki_invalid": "hijack",
    "hijack_new_origin": "hijack",
    "hijack_related": "hijack",
    "subprefix_rpki_invalid": "hijack",
    "subprefix_new_origin": "hijack",
    "rpki_invalid": "rpki_invalid",
    "route_leak": "route_leak",
    "bogon_path": "bogon_path",
    "outage": "outage",
    "flapping": "flapping",
    "collector_anomalous": "collector_anomaly",
    "collector_suspicious": "collector_anomaly",
}


def visibility(n_peers) -> float:
    """1 peer -> 0.6, 5 or more peers -> 1.0."""
    try:
        n = float(n_peers)
    except (TypeError, ValueError):
        n = 0.0
    if np.isnan(n):
        n = 0.0
    return min(1.0, 0.5 + 0.1 * n)


def leak_strength(n_peers, n_prefixes) -> float:
    """
    How convincing a route leak is, in [0.6, 1.0].

    A leak is a bulk event, but each leaked prefix often reaches only one
    collector peer, so peers alone understate it. Prefixes leaked together by
    a newly appeared leaker corroborate each other: 5 -> 0.6, 100 or more -> 1.0.
    """
    n = _num({"n": n_prefixes}, "n")
    size = 0.6 + 0.4 * float(np.log(n / 5) / np.log(20)) if n >= 5 else 0.0
    return min(1.0, max(visibility(n_peers), size))


def outage_strength(n_prefixes) -> float:
    """
    Fraction of the outage weight for ``n_prefixes`` lost together by one AS.

    One prefix gives a low alert (0.25), 5 a medium one, 20 a high one (0.65)
    and about 60 or more the full weight. Single prefixes are withdrawn for
    ordinary reasons all the time; many at once are not.
    """
    n = max(1.0, _num({"n": n_prefixes}, "n", 1.0))
    return min(1.0, (0.25 + 0.40 * float(np.log(n) / np.log(20))) / WEIGHTS["outage"])


def severity_label(score: float) -> str:
    for floor, label in SEVERITY_BANDS:
        if score >= floor:
            return label
    return "info"


def _list(v) -> list[str]:
    if isinstance(v, (list, tuple, np.ndarray)):
        return [str(x) for x in v]
    return []


def _num(row, col, default=0.0) -> float:
    v = row.get(col, default)
    try:
        v = float(v)
    except (TypeError, ValueError):
        return default
    return default if np.isnan(v) else v


def _related(rels, a: str, b: str) -> bool:
    if rels is None:
        return False
    try:
        return rels.edge(int(a), int(b)) is not None
    except (TypeError, ValueError):
        return False


_ML_COLUMNS = ["window_start", "prefix", "anomaly_score", "withdrawal_ratio",
               "withdrawal_count", "unique_peer_count", "aw_flip_count",
               "wa_flip_count", "explanation"]


def load_ml_candidates(path) -> pd.DataFrame:
    """
    The same selection as ``_prepare_ml``, done in DuckDB over a Parquet file.

    A full day of prefix-level results is ~6M rows; loading it into pandas
    just to keep the top 1% needs more RAM than the rest of the stage. The
    percentile is cume_dist over descending scores, which equals pandas'
    rank(pct=True, method="max") of the negated score used in-memory.
    """
    from src import duckdb_util

    cols = ", ".join(_ML_COLUMNS)
    rel = duckdb_util.parquet_relation(str(path))
    sql = f"""
    WITH s AS (
        SELECT {cols},
               cume_dist() OVER (ORDER BY anomaly_score DESC)  AS ml_percentile,
               aw_flip_count + wa_flip_count                   AS _flips
        FROM {rel}
    ),
    th AS (SELECT greatest({FLAP_MIN_FLIPS}, quantile_cont(_flips, {FLAP_QUANTILE})) AS t FROM s)
    SELECT s.*,
           s._flips >= th.t AS _flap,
           (withdrawal_ratio >= 0.9 AND withdrawal_count >= 3 AND unique_peer_count >= 3) AS _outage
    FROM s, th
    WHERE s.ml_percentile >= {ML_PERCENTILE_FLOOR}
       OR s._flips >= th.t
       OR (withdrawal_ratio >= 0.9 AND withdrawal_count >= 3 AND unique_peer_count >= 3)
    """
    with duckdb_util.connect(on_disk=True) as con:
        df = con.execute(sql).df()
    df["window_start"] = pd.to_datetime(df["window_start"], utc=True)
    logger.info("Fusion: %d candidate ML rows loaded from %s", len(df), path)
    return df


def _prepare_ml(ml_prefix: pd.DataFrame) -> pd.DataFrame:
    """Rank ML scores and keep rows that are extreme or trip a feature rule."""
    if "ml_percentile" in ml_prefix.columns:
        return ml_prefix  # already selected by load_ml_candidates
    ml = ml_prefix.copy()
    # Percentile rank with 1.0 = most anomalous; scale-free, so it does not
    # depend on decision_function's uncalibrated range.
    ml["ml_percentile"] = (-ml["anomaly_score"]).rank(pct=True, method="max")

    flips = ml.get("aw_flip_count", 0) + ml.get("wa_flip_count", 0)
    flap_threshold = max(FLAP_MIN_FLIPS, float(np.quantile(flips, FLAP_QUANTILE))) if len(ml) else FLAP_MIN_FLIPS
    ml["_flips"] = flips
    ml["_flap"] = flips >= flap_threshold
    ml["_outage"] = (
        (ml.get("withdrawal_ratio", 0) >= 0.9)
        & (ml.get("withdrawal_count", 0) >= 3)
        & (ml.get("unique_peer_count", 0) >= 3)
    )
    keep = (ml["ml_percentile"] >= ML_PERCENTILE_FLOOR) | ml["_flap"] | ml["_outage"]
    logger.info("Fusion: flap threshold %.0f flips; %d of %d ML rows retained",
                flap_threshold, int(keep.sum()), len(ml))
    return ml.loc[keep]


def _score_row(row: dict, rels) -> dict | None:
    comps: dict[str, float] = {}
    actor: dict[str, str] = {}        # offending ASN per component
    reasons: list[str] = []
    paths: dict[str, str] = {}

    new_origins = _list(row.get("new_origins"))
    invalid = set(_list(row.get("rpki_invalid_origins")))
    new_leakers = _list(row.get("new_leakers"))
    bogons = _list(row.get("bogon_asns"))
    origins = _list(row.get("origins"))
    prior = _list(row.get("prior_origins")) or [o for o in origins if o not in new_origins]

    if new_origins:
        vis = visibility(row.get("new_origin_peers"))
        bad = [o for o in new_origins if o in invalid]
        culprit = bad[0] if bad else new_origins[0]
        related_to = next((p for p in prior if _related(rels, culprit, p)), None)
        if bad:
            comps["hijack_rpki_invalid"] = WEIGHTS["hijack_rpki_invalid"] * vis
            reasons.append(f"new origin AS{culprit} is RPKI-invalid for this prefix")
        elif related_to:
            comps["hijack_related"] = WEIGHTS["hijack_related"] * vis
            reasons.append(f"new origin AS{culprit} has a business relationship with previous "
                           f"origin AS{related_to} (likely legitimate re-origination)")
        else:
            comps["hijack_new_origin"] = WEIGHTS["hijack_new_origin"] * vis
            reasons.append(f"new origin AS{culprit} for a prefix previously originated by "
                           f"{', '.join('AS' + o for o in prior) or 'another AS'}")
        for k in ("hijack_rpki_invalid", "hijack_related", "hijack_new_origin"):
            actor[k] = culprit
        reasons.append(f"new origin seen by {int(_num(row, 'new_origin_peers'))} peer(s)")
        paths["hijack"] = row.get("hijack_example_path")
    elif _list(row.get("sub_origins")):
        culprit = _list(row.get("sub_origins"))[0]
        holders = str(row.get("cover_origins") or "").split()
        kind = "subprefix_rpki_invalid" if row.get("sub_rpki_invalid") is True else "subprefix_new_origin"
        comps[kind] = WEIGHTS[kind] * visibility(row.get("sub_peers"))
        actor[kind] = culprit
        prior = holders
        reasons.append(f"new prefix originated by AS{culprit} inside {row.get('cover_prefix')}, "
                       f"announced by {', '.join('AS' + h for h in holders)}")
        reasons.append("RPKI does not authorise this announcement" if kind == "subprefix_rpki_invalid"
                       else "no RPKI record covers this prefix")
        reasons.append(f"new prefix seen by {int(_num(row, 'sub_peers'))} peer(s)")
        paths["hijack"] = row.get("sub_example_path")
    elif invalid:
        comps["rpki_invalid"] = WEIGHTS["rpki_invalid"]
        actor["rpki_invalid"] = sorted(invalid)[0]
        reasons.append(f"origin AS{actor['rpki_invalid']} is RPKI-invalid (wrong origin)")

    if new_leakers:
        comps["route_leak"] = WEIGHTS["route_leak"] * leak_strength(row.get("new_leak_peers"),
                                                                      row.get("fresh_leak_prefixes"))
        actor["route_leak"] = new_leakers[0]
        reasons.append(f"AS{new_leakers[0]} re-exported the route against valley-free "
                       f"policy (seen by {int(_num(row, 'new_leak_peers'))} peer(s))")
        n_leaked = int(_num(row, "fresh_leak_prefixes"))
        if n_leaked:
            reasons.append(f"AS{new_leakers[0]} leaked {n_leaked} prefixes in this window")
        paths["route_leak"] = row.get("leak_example_path")

    if bogons:
        comps["bogon_path"] = WEIGHTS["bogon_path"]
        actor["bogon_path"] = bogons[0]
        reasons.append(f"private/reserved AS{bogons[0]} in AS path")
        paths["bogon_path"] = row.get("bogon_example_path")

    if isinstance(row.get("outage_asn"), str):
        victim, n_lost = row["outage_asn"], int(_num(row, "outage_prefixes"))
        comps["outage"] = WEIGHTS["outage"] * outage_strength(row.get("outage_excess"))
        actor["outage"] = victim
        reasons.append(f"route to AS{victim} withdrawn by {int(_num(row, 'outage_peers'))} of "
                       f"{int(_num(row, 'outage_known'))} peers within minutes")
        if n_lost > 1:
            reasons.append(f"AS{victim} lost {n_lost} prefixes in the same period")
    elif row.get("_outage") is True:
        # Kept for ML results scored without rule evidence.
        comps["outage"] = LEGACY_OUTAGE_WEIGHT * visibility(row.get("unique_peer_count"))
        reasons.append(f"fully withdrawn by {int(_num(row, 'unique_peer_count'))} peers "
                       f"({int(_num(row, 'withdrawal_count'))} withdrawals)")

    if row.get("_flap") is True:
        comps["flapping"] = WEIGHTS["flapping"]
        reasons.append(f"{int(_num(row, '_flips'))} announce/withdraw flips in one window")

    pct = _num(row, "ml_percentile", default=np.nan)
    if not np.isnan(pct):
        strength = max(0.0, (pct - ML_PERCENTILE_FLOOR) / (1 - ML_PERCENTILE_FLOOR))
        if strength > 0:
            comps["ml"] = WEIGHTS["ml"] * strength
            reasons.append(f"Isolation Forest: top {max(100 * (1 - pct), 0.01):.2f}% most anomalous")

    if not comps:
        return None
    score = 1.0 - float(np.prod([1.0 - c for c in comps.values()]))

    typed = {k: v for k, v in comps.items() if k in TYPE_OF}
    top = max(typed, key=typed.get) if typed else None
    alert_type = TYPE_OF[top] if top else "ml_anomaly"
    path = paths.get(alert_type)
    if not isinstance(path, str):
        path = next((p for p in paths.values() if isinstance(p, str)), None)

    annotation = None
    if path and rels is not None:
        annotation = [list(a) for a in rels.check_path(path).annotation]

    return {
        "window_start": row["window_start"],
        "prefix": row["prefix"],
        "alert_type": alert_type,
        "severity": severity_label(score),
        "severity_score": round(score, 4),
        "ml_score": None if pd.isna(row.get("anomaly_score")) else float(row["anomaly_score"]),
        "ml_percentile": None if np.isnan(pct) else round(pct, 5),
        "offending_asn": actor.get(top),
        "origins": origins,
        "prior_origins": prior if alert_type == "hijack" or new_origins else [],
        "n_peers": int(max(_num(row, "n_peers"), _num(row, "unique_peer_count"), _num(row, "outage_peers"))),
        # Peers that saw the offending route itself, as opposed to every peer
        # that sent any update for the prefix in the window.
        "offending_peers": int(_num(row, {"hijack": "new_origin_peers" if new_origins else "sub_peers",
                                          "route_leak": "new_leak_peers",
                                          "outage": "outage_peers"}.get(alert_type, ""))),
        "reasons": reasons,
        "components": {k: round(v, 4) for k, v in comps.items()},
        "example_path": path,
        "path_annotation": json.dumps(annotation) if annotation else None,
        "explanation": row.get("explanation") if isinstance(row.get("explanation"), str) else None,
    }


def _collector_alerts(ml_collector: pd.DataFrame) -> list[dict]:
    """Collector-wide windows the calibrated Isolation Forest marked unusual."""
    out = []
    for row in ml_collector.to_dict("records"):
        cls = row.get("classification")
        if cls not in ("anomalous", "suspicious"):
            continue
        key = f"collector_{cls}"
        score = WEIGHTS[key]
        reasons = [f"collector-wide window classified {cls} by Isolation Forest"]
        if isinstance(row.get("indicator"), str) and row["indicator"] != "unclassified deviation":
            reasons.append(f"indicator: {row['indicator']}")
        out.append({
            "window_start": row["window_start"],
            "prefix": COLLECTOR_WIDE,
            "alert_type": "collector_anomaly",
            "severity": severity_label(score),
            "severity_score": score,
            "ml_score": float(row["anomaly_score"]),
            "ml_percentile": None,
            "offending_asn": None,
            "origins": [],
            "prior_origins": [],
            "n_peers": int(_num(row, "unique_peer_count")),
            "offending_peers": 0,
            "reasons": reasons,
            "components": {key: score},
            "example_path": None,
            "path_annotation": None,
            "explanation": row.get("explanation") if isinstance(row.get("explanation"), str) else None,
        })
    return out


def fuse(
    evidence: pd.DataFrame | None,
    ml_prefix: pd.DataFrame | None = None,
    as_relationships=None,
    ml_collector: pd.DataFrame | None = None,
    min_score: float = MIN_ALERT_SCORE,
) -> pd.DataFrame:
    """
    Combine rule evidence and ML results into scored alerts.

    evidence     : output of ``build_prefix_evidence`` (may be empty / None)
    ml_prefix    : prefix-level detector output with ``anomaly_score``
                   (lower = more anomalous, as Isolation Forest's decision_function)
    ml_collector : collector-level detector output with ``classification``
    """
    key = ["window_start", "prefix"]
    ml = _prepare_ml(ml_prefix) if ml_prefix is not None and len(ml_prefix) else None
    ev = evidence if evidence is not None and len(evidence) else None

    if ml is not None and ev is not None:
        merged = ml.merge(ev, on=key, how="outer", suffixes=("", "_ev"))
    else:
        merged = ml if ml is not None else ev
    if merged is not None and ev is not None and "outage_asn" in ev.columns and "_outage" in merged.columns:
        merged = merged.assign(_outage=False)

    rows = []
    if merged is not None:
        for row in merged.to_dict("records"):
            alert = _score_row(row, as_relationships)
            if alert and alert["severity_score"] >= min_score:
                rows.append(alert)
    if ml_collector is not None and len(ml_collector):
        rows.extend(a for a in _collector_alerts(ml_collector) if a["severity_score"] >= min_score)

    alerts = pd.DataFrame(rows)
    if len(alerts):
        alerts["window_start"] = pd.to_datetime(alerts["window_start"], utc=True)
        alerts = alerts.sort_values(["window_start", "severity_score"],
                                    ascending=[True, False]).reset_index(drop=True)
        logger.info("Fusion: %d alerts (%s)", len(alerts),
                    alerts["alert_type"].value_counts().to_dict())
    return alerts
