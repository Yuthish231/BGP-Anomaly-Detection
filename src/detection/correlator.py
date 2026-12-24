"""
src/detection/correlator.py
===========================
Group per-(window, prefix) alerts into incidents.

A single hijack by one AS of 40 prefixes over 12 minutes produces hundreds
of alert rows; an analyst wants one incident that says so. Alerts are keyed
by what an operator would call "the same event":

  hijack, rpki_invalid, route_leak, bogon_path   the offending AS
  outage                                          the AS that lost its routes
  outage without a known AS, flapping             time only — a withdrawal
                                                  burst across many prefixes
                                                  at once is one event
  ml_anomaly                                      the prefix

Within a key, alerts more than ``gap_minutes`` apart start a new incident.
"""

from __future__ import annotations

import hashlib
import logging

import pandas as pd

from src.detection.fusion import severity_label

logger = logging.getLogger(__name__)

ASN_KEYED = {"hijack", "rpki_invalid", "route_leak", "bogon_path", "outage"}
TIME_KEYED = {"outage", "flapping", "collector_anomaly"}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _group_key(alert: dict) -> str:
    t = alert["alert_type"]
    if t in ASN_KEYED and alert.get("offending_asn"):
        return f"{t}|AS{alert['offending_asn']}"
    if t in TIME_KEYED:
        return t
    return f"{t}|{alert['prefix']}"


def _summary(t: str, asn, n_prefixes: int, top_prefix: str, peers: int, origins: list[str],
             subprefix: bool = False) -> str:
    plural = "prefix" if n_prefixes == 1 else "prefixes"
    others = ", ".join(f"AS{o}" for o in origins if o != str(asn))[:80]
    if t == "hijack" and subprefix:
        return (f"Possible sub-prefix hijack: AS{asn} began originating {n_prefixes} new {plural} "
                f"(e.g. {top_prefix}) inside address space announced by {others or 'another AS'}")
    if t == "hijack":
        return (f"Possible prefix hijack: AS{asn} began originating {n_prefixes} {plural} "
                f"(e.g. {top_prefix}) previously originated by {others or 'another AS'}")
    if t == "route_leak":
        return (f"Possible route leak: AS{asn} re-exported routes for {n_prefixes} {plural} "
                f"(e.g. {top_prefix}) against valley-free policy, seen by up to {peers} peer(s)")
    if t == "bogon_path":
        return f"Private/reserved AS{asn} appeared in AS paths for {n_prefixes} {plural} (e.g. {top_prefix})"
    if t == "rpki_invalid":
        return (f"RPKI-invalid origin: AS{asn} announced {n_prefixes} {plural} (e.g. {top_prefix}) "
                f"not authorised by any ROA - often a stale ROA, verify before acting")
    if t == "outage" and asn is not None and not pd.isna(asn):
        return (f"Possible outage: AS{asn} lost {n_prefixes} {plural} (e.g. {top_prefix}), "
                f"withdrawn by up to {peers} peer(s) within minutes")
    if t == "outage":
        return f"Withdrawal burst: {n_prefixes} {plural} withdrawn across multiple peers (possible outage)"
    if t == "flapping":
        return f"Route instability: {n_prefixes} {plural} repeatedly announced and withdrawn"
    if t == "collector_anomaly":
        return "Collector-wide anomaly: overall update behaviour deviated from the learned baseline"
    return f"Statistically unusual routing behaviour for {top_prefix}"


def _merge_reasons(grp: pd.DataFrame, limit: int = 10) -> list[str]:
    """Distinct rule reasons, with per-alert ML lines folded into one."""
    rules, ml_pcts = [], []
    for lst in grp["reasons"]:
        for r in lst:
            if r.startswith("Isolation Forest"):
                ml_pcts.append(r)
            elif r not in rules:
                rules.append(r)
    out = rules[:limit - 1]
    if ml_pcts:
        pcts = grp["ml_percentile"].dropna() if "ml_percentile" in grp else pd.Series(dtype=float)
        best = f"; most extreme top {max(100 * (1 - pcts.max()), 0.01):.2f}%" if len(pcts) else ""
        out.append(f"Isolation Forest flagged {len(ml_pcts)} of {len(grp)} alerts{best}")
    return out


def correlate(
    alerts: pd.DataFrame,
    gap_minutes: float = 10,
    window_minutes: float = 1,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Returns (incidents, alerts) where alerts gains an ``incident_key`` column.
    """
    if alerts is None or alerts.empty:
        return pd.DataFrame(), alerts

    df = alerts.copy()
    df["window_start"] = pd.to_datetime(df["window_start"], utc=True)
    df["_group"] = [_group_key(a) for a in df.to_dict("records")]
    df = df.sort_values(["_group", "window_start"]).reset_index(drop=True)

    gap = pd.Timedelta(minutes=gap_minutes)
    prev_group, prev_time, seq = None, None, 0
    seqs = []
    for g, t in zip(df["_group"], df["window_start"]):
        if g != prev_group or (t - prev_time) > gap:
            seq += 1
        seqs.append(seq)
        prev_group, prev_time = g, t
    df["_seq"] = seqs

    incidents = []
    keys = {}
    for seq_id, grp in df.groupby("_seq", sort=False):
        grp = grp.sort_values("severity_score", ascending=False)
        top = grp.iloc[0]
        t = top["alert_type"]
        start = grp["window_start"].min()
        group_key = top["_group"]
        key = hashlib.sha1(f"{group_key}|{start.isoformat()}".encode()).hexdigest()[:16]
        keys[seq_id] = key

        prefixes = list(dict.fromkeys(grp["prefix"]))
        origins = sorted({o for lst in grp["origins"] for o in (lst or [])})
        prior = sorted({o for lst in grp.get("prior_origins", []) for o in (lst or [])})
        asns = sorted({str(a) for a in grp["offending_asn"].dropna()} | set(origins) | set(prior))
        max_score = float(grp["severity_score"].max())
        peak = grp.groupby("window_start")["severity_score"].sum().idxmax()
        reasons = _merge_reasons(grp)
        off_peers = int(grp["offending_peers"].max()) if "offending_peers" in grp else 0

        incidents.append({
            "incident_key": key,
            "incident_type": t,
            "severity": severity_label(max_score),
            "severity_score": round(max_score, 4),
            "start_time": start,
            "end_time": grp["window_start"].max() + pd.Timedelta(minutes=window_minutes),
            "peak_window": peak,
            "n_alerts": int(len(grp)),
            "n_prefixes": len(prefixes),
            "prefixes": prefixes[:200],
            "offending_asn": None if pd.isna(top["offending_asn"]) else str(top["offending_asn"]),
            "asns": asns[:100],
            "max_peers": int(grp["n_peers"].max()),
            "summary": _summary(t, top["offending_asn"], len(prefixes), top["prefix"],
                                off_peers, prior or origins,
                                any(k.startswith("subprefix") for k in top.get("components") or {})),
            "reasons": reasons,
            "example_path": top["example_path"],
            "path_annotation": top["path_annotation"],
        })

    df["incident_key"] = df["_seq"].map(keys)
    df = df.drop(columns=["_group", "_seq"])
    inc = pd.DataFrame(incidents)
    inc["_rank"] = inc["severity"].map(SEVERITY_ORDER)
    inc = inc.sort_values(["_rank", "severity_score", "start_time"],
                          ascending=[False, False, True]).drop(columns="_rank").reset_index(drop=True)
    logger.info("Correlation: %d alerts -> %d incidents (%s)", len(df), len(inc),
                inc["incident_type"].value_counts().to_dict())
    return inc, df
