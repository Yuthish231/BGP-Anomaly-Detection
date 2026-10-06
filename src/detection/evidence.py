"""
src/detection/evidence.py
=========================
Rule-based routing evidence per (window, prefix).

The ML detectors answer "is this window statistically unusual?". This module
answers a different question — "is there protocol-level evidence that
something specific is wrong?" — using checks that are precise when they fire:

  new_origin_with_prior  a prefix that was already routed is announced by an
                         origin AS never seen for it before (hijack shape)
  rpki_invalid_origin    the announcing origin is not authorised by a ROA
  new_leakers            a valley-free violation not seen before for this
                         prefix, by an AS that is either new after the
                         warm-up (and leaking >= 5 prefixes) or suddenly
                         leaking far more prefixes than usual (route-leak shape)
  bogon_asns             a private/reserved ASN appears in the AS path

"New" means first seen *after the prefix was already observed* in the data.
Persistent oddities (stale ROAs, CAIDA misinferences, sanctioned partial
transit) are present from the start and so never count as new. That is what
keeps the background rate low enough for the evidence to be meaningful.

Evidence is computed only for rows where at least one check fires, so the
output stays small even over a day of data. Verdicts are computed once per
DISTINCT AS path and per DISTINCT (prefix, origin) and joined back in SQL.
"""

from __future__ import annotations

import logging

import pandas as pd

from src.config import DEFAULT_WINDOW_MINUTES

logger = logging.getLogger(__name__)

# A violation counts as a leak only if its leaking AS is new to the data, or
# it is suddenly responsible for many more prefixes than usual. Chronic
# violators (CAIDA misinferences, partial transit) fail both tests.
LEAK_SPIKE_MIN_PREFIXES = 20
LEAK_SPIKE_FACTOR = 5.0
# Update streams only show prefixes that change, so many leakers first
# appear in the opening minutes purely because their routes had not been
# updated yet. Their first appearance must come after a warm-up, and a
# single-prefix violation is not treated as a leak: leaks are bulk events.
LEAK_NEW_MIN_PREFIXES = 5
WARMUP_FRACTION = 0.10

# Materialised once: referencing it from several CTEs would otherwise
# re-read the Parquet and redo both joins per reference (~30x slower).
RECORDS_SQL = """
CREATE TEMP TABLE r AS
SELECT
    time_bucket(INTERVAL '{minutes} minutes', s.timestamp) AS window_start,
    s.prefix,
    CAST(s.origin_as AS VARCHAR)  AS origin_as,
    s.update_type,
    CAST(s.peer_ip AS VARCHAR)    AS peer_ip,
    s.as_path,
    p.valley_free, p.leak_asn, p.bogon_asn,
    v.rpki_reason
FROM src s
LEFT JOIN paths p ON p.as_path = s.as_path
LEFT JOIN roa v   ON v.prefix = s.prefix AND v.origin_as = CAST(s.origin_as AS VARCHAR)
"""

# Each step is materialised. As one CTE chain, DuckDB re-evaluated shared
# subqueries and the query took >200 s on 30 minutes of data.
HISTORY_SQL = [
    # prefixes each leaking AS is responsible for, per window
    """CREATE TEMP TABLE lw AS
       SELECT leak_asn, window_start, count(DISTINCT prefix) AS n
       FROM r WHERE leak_asn IS NOT NULL GROUP BY 1, 2""",
    # (leaker, window) pairs where the leaker is new or spiking
    """CREATE TEMP TABLE lnovel AS
       WITH t0 AS (SELECT min(window_start) AS t0 FROM r),
            ls AS (SELECT leak_asn, min(window_start) AS first_w, median(n) AS med_n
                   FROM lw GROUP BY 1)
       SELECT lw.leak_asn, lw.window_start
       FROM lw JOIN ls USING (leak_asn), t0
       WHERE (ls.first_w > t0.t0 + INTERVAL '{warmup} minutes' AND lw.n >= {new_min})
          OR lw.n >= greatest({spike_min}, {spike_factor} * ls.med_n)""",
    # first window each (prefix, origin) was announced
    """CREATE TEMP TABLE fo AS
       SELECT prefix, origin_as, min(window_start) AS fw
       FROM r WHERE update_type = 'A' AND origin_as <> '' GROUP BY 1, 2""",
    # first window each prefix was ANNOUNCED. Withdrawals carry no origin, so
    # counting them made a prefix's first announcement after a withdrawal
    # look like an origin change (133 false "hijacks" by one AS in testing).
    """CREATE TEMP TABLE pf AS
       SELECT prefix, min(fw) AS pfw FROM fo GROUP BY 1""",
    # first window each (prefix, leaking AS) violation was seen
    """CREATE TEMP TABLE fl AS
       SELECT prefix, leak_asn, min(window_start) AS fw
       FROM r WHERE leak_asn IS NOT NULL GROUP BY 1, 2""",
    """CREATE TEMP TABLE j AS
       SELECT r.*,
           coalesce(r.update_type = 'A' AND fo.fw = r.window_start
                    AND pf.pfw < r.window_start, false)            AS is_new_origin,
           coalesce(fl.fw = r.window_start AND pf.pfw < r.window_start
                    AND lnovel.leak_asn IS NOT NULL, false)        AS is_new_leak
       FROM r
       JOIN pf ON pf.prefix = r.prefix
       LEFT JOIN fo ON fo.prefix = r.prefix AND fo.origin_as = r.origin_as
       LEFT JOIN fl ON fl.prefix = r.prefix AND fl.leak_asn = r.leak_asn
       LEFT JOIN lnovel ON lnovel.leak_asn = r.leak_asn
                       AND lnovel.window_start = r.window_start""",
    # Only groups with evidence are aggregated: DISTINCT aggregates over
    # every (window, prefix) are the expensive part.
    """CREATE TEMP TABLE cand AS
       SELECT DISTINCT window_start, prefix FROM j
       WHERE is_new_origin OR is_new_leak
          OR rpki_reason = 'invalid-origin' OR bogon_asn IS NOT NULL""",
    """CREATE TEMP TABLE jc AS
       SELECT j.* FROM j JOIN cand USING (window_start, prefix)""",
]

PRIOR_ORIGINS_SQL = """
SELECT c.window_start, c.prefix, list(DISTINCT fo.origin_as) AS prior_origins
FROM cand c JOIN fo ON fo.prefix = c.prefix AND fo.fw < c.window_start
GROUP BY 1, 2
"""

EVIDENCE_SQL = """
SELECT
    window_start,
    prefix,
    count(*)                                                        AS n_updates,
    count(DISTINCT peer_ip)                                         AS n_peers,
    list(DISTINCT origin_as) FILTER (WHERE update_type = 'A' AND origin_as <> '') AS origins,
    list(DISTINCT origin_as) FILTER (WHERE is_new_origin)           AS new_origins,
    count(DISTINCT peer_ip)  FILTER (WHERE is_new_origin)           AS new_origin_peers,
    count(*)                 FILTER (WHERE rpki_reason = 'invalid-origin') AS rpki_invalid_origin,
    list(DISTINCT origin_as) FILTER (WHERE rpki_reason = 'invalid-origin') AS rpki_invalid_origins,
    count(*)                 FILTER (WHERE valley_free = false)     AS valley_violations,
    list(DISTINCT leak_asn)  FILTER (WHERE is_new_leak)             AS new_leakers,
    count(DISTINCT peer_ip)  FILTER (WHERE is_new_leak)             AS new_leak_peers,
    any_value(as_path)       FILTER (WHERE is_new_leak)             AS leak_example_path,
    list(DISTINCT bogon_asn) FILTER (WHERE bogon_asn IS NOT NULL)   AS bogon_asns,
    any_value(as_path)       FILTER (WHERE bogon_asn IS NOT NULL)   AS bogon_example_path,
    any_value(as_path)       FILTER (WHERE is_new_origin)           AS hijack_example_path
FROM jc
GROUP BY 1, 2
ORDER BY 1, 2
"""

EVIDENCE_COLUMNS = [
    "window_start", "prefix", "n_updates", "n_peers", "origins", "new_origins", "prior_origins",
    "new_origin_peers", "rpki_invalid_origin", "rpki_invalid_origins",
    "valley_violations", "new_leakers", "new_leak_peers", "leak_example_path",
    "bogon_asns", "bogon_example_path", "hijack_example_path",
]


def build_prefix_evidence(
    source,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    as_relationships=None,
    rpki_validator=None,
) -> pd.DataFrame:
    """
    Compute rule evidence for every (window, prefix) where a check fires.

    source           : cleaned-record DataFrame, or a Parquet path/glob
    as_relationships : ASRelationships, or None to skip valley-free/bogon checks
    rpki_validator   : RPKIValidator, or None to skip origin validation
    """
    import duckdb

    con = duckdb.connect()
    try:
        con.execute("SET TimeZone='UTC'")
        con.execute("SET enable_progress_bar=false")
        if isinstance(source, pd.DataFrame):
            src = source.copy()
            src["timestamp"] = pd.to_datetime(src["timestamp"], utc=True)
            for col in ("origin_as", "peer_ip", "as_path"):
                if col not in src.columns:
                    src[col] = ""
            con.register("src_df", src)
            con.execute("CREATE TEMP VIEW src AS SELECT * FROM src_df")
        else:
            pattern = str(source).replace("\\", "/")
            con.execute(
                f"CREATE TEMP VIEW src AS SELECT * FROM read_parquet('{pattern}', union_by_name=true)"
            )

        paths = con.execute(
            "SELECT DISTINCT as_path FROM src WHERE update_type = 'A' AND as_path IS NOT NULL"
        ).df()["as_path"]
        if as_relationships is not None:
            path_df = as_relationships.annotate_paths(paths)
        else:
            path_df = pd.DataFrame({"as_path": paths})
            path_df["valley_free"] = pd.array([pd.NA] * len(path_df), dtype="boolean")
            # Bogon detection needs no external data, so it always runs.
            from src.enrichment.as_relationships import _parse_path, is_bogon_asn
            path_df["leak_asn"] = pd.array([pd.NA] * len(path_df), dtype="Int64")
            path_df["bogon_asn"] = pd.array(
                [next((a for a in _parse_path(p) if is_bogon_asn(a)), None) for p in paths],
                dtype="Int64",
            )
        con.register("paths", path_df[["as_path", "valley_free", "leak_asn", "bogon_asn"]])

        if rpki_validator is not None:
            pairs = con.execute(
                "SELECT DISTINCT prefix, CAST(origin_as AS VARCHAR) AS origin_as "
                "FROM src WHERE update_type = 'A'"
            ).df()
            pairs["rpki_reason"] = [
                rpki_validator.validate_detailed(p, o)[1]
                for p, o in zip(pairs["prefix"], pairs["origin_as"])
            ]
        else:
            pairs = pd.DataFrame({"prefix": pd.Series(dtype=str),
                                  "origin_as": pd.Series(dtype=str),
                                  "rpki_reason": pd.Series(dtype=str)})
        con.register("roa", pairs)

        con.execute(RECORDS_SQL.format(minutes=int(window_minutes)))
        span_min = con.execute(
            "SELECT epoch(max(window_start) - min(window_start)) / 60 FROM r"
        ).fetchone()[0] or 0
        warmup = max(int(window_minutes), int(span_min * WARMUP_FRACTION))
        for stmt in HISTORY_SQL:
            con.execute(stmt.format(spike_min=LEAK_SPIKE_MIN_PREFIXES,
                                    spike_factor=LEAK_SPIKE_FACTOR,
                                    new_min=LEAK_NEW_MIN_PREFIXES,
                                    warmup=warmup))
        out = con.execute(EVIDENCE_SQL).df()
        prior = con.execute(PRIOR_ORIGINS_SQL).df()
    finally:
        con.close()

    out = out.merge(prior, on=["window_start", "prefix"], how="left")
    for col in ("origins", "new_origins", "prior_origins", "rpki_invalid_origins",
                "new_leakers", "bogon_asns"):
        out[col] = out[col].apply(
            lambda v: [str(x) for x in v] if isinstance(v, (list, tuple)) or hasattr(v, "__array__") else []
        )

    logger.info(
        "Evidence: %d prefix-windows (new-origin %d, rpki-invalid %d, new-leak %d, bogon %d)",
        len(out),
        int((out["new_origins"].str.len() > 0).sum()),
        int((out["rpki_invalid_origin"] > 0).sum()),
        int((out["new_leakers"].str.len() > 0).sum()),
        int((out["bogon_asns"].str.len() > 0).sum()),
    )
    return out
