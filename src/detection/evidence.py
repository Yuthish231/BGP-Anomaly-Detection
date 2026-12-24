"""
src/detection/evidence.py
=========================
Rule-based routing evidence per (window, prefix).

The ML detectors answer "is this window statistically unusual?". This module
answers a different question — "is there protocol-level evidence that
something specific is wrong?" — using checks that are precise when they fire:

  new_origin_with_prior  a prefix that was already routed is announced by an
                         origin AS never seen for it before (hijack shape)
  sub_origins            a prefix never seen before appears inside a block that
                         a different, unrelated AS already announces
                         (sub-prefix hijack shape)
  rpki_invalid_origin    the announcing origin is not authorised by a ROA
  new_leakers            a valley-free violation not seen before for this
                         prefix, by an AS that is either new after the
                         warm-up (and leaking >= 5 prefixes) or suddenly
                         leaking far more prefixes than usual (route-leak shape)
  outage_asn             most peers lost the prefix within minutes, together
                         with others of the same AS (see ``outage.py``)
  bogon_asns             a private/reserved ASN appears in the AS path

"New" means first seen *after the prefix was already observed* in the data.
Persistent oddities (stale ROAs, CAIDA misinferences, sanctioned partial
transit) are present from the start and so never count as new. That is what
keeps the background rate low enough for the evidence to be meaningful.

Bounded memory
--------------
A day is ~95M records. No step materialises them: history tables are grouped
aggregates (first window per prefix/origin/leaker), verdicts are computed once
per DISTINCT path and DISTINCT (prefix, origin) in batches and only the
"bad" ones are kept, and the per-record pass at the end reads only the few
thousand (window, prefix) groups where some check fired.
"""

from __future__ import annotations

import logging
import socket

import pandas as pd

from src import duckdb_util
from src.config import DEFAULT_WINDOW_MINUTES
from src.detection.outage import OUTAGE_COLUMNS, find_outages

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

# Covering blocks shorter than this are default routes or registry-sized
# aggregates, and say nothing about who holds the space inside them.
MIN_COVER_LENGTH = {4: 8, 6: 19}

_BATCH = 200_000
# Records per slice of the final aggregation. Its DISTINCT lists cannot spill
# to disk, so on a machine with little free RAM one pass over a day fails.
EVIDENCE_ROWS_PER_SLICE = 250_000

HISTORY_SQL = [
    # first window each (prefix, origin) was announced
    """CREATE OR REPLACE TABLE fo AS
       SELECT prefix, CAST(origin_as AS VARCHAR) AS origin_as, MIN({W}) AS fw
       FROM src WHERE update_type = 'A' AND CAST(origin_as AS VARCHAR) <> ''
       GROUP BY 1, 2""",
    # first window each prefix was ANNOUNCED. Withdrawals carry no origin, so
    # counting them made a prefix's first announcement after a withdrawal
    # look like an origin change (133 false "hijacks" by one AS in testing).
    """CREATE OR REPLACE TABLE pf AS SELECT prefix, MIN(fw) AS pfw FROM fo GROUP BY 1""",
    # records whose path violates valley-free (~5% of announcements)
    """CREATE OR REPLACE TABLE leakrec AS
       SELECT {W} AS window_start, s.prefix, p.leak_asn
       FROM src s JOIN paths p ON p.as_path = s.as_path
       WHERE p.leak_asn IS NOT NULL""",
    # (leaker, window) pairs where the leaker is new after warm-up or spiking
    """CREATE OR REPLACE TABLE lnovel AS
       WITH lw AS (SELECT leak_asn, window_start, COUNT(DISTINCT prefix) AS n
                   FROM leakrec GROUP BY 1, 2),
            ls AS (SELECT leak_asn, MIN(window_start) AS first_w, median(n) AS med_n
                   FROM lw GROUP BY 1)
       SELECT lw.leak_asn, lw.window_start,
              ls.first_w > TIMESTAMPTZ '{t0}' + INTERVAL '{warmup} minutes' AS fresh
       FROM lw JOIN ls USING (leak_asn)
       WHERE (ls.first_w > TIMESTAMPTZ '{t0}' + INTERVAL '{warmup} minutes' AND lw.n >= {new_min})
          OR lw.n >= greatest({spike_min}, {spike_factor} * ls.med_n)""",
    # first window each (prefix, leaking AS) violation was seen
    """CREATE OR REPLACE TABLE fl AS
       SELECT prefix, leak_asn, MIN(window_start) AS fw FROM leakrec GROUP BY 1, 2""",
    # (window, prefix) groups where at least one check fires
    """CREATE OR REPLACE TABLE cand AS
       SELECT fo.fw AS window_start, fo.prefix FROM fo JOIN pf USING (prefix)
       WHERE pf.pfw < fo.fw
       UNION
       SELECT fl.fw, fl.prefix FROM fl JOIN pf USING (prefix)
       JOIN lnovel ln ON ln.leak_asn = fl.leak_asn AND ln.window_start = fl.fw
       WHERE pf.pfw < fl.fw
       UNION
       SELECT fw, prefix FROM sp
       UNION
       SELECT {W}, s.prefix FROM src s
       JOIN roa_bad v ON v.prefix = s.prefix AND v.origin_as = CAST(s.origin_as AS VARCHAR)
       UNION
       SELECT {W}, s.prefix FROM src s
       JOIN paths p ON p.as_path = s.as_path WHERE p.bogon_asn IS NOT NULL""",
    # the records of candidate groups only, with every flag attached
    """CREATE OR REPLACE TABLE jc AS
       WITH rc AS (
           SELECT {W} AS window_start, s.prefix,
                  CAST(s.origin_as AS VARCHAR) AS origin_as, s.update_type,
                  CAST(s.peer_ip AS VARCHAR)   AS peer_ip, s.as_path
           FROM src s
           SEMI JOIN cand c ON c.window_start = {W} AND c.prefix = s.prefix
       )
       SELECT rc.*,
              p.leak_asn, p.bogon_asn,
              (p.leak_asn IS NOT NULL)  AS violation,
              (v.prefix IS NOT NULL)    AS rpki_bad,
              coalesce(rc.update_type = 'A' AND fo.fw = rc.window_start
                       AND pf.pfw < rc.window_start, false)            AS is_new_origin,
              coalesce(fl.fw = rc.window_start AND pf.pfw < rc.window_start
                       AND ln.leak_asn IS NOT NULL, false)             AS is_new_leak,
              coalesce(ln.fresh, false)                                AS leaker_fresh,
              coalesce(rc.update_type = 'A' AND sp.prefix IS NOT NULL, false) AS is_sub,
              sp.cover_prefix, sp.cover_origins, sp.rpki_state
       FROM rc
       JOIN pf ON pf.prefix = rc.prefix
       LEFT JOIN paths p    ON p.as_path = rc.as_path
       LEFT JOIN roa_bad v  ON v.prefix = rc.prefix AND v.origin_as = rc.origin_as
       LEFT JOIN fo         ON fo.prefix = rc.prefix AND fo.origin_as = rc.origin_as
       LEFT JOIN fl         ON fl.prefix = rc.prefix AND fl.leak_asn = p.leak_asn
       LEFT JOIN lnovel ln  ON ln.leak_asn = p.leak_asn AND ln.window_start = rc.window_start
       LEFT JOIN sp         ON sp.prefix = rc.prefix AND sp.origin_as = rc.origin_as
                           AND sp.fw = rc.window_start""",
]

# How many prefixes the same newly appeared leaker leaks in the same window.
# Chronic violators that merely spike are left out: a peer resetting its
# session re-announces a full table and inflates their count.
LEAK_SIZE_SQL = """
WITH n AS (SELECT window_start, leak_asn, count(DISTINCT prefix) AS n_prefixes
           FROM jc WHERE is_new_leak AND leaker_fresh GROUP BY 1, 2)
SELECT jc.window_start, jc.prefix, max(n.n_prefixes) AS fresh_leak_prefixes
FROM jc JOIN n USING (window_start, leak_asn)
WHERE jc.is_new_leak
GROUP BY 1, 2
"""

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
    count(*)                 FILTER (WHERE rpki_bad)                AS rpki_invalid_origin,
    list(DISTINCT origin_as) FILTER (WHERE rpki_bad)                AS rpki_invalid_origins,
    count(*)                 FILTER (WHERE violation)               AS valley_violations,
    list(DISTINCT leak_asn)  FILTER (WHERE is_new_leak)             AS new_leakers,
    count(DISTINCT peer_ip)  FILTER (WHERE is_new_leak)             AS new_leak_peers,
    min(as_path)             FILTER (WHERE is_new_leak)             AS leak_example_path,
    list(DISTINCT bogon_asn) FILTER (WHERE bogon_asn IS NOT NULL)   AS bogon_asns,
    min(as_path)             FILTER (WHERE bogon_asn IS NOT NULL)   AS bogon_example_path,
    min(as_path)             FILTER (WHERE is_new_origin)           AS hijack_example_path,
    list(DISTINCT origin_as) FILTER (WHERE is_sub)                  AS sub_origins,
    count(DISTINCT peer_ip)  FILTER (WHERE is_sub)                  AS sub_peers,
    min(cover_prefix)        FILTER (WHERE is_sub)                  AS cover_prefix,
    min(cover_origins)       FILTER (WHERE is_sub)                  AS cover_origins,
    bool_or(rpki_state = 'invalid') FILTER (WHERE is_sub)           AS sub_rpki_invalid,
    min(as_path)             FILTER (WHERE is_sub)                  AS sub_example_path
FROM jc
WHERE hash(prefix) % {slices} = {slice}
GROUP BY 1, 2
"""

EVIDENCE_COLUMNS = [
    "window_start", "prefix", "n_updates", "n_peers", "origins", "new_origins", "prior_origins",
    "new_origin_peers", "rpki_invalid_origin", "rpki_invalid_origins",
    "valley_violations", "new_leakers", "new_leak_peers", "leak_example_path",
    "bogon_asns", "bogon_example_path", "hijack_example_path",
    "sub_origins", "sub_peers", "cover_prefix", "cover_origins", "sub_rpki_invalid",
    "sub_example_path", "fresh_leak_prefixes", *OUTAGE_COLUMNS[2:],
]


def _batches(con, query: str):
    """
    Yield the result columns of ``query`` in batches of _BATCH rows.

    Staged in a numbered table and read back by id range, because the caller
    inserts results on the same connection between batches, which would
    invalidate an open streaming result.
    """
    con.execute(f"CREATE OR REPLACE TABLE _stage AS SELECT row_number() OVER () AS _i, * FROM ({query})")
    n = con.execute("SELECT count(*) FROM _stage").fetchone()[0]
    for lo in range(0, n, _BATCH):
        df = con.execute(f"SELECT * EXCLUDE (_i) FROM _stage WHERE _i > {lo} AND _i <= {lo + _BATCH}").df()
        yield [df[c].tolist() for c in df.columns]
    con.execute("DROP TABLE _stage")


def _path_verdicts(con, as_relationships) -> int:
    """Table ``paths``: only paths with a valley-free violation or a bogon ASN."""
    from src.enrichment.as_relationships import _parse_path, is_bogon_asn

    con.execute("CREATE OR REPLACE TABLE paths (as_path VARCHAR, leak_asn BIGINT, bogon_asn BIGINT)")
    n_paths = 0
    for paths in _batches(con, "SELECT DISTINCT as_path FROM src "
                               "WHERE update_type = 'A' AND as_path IS NOT NULL"):
        paths = paths[0]
        n_paths += len(paths)
        rows = []
        for p in paths:
            if as_relationships is not None:
                v = as_relationships.check_path(p)
                leak, bogon = v.leak_asn, v.bogon_asn
            else:
                leak, bogon = None, next((a for a in _parse_path(p) if is_bogon_asn(a)), None)
            if leak is not None or bogon is not None:
                rows.append((p, leak, bogon))
        if rows:
            chunk = pd.DataFrame(rows, columns=["as_path", "leak_asn", "bogon_asn"]).astype(
                {"leak_asn": "Int64", "bogon_asn": "Int64"})
            con.register("chunk", chunk)
            con.execute("INSERT INTO paths SELECT * FROM chunk")
            con.unregister("chunk")
    # The verdict cache would otherwise grow with every distinct path of the run.
    if as_relationships is not None:
        as_relationships._cache.clear()
    return n_paths


def _rpki_verdicts(con, rpki_validator) -> int:
    """Table ``roa_bad``: (prefix, origin) pairs that are RPKI invalid-origin."""
    con.execute("CREATE OR REPLACE TABLE roa_bad (prefix VARCHAR, origin_as VARCHAR)")
    if rpki_validator is None:
        return 0
    n_pairs = 0
    for prefixes, origins in _batches(con, "SELECT DISTINCT prefix, CAST(origin_as AS VARCHAR) "
                                           "FROM src WHERE update_type = 'A'"):
        n_pairs += len(prefixes)
        bad = [(p, o) for p, o in zip(prefixes, origins)
               if rpki_validator.validate_detailed(p, o)[1] == "invalid-origin"]
        if bad:
            con.register("chunk", pd.DataFrame(bad, columns=["prefix", "origin_as"]))
            con.execute("INSERT INTO roa_bad SELECT * FROM chunk")
            con.unregister("chunk")
    return n_pairs


def _net_key(prefix: str) -> tuple[int, int, int] | None:
    """(IP version, network as int, length); much faster than ipaddress."""
    try:
        addr, length = prefix.split("/")
        if ":" in addr:
            return 6, int.from_bytes(socket.inet_pton(socket.AF_INET6, addr), "big"), int(length)
        return 4, int.from_bytes(socket.inet_pton(socket.AF_INET, addr), "big"), int(length)
    except (ValueError, OSError, AttributeError):
        return None


def _subprefix_verdicts(con, t0, warmup: int, as_relationships, rpki_validator) -> int:
    """
    Table ``sp``: first announcements of a new prefix inside someone else's block.

    A prefix qualifies when it is first seen after the warm-up, the longest
    block around it was already announced, and no block around it was announced
    by the same AS or by a direct customer, provider or peer of it. Address
    holders split their own blocks and delegate parts to customers all day, so
    without those two exclusions the check would mostly find normal business.
    An announcement authorised by RPKI is never a candidate.
    """
    con.execute("""CREATE OR REPLACE TABLE sp (prefix VARCHAR, origin_as VARCHAR, fw TIMESTAMPTZ,
                   cover_prefix VARCHAR, cover_origins VARCHAR, rpki_state VARCHAR)""")
    if t0 is None:
        return 0
    start = t0.timestamp()
    index: dict[tuple[int, int, int], list] = {}
    fresh = []
    for prefixes, origins, seconds in _batches(
            con, "SELECT prefix, origin_as, CAST(epoch(fw) AS BIGINT) FROM fo"):
        for p, o, s in zip(prefixes, origins, seconds):
            key = _net_key(p)
            if key is None:
                continue
            index.setdefault(key, []).append((s, o))
            if s > start + warmup * 60:
                fresh.append((p, o, s, key))

    def related(a: str, b: str) -> bool:
        if as_relationships is None:
            return False
        try:
            return as_relationships.edge(int(a), int(b)) is not None
        except (TypeError, ValueError):
            return False

    rows = []
    for p, o, s, (ver, net, length) in fresh:
        if min(index[ver, net, length])[0] < s:
            continue                      # already routed: the new-origin check covers it
        bits = 32 if ver == 4 else 128
        cover = None
        for plen in range(length - 1, MIN_COVER_LENGTH[ver] - 1, -1):
            shift = bits - plen
            seen = index.get((ver, net >> shift << shift, plen))
            holders = {h for when, h in seen if when < s} if seen else None
            if not holders:
                continue
            if any(h == o or related(o, h) for h in holders):
                cover = None
                break
            if cover is None:
                addr = (net >> shift << shift).to_bytes(bits // 8, "big")
                family = socket.AF_INET if ver == 4 else socket.AF_INET6
                cover = (f"{socket.inet_ntop(family, addr)}/{plen}", " ".join(sorted(holders)))
        if cover is None:
            continue
        state = rpki_validator.validate_detailed(p, o)[0] if rpki_validator is not None else "not-found"
        if state != "valid":
            rows.append((p, o, s, *cover, state))
    if rows:
        con.register("chunk", pd.DataFrame(rows, columns=["p", "o", "s", "cp", "co", "st"]))
        con.execute("INSERT INTO sp SELECT p, o, to_timestamp(s), cp, co, st FROM chunk")
        con.unregister("chunk")
    return len(rows)


def build_prefix_evidence(
    source,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    as_relationships=None,
    rpki_validator=None,
) -> pd.DataFrame:
    """
    Compute rule evidence for every (window, prefix) where a check fires.

    source           : cleaned-record DataFrame, or a Parquet path/glob/list
    as_relationships : ASRelationships, or None to skip valley-free checks
                       (the bogon-ASN check needs no external data and always runs)
    rpki_validator   : RPKIValidator, or None to skip origin validation
    """
    is_df = isinstance(source, pd.DataFrame)
    with duckdb_util.connect(on_disk=not is_df) as con:
        if is_df:
            src = source.copy()
            src["timestamp"] = pd.to_datetime(src["timestamp"], utc=True)
            for col in ("origin_as", "peer_ip", "as_path"):
                if col not in src.columns:
                    src[col] = ""
            src["file_row_number"] = range(len(src))
            con.register("src_df", src)
            con.execute("CREATE TEMP VIEW src AS SELECT * FROM src_df")
        else:
            con.execute(f"CREATE TEMP VIEW src AS SELECT * FROM {duckdb_util.parquet_relation(source)}")

        n_paths = _path_verdicts(con, as_relationships)
        n_pairs = _rpki_verdicts(con, rpki_validator)

        W = f"time_bucket(INTERVAL '{int(window_minutes)} minutes', timestamp)"
        t0, t1 = con.execute(f"SELECT min({W}), max({W}) FROM src").fetchone()
        span_min = (t1 - t0).total_seconds() / 60 if t0 is not None else 0
        warmup = max(int(window_minutes), int(span_min * WARMUP_FRACTION))
        for i, stmt in enumerate(HISTORY_SQL):
            if i == 2:                    # needs fo, and cand below needs sp
                n_sub = _subprefix_verdicts(con, t0, warmup, as_relationships, rpki_validator)
            con.execute(stmt.format(
                W=W, t0=t0.isoformat() if t0 is not None else "1970-01-01T00:00:00+00:00",
                warmup=warmup, new_min=LEAK_NEW_MIN_PREFIXES,
                spike_min=LEAK_SPIKE_MIN_PREFIXES, spike_factor=LEAK_SPIKE_FACTOR,
            ))

        # Exact per slice: a (window, prefix) group never spans two slices.
        n_rows = con.execute("SELECT count(*) FROM jc").fetchone()[0]
        slices = max(1, -(-n_rows // EVIDENCE_ROWS_PER_SLICE))
        parts = [con.execute(EVIDENCE_SQL.format(slices=slices, slice=i)).df() for i in range(slices)]
        parts = [p for p in parts if len(p)] or parts[:1]
        out = pd.concat(parts, ignore_index=True).sort_values(["window_start", "prefix"],
                                                             ignore_index=True)
        logger.info("Evidence: aggregated %d records in %d slice(s)", n_rows, slices)
        prior = con.execute(PRIOR_ORIGINS_SQL).df()
        leak_size = con.execute(LEAK_SIZE_SQL).df()
        outages = find_outages(con, W)

    out = out.merge(prior, on=["window_start", "prefix"], how="left")
    out = out.merge(leak_size, on=["window_start", "prefix"], how="left")
    outages["window_start"] = outages["window_start"].astype(out["window_start"].dtype)
    out = out.merge(outages, on=["window_start", "prefix"], how="outer")
    out["outage_asn"] = out["outage_asn"].astype(object).where(out["outage_asn"].notna(), None)
    counts = ["n_updates", "n_peers", "new_origin_peers", "rpki_invalid_origin", "valley_violations",
              "new_leak_peers", "sub_peers", *OUTAGE_COLUMNS[3:]]
    out[counts] = out[counts].fillna(0)
    whole = [c for c in counts if c != "outage_excess"]
    out[whole] = out[whole].astype(int)
    out["fresh_leak_prefixes"] = out["fresh_leak_prefixes"].fillna(0).astype(int)
    out["sub_rpki_invalid"] = out["sub_rpki_invalid"].fillna(False).astype(bool)
    for col in ("origins", "new_origins", "prior_origins", "rpki_invalid_origins",
                "new_leakers", "bogon_asns", "sub_origins"):
        out[col] = out[col].apply(
            # Sorted: DISTINCT returns an arbitrary order, and fusion names the
            # first AS in the alert, which also determines the incident key.
            lambda v: sorted((str(x) for x in v), key=lambda x: (len(x), x))
            if isinstance(v, (list, tuple)) or hasattr(v, "__array__") else []
        )

    logger.info(
        "Evidence: %d prefix-windows from %d distinct paths, %d (prefix, origin) pairs "
        "(new-origin %d, sub-prefix %d, rpki-invalid %d, new-leak %d, bogon %d)",
        len(out), n_paths, n_pairs,
        int((out["new_origins"].str.len() > 0).sum()), n_sub,
        int((out["rpki_invalid_origin"] > 0).sum()),
        int((out["new_leakers"].str.len() > 0).sum()),
        int((out["bogon_asns"].str.len() > 0).sum()),
    )
    return out
