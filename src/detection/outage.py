"""
src/detection/outage.py
=======================
Outage detection from what each collector peer can still reach.

The first outage rule asked whether nearly all updates for a prefix in one
minute were withdrawals. On the 2021 Facebook outage it could not fire: when a
route disappears, routers announce ever longer backup paths before giving up
(path hunting), so announcements outnumber withdrawals exactly when the outage
happens. The rule also could not say which network was down, because a
withdrawal carries no origin.

This module follows the state instead of the message mix:

  1. For every (prefix, peer), was the last thing the peer said "announced" or
     "withdrawn"?
  2. A prefix is LOST in the window where at least LOST_SHARE of the peers
     heard so far say "withdrawn", they are at least MIN_FEED_SHARE of the
     collector's full-table peers, and most of them changed their mind within
     the last RAPID_MINUTES.
  3. Losses are attributed to the AS that last announced the prefix, and
     counted together with that AS's other losses in the same period.
  4. The count is compared with the AS's own earlier losses, because some
     networks drop and restore routes all day.

Update files never show a peer whose route did not change. A few peers
withdrawing a quiet prefix therefore looks like a total loss, which is why
step 2 compares with the number of full-table peers and not only with the
peers heard from.
"""

from __future__ import annotations

import logging

import pandas as pd

logger = logging.getLogger(__name__)

LOST_SHARE = 0.8
MIN_FEED_SHARE = 0.5
RAPID_MINUTES = 10
# The number of full-table peers is estimated from the most widely reported
# prefixes of each address family.
FULL_FEED_QUANTILE = 0.99
USUAL_FACTOR = 3.0
REPEAT_HOURS = 6
WARMUP_MINUTES = 30
# RIPE's routing beacons are announced and withdrawn on a fixed schedule so
# that researchers can observe exactly this behaviour.
BEACON_ASNS = {"12654"}

OUTAGE_ROWS_PER_SLICE = 3_000_000
OUTAGE_COLUMNS = ["window_start", "prefix", "outage_asn", "outage_peers", "outage_known",
                  "outage_prefixes", "outage_excess"]

# Peers that report on a globally visible prefix. Counting peers by how much
# they announce does not work: a single unstable peer can announce more in an
# hour than all others together.
_FEEDS_SQL = """
CREATE OR REPLACE TABLE feeds AS
SELECT v6, quantile_cont(n, {quantile}) AS n_full FROM (
    SELECT contains(prefix, ':') AS v6, prefix, count(DISTINCT CAST(peer_ip AS VARCHAR)) AS n
    FROM src GROUP BY 1, 2)
GROUP BY 1
"""

# Prefixes withdrawn by enough different peers to be lost at some point. This
# keeps the per-peer history below to a small part of the data.
_CANDIDATES_SQL = """
CREATE OR REPLACE TABLE ocand AS
SELECT w.prefix, f.n_full FROM (
    SELECT prefix, contains(prefix, ':') AS v6, count(DISTINCT CAST(peer_ip AS VARCHAR)) AS n
    FROM src WHERE update_type = 'W' GROUP BY 1, 2) w
JOIN feeds f USING (v6) WHERE w.n >= {feed} * f.n_full
"""

_LOST_SQL = """
WITH s AS (
    SELECT {W} AS w, s.prefix, CAST(s.peer_ip AS VARCHAR) AS peer_ip,
           arg_max(s.update_type, (s.timestamp, s.file_row_number)) AS st,
           arg_max(CAST(s.origin_as AS VARCHAR), (s.timestamp, s.file_row_number))
               FILTER (WHERE s.update_type = 'A' AND CAST(s.origin_as AS VARCHAR) <> '') AS origin
    FROM src s SEMI JOIN ocand o ON o.prefix = s.prefix
    WHERE hash(s.prefix) % {slices} = {slice}
    GROUP BY 1, 2, 3
),
d AS (
    SELECT w, prefix, st, origin,
           lag(st) OVER (PARTITION BY prefix, peer_ip ORDER BY w) AS prev
    FROM s
),
g AS (
    SELECT prefix, w,
           count(*) FILTER (WHERE prev IS NULL) AS new_peers,
           count(*) FILTER (WHERE st = 'W' AND prev IS DISTINCT FROM 'W')
               - count(*) FILTER (WHERE st = 'A' AND prev = 'W') AS more_down,
           mode(origin) AS origin
    FROM d GROUP BY 1, 2
),
c AS (
    SELECT prefix, w,
           sum(new_peers) OVER h AS known,
           sum(more_down) OVER h AS down,
           last_value(origin IGNORE NULLS) OVER h AS origin
    FROM g WINDOW h AS (PARTITION BY prefix ORDER BY w ROWS UNBOUNDED PRECEDING)
),
b AS (
    SELECT *, coalesce(last_value(down) OVER (
                  PARTITION BY prefix ORDER BY w
                  RANGE BETWEEN UNBOUNDED PRECEDING AND INTERVAL {rapid} MINUTE PRECEDING), 0) AS down_before
    FROM c
),
l AS (
    SELECT b.*, b.down >= {lost} * b.known AND b.down >= {feed} * o.n_full
                AND b.down - b.down_before >= {feed} * o.n_full AS lost
    FROM b JOIN ocand o USING (prefix)
)
SELECT w AS window_start, prefix, origin AS outage_asn, down AS outage_peers, known AS outage_known
FROM (SELECT *, lag(lost, 1, false) OVER (PARTITION BY prefix ORDER BY w) AS was_lost FROM l)
WHERE lost AND NOT was_lost
"""


def find_outages(con, W: str) -> pd.DataFrame:
    """
    One row per (window, prefix) in which a prefix became unreachable.

    ``con`` must have the records in a relation ``src`` with file_row_number; ``W`` is the SQL
    expression for the window start. ``outage_prefixes`` counts the prefixes
    of the same AS lost in the RAPID_MINUTES up to and including the window,
    so it uses nothing that was not known at that time.
    """
    con.execute(_FEEDS_SQL.format(quantile=FULL_FEED_QUANTILE))
    con.execute(_CANDIDATES_SQL.format(feed=MIN_FEED_SHARE))
    n_rows = con.execute("SELECT count(*) FROM src SEMI JOIN ocand USING (prefix)").fetchone()[0]
    if not n_rows:
        return pd.DataFrame(columns=OUTAGE_COLUMNS)
    slices = max(1, -(-n_rows // OUTAGE_ROWS_PER_SLICE))
    out = pd.concat([con.execute(_LOST_SQL.format(
        W=W.replace("timestamp", "s.timestamp"), slices=slices, slice=i, lost=LOST_SHARE, feed=MIN_FEED_SHARE, rapid=RAPID_MINUTES)).df()
        for i in range(slices)], ignore_index=True)
    out = out[out["outage_asn"].notna() & ~out["outage_asn"].isin(BEACON_ASNS)]
    n_lost = len(out)
    t0 = con.execute(f"SELECT min({W}) FROM src").fetchone()[0]
    out = _against_own_past(out.sort_values(["window_start", "prefix"]), pd.Timestamp(t0))
    out = out.sort_values(["window_start", "prefix"], ignore_index=True)
    logger.info("Outages: %d prefix losses, %d unusual for their AS (%d candidate records, %d slice(s))",
                n_lost, len(out), n_rows, slices)
    return out[OUTAGE_COLUMNS]


def _against_own_past(lost: pd.DataFrame, t0: pd.Timestamp) -> pd.DataFrame:
    """
    Compare each loss with what is usual for the same AS.

    Some networks, cloud providers above all, withdraw and restore customer
    routes all day. ``outage_excess`` is the number of prefixes lost together
    minus USUAL_FACTOR times the AS's earlier average per RAPID_MINUTES. Only
    earlier losses are used. Losses repeated within REPEAT_HOURS are dropped,
    as is the opening WARMUP_MINUTES, for which there is no past to compare.
    """
    since = lost["window_start"] - lost.groupby("prefix")["window_start"].shift()
    lost = lost[since.isna() | (since > pd.Timedelta(hours=REPEAT_HOURS))]
    span = pd.Timedelta(minutes=RAPID_MINUTES)
    parts = []
    for _, g in lost.groupby("outage_asn", sort=False):
        for w, rows in g.groupby("window_start"):
            elapsed = w - t0
            if elapsed < pd.Timedelta(minutes=WARMUP_MINUTES):
                continue
            near = g[(g["window_start"] > w - span) & (g["window_start"] <= w)]
            usual = int((g["window_start"] <= w - span).sum()) / max((elapsed - span) / span, 1.0)
            n = int(near["prefix"].nunique())
            parts.append(rows.assign(outage_prefixes=n, outage_excess=round(n - USUAL_FACTOR * usual, 2)))
    out = pd.concat(parts) if parts else lost.iloc[:0].assign(outage_prefixes=0, outage_excess=0.0)
    return out[out["outage_excess"] >= 1]
