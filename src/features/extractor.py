"""
src/features/extractor.py
==========================
BGP Feature Extraction and Engineering

Responsibility
--------------
Transform cleaned, structured BGP records into machine-learning-ready
feature matrices at two levels of granularity.

Why two levels
--------------
The original design produced a single feature row per time window,
aggregated over every prefix the collector saw. That is the right shape
for detecting large-scale INSTABILITY — worm outbreaks, mass withdrawals,
big leaks — and it matches the established literature (the 37-feature
collector-level formulation used by Al-Rousan & Trajkovic and its
descendants).

It is the wrong shape for detecting a PREFIX HIJACK. A hijack of one
prefix out of the ~8,000 active in a five-minute window moves a
collector-level average by a fraction of a percent. The signal is real but
it is averaged into nothing. This is a dilution problem, not a modelling
problem — no amount of tuning recovers information that aggregation has
already discarded.

So both are extracted:

  level="collector"  one row per (window)
                     -> instability, worms, mass withdrawal, big leaks
                     -> small dataset, cheap, matches prior work

  level="prefix"     one row per (window, prefix)
                     -> hijacks, MOAS conflicts, per-prefix flapping
                     -> large dataset, and each alert names a prefix,
                        which is what a dashboard and an operator need

The collector level answers "is something wrong right now?". The prefix
level answers "with what?". A dissertation that only has the first cannot
demonstrate hijack detection, which is the headline use case.

Implementation: DuckDB over Parquet
------------------------------------
The previous implementation iterated windows in Python and ran a nested
``groupby`` per prefix inside each window. That is O(n) interpreted work
per record. It was tolerable at 41k records; a single day of rrc00 is
~100M records and it would not finish.

Feature extraction is now a set of SQL aggregations executed by DuckDB,
which:
  - reads the Parquet directory directly, streaming and out-of-core, so
    a week of data does not need to fit in RAM;
  - runs vectorised and multi-threaded;
  - accepts a pandas DataFrame as a drop-in source for unit tests, so the
    same SQL is exercised in tests and in production.

Feature catalogue
-----------------
Record-level derivations (SQL, per update):

  path_len          Number of AS hops.
  uniq_as           Distinct ASes in the path.
  dedup_len         Path length after collapsing consecutive repeats.
  prepend_count     path_len - dedup_len. AS prepending is normal traffic
                    engineering, but extreme prepending is a known
                    hijack-visibility tactic.
  has_loop          dedup_len > uniq_as, i.e. an AS reappears
                    non-consecutively. A genuine protocol violation, as
                    distinct from prepending.
  is_very_specific  /25+ for IPv4, /49+ for IPv6.
  is_host_route     /32 for IPv4, /128 for IPv6.

  NOTE on address families: the previous implementation compared
  prefix_length against 25 and 32 unconditionally. Applied to IPv6 that is
  meaningless — a /32 IPv6 allocation is a large ISP block, not a host
  route, and essentially every IPv6 prefix is "more specific than /25".
  Since the parser now emits IPv6 (it previously dropped all of it), these
  thresholds had to become address-family aware or roughly 40% of records
  would be systematically mislabelled.

Update-taxonomy flags (per prefix+peer, via LAG) — after Labovitz et al.:

  aadup             A followed by A with an IDENTICAL path. Pathological
                    duplicate; strongly associated with route flapping.
  aadiff            A followed by A with a DIFFERENT path. A genuine path
                    change.
  awflip / waflip   Announce->Withdraw and Withdraw->Announce transitions.
                    Rapid alternation is the definition of flapping.

First-occurrence flags (first record over the whole dataset, via arg_min):

  new_prefix_origin First time this (prefix, origin AS) pair is seen.
                    The core hijack primitive: somebody new is claiming it.
  new_edge          First time this AS adjacency (ASx -> ASy) is seen.
                    Hijacks and leaks create AS-path edges that never
                    existed before. This detects the MainOne/Google class
                    of leak, where the origin AS stays perfectly legitimate
                    and origin-based features are silent.

  WARM-UP CAVEAT: in the first window everything is "first seen" by
  construction. ``drop_warmup=True`` (the default) discards the leading
  window so these features are not trivially saturated.

Collector-level aggregates add volume, address-family mix, Shannon entropy
over prefix/origin/peer distributions (concentration vs. spread — a hijack
of one prefix seen by many peers looks different from broad churn), AS-path
statistics, MOAS counts and inter-arrival timing.

Prefix-level aggregates add per-prefix origin/path/peer counts, a MOAS
flag, flap counts, and the same timing measures scoped to one prefix.

Usage
-----
    from src.features.extractor import BGPFeatureExtractor

    ex = BGPFeatureExtractor(window_minutes=5)
    collector_df = ex.extract("data/processed/*.parquet")
    prefix_df    = ex.extract_prefix_level("data/processed/*.parquet")

From the command line:
    python -m src.features.extractor
    python -m src.features.extractor --window 5min --level both
"""

import sys
import math
import logging
import argparse
from contextlib import contextmanager
from pathlib import Path

import pandas as pd
import numpy as np

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src import duckdb_util
from src.config import (
    FEATURE_ROWS_PER_SLICE,
    DATA_PROCESSED_DIR,
    DATA_FEATURES_DIR,
    DEFAULT_WINDOW_MINUTES,
    PREFIX_MIN_UPDATES_PER_WINDOW,
    LOG_LEVEL,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SQL: bounded-memory feature engine
# ---------------------------------------------------------------------------
# A day of rrc00 is ~95M records, and this machine may have only ~2 GB free.
# The work is therefore split so no step holds more than a slice of records:
#
#   prefix buckets   hash(prefix) % K. Everything that needs per-prefix
#                    history is exact inside a bucket: the LAG-based update
#                    taxonomy (partitioned by prefix+peer), first-seen
#                    (prefix, origin) pairs, MOAS and every prefix-level
#                    feature.
#   time chunks      ranges of windows. Every collector-level aggregate that
#                    needs no history (counts, distincts, entropy, path
#                    statistics) is exact inside a window.
#   whole run        AS-edge novelty, computed from DISTINCT paths only.
#
# Intermediate tables live in an on-disk DuckDB file (compressed), not in
# RAM. Paths travel through sorts as a 64-bit hash, never as strings/arrays.

# Per-record derivations, shared by every pass so the feature definitions
# cannot drift apart. {where} restricts the slice being processed.
_RECORD_CTE = """
WITH base AS (
    SELECT
        time_bucket(INTERVAL {window}, timestamp) AS window_start,
        timestamp,
        prefix,
        CAST(prefix_length AS INTEGER)            AS prefix_length,
        COALESCE(origin_as, '')                   AS origin_as,
        hash(COALESCE(as_path, ''))               AS path_h,
        update_type,
        CAST(peer_as AS VARCHAR)                  AS peer_as,
        COALESCE(CAST(peer_ip AS VARCHAR), '')    AS peer_ip,
        COALESCE(is_ipv6, contains(prefix, ':'))  AS is_ipv6,
        file_row_number                           AS seq,
        CASE
            WHEN as_path IS NULL OR as_path = '' THEN CAST([] AS VARCHAR[])
            ELSE str_split(as_path, ' ')
        END                                       AS path_arr
    FROM src
    WHERE {where}
),
derived AS (
    SELECT
        * EXCLUDE (path_arr),
        len(path_arr)                             AS path_len,
        len(list_distinct(path_arr))              AS uniq_as,
        -- Length after collapsing consecutive duplicates. Isolating
        -- prepending (consecutive) from looping (non-consecutive).
        CASE WHEN len(path_arr) = 0 THEN 0 ELSE
            len(list_filter(
                range(1, len(path_arr) + 1),
                lambda i: i = 1 OR path_arr[i] <> path_arr[i - 1]
            ))
        END                                       AS dedup_len
    FROM base
),
rec AS (
    SELECT
        *,
        (update_type = 'A')                       AS is_ann,
        (update_type = 'W')                       AS is_wdr,
        dedup_len - uniq_as > 0                   AS has_loop,
        path_len - dedup_len                      AS prepend_count,
        -- Address-family-aware prefix specificity
        CASE WHEN is_ipv6 THEN prefix_length >= 49 ELSE prefix_length >= 25 END
                                                  AS is_very_specific,
        CASE WHEN is_ipv6 THEN prefix_length = 128 ELSE prefix_length = 32 END
                                                  AS is_host_route
    FROM derived
)
"""

# One prefix bucket, with the update taxonomy. Scoped to one prefix as seen
# by one peer: mixing peers would invent transitions that no router saw.
_FLAGGED_SQL = "CREATE OR REPLACE TABLE flagged AS " + _RECORD_CTE + """
, sequenced AS (
    SELECT
        *,
        LAG(update_type) OVER w                   AS prev_type,
        LAG(path_h)      OVER w                   AS prev_path_h
    FROM rec
    -- MRT timestamps have 1-second resolution, so many records tie on
    -- timestamp. Without the file-order tiebreaker DuckDB orders ties
    -- arbitrarily and the flip/dup counts change from run to run.
    WINDOW w AS (PARTITION BY prefix, peer_ip ORDER BY timestamp, seq)
)
SELECT
    window_start, timestamp, prefix, prefix_length, origin_as, path_h,
    peer_as, is_ipv6, is_ann, is_wdr, path_len, prepend_count, has_loop,
    is_very_specific,
    (prev_type = 'A' AND update_type = 'A' AND prev_path_h =  path_h) AS aadup,
    (prev_type = 'A' AND update_type = 'A' AND prev_path_h <> path_h) AS aadiff,
    (prev_type = 'A' AND update_type = 'W')                           AS awflip,
    (prev_type = 'W' AND update_type = 'A')                           AS waflip
FROM sequenced
"""

# First occurrence of each (prefix, origin AS) pair anywhere in the run,
# counted only when that first record is an announcement. Exact per bucket
# because the pair contains the prefix.
_NEW_PO_SQL = """
CREATE OR REPLACE TABLE new_po AS
SELECT fw AS window_start, prefix, COUNT(*) AS n_new
FROM (
    SELECT prefix, origin_as,
           arg_min(window_start, timestamp) AS fw,
           arg_min(is_ann, timestamp)       AS first_is_ann
    FROM flagged
    GROUP BY prefix, origin_as
)
WHERE first_is_ann
GROUP BY fw, prefix
"""

# Collector-level quantities that need prefix history, summed over buckets.
_COLLECTOR_PART_SQL = """
SELECT
    f.window_start,
    f.dup, f.chg, f.aw, f.wa,
    COALESCE(m.moas, 0)  AS moas,
    COALESCE(m.multi, 0) AS multi,
    COALESCE(n.npo, 0)   AS npo
FROM (
    SELECT window_start,
           SUM(CASE WHEN aadup  THEN 1 ELSE 0 END) AS dup,
           SUM(CASE WHEN aadiff THEN 1 ELSE 0 END) AS chg,
           SUM(CASE WHEN awflip THEN 1 ELSE 0 END) AS aw,
           SUM(CASE WHEN waflip THEN 1 ELSE 0 END) AS wa
    FROM flagged GROUP BY window_start
) f
LEFT JOIN (
    -- Prefixes announced by more than one origin AS inside one window.
    -- A Multiple-Origin-AS conflict is the textbook hijack indicator
    -- (Zhao et al., 2001).
    SELECT window_start,
           COUNT(*) FILTER (WHERE n_origins > 1) AS moas,
           COUNT(*) FILTER (WHERE n_paths   > 1) AS multi
    FROM (
        SELECT window_start, prefix,
               COUNT(DISTINCT origin_as) AS n_origins,
               COUNT(DISTINCT path_h)    AS n_paths
        FROM flagged WHERE is_ann GROUP BY window_start, prefix
    )
    GROUP BY window_start
) m USING (window_start)
LEFT JOIN (
    SELECT window_start, SUM(n_new) AS npo FROM new_po GROUP BY window_start
) n USING (window_start)
"""

# Collector-level quantities that need no history: one time chunk at a time.
_COLLECTOR_BASE_SQL = _RECORD_CTE + """
SELECT
    window_start,

    -- Volume
    SUM(CASE WHEN is_ann THEN 1 ELSE 0 END)          AS announcement_count,
    SUM(CASE WHEN is_wdr THEN 1 ELSE 0 END)          AS withdrawal_count,
    COUNT(*)                                          AS total_update_count,

    -- Address family mix. Only measurable now that IPv6 is parsed.
    SUM(CASE WHEN is_ipv6 THEN 1 ELSE 0 END)         AS ipv6_update_count,

    -- Diversity
    COUNT(DISTINCT prefix)                            AS unique_prefix_count,
    COUNT(DISTINCT CASE WHEN is_ann THEN origin_as END) AS unique_origin_as_count,
    COUNT(DISTINCT peer_as)                           AS unique_peer_count,
    COUNT(DISTINCT CASE WHEN is_ann THEN path_h END)  AS unique_as_path_count,

    -- Shannon entropy of the update distribution. Low entropy means the
    -- window's churn is concentrated on a few prefixes/origins, which is
    -- what a targeted event looks like; high entropy means broad churn.
    COALESCE(entropy(prefix), 0.0)                    AS prefix_entropy,
    COALESCE(entropy(CASE WHEN is_ann THEN origin_as END), 0.0)
                                                      AS origin_as_entropy,
    COALESCE(entropy(peer_as), 0.0)                   AS peer_entropy,

    -- AS path statistics (announcements only: withdrawals carry no path)
    COALESCE(AVG(CASE WHEN is_ann THEN path_len END), 0.0) AS avg_as_path_length,
    COALESCE(MAX(CASE WHEN is_ann THEN path_len END), 0)   AS max_as_path_length,
    COALESCE(MIN(CASE WHEN is_ann THEN path_len END), 0)   AS min_as_path_length,
    COALESCE(STDDEV_POP(CASE WHEN is_ann THEN path_len END), 0.0)
                                                           AS std_as_path_length,
    COALESCE(AVG(CASE WHEN is_ann THEN uniq_as END), 0.0)  AS avg_unique_as_count,
    COALESCE(AVG(CASE WHEN is_ann THEN prepend_count END), 0.0)
                                                           AS avg_prepend_count,
    COALESCE(MAX(CASE WHEN is_ann THEN prepend_count END), 0)
                                                           AS max_prepend_count,

    -- Protocol / structural anomaly counts
    SUM(CASE WHEN has_loop THEN 1 ELSE 0 END)              AS as_loop_count,
    SUM(CASE WHEN is_host_route THEN 1 ELSE 0 END)         AS host_route_count,
    SUM(CASE WHEN is_very_specific THEN 1 ELSE 0 END)      AS very_specific_count,
    COALESCE(AVG(prefix_length), 0.0)                      AS avg_prefix_length,

    -- Edges traversed this window (consecutive pairs per path)
    SUM(CASE WHEN path_len >= 2 THEN path_len - 1 ELSE 0 END) AS as_edge_count,

    -- Timing: mean gap between consecutive updates in the window.
    COUNT(*)                                               AS _n,
    epoch(MAX(timestamp) - MIN(timestamp))                 AS _span_s
FROM rec
GROUP BY window_start
"""

# AS-path adjacency ("edge") novelty: an edge's first window is the earliest
# first window of any path that contains it, so only distinct paths need
# exploding into consecutive pairs.
_EDGE_SQL = """
CREATE OR REPLACE TABLE new_edges AS
WITH path_first AS (
    SELECT as_path, MIN(time_bucket(INTERVAL {window}, timestamp)) AS fw
    FROM src
    WHERE as_path IS NOT NULL AND as_path <> ''
    GROUP BY as_path
),
edges AS (
    SELECT fw, unnest(list_transform(
               range(1, len(p)), lambda i: p[i] || '>' || p[i + 1])) AS edge
    FROM (SELECT fw, str_split(as_path, ' ') AS p FROM path_first)
    WHERE len(p) >= 2
)
SELECT fw AS window_start, COUNT(*) AS new_as_edge_count
FROM (SELECT edge, MIN(fw) AS fw FROM edges GROUP BY edge)
GROUP BY fw
"""

_COLLECTOR_FINAL_SQL = """
SELECT
    w.window_start,
    w.window_start + INTERVAL {window}                     AS window_end,
    w.announcement_count,
    w.withdrawal_count,
    w.total_update_count,
    CASE WHEN w.total_update_count > 0
         THEN w.withdrawal_count::DOUBLE / w.total_update_count ELSE 0.0 END
                                                            AS withdrawal_ratio,
    w.ipv6_update_count,
    CASE WHEN w.total_update_count > 0
         THEN w.ipv6_update_count::DOUBLE / w.total_update_count ELSE 0.0 END
                                                            AS ipv6_ratio,
    w.unique_prefix_count,
    w.unique_origin_as_count,
    w.unique_peer_count,
    w.unique_as_path_count,
    w.prefix_entropy,
    w.origin_as_entropy,
    w.peer_entropy,
    w.avg_as_path_length,
    w.max_as_path_length,
    w.min_as_path_length,
    w.std_as_path_length,
    w.avg_unique_as_count,
    w.avg_prepend_count,
    w.max_prepend_count,
    w.as_loop_count,
    w.host_route_count,
    w.very_specific_count,
    w.avg_prefix_length,
    COALESCE(p.dup, 0)                                      AS dup_announcement_count,
    COALESCE(p.chg, 0)                                      AS path_change_count,
    COALESCE(p.aw, 0)                                       AS aw_flip_count,
    COALESCE(p.wa, 0)                                       AS wa_flip_count,
    COALESCE(p.npo, 0)                                      AS new_prefix_origin_count,
    COALESCE(p.moas, 0)                                     AS origin_change_count,
    COALESCE(p.multi, 0)                                    AS multipath_prefix_count,
    w.as_edge_count,
    COALESCE(e.new_as_edge_count, 0)                        AS new_as_edge_count,
    CASE WHEN w._n > 1 THEN w._span_s / (w._n - 1) ELSE 0.0 END
                                                            AS avg_inter_update_s,
    w.total_update_count::DOUBLE / {window_seconds}         AS updates_per_second
FROM coll_base w
LEFT JOIN (
    SELECT window_start, SUM(dup) AS dup, SUM(chg) AS chg, SUM(aw) AS aw,
           SUM(wa) AS wa, SUM(moas) AS moas, SUM(multi) AS multi, SUM(npo) AS npo
    FROM coll_part GROUP BY window_start
) p USING (window_start)
LEFT JOIN new_edges e USING (window_start)
"""

# ---------------------------------------------------------------------------
# Prefix-level aggregation (one bucket at a time)
# ---------------------------------------------------------------------------
_PREFIX_AGG_SQL = """
SELECT
    f.window_start,
    f.window_start + INTERVAL {window}                      AS window_end,
    f.prefix,
    ANY_VALUE(prefix_length)                                AS prefix_length,
    ANY_VALUE(is_ipv6)                                      AS is_ipv6,

    SUM(CASE WHEN is_ann THEN 1 ELSE 0 END)                 AS announcement_count,
    SUM(CASE WHEN is_wdr THEN 1 ELSE 0 END)                 AS withdrawal_count,
    COUNT(*)                                                 AS total_update_count,
    CASE WHEN COUNT(*) > 0
         THEN SUM(CASE WHEN is_wdr THEN 1 ELSE 0 END)::DOUBLE / COUNT(*)
         ELSE 0.0 END                                        AS withdrawal_ratio,

    -- Origin behaviour. n_origins > 1 within one window IS a MOAS conflict.
    COUNT(DISTINCT CASE WHEN is_ann THEN origin_as END)      AS unique_origin_as_count,
    (COUNT(DISTINCT CASE WHEN is_ann THEN origin_as END) > 1) AS is_moas,
    COALESCE(ANY_VALUE(n.n_new), 0)                          AS new_origin_count,

    -- Path behaviour
    COUNT(DISTINCT CASE WHEN is_ann THEN path_h END)         AS unique_as_path_count,
    COALESCE(AVG(CASE WHEN is_ann THEN path_len END), 0.0)   AS avg_as_path_length,
    COALESCE(MIN(CASE WHEN is_ann THEN path_len END), 0)     AS min_as_path_length,
    COALESCE(MAX(CASE WHEN is_ann THEN path_len END), 0)     AS max_as_path_length,
    COALESCE(STDDEV_POP(CASE WHEN is_ann THEN path_len END), 0.0)
                                                             AS std_as_path_length,
    COALESCE(MAX(CASE WHEN is_ann THEN prepend_count END), 0) AS max_prepend_count,
    SUM(CASE WHEN has_loop THEN 1 ELSE 0 END)                AS as_loop_count,

    -- Visibility: how many distinct peers reported this prefix. A hijack
    -- that only one peer sees is likely a local artefact; one that many
    -- peers see has propagated.
    COUNT(DISTINCT peer_as)                                  AS unique_peer_count,

    -- Flapping
    SUM(CASE WHEN aadup  THEN 1 ELSE 0 END)                  AS dup_announcement_count,
    SUM(CASE WHEN aadiff THEN 1 ELSE 0 END)                  AS path_change_count,
    SUM(CASE WHEN awflip THEN 1 ELSE 0 END)                  AS aw_flip_count,
    SUM(CASE WHEN waflip THEN 1 ELSE 0 END)                  AS wa_flip_count,

    ANY_VALUE(is_very_specific)                              AS is_very_specific,
    CASE WHEN COUNT(*) > 1
         THEN epoch(MAX(timestamp) - MIN(timestamp)) / (COUNT(*) - 1)
         ELSE 0.0 END                                        AS avg_inter_update_s
FROM flagged f
LEFT JOIN new_po n ON n.window_start = f.window_start AND n.prefix = f.prefix
GROUP BY f.window_start, f.prefix
HAVING COUNT(*) >= {min_updates}
"""


class BGPFeatureExtractor:
    """
    Extract engineered features from cleaned BGP records.

    Parameters
    ----------
    window_minutes : Aggregation window in minutes (default from config).
                     RIPE RIS publishes every 5 minutes, so 5 aligns with
                     the file cadence; 1 gives 5x the rows from the same
                     download and is usually the better trade for training.
    window_seconds : Overrides window_minutes for sub-minute windows.
                     Use only for diagnostics — at 5-second granularity a
                     "count per window" measures parser interleaving rather
                     than routing behaviour.
    drop_warmup    : Discard the first window, where every first-occurrence
                     feature is saturated by construction.
    """

    def __init__(
        self,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
        window_seconds: int | None = None,
        drop_warmup: bool = True,
        min_updates_per_prefix: int = PREFIX_MIN_UPDATES_PER_WINDOW,
    ):
        self.window_minutes = window_minutes
        self.window_seconds = window_seconds
        self.drop_warmup = drop_warmup
        self.min_updates_per_prefix = min_updates_per_prefix

        if window_seconds is not None:
            self._window_label = f"{window_seconds}s"
            self._interval = f"'{window_seconds} seconds'"
            self._window_secs = float(window_seconds)
            self._window_delta = pd.Timedelta(seconds=window_seconds)
        else:
            self._window_label = f"{window_minutes}min"
            self._interval = f"'{window_minutes} minutes'"
            self._window_secs = float(window_minutes * 60)
            self._window_delta = pd.Timedelta(minutes=window_minutes)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def extract(self, source) -> pd.DataFrame:
        """
        Collector-level features: one row per time window.

        Parameters
        ----------
        source : A cleaned pandas DataFrame, a path to a Parquet file, a glob
                 such as "data/processed/*.parquet", or a list of paths.
                 Parquet sources are read lazily by DuckDB in bounded slices.
        """
        return self.extract_both(source, levels=("collector",))[0]

    def extract_prefix_level(self, source) -> pd.DataFrame:
        """
        Prefix-level features: one row per (time window, prefix).

        Rows with fewer than ``min_updates_per_prefix`` updates in the
        window are dropped. A prefix announced once carries no behavioural
        signal, and including them would swamp the dataset with a huge mass
        of identical near-zero rows that an unsupervised model would then
        (correctly, but uselessly) treat as the definition of normal.
        """
        return self.extract_both(source, levels=("prefix",))[1]

    def extract_both(
        self, source, levels: tuple[str, ...] = ("collector", "prefix"),
    ) -> tuple[pd.DataFrame | None, pd.DataFrame | None]:
        """Both feature levels as DataFrames (None for a level not requested)."""
        out: dict[str, pd.DataFrame | None] = {"collector": None, "prefix": None}
        with self._session(source) as con:
            if con is None:
                return pd.DataFrame(), pd.DataFrame()
            for level, query in self._compute(con, levels).items():
                df = con.execute(query).df()
                logger.info("%s-level features: %d rows x %d columns (window=%s)",
                            level.capitalize(), len(df), len(df.columns), self._window_label)
                out[level] = df.reset_index(drop=True)
        return out["collector"], out["prefix"]

    def extract_to_parquet(
        self, source, collector_path: Path | str, prefix_path: Path | str,
    ) -> tuple[int, int]:
        """
        Both feature levels written straight to Parquet by DuckDB.

        The production path: a day of prefix-level features is ~6M rows, and
        round-tripping that through pandas would need more RAM than the
        extraction itself. Returns (collector_rows, prefix_rows).
        """
        counts = {}
        paths = {"collector": Path(collector_path), "prefix": Path(prefix_path)}
        with self._session(source) as con:
            if con is None:
                return 0, 0
            for level, query in self._compute(con, ("collector", "prefix")).items():
                dest = paths[level]
                dest.parent.mkdir(parents=True, exist_ok=True)
                con.execute(f"COPY ({query}) TO '{dest.as_posix()}' (FORMAT PARQUET, COMPRESSION SNAPPY)")
                counts[level] = con.execute(f"SELECT count(*) FROM final_{level}").fetchone()[0]
                logger.info("%s-level features: %d rows -> %s (window=%s)",
                            level.capitalize(), counts[level], dest.name, self._window_label)
        return counts["collector"], counts["prefix"]

    def extract_record_level(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Per-record derived columns, without any time aggregation.

        Retained for exploratory analysis and for the streaming detector,
        which needs the same per-record derivations applied one update at
        a time.
        """
        df = df.copy()
        as_path = df["as_path"].fillna("").astype(str)
        df["unique_as_count"] = as_path.map(self.extract_unique_as_count)
        df["has_as_loop"] = as_path.map(self.extract_has_as_loop)
        df["is_announce"] = (df["update_type"] == "A").astype(int)
        df["is_withdraw"] = (df["update_type"] == "W").astype(int)

        is_v6 = df["is_ipv6"] if "is_ipv6" in df.columns else df["prefix"].str.contains(":")
        is_v6 = is_v6.fillna(False).astype(bool)
        df["is_host_route"] = np.where(
            is_v6, df["prefix_length"] == 128, df["prefix_length"] == 32
        ).astype(int)
        df["is_very_specific"] = np.where(
            is_v6, df["prefix_length"] >= 49, df["prefix_length"] >= 25
        ).astype(int)

        df["origin_as_int"] = (
            pd.to_numeric(df["origin_as"], errors="coerce").fillna(-1).astype("int64")
        )
        return df

    def save_features(self, df: pd.DataFrame, output_path: Path | str) -> Path:
        """Save a feature DataFrame to Parquet."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(output_path, index=False, compression="snappy")
        logger.info(
            "Saved features to %s (%d rows, %d cols)",
            output_path, len(df), len(df.columns),
        )
        return output_path

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    @contextmanager
    def _session(self, source):
        """A DuckDB session with the source exposed as view ``src``."""
        if isinstance(source, pd.DataFrame):
            if source.empty:
                logger.warning("Empty DataFrame passed to extractor.")
                yield None
                return
            if "timestamp" not in source.columns:
                raise ValueError("DataFrame must have a 'timestamp' column.")
            with duckdb_util.connect(on_disk=False) as con:
                con.register("src_df", self._prepare_dataframe(source))
                con.execute("CREATE OR REPLACE TEMP VIEW src AS SELECT * FROM src_df")
                yield con
            return
        with duckdb_util.connect(on_disk=True) as con:
            con.execute(f"CREATE OR REPLACE TEMP VIEW src AS SELECT * FROM "
                        f"{duckdb_util.parquet_relation(source)}")
            yield con

    def _compute(self, con, levels) -> dict[str, str]:
        """
        Build final_<level> tables in the session; return a SELECT for each,
        sorted and with the warm-up window dropped.
        """
        fmt = {
            "window": self._interval,
            "window_seconds": self._window_secs,
            "min_updates": self.min_updates_per_prefix,
        }
        want_c, want_p = "collector" in levels, "prefix" in levels
        n = con.execute("SELECT count(*) FROM src").fetchone()[0]
        if n == 0:
            raise ValueError("Feature source contains no records.")

        # Prefix buckets: per-prefix history (taxonomy, first-seen, MOAS,
        # every prefix-level feature) is exact within a bucket.
        k = max(1, math.ceil(n / FEATURE_ROWS_PER_SLICE))
        for b in range(k):
            where = "true" if k == 1 else f"hash(prefix) % {k} = {b}"
            con.execute(_FLAGGED_SQL.format(where=where, **fmt))
            con.execute(_NEW_PO_SQL)
            if want_p:
                self._append(con, "prefix_part", _PREFIX_AGG_SQL.format(**fmt), first=b == 0)
            if want_c:
                self._append(con, "coll_part", _COLLECTOR_PART_SQL, first=b == 0)
            if k > 1:
                logger.info("Feature prefix bucket %d/%d done", b + 1, k)
        con.execute("DROP TABLE IF EXISTS flagged")
        con.execute("DROP TABLE IF EXISTS new_po")

        queries = {}
        if want_c:
            # Time chunks: history-free collector aggregates are exact per window.
            lo, hi = con.execute(
                f"SELECT min(time_bucket(INTERVAL {fmt['window']}, timestamp)), "
                f"max(time_bucket(INTERVAL {fmt['window']}, timestamp)) FROM src"
            ).fetchone()
            chunks = max(1, math.ceil(n / FEATURE_ROWS_PER_SLICE))
            step = (hi - lo) / chunks
            bucket = f"time_bucket(INTERVAL {fmt['window']}, timestamp)"
            for i in range(chunks):
                if chunks == 1:
                    where = "true"
                else:
                    a = (lo + step * i).isoformat()
                    where = f"{bucket} >= TIMESTAMPTZ '{a}'"
                    if i < chunks - 1:
                        where += f" AND {bucket} < TIMESTAMPTZ '{(lo + step * (i + 1)).isoformat()}'"
                self._append(con, "coll_base", _COLLECTOR_BASE_SQL.format(where=where, **fmt),
                             first=i == 0)
                if chunks > 1:
                    logger.info("Feature time chunk %d/%d done", i + 1, chunks)
            con.execute(_EDGE_SQL.format(**fmt))
            con.execute(f"CREATE OR REPLACE TABLE final_collector AS {_COLLECTOR_FINAL_SQL.format(**fmt)}")
            queries["collector"] = self._final_select(con, "final_collector", "window_start")
        if want_p:
            con.execute("CREATE OR REPLACE TABLE final_prefix AS SELECT * FROM prefix_part")
            queries["prefix"] = self._final_select(con, "final_prefix", "window_start, prefix")
        return queries

    @staticmethod
    def _append(con, table: str, query: str, first: bool) -> None:
        if first:
            con.execute(f"CREATE OR REPLACE TABLE {table} AS {query}")
        else:
            con.execute(f"INSERT INTO {table} {query}")

    def _final_select(self, con, table: str, order: str) -> str:
        """Drop the warm-up window from a final table; return a sorted SELECT."""
        if self.drop_warmup:
            n, first = con.execute(f"SELECT count(*), min(window_start) FROM {table}").fetchone()
            if n > 1:
                con.execute(f"DELETE FROM {table} WHERE window_start = ?", [first])
        return f"SELECT * FROM {table} ORDER BY {order}"

    @staticmethod
    def _prepare_dataframe(df: pd.DataFrame) -> pd.DataFrame:
        """Normalise a DataFrame so the SQL can rely on the columns it needs."""
        df = df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        for col, default in (
            ("prefix_length", 0),
            ("origin_as", ""),
            ("as_path", ""),
            ("peer_as", ""),
            ("peer_ip", ""),
        ):
            if col not in df.columns:
                df[col] = default
        if "is_ipv6" not in df.columns:
            df["is_ipv6"] = df["prefix"].astype(str).str.contains(":", regex=False)
        # Same tiebreaker the Parquet path gets from DuckDB: original row order.
        df["file_row_number"] = np.arange(len(df), dtype="int64")
        # DuckDB cannot read pandas categoricals reliably across versions.
        for col in df.columns:
            if isinstance(df[col].dtype, pd.CategoricalDtype):
                df[col] = df[col].astype(str)
        return df

    # ------------------------------------------------------------------
    # Individual feature functions (public for testability and reuse by
    # the streaming detector, which cannot use SQL)
    # ------------------------------------------------------------------

    @staticmethod
    def extract_as_path_length(as_path: str) -> int:
        """Return the number of AS hops in an AS_PATH string."""
        if not as_path or not isinstance(as_path, str):
            return 0
        return len(as_path.strip().split())

    @staticmethod
    def extract_origin_as(as_path: str) -> str:
        """Return the origin (last) AS in an AS_PATH string."""
        if not as_path or not isinstance(as_path, str):
            return ""
        parts = as_path.strip().split()
        return parts[-1] if parts else ""

    @staticmethod
    def extract_unique_as_count(as_path: str) -> int:
        """Return the number of DISTINCT AS numbers in an AS_PATH."""
        if not as_path or not isinstance(as_path, str):
            return 0
        return len(set(as_path.strip().split()))

    @staticmethod
    def extract_has_as_loop(as_path: str) -> bool:
        """
        Return True if the AS_PATH contains a NON-CONSECUTIVE repeated AS.

        AS prepending ("64500 64500 64500 64501") deliberately repeats the
        sending AS to make a path look longer and less attractive; it is
        routine traffic engineering, not an anomaly. A genuine loop is an
        AS that reappears after some other AS intervened. Collapsing
        consecutive duplicates first separates the two.
        """
        if not as_path or not isinstance(as_path, str):
            return False
        parts = as_path.strip().split()
        if not parts:
            return False
        deduped = [parts[0]]
        for p in parts[1:]:
            if p != deduped[-1]:
                deduped.append(p)
        return len(deduped) != len(set(deduped))

    @staticmethod
    def extract_prepend_count(as_path: str) -> int:
        """Number of AS hops that are consecutive repeats (prepends)."""
        if not as_path or not isinstance(as_path, str):
            return 0
        parts = as_path.strip().split()
        if not parts:
            return 0
        deduped = 1 + sum(1 for i in range(1, len(parts)) if parts[i] != parts[i - 1])
        return len(parts) - deduped

    @staticmethod
    def extract_as_edges(as_path: str) -> list[str]:
        """
        Return the consecutive AS adjacencies in a path, as "ASx>ASy".

        An AS-path edge that has never been observed before is one of the
        stronger hijack/leak indicators, and unlike origin-based features it
        still fires when the origin AS is legitimate.
        """
        if not as_path or not isinstance(as_path, str):
            return []
        parts = as_path.strip().split()
        return [f"{parts[i]}>{parts[i + 1]}" for i in range(len(parts) - 1)]

    @staticmethod
    def calculate_origin_changes(group: pd.DataFrame) -> int:
        """
        Count prefixes announced by more than one origin AS in the group.

        This is a MOAS (Multiple Origin AS) count. If AS999 announces a
        prefix previously originated by AS100, both appear in the window and
        the prefix is counted once.
        """
        if group.empty:
            return 0
        announces = group[group["update_type"] == "A"]
        if announces.empty:
            return 0
        origins = announces.groupby("prefix")["origin_as"].nunique(dropna=True)
        return int((origins > 1).sum())

    @staticmethod
    def calculate_path_changes(group: pd.DataFrame) -> int:
        """Count prefixes seen with more than one distinct AS_PATH."""
        if group.empty:
            return 0
        announces = group[group["update_type"] == "A"]
        if announces.empty:
            return 0
        paths = announces.groupby("prefix")["as_path"].nunique(dropna=True)
        return int((paths > 1).sum())

    @staticmethod
    def calculate_avg_inter_update_time(group: pd.DataFrame) -> float:
        """
        Mean seconds between consecutive updates in the group.

        Very short inter-update times indicate route flapping: the same
        prefix repeatedly announced and withdrawn.
        """
        if len(group) < 2:
            return 0.0
        times = (
            group.index.to_series()
            if isinstance(group.index, pd.DatetimeIndex)
            else group["timestamp"]
        )
        diffs = pd.to_datetime(times).sort_values().diff().dropna().dt.total_seconds()
        return float(diffs.mean()) if len(diffs) > 0 else 0.0

    @staticmethod
    def calculate_announcement_count(group: pd.DataFrame) -> int:
        """Count announcements in a group."""
        return int((group["update_type"] == "A").sum())

    @staticmethod
    def calculate_withdrawal_count(group: pd.DataFrame) -> int:
        """Count withdrawals in a group."""
        return int((group["update_type"] == "W").sum())


# ---------------------------------------------------------------------------
# Feature column groups, imported by the models and the evaluation code
# ---------------------------------------------------------------------------

COLLECTOR_FEATURES = [
    "announcement_count", "withdrawal_count", "total_update_count",
    "withdrawal_ratio", "ipv6_update_count", "ipv6_ratio",
    "unique_prefix_count", "unique_origin_as_count", "unique_peer_count",
    "unique_as_path_count",
    "prefix_entropy", "origin_as_entropy", "peer_entropy",
    "avg_as_path_length", "max_as_path_length", "min_as_path_length",
    "std_as_path_length", "avg_unique_as_count",
    "avg_prepend_count", "max_prepend_count",
    "as_loop_count", "host_route_count", "very_specific_count",
    "avg_prefix_length",
    "dup_announcement_count", "path_change_count",
    "aw_flip_count", "wa_flip_count",
    "new_prefix_origin_count", "origin_change_count", "multipath_prefix_count",
    "as_edge_count", "new_as_edge_count",
    "avg_inter_update_s", "updates_per_second",
]

PREFIX_FEATURES = [
    "prefix_length",
    "announcement_count", "withdrawal_count", "total_update_count",
    "withdrawal_ratio",
    "unique_origin_as_count", "new_origin_count",
    "unique_as_path_count",
    "avg_as_path_length", "min_as_path_length", "max_as_path_length",
    "std_as_path_length", "max_prepend_count", "as_loop_count",
    "unique_peer_count",
    "dup_announcement_count", "path_change_count",
    "aw_flip_count", "wa_flip_count",
    "avg_inter_update_s",
]


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.features.extractor",
        description="Extract ML features from parsed BGP Parquet files.",
    )
    ap.add_argument("--input", default=None,
                    help="Parquet file or glob (default: data/processed/*_clean.parquet, "
                         "falling back to data/processed/*.parquet).")
    ap.add_argument("--window", default=f"{DEFAULT_WINDOW_MINUTES}min",
                    help="Window size, e.g. 1min, 5min, 15min, 60min.")
    ap.add_argument("--level", default="both", choices=["collector", "prefix", "both"],
                    help="Aggregation level to produce.")
    args = ap.parse_args()

    if args.input:
        source = args.input
    else:
        clean = sorted(DATA_PROCESSED_DIR.glob("*_clean.parquet"))
        if clean:
            source = str(DATA_PROCESSED_DIR / "*_clean.parquet")
        else:
            source = str(DATA_PROCESSED_DIR / "*.parquet")

    if not sorted(Path(source).parent.glob(Path(source).name)):
        print(f"\n[!] No Parquet files matched: {source}")
        print("    Run `python -m src.parsing.bgp_parser` first.\n")
        sys.exit(1)

    minutes = int(args.window.replace("min", "")) if args.window.endswith("min") else None
    seconds = int(args.window.replace("s", "")) if args.window.endswith("s") and minutes is None else None
    ex = BGPFeatureExtractor(
        window_minutes=minutes or DEFAULT_WINDOW_MINUTES,
        window_seconds=seconds,
    )

    print("\n" + "=" * 66)
    print("  BGP Feature Extractor")
    print("=" * 66)
    print(f"  Input   : {source}")
    print(f"  Window  : {ex._window_label}")
    print(f"  Level   : {args.level}")
    print()

    if args.level in ("collector", "both"):
        cdf = ex.extract(source)
        if cdf.empty:
            print("  [!] No collector-level windows produced.")
        else:
            out = DATA_FEATURES_DIR / f"collector_w{ex._window_label}.parquet"
            ex.save_features(cdf, out)
            print(f"  [OK] Collector-level : {len(cdf):,} windows -> {out.name}")
            print(f"       Span            : {cdf.window_start.min()} .. {cdf.window_start.max()}")
            if len(cdf) < 50:
                print(f"\n  [!] Only {len(cdf)} windows. An unsupervised model fitted on this")
                print( "      cannot be evaluated meaningfully. Download more data:")
                print( "        python -m src.ingestion.bgp_loader --hours 24")

    if args.level in ("prefix", "both"):
        pdf = ex.extract_prefix_level(source)
        if pdf.empty:
            print("  [!] No prefix-level rows produced.")
        else:
            out = DATA_FEATURES_DIR / f"prefix_w{ex._window_label}.parquet"
            ex.save_features(pdf, out)
            print(f"  [OK] Prefix-level    : {len(pdf):,} prefix-windows -> {out.name}")
            print(f"       MOAS conflicts  : {int(pdf['is_moas'].sum()):,}")

    print("\nNext step: run `python -m src.models.isolation_forest`")
    print("=" * 66)


if __name__ == "__main__":
    main()
