"""
src/features/extractor.py
==========================
BGP Feature Extraction and Engineering

Responsibility
--------------
Transform cleaned, structured BGP records into a machine-learning-ready
feature matrix.

Feature Design Philosophy
--------------------------
BGP anomalies manifest across multiple dimensions:
1. SPATIAL  — which prefixes and ASes are involved
2. TEMPORAL — how rapidly do routing changes occur
3. STRUCTURAL — what does the AS path look like

No single feature reliably detects all anomaly types. We extract a
comprehensive set and let the ML model determine what matters.

Feature Catalogue
-----------------

Route-level features (per BGP UPDATE record):
  as_path_length      : Number of AS hops. Long paths can indicate
                        route leaks; short paths for globally routed prefixes
                        can indicate hijacking (AS inserts itself close to origin).
  unique_as_count     : Number of distinct ASes in the path.
                        Loops/repeated ASes are BGP violations.
  origin_as           : The AS originating the prefix (last in AS_PATH).
                        Sudden changes in origin AS are a hijacking signal.
  has_as_loop         : Boolean. AS_PATH should never repeat an AS number
                        (loop detection is built into BGP, but anomalies occur).
  prefix_length       : CIDR length. Very specific prefixes (/24 and more
                        specific) can be used to "traffic engineer" a hijack,
                        because BGP prefers more-specific routes.

Time-window aggregated features (configurable window W minutes):
  announcement_count  : Total announcements in window W.
                        Bursts correlate with route flapping or hijacking events.
  withdrawal_count    : Total withdrawals in window W.
                        High withdrawals can indicate link failures or attacks.
  unique_prefix_count : Number of distinct prefixes seen in window.
  unique_origin_as_count : Number of distinct origin ASes.
                        A sudden spike may indicate a hijack affecting many prefixes.
  avg_as_path_length  : Average path length in window. Rises during leaks.
  max_as_path_length  : Maximum observed path length. Outlier detection signal.
  origin_change_count : Number of times origin AS changed for same prefix.
                        THIS IS A PRIMARY HIJACKING SIGNAL.
  path_change_count   : Number of AS_PATH changes for same prefix.
  avg_inter_update_s  : Mean time (seconds) between consecutive updates.
                        Very low values indicate route flapping.
  withdrawal_ratio    : withdrawals / (announcements + withdrawals).
                        High ratio during normal times is unusual.

Usage
-----
As a module:
    from src.features.extractor import BGPFeatureExtractor
    extractor = BGPFeatureExtractor(window_minutes=5)
    features_df = extractor.extract(clean_df)

From the command line:
    python -m src.features.extractor
"""

import sys
import logging
from pathlib import Path

import pandas as pd
import numpy as np

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_PROCESSED_DIR,
    DATA_FEATURES_DIR,
    DEFAULT_WINDOW_MINUTES,
    LOG_LEVEL,
    RANDOM_SEED,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


class BGPFeatureExtractor:
    """
    Extract and engineer features from cleaned BGP DataFrames.

    Parameters
    ----------
    window_minutes : Time window for aggregated features (default 5 min).
                     RIPE RIS update files are 5-minute intervals, so
                     this aligns naturally with the raw data cadence.
    """

    def __init__(
        self,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
        window_seconds: int | None = None,
    ):
        self.window_minutes = window_minutes
        self.window_seconds = window_seconds
        if window_seconds is not None:
            self._window_label = f"{window_seconds}s"
            self._window_delta = pd.Timedelta(seconds=window_seconds)
        else:
            self._window_label = f"{window_minutes}min"
            self._window_delta = pd.Timedelta(minutes=window_minutes)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def extract(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Full feature extraction pipeline.

        Parameters
        ----------
        df : Cleaned BGP DataFrame (output of BGPCleaner).

        Returns
        -------
        pd.DataFrame where each row is a time-window observation
        with all computed features.
        """
        if df.empty:
            logger.warning("Empty DataFrame passed to extractor.")
            return pd.DataFrame()

        logger.info(
            "Extracting features: %d records, window=%d min",
            len(df), self.window_minutes,
        )

        # Step 1: Record-level features
        df = self._extract_record_features(df)

        # Step 2: Time-window aggregated features
        window_df = self._extract_window_features(df)

        logger.info("Feature extraction complete: %d time-window observations.", len(window_df))
        return window_df

    def extract_record_level(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract only record-level features (no time-window aggregation).
        Useful when doing per-update analysis rather than windowed analysis.
        """
        return self._extract_record_features(df.copy())

    def save_features(self, df: pd.DataFrame, output_path: Path | str) -> Path:
        """Save feature DataFrame to Parquet."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(output_path, index=False, compression="snappy")
        logger.info("Saved features to %s (%d rows, %d cols)", output_path, len(df), len(df.columns))
        return output_path

    # ------------------------------------------------------------------
    # Step 1: Record-level features
    # ------------------------------------------------------------------

    def _extract_record_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Add per-record derived features."""
        df = df.copy()

        # AS path features
        df["unique_as_count"] = df["as_path"].apply(self.extract_unique_as_count)
        df["has_as_loop"]     = df["as_path"].apply(self.extract_has_as_loop)
        df["is_announce"]     = (df["update_type"] == "A").astype(int)
        df["is_withdraw"]     = (df["update_type"] == "W").astype(int)

        # Prefix features
        df["is_host_route"]  = (df["prefix_length"] == 32).astype(int)   # IPv4 /32
        df["is_very_specific"] = (df["prefix_length"] >= 25).astype(int) # /25 and more specific

        # Origin AS as integer (for numeric comparisons); keep original string too
        df["origin_as_int"] = pd.to_numeric(df["origin_as"], errors="coerce").fillna(-1).astype(int)

        return df

    # ------------------------------------------------------------------
    # Step 2: Time-window aggregated features
    # ------------------------------------------------------------------

    def _extract_window_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Aggregate per-record features into fixed time windows.

        The output DataFrame has one row per time window, with columns
        representing aggregate statistics over that window.

        This transforms the problem from "characterise each BGP message"
        to "characterise each time period" — which is more suitable for
        anomaly detection (the model learns what a normal 5-minute window
        looks like).
        """
        if "timestamp" not in df.columns:
            raise ValueError("DataFrame must have a 'timestamp' column.")

        # Ensure timestamp is timezone-aware UTC
        df = df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df = df.sort_values("timestamp")

        # Set timestamp as index for time-based grouping
        df_indexed = df.set_index("timestamp")
        grouper    = pd.Grouper(freq=self._window_label)

        rows: list[dict] = []

        for window_start, group in df_indexed.groupby(grouper):
            if group.empty:
                continue

            announcements = group[group["update_type"] == "A"]
            withdrawals   = group[group["update_type"] == "W"]
            n_ann         = len(announcements)
            n_wit         = len(withdrawals)
            n_total       = n_ann + n_wit

            # AS path lengths (announcements only — withdrawals have no path)
            path_lengths  = announcements["as_path_length"].dropna()

            row = {
                # Time window identifier
                "window_start":          window_start,
                "window_end":            window_start + self._window_delta,

                # Volume features
                "announcement_count":    n_ann,
                "withdrawal_count":      n_wit,
                "total_update_count":    n_total,
                "withdrawal_ratio":      n_wit / n_total if n_total > 0 else 0.0,

                # Prefix diversity
                "unique_prefix_count":   group["prefix"].nunique(),
                "unique_origin_as_count":announcements["origin_as"].nunique(),
                "unique_peer_count":     group["peer_as"].nunique(),

                # AS path statistics (announcements only)
                "avg_as_path_length":    float(path_lengths.mean()) if len(path_lengths) > 0 else 0.0,
                "max_as_path_length":    int(path_lengths.max())    if len(path_lengths) > 0 else 0,
                "min_as_path_length":    int(path_lengths.min())    if len(path_lengths) > 0 else 0,
                "std_as_path_length":    float(path_lengths.std())  if len(path_lengths) > 1 else 0.0,

                # Anomaly signals
                "as_loop_count":         int(group["has_as_loop"].sum()),
                "host_route_count":      int(group["is_host_route"].sum()),
                "very_specific_count":   int(group["is_very_specific"].sum()),

                # Change detection
                "origin_change_count":   self.calculate_origin_changes(group),
                "path_change_count":     self.calculate_path_changes(group),

                # Timing features
                "avg_inter_update_s":    self.calculate_avg_inter_update_time(group),
            }
            rows.append(row)

        if not rows:
            logger.warning("No time-window rows produced.")
            return pd.DataFrame()

        result = pd.DataFrame(rows)
        result = result.sort_values("window_start").reset_index(drop=True)
        return result

    # ------------------------------------------------------------------
    # Individual feature functions (public for testability)
    # ------------------------------------------------------------------

    @staticmethod
    def extract_as_path_length(as_path: str) -> int:
        """Return the number of AS hops in an AS_PATH string."""
        if not as_path or not isinstance(as_path, str):
            return 0
        parts = as_path.strip().split()
        return len(parts)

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
        Return True if the AS_PATH contains a repeated AS number.

        BGP SHOULD prevent loops via AS_PATH loop detection, but
        misconfigurations can still create repeated entries (AS prepending
        aside — prepending intentionally repeats your own AS).

        Note: AS prepending (e.g., "64500 64500 64500 64501") repeats the
        sending AS to influence route selection. We detect CROSS-AS loops
        only (different ASes appearing twice).
        """
        if not as_path or not isinstance(as_path, str):
            return False
        parts = as_path.strip().split()
        # Remove consecutive duplicates (prepending) first
        deduped = [parts[0]] if parts else []
        for p in parts[1:]:
            if p != deduped[-1]:
                deduped.append(p)
        # Check for any remaining duplicates (true loops)
        return len(deduped) != len(set(deduped))

    @staticmethod
    def calculate_origin_changes(group: pd.DataFrame) -> int:
        """
        Count prefix-origin pairs where origin AS changed within the window.

        Algorithm:
        For each unique prefix in the group, look at all distinct origin ASes
        announced. If more than one distinct origin AS appears → origin changed.

        This is a key hijacking signal: if AS999 suddenly announces a prefix
        that was previously announced by AS100, the origin changed.
        """
        if group.empty:
            return 0
        announces = group[group["update_type"] == "A"]
        if announces.empty:
            return 0

        changes = 0
        for prefix, pgroup in announces.groupby("prefix"):
            distinct_origins = pgroup["origin_as"].dropna().unique()
            if len(distinct_origins) > 1:
                changes += 1
        return changes

    @staticmethod
    def calculate_path_changes(group: pd.DataFrame) -> int:
        """
        Count prefix-path pairs where AS_PATH changed within the window.

        Multiple different paths to the same prefix within a short window
        can indicate:
        - Route optimisation (normal)
        - Path manipulation / injection (anomalous)
        The ML model will learn which patterns are normal.
        """
        if group.empty:
            return 0
        announces = group[group["update_type"] == "A"]
        if announces.empty:
            return 0

        changes = 0
        for prefix, pgroup in announces.groupby("prefix"):
            distinct_paths = pgroup["as_path"].dropna().unique()
            if len(distinct_paths) > 1:
                changes += 1
        return changes

    @staticmethod
    def calculate_avg_inter_update_time(group: pd.DataFrame) -> float:
        """
        Calculate mean time (seconds) between consecutive updates in the group.

        Very short inter-update times indicate route flapping:
        the same prefix is repeatedly announced and withdrawn.
        A value near 0 within a 5-minute window is a strong flapping signal.
        """
        if len(group) < 2:
            return 0.0
        times = group.index.sort_values()
        diffs = times.to_series().diff().dropna().dt.total_seconds()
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
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Extract features from the first available clean Parquet file.

    Run with:
        python -m src.features.extractor
    """
    extractor = BGPFeatureExtractor(window_minutes=DEFAULT_WINDOW_MINUTES)

    clean_files = sorted(DATA_PROCESSED_DIR.glob("*_clean.parquet"))
    if not clean_files:
        # Fall back to any parquet in processed/
        clean_files = sorted(DATA_PROCESSED_DIR.glob("*.parquet"))

    if not clean_files:
        print("\n⚠ No processed files found.")
        print("  Run `python -m src.parsing.bgp_parser` first.\n")
        sys.exit(1)

    df_clean = pd.read_parquet(clean_files[0])
    print(f"\n{'='*60}")
    print("  BGP Feature Extractor")
    print(f"{'='*60}")
    print(f"  Input     : {clean_files[0].name}")
    print(f"  Records   : {len(df_clean):,}")
    print(f"  Window    : {DEFAULT_WINDOW_MINUTES} minutes")
    print()

    features_df = extractor.extract(df_clean)

    if features_df.empty:
        print("  ✗ No features generated. Ensure the dataset has enough records.")
        sys.exit(1)

    print(f"  ✓ Time windows    : {len(features_df):,}")
    print(f"  ✓ Feature columns : {len(features_df.columns)}")
    print()
    print("  Feature statistics:")
    numeric_cols = features_df.select_dtypes(include=[np.number]).columns.tolist()
    print(features_df[numeric_cols].describe().round(2).to_string())

    out_path = DATA_FEATURES_DIR / f"features_w{DEFAULT_WINDOW_MINUTES}min.parquet"
    extractor.save_features(features_df, out_path)
    print(f"\n  ✓ Features saved to: {out_path}")
    print("\nNext step: run `python -m src.models.isolation_forest`")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
