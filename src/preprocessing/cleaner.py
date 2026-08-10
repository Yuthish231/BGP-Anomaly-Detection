"""
src/preprocessing/cleaner.py
=============================
BGP Data Cleaning and Preprocessing

Responsibility
--------------
Transform the raw parsed BGP DataFrame into a clean, analysis-ready
dataset. This is a critical step: garbage in → garbage out for ML.

Operations performed
--------------------
1. Drop duplicate records (same timestamp + prefix + peer + type)
2. Handle missing values — announce records missing origin_as are dropped;
   withdraw records intentionally have empty origin/path fields.
3. Validate prefix formats (IPv4 and IPv6 CIDR notation)
4. Filter out invalid prefix lengths (>32 for IPv4, >128 for IPv6)
5. Remove bogon/private prefixes if required
6. Sort by timestamp
7. Add derived columns: is_ipv6, prefix_length_class

Why clean before feature extraction?
-------------------------------------
Feature extraction operates on the processed data. If we compute
"average AS path length" on records with corrupted paths, the resulting
features would be meaningless. Cleaning ensures statistical validity.

The "never modify raw data" principle is upheld: this module reads from
data/processed/ and writes to data/processed/ with a distinct filename.
"""

import sys
import logging
import ipaddress
from pathlib import Path

import pandas as pd
import numpy as np

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import DATA_PROCESSED_DIR, LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Bogon (private/reserved) prefixes to optionally filter
# These should not appear in global BGP tables; their presence may indicate
# a misconfiguration or attempted leak.
# ---------------------------------------------------------------------------
BOGON_PREFIXES_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
    "255.255.255.255/32",
]


class BGPCleaner:
    """
    Clean and validate a parsed BGP DataFrame.

    Parameters
    ----------
    filter_bogons  : Remove private/reserved prefixes from the dataset.
                     Set False to keep bogons for anomaly research
                     (leaked bogon prefixes ARE themselves anomalies).
    drop_ipv6      : Drop IPv6 prefixes. Default False (keep both).
    """

    def __init__(
        self,
        filter_bogons: bool = False,
        drop_ipv6:     bool = False,
    ):
        self.filter_bogons = filter_bogons
        self.drop_ipv6     = drop_ipv6
        self._bogon_networks = [
            ipaddress.ip_network(p, strict=False) for p in BOGON_PREFIXES_V4
        ]

    def clean(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Apply full cleaning pipeline to a parsed BGP DataFrame.

        Parameters
        ----------
        df : Raw parsed BGP DataFrame (output of BGPParser).

        Returns
        -------
        Cleaned pd.DataFrame.
        """
        if df.empty:
            logger.warning("Received empty DataFrame — nothing to clean.")
            return df

        n_input = len(df)
        logger.info("Starting cleaning pipeline with %d records.", n_input)

        df = df.copy()

        # Step 1: Drop exact duplicates
        df, n_dupes = self._drop_duplicates(df)

        # Step 2: Parse and validate prefixes
        df = self._validate_prefixes(df)

        # Step 3: Handle missing values
        df = self._handle_missing(df)

        # Step 4: Optionally filter bogons
        if self.filter_bogons:
            df = self._filter_bogons(df)

        # Step 5: Optionally drop IPv6
        if self.drop_ipv6:
            n_before = len(df)
            df = df[~df["is_ipv6"]]
            logger.info("Dropped %d IPv6 records.", n_before - len(df))

        # Step 6: Sort by timestamp
        df = df.sort_values("timestamp").reset_index(drop=True)

        # Step 7: Add derived columns useful for EDA and features
        df = self._add_derived_columns(df)

        n_output = len(df)
        logger.info(
            "Cleaning complete: %d → %d records (%.1f%% retained, %d dropped).",
            n_input, n_output, 100 * n_output / n_input, n_input - n_output,
        )
        return df

    # ------------------------------------------------------------------
    # Private cleaning steps
    # ------------------------------------------------------------------

    def _drop_duplicates(self, df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
        """Remove identical BGP update records."""
        subset = ["timestamp", "prefix", "peer_as", "update_type"]
        n_before = len(df)
        df = df.drop_duplicates(subset=subset)
        n_dropped = n_before - len(df)
        if n_dropped:
            logger.info("Dropped %d duplicate records.", n_dropped)
        return df, n_dropped

    def _validate_prefixes(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Validate CIDR prefix format and filter out malformed entries.

        Valid IPv4: /0 to /32
        Valid IPv6: /0 to /128
        """
        valid_mask = df["prefix"].apply(self._is_valid_prefix)
        n_invalid  = (~valid_mask).sum()
        if n_invalid:
            logger.warning("Dropping %d records with invalid prefix format.", n_invalid)
        df = df[valid_mask].copy()

        # Detect IPv6
        df["is_ipv6"] = df["prefix"].apply(self._is_ipv6)

        # Validate prefix length against address family
        invalid_len = (
            (~df["is_ipv6"] & (df["prefix_length"] > 32)) |
            ( df["is_ipv6"] & (df["prefix_length"] > 128))
        )
        if invalid_len.sum():
            logger.warning("Dropping %d records with invalid prefix length.", invalid_len.sum())
            df = df[~invalid_len]

        return df

    def _handle_missing(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Handle missing values by type.

        - Announce records with missing origin_as: drop (cannot determine origin)
        - Withdraw records: origin_as and as_path are expected to be empty — keep
        - Missing peer_as: replace with 'UNKNOWN'
        """
        # Drop announces with no origin
        announce_no_origin = (df["update_type"] == "A") & (df["origin_as"].isna() | (df["origin_as"] == ""))
        if announce_no_origin.sum():
            logger.info("Dropping %d announce records with missing origin_as.", announce_no_origin.sum())
            df = df[~announce_no_origin]

        # Fill missing peer info
        df["peer_as"]  = df["peer_as"].fillna("UNKNOWN")
        df["peer_ip"]  = df["peer_ip"].fillna("UNKNOWN")
        df["as_path"]  = df["as_path"].fillna("")
        df["origin_as"]= df["origin_as"].fillna("")

        return df

    def _filter_bogons(self, df: pd.DataFrame) -> pd.DataFrame:
        """Remove private/reserved IPv4 prefixes."""
        def _is_bogon(prefix_str: str) -> bool:
            try:
                net = ipaddress.ip_network(prefix_str, strict=False)
                if net.version != 4:
                    return False
                return any(net.subnet_of(b) or net.supernet_of(b) for b in self._bogon_networks)
            except Exception:
                return False

        bogon_mask = df["prefix"].apply(_is_bogon)
        n_bogons   = bogon_mask.sum()
        if n_bogons:
            logger.info("Filtering %d bogon prefix records.", n_bogons)
        return df[~bogon_mask]

    def _add_derived_columns(self, df: pd.DataFrame) -> pd.DataFrame:
        """Add lightweight derived columns for EDA and feature engineering."""
        # Prefix length class (for binned analysis)
        df["prefix_length_class"] = pd.cut(
            df["prefix_length"],
            bins   = [0, 8, 16, 24, 32, 128],
            labels = ["/0-8", "/9-16", "/17-24", "/25-32", "/33+"],
            right  = True,
        )
        # Temporal helpers
        df["hour"]    = df["timestamp"].dt.hour
        df["weekday"] = df["timestamp"].dt.dayofweek

        return df

    # ------------------------------------------------------------------
    # Static helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _is_valid_prefix(prefix_str: str) -> bool:
        try:
            ipaddress.ip_network(prefix_str, strict=False)
            return True
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _is_ipv6(prefix_str: str) -> bool:
        try:
            return ipaddress.ip_network(prefix_str, strict=False).version == 6
        except Exception:
            return False


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Clean the first available processed Parquet file.

    Run with:
        python -m src.preprocessing.cleaner
    """
    cleaner = BGPCleaner()

    parquet_files = sorted(DATA_PROCESSED_DIR.glob("*.parquet"))
    if not parquet_files:
        print("\n⚠ No processed Parquet files found.")
        print("  Run `python -m src.parsing.bgp_parser` first.\n")
        sys.exit(1)

    for pf in parquet_files:
        if "_clean" in pf.stem:
            continue   # Already cleaned
        df_raw   = pd.read_parquet(pf)
        df_clean = cleaner.clean(df_raw)

        out = DATA_PROCESSED_DIR / f"{pf.stem}_clean.parquet"
        df_clean.to_parquet(out, index=False, compression="snappy")
        print(f"  [OK] Cleaned: {pf.name} -> {out.name} ({len(df_clean):,} records)")


if __name__ == "__main__":
    main()
