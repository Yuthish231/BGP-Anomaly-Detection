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
        dedup:         bool = True,
    ):
        self.filter_bogons = filter_bogons
        self.drop_ipv6     = drop_ipv6
        self.dedup         = dedup
        self._bogon_networks = [
            ipaddress.ip_network(p, strict=False) for p in BOGON_PREFIXES_V4
        ]
        # Populated by clean(); satisfies the project requirement to track
        # total / valid / invalid / removed / duplicate counts.
        self.report: dict = {}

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
        self.report = {
            "input_records": n_input,
            "output_records": n_output,
            "duplicates_dropped": n_dupes,
            "removed_total": n_input - n_output,
            "retained_pct": round(100 * n_output / n_input, 2),
            "announcements": int((df["update_type"] == "A").sum()),
            "withdrawals": int((df["update_type"] == "W").sum()),
            "ipv6_records": int(df["is_ipv6"].sum()) if "is_ipv6" in df else 0,
            "unique_prefixes": int(df["prefix"].nunique()),
            "unique_origin_as": int(df.loc[df["origin_as"] != "", "origin_as"].nunique()),
            "unique_peers": int(df["peer_as"].nunique()),
            "time_start": str(df["timestamp"].min()) if n_output else None,
            "time_end": str(df["timestamp"].max()) if n_output else None,
        }
        logger.info(
            "Cleaning complete: %d -> %d records (%.1f%% retained, %d dropped; "
            "%d A / %d W / %d IPv6).",
            n_input, n_output, self.report["retained_pct"], n_input - n_output,
            self.report["announcements"], self.report["withdrawals"],
            self.report["ipv6_records"],
        )
        return df

    # ------------------------------------------------------------------
    # Private cleaning steps
    # ------------------------------------------------------------------

    def _drop_duplicates(self, df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
        """
        Remove records that are identical across every observable field.

        WHY THE KEY IS WIDE
        -------------------
        The original key was (timestamp, prefix, peer_as, update_type). That
        treats two announcements of the same prefix, from the same peer, in
        the same second, but WITH DIFFERENT AS PATHS, as duplicates and
        deletes one of them. Those are not duplicates — a path change is
        exactly the event this project is built to detect. On the first real
        dataset that key removed 8,722 of 50,000 records (17%), silently
        destroying path-change and flapping signal before feature extraction
        ever saw it.

        The key now includes as_path and peer_ip, so only records that agree
        on everything observable are collapsed.

        RESIDUAL LIMITATION (document this in the dissertation): MRT
        timestamps have one-second resolution. Two genuinely distinct but
        byte-identical announcements from one peer inside the same second
        are indistinguishable from a true duplicate, and one will be
        dropped. That undercounts AADup (duplicate announcement) flapping
        slightly. Set ``dedup=False`` to keep every record and measure the
        effect.
        """
        if not self.dedup:
            logger.info("Duplicate removal disabled — keeping all records.")
            return df, 0

        subset = [
            c for c in ["timestamp", "prefix", "peer_ip", "peer_as",
                        "update_type", "as_path"]
            if c in df.columns
        ]
        n_before = len(df)
        df = df.drop_duplicates(subset=subset)
        n_dropped = n_before - len(df)
        if n_dropped:
            logger.info(
                "Dropped %d exact-duplicate records (%.2f%%).",
                n_dropped, 100 * n_dropped / n_before,
            )
        return df, n_dropped

    def _validate_prefixes(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Validate CIDR prefix format and filter out malformed entries.

        Valid IPv4: /0 to /32
        Valid IPv6: /0 to /128
        """
        # Validate the DISTINCT prefixes and map the answer back over the
        # rows. A 5-minute rrc00 file holds ~400k records but only ~30k
        # distinct prefixes, so this is roughly a 13x reduction in calls to
        # ipaddress.ip_network — which is by far the most expensive
        # per-record operation in the cleaner.
        uniq = pd.Index(df["prefix"].dropna().unique())
        valid_lookup = {p: self._is_valid_prefix(p) for p in uniq}
        valid_mask = df["prefix"].map(valid_lookup).fillna(False)

        n_invalid = int((~valid_mask).sum())
        if n_invalid:
            logger.warning("Dropping %d records with invalid prefix format.", n_invalid)
        df = df[valid_mask].copy()

        # Address family. The parser already determines this; only recompute
        # when it is absent (e.g. data produced by an older run).
        if "is_ipv6" not in df.columns or df["is_ipv6"].isna().any():
            df["is_ipv6"] = df["prefix"].str.contains(":", regex=False)
        df["is_ipv6"] = df["is_ipv6"].astype(bool)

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
        """
        Add lightweight derived columns for EDA and feature engineering.

        Prefix-length classes are binned SEPARATELY per address family. A
        single set of IPv4-shaped bins is meaningless across both: a /32 is
        a single host in IPv4 but a large ISP allocation in IPv6, so lumping
        them into one "/25-32" bucket merges the most specific possible IPv4
        route with an ordinary IPv6 aggregate.
        """
        v4_bins = [0, 8, 16, 20, 24, 32]
        v4_labels = ["v4 /0-8", "v4 /9-16", "v4 /17-20", "v4 /21-24", "v4 /25-32"]
        v6_bins = [0, 32, 40, 48, 56, 128]
        v6_labels = ["v6 /0-32", "v6 /33-40", "v6 /41-48", "v6 /49-56", "v6 /57-128"]

        cls = pd.Series(pd.NA, index=df.index, dtype="object")
        is_v6 = df["is_ipv6"].astype(bool)
        if (~is_v6).any():
            cls.loc[~is_v6] = pd.cut(
                df.loc[~is_v6, "prefix_length"],
                bins=v4_bins, labels=v4_labels, right=True, include_lowest=True,
            ).astype(object)
        if is_v6.any():
            cls.loc[is_v6] = pd.cut(
                df.loc[is_v6, "prefix_length"],
                bins=v6_bins, labels=v6_labels, right=True, include_lowest=True,
            ).astype(object)
        df["prefix_length_class"] = cls.astype("category")

        # Temporal helpers for EDA (diurnal patterns in BGP churn are real
        # and are a source of false positives if a model never sees them).
        df["hour"] = df["timestamp"].dt.hour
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
    Clean every parsed Parquet file in data/processed/.

    Each file is cleaned independently and written alongside the input as
    ``<name>_clean.parquet``. Working file-by-file keeps peak memory at one
    file's worth of rows, which is what makes a multi-day dataset feasible.

    An aggregate cleaning report is written to
    ``data/processed/cleaning_report.json`` so the record accounting
    required by the project plan (total in, valid, invalid, removed,
    duplicates) is preserved rather than only logged.

    Run with:
        python -m src.preprocessing.cleaner
    """
    import json

    cleaner = BGPCleaner()

    parquet_files = [
        p for p in sorted(DATA_PROCESSED_DIR.glob("*.parquet"))
        if "_clean" not in p.stem
    ]
    if not parquet_files:
        print("\n[!] No parsed Parquet files found in data/processed/")
        print("    Run `python -m src.parsing.bgp_parser` first.\n")
        sys.exit(1)

    print("\n" + "=" * 66)
    print("  BGP Cleaner")
    print("=" * 66)
    print(f"  Files to clean : {len(parquet_files)}")
    print()

    reports: list[dict] = []
    for pf in parquet_files:
        out = DATA_PROCESSED_DIR / f"{pf.stem}_clean.parquet"
        if out.exists():
            print(f"  [skip] {out.name} already exists")
            continue

        df_raw = pd.read_parquet(pf)
        df_clean = cleaner.clean(df_raw)
        df_clean.to_parquet(out, index=False, compression="snappy")

        rep = {"file": pf.name, **cleaner.report}
        reports.append(rep)
        print(
            f"  [OK] {pf.name} -> {out.name} "
            f"({rep['input_records']:,} -> {rep['output_records']:,}, "
            f"{rep['announcements']:,}A / {rep['withdrawals']:,}W / "
            f"{rep['ipv6_records']:,} IPv6)"
        )

    if reports:
        totals = {
            "files": len(reports),
            "input_records": sum(r["input_records"] for r in reports),
            "output_records": sum(r["output_records"] for r in reports),
            "duplicates_dropped": sum(r["duplicates_dropped"] for r in reports),
            "announcements": sum(r["announcements"] for r in reports),
            "withdrawals": sum(r["withdrawals"] for r in reports),
            "ipv6_records": sum(r["ipv6_records"] for r in reports),
        }
        report_path = DATA_PROCESSED_DIR / "cleaning_report.json"
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump({"totals": totals, "per_file": reports}, fh, indent=2)

        print()
        print("  --- Totals -----------------------------------------------")
        for k, v in totals.items():
            print(f"  {k:<20}: {v:,}" if isinstance(v, int) else f"  {k:<20}: {v}")
        print(f"\n  [OK] Report written : {report_path}")

    print("\nNext step: run `python -m src.features.extractor`")
    print("=" * 66)


if __name__ == "__main__":
    main()
