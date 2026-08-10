"""
src/parsing/bgp_parser.py
==========================
BGP MRT Update File Parser

Responsibility
--------------
Parse raw MRT-format BGP update files (downloaded by bgp_loader.py) into
a structured, flat pandas DataFrame suitable for feature engineering.

Why mrtparse?
-------------
We evaluated three options:

1. PyBGPStream (libBGPStream)
   - Pros: Real-time capable, rich API, handles both RIBs and updates
   - Cons: Requires system-level C library compilation. On Windows this
     is a significant friction point with no official wheel. Not suitable
     for our initial phase.

2. pybgp (pure Python)
   - Pros: No C dependencies
   - Cons: Unmaintained (last commit 2017), incomplete attribute support

3. mrtparse (pure Python, actively maintained)
   - Pros: Pip-installable on all platforms, pure Python, supports
     TABLE_DUMP_V2 and BGP4MP, covers all standard BGP path attributes
   - Cons: Lower throughput than libBGPStream
   CHOSEN: ✓ Best for cross-platform development and initial research phase

Output Schema (Raw Record)
--------------------------
Each parsed BGP UPDATE message produces one record with these fields:

  timestamp        datetime   When the update was captured at the collector
  prefix           str        Announced/withdrawn NLRI (e.g. "1.2.3.0/24")
  prefix_length    int        CIDR prefix length (0-128)
  origin_as        str        Last AS in the AS_PATH (origin of the route)
  as_path          str        Full AS path as space-separated string
  as_path_length   int        Number of hops in AS_PATH
  update_type      str        'A' = Announce, 'W' = Withdraw
  collector        str        RIPE RIS collector ID (e.g. "rrc00")
  peer_as          str        AS number of the BGP peer that sent the update
  peer_ip          str        IP address of the BGP peer

Usage
-----
As a module:
    from src.parsing.bgp_parser import BGPParser
    parser = BGPParser()
    df = parser.parse_file(path_to_mrt_file)

From the command line:
    python -m src.parsing.bgp_parser
"""

import sys
import gzip
import logging
import io
from pathlib import Path
from typing import Iterator

import pandas as pd

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import DATA_SAMPLES_DIR, DATA_PROCESSED_DIR, LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# Raw record schema — column order matches output DataFrame
RAW_SCHEMA_COLUMNS = [
    "timestamp",
    "prefix",
    "prefix_length",
    "origin_as",
    "as_path",
    "as_path_length",
    "update_type",
    "collector",
    "peer_as",
    "peer_ip",
]


class BGPParser:
    """
    Parse BGP MRT update files into a structured pandas DataFrame.

    The parser handles:
    - .gz compressed MRT files (RIPE RIS default)
    - Plain MRT files
    - BGP4MP_MESSAGE and BGP4MP_MESSAGE_AS4 subtypes
    - Both Announce (NLRI) and Withdraw (Withdrawn Routes) messages
    - AS_SET flattening (rare, converts sets to single representative AS)
    """

    def __init__(self, collector_id: str = "rrc00"):
        self.collector_id = collector_id

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def parse_file(
        self,
        path: Path | str,
        max_records: int | None = None,
    ) -> pd.DataFrame:
        """
        Parse a single MRT update file into a DataFrame.

        Parameters
        ----------
        path        : Path to .gz or plain MRT file.
        max_records : Optional cap for development (None = all records).

        Returns
        -------
        pd.DataFrame with columns defined in RAW_SCHEMA_COLUMNS.
        """
        path = Path(path)
        logger.info("Parsing MRT file: %s", path.name)

        records: list[dict] = []
        for rec in self._iter_records(path, max_records):
            records.append(rec)

        if not records:
            logger.warning("No records parsed from %s", path.name)
            return pd.DataFrame(columns=RAW_SCHEMA_COLUMNS)

        df = pd.DataFrame(records, columns=RAW_SCHEMA_COLUMNS)
        df = self._cast_types(df)
        logger.info(
            "Parsed %d records (%d announcements, %d withdrawals) from %s",
            len(df),
            (df["update_type"] == "A").sum(),
            (df["update_type"] == "W").sum(),
            path.name,
        )
        return df

    def parse_directory(
        self,
        directory: Path | str,
        pattern:   str         = "*.gz",
        max_files: int | None  = None,
    ) -> pd.DataFrame:
        """
        Parse all MRT files in a directory and concatenate results.

        Parameters
        ----------
        directory : Directory containing MRT files.
        pattern   : Glob pattern to match files.
        max_files : Limit number of files (for development).

        Returns
        -------
        Combined pd.DataFrame.
        """
        directory = Path(directory)
        files     = sorted(directory.glob(pattern))[:max_files]

        if not files:
            logger.warning("No files matching '%s' found in %s", pattern, directory)
            return pd.DataFrame(columns=RAW_SCHEMA_COLUMNS)

        dfs: list[pd.DataFrame] = []
        for f in files:
            try:
                dfs.append(self.parse_file(f))
            except Exception as exc:
                logger.error("Failed to parse %s: %s", f.name, exc)

        return pd.concat(dfs, ignore_index=True) if dfs else pd.DataFrame(columns=RAW_SCHEMA_COLUMNS)

    def save_parsed(self, df: pd.DataFrame, output_path: Path | str) -> Path:
        """Save a parsed DataFrame to Parquet format."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(output_path, index=False, compression="snappy")
        logger.info("Saved parsed records to %s (%.1f KB)", output_path, output_path.stat().st_size / 1024)
        return output_path

    # ------------------------------------------------------------------
    # Private: MRT parsing
    # ------------------------------------------------------------------

    def _iter_records(
        self,
        path:        Path,
        max_records: int | None,
    ) -> Iterator[dict]:
        """
        Yield raw record dicts from an MRT file.

        mrtparse yields MrtRecord objects. Each record's data dict has
        different structure depending on the MRT type and subtype.
        We handle BGP4MP types which contain BGP UPDATE messages.
        """
        try:
            import mrtparse
        except ImportError:
            raise ImportError(
                "mrtparse is not installed. Run: pip install mrtparse"
            )

        count = 0
        try:
            reader = mrtparse.Reader(str(path))
            for mrt_entry in reader:
                if max_records and count >= max_records:
                    break

                try:
                    records = list(self._extract_from_entry(mrt_entry))
                    for rec in records:
                        yield rec
                        count += 1
                        if max_records and count >= max_records:
                            return
                except Exception as exc:
                    # Skip malformed entries; log at debug level to avoid noise
                    logger.debug("Skipping malformed MRT entry: %s", exc)
                    continue

        except Exception as exc:
            logger.error("Error reading MRT file %s: %s", path, exc)
            raise

    def _extract_from_entry(self, entry) -> Iterator[dict]:
        """
        Extract one or more record dicts from a single mrtparse MrtRecord.

        mrtparse entry structure (BGP4MP):
          entry.data = {
            'timestamp': int (Unix timestamp),
            'subtype':   {value: int, ...},
            'peer_ip':   str,
            'peer_as':   str | int,
            'bgp_message': {
              'type': {'value': 2, ...},   # 2 = UPDATE
              'nlri':      [...],           # announced prefixes
              'withdrawn': [...],           # withdrawn prefixes
              'path_attributes': [...]
            }
          }
        """
        data = entry.data

        # We only care about BGP4MP message types that contain UPDATE messages
        subtype_val = None
        if hasattr(data, 'get'):
            subtype_info = data.get('subtype', {})
            if isinstance(subtype_info, dict):
                subtype_val = subtype_info.get('value')

        bgp_msg = data.get('bgp_message') if hasattr(data, 'get') else None
        if bgp_msg is None:
            return

        # Only process BGP UPDATE messages (type 2)
        msg_type = bgp_msg.get('type', {})
        if isinstance(msg_type, dict) and msg_type.get('value') != 2:
            return

        timestamp = data.get('timestamp', 0)
        peer_ip   = str(data.get('peer_ip', ''))
        peer_as   = str(data.get('peer_as', ''))

        # Extract path attributes
        path_attrs = bgp_msg.get('path_attributes', [])
        as_path_str, origin_as = self._extract_as_path(path_attrs)

        # --- ANNOUNCE records (NLRI) ---
        for prefix_info in bgp_msg.get('nlri', []):
            prefix, length = self._parse_prefix(prefix_info)
            if prefix:
                yield {
                    "timestamp":      pd.Timestamp(timestamp, unit="s", tz="UTC"),
                    "prefix":         prefix,
                    "prefix_length":  length,
                    "origin_as":      origin_as,
                    "as_path":        as_path_str,
                    "as_path_length": len(as_path_str.split()) if as_path_str else 0,
                    "update_type":    "A",
                    "collector":      self.collector_id,
                    "peer_as":        peer_as,
                    "peer_ip":        peer_ip,
                }

        # --- WITHDRAW records ---
        for prefix_info in bgp_msg.get('withdrawn', []):
            prefix, length = self._parse_prefix(prefix_info)
            if prefix:
                yield {
                    "timestamp":      pd.Timestamp(timestamp, unit="s", tz="UTC"),
                    "prefix":         prefix,
                    "prefix_length":  length,
                    "origin_as":      "",   # Withdrawals have no path attributes
                    "as_path":        "",
                    "as_path_length": 0,
                    "update_type":    "W",
                    "collector":      self.collector_id,
                    "peer_as":        peer_as,
                    "peer_ip":        peer_ip,
                }

    def _extract_as_path(self, path_attributes: list) -> tuple[str, str]:
        """
        Extract AS_PATH string and origin AS from BGP path attributes.

        Returns (as_path_str, origin_as) where:
        - as_path_str is space-separated AS numbers ("1234 5678 9999")
        - origin_as is the last (rightmost) AS in the path (the prefix originator)

        AS_SETs (rare, used in aggregation) are represented as {AS1,AS2}.
        We take the first member of a SET as a conservative approximation
        and log a debug note. This is an acknowledged simplification.
        """
        as_path_parts: list[str] = []

        for attr in path_attributes:
            attr_type = attr.get('type', {})
            if isinstance(attr_type, dict) and attr_type.get('value') == 2:  # AS_PATH
                for segment in attr.get('value', []):
                    seg_type = segment.get('type', {})
                    seg_type_val = seg_type.get('value') if isinstance(seg_type, dict) else seg_type
                    as_nums = segment.get('value', [])

                    if seg_type_val == 1:  # AS_SET
                        # AS_SET is used in route aggregation; flatten to first member
                        logger.debug("AS_SET encountered — using first member as approximation")
                        if as_nums:
                            as_path_parts.append(str(as_nums[0]))
                    else:  # AS_SEQUENCE (normal case)
                        as_path_parts.extend(str(a) for a in as_nums)
                break

        as_path_str = " ".join(as_path_parts)
        origin_as   = as_path_parts[-1] if as_path_parts else ""
        return as_path_str, origin_as

    def _parse_prefix(self, prefix_info: dict) -> tuple[str | None, int]:
        """
        Extract prefix string and length from mrtparse prefix dict.

        mrtparse prefix structure:
          {'prefix': '1.2.3.0', 'length': 24}
        or
          {'prefix': '2001:db8::', 'length': 32}
        """
        if not isinstance(prefix_info, dict):
            return None, 0
        prefix = prefix_info.get("prefix")
        length = int(prefix_info.get("length", 0))
        if not prefix:
            return None, 0
        return f"{prefix}/{length}", length

    def _cast_types(self, df: pd.DataFrame) -> pd.DataFrame:
        """Ensure correct dtypes on the parsed DataFrame."""
        df["timestamp"]     = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        df["prefix_length"] = pd.to_numeric(df["prefix_length"], errors="coerce").fillna(0).astype(int)
        df["as_path_length"]= pd.to_numeric(df["as_path_length"], errors="coerce").fillna(0).astype(int)
        df["update_type"]   = df["update_type"].astype("category")
        return df


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Parse the first available sample file and display statistics.

    Run with:
        python -m src.parsing.bgp_parser
    """
    parser = BGPParser()

    # Find sample files
    sample_files = sorted(DATA_SAMPLES_DIR.glob("*.gz"))
    if not sample_files:
        print(
            "\n⚠ No sample files found in data/samples/\n"
            "  Run `python -m src.ingestion.bgp_loader` first.\n"
        )
        sys.exit(1)

    sample_file = sample_files[0]

    print("\n" + "=" * 60)
    print("  BGP Parser — mrtparse")
    print("=" * 60)
    print(f"  File      : {sample_file.name}")
    print()

    df = parser.parse_file(sample_file, max_records=50_000)

    if df.empty:
        print("  ✗ No records parsed. Check the file format.")
        sys.exit(1)

    # Display statistics
    print(f"  Records parsed    : {len(df):,}")
    print(f"  Announcements (A) : {(df['update_type']=='A').sum():,}")
    print(f"  Withdrawals   (W) : {(df['update_type']=='W').sum():,}")
    print(f"  Unique prefixes   : {df['prefix'].nunique():,}")
    print(f"  Unique origin ASes: {df['origin_as'].nunique():,}")
    print(f"  Unique peers      : {df['peer_as'].nunique():,}")
    print(f"  Time range        : {df['timestamp'].min()} → {df['timestamp'].max()}")
    print()
    print("  Sample records:")
    print(df[["timestamp","prefix","origin_as","as_path_length","update_type"]].head(5).to_string(index=False))

    # Save to processed/
    out_path = DATA_PROCESSED_DIR / f"{sample_file.stem}.parquet"
    saved    = parser.save_parsed(df, out_path)
    print(f"\n  ✓ Saved to: {saved}")
    print("\nNext step: run `python -m src.features.extractor`")
    print("=" * 60)


if __name__ == "__main__":
    main()
