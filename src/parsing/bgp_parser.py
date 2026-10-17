"""
src/parsing/bgp_parser.py
==========================
BGP MRT Update File Parser

Responsibility
--------------
Parse raw MRT-format BGP update files (downloaded by bgp_loader.py) into
a structured, flat pandas DataFrame suitable for feature engineering.

Parser backend selection
------------------------
Two backends are supported. The default is ``auto``, which prefers bgpkit
and silently falls back to mrtparse if the wheel is unavailable.

1. bgpkit  (pybgpkit-parser)                                    PREFERRED
   Python bindings over the Rust `bgpkit-parser` crate. Ships prebuilt
   `cp39-abi3` wheels including win_amd64, so there is no C/Rust toolchain
   requirement on Windows - the original blocker that ruled out PyBGPStream.
   - Correctly decodes IPv4 NLRI, IPv4 withdrawn routes, and the
     multiprotocol attributes MP_REACH_NLRI (14) / MP_UNREACH_NLRI (15)
     that carry all IPv6 announcements and withdrawals.
   - Exposes full path attributes: next_hop, communities, MED, LOCAL_PREF,
     ORIGIN, aggregator, and the resolved origin ASN set (AS_SET aware).
   - Roughly an order of magnitude faster than mrtparse.

2. mrtparse                                                     FALLBACK
   Pure Python, no binary dependency, works anywhere. Retained so the
   pipeline degrades gracefully, and as a cross-check oracle for tests.
   Slower, and its attribute coverage is thinner.

Why the backend was changed (measured, rrc00 updates.20260803.0000.gz)
----------------------------------------------------------------------
The original mrtparse implementation had two silent data-loss bugs:

  a) It read ``bgp_message['withdrawn']``. mrtparse actually names that key
     ``withdrawn_routes``, so the lookup always returned ``[]`` and EVERY
     withdrawal was dropped. ``withdrawal_count`` / ``withdrawal_ratio``
     were therefore structurally zero, and three of the engineered features
     were dead.
  b) It only read the ``nlri`` list, which by definition holds IPv4 routes.
     IPv6 is carried in MP_REACH_NLRI / MP_UNREACH_NLRI, so every IPv6
     update was dropped.

Combined with a 50,000-record development cap that was never lifted, the
pipeline saw 50,000 IPv4-announcement-only records spanning 38 seconds.
The same file actually contains:

    total elements     395,256
    announcements      367,883
    withdrawals         27,373   (previously 0)
    IPv6 elements      163,044   (previously 0)
    wall clock           ~10 s   (bgpkit, full file)

i.e. the model was being trained on ~13% of the data, biased towards
IPv4 announcements. Both mrtparse bugs are also fixed below so the
fallback path is correct, not merely present.

Output Schema (Raw Record)
--------------------------
  timestamp        datetime[UTC]  When the update was captured at the collector
  prefix           str            Announced/withdrawn NLRI ("1.2.3.0/24")
  prefix_length    int            CIDR prefix length (0-128)
  origin_as        str            Last AS in the AS_PATH (route originator)
  as_path          str            Full AS path, space separated
  as_path_length   int            Number of hops in AS_PATH
  update_type      str            'A' = Announce, 'W' = Withdraw
  collector        str            Collector ID (e.g. "rrc00")
  peer_as          str            AS number of the BGP peer that sent the update
  peer_ip          str            IP address of the BGP peer
  is_ipv6          bool           Address family of the prefix

Extended fields (bgpkit backend only; NA under the mrtparse fallback)
  next_hop         str            NEXT_HOP attribute
  origin_attr      str            ORIGIN: IGP / EGP / INCOMPLETE
  med              float          MULTI_EXIT_DISC
  local_pref       float          LOCAL_PREF
  communities      list[str]      BGP communities ("65000:100")
  aggr_asn         float          AGGREGATOR AS, if the route is aggregated
  n_origin_asns    int            Size of the origin ASN set; >1 means the
                                  AS_PATH ends in an AS_SET (aggregation)

Usage
-----
As a module:
    from src.parsing.bgp_parser import BGPParser
    parser = BGPParser(collector_id="rrc00")
    df = parser.parse_file(path_to_mrt_file)

From the command line:
    python -m src.parsing.bgp_parser
"""

import sys
import logging
from pathlib import Path
from typing import Iterator

import pandas as pd

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_SAMPLES_DIR,
    DATA_RAW_DIR,
    DATA_PROCESSED_DIR,
    PARSER_BACKEND,
    LOG_LEVEL,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# Core schema — always present, regardless of backend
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
    "is_ipv6",
]

# Extended schema — populated by the bgpkit backend only
EXTENDED_SCHEMA_COLUMNS = [
    "next_hop",
    "origin_attr",
    "med",
    "local_pref",
    "communities",
    "aggr_asn",
    "n_origin_asns",
]

FULL_SCHEMA_COLUMNS = RAW_SCHEMA_COLUMNS + EXTENDED_SCHEMA_COLUMNS

# Field order requested from bgpkit's tuple iterator. Tuple mode avoids
# building a Python dict per element, which matters at ~400k elements/file.
_BGPKIT_FIELDS = [
    "timestamp",
    "elem_type",
    "peer_ip",
    "peer_asn",
    "prefix",
    "as_path",
    "origin_asns",
    "next_hop",
    "origin",
    "med",
    "local_pref",
    "communities",
    "aggr_asn",
]


def _get_type_val(val) -> int | None:
    """
    Normalise an mrtparse "type" value to a plain int.

    mrtparse represents enumerated fields as single-entry dicts keyed by the
    numeric code, e.g. ``{2: 'UPDATE'}``, and occasionally as ``{'value': 2}``.
    """
    if isinstance(val, int):
        return val
    if isinstance(val, dict):
        if "value" in val:
            return val["value"]
        for k in val.keys():
            if isinstance(k, int):
                return k
    return None


def bgpkit_available() -> bool:
    """Return True if the pybgpkit-parser wheel is importable."""
    try:
        import pybgpkit_parser  # noqa: F401
        return True
    except ImportError:
        return False


def _parse_one(path: str, out: str, collector_id: str, backend: str) -> bool:
    """Process-pool worker: parse one MRT file and write its Parquet."""
    parser = BGPParser(collector_id=collector_id, backend=backend)
    df = parser.parse_file(path)
    if df.empty:
        logger.warning("No records in %s — not writing Parquet.", Path(path).name)
        return False
    parser.save_parsed(df, out)
    return True


class BGPParser:
    """
    Parse BGP MRT update files into a structured pandas DataFrame.

    Parameters
    ----------
    collector_id : Collector name recorded on every row (e.g. "rrc00").
                   When parsing a directory this is overridden per-file if
                   the path contains a recognisable collector directory.
    backend      : "auto" (default), "bgpkit", or "mrtparse".
                   "auto" uses bgpkit when importable, else mrtparse.

    The parser handles:
    - .gz / .bz2 compressed MRT files and plain MRT files
    - BGP4MP_MESSAGE and BGP4MP_MESSAGE_AS4 subtypes
    - IPv4 announcements (NLRI) and withdrawals (withdrawn_routes)
    - IPv6 announcements/withdrawals via MP_REACH_NLRI / MP_UNREACH_NLRI
    - AS_SET flattening (first member used, count retained in n_origin_asns)
    """

    def __init__(
        self,
        collector_id: str = "rrc00",
        backend: str = PARSER_BACKEND,
    ):
        self.collector_id = collector_id
        requested = (backend or "auto").lower()
        if requested not in {"auto", "bgpkit", "mrtparse"}:
            raise ValueError(f"Unknown parser backend: {backend!r}")

        if requested == "auto":
            self.backend = "bgpkit" if bgpkit_available() else "mrtparse"
            if self.backend == "mrtparse":
                logger.warning(
                    "pybgpkit-parser not installed — falling back to mrtparse. "
                    "Install it for IPv6/withdrawal coverage and ~10x throughput: "
                    "pip install pybgpkit-parser"
                )
        else:
            self.backend = requested
            if self.backend == "bgpkit" and not bgpkit_available():
                raise ImportError(
                    "backend='bgpkit' requested but pybgpkit-parser is not installed. "
                    "Run: pip install pybgpkit-parser"
                )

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
        path        : Path to a .gz / .bz2 / plain MRT file.
        max_records : Optional cap. Default None = parse the whole file.
                      Only set this for smoke tests; capping mid-file
                      truncates the time window and biases every downstream
                      temporal feature.

        Returns
        -------
        pd.DataFrame with columns defined in FULL_SCHEMA_COLUMNS.
        """
        path = Path(path)
        logger.info("Parsing MRT file (%s backend): %s", self.backend, path.name)

        if self.backend == "bgpkit":
            df = self._parse_file_bgpkit(path, max_records)
        else:
            df = self._parse_file_mrtparse(path, max_records)

        if df.empty:
            logger.warning("No records parsed from %s", path.name)
            return pd.DataFrame(columns=FULL_SCHEMA_COLUMNS)

        df = self._cast_types(df)
        logger.info(
            "Parsed %d records from %s (%d announcements, %d withdrawals, %d IPv6)",
            len(df),
            path.name,
            int((df["update_type"] == "A").sum()),
            int((df["update_type"] == "W").sum()),
            int(df["is_ipv6"].sum()),
        )
        return df

    def parse_directory(
        self,
        directory: Path | str,
        pattern: str = "*.gz",
        max_files: int | None = None,
        recursive: bool = True,
    ) -> pd.DataFrame:
        """
        Parse all MRT files under a directory and concatenate the results.

        Prefer :meth:`parse_to_parquet` for anything beyond a few files —
        concatenating a full day of updates in memory is not viable
        (a single 5-minute rrc00 file already yields ~400k rows).
        """
        directory = Path(directory)
        globber = directory.rglob if recursive else directory.glob
        files = sorted(globber(pattern))[:max_files]

        if not files:
            logger.warning("No files matching '%s' found in %s", pattern, directory)
            return pd.DataFrame(columns=FULL_SCHEMA_COLUMNS)

        dfs: list[pd.DataFrame] = []
        for f in files:
            try:
                dfs.append(self.parse_file(f))
            except Exception as exc:
                logger.error("Failed to parse %s: %s", f.name, exc)

        return (
            pd.concat(dfs, ignore_index=True)
            if dfs
            else pd.DataFrame(columns=FULL_SCHEMA_COLUMNS)
        )

    def parse_to_parquet(
        self,
        files: list[Path | str],
        output_dir: Path | str = DATA_PROCESSED_DIR,
        skip_existing: bool = True,
        workers: int = 1,
    ) -> list[Path]:
        """
        Parse many MRT files, writing ONE Parquet file per input file.

        This is the scalable ingestion path. Each MRT file is parsed,
        converted and released before the next is opened, so peak memory
        stays at roughly one file's worth of rows regardless of how many
        days of data are being processed. Downstream stages read the whole
        set back with DuckDB, which streams over the Parquet directory
        rather than materialising it.

        Returns the list of Parquet paths written (including skipped ones
        that already existed).
        """
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        written: list[Path] = []
        todo: list[tuple[Path, Path]] = []
        for f in files:
            f = Path(f)
            out = output_dir / (f.name.replace(".gz", "").replace(".bz2", "") + ".parquet")
            if skip_existing and out.exists():
                logger.info("Skipping (exists): %s", out.name)
                written.append(out)
            else:
                todo.append((f, out))

        if workers > 1 and len(todo) > 1:
            # One file per process: parsing is CPU-bound Python per record,
            # so threads would serialise on the GIL. Peak memory is one
            # file's rows per worker.
            from concurrent.futures import ProcessPoolExecutor, as_completed
            with ProcessPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(_parse_one, str(f), str(out), self.collector_id, self.backend): out
                    for f, out in todo
                }
                for i, fut in enumerate(as_completed(futures), 1):
                    out = futures[fut]
                    try:
                        if fut.result():
                            written.append(out)
                    except Exception as exc:
                        logger.error("Failed to parse %s: %s", out.name, exc)
                    if i % 10 == 0 or i == len(todo):
                        logger.info("Parsed %d/%d files", i, len(todo))
            return sorted(written)

        for f, out in todo:
            try:
                df = self.parse_file(f)
                if df.empty:
                    logger.warning("No records in %s — not writing Parquet.", f.name)
                    continue
                self.save_parsed(df, out)
                written.append(out)
            except Exception as exc:
                logger.error("Failed to parse %s: %s", f.name, exc)
        return written

    def save_parsed(self, df: pd.DataFrame, output_path: Path | str) -> Path:
        """Save a parsed DataFrame to Parquet format."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(output_path, index=False, compression="snappy")
        logger.info(
            "Saved parsed records to %s (%.1f KB)",
            output_path,
            output_path.stat().st_size / 1024,
        )
        return output_path

    # ------------------------------------------------------------------
    # Backend: bgpkit (preferred)
    # ------------------------------------------------------------------

    def _parse_file_bgpkit(
        self,
        path: Path,
        max_records: int | None,
    ) -> pd.DataFrame:
        """
        Parse via pybgpkit-parser using the batched tuple iterator.

        bgpkit already resolves MP_REACH_NLRI / MP_UNREACH_NLRI into ordinary
        elements, so IPv4 and IPv6, announcements and withdrawals all arrive
        through the same iterator with a uniform shape.
        """
        import pybgpkit_parser as bgpkit

        parser = bgpkit.Parser(url=str(path))
        batches: list[pd.DataFrame] = []
        total = 0

        for batch in parser.iter_tuple_batches(fields=_BGPKIT_FIELDS, batch_size=50_000):
            if max_records is not None and total + len(batch) > max_records:
                batch = batch[: max_records - total]
            if not batch:
                break
            batches.append(pd.DataFrame(batch, columns=_BGPKIT_FIELDS))
            total += len(batch)
            if max_records is not None and total >= max_records:
                break

        if not batches:
            return pd.DataFrame(columns=FULL_SCHEMA_COLUMNS)

        raw = pd.concat(batches, ignore_index=True)
        return self._shape_bgpkit_frame(raw, path)

    def _shape_bgpkit_frame(self, raw: pd.DataFrame, path: Path) -> pd.DataFrame:
        """Map bgpkit's field names onto the project schema (vectorised)."""
        df = pd.DataFrame(index=raw.index)

        df["timestamp"] = pd.to_datetime(raw["timestamp"], unit="s", utc=True)
        df["prefix"] = raw["prefix"].astype("string")

        # prefix_length is the CIDR suffix; splitting beats re-parsing the IP.
        df["prefix_length"] = (
            raw["prefix"].str.rsplit("/", n=1).str[-1].astype("int16")
        )
        # A colon can only appear in the address portion of an IPv6 prefix.
        df["is_ipv6"] = raw["prefix"].str.contains(":", regex=False)

        as_path = raw["as_path"].fillna("").astype("string")
        df["as_path"] = as_path
        # Hop count. str.split() on an empty string yields [""] -> len 1,
        # so mask empties back to 0 explicitly.
        hops = as_path.str.split().str.len().fillna(0).astype("int16")
        df["as_path_length"] = hops.where(as_path.str.len() > 0, 0)

        # Origin AS: last hop of the path. bgpkit also resolves origin_asns,
        # which differs from the last hop only when the path ends in an
        # AS_SET; we keep the set size so aggregation is still visible.
        df["origin_as"] = (
            as_path.str.rsplit(" ", n=1).str[-1].fillna("").astype("string")
        )
        df.loc[as_path.str.len() == 0, "origin_as"] = ""
        df["n_origin_asns"] = (
            raw["origin_asns"].apply(lambda v: len(v) if isinstance(v, list) else 0)
            .astype("int16")
        )

        df["update_type"] = raw["elem_type"].astype("string")
        df["collector"] = self._infer_collector(path)
        df["peer_as"] = raw["peer_asn"].astype("string")
        df["peer_ip"] = raw["peer_ip"].astype("string")

        # Extended attributes
        df["next_hop"] = raw["next_hop"].astype("string")
        df["origin_attr"] = raw["origin"].astype("string")
        df["med"] = pd.to_numeric(raw["med"], errors="coerce")
        df["local_pref"] = pd.to_numeric(raw["local_pref"], errors="coerce")
        df["communities"] = raw["communities"]
        df["aggr_asn"] = pd.to_numeric(raw["aggr_asn"], errors="coerce")

        return df[FULL_SCHEMA_COLUMNS]

    def _infer_collector(self, path: Path) -> str:
        """
        Derive the collector name from the file path when possible.

        The loader writes to ``data/raw/<collector>/updates.*.gz``, so the
        parent directory names the collector. Falls back to the value passed
        to the constructor for flat layouts.
        """
        parent = path.parent.name
        if parent.startswith("rrc") or parent.startswith("route-views"):
            return parent
        return self.collector_id

    # ------------------------------------------------------------------
    # Backend: mrtparse (fallback)
    # ------------------------------------------------------------------

    def _parse_file_mrtparse(
        self,
        path: Path,
        max_records: int | None,
    ) -> pd.DataFrame:
        records = list(self._iter_records(path, max_records))
        if not records:
            return pd.DataFrame(columns=FULL_SCHEMA_COLUMNS)
        df = pd.DataFrame(records)
        # Extended attributes are unavailable on this backend.
        for col in FULL_SCHEMA_COLUMNS:
            if col not in df.columns:
                df[col] = pd.NA
        return df[FULL_SCHEMA_COLUMNS]

    def _iter_records(
        self,
        path: Path,
        max_records: int | None,
    ) -> Iterator[dict]:
        """
        Yield raw record dicts from an MRT file using mrtparse.

        mrtparse yields MrtRecord objects whose ``.data`` dict differs by MRT
        type/subtype. We handle BGP4MP types carrying BGP UPDATE messages.
        """
        try:
            import mrtparse
        except ImportError:
            raise ImportError("mrtparse is not installed. Run: pip install mrtparse")

        count = 0
        try:
            reader = mrtparse.Reader(str(path))
            for mrt_entry in reader:
                if max_records and count >= max_records:
                    return
                try:
                    for rec in self._extract_from_entry(mrt_entry):
                        yield rec
                        count += 1
                        if max_records and count >= max_records:
                            return
                except Exception as exc:
                    # Skip malformed entries; debug level to avoid log noise.
                    logger.debug("Skipping malformed MRT entry: %s", exc)
                    continue
        except Exception as exc:
            logger.error("Error reading MRT file %s: %s", path, exc)
            raise

    def _extract_from_entry(self, entry) -> Iterator[dict]:
        """
        Extract record dicts from a single mrtparse MrtRecord.

        Covers all four NLRI carriers:
          nlri              -> IPv4 announcements
          withdrawn_routes  -> IPv4 withdrawals
          MP_REACH_NLRI     -> IPv6 (and other AFI) announcements
          MP_UNREACH_NLRI   -> IPv6 (and other AFI) withdrawals
        """
        data = entry.data
        if not hasattr(data, "get"):
            return

        bgp_msg = data.get("bgp_message")
        if bgp_msg is None or not hasattr(bgp_msg, "get"):
            return

        # Only BGP UPDATE messages (type 2)
        if _get_type_val(bgp_msg.get("type")) != 2:
            return

        timestamp_info = data.get("timestamp", 0)
        if isinstance(timestamp_info, dict):
            timestamp = list(timestamp_info.keys())[0] if timestamp_info else 0
        else:
            timestamp = timestamp_info
        ts = pd.Timestamp(int(timestamp), unit="s", tz="UTC")

        peer_ip = str(data.get("peer_ip", ""))
        peer_as = str(data.get("peer_as", ""))

        path_attrs = bgp_msg.get("path_attributes", [])
        as_path_str, origin_as = self._extract_as_path(path_attrs)
        mp_reach, mp_unreach = self._extract_mp_nlri(path_attrs)

        def _record(prefix_info: dict, update_type: str) -> dict | None:
            prefix, length = self._parse_prefix(prefix_info)
            if not prefix:
                return None
            announced = update_type == "A"
            return {
                "timestamp": ts,
                "prefix": prefix,
                "prefix_length": length,
                "origin_as": origin_as if announced else "",
                "as_path": as_path_str if announced else "",
                "as_path_length": len(as_path_str.split()) if announced and as_path_str else 0,
                "update_type": update_type,
                "collector": self.collector_id,
                "peer_as": peer_as,
                "peer_ip": peer_ip,
                "is_ipv6": ":" in prefix,
            }

        # IPv4 announcements
        for prefix_info in bgp_msg.get("nlri", []):
            rec = _record(prefix_info, "A")
            if rec:
                yield rec

        # IPv4 withdrawals.
        # NOTE: mrtparse names this key 'withdrawn_routes'. The previous
        # implementation looked up 'withdrawn', which silently yielded no
        # withdrawals at all.
        for prefix_info in bgp_msg.get("withdrawn_routes", []):
            rec = _record(prefix_info, "W")
            if rec:
                yield rec

        # IPv6 / multiprotocol announcements and withdrawals
        for prefix_info in mp_reach:
            rec = _record(prefix_info, "A")
            if rec:
                yield rec
        for prefix_info in mp_unreach:
            rec = _record(prefix_info, "W")
            if rec:
                yield rec

    @staticmethod
    def _extract_mp_nlri(path_attributes: list) -> tuple[list, list]:
        """
        Pull NLRI lists out of MP_REACH_NLRI (14) and MP_UNREACH_NLRI (15).

        These attributes are how BGP carries any address family other than
        IPv4 unicast (RFC 4760) — in practice, all IPv6 routing. Ignoring
        them drops roughly 40% of the updates at a well-connected collector.
        """
        reach: list = []
        unreach: list = []
        for attr in path_attributes:
            attr_type = _get_type_val(attr.get("type"))
            value = attr.get("value", {})
            if not isinstance(value, dict):
                continue
            if attr_type == 14:
                reach.extend(value.get("nlri", []))
            elif attr_type == 15:
                unreach.extend(value.get("withdrawn_routes", []))
        return reach, unreach

    @staticmethod
    def _extract_as_path(path_attributes: list) -> tuple[str, str]:
        """
        Extract AS_PATH string and origin AS from BGP path attributes.

        Returns (as_path_str, origin_as) where:
        - as_path_str is space-separated AS numbers ("1234 5678 9999")
        - origin_as is the last (rightmost) AS — the prefix originator

        AS_SETs (used in route aggregation) are flattened to their first
        member as a conservative approximation. This is an acknowledged
        simplification; the bgpkit backend additionally records the full
        origin-AS set size in ``n_origin_asns``.
        """
        as_path_parts: list[str] = []

        for attr in path_attributes:
            if _get_type_val(attr.get("type")) == 2:  # AS_PATH
                for segment in attr.get("value", []):
                    seg_type_val = _get_type_val(segment.get("type"))
                    as_nums = segment.get("value", [])
                    if seg_type_val == 1:  # AS_SET
                        logger.debug("AS_SET encountered — using first member")
                        if as_nums:
                            as_path_parts.append(str(as_nums[0]))
                    else:  # AS_SEQUENCE (normal case)
                        as_path_parts.extend(str(a) for a in as_nums)
                break

        as_path_str = " ".join(as_path_parts)
        origin_as = as_path_parts[-1] if as_path_parts else ""
        return as_path_str, origin_as

    @staticmethod
    def _parse_prefix(prefix_info: dict) -> tuple[str | None, int]:
        """
        Extract prefix string and length from an mrtparse prefix dict.

        mrtparse prefix structure:
          {'prefix': '1.2.3.0', 'length': 24}
          {'prefix': '2001:db8::', 'length': 32}
        """
        if not isinstance(prefix_info, dict):
            return None, 0
        prefix = prefix_info.get("prefix")
        length = int(prefix_info.get("length", 0))
        if not prefix:
            return None, 0
        return f"{prefix}/{length}", length

    @staticmethod
    def _cast_types(df: pd.DataFrame) -> pd.DataFrame:
        """Ensure correct dtypes on the parsed DataFrame."""
        df = df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        df["prefix_length"] = (
            pd.to_numeric(df["prefix_length"], errors="coerce").fillna(0).astype("int16")
        )
        df["as_path_length"] = (
            pd.to_numeric(df["as_path_length"], errors="coerce").fillna(0).astype("int16")
        )
        df["update_type"] = df["update_type"].astype("category")
        if "is_ipv6" in df.columns:
            df["is_ipv6"] = df["is_ipv6"].fillna(False).astype(bool)
        return df


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Parse every MRT file in data/raw/ (falling back to data/samples/) into
    per-file Parquet under data/processed/, then print a summary.

    Run with:
        python -m src.parsing.bgp_parser
    """
    parser = BGPParser()

    files = sorted(DATA_RAW_DIR.rglob("*.gz"))
    source = DATA_RAW_DIR
    if not files:
        files = sorted(DATA_SAMPLES_DIR.glob("*.gz"))
        source = DATA_SAMPLES_DIR

    if not files:
        print(
            "\n[!] No MRT files found in data/raw/ or data/samples/\n"
            "    Run `python -m src.ingestion.bgp_loader` first.\n"
        )
        sys.exit(1)

    print("\n" + "=" * 66)
    print("  BGP Parser")
    print("=" * 66)
    print(f"  Backend   : {parser.backend}")
    print(f"  Source    : {source}")
    print(f"  Files     : {len(files)}")
    print()

    written = parser.parse_to_parquet(files, output_dir=DATA_PROCESSED_DIR)

    print()
    print(f"  [OK] Parquet files written : {len(written)}")
    print(f"  [OK] Output directory      : {DATA_PROCESSED_DIR}")
    print("\nNext step: run `python -m src.preprocessing.cleaner`")
    print("=" * 66)


if __name__ == "__main__":
    main()
