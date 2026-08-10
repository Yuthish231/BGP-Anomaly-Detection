"""
src/ingestion/bgp_loader.py
============================
BGP Data Acquisition Module

Responsibility
--------------
Download and cache BGP MRT (Multi-threaded Routing Toolkit) update files
from public data sources: RIPE RIS and RouteViews.

Why these sources?
------------------
- RIPE RIS (Routing Information Service): Operated by RIPE NCC. Provides
  real-time and historical BGP update data collected from ~30 global
  collectors. Data is freely available in MRT format.
  URL: https://data.ris.ripe.net/

- RouteViews: Operated by the University of Oregon. Archives BGP routing
  tables and updates since 1997. Complementary geographic coverage to RIPE.
  URL: http://archive.routeviews.org/

MRT Format
----------
MRT (Multi-threaded Routing Toolkit) is the standard binary format for
archiving BGP routing protocol messages (RFC 6396). It encodes:
  - TABLE_DUMP_V2 — full routing table snapshots (RIBs)
  - BGP4MP         — incremental BGP UPDATE messages

We use BGP4MP update files for anomaly detection since we want to analyse
the stream of routing changes, not just the current table state.

File naming convention (RIPE RIS):
  updates.YYYYMMDD.HHMM.gz
  e.g., updates.20240101.0000.gz

Usage
-----
As a module:
    from src.ingestion.bgp_loader import BGPLoader
    loader = BGPLoader()
    path = loader.download_sample()

From the command line:
    python -m src.ingestion.bgp_loader
"""

import sys
import logging
import hashlib
from pathlib import Path
from datetime import datetime, timedelta, timezone

import requests
from tqdm import tqdm

# Add project root to sys.path when running as __main__
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_RAW_DIR,
    DATA_SAMPLES_DIR,
    RIPE_RIS_BASE_URL,
    LOG_LEVEL,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# RIPE RIS collector rrc00 is the "global" collector aggregating many peers.
# It is a good starting point because it has broad coverage.
DEFAULT_COLLECTOR = "rrc00"

# Start with one update file (~2-5 MB compressed) for development.
# Each file covers 5 minutes of BGP updates from all peers of the collector.
RIPE_RIS_UPDATE_TEMPLATE = "{base}/{collector}/{year}.{month:02d}/updates.{date}.{time}.gz"

# Known BGP events we can deliberately target for labelled analysis later:
KNOWN_BGP_EVENTS = {
    "youtube_hijack_2008": {
        "date":        "20080224",
        "description": "Pakistan Telecom (AS17557) hijacked YouTube (AS36561) prefixes",
        "collector":   "rrc00",
    },
    "cloudflare_outage_2022": {
        "date":        "20220621",
        "description": "Cloudflare BGP misconfiguration causing outage",
        "collector":   "rrc00",
    },
}


class BGPLoader:
    """
    Downloads and caches BGP MRT update files from RIPE RIS.

    The downloader:
    - Checks local cache before downloading (idempotent)
    - Saves raw files to data/raw/  (never modified after download)
    - Saves samples to data/samples/ for quick development iteration
    - Validates downloaded files with checksum logging
    """

    def __init__(
        self,
        collector: str = DEFAULT_COLLECTOR,
        raw_dir:     Path = DATA_RAW_DIR,
        samples_dir: Path = DATA_SAMPLES_DIR,
    ):
        self.collector   = collector
        self.raw_dir     = Path(raw_dir)
        self.samples_dir = Path(samples_dir)
        self.session     = requests.Session()
        self.session.headers.update({"User-Agent": "bgp-anomaly-detection/0.1 (research)"})

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def download_sample(
        self,
        date_str:   str | None = None,
        time_str:   str        = "0000",
        save_to:    str        = "samples",   # "raw" or "samples"
        event_name: str | None = None,
    ) -> Path:
        """
        Download a single BGP update file for development/testing.

        Parameters
        ----------
        date_str   : Date in YYYYMMDD format. Defaults to 7 days ago.
        time_str   : Time slot in HHMM format (RIPE files are every 5 min).
        save_to    : 'samples' for data/samples/, 'raw' for data/raw/.
        event_name : Optional key from KNOWN_BGP_EVENTS to target a
                     specific historical incident.

        Returns
        -------
        Path to the downloaded .gz file.
        """
        if event_name and event_name in KNOWN_BGP_EVENTS:
            event   = KNOWN_BGP_EVENTS[event_name]
            date_str = event["date"]
            logger.info("Targeting known BGP event: %s — %s", event_name, event["description"])

        if date_str is None:
            # Default: one week ago (recent enough, far enough to be archived)
            target_date = datetime.now(timezone.utc) - timedelta(days=7)
            date_str    = target_date.strftime("%Y%m%d")

        url      = self._build_url(date_str, time_str)
        dest_dir = self.samples_dir if save_to == "samples" else self.raw_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest     = dest_dir / f"updates.{date_str}.{time_str}.gz"

        if dest.exists():
            logger.info("Cache hit — skipping download: %s", dest)
            return dest

        logger.info("Downloading BGP update file from:\n  %s", url)
        return self._download(url, dest)

    def download_range(
        self,
        date_str:  str,
        start_hhmm: str = "0000",
        end_hhmm:   str = "2355",
        step_min:   int = 5,
    ) -> list[Path]:
        """
        Download a sequence of update files covering a date range.

        Parameters
        ----------
        date_str    : Date in YYYYMMDD format.
        start_hhmm  : Start time (HH:MM, 5-minute boundary).
        end_hhmm    : End time (HH:MM, 5-minute boundary).
        step_min    : Interval between files in minutes (RIPE = 5).

        Returns
        -------
        List of paths to downloaded files.
        """
        from datetime import time as dtime

        def _parse(t: str) -> int:
            """Convert HHMM string to minutes-since-midnight."""
            return int(t[:2]) * 60 + int(t[2:])

        start_m = _parse(start_hhmm)
        end_m   = _parse(end_hhmm)

        paths: list[Path] = []
        for offset in range(start_m, end_m + 1, step_min):
            hh, mm = divmod(offset, 60)
            slot   = f"{hh:02d}{mm:02d}"
            try:
                p = self.download_sample(date_str=date_str, time_str=slot, save_to="raw")
                paths.append(p)
            except requests.HTTPError as exc:
                logger.warning("Skipping %s %s — HTTP %s", date_str, slot, exc.response.status_code)
        return paths

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_url(self, date_str: str, time_str: str) -> str:
        year  = date_str[:4]
        month = date_str[4:6]
        return RIPE_RIS_UPDATE_TEMPLATE.format(
            base      = RIPE_RIS_BASE_URL,
            collector = self.collector,
            year      = year,
            month     = int(month),
            date      = date_str,
            time      = time_str,
        )

    def _download(self, url: str, dest: Path, max_retries: int = 3) -> Path:
        """Stream-download url to dest with retries, show progress, log SHA256."""
        for attempt in range(1, max_retries + 1):
            try:
                resp = self.session.get(url, stream=True, timeout=60)
                resp.raise_for_status()

                total   = int(resp.headers.get("Content-Length", 0))
                sha256  = hashlib.sha256()
                written = 0

                temp_dest = dest.with_suffix(".tmp")
                with open(temp_dest, "wb") as fh, tqdm(
                    total=total,
                    unit="B",
                    unit_scale=True,
                    desc=dest.name,
                    leave=True,
                ) as bar:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if chunk:
                            fh.write(chunk)
                            sha256.update(chunk)
                            bar.update(len(chunk))
                            written += len(chunk)

                if temp_dest.exists():
                    temp_dest.replace(dest)

                logger.info(
                    "Downloaded %s -> %s (%.1f KB, SHA256: %s...)",
                    url, dest, written / 1024, sha256.hexdigest()[:16],
                )
                return dest
            except Exception as exc:
                logger.warning("Download attempt %d/%d failed for %s: %s", attempt, max_retries, url, exc)
                if attempt == max_retries:
                    raise
                import time
                time.sleep(2 * attempt)
        return dest


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Quick development test: download a single BGP update file (sample).

    Run with:
        python -m src.ingestion.bgp_loader
    """
    loader = BGPLoader()

    print("\n" + "=" * 60)
    print("  BGP Data Loader — RIPE RIS")
    print("=" * 60)
    print(f"  Collector : {loader.collector}")
    print(f"  Output    : {loader.samples_dir}")
    print()

    # Download a small, recent sample file
    path = loader.download_sample()

    size_kb = path.stat().st_size / 1024
    print()
    print(f"  [OK] File saved  : {path}")
    print(f"  [OK] File size   : {size_kb:.1f} KB (compressed)")
    print()
    print("Next step: run `python -m src.parsing.bgp_parser`")
    print("=" * 60)


if __name__ == "__main__":
    main()
