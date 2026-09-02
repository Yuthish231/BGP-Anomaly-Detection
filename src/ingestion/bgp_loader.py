"""
src/ingestion/bgp_loader.py
============================
BGP Data Acquisition Module

Responsibility
--------------
Download and cache BGP MRT (Multi-threaded Routing Toolkit) update files
from public data sources: RIPE RIS and RouteViews.

Why a time-range downloader matters
-----------------------------------
This is the constraint that shapes the whole project. RIPE RIS publishes
one MRT file per collector per FIVE MINUTES. If features are aggregated
into 5-minute windows, then:

    1 downloaded file  ->  1 feature row

One row cannot train an anomaly detector, and it cannot be evaluated. The
original loader only fetched single files, which is why the first modelling
attempt had to shrink the window to 5 seconds to manufacture 8 rows out of
38 seconds of data — a workaround that destroys the temporal semantics of
every windowed feature (a 5-second "announcements per window" count is
noise, not behaviour).

Dataset sizing, for a 5-minute window:

    duration    files    5-min rows    1-min rows
    ---------------------------------------------
    1 hour         12            12            60
    24 hours      288           288         1,440
    7 days      2,016         2,016        10,080

A week of one collector is ~2,000 rows at 5-minute resolution and about
6-10 GB of raw MRT — comfortably enough to fit an unsupervised baseline and
still tractable on a laptop. That is the target this module is built for:
``download_range`` over datetimes, run concurrently, resumable, cached.

Data sources
------------
- RIPE RIS (Routing Information Service), RIPE NCC. ~20 active collectors,
  MRT updates every 5 minutes, gzip.
  https://data.ris.ripe.net/rrc00/YYYY.MM/updates.YYYYMMDD.HHMM.gz

- RouteViews, University of Oregon. Complementary geographic coverage,
  MRT updates every 15 minutes, bzip2. Useful as a second vantage point:
  an event visible from both collectors is far less likely to be a local
  artefact of one collector's peer set.
  https://archive.routeviews.org/<collector>/bgpdata/YYYY.MM/UPDATES/updates.YYYYMMDD.HHMM.bz2

MRT format
----------
MRT (RFC 6396) is the standard binary format for archiving BGP messages:
  - TABLE_DUMP_V2 — full routing table snapshots (RIBs)
  - BGP4MP        — incremental BGP UPDATE messages

We use BGP4MP update files: anomaly detection is about the stream of
routing *changes*, not the steady-state table.

Usage
-----
As a module:
    from src.ingestion.bgp_loader import BGPLoader
    loader = BGPLoader(collector="rrc00")
    paths  = loader.download_range("2026-08-03 00:00", "2026-08-04 00:00")

From the command line:
    python -m src.ingestion.bgp_loader --hours 24
    python -m src.ingestion.bgp_loader --start 2026-08-03 --end 2026-08-04
    python -m src.ingestion.bgp_loader --event facebook_outage_2021 --pad-hours 3
"""

import sys
import json
import logging
import hashlib
import argparse
from pathlib import Path
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from tqdm import tqdm

# Add project root to sys.path when running as __main__
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_RAW_DIR,
    DATA_SAMPLES_DIR,
    RIPE_RIS_BASE_URL,
    ROUTEVIEWS_BASE_URL,
    DEFAULT_COLLECTOR,
    DOWNLOAD_WORKERS,
    LOG_LEVEL,
)
from src.labeling.incidents import KNOWN_BGP_EVENTS

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Source definitions
# ---------------------------------------------------------------------------

# RIPE RIS emits an update file every 5 minutes; RouteViews every 15.
SOURCE_CADENCE_MINUTES = {"ris": 5, "routeviews": 15}
SOURCE_EXTENSION = {"ris": "gz", "routeviews": "bz2"}


class BGPLoader:
    """
    Download and cache BGP MRT update files.

    Parameters
    ----------
    collector : Collector name. RIPE names look like "rrc00".."rrc26";
                RouteViews names look like "route-views2", "route-views.linx".
    source    : "ris" or "routeviews". Inferred from the collector name
                when left as None.
    raw_dir   : Root for downloaded files. Files land in
                ``<raw_dir>/<collector>/`` so multiple collectors can be
                held side by side without filename collisions.

    Behaviour
    ---------
    - Idempotent: an existing, non-empty file is never re-downloaded.
    - Atomic: bytes go to ``<name>.tmp`` and are renamed only on success,
      so an interrupted run cannot leave a truncated file that later looks
      like a valid cache hit.
    - Resumable: re-running the same range fills in only what is missing.
    - Recorded: every download appends to a manifest with SHA256, size and
      URL, satisfying the project's reproducibility requirement that the
      exact dataset can be identified and re-fetched.
    """

    def __init__(
        self,
        collector: str = DEFAULT_COLLECTOR,
        source: str | None = None,
        raw_dir: Path = DATA_RAW_DIR,
        samples_dir: Path = DATA_SAMPLES_DIR,
        workers: int = DOWNLOAD_WORKERS,
    ):
        self.collector = collector
        self.source = source or self._infer_source(collector)
        if self.source not in SOURCE_CADENCE_MINUTES:
            raise ValueError(f"Unknown source {self.source!r}; use 'ris' or 'routeviews'.")

        self.raw_dir = Path(raw_dir) / collector
        self.samples_dir = Path(samples_dir)
        self.workers = max(1, workers)

        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.raw_dir / "manifest.jsonl"

        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "bgp-anomaly-detection/0.2 (MSc research; contact via repo)"}
        )

    @staticmethod
    def _infer_source(collector: str) -> str:
        return "routeviews" if collector.startswith("route-views") else "ris"

    @property
    def cadence_minutes(self) -> int:
        return SOURCE_CADENCE_MINUTES[self.source]

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def download_range(
        self,
        start: datetime | str,
        end: datetime | str,
        skip_missing: bool = True,
    ) -> list[Path]:
        """
        Download every update file whose timestamp falls in [start, end).

        Parameters
        ----------
        start, end   : datetimes, or strings parseable by pandas
                       ("2026-08-03", "2026-08-03 14:30"). Naive values are
                       interpreted as UTC — BGP archives are UTC throughout.
        skip_missing : Log and continue past 404s. Archives do have gaps
                       (collector outages); aborting the whole run over one
                       missing 5-minute slot is rarely what you want.

        Returns
        -------
        Sorted list of local paths that exist after the run.
        """
        start = self._to_utc(start)
        end = self._to_utc(end)
        if end <= start:
            raise ValueError(f"end ({end}) must be after start ({start})")

        slots = self._enumerate_slots(start, end)
        logger.info(
            "Range %s -> %s on %s/%s: %d files at %d-minute cadence",
            start, end, self.source, self.collector, len(slots), self.cadence_minutes,
        )

        jobs = [(slot, self._build_url(slot), self._local_path(slot)) for slot in slots]
        pending = [j for j in jobs if not self._is_cached(j[2])]
        cached = len(jobs) - len(pending)
        if cached:
            logger.info("Cache hits: %d/%d files already present.", cached, len(jobs))

        results: list[Path] = [j[2] for j in jobs if self._is_cached(j[2])]

        if pending:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futures = {
                    pool.submit(self._download, url, dest, quiet=True): (slot, url, dest)
                    for slot, url, dest in pending
                }
                with tqdm(total=len(futures), desc=f"{self.collector} MRT", unit="file") as bar:
                    for fut in as_completed(futures):
                        slot, url, dest = futures[fut]
                        try:
                            results.append(fut.result())
                        except requests.HTTPError as exc:
                            code = exc.response.status_code if exc.response is not None else "?"
                            if skip_missing:
                                logger.warning("Missing %s (HTTP %s)", dest.name, code)
                            else:
                                raise
                        except Exception as exc:
                            if skip_missing:
                                logger.warning("Failed %s: %s", dest.name, exc)
                            else:
                                raise
                        finally:
                            bar.update(1)

        results = sorted(set(results))
        total_mb = sum(p.stat().st_size for p in results) / 1e6
        logger.info(
            "Range complete: %d/%d files present (%.1f MB).",
            len(results), len(slots), total_mb,
        )
        return results

    def download_hours(self, hours: int = 24, end: datetime | str | None = None) -> list[Path]:
        """
        Download the most recent ``hours`` of data ending at ``end``.

        Defaults to a 2-hour lag behind now: the newest slot is not published
        instantly, and asking for it just produces avoidable 404s.
        """
        end_dt = self._to_utc(end) if end else datetime.now(timezone.utc) - timedelta(hours=2)
        end_dt = self._floor_to_slot(end_dt)
        return self.download_range(end_dt - timedelta(hours=hours), end_dt)

    def download_event(self, event_name: str, pad_hours: float = 2.0) -> list[Path]:
        """
        Download the data surrounding a documented BGP incident.

        Fetches ``pad_hours`` on each side of the incident so the dataset
        contains both the event and enough adjacent normal behaviour to
        establish a baseline. The padding is what makes the download usable
        for evaluation: a model needs to be shown normal traffic to have any
        chance of separating the anomalous part of it.

        See ``src/labeling/incidents.py`` for the catalogue and the
        caveats on each entry.
        """
        if event_name not in KNOWN_BGP_EVENTS:
            raise KeyError(
                f"Unknown event {event_name!r}. Known: {sorted(KNOWN_BGP_EVENTS)}"
            )
        event = KNOWN_BGP_EVENTS[event_name]
        logger.info("Targeting incident '%s': %s", event_name, event["description"])

        start = self._to_utc(event["start"]) - timedelta(hours=pad_hours)
        end = self._to_utc(event["end"]) + timedelta(hours=pad_hours)
        return self.download_range(start, end)

    def download_sample(
        self,
        date_str: str | None = None,
        time_str: str = "0000",
        save_to: str = "samples",
        event_name: str | None = None,
    ) -> Path:
        """
        Download a single update file. Kept for quick smoke tests only.

        For anything that will be modelled, use :meth:`download_range` —
        one file is one feature row.
        """
        if event_name and event_name in KNOWN_BGP_EVENTS:
            date_str = self._to_utc(KNOWN_BGP_EVENTS[event_name]["start"]).strftime("%Y%m%d")

        if date_str is None:
            date_str = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y%m%d")

        slot = self._to_utc(f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:8]} {time_str[:2]}:{time_str[2:]}")
        url = self._build_url(slot)
        dest_dir = self.samples_dir if save_to == "samples" else self.raw_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / self._filename(slot)

        if self._is_cached(dest):
            logger.info("Cache hit — skipping download: %s", dest)
            return dest

        logger.info("Downloading BGP update file from:\n  %s", url)
        return self._download(url, dest)

    def dataset_summary(self) -> dict:
        """Summarise what has actually been downloaded for this collector."""
        files = sorted(self.raw_dir.glob("updates.*"))
        files = [f for f in files if f.suffix != ".tmp"]
        if not files:
            return {"collector": self.collector, "files": 0}
        slots = [self._slot_from_filename(f.name) for f in files]
        slots = [s for s in slots if s is not None]
        return {
            "collector": self.collector,
            "source": self.source,
            "files": len(files),
            "total_mb": round(sum(f.stat().st_size for f in files) / 1e6, 1),
            "first_slot": min(slots).isoformat() if slots else None,
            "last_slot": max(slots).isoformat() if slots else None,
            "span_hours": (
                round((max(slots) - min(slots)).total_seconds() / 3600, 2) if slots else 0
            ),
            "expected_files": (
                int((max(slots) - min(slots)).total_seconds() / 60 / self.cadence_minutes) + 1
                if slots else 0
            ),
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_utc(value: datetime | str) -> datetime:
        """Coerce a datetime or string to a timezone-aware UTC datetime."""
        if isinstance(value, str):
            import pandas as pd
            value = pd.Timestamp(value).to_pydatetime()
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def _floor_to_slot(self, dt: datetime) -> datetime:
        """Round a datetime down to the nearest publication boundary."""
        cadence = self.cadence_minutes
        return dt.replace(minute=(dt.minute // cadence) * cadence, second=0, microsecond=0)

    def _enumerate_slots(self, start: datetime, end: datetime) -> list[datetime]:
        """List every publication slot in [start, end)."""
        step = timedelta(minutes=self.cadence_minutes)
        slot = self._floor_to_slot(start)
        slots: list[datetime] = []
        while slot < end:
            slots.append(slot)
            slot += step
        return slots

    def _filename(self, slot: datetime) -> str:
        ext = SOURCE_EXTENSION[self.source]
        return f"updates.{slot.strftime('%Y%m%d.%H%M')}.{ext}"

    def _slot_from_filename(self, name: str) -> datetime | None:
        try:
            _, date_part, time_part, *_ = name.split(".")
            return datetime.strptime(date_part + time_part, "%Y%m%d%H%M").replace(
                tzinfo=timezone.utc
            )
        except (ValueError, IndexError):
            return None

    def _local_path(self, slot: datetime) -> Path:
        return self.raw_dir / self._filename(slot)

    @staticmethod
    def _is_cached(path: Path) -> bool:
        """A cache hit requires the file to exist AND be non-empty."""
        return path.exists() and path.stat().st_size > 0

    def _build_url(self, slot: datetime) -> str:
        fname = self._filename(slot)
        if self.source == "ris":
            return (
                f"{RIPE_RIS_BASE_URL}/{self.collector}/"
                f"{slot.strftime('%Y.%m')}/{fname}"
            )
        return (
            f"{ROUTEVIEWS_BASE_URL}/{self.collector}/bgpdata/"
            f"{slot.strftime('%Y.%m')}/UPDATES/{fname}"
        )

    def _download(
        self,
        url: str,
        dest: Path,
        max_retries: int = 3,
        quiet: bool = False,
    ) -> Path:
        """
        Stream-download ``url`` to ``dest`` atomically, with retries.

        A 404 is not retried: the archive genuinely has no such file, and
        retrying only slows down a range that spans a collector gap.
        """
        import time as _time

        for attempt in range(1, max_retries + 1):
            temp_dest = dest.with_suffix(dest.suffix + ".tmp")
            try:
                resp = self.session.get(url, stream=True, timeout=120)
                if resp.status_code == 404:
                    resp.raise_for_status()
                resp.raise_for_status()

                total = int(resp.headers.get("Content-Length", 0))
                sha256 = hashlib.sha256()
                written = 0

                bar = None if quiet else tqdm(
                    total=total, unit="B", unit_scale=True, desc=dest.name, leave=False
                )
                with open(temp_dest, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1 << 16):
                        if chunk:
                            fh.write(chunk)
                            sha256.update(chunk)
                            written += len(chunk)
                            if bar:
                                bar.update(len(chunk))
                if bar:
                    bar.close()

                temp_dest.replace(dest)
                self._record_manifest(url, dest, written, sha256.hexdigest())
                logger.debug("Downloaded %s (%.1f KB)", dest.name, written / 1024)
                return dest

            except requests.HTTPError as exc:
                temp_dest.unlink(missing_ok=True)
                if exc.response is not None and exc.response.status_code == 404:
                    raise  # Genuinely absent; do not retry.
                if attempt == max_retries:
                    raise
                _time.sleep(2 * attempt)
            except Exception:
                temp_dest.unlink(missing_ok=True)
                if attempt == max_retries:
                    raise
                _time.sleep(2 * attempt)
        return dest

    def _record_manifest(self, url: str, dest: Path, size: int, sha256: str) -> None:
        """
        Append one line of provenance per downloaded file.

        JSON Lines rather than a single JSON document so concurrent writes
        append cleanly and a killed run cannot corrupt earlier entries.
        """
        entry = {
            "file": dest.name,
            "collector": self.collector,
            "source": self.source,
            "url": url,
            "bytes": size,
            "sha256": sha256,
            "downloaded_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(self.manifest_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m src.ingestion.bgp_loader",
        description="Download BGP MRT update files from RIPE RIS or RouteViews.",
    )
    p.add_argument("--collector", default=DEFAULT_COLLECTOR,
                   help="Collector name, e.g. rrc00 or route-views2.")
    p.add_argument("--source", default=None, choices=["ris", "routeviews"],
                   help="Archive to use (inferred from the collector name by default).")
    p.add_argument("--start", default=None, help="Start datetime (UTC), e.g. 2026-08-03.")
    p.add_argument("--end", default=None, help="End datetime (UTC), exclusive.")
    p.add_argument("--hours", type=float, default=None,
                   help="Download the most recent N hours instead of a fixed range.")
    p.add_argument("--event", default=None,
                   help="Download around a documented incident (see src/labeling/incidents.py).")
    p.add_argument("--pad-hours", type=float, default=2.0,
                   help="Hours of context to fetch either side of --event.")
    p.add_argument("--workers", type=int, default=DOWNLOAD_WORKERS,
                   help="Concurrent downloads.")
    p.add_argument("--summary", action="store_true",
                   help="Report what is already downloaded and exit.")
    return p


def main() -> None:
    args = _build_arg_parser().parse_args()
    loader = BGPLoader(collector=args.collector, source=args.source, workers=args.workers)

    print("\n" + "=" * 66)
    print("  BGP Data Loader")
    print("=" * 66)
    print(f"  Collector : {loader.collector} ({loader.source})")
    print(f"  Cadence   : {loader.cadence_minutes} min/file")
    print(f"  Output    : {loader.raw_dir}")
    print()

    if args.summary:
        for k, v in loader.dataset_summary().items():
            print(f"  {k:<16}: {v}")
        print("=" * 66)
        return

    if args.event:
        paths = loader.download_event(args.event, pad_hours=args.pad_hours)
    elif args.start:
        end = args.end or (
            datetime.now(timezone.utc) - timedelta(hours=2)
        ).strftime("%Y-%m-%d %H:%M")
        paths = loader.download_range(args.start, end)
    elif args.hours:
        paths = loader.download_hours(hours=args.hours)
    else:
        # No range given: default to a single recent day, which is the
        # smallest download that yields a trainable dataset (288 windows).
        print("  No range given — defaulting to the most recent 24 hours.\n")
        paths = loader.download_hours(hours=24)

    total_mb = sum(p.stat().st_size for p in paths) / 1e6
    print()
    print(f"  [OK] Files on disk : {len(paths)}")
    print(f"  [OK] Total size    : {total_mb:.1f} MB compressed")
    print(f"  [OK] Manifest      : {loader.manifest_path}")
    print("\nNext step: run `python -m src.parsing.bgp_parser`")
    print("=" * 66)


if __name__ == "__main__":
    main()
