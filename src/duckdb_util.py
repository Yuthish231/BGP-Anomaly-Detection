"""
src/duckdb_util.py
==================
DuckDB connections sized to the machine as it is right now.

Full-day runs process ~95M records on a laptop that may have only 1–2 GB of
RAM free once a browser and other apps are open. A fixed memory cap larger
than free RAM makes the OS swap, and the job stalls rather than fails (a 6 GB
cap with 1.7 GB free ran for hours without progress). So the cap is derived
from currently available memory, and large intermediates go to an on-disk
work database, where DuckDB stores them compressed.
"""

from __future__ import annotations

import os
import time
import logging
from contextlib import contextmanager
from pathlib import Path

from src.config import DUCKDB_MEMORY_LIMIT, DUCKDB_TEMP_DIR, DUCKDB_THREADS

logger = logging.getLogger(__name__)

_MIN_BYTES = 512 * 2**20
_MAX_BYTES = 6 * 2**30


def memory_limit() -> str:
    """DUCKDB_MEMORY_LIMIT, or for "auto" half of currently free RAM (0.5–6 GB)."""
    if DUCKDB_MEMORY_LIMIT.lower() != "auto":
        return DUCKDB_MEMORY_LIMIT
    try:
        import psutil
        free = psutil.virtual_memory().available
    except ImportError:
        free = 4 * 2**30
    limit = int(min(_MAX_BYTES, max(_MIN_BYTES, free * 0.5)))
    return f"{limit // 2**20}MB"


@contextmanager
def connect(on_disk: bool = True):
    """
    Yield a configured DuckDB connection.

    on_disk=True backs the session with a throwaway database file so large
    tables are stored compressed on disk; it is deleted afterwards.
    """
    import duckdb

    DUCKDB_TEMP_DIR.mkdir(parents=True, exist_ok=True)
    path: Path | None = None
    if on_disk:
        path = DUCKDB_TEMP_DIR / f"work_{os.getpid()}_{time.time_ns()}.duckdb"
    con = duckdb.connect(str(path) if path else ":memory:")
    try:
        limit = memory_limit()
        # BGP archives are UTC end to end; time_bucket would otherwise bucket
        # in the machine's local timezone and shift every window boundary.
        con.execute("SET TimeZone='UTC'")
        con.execute(f"SET memory_limit='{limit}'")
        con.execute(f"SET temp_directory='{DUCKDB_TEMP_DIR.as_posix()}'")
        con.execute(f"SET threads={DUCKDB_THREADS}")
        # The interactive progress bar writes ANSI escapes to stdout, which
        # corrupts piped output and log files.
        con.execute("SET enable_progress_bar=false")
        con.execute("SET preserve_insertion_order=false")
        logger.debug("DuckDB: memory_limit=%s threads=%d db=%s", limit, DUCKDB_THREADS, path)
        yield con
    finally:
        con.close()
        if path is not None:
            for p in (path, Path(str(path) + ".wal")):
                try:
                    p.unlink(missing_ok=True)
                except OSError as exc:
                    logger.warning("Could not remove %s: %s", p, exc)


def parquet_relation(source) -> str:
    """SQL relation over a Parquet path, glob, or list of paths, with file order."""
    if isinstance(source, (list, tuple)):
        files = ", ".join(f"'{str(f).replace(chr(92), '/')}'" for f in source)
        target = f"[{files}]"
    else:
        target = f"'{str(source).replace(chr(92), '/')}'"
    return f"read_parquet({target}, union_by_name=true, file_row_number=true)"
