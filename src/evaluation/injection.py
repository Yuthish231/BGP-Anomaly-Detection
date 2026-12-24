"""
src/evaluation/injection.py
===========================
Synthetic-event injection that scales to multi-day datasets.

The injector works on an in-memory DataFrame. Concatenating a day of cleaned
records (~95M rows) to inject eight short events needs tens of GB, so events
are instead injected into a handful of individual 5-minute files. Every other
file is used as-is, and the returned file list is what feature extraction
reads. Events are short (one to four minutes), so confining each to one file
changes nothing about how it looks to the detectors.
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd

from src.labeling.synthetic import AnomalyInjector

logger = logging.getLogger(__name__)


def inject_into_files(
    files: list[Path | str],
    events: list[dict],
    seed: int,
    out_dir: Path | str,
    skip_fraction: float = 0.10,
) -> tuple[list[Path], pd.DataFrame]:
    """
    Inject ``events`` into randomly chosen files, one event per file.

    The first ``skip_fraction`` of files is never used: it is the warm-up
    period in which first-seen features and evidence are saturated by
    construction, so an event there would be unfair to the detectors.

    Returns (files_to_read, truth) where files_to_read is ``files`` with
    each target replaced by its injected copy.
    """
    files = sorted(Path(f) for f in files)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)

    pool = list(range(max(1, int(len(files) * skip_fraction)), len(files)))
    if len(pool) < len(events):
        raise ValueError(f"{len(events)} events but only {len(pool)} eligible files.")
    targets = sorted(rng.choice(pool, size=len(events), replace=False).tolist())
    assignment = dict(zip(targets, enumerate(events)))

    result: list[Path] = []
    truths: list[pd.DataFrame] = []
    for i, f in enumerate(files):
        if i not in assignment:
            result.append(f)
            continue
        spec_index, spec = assignment[i]
        injector = AnomalyInjector(random_seed=seed * 1000 + i)
        dirty, truth = injector.inject(pd.read_parquet(f), [spec])
        dest = out_dir / f"{f.stem}_inj{seed}.parquet"
        dirty.to_parquet(dest, index=False, compression="snappy")
        result.append(dest)
        if len(truth):
            truth["event_id"] = len(truths)
            truth["file"] = f.name
            # An event may produce no records, so position in the truth table
            # does not identify the spec it came from.
            truth["spec"] = spec_index
            truths.append(truth)

    truth_df = pd.concat(truths, ignore_index=True) if truths else pd.DataFrame()
    logger.info("Injected %d events into %d of %d files (seed %d)",
                len(truth_df), len(targets), len(files), seed)
    return result, truth_df
