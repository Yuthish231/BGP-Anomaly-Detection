"""
src/pipeline.py
================
End-to-End Pipeline Orchestration

Purpose
-------
Run the whole chain — download, parse, clean, extract, label, detect,
compare — with one command, and record exactly what was run.

Why this exists
---------------
The stages were previously invoked by hand, in order, from the README.
That works until it doesn't: a stage gets skipped, a flag differs from last
time, and the result cannot be reproduced. The project's reproducibility
requirements call for deterministic seeds, saved artefacts and no
undocumented manual steps; a single entry point that writes a run manifest
is how that is actually enforced rather than merely intended.

Every run writes ``runs/run_<timestamp>.json`` containing the stages
executed, their parameters, row counts at each step, timings and library
versions. That file is the provenance record for any number that ends up
in the dissertation.

Stages
------
  download   Fetch MRT files for a time range from RIPE RIS / RouteViews
  parse      MRT -> per-file Parquet
  clean      Validate, deduplicate, derive columns
  rpki       Annotate announcements with RPKI validation state
  inject     Add labelled synthetic anomalies (evaluation only)
  features   Collector-level and prefix-level feature matrices
  detect     Fit Isolation Forest, score, explain
  compare    Benchmark all detectors against available labels

Usage
-----
    # Full run over the last 24 hours
    python -m src.pipeline --hours 24

    # A specific range, 1-minute windows
    python -m src.pipeline --start 2026-08-03 --end 2026-08-04 --window 1min

    # Evaluation run with synthetic ground truth
    python -m src.pipeline --hours 6 --inject --compare

    # Re-run only the later stages on data already on disk
    python -m src.pipeline --stages features,detect,compare
"""

import sys
import json
import time
import logging
import argparse
import platform
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import (
    DATA_RAW_DIR,
    DATA_PROCESSED_DIR,
    DATA_FEATURES_DIR,
    MODELS_DIR,
    RUNS_DIR,
    DEFAULT_COLLECTOR,
    DEFAULT_WINDOW_MINUTES,
    RANDOM_SEED,
    LOG_LEVEL,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

ALL_STAGES = ["download", "parse", "clean", "rpki", "inject", "features", "detect", "compare"]
DEFAULT_STAGES = ["download", "parse", "clean", "features", "detect"]


class Pipeline:
    """Sequential stage runner with provenance recording."""

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.manifest: dict = {
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "random_seed": RANDOM_SEED,
            "args": {k: str(v) for k, v in vars(args).items()},
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
            },
            "stages": [],
        }
        self._t0 = time.perf_counter()

    # ------------------------------------------------------------------

    def run(self, stages: list[str]) -> dict:
        for stage in stages:
            if stage not in ALL_STAGES:
                raise ValueError(f"Unknown stage {stage!r}; choose from {ALL_STAGES}")
            self._banner(stage)
            t0 = time.perf_counter()
            try:
                result = getattr(self, f"_stage_{stage}")() or {}
                status = "ok"
                error = None
            except Exception as exc:
                logger.exception("Stage %s failed", stage)
                result, status, error = {}, "failed", str(exc)[:300]
            entry = {
                "stage": stage,
                "status": status,
                "seconds": round(time.perf_counter() - t0, 2),
                **result,
            }
            if error:
                entry["error"] = error
            self.manifest["stages"].append(entry)
            if status == "failed" and not self.args.keep_going:
                print(f"\n  [X] Stage '{stage}' failed: {error}")
                print("      Pass --keep-going to continue past failures.\n")
                break

        self.manifest["total_seconds"] = round(time.perf_counter() - self._t0, 2)
        self.manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
        return self.manifest

    def save_manifest(self) -> Path:
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = RUNS_DIR / f"run_{stamp}.json"
        path.write_text(json.dumps(self.manifest, indent=2, default=str), encoding="utf-8")
        return path

    @staticmethod
    def _banner(stage: str) -> None:
        print(f"\n{'=' * 70}\n  STAGE: {stage.upper()}\n{'=' * 70}")

    # ------------------------------------------------------------------
    # Stages
    # ------------------------------------------------------------------

    def _stage_download(self) -> dict:
        from src.ingestion.bgp_loader import BGPLoader

        loader = BGPLoader(collector=self.args.collector)
        if self.args.event:
            paths = loader.download_event(self.args.event, pad_hours=self.args.pad_hours)
        elif self.args.start:
            paths = loader.download_range(self.args.start, self.args.end)
        else:
            paths = loader.download_hours(hours=self.args.hours)
        return {
            "files": len(paths),
            "megabytes": round(sum(p.stat().st_size for p in paths) / 1e6, 1),
            "output_dir": str(loader.raw_dir),
        }

    def _stage_parse(self) -> dict:
        from src.parsing.bgp_parser import BGPParser

        parser = BGPParser(collector_id=self.args.collector)
        files = sorted((DATA_RAW_DIR / self.args.collector).glob("updates.*"))
        files = [f for f in files if f.suffix in (".gz", ".bz2")]
        if not files:
            files = sorted(DATA_RAW_DIR.rglob("updates.*.gz"))
        if not files:
            raise FileNotFoundError("No MRT files found. Run the download stage first.")

        written = parser.parse_to_parquet(files, output_dir=DATA_PROCESSED_DIR)
        return {"backend": parser.backend, "input_files": len(files),
                "parquet_written": len(written)}

    def _stage_clean(self) -> dict:
        from src.preprocessing.cleaner import BGPCleaner

        cleaner = BGPCleaner()
        # Parse outputs only. Match the parser's own naming convention
        # rather than excluding suffixes: a substring blacklist missed
        # `injected.parquet` (stem "injected" does not contain "_injected"),
        # so the injected dataset would have been cleaned into
        # `injected_clean.parquet` and then picked up again by the
        # features glob, double-counting every injected event.
        inputs = [
            p for p in sorted(DATA_PROCESSED_DIR.glob("updates.*.parquet"))
            if not p.stem.endswith(("_clean", "_rpki", "_injected", "_truth"))
        ]
        if not inputs:
            raise FileNotFoundError("No parsed Parquet files found.")

        totals = {"input_records": 0, "output_records": 0,
                  "announcements": 0, "withdrawals": 0, "ipv6_records": 0}
        cleaned = skipped = 0
        for pf in inputs:
            out = DATA_PROCESSED_DIR / f"{pf.stem}_clean.parquet"
            if out.exists() and not self.args.force:
                skipped += 1
                continue
            df = cleaner.clean(pd.read_parquet(pf))
            df.to_parquet(out, index=False, compression="snappy")
            cleaned += 1
            for k in totals:
                totals[k] += cleaner.report.get(k, 0)
        # Report cleaned and skipped separately. Summing zeros over skipped
        # files and calling the result "input_records: 0" is worse than
        # saying nothing — it reads as an empty dataset.
        return {"files_cleaned": cleaned, "files_skipped": skipped,
                "note": "counts cover newly cleaned files only; pass --force to redo",
                **totals}

    def _stage_rpki(self) -> dict:
        from src.labeling.rpki import RPKIValidator

        files = sorted(DATA_PROCESSED_DIR.glob("*_clean.parquet"))
        if not files:
            raise FileNotFoundError("No cleaned files to validate.")

        # Date-match the ROA set to the data. Validating historical
        # announcements against today's ROAs is an anachronism.
        first = pd.read_parquet(files[0], columns=["timestamp"])
        date = pd.Timestamp(first["timestamp"].min()).strftime("%Y-%m-%d")
        validator = RPKIValidator.for_date(date)

        counts = {"valid": 0, "invalid": 0, "not-found": 0}
        for pf in files:
            df = validator.validate_dataframe(pd.read_parquet(pf))
            df.to_parquet(pf.with_name(pf.stem + "_rpki.parquet"),
                          index=False, compression="snappy")
            for state, n in df["rpki_status"].value_counts().items():
                if state in counts:
                    counts[state] += int(n)
        return {"roa_date": date, "roa_payloads": validator._count, **counts}

    def _stage_inject(self) -> dict:
        from src.labeling.synthetic import AnomalyInjector, default_event_suite

        files = sorted(DATA_PROCESSED_DIR.glob("*_clean.parquet"))
        if not files:
            raise FileNotFoundError("No cleaned files to inject into.")

        # Injection needs one continuous frame so events can span files.
        df = pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
        df = df.sort_values("timestamp").reset_index(drop=True)

        injector = AnomalyInjector(random_seed=RANDOM_SEED)
        dirty, truth = injector.inject(df, default_event_suite())

        out = DATA_PROCESSED_DIR / "injected.parquet"
        truth_out = DATA_PROCESSED_DIR / "injected_truth.parquet"
        dirty.to_parquet(out, index=False, compression="snappy")
        truth.to_parquet(truth_out, index=False)
        self._injected = out
        self._truth = truth_out
        return {
            "base_records": len(df),
            "injected_records": int(dirty["is_synthetic"].sum()),
            "events": len(truth),
            "output": str(out),
        }

    def _stage_features(self) -> dict:
        from src.features.extractor import BGPFeatureExtractor

        window = self.args.window
        minutes = int(window.replace("min", "")) if window.endswith("min") else DEFAULT_WINDOW_MINUTES
        ex = BGPFeatureExtractor(window_minutes=minutes)

        # Use the injected dataset when the inject stage ran in THIS run —
        # whether it was requested via --inject or listed in --stages.
        # Keying only off the flag meant `--stages inject,features` silently
        # extracted features from the un-injected data, so the labels no
        # longer matched the rows and every comparison was scored against
        # events that were not present.
        inject_ran = any(
            s["stage"] == "inject" and s["status"] == "ok"
            for s in self.manifest["stages"]
        )
        injected = DATA_PROCESSED_DIR / "injected.parquet"
        if (self.args.inject or inject_ran) and injected.exists():
            source = str(injected)
            tag = "injected_"
        else:
            source = str(DATA_PROCESSED_DIR / "*_clean.parquet")
            tag = ""

        collector_df = ex.extract(source)
        prefix_df = ex.extract_prefix_level(source)

        c_out = DATA_FEATURES_DIR / f"{tag}collector_w{ex._window_label}.parquet"
        p_out = DATA_FEATURES_DIR / f"{tag}prefix_w{ex._window_label}.parquet"
        ex.save_features(collector_df, c_out)
        ex.save_features(prefix_df, p_out)

        self._collector_features = c_out
        self._prefix_features = p_out

        result = {
            "source": source,
            "window": ex._window_label,
            "collector_windows": len(collector_df),
            "prefix_windows": len(prefix_df),
            "collector_file": str(c_out),
            "prefix_file": str(p_out),
        }
        if len(collector_df) < 50:
            result["warning"] = (
                f"Only {len(collector_df)} collector windows. Too few to fit or "
                "evaluate an unsupervised model; download more data."
            )
        return result

    def _stage_detect(self) -> dict:
        from src.models.isolation_forest import IsolationForestDetector

        path = getattr(self, "_collector_features", None)
        if path is None or not Path(path).exists():
            candidates = sorted(DATA_FEATURES_DIR.glob("*collector_*.parquet"))
            if not candidates:
                raise FileNotFoundError("No collector feature file found.")
            path = candidates[-1]

        df = pd.read_parquet(path)
        detector = IsolationForestDetector()
        result = detector.fit_predict(df)
        result = detector.interpret(result)

        try:
            result = detector.explain(result, top_k=3)
        except Exception as exc:
            logger.warning("Explanation step skipped: %s", exc)

        out = DATA_FEATURES_DIR / "anomaly_results.parquet"
        result.to_parquet(out, index=False, compression="snappy")
        model_path = detector.save()

        summary = detector.score_summary(result)
        return {"features_file": str(path), "model": str(model_path),
                "results": str(out), **summary}

    def _stage_compare(self) -> dict:
        from src.models.comparison import DetectorComparison
        from src.labeling.synthetic import label_windows, label_prefix_windows

        truth_path = DATA_PROCESSED_DIR / "injected_truth.parquet"
        labels = None
        label_source = "none"

        # Prefer the prefix level when labels exist: it has orders of
        # magnitude more rows, so the comparison is not dominated by noise.
        path = getattr(self, "_prefix_features", None) if truth_path.exists() \
            else getattr(self, "_collector_features", None)
        if path is None or not Path(path).exists():
            candidates = sorted(DATA_FEATURES_DIR.glob("*prefix_*.parquet")) or \
                sorted(DATA_FEATURES_DIR.glob("*collector_*.parquet"))
            if not candidates:
                raise FileNotFoundError("No feature file found.")
            path = candidates[-1]

        df = pd.read_parquet(path)
        if truth_path.exists():
            truth = pd.read_parquet(truth_path)
            labels = (label_prefix_windows(df, truth) if "prefix" in df.columns
                      else label_windows(df, truth))
            label_source = str(truth_path)

        cmp = DetectorComparison()
        table = cmp.run(df, labels, k=self.args.k)
        print()
        print(cmp.format_table(table))
        manifest = cmp.save_run(table, meta={"features_file": str(path),
                                             "label_source": label_source})
        return {
            "features_file": str(path),
            "label_source": label_source,
            "n_rows": len(df),
            "results": table.to_dict(orient="records"),
            "comparison_manifest": str(manifest),
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m src.pipeline",
        description="Run the BGP anomaly detection pipeline end to end.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python -m src.pipeline --hours 24\n"
            "  python -m src.pipeline --start 2026-08-03 --end 2026-08-04 --window 1min\n"
            "  python -m src.pipeline --hours 6 --inject --compare\n"
            "  python -m src.pipeline --stages features,detect\n"
        ),
    )
    p.add_argument("--collector", default=DEFAULT_COLLECTOR)
    p.add_argument("--start", default=None, help="Start datetime (UTC).")
    p.add_argument("--end", default=None, help="End datetime (UTC), exclusive.")
    p.add_argument("--hours", type=float, default=24, help="Most recent N hours (default 24).")
    p.add_argument("--event", default=None, help="Documented incident name to target.")
    p.add_argument("--pad-hours", type=float, default=2.0)
    p.add_argument("--window", default=f"{DEFAULT_WINDOW_MINUTES}min")
    p.add_argument("--stages", default=None,
                   help=f"Comma-separated subset of: {','.join(ALL_STAGES)}")
    p.add_argument("--rpki", action="store_true", help="Include the RPKI validation stage.")
    p.add_argument("--inject", action="store_true", help="Include synthetic injection.")
    p.add_argument("--compare", action="store_true", help="Include the detector comparison.")
    p.add_argument("--k", type=int, default=10, help="k for precision@k in --compare.")
    p.add_argument("--force", action="store_true", help="Recompute stages even if outputs exist.")
    p.add_argument("--keep-going", action="store_true", help="Continue after a stage fails.")
    return p


def main() -> None:
    args = _build_parser().parse_args()

    if args.stages:
        stages = [s.strip() for s in args.stages.split(",") if s.strip()]
    else:
        stages = list(DEFAULT_STAGES)
        # Optional stages slot into the correct position in the chain, so
        # ordering never depends on the order of the command-line flags.
        if args.rpki:
            stages.insert(stages.index("clean") + 1, "rpki")
        if args.inject:
            stages.insert(stages.index("features"), "inject")
        if args.compare:
            stages.append("compare")

    print("\n" + "#" * 70)
    print("#  BGP Anomaly Detection — Pipeline")
    print("#" * 70)
    print(f"  Collector : {args.collector}")
    print(f"  Window    : {args.window}")
    print(f"  Stages    : {' -> '.join(stages)}")
    print(f"  Seed      : {RANDOM_SEED}")

    pipeline = Pipeline(args)
    manifest = pipeline.run(stages)
    path = pipeline.save_manifest()

    print("\n" + "#" * 70)
    print("#  SUMMARY")
    print("#" * 70)
    for entry in manifest["stages"]:
        mark = "OK " if entry["status"] == "ok" else "FAIL"
        print(f"  [{mark}] {entry['stage']:<10} {entry['seconds']:>8.2f}s")
        for k, v in entry.items():
            if k in ("stage", "status", "seconds", "results"):
                continue
            print(f"         {k}: {v}")
    print(f"\n  Total     : {manifest['total_seconds']:.1f}s")
    print(f"  Manifest  : {path}")
    print("#" * 70)


if __name__ == "__main__":
    main()
