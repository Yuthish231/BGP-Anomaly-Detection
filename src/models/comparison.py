"""
src/models/comparison.py
=========================
Detector Comparison Harness

Purpose
-------
Fit several anomaly detectors on the same feature matrix, score them
against the same ground truth, and produce a single comparison table.

Why a harness rather than ad-hoc scripts
----------------------------------------
The project plan says the final algorithm "must be selected using actual
experimental results, not assumptions". That requires the comparison to be
mechanically fair: identical features, identical splits, identical seeds,
identical metrics. Comparing numbers produced by different notebooks at
different times is exactly how unfair comparisons happen.

It also requires a BASELINE. A dissertation claiming Isolation Forest
detects BGP anomalies is unconvincing without evidence that it beats
something trivial. Two baselines are therefore included and are not
optional:

  ThresholdBaseline   Flag the window if any single feature exceeds its
                      99th percentile. The dumbest thing that could work.
  EWMABaseline        Exponentially weighted moving average with a z-score
                      trigger per feature. This is what a competent network
                      engineer would build in an afternoon without any ML,
                      and it is a genuinely strong baseline for volume
                      anomalies because it adapts to diurnal drift.

If Isolation Forest cannot beat EWMA, that is a real and publishable
finding, and it is far better to discover it here than in a viva.

Detectors compared
------------------
  ThresholdBaseline    percentile rule (no learning)
  EWMABaseline         adaptive statistical control chart
  IsolationForest      the project's designated baseline (Liu et al., 2008)
  LocalOutlierFactor   density-based; catches local anomalies that a
                       global partitioning method can miss
  OneClassSVM          boundary-based; the classical novelty detector, and
                       the O(n^2) member of the set — included for
                       completeness but expect it to be slow
  HalfSpaceTrees       River's streaming detector; the online analogue of
                       Isolation Forest and the one that can actually run
                       in the Phase 5 real-time pipeline

Metrics
-------
With labels present, the headline metric is AVERAGE PRECISION (area under
the precision-recall curve), not ROC-AUC. On a problem where positives are
under 5% of rows, ROC-AUC is dominated by the vast negative class and
flatters every model — a detector can score 0.95 ROC-AUC while being
useless in practice. PR-AUC reflects the operational reality.

Precision@k is also reported because it answers the question an operator
actually asks: "if I investigate the 10 worst-scoring windows, how many are
real?" Alert fatigue, not theoretical separability, is what kills detection
systems in production.

Usage
-----
    from src.models.comparison import DetectorComparison

    cmp = DetectorComparison()
    table = cmp.run(features_df, labels)
    print(cmp.format_table(table))

From the command line:
    python -m src.models.comparison --features data/features/collector_w1min.parquet
"""

import sys
import time
import json
import logging
import argparse
import warnings
from pathlib import Path
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
    precision_recall_fscore_support,
    confusion_matrix,
)

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_FEATURES_DIR,
    RUNS_DIR,
    RANDOM_SEED,
    ISOLATION_FOREST_N_ESTIMATORS,
    ISOLATION_FOREST_CONTAMINATION,
    HST_N_TREES,
    HST_HEIGHT,
    HST_WINDOW_SIZE,
    LOG_LEVEL,
)
from src.features.extractor import COLLECTOR_FEATURES, PREFIX_FEATURES

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------

class ThresholdBaseline:
    """
    Flag a row if ANY feature exceeds its own high percentile.

    The simplest defensible non-ML detector, and the floor that any learned
    model must clear to justify its complexity.
    """

    name = "Threshold(p99)"

    def __init__(self, percentile: float = 99.0):
        self.percentile = percentile
        self._cuts: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "ThresholdBaseline":
        self._cuts = np.percentile(X, self.percentile, axis=0)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        """
        Higher score = more anomalous.

        The score is the count of features over threshold, plus the largest
        relative exceedance, so rows are ranked rather than merely flagged.
        Ranking is required for PR-AUC to be computable at all.
        """
        over = X > self._cuts
        denom = np.where(np.abs(self._cuts) < 1e-9, 1.0, np.abs(self._cuts))
        excess = np.max((X - self._cuts) / denom, axis=1)
        return over.sum(axis=1) + np.clip(excess, 0, None) / 100.0


class EWMABaseline:
    """
    Per-feature exponentially weighted moving average with z-score trigger.

    Why this is the baseline that matters
    -------------------------------------
    BGP update volume has a strong diurnal cycle. A static threshold either
    fires every evening or misses daytime events. An EWMA adapts to the
    trend and scores each observation by how far it deviates from the
    recent expectation — which is both the standard control-chart approach
    and roughly what an experienced operator does by eye.

    It is also causal: it only ever uses the past. Several of the learned
    detectors here are fitted on the whole dataset, which gives them an
    advantage this baseline does not have. That asymmetry is worth stating
    when reporting results.
    """

    name = "EWMA z-score"

    def __init__(self, alpha: float = 0.1, warmup: int = 10):
        self.alpha = alpha
        self.warmup = warmup

    def fit(self, X: np.ndarray) -> "EWMABaseline":
        return self  # Purely online; nothing to fit.

    def score(self, X: np.ndarray) -> np.ndarray:
        n, d = X.shape
        mean = np.zeros(d)
        var = np.ones(d)
        out = np.zeros(n)

        for i in range(n):
            x = X[i]
            if i < self.warmup:
                # Seed from the warm-up rows without scoring them, so early
                # rows are not flagged purely for arriving first.
                mean = mean + (x - mean) / (i + 1)
                var = var + ((x - mean) ** 2 - var) / (i + 1)
                out[i] = 0.0
                continue
            sd = np.sqrt(np.maximum(var, 1e-12))
            z = np.abs(x - mean) / sd
            out[i] = float(np.max(z))
            # Update AFTER scoring so a row never influences its own baseline.
            diff = x - mean
            mean = mean + self.alpha * diff
            var = (1 - self.alpha) * (var + self.alpha * diff ** 2)
        return out


class HalfSpaceTreesDetector:
    """
    River's Half-Space Trees — streaming anomaly detection.

    Included in the comparison because it is the only detector here that
    can also serve the Phase 5 real-time pipeline unchanged. The plan calls
    for applying "the trained model" to a live stream, but Isolation Forest
    is a batch learner: deploying it live means freezing it and hoping the
    definition of normal does not drift. It does drift — the plan itself
    lists concept drift as a limitation.

    Half-Space Trees learns incrementally over a sliding window, so it
    adapts by construction. Comparing it here on the same data shows what
    that adaptivity costs (or gains) in detection quality.

    Note: HST requires features on a bounded scale, so inputs are min-max
    normalised using the training range.
    """

    name = "HalfSpaceTrees(stream)"

    def __init__(self, n_trees=HST_N_TREES, height=HST_HEIGHT,
                 window_size=HST_WINDOW_SIZE, seed=RANDOM_SEED):
        self.n_trees = n_trees
        self.height = height
        self.window_size = window_size
        self.seed = seed
        self._lo = None
        self._hi = None

    def fit(self, X: np.ndarray) -> "HalfSpaceTreesDetector":
        self._lo = X.min(axis=0)
        self._hi = X.max(axis=0)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        from river import anomaly

        rng = np.where((self._hi - self._lo) == 0, 1.0, self._hi - self._lo)
        Xn = np.clip((X - self._lo) / rng, 0.0, 1.0)

        model = anomaly.HalfSpaceTrees(
            n_trees=self.n_trees,
            height=self.height,
            window_size=self.window_size,
            seed=self.seed,
        )
        out = np.zeros(len(Xn))
        for i, row in enumerate(Xn):
            x = {str(j): float(v) for j, v in enumerate(row)}
            # Score BEFORE learning: this is a genuine one-pass prequential
            # evaluation, with no peeking at the current observation.
            out[i] = model.score_one(x)
            model.learn_one(x)
        return out


class SklearnWrapper:
    """Adapt a scikit-learn outlier detector to the harness interface."""

    def __init__(self, name: str, estimator, needs_scaling: bool = True):
        self.name = name
        self.estimator = estimator
        self.needs_scaling = needs_scaling
        self._scaler: StandardScaler | None = None

    def fit(self, X: np.ndarray) -> "SklearnWrapper":
        if self.needs_scaling:
            self._scaler = StandardScaler().fit(X)
            X = self._scaler.transform(X)
        self.estimator.fit(X)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        if self._scaler is not None:
            X = self._scaler.transform(X)
        # sklearn's convention is "higher = more normal"; the harness wants
        # "higher = more anomalous", so the sign is flipped once, here.
        if hasattr(self.estimator, "score_samples"):
            return -self.estimator.score_samples(X)
        return -self.estimator.decision_function(X)


# ---------------------------------------------------------------------------
# Comparison harness
# ---------------------------------------------------------------------------

class DetectorComparison:
    """
    Fit and score several detectors on one feature matrix.

    Parameters
    ----------
    features    : Feature column names. Defaults to the collector-level set.
    random_seed : Shared across every stochastic detector so the comparison
                  is reproducible and differences are not seed noise.
    """

    def __init__(
        self,
        features: list[str] | None = None,
        random_seed: int = RANDOM_SEED,
        include_slow: bool = True,
    ):
        self.features = features
        self.random_seed = random_seed
        self.include_slow = include_slow
        self.scores_: dict[str, np.ndarray] = {}

    def build_detectors(self, n_rows: int) -> list:
        """Instantiate the detector set, sized appropriately for the data."""
        detectors = [
            ThresholdBaseline(percentile=99.0),
            EWMABaseline(alpha=0.1, warmup=min(10, max(n_rows // 10, 2))),
            SklearnWrapper(
                "IsolationForest",
                IsolationForest(
                    n_estimators=ISOLATION_FOREST_N_ESTIMATORS,
                    contamination=ISOLATION_FOREST_CONTAMINATION,
                    random_state=self.random_seed,
                    n_jobs=-1,
                ),
            ),
            SklearnWrapper(
                "LocalOutlierFactor",
                LocalOutlierFactor(
                    n_neighbors=min(20, max(n_rows // 5, 2)),
                    contamination=ISOLATION_FOREST_CONTAMINATION,
                    novelty=True,
                ),
            ),
            HalfSpaceTreesDetector(seed=self.random_seed),
        ]
        # One-Class SVM is O(n^2)-ish; skip it on large matrices rather than
        # letting the comparison hang.
        if self.include_slow and n_rows <= 20_000:
            detectors.append(
                SklearnWrapper(
                    "OneClassSVM",
                    OneClassSVM(kernel="rbf", gamma="scale",
                                nu=ISOLATION_FOREST_CONTAMINATION),
                )
            )
        else:
            logger.info("Skipping OneClassSVM: %d rows exceeds the practical limit.", n_rows)
        return detectors

    def run(
        self,
        df: pd.DataFrame,
        labels: pd.Series | np.ndarray | None = None,
        k: int = 10,
    ) -> pd.DataFrame:
        """
        Fit every detector and return a metrics table, best first.

        Parameters
        ----------
        df     : Feature DataFrame.
        labels : Optional binary ground truth (1 = anomaly). Without it only
                 unsupervised diagnostics are reported, and no claim about
                 detection quality can be made.
        k      : Cut-off for precision@k.
        """
        X, cols = self._matrix(df)
        y = None if labels is None else np.asarray(labels).astype(int)

        if y is not None and y.sum() == 0:
            logger.warning("Labels contain no positives — supervised metrics are undefined.")
            y = None

        logger.info(
            "Comparing detectors on %d rows x %d features%s",
            X.shape[0], X.shape[1],
            f", {int(y.sum())} positives" if y is not None else " (unlabelled)",
        )

        rows = []
        for det in self.build_detectors(X.shape[0]):
            try:
                t0 = time.perf_counter()
                det.fit(X)
                scores = det.score(X)
                elapsed = time.perf_counter() - t0
                self.scores_[det.name] = scores
                rows.append(self._metrics(det.name, scores, y, elapsed, k))
            except Exception as exc:
                logger.error("Detector %s failed: %s", det.name, exc)
                rows.append({"detector": det.name, "error": str(exc)[:80]})

        table = pd.DataFrame(rows)
        sort_key = "avg_precision" if "avg_precision" in table.columns else "detector"
        if sort_key == "avg_precision":
            table = table.sort_values(sort_key, ascending=False, na_position="last")
        return table.reset_index(drop=True)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _matrix(self, df: pd.DataFrame) -> tuple[np.ndarray, list[str]]:
        wanted = self.features or (
            PREFIX_FEATURES if "prefix" in df.columns else COLLECTOR_FEATURES
        )
        cols = [c for c in wanted if c in df.columns]
        missing = [c for c in wanted if c not in df.columns]
        if missing:
            logger.warning("Features absent from data, skipped: %s", missing)
        if not cols:
            raise ValueError("No usable feature columns found.")
        X = (
            df[cols]
            .apply(pd.to_numeric, errors="coerce")
            .replace([np.inf, -np.inf], np.nan)
            .fillna(0.0)
            .to_numpy(dtype=float)
        )
        return X, cols

    @staticmethod
    def _metrics(
        name: str,
        scores: np.ndarray,
        y: np.ndarray | None,
        elapsed: float,
        k: int,
    ) -> dict:
        row: dict = {
            "detector": name,
            "fit_score_s": round(elapsed, 3),
            "score_mean": round(float(np.mean(scores)), 4),
            "score_std": round(float(np.std(scores)), 4),
        }
        if y is None:
            return row

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            row["avg_precision"] = round(float(average_precision_score(y, scores)), 4)
            try:
                row["roc_auc"] = round(float(roc_auc_score(y, scores)), 4)
            except ValueError:
                row["roc_auc"] = np.nan

        # Prevalence is the precision a random ranker would achieve. Report
        # it so avg_precision can be read as a lift over chance rather than
        # as an absolute that looks impressive in isolation.
        row["prevalence"] = round(float(y.mean()), 4)

        k_eff = min(k, len(scores))
        top_idx = np.argsort(-scores)[:k_eff]
        row[f"precision_at_{k}"] = round(float(y[top_idx].mean()), 4)

        # Operating point: flag as many rows as there are true positives.
        # This equalises alert budget across detectors, so precision and
        # recall are directly comparable rather than reflecting different
        # implicit thresholds.
        n_pos = int(y.sum())
        pred = np.zeros_like(y)
        pred[np.argsort(-scores)[:n_pos]] = 1
        p, r, f1, _ = precision_recall_fscore_support(
            y, pred, average="binary", zero_division=0
        )
        row["precision"] = round(float(p), 4)
        row["recall"] = round(float(r), 4)
        row["f1"] = round(float(f1), 4)

        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        # False positive rate drives alert fatigue, which is the practical
        # failure mode of every deployed detection system.
        row["fpr"] = round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4)
        return row

    @staticmethod
    def format_table(table: pd.DataFrame) -> str:
        return table.to_string(index=False)

    def save_run(
        self,
        table: pd.DataFrame,
        meta: dict | None = None,
        runs_dir: Path = RUNS_DIR,
    ) -> Path:
        """
        Persist the comparison as a timestamped run manifest.

        Reproducibility requires that a result can be traced back to the
        data and settings that produced it. A CSV of numbers with no
        provenance cannot be defended in a viva.
        """
        runs_dir = Path(runs_dir)
        runs_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = runs_dir / f"comparison_{stamp}.json"
        payload = {
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "random_seed": self.random_seed,
            "results": table.to_dict(orient="records"),
            **(meta or {}),
        }
        out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        logger.info("Run manifest written to %s", out)
        return out


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.models.comparison",
        description="Compare anomaly detectors on a BGP feature matrix.",
    )
    ap.add_argument("--features", default=None, help="Feature Parquet file.")
    ap.add_argument("--labels", default=None,
                    help="Parquet with a ground-truth 'label' column aligned to --features.")
    ap.add_argument("--truth", default=None,
                    help="Injection truth Parquet (from src.labeling.synthetic); "
                         "labels are derived by window overlap.")
    ap.add_argument("--k", type=int, default=10, help="k for precision@k.")
    ap.add_argument("--no-slow", action="store_true", help="Skip OneClassSVM.")
    args = ap.parse_args()

    if args.features:
        feature_path = Path(args.features)
    else:
        candidates = sorted(DATA_FEATURES_DIR.glob("collector_*.parquet"))
        if not candidates:
            print("\n[!] No feature files found. Run the extractor first.\n")
            sys.exit(1)
        feature_path = candidates[0]

    df = pd.read_parquet(feature_path)

    labels = None
    label_source = "none"
    if args.labels:
        labels = pd.read_parquet(args.labels)["label"]
        label_source = args.labels
    elif args.truth:
        from src.labeling.synthetic import label_windows, label_prefix_windows
        truth = pd.read_parquet(args.truth)
        labels = (
            label_prefix_windows(df, truth) if "prefix" in df.columns
            else label_windows(df, truth)
        )
        label_source = args.truth

    print("\n" + "=" * 78)
    print("  Detector Comparison")
    print("=" * 78)
    print(f"  Features : {feature_path.name}  ({len(df):,} rows)")
    print(f"  Labels   : {label_source}")
    if labels is not None:
        print(f"  Positives: {int(np.asarray(labels).sum()):,} "
              f"({100 * float(np.mean(labels)):.2f}%)")
    print()

    if len(df) < 50:
        print(f"  [!] Only {len(df)} rows. Any comparison on this is dominated by")
        print("      sampling noise. Download at least 24h of data first.\n")

    cmp = DetectorComparison(include_slow=not args.no_slow)
    table = cmp.run(df, labels, k=args.k)

    print(cmp.format_table(table))
    print()

    if labels is not None and "avg_precision" in table.columns:
        best = table.iloc[0]
        print(f"  Best by average precision: {best['detector']} "
              f"(AP={best['avg_precision']}, chance={best['prevalence']})")
        print("\n  Read AP against the prevalence column, not against 1.0 —")
        print("  on a rare-positive problem that ratio is the real lift.")

    manifest = cmp.save_run(table, meta={
        "features_file": str(feature_path),
        "label_source": label_source,
        "n_rows": len(df),
    })
    print(f"\n  [OK] Run manifest : {manifest}")
    print("=" * 78)


if __name__ == "__main__":
    main()
