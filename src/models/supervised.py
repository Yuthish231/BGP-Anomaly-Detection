"""
src/models/supervised.py
=========================
Supervised BGP Anomaly Classifiers — Random Forest and XGBoost

Why these are now implementable
-------------------------------
The original plan deferred supervised learning indefinitely: "Do NOT
implement Random Forest or XGBoost until a labelled dataset is confirmed."
That was the right call at the time, and the reasoning behind it was sound —
one of the labelling options floated was to use Isolation Forest's own
predictions as pseudo-labels, which is circular and would only ever measure
how well one model imitates another.

Three non-circular label sources now exist (see ``src/labeling/``):

  RPKI validation      objective, per-announcement, externally verifiable
  Incident catalogue   documented real events with published timings
  Synthetic injection  exact labels by construction

None of them is derived from any model in this pipeline, so training a
classifier on them and evaluating it is legitimate.

Which label source to use for what
----------------------------------
  Synthetic  -> the main training/evaluation set. Dense, balanced enough to
                learn from, and the only source giving exact negatives.
  RPKI       -> an independent test set. Train on synthetic, test on RPKI:
                if the classifier transfers, that is real evidence it
                learned something about BGP rather than about the generator.
  Incidents  -> the final held-out check on a handful of real events.

Validation strategy: TEMPORAL, not random
-----------------------------------------
``train_test_split(shuffle=True)`` is WRONG here and would silently inflate
every metric. BGP windows are autocorrelated — adjacent windows share
prefixes, peers and ongoing events. A random split puts window N in train
and window N+1 in test, so the model is effectively tested on data it has
already seen. The reported score would be a measure of memorisation.

``TimeSeriesSplit`` is used instead: always train on the past, test on the
future. That matches deployment, where the model necessarily predicts
forward in time, and it is the only split that produces a defensible number.

Class imbalance
---------------
Anomalies are rare. Two mitigations, both preferred to resampling:
  - ``class_weight="balanced"`` (Random Forest)
  - ``scale_pos_weight`` (XGBoost)
Both reweight the loss rather than duplicating or discarding rows, so no
information is invented and none is thrown away.

Usage
-----
    from src.models.supervised import SupervisedDetector

    clf = SupervisedDetector(algorithm="random_forest")
    report = clf.fit_evaluate(features_df, labels)
    clf.save()

From the command line:
    python -m src.models.supervised --features F.parquet --truth T.parquet
    python -m src.models.supervised --features F.parquet --truth T.parquet --algorithm xgboost
"""

import sys
import json
import logging
import argparse
from pathlib import Path
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import TimeSeriesSplit
from sklearn.metrics import (
    precision_recall_fscore_support,
    average_precision_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_FEATURES_DIR,
    MODELS_DIR,
    RUNS_DIR,
    RANDOM_SEED,
    LOG_LEVEL,
)
from src.features.extractor import COLLECTOR_FEATURES, PREFIX_FEATURES

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

ALGORITHMS = ("random_forest", "xgboost")


class SupervisedDetector:
    """
    Supervised anomaly classifier with temporal cross-validation.

    Parameters
    ----------
    algorithm   : "random_forest" or "xgboost".
    features    : Feature columns. Inferred from the frame when omitted.
    n_splits    : Number of expanding-window CV folds.
    random_seed : Fixed for reproducibility.
    """

    def __init__(
        self,
        algorithm: str = "random_forest",
        features: list[str] | None = None,
        n_splits: int = 5,
        random_seed: int = RANDOM_SEED,
    ):
        if algorithm not in ALGORITHMS:
            raise ValueError(f"algorithm must be one of {ALGORITHMS}")
        self.algorithm = algorithm
        self.features = features
        self.n_splits = n_splits
        self.random_seed = random_seed
        self.model_ = None
        self._feature_cols: list[str] = []
        self.cv_results_: list[dict] = []

    # ------------------------------------------------------------------

    def _build(self, y: np.ndarray):
        """Instantiate the estimator, weighted for the observed imbalance."""
        n_pos = max(int(y.sum()), 1)
        n_neg = max(len(y) - n_pos, 1)

        if self.algorithm == "random_forest":
            return RandomForestClassifier(
                n_estimators=300,
                max_depth=None,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=self.random_seed,
                n_jobs=-1,
            )

        from xgboost import XGBClassifier

        return XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            # Reweight the positive class by the imbalance ratio rather than
            # resampling, so no rows are duplicated or discarded.
            scale_pos_weight=n_neg / n_pos,
            eval_metric="aucpr",
            random_state=self.random_seed,
            n_jobs=-1,
            tree_method="hist",
        )

    def _matrix(self, df: pd.DataFrame) -> tuple[np.ndarray, list[str]]:
        wanted = self.features or (
            PREFIX_FEATURES if "prefix" in df.columns else COLLECTOR_FEATURES
        )
        cols = [c for c in wanted if c in df.columns]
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

    # ------------------------------------------------------------------

    def fit_evaluate(
        self,
        df: pd.DataFrame,
        labels: pd.Series | np.ndarray,
    ) -> dict:
        """
        Run temporal cross-validation, then refit on all data.

        Returns a report with per-fold and aggregate metrics. The aggregate
        is the honest number to quote — the final refit model has seen
        everything and cannot be scored on any of it.
        """
        X, self._feature_cols = self._matrix(df)
        y = np.asarray(labels).astype(int)

        n_pos = int(y.sum())
        if n_pos < 2 * self.n_splits:
            raise ValueError(
                f"Only {n_pos} positive labels for {self.n_splits} folds. "
                "Temporal CV needs positives in every test fold; inject more "
                "synthetic events or widen the time range."
            )

        # Rows must be in time order for a temporal split to mean anything.
        if "window_start" in df.columns:
            order = np.argsort(pd.to_datetime(df["window_start"], utc=True).values)
            X, y = X[order], y[order]

        logger.info(
            "Temporal CV: %s, %d rows, %d positives (%.2f%%), %d folds",
            self.algorithm, len(y), n_pos, 100 * n_pos / len(y), self.n_splits,
        )

        splitter = TimeSeriesSplit(n_splits=self.n_splits)
        fold_rows = []
        for fold, (train_idx, test_idx) in enumerate(splitter.split(X), start=1):
            if y[train_idx].sum() == 0 or y[test_idx].sum() == 0:
                logger.warning("Fold %d has no positives in train or test — skipped.", fold)
                continue
            model = self._build(y[train_idx])
            model.fit(X[train_idx], y[train_idx])

            proba = model.predict_proba(X[test_idx])[:, 1]
            pred = (proba >= 0.5).astype(int)
            p, r, f1, _ = precision_recall_fscore_support(
                y[test_idx], pred, average="binary", zero_division=0
            )
            tn, fp, fn, tp = confusion_matrix(
                y[test_idx], pred, labels=[0, 1]
            ).ravel()
            fold_rows.append({
                "fold": fold,
                "n_train": len(train_idx),
                "n_test": len(test_idx),
                "test_positives": int(y[test_idx].sum()),
                "precision": round(float(p), 4),
                "recall": round(float(r), 4),
                "f1": round(float(f1), 4),
                "avg_precision": round(float(average_precision_score(y[test_idx], proba)), 4),
                "roc_auc": round(float(roc_auc_score(y[test_idx], proba)), 4)
                if len(np.unique(y[test_idx])) > 1 else None,
                "fpr": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
            })
            logger.info("Fold %d: AP=%.4f F1=%.4f", fold, fold_rows[-1]["avg_precision"], f1)

        self.cv_results_ = fold_rows
        if not fold_rows:
            raise RuntimeError("No usable CV folds — every fold lacked positives.")

        # Refit on everything for deployment.
        self.model_ = self._build(y)
        self.model_.fit(X, y)

        agg = {
            metric: round(float(np.mean([f[metric] for f in fold_rows if f[metric] is not None])), 4)
            for metric in ("precision", "recall", "f1", "avg_precision", "fpr")
        }
        return {
            "algorithm": self.algorithm,
            "n_rows": len(y),
            "n_positives": n_pos,
            "prevalence": round(float(y.mean()), 4),
            "n_features": len(self._feature_cols),
            "folds": fold_rows,
            "mean": agg,
            "feature_importance": self.feature_importance(),
        }

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """Score new data; adds anomaly_probability and is_anomaly."""
        if self.model_ is None:
            raise RuntimeError("Model not fitted.")
        X, _ = self._matrix(df[self._feature_cols])
        out = df.copy()
        out["anomaly_probability"] = self.model_.predict_proba(X)[:, 1]
        out["is_anomaly"] = (out["anomaly_probability"] >= 0.5).astype(int)
        return out

    def feature_importance(self, top: int = 15) -> list[tuple[str, float]]:
        """
        Rank features by the model's own importance measure.

        Useful as a cross-check on the feature engineering: if the novelty
        and MOAS features rank near the bottom, they are not earning their
        complexity and that is worth reporting rather than hiding.
        """
        if self.model_ is None or not hasattr(self.model_, "feature_importances_"):
            return []
        imp = self.model_.feature_importances_
        pairs = sorted(
            zip(self._feature_cols, (float(v) for v in imp)),
            key=lambda t: -t[1],
        )
        return [(n, round(v, 5)) for n, v in pairs[:top]]

    # ------------------------------------------------------------------

    def save(self, path: Path | str | None = None) -> Path:
        if self.model_ is None:
            raise RuntimeError("Cannot save an unfitted model.")
        path = Path(path) if path else MODELS_DIR / f"{self.algorithm}.joblib"
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {"model": self.model_, "feature_cols": self._feature_cols,
             "algorithm": self.algorithm},
            path,
        )
        meta = {
            "model_type": self.algorithm,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "random_seed": self.random_seed,
            "feature_cols": self._feature_cols,
            "cv_results": self.cv_results_,
            "feature_importance": self.feature_importance(),
        }
        path.with_suffix(".metadata.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )
        logger.info("Saved %s to %s", self.algorithm, path)
        return path

    @classmethod
    def load(cls, path: Path | str) -> "SupervisedDetector":
        state = joblib.load(Path(path))
        det = cls(algorithm=state["algorithm"])
        det.model_ = state["model"]
        det._feature_cols = state["feature_cols"]
        return det


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.models.supervised",
        description="Train and temporally cross-validate a supervised BGP anomaly classifier.",
    )
    ap.add_argument("--features", required=True, help="Feature Parquet file.")
    ap.add_argument("--truth", default=None,
                    help="Injection truth Parquet (labels derived by window overlap).")
    ap.add_argument("--labels", default=None,
                    help="Parquet with a 'label' column aligned to --features.")
    ap.add_argument("--algorithm", default="random_forest", choices=list(ALGORITHMS))
    ap.add_argument("--splits", type=int, default=5)
    args = ap.parse_args()

    df = pd.read_parquet(args.features)

    if args.labels:
        labels = pd.read_parquet(args.labels)["label"]
        source = args.labels
    elif args.truth:
        from src.labeling.synthetic import label_windows, label_prefix_windows
        truth = pd.read_parquet(args.truth)
        labels = (
            label_prefix_windows(df, truth) if "prefix" in df.columns
            else label_windows(df, truth)
        )
        source = args.truth
    else:
        ap.error("Provide --truth or --labels. Supervised training needs labels, "
                 "and this project deliberately does not fabricate them.")

    print("\n" + "=" * 72)
    print(f"  Supervised Detector — {args.algorithm}")
    print("=" * 72)
    print(f"  Features  : {Path(args.features).name}  ({len(df):,} rows)")
    print(f"  Labels    : {source}")
    print(f"  Positives : {int(np.asarray(labels).sum()):,} "
          f"({100 * float(np.mean(labels)):.2f}%)")
    print(f"  CV        : TimeSeriesSplit({args.splits}) — train past, test future")
    print()

    clf = SupervisedDetector(algorithm=args.algorithm, n_splits=args.splits)
    report = clf.fit_evaluate(df, labels)

    print("  Per-fold results:")
    print(pd.DataFrame(report["folds"]).to_string(index=False))
    print()
    print("  Mean across folds:")
    for k, v in report["mean"].items():
        print(f"    {k:<16}: {v}")
    print()
    print("  Top features:")
    for name, imp in report["feature_importance"][:10]:
        print(f"    {name:<28} {imp:.5f}")

    model_path = clf.save()
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_path = RUNS_DIR / f"supervised_{args.algorithm}_{stamp}.json"
    run_path.write_text(json.dumps(
        {"features_file": args.features, "label_source": source, **report},
        indent=2, default=str,
    ), encoding="utf-8")

    print(f"\n  [OK] Model    : {model_path}")
    print(f"  [OK] Run      : {run_path}")
    print("\n  Quote the CROSS-VALIDATED mean, not the refit model — the refit")
    print("  has seen every row and cannot be scored on any of them.")
    print("=" * 72)


if __name__ == "__main__":
    main()
