"""
src/models/isolation_forest.py
================================
Isolation Forest — BGP Anomaly Detection Baseline

Why Isolation Forest?
---------------------
BGP anomaly detection is fundamentally an unsupervised problem because:

1. LABEL SCARCITY: Reliable ground-truth labels for BGP anomalies are rare.
   Most publicly available BGP datasets are unlabelled. Supervised methods
   require quality labels; fabricating labels is scientifically dishonest.

2. CLASS IMBALANCE: Even when labels exist, true BGP anomalies (hijacks,
   leaks) are extremely rare (<<1% of updates). Standard classifiers
   struggle with severe imbalance.

3. NOVELTY DETECTION: We want to detect PREVIOUSLY UNSEEN attack patterns,
   not just replay known signatures.

Isolation Forest (Liu et al., 2008) addresses all three:
- Unsupervised: learns from unlabelled normal data
- Anomaly-centric: explicitly models "isolatability" of outliers
- Linear time complexity: O(n log n), scales to large BGP datasets

Algorithm intuition
-------------------
Anomalies are isolated more quickly than normal points in a random
partition tree. An anomaly score close to 1.0 → likely anomalous;
close to 0.0 → likely normal.

The contamination parameter is the assumed proportion of anomalies.
We start at 5% (ISOLATION_FOREST_CONTAMINATION) — this is a hyperparameter
to tune. Do not interpret the raw anomaly rate as a ground truth.

Pipeline
--------
  Feature DataFrame
        ↓
  Select numeric features
        ↓
  StandardScaler (z-score normalisation)
        ↓
  IsolationForest.fit()
        ↓
  Anomaly scores + labels
        ↓
  Save model + labelled dataset

Usage
-----
As a module:
    from src.models.isolation_forest import IsolationForestDetector
    detector = IsolationForestDetector()
    results = detector.fit_predict(features_df)

From the command line:
    python -m src.models.isolation_forest
"""

import sys
import logging
import pickle
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import (
    DATA_FEATURES_DIR,
    MODELS_DIR,
    ISOLATION_FOREST_N_ESTIMATORS,
    ISOLATION_FOREST_CONTAMINATION,
    RANDOM_SEED,
    LOG_LEVEL,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Features used for anomaly detection
# These are the numeric features from extractor.py that are meaningful for
# identifying abnormal BGP routing behaviour.
# ---------------------------------------------------------------------------
DETECTION_FEATURES = [
    "announcement_count",
    "withdrawal_count",
    "total_update_count",
    "withdrawal_ratio",
    "unique_prefix_count",
    "unique_origin_as_count",
    "unique_peer_count",
    "avg_as_path_length",
    "max_as_path_length",
    "min_as_path_length",
    "std_as_path_length",
    "as_loop_count",
    "host_route_count",
    "very_specific_count",
    "origin_change_count",
    "path_change_count",
    "avg_inter_update_s",
]

# Anomaly label mapping (sklearn: -1 = anomaly, 1 = normal)
LABEL_MAP = {1: "normal", -1: "anomalous"}

# Severity thresholds (based on anomaly score distribution)
# These are initial heuristics; calibrate after examining score distributions.
SCORE_THRESHOLD_SUSPICIOUS = -0.05   # Below this → suspicious
SCORE_THRESHOLD_ANOMALOUS  = -0.15   # Below this → anomalous


class IsolationForestDetector:
    """
    Isolation Forest-based BGP anomaly detector.

    Parameters
    ----------
    n_estimators   : Number of isolation trees (more = more stable, slower).
    contamination  : Expected proportion of anomalies in training data.
                     This affects the decision threshold, not the model fit.
    random_seed    : Fixed seed for reproducibility.
    features       : List of feature column names to use.
    """

    def __init__(
        self,
        n_estimators:  int   = ISOLATION_FOREST_N_ESTIMATORS,
        contamination: float = ISOLATION_FOREST_CONTAMINATION,
        random_seed:   int   = RANDOM_SEED,
        features:      list[str] | None = None,
    ):
        self.n_estimators  = n_estimators
        self.contamination = contamination
        self.random_seed   = random_seed
        self.features      = features or DETECTION_FEATURES
        self.pipeline_     = None   # Set after fitting
        self._feature_cols = None  # Resolved feature columns from actual data

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def fit(self, df: pd.DataFrame) -> "IsolationForestDetector":
        """
        Fit the Isolation Forest pipeline on feature data.

        Parameters
        ----------
        df : Feature DataFrame (output of BGPFeatureExtractor).

        Returns
        -------
        self (for chaining)
        """
        X, self._feature_cols = self._prepare_features(df)
        logger.info(
            "Fitting IsolationForest: n_estimators=%d, contamination=%.2f, "
            "n_samples=%d, n_features=%d, seed=%d",
            self.n_estimators, self.contamination,
            X.shape[0], X.shape[1], self.random_seed,
        )
        self.pipeline_ = Pipeline([
            ("scaler", StandardScaler()),
            ("iso_forest", IsolationForest(
                n_estimators  = self.n_estimators,
                contamination = self.contamination,
                random_state  = self.random_seed,
                n_jobs        = -1,
            )),
        ])
        self.pipeline_.fit(X)
        logger.info("IsolationForest fitted successfully.")
        return self

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Predict anomaly scores and labels for new data.

        Parameters
        ----------
        df : Feature DataFrame (same schema as training data).

        Returns
        -------
        pd.DataFrame with additional columns:
          anomaly_score  : Raw Isolation Forest score (higher = more normal)
          anomaly_label  : sklearn raw label (1 = normal, -1 = anomalous)
          classification : Human-readable: normal / suspicious / anomalous
        """
        if self.pipeline_ is None:
            raise RuntimeError("Model not fitted. Call fit() first.")

        X, _ = self._prepare_features(df, expected_cols=self._feature_cols)
        result = df.copy()

        # decision_function returns anomaly score:
        # higher (closer to 0 / positive) = more normal
        # lower (negative) = more anomalous
        result["anomaly_score"] = self.pipeline_.decision_function(X)
        result["anomaly_label"] = self.pipeline_.predict(X)
        result["is_anomaly"]    = (result["anomaly_label"] == -1).astype(int)
        result["classification"]= result["anomaly_score"].apply(self._classify_severity)

        return result

    def fit_predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """Fit and predict on the same dataset (development/exploration)."""
        self.fit(df)
        return self.predict(df)

    def save(self, path: Path | str | None = None) -> Path:
        """Serialise the fitted pipeline to disk."""
        if self.pipeline_ is None:
            raise RuntimeError("Cannot save unfitted model.")
        if path is None:
            path = MODELS_DIR / "isolation_forest.pkl"
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump({
                "pipeline":     self.pipeline_,
                "feature_cols": self._feature_cols,
                "params": {
                    "n_estimators":  self.n_estimators,
                    "contamination": self.contamination,
                    "random_seed":   self.random_seed,
                },
            }, fh)
        logger.info("Model saved to %s", path)
        return path

    @classmethod
    def load(cls, path: Path | str) -> "IsolationForestDetector":
        """Load a previously saved detector."""
        path = Path(path)
        with open(path, "rb") as fh:
            state = pickle.load(fh)
        params = state["params"]
        detector = cls(
            n_estimators  = params["n_estimators"],
            contamination = params["contamination"],
            random_seed   = params["random_seed"],
        )
        detector.pipeline_     = state["pipeline"]
        detector._feature_cols = state["feature_cols"]
        logger.info("Model loaded from %s", path)
        return detector

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _prepare_features(
        self,
        df:            pd.DataFrame,
        expected_cols: list[str] | None = None,
    ) -> tuple[np.ndarray, list[str]]:
        """
        Select and validate feature columns from the DataFrame.

        Only numeric columns that exist in df are used.
        Missing columns are warned about and excluded.
        """
        if expected_cols is not None:
            # Inference mode: use exactly the training columns
            missing = [c for c in expected_cols if c not in df.columns]
            if missing:
                raise ValueError(f"Feature columns missing from data: {missing}")
            cols = expected_cols
        else:
            # Training mode: select available features
            cols = [c for c in self.features if c in df.columns]
            missing = [c for c in self.features if c not in df.columns]
            if missing:
                logger.warning("Feature columns not found in data (will be skipped): %s", missing)
            if not cols:
                raise ValueError("No usable feature columns found in DataFrame.")

        X = df[cols].select_dtypes(include=[np.number]).fillna(0).values
        return X, cols

    @staticmethod
    def _classify_severity(score: float) -> str:
        """Map continuous anomaly score to a human-readable class."""
        if score <= SCORE_THRESHOLD_ANOMALOUS:
            return "anomalous"
        elif score <= SCORE_THRESHOLD_SUSPICIOUS:
            return "suspicious"
        else:
            return "normal"

    # ------------------------------------------------------------------
    # Analysis helpers
    # ------------------------------------------------------------------

    def get_top_anomalies(
        self,
        result_df:  pd.DataFrame,
        n:          int = 20,
        include_cols: list[str] | None = None,
    ) -> pd.DataFrame:
        """Return the N most anomalous time windows."""
        cols = ["window_start", "window_end", "anomaly_score", "classification"]
        if include_cols:
            cols += include_cols
        cols = [c for c in cols if c in result_df.columns]
        return (
            result_df.sort_values("anomaly_score")
            .head(n)[cols]
            .reset_index(drop=True)
        )

    def score_summary(self, result_df: pd.DataFrame) -> dict:
        """Return summary statistics of anomaly detection results."""
        n_total    = len(result_df)
        n_anomalies= int((result_df["anomaly_label"] == -1).sum())
        return {
            "total_windows":   n_total,
            "anomalous":       n_anomalies,
            "suspicious":      int((result_df["classification"] == "suspicious").sum()),
            "normal":          int((result_df["classification"] == "normal").sum()),
            "anomaly_rate_pct": round(100 * n_anomalies / n_total, 2) if n_total > 0 else 0.0,
            "score_mean":      float(result_df["anomaly_score"].mean()),
            "score_min":       float(result_df["anomaly_score"].min()),
            "score_max":       float(result_df["anomaly_score"].max()),
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Train Isolation Forest on features and display anomaly results.

    Run with:
        python -m src.models.isolation_forest
    """
    feature_files = sorted(DATA_FEATURES_DIR.glob("*.parquet"))
    if not feature_files:
        print("\n⚠ No feature files found in data/features/")
        print("  Run `python -m src.features.extractor` first.\n")
        sys.exit(1)

    df = pd.read_parquet(feature_files[0])

    print(f"\n{'='*60}")
    print("  Isolation Forest — BGP Anomaly Detection")
    print(f"{'='*60}")
    print(f"  Feature file  : {feature_files[0].name}")
    print(f"  Time windows  : {len(df):,}")
    print(f"  N estimators  : {ISOLATION_FOREST_N_ESTIMATORS}")
    print(f"  Contamination : {ISOLATION_FOREST_CONTAMINATION:.0%}")
    print(f"  Random seed   : {RANDOM_SEED}")
    print()

    detector = IsolationForestDetector()
    result   = detector.fit_predict(df)
    summary  = detector.score_summary(result)

    print("  ─── Detection Results ─────────────────────────────────")
    print(f"  BGP records processed : {len(df):,}")
    print(f"  Time windows          : {summary['total_windows']:,}")
    print(f"  Normal windows        : {summary['normal']:,}")
    print(f"  Suspicious windows    : {summary['suspicious']:,}")
    print(f"  Anomalous windows     : {summary['anomalous']:,}")
    print(f"  Anomaly rate          : {summary['anomaly_rate_pct']:.2f}%")
    print(f"  Score mean            : {summary['score_mean']:.4f}")
    print(f"  Score range           : [{summary['score_min']:.4f}, {summary['score_max']:.4f}]")
    print()

    top_anomalies = detector.get_top_anomalies(result, n=10)
    if not top_anomalies.empty:
        print("  ─── Top Anomalous Windows ─────────────────────────────")
        print(top_anomalies.to_string(index=False))
        print()

    # Save model
    model_path = detector.save()
    print(f"  ✓ Model saved : {model_path}")

    # Save results
    result_path = DATA_FEATURES_DIR / "anomaly_results.parquet"
    result.to_parquet(result_path, index=False)
    print(f"  ✓ Results saved : {result_path}")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
