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
import json
import joblib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
import sklearn
from datetime import datetime, timezone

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
# Imported from the extractor so the model can never silently drift out of
# sync with what the feature pipeline actually produces.
from src.features.extractor import COLLECTOR_FEATURES, PREFIX_FEATURES

DETECTION_FEATURES = COLLECTOR_FEATURES

# Anomaly label mapping (sklearn: -1 = anomaly, 1 = normal)
LABEL_MAP = {1: "normal", -1: "anomalous"}

# Severity is calibrated from the fitted score distribution rather than
# from fixed constants.
#
# The previous implementation used hardcoded cut-offs (-0.05 "suspicious",
# -0.15 "anomalous"). IsolationForest.decision_function is not calibrated
# to any absolute scale — its range depends on the data, the feature count
# and the contamination setting. On the first real dataset every score fell
# between -0.02 and +0.19, so the "anomalous" threshold of -0.15 was
# unreachable and the severity column could never leave "normal". Fixed
# thresholds on an uncalibrated score are meaningless.
#
# These quantiles are applied to the TRAINING score distribution at fit
# time and stored on the model, so severity means "unusual relative to the
# behaviour this model was trained on", which is the only defensible
# reading of an unsupervised score.
SEVERITY_QUANTILE_ANOMALOUS = 0.01    # lowest 1% of training scores
SEVERITY_QUANTILE_SUSPICIOUS = 0.05   # lowest 5% of training scores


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
        self._feature_cols = None   # Resolved feature columns from actual data
        self._thresholds: dict = {} # Severity cut-offs, calibrated at fit time
        self._train_rows   = 0
        self._explainer    = None   # Lazily built SHAP explainer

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

        # Calibrate severity cut-offs against the training score
        # distribution. Storing them on the model means predict() on new
        # data is judged against what the model considers normal, rather
        # than against an arbitrary constant.
        train_scores = self.pipeline_.decision_function(X)
        self._thresholds = {
            "anomalous": float(np.quantile(train_scores, SEVERITY_QUANTILE_ANOMALOUS)),
            "suspicious": float(np.quantile(train_scores, SEVERITY_QUANTILE_SUSPICIOUS)),
        }
        self._train_rows = int(X.shape[0])

        if X.shape[0] < 50:
            logger.warning(
                "Fitted on only %d rows. Isolation Forest partitions data at "
                "random; with this few samples the score is dominated by "
                "sampling noise and neither the model nor its calibrated "
                "thresholds are meaningful. Gather more data "
                "(python -m src.ingestion.bgp_loader --hours 24).",
                X.shape[0],
            )

        logger.info(
            "IsolationForest fitted. Severity thresholds: anomalous<=%.4f, "
            "suspicious<=%.4f",
            self._thresholds["anomalous"], self._thresholds["suspicious"],
        )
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

        # joblib rather than bare pickle: it is the supported serialisation
        # path for scikit-learn estimators and handles their large NumPy
        # arrays far more efficiently.
        joblib.dump({
            "pipeline":     self.pipeline_,
            "feature_cols": self._feature_cols,
            "thresholds":   self._thresholds,
            "params": {
                "n_estimators":  self.n_estimators,
                "contamination": self.contamination,
                "random_seed":   self.random_seed,
            },
        }, path)

        # A human-readable metadata sidecar. The project's reproducibility
        # requirements call for saved model metadata, and a pickle is not
        # inspectable without loading it — which requires the same library
        # versions that wrote it.
        meta = {
            "model_type": "IsolationForest",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "random_seed": self.random_seed,
            "n_training_rows": self._train_rows,
            "feature_cols": self._feature_cols,
            "severity_thresholds": self._thresholds,
            "sklearn_version": sklearn.__version__,
            "numpy_version": np.__version__,
            "pandas_version": pd.__version__,
        }
        meta_path = path.with_suffix(".metadata.json")
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        logger.info("Model saved to %s (metadata: %s)", path, meta_path.name)
        return path

    @classmethod
    def load(cls, path: Path | str) -> "IsolationForestDetector":
        """Load a previously saved detector."""
        path = Path(path)
        state = joblib.load(path)
        params = state["params"]
        detector = cls(
            n_estimators  = params["n_estimators"],
            contamination = params["contamination"],
            random_seed   = params["random_seed"],
        )
        detector.pipeline_     = state["pipeline"]
        detector._feature_cols = state["feature_cols"]
        detector._thresholds   = state.get("thresholds", {})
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

    def _classify_severity(self, score: float) -> str:
        """
        Map a continuous anomaly score to a human-readable class using the
        thresholds calibrated on the training distribution.
        """
        if not self._thresholds:
            return "normal"
        if score <= self._thresholds["anomalous"]:
            return "anomalous"
        if score <= self._thresholds["suspicious"]:
            return "suspicious"
        return "normal"

    # ------------------------------------------------------------------
    # Explainability
    # ------------------------------------------------------------------

    def explain(
        self,
        df: pd.DataFrame,
        top_k: int = 3,
    ) -> pd.DataFrame:
        """
        Attribute each row's anomaly score to individual features via SHAP.

        Why this is not optional
        ------------------------
        An anomaly score of -0.07 is not actionable. A network operator
        cannot triage "window 14 is unusual"; they need "window 14 is
        unusual BECAUSE withdrawal_count is 12x its typical value and 47
        new AS adjacencies appeared". The project plan lists an
        interpretation layer and an "Explanation" column in the dashboard,
        and lists explainable AI under future work — this supplies both.

        TreeSHAP applies directly to Isolation Forest because it is a tree
        ensemble, so attributions are exact rather than sampled, and cheap.

        Returns the input frame with:
          shap_top_features : the top_k features driving the score, as a
                              list of (feature, contribution) pairs
          explanation       : a short human-readable string

        Falls back to a z-score based explanation if shap is unavailable,
        so the pipeline never hard-depends on it.
        """
        if self.pipeline_ is None:
            raise RuntimeError("Model not fitted. Call fit() first.")

        X, cols = self._prepare_features(df, expected_cols=self._feature_cols)
        result = df.copy()

        try:
            import shap
        except ImportError:
            logger.warning("shap not installed — using z-score attribution instead.")
            return self._explain_zscore(result, X, cols, top_k)

        scaler = self.pipeline_.named_steps["scaler"]
        forest = self.pipeline_.named_steps["iso_forest"]
        X_scaled = scaler.transform(X)

        if self._explainer is None:
            self._explainer = shap.TreeExplainer(forest)
        values = self._explainer.shap_values(X_scaled, check_additivity=False)

        # A NEGATIVE SHAP value pushes the score down, i.e. towards
        # "anomalous". Those are the contributions worth reporting.
        tops, texts = [], []
        for i in range(values.shape[0]):
            order = np.argsort(values[i])[:top_k]
            pairs = [(cols[j], float(values[i][j])) for j in order]
            tops.append(pairs)
            texts.append(self._phrase(pairs, df.iloc[i] if i < len(df) else None))

        # Serialised as JSON rather than kept as a list of tuples: Parquet
        # cannot infer a schema for mixed (str, float) tuples, and a JSON
        # string is also what the API layer will want to hand the dashboard.
        result["shap_top_features"] = [json.dumps(t) for t in tops]
        result["explanation"] = texts
        return result

    def _explain_zscore(
        self,
        result: pd.DataFrame,
        X: np.ndarray,
        cols: list[str],
        top_k: int,
    ) -> pd.DataFrame:
        """Fallback attribution: features furthest from their column mean."""
        mu = X.mean(axis=0)
        sd = X.std(axis=0)
        sd[sd == 0] = 1.0
        z = (X - mu) / sd

        tops, texts = [], []
        for i in range(X.shape[0]):
            order = np.argsort(-np.abs(z[i]))[:top_k]
            pairs = [(cols[j], float(z[i][j])) for j in order]
            tops.append(pairs)
            texts.append(
                "; ".join(f"{name} {abs(v):.1f} SD {'above' if v > 0 else 'below'} mean"
                          for name, v in pairs)
            )
        result["shap_top_features"] = [json.dumps(t) for t in tops]
        result["explanation"] = texts
        return result

    @staticmethod
    def _phrase(pairs: list[tuple[str, float]], row) -> str:
        """Turn SHAP attributions into a readable sentence."""
        bits = []
        for name, contrib in pairs:
            observed = ""
            if row is not None and name in row.index:
                try:
                    observed = f"={float(row[name]):.4g}"
                except (TypeError, ValueError):
                    observed = ""
            bits.append(f"{name}{observed} (impact {contrib:+.3f})")
        return "Driven by " + ", ".join(bits)

    def interpret(self, result_df: pd.DataFrame) -> pd.DataFrame:
        """
        Map an anomalous window onto a suspected BGP anomaly CLASS.

        This is the interpretation layer the project plan describes. It is
        deliberately a rule layer sitting on top of the model, not a
        classifier: with no labelled multi-class training data, a learned
        classifier here would be inventing categories it was never taught.
        Rules are transparent, auditable and easy to revise as the feature
        set changes.

        Every label is hedged as an INDICATOR. The plan is explicit that the
        system must not claim confirmed attacks, and these heuristics
        emphatically do not establish one.
        """
        df = result_df.copy()

        def _classify(row) -> str:
            tags = []
            g = lambda c: float(row[c]) if c in row.index and pd.notna(row[c]) else 0.0

            if g("origin_change_count") > 0 or g("new_prefix_origin_count") > 0:
                tags.append("possible prefix hijack (MOAS / new origin)")
            if g("new_as_edge_count") > 0 and g("avg_as_path_length") > 0:
                tags.append("possible route leak (unseen AS adjacency)")
            if g("aw_flip_count") > 0 and g("avg_inter_update_s") < 1.0:
                tags.append("route flapping / instability")
            if g("withdrawal_ratio") > 0.5:
                tags.append("withdrawal burst (possible outage)")
            if g("very_specific_count") > 0:
                tags.append("more-specific announcements (deaggregation)")
            if g("as_loop_count") > 0:
                tags.append("AS_PATH loop (protocol violation)")
            return "; ".join(tags) if tags else "unclassified deviation"

        df["indicator"] = df.apply(_classify, axis=1)
        return df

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
        """
        Summarise detection results.

        The counts are drawn from the ``classification`` column only, so
        they always partition the rows. Mixing sklearn's contamination
        label with the calibrated severity classes (as an earlier version
        did) produced buckets that summed to more than the row count,
        because the two use different thresholds.
        """
        n_total = len(result_df)
        cls = result_df["classification"]
        n_flagged = int((result_df["anomaly_label"] == -1).sum())
        return {
            "total_windows": n_total,
            "anomalous": int((cls == "anomalous").sum()),
            "suspicious": int((cls == "suspicious").sum()),
            "normal": int((cls == "normal").sum()),
            # Separate: how many rows sklearn's contamination setting flags.
            "iforest_flagged": n_flagged,
            "anomaly_rate_pct": round(100 * n_flagged / n_total, 2) if n_total else 0.0,
            "score_mean": float(result_df["anomaly_score"].mean()),
            "score_min": float(result_df["anomaly_score"].min()),
            "score_max": float(result_df["anomaly_score"].max()),
        }


# ---------------------------------------------------------------------------
# Bounded-memory scoring of a large prefix-level feature file
# ---------------------------------------------------------------------------

def score_prefix_file(
    features_path: Path | str,
    out_path: Path | str,
    model_path: Path | str,
    fit_rows: int = 300_000,
    batch_rows: int = 250_000,
    max_explain: int = 2_000,
) -> dict:
    """
    Fit on a fixed-seed sample, then score and explain the file in batches.

    A day of prefix-level features is ~6M rows. Isolation Forest builds each
    tree from 256 sampled rows anyway, so fitting on a 300k-row reservoir
    sample gives the same model family; what has to scale is scoring, which
    is done batch by batch straight to Parquet. SHAP explanations are
    computed only for the most anomalous rows (top 1%, at most max_explain).
    """
    import pyarrow as pa
    import pyarrow.parquet as pq
    from src import duckdb_util
    from src.detection.fusion import ML_PERCENTILE_FLOOR

    features_path, out_path = Path(features_path), Path(out_path)
    src = f"read_parquet('{features_path.as_posix()}')"
    with duckdb_util.connect(on_disk=False) as con:
        n = con.execute(f"SELECT count(*) FROM {src}").fetchone()[0]
        sample_sql = (f"SELECT * FROM {src} USING SAMPLE reservoir({fit_rows} ROWS) REPEATABLE ({RANDOM_SEED})"
                      if n > fit_rows else f"SELECT * FROM {src}")
        sample = con.execute(sample_sql).df()

    detector = IsolationForestDetector(features=PREFIX_FEATURES).fit(sample)
    del sample

    pfile = pq.ParquetFile(features_path)

    # Pass 1: scores only, to find the explanation cut-off.
    scores = []
    for batch in pfile.iter_batches(batch_size=batch_rows):
        X, _ = detector._prepare_features(batch.to_pandas(), expected_cols=detector._feature_cols)
        scores.append(detector.pipeline_.decision_function(X))
    scores = np.concatenate(scores)
    # SHAP costs ~0.1 s/row on a 200-tree forest; cap it so a full day does
    # not spend an hour explaining rows nobody will open.
    k = max(1, min(int(len(scores) * (1 - ML_PERCENTILE_FLOOR)), max_explain))
    explain_below = float(np.partition(scores, k - 1)[k - 1])
    del scores

    # Pass 2: full results with explanations, streamed to Parquet.
    writer = schema = None
    flagged = explained = 0
    try:
        for batch in pfile.iter_batches(batch_size=batch_rows):
            res = detector.predict(batch.to_pandas())
            res["explanation"] = pd.Series([None] * len(res), dtype=object, index=res.index)
            mask = res["anomaly_score"] <= explain_below
            if mask.any():
                try:
                    res.loc[mask, "explanation"] = detector.explain(res.loc[mask], top_k=3)["explanation"].values
                    explained += int(mask.sum())
                except Exception as exc:
                    logger.warning("Prefix-level explanation skipped for a batch: %s", exc)
            flagged += int((res["classification"] != "normal").sum())
            if schema is None:
                table = pa.Table.from_pandas(res, preserve_index=False)
                schema = table.schema.set(
                    table.schema.get_field_index("explanation"), pa.field("explanation", pa.string()))
                writer = pq.ParquetWriter(out_path, schema, compression="snappy")
            writer.write_table(pa.Table.from_pandas(res, schema=schema, preserve_index=False))
    finally:
        if writer is not None:
            writer.close()

    detector.save(model_path)
    logger.info("Prefix-level scoring: %d rows, %d flagged, %d explained -> %s",
                n, flagged, explained, out_path.name)
    return {"prefix_results": str(out_path), "prefix_rows": int(n),
            "prefix_flagged": flagged, "prefix_fit_rows": min(int(n), fit_rows),
            "prefix_explained": explained}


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
        print("\n[!] No feature files found in data/features/")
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

    print("  --- Detection Results ---------------------------------")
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
        print("  --- Top Anomalous Windows -----------------------------")
        print(top_anomalies.to_string(index=False))
        print()

    # Save model
    model_path = detector.save()
    print(f"  + Model saved : {model_path}")

    # Save results
    result_path = DATA_FEATURES_DIR / "anomaly_results.parquet"
    result.to_parquet(result_path, index=False)
    print(f"  + Results saved : {result_path}")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
