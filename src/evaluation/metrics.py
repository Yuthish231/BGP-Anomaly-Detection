"""
src/evaluation/metrics.py
==========================
Model Evaluation Utilities

Provides evaluation functions for both:
1. Unsupervised evaluation (when no labels exist)
2. Supervised evaluation (when ground-truth labels are available)

Unsupervised evaluation metrics
--------------------------------
When we have no ground truth, we evaluate the model by asking:
- Is the anomaly score distribution sensible? (bimodal = good separation)
- Do anomalies cluster temporally? (BGP incidents don't happen randomly)
- Do anomaly windows correlate with known BGP events?
- What is the silhouette-like separation between normal/anomaly clusters?

Supervised evaluation metrics (Phase 2)
-----------------------------------------
When ground-truth labels exist:
- Precision = TP / (TP + FP)  — how many flagged are truly anomalous
- Recall    = TP / (TP + FN)  — how many true anomalies did we catch
- F1 Score  = harmonic mean of Precision and Recall
- False Positive Rate (FPR) = FP / (FP + TN)
  In security, high FPR = alert fatigue → practitioners ignore alerts
- AUC-ROC — area under ROC curve (threshold-independent)
- Confusion matrix
"""

import logging
from pathlib import Path

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


class BGPEvaluator:
    """Evaluation utilities for BGP anomaly detection."""

    # ------------------------------------------------------------------
    # Unsupervised evaluation
    # ------------------------------------------------------------------

    @staticmethod
    def summarise_score_distribution(result_df: pd.DataFrame) -> dict:
        """
        Compute descriptive statistics of the anomaly score distribution.

        A well-separated model shows:
        - Bimodal distribution (normal cluster + anomaly cluster)
        - Clear gap between most normal scores and most anomalous scores
        """
        scores = result_df["anomaly_score"].dropna()
        return {
            "count":      int(len(scores)),
            "mean":       float(scores.mean()),
            "std":        float(scores.std()),
            "min":        float(scores.min()),
            "q25":        float(scores.quantile(0.25)),
            "median":     float(scores.median()),
            "q75":        float(scores.quantile(0.75)),
            "max":        float(scores.max()),
            "iqr":        float(scores.quantile(0.75) - scores.quantile(0.25)),
            "pct_anomaly": float(100 * (result_df["anomaly_label"] == -1).mean()),
        }

    @staticmethod
    def temporal_anomaly_clustering(result_df: pd.DataFrame) -> pd.DataFrame:
        """
        Identify contiguous clusters of anomalous time windows.

        BGP incidents typically span multiple consecutive time windows.
        Isolated single-window anomalies are more likely false positives.
        Clusters of 3+ consecutive anomalous windows are high-confidence events.

        Returns a DataFrame of anomaly clusters with start/end times and size.
        """
        if "window_start" not in result_df.columns:
            logger.warning("No 'window_start' column — cannot compute temporal clustering.")
            return pd.DataFrame()

        df = result_df[result_df["anomaly_label"] == -1].copy()
        if df.empty:
            return pd.DataFrame(columns=["cluster_start", "cluster_end", "cluster_size"])

        df = df.sort_values("window_start").reset_index(drop=True)

        clusters   = []
        start_time = df["window_start"].iloc[0]
        prev_time  = df["window_start"].iloc[0]
        size       = 1

        for i in range(1, len(df)):
            curr_time = df["window_start"].iloc[i]
            gap_min   = (curr_time - prev_time).total_seconds() / 60

            if gap_min <= 10:   # Allow up to 2 window gaps (10 min)
                size += 1
            else:
                clusters.append({
                    "cluster_start": start_time,
                    "cluster_end":   prev_time,
                    "cluster_size":  size,
                })
                start_time = curr_time
                size       = 1

            prev_time = curr_time

        clusters.append({
            "cluster_start": start_time,
            "cluster_end":   prev_time,
            "cluster_size":  size,
        })

        cluster_df = pd.DataFrame(clusters)
        cluster_df = cluster_df.sort_values("cluster_size", ascending=False).reset_index(drop=True)
        return cluster_df

    # ------------------------------------------------------------------
    # Supervised evaluation (Phase 2 — requires labels)
    # ------------------------------------------------------------------

    @staticmethod
    def supervised_metrics(
        y_true: np.ndarray | list,
        y_pred: np.ndarray | list,
        y_scores: np.ndarray | list | None = None,
    ) -> dict:
        """
        Compute supervised classification metrics.

        Parameters
        ----------
        y_true   : Ground truth labels (1 = normal, -1 = anomaly)
        y_pred   : Predicted labels
        y_scores : Continuous anomaly scores (for AUC-ROC)

        Returns
        -------
        Dictionary of metric names → values.
        """
        from sklearn.metrics import (
            precision_score, recall_score, f1_score,
            confusion_matrix, roc_auc_score,
        )

        y_true = np.array(y_true)
        y_pred = np.array(y_pred)

        # Convert {-1, 1} labels to {0, 1} for sklearn
        y_true_bin = (y_true == -1).astype(int)
        y_pred_bin = (y_pred == -1).astype(int)

        cm = confusion_matrix(y_true_bin, y_pred_bin)
        tn, fp, fn, tp = cm.ravel() if cm.shape == (2, 2) else (0, 0, 0, 0)

        metrics = {
            "precision":        float(precision_score(y_true_bin, y_pred_bin, zero_division=0)),
            "recall":           float(recall_score(y_true_bin, y_pred_bin, zero_division=0)),
            "f1_score":         float(f1_score(y_true_bin, y_pred_bin, zero_division=0)),
            "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
            "detection_rate":   float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0,
            "true_positives":   int(tp),
            "false_positives":  int(fp),
            "true_negatives":   int(tn),
            "false_negatives":  int(fn),
        }

        if y_scores is not None:
            try:
                # Negate scores: more negative = more anomalous
                metrics["auc_roc"] = float(roc_auc_score(y_true_bin, -np.array(y_scores)))
            except Exception as exc:
                logger.warning("Could not compute AUC-ROC: %s", exc)

        return metrics

    @staticmethod
    def print_metrics_report(metrics: dict) -> None:
        """Print a formatted metrics report."""
        print("\n" + "-" * 40)
        print("  Evaluation Metrics")
        print("-" * 40)
        for k, v in metrics.items():
            if isinstance(v, float):
                print(f"  {k:<25}: {v:.4f}")
            else:
                print(f"  {k:<25}: {v}")
        print("-" * 40)
