"""
tests/test_models.py
=====================
Unit tests for the Isolation Forest anomaly detector.
"""

import sys
from pathlib import Path
import pytest
import pandas as pd
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.models.isolation_forest import IsolationForestDetector, DETECTION_FEATURES


@pytest.fixture
def synthetic_features():
    """
    Generate a synthetic feature DataFrame that mimics BGP time-window features.

    We create 100 'normal' windows and 5 clear 'anomalies' with extreme values.
    The anomalies should have very high origin_change_count and withdrawal_count.
    """
    rng = np.random.default_rng(42)
    n_normal   = 100
    n_anomaly  = 5

    # Normal windows: moderate, realistic-ish values
    normal = {
        "announcement_count":     rng.integers(50, 200, n_normal),
        "withdrawal_count":       rng.integers(0,  30,  n_normal),
        "total_update_count":     rng.integers(50, 230, n_normal),
        "withdrawal_ratio":       rng.uniform(0, 0.15, n_normal),
        "unique_prefix_count":    rng.integers(20, 100, n_normal),
        "unique_origin_as_count": rng.integers(10, 50,  n_normal),
        "unique_peer_count":      rng.integers(5,  20,  n_normal),
        "avg_as_path_length":     rng.uniform(3, 6, n_normal),
        "max_as_path_length":     rng.integers(5, 10, n_normal),
        "min_as_path_length":     rng.integers(1, 4,  n_normal),
        "std_as_path_length":     rng.uniform(0, 1.5, n_normal),
        "as_loop_count":          np.zeros(n_normal, dtype=int),
        "host_route_count":       rng.integers(0, 5, n_normal),
        "very_specific_count":    rng.integers(0, 10, n_normal),
        "origin_change_count":    np.zeros(n_normal, dtype=int),
        "path_change_count":      rng.integers(0, 5, n_normal),
        "avg_inter_update_s":     rng.uniform(5, 60, n_normal),
    }

    # Anomalous windows: extreme values
    anomaly = {
        "announcement_count":     [1000, 50,  2000, 100,  500 ],
        "withdrawal_count":       [800,  10,  1800, 5,    300 ],
        "total_update_count":     [1800, 60,  3800, 105,  800 ],
        "withdrawal_ratio":       [0.8,  0.2, 0.95, 0.05, 0.6 ],
        "unique_prefix_count":    [5,    2,   3,    200,  10  ],
        "unique_origin_as_count": [1,    1,   1,    50,   2   ],
        "unique_peer_count":      [1,    1,   1,    20,   1   ],
        "avg_as_path_length":     [1.0,  15,  1.0,  8,    2.0 ],
        "max_as_path_length":     [1,    25,  2,    12,   3   ],
        "min_as_path_length":     [1,    14,  1,    7,    2   ],
        "std_as_path_length":     [0,    2,   0.5,  1.5,  0   ],
        "as_loop_count":          [0,    5,   0,    0,    0   ],
        "host_route_count":       [0,    0,   0,    50,   0   ],
        "very_specific_count":    [0,    0,   0,    80,   0   ],
        "origin_change_count":    [10,   0,   15,   0,    5   ],
        "path_change_count":      [8,    0,   12,   0,    4   ],
        "avg_inter_update_s":     [0.1,  200, 0.05, 120,  0.2 ],
    }

    normal_df  = pd.DataFrame(normal)
    anomaly_df = pd.DataFrame(anomaly)
    return pd.concat([normal_df, anomaly_df], ignore_index=True)


class TestIsolationForestDetector:

    def test_fit_predict_returns_dataframe(self, synthetic_features):
        detector = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        result = detector.fit_predict(synthetic_features)
        assert isinstance(result, pd.DataFrame)
        assert "anomaly_score" in result.columns
        assert "anomaly_label" in result.columns
        assert "classification" in result.columns

    def test_anomaly_labels_are_valid(self, synthetic_features):
        """Labels must be either 1 (normal) or -1 (anomaly)."""
        detector = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        result = detector.fit_predict(synthetic_features)
        assert set(result["anomaly_label"].unique()).issubset({1, -1})

    def test_classification_values_are_valid(self, synthetic_features):
        """Classification must be one of the three valid strings."""
        detector = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        result = detector.fit_predict(synthetic_features)
        valid = {"normal", "suspicious", "anomalous"}
        assert set(result["classification"].unique()).issubset(valid)

    def test_reproducibility(self, synthetic_features):
        """Same seed must produce identical results."""
        d1 = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        d2 = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        r1 = d1.fit_predict(synthetic_features)
        r2 = d2.fit_predict(synthetic_features)
        pd.testing.assert_series_equal(r1["anomaly_score"], r2["anomaly_score"])

    def test_score_summary_structure(self, synthetic_features):
        """Score summary must contain all expected keys."""
        detector = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        result = detector.fit_predict(synthetic_features)
        summary = detector.score_summary(result)
        for key in ["total_windows", "anomalous", "normal", "anomaly_rate_pct"]:
            assert key in summary, f"Missing key in summary: {key}"

    def test_save_and_load(self, tmp_path, synthetic_features):
        """Saved model must produce same results after loading."""
        detector = IsolationForestDetector(n_estimators=50, contamination=0.05, random_seed=42)
        detector.fit(synthetic_features)
        model_path = tmp_path / "test_model.pkl"
        detector.save(model_path)

        loaded  = IsolationForestDetector.load(model_path)
        result1 = detector.predict(synthetic_features)
        result2 = loaded.predict(synthetic_features)
        pd.testing.assert_series_equal(result1["anomaly_score"], result2["anomaly_score"])

    def test_predict_without_fit_raises(self, synthetic_features):
        """predict() before fit() must raise RuntimeError."""
        detector = IsolationForestDetector()
        with pytest.raises(RuntimeError):
            detector.predict(synthetic_features)
