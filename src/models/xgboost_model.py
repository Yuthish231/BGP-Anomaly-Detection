"""
src/models/xgboost_model.py
============================
XGBoost — Supervised BGP Anomaly Classifier

IMPLEMENTED. See src/models/supervised.py for the actual implementation;
this module is a thin alias kept because the project structure documents
this filename.

Gradient boosting is generally the stronger learner on tabular data, but
it is also the more likely to overfit a small, autocorrelated feature
matrix. Compare it against Random Forest under the SAME TimeSeriesSplit
before claiming either is better — with only a few hundred windows the
difference is often inside fold-to-fold variance.

Usage
-----
    from src.models.xgboost_model import XGBoostDetector

    clf = XGBoostDetector()
    report = clf.fit_evaluate(features_df, labels)

    python -m src.models.supervised --features F.parquet --truth T.parquet \
        --algorithm xgboost
"""

from src.models.supervised import SupervisedDetector


class XGBoostDetector(SupervisedDetector):
    """SupervisedDetector pinned to the XGBoost algorithm."""

    def __init__(self, **kwargs):
        kwargs.pop("algorithm", None)
        super().__init__(algorithm="xgboost", **kwargs)


if __name__ == "__main__":
    from src.models.supervised import main
    main()
