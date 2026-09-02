"""
src/models/random_forest.py
============================
Random Forest — Supervised BGP Anomaly Classifier

IMPLEMENTED. See src/models/supervised.py for the actual implementation;
this module is a thin alias kept because the project structure documents
this filename.

Historical note
---------------
This file used to raise NotImplementedError, on the reasoning that no
reliable labelled dataset existed. That constraint has been lifted by
src/labeling/, which provides three independent, non-circular label
sources (RPKI validation, a documented-incident catalogue, and synthetic
injection). See the module docstring of supervised.py for which source is
appropriate for training versus testing.

Usage
-----
    from src.models.random_forest import RandomForestDetector

    clf = RandomForestDetector()
    report = clf.fit_evaluate(features_df, labels)

    python -m src.models.supervised --features F.parquet --truth T.parquet \
        --algorithm random_forest
"""

from src.models.supervised import SupervisedDetector


class RandomForestDetector(SupervisedDetector):
    """SupervisedDetector pinned to the Random Forest algorithm."""

    def __init__(self, **kwargs):
        kwargs.pop("algorithm", None)
        super().__init__(algorithm="random_forest", **kwargs)


if __name__ == "__main__":
    from src.models.supervised import main
    main()
