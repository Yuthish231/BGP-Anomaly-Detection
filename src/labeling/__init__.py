"""
src/labeling/
==============
Ground-truth construction for BGP anomaly detection.

Three complementary label sources, each with different strengths:

  incidents.py — documented real-world routing incidents (realistic, sparse)
  rpki.py      — RPKI ROA validation of announcements (dense, noisy, objective)
  synthetic.py — controlled anomaly injection (exact, artificial)

See incidents.py for the rationale on why all three are used together.
"""
