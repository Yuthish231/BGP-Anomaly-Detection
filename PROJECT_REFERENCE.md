# BGP Anomaly Detection — Project Reference & Handoff Document

> **IMPORTANT**: This is the canonical state-of-project document.
> Any model or developer picking up this project MUST read this file first.
> Update this file after every significant work session.

---

## Project Identity

| Field | Value |
|-------|-------|
| **Title** | AI-Based BGP Route Anomaly Detection Using Machine Learning |
| **Type** | MSc Cyber Security Capstone Project |
| **Project Root** | `c:\Desktop_Items\Study\Sem9\Capstone\bgp-anomaly-detection\` |
| **Last Updated** | 2026-08-10 |
| **Current Phase** | Phase 1 — Initialization COMPLETE |
| **Next Phase** | Phase 2 — Dataset Acquisition and BGP Parsing |

---

## Current Status Summary

PHASE 1 INITIALIZATION: COMPLETE
PHASE 2 DATA PIPELINE:  IN PROGRESS (First real BGP dataset parsed, cleaned, features extracted, IF model fitted)
PHASE 3 ML BASELINE:    IN PROGRESS (Isolation Forest ran on real data features)
PHASE 4 BACKEND API:    NOT STARTED
PHASE 5 FRONTEND:       NOT STARTED

Test suite: 29/29 unit tests passing (100% pass)
Git commits: 3 commits on master branch
Real BGP data: updates.20260803.0000.gz (RIPE RIS rrc00) — 50,000 raw records -> 41,278 clean records in data/processed/

---

## Completed Work

### Real BGP Data Acquisition & Parsing
- Downloaded `updates.20260803.0000.gz` (4.73 MB compressed) from RIPE RIS (`rrc00`)
- Updated `bgp_parser.py` with `_get_type_val` to parse `mrtparse` dictionary types (`{2: 'UPDATE'}`)
- Parsed 50,000 raw BGP records (8,075 unique prefixes, 1,535 origin ASes, 51 peer routers)
- Cleaned dataset with `cleaner.py`: 41,278 clean records (8,722 duplicate records dropped)
- Extracted time-window features with `extractor.py` (added `window_seconds` support for sub-minute windows)
- Trained Isolation Forest on real BGP features (`data/features/features_w5s.parquet`)
- Anomaly detection output: 8 time windows, 1 anomaly detected (window `00:00:20`, score `-0.0193`, update volume drop)
- Created exploratory analysis notebook: `notebooks/01_data_exploration.ipynb`

### Environment Verified
Python 3.12.10, Git 2.45.2, Node.js 20.16.0, npm 10.8.1, Docker 28.3.2, PostgreSQL 17.5
Disk free: ~91 GB

### Python Virtual Environment
- Location: bgp-anomaly-detection\venv\
- Activate: .\venv\Scripts\Activate.ps1 (Windows PowerShell)
- All packages verified importable

### Key Packages Installed
mrtparse 2.2.0, pandas 3.0.5, scikit-learn 1.9.0, xgboost 3.4.0, matplotlib 3.11.1,
fastapi 0.141.1, uvicorn 0.52.1, sqlalchemy 2.x, psycopg2-binary 2.x, pytest 9.1.1

### Project Structure Created
All directories and files created — see README.md for full tree.
31 files committed. All src/ modules implemented. All tests passing.

### Git History
6d47f2c  fix: pandas 3.x freq alias (5T -> 5min), fix test assertion
76f994a  feat: initialize BGP anomaly detection project (31 files)

---

## Key Decisions Made

1. BGP Parsing Library: mrtparse (NOT PyBGPStream)
   PyBGPStream needs C library compilation — not feasible on Windows without effort.
   mrtparse is pure Python, pip-installable, cross-platform. Documented in architecture.md.

2. Data Source: RIPE RIS rrc00 (primary), RouteViews (secondary)
   Files every 5 min: updates.YYYYMMDD.HHMM.gz. Free, no registration.

3. Time Window: 5 minutes (configurable via FEATURE_WINDOW_MINUTES in .env)
   Aligns with RIPE RIS file boundaries. Configurable.

4. ML Strategy: Isolation Forest first (unsupervised)
   BGP labels are scarce. IF needs no labels, is O(n log n), interpretable.
   Phase 2 adds Random Forest + XGBoost ONLY after labelled data is confirmed.
   Contamination=5% is a starting hyperparameter, not ground truth.

5. Storage: Parquet for intermediate data, PostgreSQL for production (Phase 4+)
   data/raw/ -> data/processed/ -> data/features/ (never modify raw)

6. CRITICAL: pandas 3.x uses "5min" not "5T" for minutes frequency string.
   Bug caught by tests and fixed.

---

## Features Implemented (17 total, in extractor.py)

origin_change_count    — Prefix hijacking (PRIMARY SIGNAL)
avg_inter_update_s     — Route flapping (PRIMARY SIGNAL)
announcement_count     — Volume bursts
withdrawal_count       — Route instability
withdrawal_ratio       — Unusual withdrawal patterns
unique_prefix_count    — Route leaks
unique_origin_as_count — Multiple hijack attempts
unique_peer_count      — Peer diversity anomalies
avg_as_path_length     — Route leaks / origin spoofing
max_as_path_length     — Path inflation
min_as_path_length     — Short path hijacking
std_as_path_length     — Path inconsistency
as_loop_count          — Protocol violations
host_route_count       — /32 hijacking
very_specific_count    — Deaggregation attacks
path_change_count      — Path manipulation
total_update_count     — General volume anomaly

Full academic justification: docs/features.md

---

## Data Schema

Raw BGP Record (output of bgp_parser.py):
  timestamp, prefix, prefix_length, origin_as, as_path, as_path_length,
  update_type (A/W), collector, peer_as, peer_ip

Feature Record (output of extractor.py):
  window_start, window_end, + all 17 features above

---

## How to Run the Pipeline

.\venv\Scripts\Activate.ps1
python -m src.ingestion.bgp_loader      # Download sample
python -m src.parsing.bgp_parser        # Parse MRT -> Parquet
python -m src.preprocessing.cleaner    # Clean records
python -m src.features.extractor        # Extract features
python -m src.models.isolation_forest   # Train + get anomaly scores
python -m pytest tests/ -v -m "not integration"  # Run tests

---

## Known Issues

#1 pandas 3.x T alias: FIXED — using "5min" not "5T"
#2 Test assertion for missing prefix: FIXED
#3 No real BGP data yet: OPEN — Phase 2 downloads first sample
#4 pip hung with Tee-Object piping: RESOLVED — use pip.exe directly

---

## Pending Tasks (Ordered)

### NEXT — Phase 2: Dataset Acquisition and BGP Parsing
[ ] Run python -m src.ingestion.bgp_loader (download first real BGP sample)
[ ] Run python -m src.parsing.bgp_parser
[ ] Verify record counts, data quality
[ ] Run python -m src.preprocessing.cleaner
[ ] Create notebooks/01_data_exploration.ipynb
[ ] EDA: record counts, A vs W ratio, prefix distribution, path lengths
[ ] Document dataset in docs/dataset.md

### Phase 3: Feature Extraction and ML Baseline
[ ] Run python -m src.features.extractor on real data
[ ] Review feature value distributions
[ ] Run python -m src.models.isolation_forest — first real anomaly scores
[ ] Evaluate: score distribution, temporal clustering, top anomalies
[ ] Create notebooks/02_bgp_analysis.ipynb and 03_feature_analysis.ipynb

### Phase 4: Backend API (FastAPI)
[ ] Design PostgreSQL schema
[ ] Implement SQLAlchemy models
[ ] Implement FastAPI routes
[ ] Write API tests

### Phase 5: Supervised Learning (requires labels)
[ ] Identify labelled dataset (CAIDA hijack events)
[ ] Implement random_forest.py
[ ] Implement xgboost_model.py
[ ] Compare models with metrics

### Phase 6: Frontend (React + Vite + Tailwind)
[ ] Scaffold React app
[ ] BGP activity timeline, anomaly dashboard, AS path viz, alert panel

---

## Open Questions

1. Target a known BGP incident for first download?
   YouTube hijack 2008-02-24 is an option — qualitative ground truth available.
   Default: recent 5-min file from rrc00.

2. Time range for first download?
   Plan: single 5-min file first, scale to 24h if pipeline works.

3. When to create notebooks/01_data_exploration.ipynb?
   Phase 2 (next milestone).

---

## Critical Rules for Future Models

DO NOT redo the initialization. The project is already initialized.
DO NOT reinstall packages. All are in venv/.
DO NOT re-create files that already exist. Check first.
DO NOT use python without venv. Use .\venv\Scripts\python.exe or activate first.
DO NOT use "5T" as pandas frequency. Use "5min". (pandas 3.x breaking change)
DO NOT modify data/raw/ once data is downloaded.
DO NOT implement Random Forest or XGBoost until a labelled dataset is confirmed.
DO NOT start the frontend until the ML pipeline is validated end-to-end.

The user is an MSc Cyber Security student who understands BGP theory.
Explain implementation decisions; do not over-explain basic networking.

---

## Key Files Quick Reference

src/config.py                  — All config, import this, never hardcode paths
src/ingestion/bgp_loader.py    — Download BGP MRT files from RIPE RIS
src/parsing/bgp_parser.py      — Parse MRT -> pandas DataFrame
src/preprocessing/cleaner.py   — Clean parsed records
src/features/extractor.py      — Extract 17 ML features (5-min windows)
src/models/isolation_forest.py — Train + predict with Isolation Forest
src/evaluation/metrics.py      — Evaluate models
docs/features.md               — Feature rationale + academic references
docs/dataset.md                — Data sources, schema, licensing
docs/research-notes.md         — Literature review, decisions log

---

## Academic References to Cite

1. Liu et al. (2008) — Isolation Forest — ICDM 2008
2. Lad et al. (2006) — PHAS prefix hijack alert system — USENIX Security
3. Sermpezis et al. (2018) — ARTEMIS BGP hijack detection — IEEE/ACM ToN
4. Hu and Mao (2007) — Real-time IP prefix hijacking detection — IEEE S&P
5. Labovitz et al. (1998) — BGP route flapping — IEEE/ACM ToN
