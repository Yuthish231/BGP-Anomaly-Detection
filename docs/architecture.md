# System Architecture

## Overview

The BGP Anomaly Detection system follows a layered pipeline architecture where each layer has a single, well-defined responsibility. This design makes each component independently testable, replaceable, and extensible.

## Component Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        DATA SOURCES                             │
│                                                                 │
│  RIPE RIS (https://data.ris.ripe.net)                          │
│  RouteViews (http://archive.routeviews.org)                    │
│  Format: MRT (RFC 6396), gzip compressed                       │
└─────────────────────────┬───────────────────────────────────────┘
                          │ HTTP download
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  INGESTION LAYER   src/ingestion/bgp_loader.py                 │
│                                                                 │
│  - Download MRT update files from RIPE RIS / RouteViews        │
│  - Local cache check (idempotent, never re-downloads)          │
│  - SHA256 checksum logging                                      │
│  - Support for known BGP event targeting                        │
│  Output: raw .gz MRT files in data/raw/ or data/samples/       │
└─────────────────────────┬───────────────────────────────────────┘
                          │ MRT binary files
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  PARSING LAYER     src/parsing/bgp_parser.py                   │
│                                                                 │
│  Library: mrtparse (pure Python, cross-platform)               │
│  - Decode MRT BGP4MP_MESSAGE records                           │
│  - Extract BGP UPDATE (type=2) messages                        │
│  - Separate ANNOUNCE (NLRI) and WITHDRAW records               │
│  - Extract AS_PATH, origin AS, prefix, peer info               │
│  Output: structured pandas DataFrame → data/processed/*.parquet │
└─────────────────────────┬───────────────────────────────────────┘
                          │ Raw structured records
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  PREPROCESSING     src/preprocessing/cleaner.py                │
│                                                                 │
│  - Drop duplicate records                                       │
│  - Validate CIDR prefix format (IPv4 and IPv6)                 │
│  - Handle missing origin_as in announcements                   │
│  - Optional bogon prefix filtering                              │
│  - Add derived columns (is_ipv6, prefix_length_class)          │
│  - Sort by timestamp                                            │
│  Output: data/processed/*_clean.parquet                        │
└─────────────────────────┬───────────────────────────────────────┘
                          │ Clean records
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  FEATURE ENGINEERING   src/features/extractor.py               │
│                                                                 │
│  Record-level features:                                        │
│    unique_as_count, has_as_loop, is_host_route                 │
│                                                                 │
│  Time-window aggregated features (configurable window W):      │
│    announcement_count, withdrawal_count, withdrawal_ratio      │
│    unique_prefix_count, unique_origin_as_count                 │
│    avg/max/min/std as_path_length                              │
│    origin_change_count (primary hijack signal)                 │
│    path_change_count, avg_inter_update_s (flapping signal)     │
│  Output: data/features/features_w5min.parquet                  │
└─────────────────────────┬───────────────────────────────────────┘
                          │ Feature matrix (N_windows × N_features)
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  ML LAYER          src/models/                                  │
│                                                                 │
│  Phase 1 — Unsupervised:                                       │
│    IsolationForest (sklearn)                                    │
│    Pipeline: StandardScaler → IsolationForest                  │
│    Output: anomaly_score, anomaly_label, classification        │
│                                                                 │
│  Phase 2 — Supervised (future):                                │
│    RandomForest, XGBoost (requires labelled data)              │
│  Output: models/trained/isolation_forest.pkl                   │
└─────────────────────────┬───────────────────────────────────────┘
                          │ Predictions + scores
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  EVALUATION        src/evaluation/metrics.py                   │
│                                                                 │
│  Unsupervised: score distribution analysis, temporal           │
│               clustering of anomalous windows                  │
│  Supervised (Phase 2): Precision, Recall, F1, FPR, AUC-ROC    │
└─────────────────────────┬───────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  STORAGE           PostgreSQL (via SQLAlchemy)                  │
│                                                                 │
│  Tables (future):                                              │
│    bgp_events     — parsed BGP records                         │
│    features       — engineered feature windows                  │
│    predictions    — anomaly scores and labels                   │
│    anomalies      — confirmed anomaly events                    │
│    model_runs     — model metadata and hyperparameters          │
└─────────────────────────┬───────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  BACKEND API       backend/ (FastAPI)                           │
│                                                                 │
│  Endpoints (future):                                           │
│    GET /api/events       — paginated BGP events                 │
│    GET /api/anomalies    — detected anomalies                   │
│    GET /api/stats        — routing statistics                   │
│    POST /api/predict     — run prediction on new data          │
└─────────────────────────┬───────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│  FRONTEND          frontend/ (React + Vite + Tailwind)          │
│                                                                 │
│  Dashboard (future):                                           │
│    BGP activity timeline                                        │
│    Anomaly heatmap                                             │
│    AS path visualisation                                        │
│    Alert panel                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Data Flow

```
data/raw/                   ← MRT .gz files (never modified)
    ↓ BGPParser
data/processed/             ← Parsed Parquet (structured records)
    ↓ BGPCleaner
data/processed/*_clean      ← Cleaned Parquet
    ↓ BGPFeatureExtractor
data/features/              ← Feature matrix Parquet
    ↓ IsolationForestDetector
data/features/anomaly_results.parquet  ← Scores + labels
models/trained/             ← Serialised model files
```

## Design Decisions

### Why MRT format?
MRT (RFC 6396) is the universal standard for archiving BGP routing data.
Both RIPE RIS and RouteViews publish in MRT. All major BGP analysis tools
support it. Alternatives (like live BGP streams) are more complex and
not needed for historical analysis.

### Why mrtparse over PyBGPStream?
PyBGPStream requires compilation of the C library `libbgpstream`, which has
no Windows binary distribution and significant Linux build complexity.
mrtparse is pure Python, pip-installable on all platforms, and suitable
for our batch processing workload. For future real-time streaming,
migrating to PyBGPStream would be appropriate.

### Why time-window aggregation?
Individual BGP UPDATE messages are too granular for ML. A single message
cannot distinguish normal routing from an attack; we need to observe
PATTERNS over time. 5-minute windows align with RIPE RIS file boundaries
and provide a good balance between temporal resolution and statistical
significance within each window.

### Why Isolation Forest first?
See docs/research-notes.md for the full literature review. In brief:
- No labels required (unsupervised)
- Explicitly models anomalies (not just cluster boundaries)
- O(n log n) — efficient for large BGP datasets
- Interpretable: anomaly score reflects isolation depth
