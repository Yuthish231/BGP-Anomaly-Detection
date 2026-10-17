"""
src/config.py
=============
Central configuration for the BGP Anomaly Detection pipeline.

All tunable parameters live here. Components import from this module
rather than hard-coding values, making the pipeline reproducible and
easy to adjust without touching logic code.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load .env (only relevant when running outside Docker)
# ---------------------------------------------------------------------------
load_dotenv()

# ---------------------------------------------------------------------------
# Project root — all paths are relative to here
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------
DATA_RAW_DIR      = PROJECT_ROOT / os.getenv("DATA_RAW_DIR",       "data/raw")
DATA_PROCESSED_DIR = PROJECT_ROOT / os.getenv("DATA_PROCESSED_DIR", "data/processed")
DATA_FEATURES_DIR  = PROJECT_ROOT / os.getenv("DATA_FEATURES_DIR",  "data/features")
DATA_SAMPLES_DIR   = PROJECT_ROOT / os.getenv("DATA_SAMPLES_DIR",   "data/samples")
DATA_EXTERNAL_DIR  = PROJECT_ROOT / os.getenv("DATA_EXTERNAL_DIR",  "data/external")
DATA_RESULTS_DIR   = PROJECT_ROOT / os.getenv("DATA_RESULTS_DIR",   "data/results")
MODELS_DIR         = PROJECT_ROOT / os.getenv("MODELS_DIR",         "models/trained")
RUNS_DIR           = PROJECT_ROOT / os.getenv("RUNS_DIR",           "runs")
NOTEBOOKS_DIR      = PROJECT_ROOT / "notebooks"

# Ensure directories exist when config is imported
for _d in [DATA_RAW_DIR, DATA_PROCESSED_DIR, DATA_FEATURES_DIR, DATA_RESULTS_DIR,
           DATA_SAMPLES_DIR, DATA_EXTERNAL_DIR, MODELS_DIR, RUNS_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Reproducibility
# ---------------------------------------------------------------------------
RANDOM_SEED: int = int(os.getenv("RANDOM_SEED", 42))

# ---------------------------------------------------------------------------
# BGP Data Sources
# ---------------------------------------------------------------------------
RIPE_RIS_BASE_URL    = os.getenv("RIPE_RIS_BASE_URL",    "https://data.ris.ripe.net")
ROUTEVIEWS_BASE_URL  = os.getenv("ROUTEVIEWS_BASE_URL",  "https://archive.routeviews.org")

# Default collector used by the loader/parser when none is given.
# rrc00 is RIPE's multi-hop "global" collector with the broadest peer set.
DEFAULT_COLLECTOR: str = os.getenv("DEFAULT_COLLECTOR", "rrc00")

# Concurrent HTTP downloads. RIPE tolerates modest parallelism; keep this
# low enough to stay a well-behaved consumer of a free public archive.
DOWNLOAD_WORKERS: int = int(os.getenv("DOWNLOAD_WORKERS", 6))

# ---------------------------------------------------------------------------
# MRT Parsing
# ---------------------------------------------------------------------------
# "auto"     — use pybgpkit-parser when installed, else mrtparse
# "bgpkit"   — force the Rust-backed parser (raises if not installed)
# "mrtparse" — force the pure-Python fallback
PARSER_BACKEND: str = os.getenv("PARSER_BACKEND", "auto")

# Processes for the per-file parse and clean stages. Each holds one 5-minute
# file (~400k records, ~1 GB peak) in memory, so keep this well under RAM/1GB.
PIPELINE_WORKERS: int = int(os.getenv("PIPELINE_WORKERS", max(1, min(4, (os.cpu_count() or 2) - 2))))

# DuckDB: "auto" caps memory at half of the RAM free when a stage starts
# (see src/duckdb_util.py); large intermediates spill to DUCKDB_TEMP_DIR.
DUCKDB_MEMORY_LIMIT: str = os.getenv("DUCKDB_MEMORY_LIMIT", "auto")
DUCKDB_THREADS: int = int(os.getenv("DUCKDB_THREADS", 4))
DUCKDB_TEMP_DIR = PROJECT_ROOT / os.getenv("DUCKDB_TEMP_DIR", "data/.duckdb_tmp")

# Feature extraction processes at most this many records per slice (prefix
# bucket or time chunk), so peak memory is bounded regardless of run length.
FEATURE_ROWS_PER_SLICE: int = int(os.getenv("FEATURE_ROWS_PER_SLICE", 6_000_000))

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
# SQLite by default: zero setup, so the API and dashboard run on any machine
# straight after the pipeline. PostgreSQL (the production target, and what
# docker-compose provides) is selected by setting DATABASE_URL, e.g.
#   postgresql+psycopg2://bgp_user:secret@localhost:5432/bgp_anomaly
# The schema is plain SQLAlchemy and identical on both.
POSTGRES_HOST     = os.getenv("POSTGRES_HOST",     "localhost")
POSTGRES_PORT     = int(os.getenv("POSTGRES_PORT", 5432))
POSTGRES_DB       = os.getenv("POSTGRES_DB",       "bgp_anomaly")
POSTGRES_USER     = os.getenv("POSTGRES_USER",     "bgp_user")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "change_me_securely")
DATABASE_URL: str = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{(PROJECT_ROOT / 'data' / 'bgp_anomaly.db').as_posix()}",
)

# Incident correlation: alerts with the same key further apart than this
# start a new incident.
INCIDENT_GAP_MINUTES: float = float(os.getenv("INCIDENT_GAP_MINUTES", 10))

# ---------------------------------------------------------------------------
# Feature Engineering
# ---------------------------------------------------------------------------
# Time-window sizes (in minutes) for aggregated features
FEATURE_WINDOWS_MINUTES: list[int] = [1, 5, 15, 60]
DEFAULT_WINDOW_MINUTES: int = int(os.getenv("FEATURE_WINDOW_MINUTES", 1))

# Per-prefix feature rows explode combinatorially (windows x prefixes).
# Only keep prefix-windows with at least this many updates — a prefix that
# was announced once in a window carries no behavioural signal and would
# otherwise dominate the dataset with near-identical near-zero rows.
PREFIX_MIN_UPDATES_PER_WINDOW: int = int(os.getenv("PREFIX_MIN_UPDATES_PER_WINDOW", 2))

# ---------------------------------------------------------------------------
# Isolation Forest
# ---------------------------------------------------------------------------
ISOLATION_FOREST_N_ESTIMATORS:  int   = int(   os.getenv("ISOLATION_FOREST_N_ESTIMATORS",  200))
ISOLATION_FOREST_CONTAMINATION: float = float( os.getenv("ISOLATION_FOREST_CONTAMINATION", 0.02))
# contamination = expected proportion of anomalies. It sets the decision
# threshold, NOT the fit. Treat it as a hyperparameter to sweep, never as a
# measurement of how many anomalies the data contains.

# ---------------------------------------------------------------------------
# Streaming detector (River Half-Space Trees) — Phase 5 real-time inference
# ---------------------------------------------------------------------------
HST_N_TREES:      int = int(os.getenv("HST_N_TREES", 40))
HST_HEIGHT:       int = int(os.getenv("HST_HEIGHT", 8))
HST_WINDOW_SIZE:  int = int(os.getenv("HST_WINDOW_SIZE", 250))
# Score above this is reported as an anomaly by the streaming detector.
HST_THRESHOLD:  float = float(os.getenv("HST_THRESHOLD", 0.9))

# ---------------------------------------------------------------------------
# RPKI (Resource Public Key Infrastructure) validation
# ---------------------------------------------------------------------------
# Validated ROA Payload dumps. RIPE publishes a daily archive per trust
# anchor; the "rpki-client" JSON from Cloudflare is a convenient live union
# of all five RIRs. Both are free and require no registration.
RPKI_VRP_URL: str = os.getenv(
    "RPKI_VRP_URL", "https://rpki.cloudflare.com/rpki.json"
)
RPKI_CACHE_DAYS: int = int(os.getenv("RPKI_CACHE_DAYS", 1))

# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------
# Fraction of windows to corrupt when running synthetic anomaly injection.
INJECTION_RATE: float = float(os.getenv("INJECTION_RATE", 0.02))

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")

# ---------------------------------------------------------------------------
# Backend / API
# ---------------------------------------------------------------------------
API_HOST:   str  = os.getenv("API_HOST",   "0.0.0.0")
API_PORT:   int  = int(os.getenv("API_PORT", 8000))
API_RELOAD: bool = os.getenv("API_RELOAD", "true").lower() == "true"
