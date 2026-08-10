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
MODELS_DIR         = PROJECT_ROOT / os.getenv("MODELS_DIR",         "models/trained")
NOTEBOOKS_DIR      = PROJECT_ROOT / "notebooks"

# Ensure directories exist when config is imported
for _d in [DATA_RAW_DIR, DATA_PROCESSED_DIR, DATA_FEATURES_DIR,
           DATA_SAMPLES_DIR, MODELS_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Reproducibility
# ---------------------------------------------------------------------------
RANDOM_SEED: int = int(os.getenv("RANDOM_SEED", 42))

# ---------------------------------------------------------------------------
# BGP Data Sources
# ---------------------------------------------------------------------------
RIPE_RIS_BASE_URL    = os.getenv("RIPE_RIS_BASE_URL",    "https://data.ris.ripe.net")
ROUTEVIEWS_BASE_URL  = os.getenv("ROUTEVIEWS_BASE_URL",  "http://archive.routeviews.org")

# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------
POSTGRES_HOST     = os.getenv("POSTGRES_HOST",     "localhost")
POSTGRES_PORT     = int(os.getenv("POSTGRES_PORT", 5432))
POSTGRES_DB       = os.getenv("POSTGRES_DB",       "bgp_anomaly")
POSTGRES_USER     = os.getenv("POSTGRES_USER",     "bgp_user")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "change_me_securely")
DATABASE_URL      = (
    f"postgresql://{POSTGRES_USER}:{POSTGRES_PASSWORD}"
    f"@{POSTGRES_HOST}:{POSTGRES_PORT}/{POSTGRES_DB}"
)

# ---------------------------------------------------------------------------
# Feature Engineering
# ---------------------------------------------------------------------------
# Time-window sizes (in minutes) for aggregated features
FEATURE_WINDOWS_MINUTES: list[int] = [1, 5, 15, 60]
DEFAULT_WINDOW_MINUTES: int = int(os.getenv("FEATURE_WINDOW_MINUTES", 5))

# ---------------------------------------------------------------------------
# Isolation Forest
# ---------------------------------------------------------------------------
ISOLATION_FOREST_N_ESTIMATORS:  int   = int(   os.getenv("ISOLATION_FOREST_N_ESTIMATORS",  100))
ISOLATION_FOREST_CONTAMINATION: float = float( os.getenv("ISOLATION_FOREST_CONTAMINATION", 0.05))
# contamination = expected proportion of anomalies (5% is a reasonable starting assumption)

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
