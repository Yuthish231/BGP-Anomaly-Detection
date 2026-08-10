"""
backend/main.py
================
FastAPI Backend — BGP Anomaly Detection API

PHASE: This module is a placeholder for Phase 3 (after the ML pipeline is validated).
Do not implement the full API until:
  1. The Isolation Forest baseline is producing reliable results
  2. The feature pipeline is stable
  3. PostgreSQL schema is designed

Current state: Defines the app and a health check endpoint only.
"""

from fastapi import FastAPI

app = FastAPI(
    title       = "BGP Anomaly Detection API",
    description = "REST API for querying BGP events and anomaly predictions",
    version     = "0.1.0-alpha",
)


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "ok", "phase": "development"}


# TODO Phase 3:
# - /api/events    — paginated BGP event query
# - /api/anomalies — list detected anomalies
# - /api/stats     — routing statistics
# - /api/predict   — run prediction on new data
