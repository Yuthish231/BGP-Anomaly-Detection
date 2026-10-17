"""
backend/main.py
===============
FastAPI backend for the BGP anomaly detection dashboard.

Run from the project root:
    uvicorn backend.main:app --reload --port 8000

Interactive API docs: http://localhost:8000/docs
If the React dashboard has been built (frontend/dist), it is served at /.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402

from backend.routes import incidents, overview, realtime  # noqa: E402
from src.storage.db import get_engine  # noqa: E402

app = FastAPI(
    title="BGP Anomaly Detection API",
    description="Incidents, alerts, routing activity and model metadata for the BGP anomaly dashboard.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)

app.include_router(overview.router)
app.include_router(incidents.router)
app.include_router(realtime.router)


@app.on_event("startup")
def _init_db() -> None:
    get_engine()


@app.get("/health")
def health_check():
    return {"status": "ok"}


DIST = ROOT / "frontend" / "dist"
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        target = (DIST / path).resolve()
        if path and target.is_file() and DIST.resolve() in target.parents:
            return FileResponse(target)
        # index.html names the hashed asset bundles, so it must never be
        # cached or a rebuilt dashboard keeps loading the old JavaScript.
        return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})
