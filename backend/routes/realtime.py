from fastapi import APIRouter, HTTPException

from backend.schemas import RealtimeStart
from backend.services.realtime import realtime

router = APIRouter(prefix="/api/realtime", tags=["realtime"])


@router.get("/status")
def status():
    return realtime.status()


@router.post("/start")
def start(cfg: RealtimeStart):
    try:
        return realtime.start(cfg)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))


@router.post("/stop")
def stop():
    return realtime.stop()
