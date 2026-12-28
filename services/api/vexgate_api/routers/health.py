"""Health check endpoints."""

from datetime import UTC, datetime

from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok", "timestamp": datetime.now(UTC).isoformat() + "Z"}


@router.get("/health/ready")
async def readiness_check() -> dict[str, str]:
    return {"status": "ready"}
