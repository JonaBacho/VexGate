"""Background job status endpoints."""

from fastapi import APIRouter

router = APIRouter()


@router.get("")
async def list_jobs() -> dict:
    """List recent background jobs (ARQ queue status)."""
    return {"jobs": [], "message": "Connect to Redis for live job status"}


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    return {"job_id": job_id, "status": "unknown", "message": "Job tracking via ARQ"}
