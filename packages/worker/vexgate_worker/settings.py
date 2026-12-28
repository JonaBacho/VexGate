"""ARQ worker settings and Redis configuration."""

import os
from arq.connections import RedisSettings

REDIS_SETTINGS = RedisSettings.from_dsn(
    os.environ.get("REDIS_URL", "redis://localhost:6379/0")
)

MAX_JOBS = int(os.environ.get("WORKER_MAX_JOBS", "10"))
JOB_TIMEOUT = int(os.environ.get("WORKER_JOB_TIMEOUT", "600"))
KEEP_RESULT = int(os.environ.get("WORKER_KEEP_RESULT", "3600"))
