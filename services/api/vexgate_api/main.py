"""FastAPI application entrypoint."""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from vexgate_core.config import load_config
from vexgate_core.db.session import init_db

from .routers import config as config_router
from .routers import health, jobs, tenants, vex, vulns

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    logger.info("VexGate API starting up…")
    await init_db()
    cfg = load_config()
    app.state.config = cfg
    logger.info(
        "Config loaded: %d tenant(s), %d LLM provider(s)",
        len(cfg.tenants),
        len(cfg.llm),
    )
    yield
    logger.info("VexGate API shutting down…")


def create_app() -> FastAPI:
    app = FastAPI(
        title="VexGate API",
        description=(
            "AI-powered contextual vulnerability triage and OpenVEX automation. "
            "Correlates Wazuh CVEs with IaC topology to produce traceable VEX verdicts."
        ),
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router, prefix="/api/v1", tags=["health"])
    app.include_router(tenants.router, prefix="/api/v1/tenants", tags=["tenants"])
    app.include_router(vulns.router, prefix="/api/v1/vulns", tags=["vulnerabilities"])
    app.include_router(vex.router, prefix="/api/v1/vex", tags=["vex"])
    app.include_router(jobs.router, prefix="/api/v1/jobs", tags=["jobs"])
    app.include_router(config_router.router, prefix="/api/v1/config", tags=["config"])

    return app


app = create_app()


if __name__ == "__main__":
    import os

    import uvicorn

    uvicorn.run(
        "vexgate_api.main:app",
        host=os.environ.get("API_HOST", "0.0.0.0"),
        port=int(os.environ.get("API_PORT", "8000")),
        reload=os.environ.get("DEBUG", "false").lower() == "true",
        log_level="info",
    )
