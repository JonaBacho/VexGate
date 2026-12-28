"""Integration tests for the FastAPI endpoints."""

import os

import pytest
from httpx import AsyncClient, ASGITransport

from vexgate_api.main import app, lifespan

os.environ.setdefault("DEBUG", "true")


@pytest.fixture(scope="module")
async def client():
    async with lifespan(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as c:
            yield c


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_list_vulns_empty(client: AsyncClient):
    resp = await client.get("/api/v1/vulns")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert isinstance(data["items"], list)


@pytest.mark.asyncio
async def test_list_vex_empty(client: AsyncClient):
    resp = await client.get("/api/v1/vex")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data


@pytest.mark.asyncio
async def test_list_tenants(client: AsyncClient):
    resp = await client.get("/api/v1/tenants")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data


@pytest.mark.asyncio
async def test_config_endpoint(client: AsyncClient):
    resp = await client.get("/api/v1/config")
    assert resp.status_code == 200
    data = resp.json()
    assert "version" in data
    assert "organization_id" in data
