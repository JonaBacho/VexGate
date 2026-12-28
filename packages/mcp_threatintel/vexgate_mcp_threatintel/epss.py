"""EPSS (Exploit Prediction Scoring System) client.

Fetches EPSS scores from https://api.first.org/data/v1/epss with:
- Batch queries (up to 30 CVEs per request via comma-separated CVE IDs)
- Local diskcache with 24-hour TTL
- Tenacity retry with exponential backoff on rate limits and transient errors
"""

from __future__ import annotations

import logging
import time
from datetime import date
from pathlib import Path
from typing import Any

import diskcache
import httpx
from pydantic import BaseModel, Field
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger(__name__)

EPSS_API_BASE = "https://api.first.org/data/v1/epss"
EPSS_CACHE_TTL_SECONDS = 24 * 3600  # 24 hours
EPSS_BATCH_SIZE = 30  # API limit for comma-separated CVEs


class EPSSData(BaseModel):
    """EPSS score for a single CVE."""

    cve: str = Field(description="CVE identifier, e.g. CVE-2023-1234")
    epss_score: float = Field(ge=0.0, le=1.0, description="EPSS probability score [0–1]")
    percentile: float = Field(ge=0.0, le=1.0, description="EPSS percentile [0–1]")
    model_version: str = Field(description="EPSS model version string")
    date: date = Field(description="Date the score was computed")


def _is_rate_limit_error(exc: BaseException) -> bool:
    """Return True if the exception represents an HTTP 429."""
    return isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429


def _is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network/server errors worth retrying."""
    if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in (429, 500, 502, 503, 504)
    return False


class EPSSClient:
    """Async client for the FIRST.org EPSS API with caching and retry."""

    def __init__(
        self,
        cache_dir: str | Path | None = None,
        cache_ttl: int = EPSS_CACHE_TTL_SECONDS,
        http_timeout: float = 15.0,
    ) -> None:
        cache_path = str(cache_dir or Path.home() / ".cache" / "vexgate" / "epss")
        self._cache: diskcache.Cache = diskcache.Cache(cache_path)
        self._ttl = cache_ttl
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(http_timeout),
            headers={"Accept": "application/json"},
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @retry(
        retry=retry_if_exception_type(Exception),
        wait=wait_exponential(multiplier=1, min=2, max=60),
        stop=stop_after_attempt(5),
        reraise=True,
    )
    async def _fetch_raw(self, cve_param: str) -> dict[str, Any]:
        """Call EPSS API and return parsed JSON.  Retried on transient errors."""
        url = f"{EPSS_API_BASE}?cve={cve_param}&envelope=true"
        logger.debug("EPSS fetch: %s", url)
        response = await self._client.get(url)
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            if not _is_transient_error(exc):
                raise
            raise  # let tenacity retry
        return response.json()

    def _cache_key(self, cve_id: str) -> str:
        return f"epss:{cve_id.upper()}"

    def _parse_data_item(self, item: dict[str, Any]) -> EPSSData:
        return EPSSData(
            cve=item["cve"],
            epss_score=float(item.get("epss", 0.0)),
            percentile=float(item.get("percentile", 0.0)),
            model_version=item.get("model_version", "unknown"),
            date=date.fromisoformat(item["date"]) if "date" in item else date.today(),
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def get_epss(self, cve_id: str) -> EPSSData | None:
        """Return EPSS data for a single CVE, using cache when available.

        Returns None if the CVE is not found in the EPSS database.
        """
        cve_id = cve_id.upper()
        key = self._cache_key(cve_id)

        cached = self._cache.get(key)
        if cached is not None:
            logger.debug("EPSS cache hit: %s", cve_id)
            return EPSSData.model_validate(cached)

        try:
            raw = await self._fetch_raw(cve_id)
        except Exception:
            logger.warning("EPSS lookup failed for %s", cve_id, exc_info=True)
            return None

        data_items: list[dict[str, Any]] = raw.get("data", [])
        if not data_items:
            # CVE exists but has no EPSS score yet — cache as None placeholder
            self._cache.set(key, None, expire=self._ttl)
            return None

        result = self._parse_data_item(data_items[0])
        self._cache.set(key, result.model_dump(mode="json"), expire=self._ttl)
        return result

    async def get_epss_batch(self, cve_ids: list[str]) -> dict[str, EPSSData | None]:
        """Return EPSS data for multiple CVEs.

        Uses cached results when available; fetches missing ones in batches
        of up to EPSS_BATCH_SIZE CVEs per API call.

        Returns a dict mapping each CVE ID to its EPSSData (or None if unknown).
        """
        results: dict[str, EPSSData | None] = {}
        to_fetch: list[str] = []

        # Separate cached from uncached
        for cve_id in cve_ids:
            cve_norm = cve_id.upper()
            key = self._cache_key(cve_norm)
            cached = self._cache.get(key, default=diskcache.ENOVAL)
            if cached is not diskcache.ENOVAL:
                results[cve_norm] = (
                    EPSSData.model_validate(cached) if cached is not None else None
                )
            else:
                to_fetch.append(cve_norm)

        # Batch-fetch the uncached ones
        for i in range(0, len(to_fetch), EPSS_BATCH_SIZE):
            chunk = to_fetch[i : i + EPSS_BATCH_SIZE]
            cve_param = ",".join(chunk)
            try:
                raw = await self._fetch_raw(cve_param)
            except Exception:
                logger.warning(
                    "EPSS batch fetch failed for chunk %d-%d", i, i + len(chunk),
                    exc_info=True,
                )
                # Mark all CVEs in this chunk as None
                for cve_norm in chunk:
                    results[cve_norm] = None
                    self._cache.set(self._cache_key(cve_norm), None, expire=self._ttl)
                continue

            returned: dict[str, EPSSData] = {}
            for item in raw.get("data", []):
                epss = self._parse_data_item(item)
                returned[epss.cve.upper()] = epss

            for cve_norm in chunk:
                epss = returned.get(cve_norm)
                results[cve_norm] = epss
                self._cache.set(
                    self._cache_key(cve_norm),
                    epss.model_dump(mode="json") if epss else None,
                    expire=self._ttl,
                )

            # Be polite between chunks
            if i + EPSS_BATCH_SIZE < len(to_fetch):
                time.sleep(0.3)

        return results

    async def close(self) -> None:
        """Close the underlying HTTP client and cache."""
        await self._client.aclose()
        self._cache.close()

    async def __aenter__(self) -> "EPSSClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
