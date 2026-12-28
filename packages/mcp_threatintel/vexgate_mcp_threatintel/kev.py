"""CISA Known Exploited Vulnerabilities (KEV) client.

Downloads the CISA KEV catalog from:
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Features:
- Persistent local cache via diskcache with 6-hour TTL
- In-memory set of CVE IDs for O(1) membership checks
- Lazy-loading: downloads on first use, re-checks TTL on each call
- Thread-safe (diskcache handles locking)
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import diskcache
import httpx
from pydantic import BaseModel, Field
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
KEV_CACHE_TTL_SECONDS = 6 * 3600  # 6 hours
KEV_CACHE_KEY = "cisa:kev:catalog"


class KEVEntry(BaseModel):
    """Single entry in the CISA KEV catalog."""

    cveID: str
    vendorProject: str
    product: str
    vulnerabilityName: str
    dateAdded: str = Field(description="ISO 8601 date string, e.g. 2021-11-03")
    shortDescription: str
    requiredAction: str
    dueDate: str = Field(description="CISA remediation due date")
    notes: str = ""
    knownRansomwareCampaignUse: str = ""


def _is_transient(exc: BaseException) -> bool:
    if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in (429, 500, 502, 503, 504)
    return False


class CISAKEVClient:
    """Client for the CISA Known Exploited Vulnerabilities catalog.

    Usage::

        async with CISAKEVClient() as kev:
            if await kev.is_in_kev("CVE-2021-44228"):
                entry = await kev.get_kev_entry("CVE-2021-44228")
    """

    def __init__(
        self,
        cache_dir: str | Path | None = None,
        cache_ttl: int = KEV_CACHE_TTL_SECONDS,
        http_timeout: float = 30.0,
    ) -> None:
        cache_path = str(cache_dir or Path.home() / ".cache" / "vexgate" / "kev")
        self._cache: diskcache.Cache = diskcache.Cache(cache_path)
        self._ttl = cache_ttl
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(http_timeout),
            headers={"Accept": "application/json"},
            follow_redirects=True,
        )
        # In-memory fast-lookup set (populated lazily)
        self._kev_ids: set[str] | None = None
        # In-memory full catalog dict CVE -> KEVEntry (populated lazily)
        self._catalog: dict[str, KEVEntry] | None = None
        self._loaded_at: datetime | None = None

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    @retry(
        retry=retry_if_exception_type(Exception),
        wait=wait_exponential(multiplier=2, min=4, max=120),
        stop=stop_after_attempt(4),
        reraise=True,
    )
    async def _download(self) -> dict[str, Any]:
        """Download the raw KEV JSON from CISA."""
        logger.info("Downloading CISA KEV catalog from %s", CISA_KEV_URL)
        response = await self._client.get(CISA_KEV_URL)
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            if not _is_transient(exc):
                raise
            raise
        return response.json()

    def _build_in_memory(self, catalog_data: list[dict[str, Any]]) -> None:
        """Populate the in-memory index from catalog entries."""
        self._catalog = {}
        self._kev_ids = set()
        for item in catalog_data:
            cve = item.get("cveID", "").upper()
            if not cve:
                continue
            entry = KEVEntry(
                cveID=cve,
                vendorProject=item.get("vendorProject", ""),
                product=item.get("product", ""),
                vulnerabilityName=item.get("vulnerabilityName", ""),
                dateAdded=item.get("dateAdded", ""),
                shortDescription=item.get("shortDescription", ""),
                requiredAction=item.get("requiredAction", ""),
                dueDate=item.get("dueDate", ""),
                notes=item.get("notes", ""),
                knownRansomwareCampaignUse=item.get("knownRansomwareCampaignUse", ""),
            )
            self._catalog[cve] = entry
            self._kev_ids.add(cve)
        self._loaded_at = datetime.now(UTC)
        logger.info("CISA KEV in-memory index built: %d entries", len(self._kev_ids))

    async def _ensure_loaded(self) -> None:
        """Load from cache or download if stale / absent."""
        # If already loaded in memory and cache is fresh, skip
        if self._kev_ids is not None and self._catalog is not None:
            cached_raw = self._cache.get(KEV_CACHE_KEY)
            if cached_raw is not None:
                # In-memory is current with what's in cache
                return

        cached_raw = self._cache.get(KEV_CACHE_KEY)
        if cached_raw is not None:
            # Reconstruct from disk cache
            logger.debug("CISA KEV cache hit")
            self._build_in_memory(cached_raw)
            return

        # Download fresh
        try:
            raw = await self._download()
        except Exception:
            logger.error("Failed to download CISA KEV catalog", exc_info=True)
            if self._kev_ids is None:
                # Initialize to empty so callers don't crash
                self._kev_ids = set()
                self._catalog = {}
            return

        vulnerabilities: list[dict[str, Any]] = raw.get("vulnerabilities", [])
        self._cache.set(KEV_CACHE_KEY, vulnerabilities, expire=self._ttl)
        self._build_in_memory(vulnerabilities)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def is_in_kev(self, cve_id: str) -> bool:
        """Return True if the given CVE is in the CISA KEV catalog."""
        await self._ensure_loaded()
        return cve_id.upper() in (self._kev_ids or set())

    async def get_kev_entry(self, cve_id: str) -> KEVEntry | None:
        """Return the KEVEntry for the given CVE, or None if not found."""
        await self._ensure_loaded()
        return (self._catalog or {}).get(cve_id.upper())

    async def get_all_kev_cves(self) -> set[str]:
        """Return a copy of the full set of KEV CVE IDs."""
        await self._ensure_loaded()
        return set(self._kev_ids or set())

    async def refresh(self) -> int:
        """Force a fresh download, bypassing the cache.

        Returns the number of KEV entries loaded.
        """
        self._cache.delete(KEV_CACHE_KEY)
        self._kev_ids = None
        self._catalog = None
        await self._ensure_loaded()
        return len(self._kev_ids or set())

    async def close(self) -> None:
        """Close the underlying HTTP client and disk cache."""
        await self._client.aclose()
        self._cache.close()

    async def __aenter__(self) -> "CISAKEVClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
