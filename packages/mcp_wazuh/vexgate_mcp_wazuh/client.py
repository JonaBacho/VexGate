"""Async Wazuh API client with retry logic and structured output."""

from __future__ import annotations

import base64
import logging
from typing import TYPE_CHECKING, Any

import httpx
from tenacity import (
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from vexgate_core.models.vuln import WazuhAgent, WazuhCVSS, WazuhVulnerability, WazuhVulnSeverity

if TYPE_CHECKING:
    from vexgate_core.models.tenant import WazuhConfig

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class WazuhAPIError(Exception):
    """Raised when the Wazuh API returns an unexpected response."""

    def __init__(self, message: str, status_code: int | None = None, raw: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.raw = raw

    def __repr__(self) -> str:
        return f"WazuhAPIError(status_code={self.status_code}, message={self.args[0]!r})"


class WazuhAuthError(WazuhAPIError):
    """Raised on 401/403 responses — invalid or missing credentials."""


class WazuhRateLimitError(WazuhAPIError):
    """Raised on 429 responses — the caller should back off."""


class WazuhNotFoundError(WazuhAPIError):
    """Raised on 404 responses."""


# ---------------------------------------------------------------------------
# Retry predicate — only retry on rate-limit / server transient errors
# ---------------------------------------------------------------------------


def _is_retryable(exc: BaseException) -> bool:
    return (
        isinstance(exc, (WazuhRateLimitError, WazuhAPIError))
        and isinstance(exc, WazuhAPIError)
        and exc.status_code in (429, 503, 502, 504)
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {token}"


def _parse_severity(raw: str | None) -> WazuhVulnSeverity:
    if raw is None:
        return WazuhVulnSeverity.UNTRIAGED
    try:
        return WazuhVulnSeverity(raw.capitalize())
    except ValueError:
        return WazuhVulnSeverity.UNTRIAGED


def _parse_agent(raw: dict[str, Any]) -> WazuhAgent:
    return WazuhAgent(
        id=str(raw.get("id", "")),
        name=str(raw.get("name", "")),
        ip=raw.get("ip"),
        os_name=raw.get("os", {}).get("name") if isinstance(raw.get("os"), dict) else None,
        os_version=raw.get("os", {}).get("version") if isinstance(raw.get("os"), dict) else None,
        os_platform=raw.get("os", {}).get("platform") if isinstance(raw.get("os"), dict) else None,
        version=raw.get("version"),
        status=raw.get("status"),
        groups=raw.get("group", []) if isinstance(raw.get("group"), list) else [],
        labels={
            item["name"]: item["value"]
            for item in raw.get("labels", [])
            if isinstance(item, dict) and "name" in item and "value" in item
        },
        last_keep_alive=raw.get("lastKeepAlive"),
    )


def _parse_vulnerability(raw: dict[str, Any]) -> WazuhVulnerability:
    cvss_raw = raw.get("cvss")
    cvss: WazuhCVSS | None = None
    if isinstance(cvss_raw, dict):
        cvss3 = cvss_raw.get("cvss3", {})
        cvss2 = cvss_raw.get("cvss2", {})
        cvss = WazuhCVSS(
            version=cvss_raw.get("version"),
            score=cvss3.get("base_score") or cvss2.get("base_score"),
            vector=cvss3.get("vector") or cvss2.get("vector"),
        )

    package_raw = raw.get("package", {}) if isinstance(raw.get("package"), dict) else {}

    return WazuhVulnerability(
        cve=raw.get("cve", "UNKNOWN"),
        title=raw.get("title"),
        severity=_parse_severity(raw.get("severity")),
        cvss=cvss,
        package_name=package_raw.get("name", raw.get("package_name", "unknown")),
        package_version=package_raw.get("version", raw.get("package_version", "unknown")),
        package_architecture=package_raw.get("architecture"),
        package_type=package_raw.get("type"),
        reference=raw.get("reference"),
        type=raw.get("type"),
        status=raw.get("status"),
        rationale=raw.get("rationale"),
        published=raw.get("published"),
        updated=raw.get("updated"),
        external_references=raw.get("external_references", []),
        raw=raw,
    )


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class WazuhClient:
    """Async HTTP client for the Wazuh Manager / Indexer REST APIs.

    Authentication supports two modes, inferred from ``config``:
    - **API key** (Bearer token): ``config.api_key`` contains a JWT or static token
      *not* containing a colon (``:``).
    - **Basic auth** (user:password): ``config.api_key`` contains ``<user>:<password>``.

    All mutating operations (CDB lists, rules) check ``config.permissions`` before
    issuing the request and raise ``PermissionError`` when the required right is absent.
    """

    _BASE_PATH = "/api/v1"

    def __init__(self, config: WazuhConfig) -> None:
        self._config = config
        raw_key = config.api_key.get_secret_value()
        if ":" in raw_key:
            user, _, password = raw_key.partition(":")
            auth_header = _basic_auth_header(user, password)
        else:
            auth_header = f"Bearer {raw_key}"

        self._http = httpx.AsyncClient(
            base_url=config.url.rstrip("/"),
            headers={
                "Authorization": auth_header,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            verify=config.verify_ssl,
            timeout=httpx.Timeout(config.timeout_seconds),
        )

    # ------------------------------------------------------------------
    # Low-level request helpers
    # ------------------------------------------------------------------

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
    ) -> Any:
        """Execute an HTTP request and handle standard error codes."""
        url = f"{self._BASE_PATH}{path}"
        try:
            resp = await self._http.request(method, url, params=params, json=json)
        except httpx.RequestError as exc:
            raise WazuhAPIError(f"Network error reaching Wazuh: {exc}") from exc

        if resp.status_code == 401:
            raise WazuhAuthError("Authentication failed (401). Check api_key.", status_code=401)
        if resp.status_code == 403:
            raise WazuhAuthError(
                "Authorisation denied (403). Insufficient privileges.", status_code=403
            )
        if resp.status_code == 404:
            raise WazuhNotFoundError(f"Resource not found: {path}", status_code=404)
        if resp.status_code == 429:
            raise WazuhRateLimitError("Rate limit exceeded (429).", status_code=429)
        if resp.status_code in (500, 502, 503, 504):
            raise WazuhAPIError(f"Server error {resp.status_code}.", status_code=resp.status_code)
        if resp.status_code >= 400:
            raise WazuhAPIError(
                f"Unexpected HTTP {resp.status_code}: {resp.text[:200]}",
                status_code=resp.status_code,
                raw=resp.text,
            )

        try:
            return resp.json()
        except Exception:
            return resp.text

    @retry(
        retry=retry_if_exception(_is_retryable),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        reraise=True,
    )
    async def _get(self, path: str, **params: Any) -> Any:
        filtered = {k: v for k, v in params.items() if v is not None}
        return await self._request("GET", path, params=filtered or None)

    @retry(
        retry=retry_if_exception(_is_retryable),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        reraise=True,
    )
    async def _post(self, path: str, body: Any) -> Any:
        return await self._request("POST", path, json=body)

    @retry(
        retry=retry_if_exception(_is_retryable),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        reraise=True,
    )
    async def _put(self, path: str, body: Any) -> Any:
        return await self._request("PUT", path, json=body)

    @retry(
        retry=retry_if_exception(_is_retryable),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        reraise=True,
    )
    async def _delete(self, path: str) -> Any:
        return await self._request("DELETE", path)

    # ------------------------------------------------------------------
    # Public API: Agents
    # ------------------------------------------------------------------

    async def list_agents(
        self,
        limit: int = 500,
        offset: int = 0,
        filters: dict[str, Any] | None = None,
    ) -> list[WazuhAgent]:
        """Return a list of Wazuh agents, optionally filtered.

        Parameters
        ----------
        limit:
            Maximum number of agents to return (Wazuh default max: 500).
        offset:
            Pagination offset.
        filters:
            Arbitrary query parameters forwarded to the Wazuh ``/agents`` endpoint
            (e.g. ``{"status": "active", "group": "prod"}``).
        """
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if filters:
            params.update(filters)

        data = await self._get("/agents", **params)
        items: list[dict[str, Any]] = []

        if isinstance(data, dict):
            # Wazuh v4.x envelope: {"data": {"affected_items": [...], ...}}
            items = (
                data.get("data", {}).get("affected_items", [])
                if isinstance(data.get("data"), dict)
                else data.get("affected_items", [])
            )
        elif isinstance(data, list):
            items = data

        return [_parse_agent(a) for a in items]

    # ------------------------------------------------------------------
    # Public API: Vulnerabilities
    # ------------------------------------------------------------------

    async def get_agent_vulns(
        self,
        agent_id: str,
        limit: int = 500,
        offset: int = 0,
        severity_filter: list[str] | None = None,
    ) -> list[WazuhVulnerability]:
        """Fetch vulnerability detections for a specific agent.

        Parameters
        ----------
        agent_id:
            Wazuh agent ID (e.g. ``"001"``).
        limit:
            Maximum results per page.
        offset:
            Pagination offset.
        severity_filter:
            Optional list of severity values to keep (e.g. ``["Critical", "High"]``).
        """
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if severity_filter:
            params["severity"] = ",".join(severity_filter)

        data = await self._get(f"/vulnerability/{agent_id}", **params)
        items: list[dict[str, Any]] = []

        if isinstance(data, dict):
            items = (
                data.get("data", {}).get("affected_items", [])
                if isinstance(data.get("data"), dict)
                else data.get("affected_items", [])
            )
        elif isinstance(data, list):
            items = data

        return [_parse_vulnerability(v) for v in items]

    # ------------------------------------------------------------------
    # Public API: CDB Lists
    # ------------------------------------------------------------------

    async def get_cdb_list(self, list_name: str) -> dict[str, Any]:
        """Retrieve the content and metadata of a CDB list.

        Returns a dict with keys ``name``, ``items`` (list of ``{key, value}``),
        and ``path``.
        """
        data = await self._get("/lists", list_path=list_name)
        if isinstance(data, dict):
            affected: list[dict[str, Any]] = (
                data.get("data", {}).get("affected_items", [])
                if isinstance(data.get("data"), dict)
                else []
            )
            if affected:
                return affected[0]
        return {"name": list_name, "items": [], "path": ""}

    async def create_cdb_list(self, list_name: str, entries: dict[str, str]) -> bool:
        """Create a new CDB list (requires ``write_cdb_lists`` permission).

        Parameters
        ----------
        list_name:
            Name/path of the list file (e.g. ``"vexgate_not_affected"``).
        entries:
            Mapping of key → value pairs to write into the list.
        """
        if not self._config.permissions.write_cdb_lists:
            raise PermissionError(
                f"write_cdb_lists is disabled for Wazuh instance '{self._config.id}'"
            )

        content = "\n".join(f"{k}:{v}" for k, v in entries.items())
        try:
            await self._post(f"/lists/files/{list_name}", body={"content": content})
            return True
        except WazuhAPIError as exc:
            logger.error("Failed to create CDB list %r: %s", list_name, exc)
            return False

    async def update_cdb_list(self, list_name: str, entries: dict[str, str]) -> bool:
        """Update (overwrite) an existing CDB list.

        Uses a PUT to ``/lists/files/{list_name}?overwrite=true``.
        Requires ``write_cdb_lists`` permission.
        """
        if not self._config.permissions.write_cdb_lists:
            raise PermissionError(
                f"write_cdb_lists is disabled for Wazuh instance '{self._config.id}'"
            )

        content = "\n".join(f"{k}:{v}" for k, v in entries.items())
        try:
            await self._request(
                "PUT",
                f"/lists/files/{list_name}",
                params={"overwrite": "true"},
                json={"content": content},
            )
            return True
        except WazuhAPIError as exc:
            logger.error("Failed to update CDB list %r: %s", list_name, exc)
            return False

    # ------------------------------------------------------------------
    # Public API: Rules
    # ------------------------------------------------------------------

    async def create_rule_file(self, rule_name: str, xml_content: str) -> bool:
        """Upload a custom Wazuh rule XML file.

        Parameters
        ----------
        rule_name:
            Target filename (e.g. ``"vexgate_exceptions.xml"``).
        xml_content:
            Full UTF-8 XML content of the rule file.

        Requires ``write_rules`` permission.
        """
        if not self._config.permissions.write_rules:
            raise PermissionError(f"write_rules is disabled for Wazuh instance '{self._config.id}'")

        try:
            await self._request(
                "PUT",
                f"/rules/files/{rule_name}",
                params={"overwrite": "true"},
                json={"content": xml_content},
            )
            return True
        except WazuhAPIError as exc:
            logger.error("Failed to create rule file %r: %s", rule_name, exc)
            return False

    # ------------------------------------------------------------------
    # Public API: Overview / Stats
    # ------------------------------------------------------------------

    async def get_overview_stats(self) -> dict[str, Any]:
        """Return high-level Wazuh instance statistics.

        Combines data from ``/overview/agents`` and ``/manager/info`` into a single
        summary dict suitable for the MCP ``wazuh_get_instance_stats`` tool.
        """
        results: dict[str, Any] = {}

        try:
            agent_overview = await self._get("/overview/agents")
            if isinstance(agent_overview, dict):
                results["agents"] = agent_overview.get("data", agent_overview)
        except WazuhAPIError as exc:
            logger.warning("Could not fetch agent overview: %s", exc)
            results["agents"] = {}

        try:
            manager_info = await self._get("/manager/info")
            if isinstance(manager_info, dict):
                results["manager"] = manager_info.get("data", manager_info)
        except WazuhAPIError as exc:
            logger.warning("Could not fetch manager info: %s", exc)
            results["manager"] = {}

        try:
            vuln_summary = await self._get("/vulnerability/summary")
            if isinstance(vuln_summary, dict):
                results["vulnerabilities"] = vuln_summary.get("data", vuln_summary)
        except WazuhAPIError as exc:
            logger.warning("Could not fetch vulnerability summary: %s", exc)
            results["vulnerabilities"] = {}

        return results

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> WazuhClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying httpx session."""
        await self._http.aclose()
