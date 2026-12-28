"""VexGate MCP Server — Threat Intelligence enrichment.

Exposes four MCP tools:
  1. threatintel_get_epss          — EPSS score + percentile for a single CVE
  2. threatintel_get_epss_batch    — EPSS scores for up to 30 CVEs
  3. threatintel_check_cisa_kev    — membership check in CISA KEV catalog
  4. threatintel_enrich_vulnerability — full enrichment: EPSS + KEV + CVSS context

Run with:
  python -m vexgate_mcp_threatintel.server
or via the MCP CLI:
  mcp run vexgate_mcp_threatintel/server.py
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from .epss import EPSSClient, EPSSData
from .kev import CISAKEVClient, KEVEntry

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Shared singletons (lazy-initialised per server session)
# ---------------------------------------------------------------------------

_epss_client: EPSSClient | None = None
_kev_client: CISAKEVClient | None = None


def _get_epss() -> EPSSClient:
    global _epss_client
    if _epss_client is None:
        cache_dir = os.environ.get("VEXGATE_CACHE_DIR", str(Path.home() / ".cache" / "vexgate"))
        _epss_client = EPSSClient(cache_dir=Path(cache_dir) / "epss")
    return _epss_client


def _get_kev() -> CISAKEVClient:
    global _kev_client
    if _kev_client is None:
        cache_dir = os.environ.get("VEXGATE_CACHE_DIR", str(Path.home() / ".cache" / "vexgate"))
        _kev_client = CISAKEVClient(cache_dir=Path(cache_dir) / "kev")
    return _kev_client


# ---------------------------------------------------------------------------
# MCP server instance
# ---------------------------------------------------------------------------

app = Server("vexgate-threatintel")

# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

TOOLS: list[Tool] = [
    Tool(
        name="threatintel_get_epss",
        description=(
            "Get the EPSS (Exploit Prediction Scoring System) score and percentile for a "
            "single CVE. Returns the probability that the CVE will be exploited in the wild "
            "within the next 30 days (score [0-1]) and its relative percentile among all CVEs."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier, e.g. CVE-2023-44487",
                    "pattern": "^CVE-\\d{4}-\\d+$",
                }
            },
            "required": ["cve_id"],
        },
    ),
    Tool(
        name="threatintel_get_epss_batch",
        description=(
            "Get EPSS scores for multiple CVEs in a single call (up to 30 CVEs). "
            "Returns a mapping of CVE ID to its EPSS data. CVEs not in the EPSS "
            "database will map to null."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_ids": {
                    "type": "array",
                    "items": {"type": "string", "pattern": "^CVE-\\d{4}-\\d+$"},
                    "minItems": 1,
                    "maxItems": 30,
                    "description": "List of CVE identifiers (max 30)",
                }
            },
            "required": ["cve_ids"],
        },
    ),
    Tool(
        name="threatintel_check_cisa_kev",
        description=(
            "Check whether a CVE appears in the CISA Known Exploited Vulnerabilities (KEV) "
            "catalog. KEV inclusion means the vulnerability is actively exploited in the wild "
            "and CISA mandates remediation for US federal agencies. This is a critical signal "
            "for triage prioritization."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier, e.g. CVE-2021-44228",
                    "pattern": "^CVE-\\d{4}-\\d+$",
                }
            },
            "required": ["cve_id"],
        },
    ),
    Tool(
        name="threatintel_enrich_vulnerability",
        description=(
            "Full threat intelligence enrichment for a CVE: EPSS score + percentile, "
            "CISA KEV membership, KEV entry details if present. "
            "Use this tool for comprehensive enrichment before triage decisions. "
            "Returns a structured JSON object with all available threat intel signals."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier, e.g. CVE-2023-1234",
                    "pattern": "^CVE-\\d{4}-\\d+$",
                }
            },
            "required": ["cve_id"],
        },
    ),
]


# ---------------------------------------------------------------------------
# Tool listing handler
# ---------------------------------------------------------------------------


@app.list_tools()
async def list_tools() -> list[Tool]:
    return TOOLS


# ---------------------------------------------------------------------------
# Tool call handlers
# ---------------------------------------------------------------------------


@app.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    import json

    if name == "threatintel_get_epss":
        return await _handle_get_epss(arguments)
    elif name == "threatintel_get_epss_batch":
        return await _handle_get_epss_batch(arguments)
    elif name == "threatintel_check_cisa_kev":
        return await _handle_check_cisa_kev(arguments)
    elif name == "threatintel_enrich_vulnerability":
        return await _handle_enrich_vulnerability(arguments)
    else:
        return [TextContent(type="text", text=json.dumps({"error": f"Unknown tool: {name}"}))]


# ---------------------------------------------------------------------------
# Individual handlers
# ---------------------------------------------------------------------------


async def _handle_get_epss(arguments: dict[str, Any]) -> list[TextContent]:
    import json

    cve_id: str = arguments["cve_id"].upper()
    epss_client = _get_epss()

    result = await epss_client.get_epss(cve_id)
    if result is None:
        payload: dict[str, Any] = {
            "cve_id": cve_id,
            "found": False,
            "epss_score": None,
            "percentile": None,
            "model_version": None,
            "date": None,
        }
    else:
        payload = {
            "cve_id": cve_id,
            "found": True,
            "epss_score": result.epss_score,
            "percentile": result.percentile,
            "model_version": result.model_version,
            "date": result.date.isoformat(),
        }

    return [TextContent(type="text", text=json.dumps(payload))]


async def _handle_get_epss_batch(arguments: dict[str, Any]) -> list[TextContent]:
    import json

    cve_ids: list[str] = [c.upper() for c in arguments["cve_ids"]]
    epss_client = _get_epss()

    results = await epss_client.get_epss_batch(cve_ids)

    payload: dict[str, Any] = {}
    for cve_id, epss in results.items():
        if epss is None:
            payload[cve_id] = {"found": False, "epss_score": None, "percentile": None}
        else:
            payload[cve_id] = {
                "found": True,
                "epss_score": epss.epss_score,
                "percentile": epss.percentile,
                "model_version": epss.model_version,
                "date": epss.date.isoformat(),
            }

    return [TextContent(type="text", text=json.dumps({"results": payload}))]


async def _handle_check_cisa_kev(arguments: dict[str, Any]) -> list[TextContent]:
    import json

    cve_id: str = arguments["cve_id"].upper()
    kev_client = _get_kev()

    in_kev = await kev_client.is_in_kev(cve_id)
    entry: KEVEntry | None = None
    if in_kev:
        entry = await kev_client.get_kev_entry(cve_id)

    payload: dict[str, Any] = {
        "cve_id": cve_id,
        "in_cisa_kev": in_kev,
        "kev_entry": entry.model_dump() if entry else None,
    }
    return [TextContent(type="text", text=json.dumps(payload))]


async def _handle_enrich_vulnerability(arguments: dict[str, Any]) -> list[TextContent]:
    import json

    cve_id: str = arguments["cve_id"].upper()
    epss_client = _get_epss()
    kev_client = _get_kev()

    # Fetch both concurrently
    import asyncio
    epss_result, in_kev = await asyncio.gather(
        epss_client.get_epss(cve_id),
        kev_client.is_in_kev(cve_id),
    )

    kev_entry: KEVEntry | None = None
    if in_kev:
        kev_entry = await kev_client.get_kev_entry(cve_id)

    epss_data: dict[str, Any] = {}
    if epss_result is not None:
        epss_data = {
            "score": epss_result.epss_score,
            "percentile": epss_result.percentile,
            "model_version": epss_result.model_version,
            "date": epss_result.date.isoformat(),
        }

    # Derive a human-readable risk signal
    risk_signals: list[str] = []
    if in_kev:
        risk_signals.append("CISA KEV — actively exploited in the wild")
    if epss_result is not None:
        if epss_result.epss_score >= 0.5:
            risk_signals.append(
                f"High exploitation probability: EPSS={epss_result.epss_score:.3f} "
                f"(top {(1 - epss_result.percentile) * 100:.1f}%)"
            )
        elif epss_result.epss_score >= 0.1:
            risk_signals.append(
                f"Moderate exploitation probability: EPSS={epss_result.epss_score:.3f}"
            )
        else:
            risk_signals.append(
                f"Low exploitation probability: EPSS={epss_result.epss_score:.4f}"
            )

    payload: dict[str, Any] = {
        "cve_id": cve_id,
        "epss": epss_data if epss_result else None,
        "cisa_kev": {
            "in_kev": in_kev,
            "entry": kev_entry.model_dump() if kev_entry else None,
        },
        "risk_signals": risk_signals,
        "triage_hint": (
            "critical_prioritize"
            if in_kev
            else (
                "high_prioritize"
                if epss_result and epss_result.epss_score >= 0.5
                else "standard_triage"
            )
        ),
    }

    return [TextContent(type="text", text=json.dumps(payload))]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger.info("Starting VexGate ThreatIntel MCP server")
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
