"""PydanticAI tool definitions for the VexGate triage agent.

Each tool wraps calls to the MCP servers (or directly to the client modules)
and provides typed, structured results the LLM can reason over.

Tools:
  - get_iac_context         — IaCContext for a named asset
  - get_threat_intel        — EPSS score + KEV membership for a CVE
  - get_port_exposure       — NetworkExposure for a specific port/protocol
  - get_compensatory_controls — All IaCEvidence controls for an asset
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, cast

import httpx
from pydantic_ai import RunContext  # noqa: TC002

from vexgate_core.config.schema import VexGateConfig  # noqa: TC001
from vexgate_core.models.iac import IaCContext, IaCEvidence, NetworkExposure

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# RunContext dependencies
# ---------------------------------------------------------------------------


@dataclass
class TriageContext:
    """Dependency injected into every PydanticAI tool call."""

    config: VexGateConfig
    tenant_id: str
    wazuh_instance_id: str


# ---------------------------------------------------------------------------
# MCP server URL helpers
# ---------------------------------------------------------------------------


def _mcp_gitiac_url() -> str:
    return os.environ.get("VEXGATE_MCP_GITIAC_URL", "http://localhost:8081")


def _mcp_threatintel_url() -> str:
    return os.environ.get("VEXGATE_MCP_THREATINTEL_URL", "http://localhost:8082")


async def _call_mcp_tool(
    base_url: str,
    tool_name: str,
    arguments: dict[str, Any],
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Call an MCP server tool via HTTP and return parsed JSON.

    MCP servers expose a JSON-RPC-compatible endpoint at POST /tools/call.
    Falls back to an empty dict on network errors to avoid crashing the pipeline.
    """
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            response = await client.post(f"{base_url}/", json=payload)
            response.raise_for_status()
            data = response.json()
            # MCP returns result.content[0].text as a JSON string
            content = data.get("result", {}).get("content", [])
            if content:
                import json

                return cast("dict[str, Any]", json.loads(content[0].get("text", "{}")))
            return {}
        except Exception:
            logger.warning("MCP tool call failed: %s/%s", base_url, tool_name, exc_info=True)
            return {}


# ---------------------------------------------------------------------------
# Tool functions (registered on the Agent in agent.py)
# ---------------------------------------------------------------------------


async def get_iac_context(
    _ctx: RunContext[TriageContext],
    asset_name: str,
    tenant_id: str,
) -> IaCContext:
    """Retrieve correlated IaC context (network topology, compensatory controls,
    ArgoCD sync status) for a named Wazuh asset.

    Args:
        ctx: PydanticAI run context carrying config and session identifiers.
        asset_name: Wazuh agent name or hostname to look up.
        tenant_id: Tenant/project identifier scoping the IaC repositories.

    Returns:
        IaCContext with exposed ports, controls, drift info and repo references.
        Returns a minimal IaCContext (no controls) if the MCP server is unreachable.
    """
    raw = await _call_mcp_tool(
        _mcp_gitiac_url(),
        "gitiac_get_asset_context",
        {"asset_name": asset_name, "tenant_id": tenant_id},
    )

    if not raw:
        logger.warning("No IaC context returned for asset=%s tenant=%s", asset_name, tenant_id)
        return IaCContext(
            asset_id=asset_name,
            asset_name=asset_name,
            tenant_id=tenant_id,
        )

    # Deserialize using the core model — the MCP server returns IaCContext JSON
    try:
        return IaCContext.model_validate(raw)
    except Exception:
        logger.warning("Failed to parse IaCContext response for %s", asset_name, exc_info=True)
        return IaCContext(
            asset_id=asset_name,
            asset_name=asset_name,
            tenant_id=tenant_id,
        )


async def get_threat_intel(
    _ctx: RunContext[TriageContext],
    cve_id: str,
) -> dict[str, Any]:
    """Retrieve threat intelligence signals for a CVE.

    Returns a dict with:
      - epss_score (float | None): probability of exploitation in next 30 days
      - epss_percentile (float | None): relative percentile among all CVEs
      - cisa_kev (bool): True if CVE is in CISA KEV catalog
      - kev_entry (dict | None): KEV catalog entry details if present
      - risk_signals (list[str]): human-readable risk summary
      - triage_hint (str): one of critical_prioritize, high_prioritize, standard_triage

    Args:
        ctx: PydanticAI run context.
        cve_id: CVE identifier, e.g. CVE-2023-44487.
    """
    raw = await _call_mcp_tool(
        _mcp_threatintel_url(),
        "threatintel_enrich_vulnerability",
        {"cve_id": cve_id},
    )

    if not raw:
        return {
            "cve_id": cve_id,
            "epss_score": None,
            "epss_percentile": None,
            "cisa_kev": False,
            "kev_entry": None,
            "risk_signals": ["Threat intel unavailable — MCP server unreachable"],
            "triage_hint": "standard_triage",
        }

    epss = raw.get("epss") or {}
    kev = raw.get("cisa_kev") or {}

    return {
        "cve_id": cve_id,
        "epss_score": epss.get("score"),
        "epss_percentile": epss.get("percentile"),
        "cisa_kev": kev.get("in_kev", False),
        "kev_entry": kev.get("entry"),
        "risk_signals": raw.get("risk_signals", []),
        "triage_hint": raw.get("triage_hint", "standard_triage"),
    }


async def get_port_exposure(
    _ctx: RunContext[TriageContext],
    asset_name: str,
    tenant_id: str,
    port: int,
    protocol: str = "tcp",
) -> NetworkExposure:
    """Determine the network exposure level for a specific port/protocol on an asset.

    Returns one of:
      - NetworkExposure.PUBLIC    — reachable from the Internet
      - NetworkExposure.INTERNAL  — reachable within the cluster/VPC
      - NetworkExposure.LOCALHOST — only on the host itself
      - NetworkExposure.NONE      — blocked / not exposed

    Args:
        ctx: PydanticAI run context.
        asset_name: Wazuh agent name or hostname.
        tenant_id: Tenant/project scoping the IaC search.
        port: TCP/UDP port number to check.
        protocol: Protocol string, defaults to "tcp".
    """
    raw = await _call_mcp_tool(
        _mcp_gitiac_url(),
        "gitiac_get_port_exposure",
        {
            "asset_name": asset_name,
            "tenant_id": tenant_id,
            "port": port,
            "protocol": protocol,
        },
    )

    exposure_str: str = raw.get("exposure", NetworkExposure.NONE.value)
    try:
        return NetworkExposure(exposure_str)
    except ValueError:
        return NetworkExposure.NONE


async def get_compensatory_controls(
    ctx: RunContext[TriageContext],
    asset_name: str,
    tenant_id: str,
) -> list[IaCEvidence]:
    """Return all IaC-proven compensatory controls for an asset.

    Controls include NetworkPolicy, securityContext, Ansible blacklists,
    firewall rules, security groups, AppArmor/Seccomp profiles, etc.

    Each returned IaCEvidence includes:
      - Exact file path, line range, and commit SHA (audit trail)
      - Code excerpt proving the control
      - control_type (IaCControlType enum)
      - Human-readable summary

    Args:
        ctx: PydanticAI run context.
        asset_name: Wazuh agent name or hostname.
        tenant_id: Tenant/project identifier.
    """
    iac_ctx = await get_iac_context(ctx, asset_name, tenant_id)
    return iac_ctx.controls


async def get_kernel_module_blacklist(
    _ctx: RunContext[TriageContext],
    asset_name: str,
    tenant_id: str,
    module_name: str,
) -> dict[str, Any]:
    """Check whether a kernel module is explicitly blacklisted in Ansible IaC.

    Returns:
      - blacklisted (bool): True if a blacklist/deny-list entry was found
      - evidence (IaCEvidence | None): the exact IaC proof if found

    Args:
        ctx: PydanticAI run context.
        asset_name: Wazuh agent name or hostname.
        tenant_id: Tenant/project identifier.
        module_name: Kernel module name to check, e.g. "nf_conntrack_pptp".
    """
    raw = await _call_mcp_tool(
        _mcp_gitiac_url(),
        "gitiac_check_kernel_module_blacklist",
        {
            "asset_name": asset_name,
            "tenant_id": tenant_id,
            "module_name": module_name,
        },
    )

    blacklisted: bool = raw.get("blacklisted", False)
    evidence_raw = raw.get("evidence")
    evidence: IaCEvidence | None = None
    if evidence_raw:
        try:
            evidence = IaCEvidence.model_validate(evidence_raw)
        except Exception:
            logger.warning("Failed to parse IaCEvidence for kernel module check", exc_info=True)

    return {"blacklisted": blacklisted, "evidence": evidence}
