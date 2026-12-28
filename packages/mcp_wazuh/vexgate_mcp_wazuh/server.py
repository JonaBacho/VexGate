"""VexGate MCP Server — Wazuh connector.

Exposes Wazuh data and write operations as MCP tools so the VexGate
correlation agent can call them in a sandboxed, permission-checked way.

Usage (stdio transport, default):
    python -m vexgate_mcp_wazuh.server --config /etc/vexgate/config.yaml

The server reads a VexGateConfig, resolves the requested Wazuh instance by
(tenant_id, wazuh_instance_id), enforces ConnectorPermissions, and delegates
to WazuhClient.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from vexgate_core.config.loader import load_config
from vexgate_core.config.schema import VexGateConfig
from vexgate_core.models.tenant import ConnectorPermissions, WazuhConfig

from .client import WazuhAPIError, WazuhAuthError, WazuhClient, WazuhNotFoundError

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tool name constants
# ---------------------------------------------------------------------------
TOOL_LIST_AGENTS = "wazuh_list_agents"
TOOL_GET_AGENT_VULNS = "wazuh_get_agent_vulnerabilities"
TOOL_GET_VULN_BATCH = "wazuh_get_vulnerability_batch"
TOOL_CREATE_NOT_AFFECTED = "wazuh_create_not_affected_cdb_entry"
TOOL_REMOVE_NOT_AFFECTED = "wazuh_remove_not_affected_cdb_entry"
TOOL_INSTANCE_STATS = "wazuh_get_instance_stats"

# ---------------------------------------------------------------------------
# Tool definitions (MCP schema)
# ---------------------------------------------------------------------------

TOOLS: list[Tool] = [
    Tool(
        name=TOOL_LIST_AGENTS,
        description=(
            "List all agents registered on a Wazuh instance. "
            "Returns agent IDs, names, OS info, groups, labels and their current status. "
            "Use this to discover assets before fetching per-agent vulnerabilities."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance as declared in VexGate config (WazuhConfig.id).",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID that owns this Wazuh instance.",
                },
                "limit": {
                    "type": "integer",
                    "default": 100,
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Maximum number of agents to return per call.",
                },
                "offset": {
                    "type": "integer",
                    "default": 0,
                    "minimum": 0,
                    "description": "Pagination offset.",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id"],
        },
    ),
    Tool(
        name=TOOL_GET_AGENT_VULNS,
        description=(
            "Retrieve vulnerability detections (CVEs) reported by Wazuh for a specific agent. "
            "Each record includes CVE ID, severity, CVSS score, affected package name/version, "
            "and publication dates. Optionally filter by minimum severity."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID.",
                },
                "agent_id": {
                    "type": "string",
                    "description": "Wazuh agent ID (e.g. '001').",
                },
                "severity_filter": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": ["Critical", "High", "Medium", "Low", "None", "Untriaged"],
                    },
                    "description": "Only return vulnerabilities with one of these severities. Omit for all.",
                },
                "limit": {
                    "type": "integer",
                    "default": 200,
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "Maximum number of vulnerability records to return.",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id", "agent_id"],
        },
    ),
    Tool(
        name=TOOL_GET_VULN_BATCH,
        description=(
            "Retrieve recent vulnerability detections across ALL agents on a Wazuh instance "
            "in a single call. Iterates agents, fetches their CVEs, and returns a consolidated list. "
            "Useful for initial triage or batch correlation runs. "
            "Filtered by minimum severity to reduce noise."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID.",
                },
                "severity_min": {
                    "type": "string",
                    "enum": ["Critical", "High", "Medium", "Low"],
                    "default": "High",
                    "description": "Minimum severity level to include (Critical > High > Medium > Low).",
                },
                "limit": {
                    "type": "integer",
                    "default": 500,
                    "minimum": 1,
                    "maximum": 2000,
                    "description": "Maximum total vulnerability records to return across all agents.",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id"],
        },
    ),
    Tool(
        name=TOOL_CREATE_NOT_AFFECTED,
        description=(
            "Add a CVE + agent pair to the VexGate 'not_affected' CDB list in Wazuh. "
            "This annotates the CVE as not exploitable for the given agent, suppressing "
            "future alerts. REQUIRES write_cdb_lists=true on the connector. "
            "Should only be called after a confirmed VEX verdict of 'not_affected'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID.",
                },
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier (e.g. 'CVE-2024-12345').",
                },
                "agent_name": {
                    "type": "string",
                    "description": "Wazuh agent name the CVE is not_affected for.",
                },
                "justification": {
                    "type": "string",
                    "description": "Short justification string stored as the CDB list value (e.g. 'port_not_exposed:tf:main.tf:42:abc1234').",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id", "cve_id", "agent_name", "justification"],
        },
    ),
    Tool(
        name=TOOL_REMOVE_NOT_AFFECTED,
        description=(
            "Remove a CVE + agent pair from the VexGate 'not_affected' CDB list. "
            "Called when a VEX verdict is invalidated (e.g. IaC drift detected). "
            "REQUIRES write_cdb_lists=true on the connector."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID.",
                },
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier to remove.",
                },
                "agent_name": {
                    "type": "string",
                    "description": "Wazuh agent name.",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id", "cve_id", "agent_name"],
        },
    ),
    Tool(
        name=TOOL_INSTANCE_STATS,
        description=(
            "Return high-level statistics for a Wazuh instance: agent counts by status, "
            "manager version, and vulnerability summary (total CVEs by severity). "
            "Useful for health checks and dashboard display."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "wazuh_instance_id": {
                    "type": "string",
                    "description": "ID of the Wazuh instance.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "VexGate tenant ID.",
                },
            },
            "required": ["wazuh_instance_id", "tenant_id"],
        },
    ),
]

# ---------------------------------------------------------------------------
# Severity ordering for severity_min filtering
# ---------------------------------------------------------------------------

_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "None": 0,
    "Untriaged": 0,
}


def _severity_passes(vuln_severity: str, min_severity: str) -> bool:
    return _SEVERITY_ORDER.get(vuln_severity, 0) >= _SEVERITY_ORDER.get(min_severity, 0)


# ---------------------------------------------------------------------------
# Config resolution helpers
# ---------------------------------------------------------------------------


def _resolve_wazuh_config(
    config: VexGateConfig,
    tenant_id: str,
    wazuh_instance_id: str,
) -> WazuhConfig:
    """Locate a WazuhConfig by tenant + instance ID, raising ValueError on failure."""
    tenant = config.get_tenant(tenant_id)
    if tenant is None:
        raise ValueError(f"Tenant '{tenant_id}' not found in VexGate config.")
    if not tenant.enabled:
        raise ValueError(f"Tenant '{tenant_id}' is disabled.")

    wazuh_cfg = next((w for w in tenant.wazuh_instances if w.id == wazuh_instance_id), None)
    if wazuh_cfg is None:
        raise ValueError(
            f"Wazuh instance '{wazuh_instance_id}' not found in tenant '{tenant_id}'."
        )
    return wazuh_cfg


def _require_permission(perms: ConnectorPermissions, attribute: str, instance_id: str) -> None:
    """Raise PermissionError if ``attribute`` is False on ``perms``."""
    if not getattr(perms, attribute, False):
        raise PermissionError(
            f"Permission '{attribute}' is disabled for Wazuh instance '{instance_id}'. "
            f"Set permissions.{attribute}=true in config to enable this operation."
        )


# ---------------------------------------------------------------------------
# CDB list key helper
# ---------------------------------------------------------------------------


def _cdb_key(cve_id: str, agent_name: str) -> str:
    """Build a stable CDB list key: ``CVE-YYYY-NNNNN::agent_name``."""
    return f"{cve_id}::{agent_name}"


# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------


def build_server(config: VexGateConfig) -> Server:
    """Create and wire up the MCP Server instance."""
    server = Server("vexgate-mcp-wazuh")

    # -----------------------------------------------------------------------
    # list_tools handler
    # -----------------------------------------------------------------------

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return TOOLS

    # -----------------------------------------------------------------------
    # call_tool handler
    # -----------------------------------------------------------------------

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        """Dispatch a tool call to the appropriate handler."""
        try:
            result = await _dispatch(config, name, arguments)
        except (ValueError, PermissionError) as exc:
            # Configuration / permission issues — return as structured error
            payload = {"error": str(exc), "tool": name, "ok": False}
            return [TextContent(type="text", text=json.dumps(payload, default=str))]
        except (WazuhAuthError,) as exc:
            payload = {
                "error": f"Wazuh authentication/authorisation error: {exc}",
                "tool": name,
                "ok": False,
            }
            return [TextContent(type="text", text=json.dumps(payload, default=str))]
        except WazuhNotFoundError as exc:
            payload = {"error": f"Resource not found on Wazuh: {exc}", "tool": name, "ok": False}
            return [TextContent(type="text", text=json.dumps(payload, default=str))]
        except WazuhAPIError as exc:
            payload = {
                "error": f"Wazuh API error (HTTP {exc.status_code}): {exc}",
                "tool": name,
                "ok": False,
            }
            return [TextContent(type="text", text=json.dumps(payload, default=str))]
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unexpected error in tool '%s'", name)
            payload = {"error": f"Internal error: {exc}", "tool": name, "ok": False}
            return [TextContent(type="text", text=json.dumps(payload, default=str))]

        return [TextContent(type="text", text=json.dumps(result, default=str))]

    return server


# ---------------------------------------------------------------------------
# Tool dispatch logic
# ---------------------------------------------------------------------------


async def _dispatch(
    config: VexGateConfig,
    tool_name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Route a tool call to the appropriate async handler."""
    if tool_name == TOOL_LIST_AGENTS:
        return await _handle_list_agents(config, args)
    elif tool_name == TOOL_GET_AGENT_VULNS:
        return await _handle_get_agent_vulns(config, args)
    elif tool_name == TOOL_GET_VULN_BATCH:
        return await _handle_get_vuln_batch(config, args)
    elif tool_name == TOOL_CREATE_NOT_AFFECTED:
        return await _handle_create_not_affected(config, args)
    elif tool_name == TOOL_REMOVE_NOT_AFFECTED:
        return await _handle_remove_not_affected(config, args)
    elif tool_name == TOOL_INSTANCE_STATS:
        return await _handle_instance_stats(config, args)
    else:
        raise ValueError(f"Unknown tool: '{tool_name}'")


# ---------------------------------------------------------------------------
# Individual handlers
# ---------------------------------------------------------------------------


async def _handle_list_agents(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    # read is always required; it defaults to True, but make it explicit
    _require_permission(wazuh_cfg.permissions, "read", wazuh_cfg.id)

    limit: int = int(args.get("limit", 100))
    offset: int = int(args.get("offset", 0))

    async with WazuhClient(wazuh_cfg) as client:
        agents = await client.list_agents(
            limit=limit,
            offset=offset,
            filters=wazuh_cfg.agents_filter or None,
        )

    return {
        "ok": True,
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "total_returned": len(agents),
        "offset": offset,
        "agents": [a.model_dump(mode="json") for a in agents],
    }


async def _handle_get_agent_vulns(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    _require_permission(wazuh_cfg.permissions, "read", wazuh_cfg.id)

    agent_id: str = str(args["agent_id"])
    severity_filter: list[str] | None = args.get("severity_filter")
    limit: int = min(int(args.get("limit", 200)), wazuh_cfg.max_vulns_per_agent)

    async with WazuhClient(wazuh_cfg) as client:
        vulns = await client.get_agent_vulns(
            agent_id=agent_id,
            limit=limit,
            severity_filter=severity_filter,
        )

    return {
        "ok": True,
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "agent_id": agent_id,
        "total_returned": len(vulns),
        "vulnerabilities": [v.model_dump(mode="json") for v in vulns],
    }


async def _handle_get_vuln_batch(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    _require_permission(wazuh_cfg.permissions, "read", wazuh_cfg.id)

    severity_min: str = args.get("severity_min", "High")
    global_limit: int = int(args.get("limit", 500))

    # Build severity list from severity_min upward
    sev_included = [s for s, rank in _SEVERITY_ORDER.items() if rank >= _SEVERITY_ORDER[severity_min] and rank > 0]

    collected: list[dict[str, Any]] = []

    async with WazuhClient(wazuh_cfg) as client:
        agents = await client.list_agents(
            limit=500,
            filters=wazuh_cfg.agents_filter or None,
        )

        for agent in agents:
            if len(collected) >= global_limit:
                break
            remaining = global_limit - len(collected)
            per_agent_limit = min(remaining, wazuh_cfg.max_vulns_per_agent)
            try:
                vulns = await client.get_agent_vulns(
                    agent_id=agent.id,
                    limit=per_agent_limit,
                    severity_filter=sev_included,
                )
            except WazuhAPIError as exc:
                logger.warning(
                    "Skipping agent '%s' (%s) due to API error: %s",
                    agent.name,
                    agent.id,
                    exc,
                )
                continue

            for v in vulns:
                collected.append(
                    {
                        "agent_id": agent.id,
                        "agent_name": agent.name,
                        **v.model_dump(mode="json"),
                    }
                )

    return {
        "ok": True,
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "severity_min": severity_min,
        "total_returned": len(collected),
        "vulnerabilities": collected,
    }


async def _handle_create_not_affected(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    _require_permission(wazuh_cfg.permissions, "write_cdb_lists", wazuh_cfg.id)

    cve_id: str = str(args["cve_id"])
    agent_name: str = str(args["agent_name"])
    justification: str = str(args["justification"])

    # Determine CDB list name from output config (fall back to default)
    list_name: str = "vexgate_not_affected"
    if config.output.wazuh_integration.enabled:
        list_name = config.output.wazuh_integration.cdb_list_name

    key = _cdb_key(cve_id, agent_name)

    async with WazuhClient(wazuh_cfg) as client:
        # Fetch existing list to merge entries
        existing = await client.get_cdb_list(list_name)
        entries: dict[str, str] = {}
        for item in existing.get("items", []):
            if isinstance(item, dict):
                entries[item.get("key", "")] = item.get("value", "")

        entries[key] = justification

        # Try update first; fall back to create if list does not exist
        try:
            ok = await client.update_cdb_list(list_name, entries)
        except WazuhAPIError:
            ok = await client.create_cdb_list(list_name, entries)

    return {
        "ok": ok,
        "action": "create_not_affected_cdb_entry",
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "cdb_list": list_name,
        "key": key,
        "justification": justification,
    }


async def _handle_remove_not_affected(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    _require_permission(wazuh_cfg.permissions, "write_cdb_lists", wazuh_cfg.id)

    cve_id: str = str(args["cve_id"])
    agent_name: str = str(args["agent_name"])

    list_name: str = "vexgate_not_affected"
    if config.output.wazuh_integration.enabled:
        list_name = config.output.wazuh_integration.cdb_list_name

    key = _cdb_key(cve_id, agent_name)

    async with WazuhClient(wazuh_cfg) as client:
        existing = await client.get_cdb_list(list_name)
        entries: dict[str, str] = {}
        for item in existing.get("items", []):
            if isinstance(item, dict):
                k = item.get("key", "")
                if k != key:
                    entries[k] = item.get("value", "")

        ok = await client.update_cdb_list(list_name, entries)

    return {
        "ok": ok,
        "action": "remove_not_affected_cdb_entry",
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "cdb_list": list_name,
        "removed_key": key,
    }


async def _handle_instance_stats(
    config: VexGateConfig, args: dict[str, Any]
) -> dict[str, Any]:
    wazuh_cfg = _resolve_wazuh_config(
        config, args["tenant_id"], args["wazuh_instance_id"]
    )
    _require_permission(wazuh_cfg.permissions, "read", wazuh_cfg.id)

    async with WazuhClient(wazuh_cfg) as client:
        stats = await client.get_overview_stats()

    return {
        "ok": True,
        "wazuh_instance_id": wazuh_cfg.id,
        "tenant_id": args["tenant_id"],
        "stats": stats,
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def main() -> None:
    """Start the MCP server over stdio.

    Reads config path from ``--config`` CLI argument or falls back to
    the ``VEXGATE_CONFIG`` environment variable, then ``/etc/vexgate/config.yaml``.
    """
    import argparse
    import os

    parser = argparse.ArgumentParser(description="VexGate MCP Wazuh server (stdio)")
    parser.add_argument(
        "--config",
        default=os.environ.get("VEXGATE_CONFIG", "/etc/vexgate/config.yaml"),
        help="Path to VexGate YAML config file.",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LOG_LEVEL", "INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    logger.info("Loading VexGate config from '%s'", args.config)
    config: VexGateConfig = load_config(args.config)
    logger.info(
        "Config loaded: %d tenant(s), org=%s",
        len(config.tenants),
        config.organization_id,
    )

    server = build_server(config)
    logger.info("Starting VexGate MCP Wazuh server (stdio transport)")

    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(main())
