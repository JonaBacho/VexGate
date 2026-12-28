"""ARQ task definitions — the actual background job implementations."""

import logging
from datetime import UTC, datetime
from typing import Any

from arq import ArqRedis
from sqlmodel.ext.asyncio.session import AsyncSession

from vexgate_core.config import load_config
from vexgate_core.db.models import AuditLogRow, DriftEventRow, VexStatementRow, VulnRow
from vexgate_core.db.session import get_engine
from vexgate_core.models.vex import VexStatus

from .settings import JOB_TIMEOUT, KEEP_RESULT, MAX_JOBS, REDIS_SETTINGS

logger = logging.getLogger(__name__)


async def sync_wazuh_vulns(
    ctx: dict[str, Any],
    tenant_id: str,
    wazuh_instance_id: str,
) -> dict[str, Any]:
    """Fetch all vulnerabilities from a Wazuh instance and persist them."""
    from vexgate_mcp_wazuh.client import WazuhClient

    config = ctx["config"]
    tenant = config.get_tenant(tenant_id)
    if tenant is None:
        return {"error": f"Tenant '{tenant_id}' not found"}

    wazuh_cfg = next((w for w in tenant.wazuh_instances if w.id == wazuh_instance_id), None)
    if wazuh_cfg is None:
        return {"error": f"Wazuh instance '{wazuh_instance_id}' not found"}

    client = WazuhClient(wazuh_cfg)
    new_count = 0
    updated_count = 0

    async with AsyncSession(get_engine()) as db:
        agents = await client.list_agents()
        for agent in agents:
            vulns = await client.get_agent_vulns(agent.id)
            for vuln in vulns:
                fp = vuln.fingerprint
                result = await db.exec(
                    __import__("sqlmodel", fromlist=["select"]).select(VulnRow).where(
                        VulnRow.fingerprint == fp,
                        VulnRow.tenant_id == tenant_id,
                    )
                )
                existing = result.first()
                if existing:
                    existing.last_seen = datetime.now(UTC)
                    db.add(existing)
                    updated_count += 1
                else:
                    row = VulnRow(
                        fingerprint=fp,
                        cve=vuln.cve,
                        tenant_id=tenant_id,
                        wazuh_instance_id=wazuh_instance_id,
                        agent_id=agent.id,
                        agent_name=agent.name,
                        package_name=vuln.package_name,
                        package_version=vuln.package_version,
                        severity=vuln.severity.value,
                        cvss_score=vuln.cvss.score if vuln.cvss else None,
                        raw=vuln.model_dump(),
                    )
                    db.add(row)
                    new_count += 1
        await db.commit()

    logger.info(
        "sync_wazuh_vulns: tenant=%s wazuh=%s new=%d updated=%d",
        tenant_id, wazuh_instance_id, new_count, updated_count,
    )
    return {
        "tenant_id": tenant_id,
        "wazuh_instance_id": wazuh_instance_id,
        "new_vulns": new_count,
        "updated_vulns": updated_count,
    }


async def triage_vuln(
    ctx: dict[str, Any],
    tenant_id: str,
    vuln_db_id: int,
) -> dict[str, Any]:
    """Run the triage pipeline for a single vulnerability row."""
    from vexgate_agent.pipeline import TriagePipeline
    from vexgate_core.models.vuln import WazuhVulnerability, WazuhAgent, WazuhVulnSeverity

    config = ctx["config"]

    async with AsyncSession(get_engine()) as db:
        vuln_row = await db.get(VulnRow, vuln_db_id)
        if vuln_row is None:
            return {"error": f"VulnRow {vuln_db_id} not found"}

        vuln = WazuhVulnerability(
            cve=vuln_row.cve,
            package_name=vuln_row.package_name,
            package_version=vuln_row.package_version,
            severity=WazuhVulnSeverity(vuln_row.severity),
        )
        agent = WazuhAgent(id=vuln_row.agent_id, name=vuln_row.agent_name)

        pipeline = TriagePipeline(config)
        result = await pipeline.triage_single(
            vuln=vuln,
            agent=agent,
            tenant_id=tenant_id,
            wazuh_instance_id=vuln_row.wazuh_instance_id,
        )

        stmt_row = VexStatementRow(
            id=result.statement.id,
            tenant_id=tenant_id,
            cve=vuln_row.cve,
            agent_id=vuln_row.agent_id,
            status=result.statement.status.value,
            justification=(
                result.statement.justification.value
                if result.statement.justification
                else None
            ),
            confidence_score=result.statement.confidence_score,
            impact_statement=result.statement.impact_statement,
            action_statement=result.statement.action_statement,
            iac_evidences=[e.model_dump() for e in result.statement.iac_evidences],
            llm_invoked=result.llm_invoked,
            llm_provider=result.llm_provider,
            pipeline_duration_ms=result.pipeline_duration_ms,
            vuln_snapshot=vuln_row.raw,
            iac_snapshot=result.raw_iac_context,
        )
        db.add(stmt_row)
        await db.commit()

    return {
        "statement_id": str(result.statement.id),
        "cve": vuln_row.cve,
        "status": result.statement.status.value,
        "confidence": result.statement.confidence_score,
    }


async def check_iac_drift(
    ctx: dict[str, Any],
    tenant_id: str,
    repo_id: str,
) -> dict[str, Any]:
    """Check if any IaC evidences have been invalidated by new commits."""
    from sqlmodel import select as sqlselect

    async with AsyncSession(get_engine()) as db:
        # Get all valid statements with evidences pointing to this repo
        result = await db.exec(
            sqlselect(VexStatementRow).where(
                VexStatementRow.tenant_id == tenant_id,
                VexStatementRow.invalidated_at.is_(None),
            )
        )
        statements = result.all()

        invalidated = 0
        for stmt_row in statements:
            evidences = stmt_row.iac_evidences
            repo_evidences = [e for e in evidences if e.get("repo_id") == repo_id]
            if not repo_evidences:
                continue

            # TODO: call gitiac MCP to check actual drift
            # For now, mark as under_investigation if commit SHAs are old
            commit_shas = {e["commit_sha"] for e in repo_evidences}
            # Drift detection logic would go here
            _ = commit_shas  # used in real implementation

        logger.info(
            "check_iac_drift: tenant=%s repo=%s invalidated=%d",
            tenant_id, repo_id, invalidated,
        )
        return {
            "tenant_id": tenant_id,
            "repo_id": repo_id,
            "statements_checked": len(statements),
            "invalidated": invalidated,
        }


class WorkerSettings:
    """ARQ WorkerSettings — entry point for `arq vexgate_worker.tasks.WorkerSettings`."""

    redis_settings = REDIS_SETTINGS
    max_jobs = MAX_JOBS
    job_timeout = JOB_TIMEOUT
    keep_result = KEEP_RESULT
    functions = [sync_wazuh_vulns, triage_vuln, check_iac_drift]

    @staticmethod
    async def on_startup(ctx: dict[str, Any]) -> None:
        ctx["config"] = load_config()
        logger.info("Worker started, config loaded")

    @staticmethod
    async def on_shutdown(ctx: dict[str, Any]) -> None:
        logger.info("Worker shutting down")
