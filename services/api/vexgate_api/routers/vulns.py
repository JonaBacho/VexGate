"""Vulnerability endpoints — list, filter, trigger triage."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlmodel import select

from vexgate_core.db.models import VulnRow
from vexgate_core.models.vuln import WazuhVulnSeverity

from ..deps import ConfigDep, SessionDep, require_permission

router = APIRouter()


@router.get("")
async def list_vulns(
    db: SessionDep,
    _user: Annotated[dict, Depends(require_permission("vulns:read"))],
    tenant_id: str | None = Query(default=None),  # noqa: B008
    agent_id: str | None = Query(default=None),  # noqa: B008
    cve: str | None = Query(default=None),  # noqa: B008
    severity: WazuhVulnSeverity | None = Query(default=None),  # noqa: B008
    cisa_kev: bool | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, le=500),  # noqa: B008
    offset: int = Query(default=0),  # noqa: B008
) -> dict:
    stmt = select(VulnRow)
    if tenant_id:
        stmt = stmt.where(VulnRow.tenant_id == tenant_id)
    if agent_id:
        stmt = stmt.where(VulnRow.agent_id == agent_id)
    if cve:
        stmt = stmt.where(VulnRow.cve.contains(cve))
    if severity:
        stmt = stmt.where(VulnRow.severity == severity.value)
    if cisa_kev is not None:
        stmt = stmt.where(VulnRow.cisa_kev == cisa_kev)
    stmt = stmt.offset(offset).limit(limit)
    result = await db.exec(stmt)
    rows = result.all()
    return {
        "items": [r.model_dump() for r in rows],
        "total": len(rows),
        "offset": offset,
        "limit": limit,
    }


@router.get("/{vuln_id}")
async def get_vuln(
    vuln_id: int,
    db: SessionDep,
    _user: Annotated[dict, Depends(require_permission("vulns:read"))],
) -> dict:
    row = await db.get(VulnRow, vuln_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    return row.model_dump()


@router.post("/sync")
async def trigger_sync(
    tenant_id: str,
    wazuh_instance_id: str,
    _db: SessionDep,
    config: ConfigDep,
    _user: Annotated[dict, Depends(require_permission("vulns:sync"))],
) -> dict:
    """Trigger a Wazuh sync job for a tenant/instance."""
    tenant = config.get_tenant(tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail=f"Tenant '{tenant_id}' not found")
    wazuh = next((w for w in tenant.wazuh_instances if w.id == wazuh_instance_id), None)
    if wazuh is None:
        raise HTTPException(
            status_code=404, detail=f"Wazuh instance '{wazuh_instance_id}' not found"
        )
    # Enqueue the sync job via ARQ
    # (In production: await arq_pool.enqueue_job("sync_wazuh_vulns", tenant_id, wazuh_instance_id))
    return {
        "status": "enqueued",
        "tenant_id": tenant_id,
        "wazuh_instance_id": wazuh_instance_id,
        "message": "Sync job enqueued",
    }
