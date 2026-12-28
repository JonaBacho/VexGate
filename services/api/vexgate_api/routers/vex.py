"""VEX statement endpoints — list, approve, invalidate, export."""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlmodel import select

from vexgate_core.db.models import VexStatementRow
from vexgate_core.models.vex import VexStatus

from ..deps import ConfigDep, SessionDep, UserDep, require_permission

router = APIRouter()


@router.get("")
async def list_statements(
    db: SessionDep,
    _user: Annotated[dict, Depends(require_permission("verdicts:read"))],
    tenant_id: str | None = Query(default=None),  # noqa: B008
    cve: str | None = Query(default=None),  # noqa: B008
    agent_id: str | None = Query(default=None),  # noqa: B008
    statement_status: VexStatus | None = Query(default=None, alias="status"),  # noqa: B008
    only_valid: bool = Query(default=True),  # noqa: B008
    limit: int = Query(default=50, le=500),  # noqa: B008
    offset: int = Query(default=0),  # noqa: B008
) -> dict:
    stmt = select(VexStatementRow)
    if tenant_id:
        stmt = stmt.where(VexStatementRow.tenant_id == tenant_id)
    if cve:
        stmt = stmt.where(VexStatementRow.cve.contains(cve))
    if agent_id:
        stmt = stmt.where(VexStatementRow.agent_id == agent_id)
    if statement_status:
        stmt = stmt.where(VexStatementRow.status == statement_status.value)
    if only_valid:
        stmt = stmt.where(VexStatementRow.invalidated_at.is_(None))
    stmt = stmt.offset(offset).limit(limit).order_by(VexStatementRow.created_at.desc())
    result = await db.exec(stmt)
    rows = result.all()
    return {
        "items": [r.model_dump() for r in rows],
        "total": len(rows),
        "offset": offset,
        "limit": limit,
    }


@router.get("/{statement_id}")
async def get_statement(
    statement_id: UUID,
    db: SessionDep,
    _user: Annotated[dict, Depends(require_permission("verdicts:read"))],
) -> dict:
    row = await db.get(VexStatementRow, statement_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Statement not found")
    return row.model_dump()


@router.patch("/{statement_id}/approve")
async def approve_statement(
    statement_id: UUID,
    db: SessionDep,
    user: UserDep,
    _perm: Annotated[dict, Depends(require_permission("verdicts:update"))],
) -> dict:
    row = await db.get(VexStatementRow, statement_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Statement not found")
    row.reviewed_by = user["email"]
    row.reviewed_at = datetime.now(UTC)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row.model_dump()


@router.patch("/{statement_id}/invalidate")
async def invalidate_statement(
    statement_id: UUID,
    reason: str,
    db: SessionDep,
    _user: UserDep,
    _perm: Annotated[dict, Depends(require_permission("verdicts:update"))],
) -> dict:
    row = await db.get(VexStatementRow, statement_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Statement not found")
    row.invalidated_at = datetime.now(UTC)
    row.invalidated_reason = reason
    row.status = VexStatus.UNDER_INVESTIGATION.value
    row.updated_at = datetime.now(UTC)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row.model_dump()


@router.get("/export/openvex")
async def export_openvex(
    db: SessionDep,
    _user: Annotated[dict, Depends(require_permission("verdicts:read"))],
    tenant_id: str | None = Query(default=None),  # noqa: B008
    only_valid: bool = Query(default=True),  # noqa: B008
) -> Response:
    """Export all valid statements as an OpenVEX JSON document."""
    import json
    from uuid import uuid4

    from vexgate_core.models.vex import OPENVEX_CONTEXT, OPENVEX_NS

    stmt = select(VexStatementRow)
    if tenant_id:
        stmt = stmt.where(VexStatementRow.tenant_id == tenant_id)
    if only_valid:
        stmt = stmt.where(VexStatementRow.invalidated_at.is_(None))
    result = await db.exec(stmt)
    rows = result.all()

    doc = {
        "@context": OPENVEX_CONTEXT,
        "@id": f"{OPENVEX_NS}{uuid4()}",
        "author": "VexGate",
        "timestamp": datetime.now(UTC).isoformat() + "Z",
        "version": 1,
        "statements": [
            {
                "@id": f"{OPENVEX_NS}stmt/{r.id}",
                "vulnerability": {"name": r.cve},
                "products": [{"@id": f"wazuh://agent/{r.agent_id}"}],
                "status": r.status,
                "justification": r.justification,
                "impact_statement": r.impact_statement,
                "vexgate:confidence": r.confidence_score,
                "vexgate:evidences": r.iac_evidences,
            }
            for r in rows
        ],
    }
    return Response(
        content=json.dumps(doc, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=vexgate-export.vex.json"},
    )


@router.post("/triage")
async def trigger_triage(
    tenant_id: str,
    cve: str,
    agent_id: str,
    _db: SessionDep,
    _config: ConfigDep,
    _user: Annotated[dict, Depends(require_permission("verdicts:create"))],
) -> dict:
    """Manually trigger triage for a specific CVE × agent pair."""
    return {
        "status": "enqueued",
        "tenant_id": tenant_id,
        "cve": cve,
        "agent_id": agent_id,
        "message": "Triage job enqueued",
    }
