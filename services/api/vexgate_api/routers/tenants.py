"""Tenant management endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from ..deps import ConfigDep, require_permission

router = APIRouter()


@router.get("")
async def list_tenants(
    config: ConfigDep,
    _perm: Annotated[dict, Depends(require_permission("config:read"))],
) -> dict:
    return {
        "items": [
            {
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "enabled": t.enabled,
                "wazuh_instances": len(t.wazuh_instances),
                "git_repos": len(t.git_repos),
                "tags": t.tags,
            }
            for t in config.tenants
        ]
    }


@router.get("/{tenant_id}")
async def get_tenant(
    tenant_id: str,
    config: ConfigDep,
    _perm: Annotated[dict, Depends(require_permission("config:read"))],
) -> dict:
    tenant = config.get_tenant(tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail=f"Tenant '{tenant_id}' not found")
    return {
        "id": tenant.id,
        "name": tenant.name,
        "description": tenant.description,
        "enabled": tenant.enabled,
        "wazuh_instances": [
            {"id": w.id, "name": w.name, "url": w.url}
            for w in tenant.wazuh_instances
        ],
        "git_repos": [
            {"id": r.id, "name": r.name, "url": r.url, "branch": r.branch}
            for r in tenant.git_repos
        ],
        "tags": tenant.tags,
    }
