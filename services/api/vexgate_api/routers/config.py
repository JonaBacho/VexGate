"""Config introspection endpoints (read-only view of loaded config)."""

from typing import Annotated

from fastapi import APIRouter, Depends

from ..deps import ConfigDep, require_permission

router = APIRouter()


@router.get("")
async def get_config_summary(
    config: ConfigDep,
    _perm: Annotated[dict, Depends(require_permission("config:read"))],
) -> dict:
    return {
        "version": config.version,
        "organization_id": config.organization_id,
        "organization_name": config.organization_name,
        "tenants": len(config.tenants),
        "llm_providers": [
            {"id": p.id, "provider": p.provider, "model": p.model}
            for p in config.llm
        ],
        "default_llm_provider": config.default_llm_provider_id,
        "correlation": config.correlation.model_dump(),
        "federation": {
            "enabled": config.federation.enabled,
            "control_plane_url": config.federation.control_plane_url,
        },
    }
