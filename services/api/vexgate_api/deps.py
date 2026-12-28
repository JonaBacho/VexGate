"""FastAPI dependencies — session, auth, config injection."""

import os
from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlmodel.ext.asyncio.session import AsyncSession

from vexgate_core.config.schema import VexGateConfig
from vexgate_core.db.session import get_session

SECRET_KEY = os.environ.get("SECRET_KEY", "insecure-dev-key-change-me")
ALGORITHM = "HS256"

_bearer = HTTPBearer(auto_error=False)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async for session in get_session():
        yield session


def get_config(request: Request) -> VexGateConfig:
    return request.app.state.config  # type: ignore[no-any-return]


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer)],
    config: Annotated[VexGateConfig, Depends(get_config)],
) -> dict[str, str]:
    if credentials is None:
        # Allow unauthenticated in dev mode
        if os.environ.get("DEBUG", "false").lower() == "true":
            return {"email": "dev@localhost", "role": "admin", "tenants": "*"}
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
        )
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub", "")
        role: str = payload.get("role", "viewer")
        tenants: str = payload.get("tenants", "*")
        return {"email": email, "role": role, "tenants": tenants}
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc


def require_permission(permission: str):
    """Dependency factory — raises 403 if the user lacks a permission."""

    async def _check(
        user: Annotated[dict[str, str], Depends(get_current_user)],
        config: Annotated[VexGateConfig, Depends(get_config)],
    ) -> dict[str, str]:
        role_name = user.get("role", "viewer")
        role = next((r for r in config.rbac.roles if r.name == role_name), None)
        if role is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unknown role")
        perms = role.permissions
        if "*" in perms:
            return user
        # Check exact match and wildcard prefix (e.g. "verdicts:*" covers "verdicts:read")
        resource, _, action = permission.partition(":")
        allowed = (
            permission in perms
            or f"{resource}:*" in perms
            or "*" in perms
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission}",
            )
        return user

    return _check


SessionDep = Annotated[AsyncSession, Depends(get_db)]
ConfigDep = Annotated[VexGateConfig, Depends(get_config)]
UserDep = Annotated[dict[str, str], Depends(get_current_user)]
