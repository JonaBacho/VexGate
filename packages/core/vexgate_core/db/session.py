"""Async database session management with SQLModel + SQLAlchemy async."""

import os
from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlmodel import SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession


_engine: AsyncEngine | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        db_url = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./vexgate.db")
        connect_args = {"check_same_thread": False} if "sqlite" in db_url else {}
        _engine = create_async_engine(
            db_url,
            echo=os.environ.get("DEBUG", "false").lower() == "true",
            connect_args=connect_args,
        )
    return _engine


async def init_db() -> None:
    """Create all tables (dev/test only — use Alembic migrations in prod)."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSession(get_engine()) as session:
        yield session
