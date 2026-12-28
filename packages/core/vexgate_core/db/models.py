"""SQLModel database models — persist triage results and verdicts."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import field_validator
from sqlmodel import JSON, Column, Field, SQLModel


class VulnRow(SQLModel, table=True):
    """Persisted Wazuh vulnerability (deduplicated)."""

    __tablename__ = "vulns"

    id: int | None = Field(default=None, primary_key=True)
    fingerprint: str = Field(index=True, description="cve::package::version")
    cve: str = Field(index=True)
    tenant_id: str = Field(index=True)
    wazuh_instance_id: str
    agent_id: str = Field(index=True)
    agent_name: str
    package_name: str
    package_version: str
    severity: str
    cvss_score: float | None = None
    epss_score: float | None = None
    cisa_kev: bool = False
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class VexStatementRow(SQLModel, table=True):
    """Persisted VEX statement (verdict)."""

    __tablename__ = "vex_statements"

    id: UUID = Field(primary_key=True)
    tenant_id: str = Field(index=True)
    cve: str = Field(index=True)
    agent_id: str = Field(index=True)
    status: str = Field(index=True)
    justification: str | None = None
    confidence_score: float
    impact_statement: str | None = None
    action_statement: str | None = None
    iac_evidences: list[dict[str, Any]] = Field(
        default_factory=list, sa_column=Column(JSON)
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    invalidated_at: datetime | None = None
    invalidated_reason: str | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    llm_invoked: bool = False
    llm_provider: str | None = None
    pipeline_duration_ms: int = 0
    # Snapshots for auditability
    vuln_snapshot: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    iac_snapshot: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class DriftEventRow(SQLModel, table=True):
    """Recorded drift event — when a commit invalidates a VEX statement."""

    __tablename__ = "drift_events"

    id: int | None = Field(default=None, primary_key=True)
    statement_id: UUID = Field(index=True)
    repo_id: str
    commit_sha: str
    changed_files: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    invalidated_statements: int = 0


class AuditLogRow(SQLModel, table=True):
    """Immutable audit log for all state-changing actions."""

    __tablename__ = "audit_logs"

    id: int | None = Field(default=None, primary_key=True)
    tenant_id: str = Field(index=True)
    actor: str
    action: str
    resource_type: str
    resource_id: str
    payload: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
