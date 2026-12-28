"""Wazuh vulnerability models — mirrors the Wazuh Vulnerability Detector API schema."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class WazuhVulnSeverity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "None"
    UNTRIAGED = "Untriaged"


class WazuhCVSS(BaseModel):
    version: str | None = None
    score: float | None = Field(default=None, ge=0.0, le=10.0)
    vector: str | None = None


class WazuhVulnerability(BaseModel):
    """Single vulnerability as returned by Wazuh Vulnerability Detector."""

    cve: str
    title: str | None = None
    severity: WazuhVulnSeverity = WazuhVulnSeverity.UNTRIAGED
    cvss: WazuhCVSS | None = None
    package_name: str
    package_version: str
    package_architecture: str | None = None
    package_type: str | None = None  # deb, rpm, python, npm, …
    reference: str | None = None
    type: str | None = None  # kernel, package, …
    status: str | None = None  # vulnerable, solved, …
    rationale: str | None = None
    published: datetime | None = None
    updated: datetime | None = None
    external_references: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw: dict[str, Any] = Field(default_factory=dict, exclude=True)

    @property
    def fingerprint(self) -> str:
        """Stable deduplication key: CVE × package × version."""
        return f"{self.cve}::{self.package_name}::{self.package_version}"


class WazuhAgent(BaseModel):
    """Wazuh agent metadata."""

    id: str
    name: str
    ip: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_platform: str | None = None
    version: str | None = None
    status: str | None = None
    groups: list[str] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    last_keep_alive: datetime | None = None

    # Resolved IaC mapping (populated by the correlation engine)
    iac_module_ids: list[str] = Field(default_factory=list)
    iac_resolved: bool = False


class WazuhVulnBatch(BaseModel):
    """Batch of vulnerabilities fetched from one Wazuh instance."""

    wazuh_instance_id: str
    agent: WazuhAgent
    vulnerabilities: list[WazuhVulnerability]
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total_affected: int = 0
    deduplicated: bool = False
