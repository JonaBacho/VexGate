"""OpenVEX 0.2.0 models — https://openvex.dev/ns/v0.2.0"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, HttpUrl, field_validator


OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_NS = "https://vexgate.dev/vex/"


class VexStatus(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNDER_INVESTIGATION = "under_investigation"
    FIXED = "fixed"


class VexJustification(StrEnum):
    """OpenVEX justifications — only valid when status = not_affected."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"
    PROTECTED_BY_COMPILER = "protected_by_compiler"
    REQUIRES_CONFIGURATION = "requires_configuration"
    REQUIRES_DEPENDENCY = "requires_dependency"
    REQUIRES_ENVIRONMENT = "requires_environment"
    PROTECTED_AT_PERIMETER = "protected_at_perimeter"
    PROTECTED_AT_RUNTIME = "protected_at_runtime"
    PROTECTED_BY_VENDOR = "protected_by_vendor"
    CODE_NOT_REACHABLE = "code_not_reachable"


class VexVulnerability(BaseModel):
    """OpenVEX vulnerability reference."""

    id: str = Field(description="CVE ID, e.g. CVE-2023-1234")
    name: str | None = None
    description: str | None = None
    aliases: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    cisa_kev: bool = False

    @property
    def openvex_id(self) -> str:
        return f"https://www.cve.org/CVERecord?id={self.id}"


class VexProduct(BaseModel):
    """OpenVEX product — maps to a Wazuh agent / host."""

    id: str = Field(description="Product identifier, e.g. pkg:deb/ubuntu/openssl@3.0.2")
    name: str
    wazuh_agent_id: str | None = None
    wazuh_agent_name: str | None = None
    tenant_id: str | None = None


class IaCEvidenceRef(BaseModel):
    """Pointer to an exact line/file in IaC code that proves a mitigation."""

    repo_id: str
    repo_url: str
    file_path: str
    line_start: int
    line_end: int
    commit_sha: str
    excerpt: str = Field(description="Exact code snippet proving the mitigation")
    control_type: str = Field(
        description="e.g. NetworkPolicy, securityContext, Ansible blacklist"
    )


class VexStatement(BaseModel):
    """OpenVEX statement — the core verdict unit."""

    id: UUID = Field(default_factory=uuid4)
    vulnerability: VexVulnerability
    products: list[VexProduct] = Field(min_length=1)

    status: VexStatus
    justification: VexJustification | None = None
    impact_statement: str | None = None
    action_statement: str | None = None

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_updated: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # VexGate-specific extensions
    confidence_score: float = Field(ge=0.0, le=1.0, description="Agent confidence [0–1]")
    iac_evidences: list[IaCEvidenceRef] = Field(default_factory=list)
    invalidated_at: datetime | None = None
    invalidated_reason: str | None = None
    tenant_id: str | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None

    @field_validator("justification")
    @classmethod
    def justification_only_for_not_affected(
        cls, v: VexJustification | None, info: Any
    ) -> VexJustification | None:
        status = info.data.get("status")
        if v is not None and status != VexStatus.NOT_AFFECTED:
            raise ValueError("justification is only valid when status=not_affected")
        return v

    def invalidate(self, reason: str) -> None:
        self.invalidated_at = datetime.now(UTC)
        self.invalidated_reason = reason
        self.status = VexStatus.UNDER_INVESTIGATION

    @property
    def is_valid(self) -> bool:
        return self.invalidated_at is None


class VexDocument(BaseModel):
    """OpenVEX document — container for one or more statements."""

    context: str = OPENVEX_CONTEXT
    id: str = Field(
        default_factory=lambda: f"{OPENVEX_NS}{uuid4()}"
    )
    author: str = "VexGate Agent"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    version: int = 1
    tooling: str = "VexGate v0.1.0"
    statements: list[VexStatement] = Field(default_factory=list)

    def to_openvex_dict(self) -> dict[str, Any]:
        """Serialize to canonical OpenVEX JSON format."""
        return {
            "@context": self.context,
            "@id": self.id,
            "author": self.author,
            "timestamp": self.timestamp.isoformat() + "Z",
            "version": self.version,
            "tooling": self.tooling,
            "statements": [
                {
                    "@id": f"{OPENVEX_NS}stmt/{stmt.id}",
                    "vulnerability": {
                        "@id": stmt.vulnerability.openvex_id,
                        "name": stmt.vulnerability.id,
                        "description": stmt.vulnerability.description,
                    },
                    "timestamp": stmt.timestamp.isoformat() + "Z",
                    "products": [
                        {"@id": p.id, "name": p.name} for p in stmt.products
                    ],
                    "status": stmt.status.value,
                    "justification": stmt.justification.value if stmt.justification else None,
                    "impact_statement": stmt.impact_statement,
                    "action_statement": stmt.action_statement,
                    "vexgate:confidence": stmt.confidence_score,
                    "vexgate:evidences": [
                        {
                            "repo": e.repo_url,
                            "file": e.file_path,
                            "lines": f"{e.line_start}-{e.line_end}",
                            "commit": e.commit_sha,
                            "control": e.control_type,
                        }
                        for e in stmt.iac_evidences
                    ],
                }
                for stmt in self.statements
            ],
        }


class VulnTriageResult(BaseModel):
    """Full output of the triage pipeline for a single CVE × asset pair."""

    vuln_id: str
    asset_id: str
    tenant_id: str
    statement: VexStatement
    pipeline_duration_ms: int
    llm_invoked: bool
    llm_provider: str | None = None
    enrichment: dict[str, Any] = Field(default_factory=dict)
    raw_iac_context: dict[str, Any] = Field(default_factory=dict)
