"""Declarative configuration schema for VexGate (YAML/TOML)."""

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from ..models.tenant import GitRepoConfig, LLMProviderConfig, Tenant, WazuhConfig


class CorrelationConfig(BaseModel):
    confidence_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    auto_approve_not_affected: bool = False
    invalidation_on_drift: bool = True
    epss_threshold: float = Field(
        default=0.1,
        description="Only process CVEs with EPSS score > threshold (reduces noise)",
    )
    cisa_kev_always_affected: bool = True
    max_iac_context_tokens: int = Field(
        default=8000,
        description="Token budget for IaC context sent to the LLM",
    )


class WazuhOutputConfig(BaseModel):
    enabled: bool = False
    strategy: Literal["cdb_lists", "saved_queries", "labels", "disabled"] = "cdb_lists"
    cdb_list_name: str = "vexgate_not_affected"
    tag_prefix: str = "vexgate:"


class NotificationConfig(BaseModel):
    type: Literal["webhook", "slack", "email"] = "webhook"
    url: str | None = None
    events: list[str] = Field(default_factory=lambda: ["verdict_changed", "new_critical"])
    extra: dict[str, Any] = Field(default_factory=dict)


class OutputConfig(BaseModel):
    wazuh_integration: WazuhOutputConfig = Field(default_factory=WazuhOutputConfig)
    notifications: list[NotificationConfig] = Field(default_factory=list)


class RBACRole(BaseModel):
    name: str
    permissions: list[str] = Field(default_factory=list)


class RBACUser(BaseModel):
    email: str
    role: str
    tenants: list[str] = Field(default_factory=lambda: ["*"])


class RBACConfig(BaseModel):
    roles: list[RBACRole] = Field(
        default_factory=lambda: [
            RBACRole(name="viewer", permissions=["verdicts:read", "vulns:read"]),
            RBACRole(
                name="analyst",
                permissions=["verdicts:read", "verdicts:update", "vulns:read", "iac:read"],
            ),
            RBACRole(name="admin", permissions=["*"]),
        ]
    )
    users: list[RBACUser] = Field(default_factory=list)


class FederationConfig(BaseModel):
    enabled: bool = False
    control_plane_url: str | None = None
    collector_token: str | None = None
    heartbeat_interval_seconds: int = 60


class VexGateConfig(BaseModel):
    """Root configuration model — mirrors config/example.config.yaml."""

    version: str = "1"
    organization_id: str = "default"
    organization_name: str = "My Organization"

    tenants: list[Tenant] = Field(default_factory=list)

    llm: list[LLMProviderConfig] = Field(default_factory=list)
    default_llm_provider_id: str = "ollama"

    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    rbac: RBACConfig = Field(default_factory=RBACConfig)
    federation: FederationConfig = Field(default_factory=FederationConfig)

    @field_validator("tenants")
    @classmethod
    def tenant_ids_unique(cls, v: list[Tenant]) -> list[Tenant]:
        ids = [t.id for t in v]
        if len(ids) != len(set(ids)):
            raise ValueError("Tenant IDs must be unique")
        return v

    def get_tenant(self, tenant_id: str) -> Tenant | None:
        return next((t for t in self.tenants if t.id == tenant_id), None)

    def get_llm_provider(self, provider_id: str | None = None) -> LLMProviderConfig | None:
        pid = provider_id or self.default_llm_provider_id
        return next((p for p in self.llm if p.id == pid), None)
