"""Multi-tenant and connector configuration models."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, SecretStr


class ConnectorType(StrEnum):
    WAZUH = "wazuh"
    GIT = "git"
    LLM = "llm"


class ConnectorPermissions(BaseModel):
    """Fine-grained permissions for a single connector."""

    read: bool = True
    # Wazuh-specific write permissions
    write_cdb_lists: bool = False
    write_rules: bool = False
    write_active_response: bool = False
    write_saved_queries: bool = False
    # Git-specific write permissions
    propose_pr: bool = False
    push_branch: bool = False


class SecretExclusionRule(BaseModel):
    """Glob pattern to exclude sensitive files from LLM context."""

    pattern: str
    reason: str = ""


DEFAULT_SECRET_EXCLUSIONS: list[SecretExclusionRule] = [
    SecretExclusionRule(
        pattern="**/*.tfvars", reason="Terraform variable files may contain secrets"
    ),  # noqa: E501
    SecretExclusionRule(pattern="**/*secret*", reason="Files named *secret*"),
    SecretExclusionRule(pattern="**/*vault*", reason="Vault-related files"),
    SecretExclusionRule(pattern="**/*.key", reason="Private keys"),
    SecretExclusionRule(pattern="**/*.pem", reason="PEM certificates/keys"),
    SecretExclusionRule(pattern="**/.env", reason="Environment files"),
    SecretExclusionRule(pattern="**/.env.*", reason="Environment files"),
    SecretExclusionRule(pattern="**/secrets.yaml", reason="Kubernetes secrets"),
    SecretExclusionRule(pattern="**/secrets.yml", reason="Kubernetes secrets"),
]


class WazuhConfig(BaseModel):
    """Configuration for a single Wazuh instance."""

    id: str
    name: str = ""
    url: str
    api_key: SecretStr
    verify_ssl: bool = True
    timeout_seconds: int = 30
    sync_interval_seconds: int = 300
    permissions: ConnectorPermissions = Field(default_factory=ConnectorPermissions)
    agents_filter: dict[str, Any] = Field(
        default_factory=dict,
        description="OpenSearch query fragment to filter agents",
    )
    max_vulns_per_agent: int = 1000


class GitRepoConfig(BaseModel):
    """Configuration for a single Git repository."""

    id: str
    name: str = ""
    url: str
    token: SecretStr | None = None
    branch: str = "main"
    permissions: ConnectorPermissions = Field(default_factory=ConnectorPermissions)
    iac_types: list[str] = Field(default_factory=list)
    secret_exclusions: list[SecretExclusionRule] = Field(
        default_factory=lambda: list(DEFAULT_SECRET_EXCLUSIONS)
    )
    path_allowlist: list[str] = Field(
        default_factory=lambda: ["**"],
        description="Only parse files matching these globs",
    )


class LLMProviderConfig(BaseModel):
    """Configuration for a single LLM provider (via LiteLLM)."""

    id: str
    provider: str  # ollama, openai, anthropic, gemini, openai-compatible, …
    model: str
    base_url: str | None = None
    api_key: SecretStr | None = None
    temperature: float = 0.1
    max_tokens: int = 4096
    data_minimization: bool = False
    timeout_seconds: int = 120
    extra_params: dict[str, Any] = Field(default_factory=dict)


class Connector(BaseModel):
    """Generic connector wrapper."""

    type: ConnectorType
    config: WazuhConfig | GitRepoConfig | LLMProviderConfig


class Tenant(BaseModel):
    """Logical isolation unit — an org, project, or environment."""

    id: str
    name: str
    description: str = ""
    wazuh_instances: list[WazuhConfig] = Field(default_factory=list)
    git_repos: list[GitRepoConfig] = Field(default_factory=list)
    enabled: bool = True
    tags: dict[str, str] = Field(default_factory=dict)
