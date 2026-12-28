"""IaC context models — topology, exposures, and compensatory controls."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class IaCType(StrEnum):
    TERRAFORM = "terraform"
    OPENTOFU = "opentofu"
    ANSIBLE = "ansible"
    HELM = "helm"
    ARGOCD = "argocd"
    KUBERNETES = "kubernetes"


class IaCControlType(StrEnum):
    NETWORK_POLICY = "NetworkPolicy"
    SECURITY_CONTEXT = "securityContext"
    POD_SECURITY_STANDARD = "PodSecurityStandard"
    APP_ARMOR = "AppArmor"
    SECCOMP = "seccomp"
    FIREWALL_RULE = "FirewallRule"
    SECURITY_GROUP = "SecurityGroup"  # AWS SG / Azure NSG / GCP FW
    ANSIBLE_BLACKLIST = "AnsibleBlacklist"
    KERNEL_MODULE_DENY = "KernelModuleDenylist"
    RBAC = "RBAC"
    NETWORK_ACL = "NetworkACL"
    VAULT_POLICY = "VaultPolicy"
    OPA_POLICY = "OPAPolicy"
    KYVERNO_POLICY = "KyvernoPolicy"


class NetworkExposure(StrEnum):
    """How exposed a port/service is."""

    PUBLIC = "public"       # reachable from Internet
    INTERNAL = "internal"   # reachable within cluster/VPC
    LOCALHOST = "localhost"  # only on the host itself
    NONE = "none"           # blocked / not exposed


class IaCEvidence(BaseModel):
    """Exact code evidence extracted from IaC that proves a control."""

    repo_id: str
    repo_url: str
    file_path: str
    line_start: int
    line_end: int
    commit_sha: str
    excerpt: str
    control_type: IaCControlType
    iac_type: IaCType
    summary: str = Field(description="Human-readable explanation of what this control does")


class PortExposure(BaseModel):
    port: int
    protocol: str = "tcp"
    exposure: NetworkExposure = NetworkExposure.NONE
    exposed_to_cidrs: list[str] = Field(default_factory=list)
    evidence: IaCEvidence | None = None


class IaCContext(BaseModel):
    """Correlated IaC context for a Wazuh agent/asset."""

    asset_id: str
    asset_name: str
    tenant_id: str

    # Resolved IaC modules referencing this asset
    iac_modules: list[dict[str, Any]] = Field(default_factory=list)

    # Network exposure
    exposed_ports: list[PortExposure] = Field(default_factory=list)
    network_namespace: str | None = None

    # Compensatory controls found in IaC
    controls: list[IaCEvidence] = Field(default_factory=list)

    # Drift status
    argocd_sync_status: str | None = None  # Synced, OutOfSync, Unknown
    argocd_health_status: str | None = None
    has_drift: bool = False
    drift_details: list[str] = Field(default_factory=list)

    # Git metadata
    last_commit_sha: str | None = None
    last_commit_at: str | None = None
    repo_ids: list[str] = Field(default_factory=list)

    def is_port_exposed(self, port: int, protocol: str = "tcp") -> bool:
        for pe in self.exposed_ports:
            if pe.port == port and pe.protocol == protocol:
                return pe.exposure in (NetworkExposure.PUBLIC, NetworkExposure.INTERNAL)
        return False

    def has_control(self, control_type: IaCControlType) -> bool:
        return any(e.control_type == control_type for e in self.controls)

    def get_controls(self, control_type: IaCControlType) -> list[IaCEvidence]:
        return [e for e in self.controls if e.control_type == control_type]
