"""Terraform/OpenTofu HCL parser — extracts network controls and security contexts."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import hcl2

from vexgate_core.models.iac import (
    IaCControlType,
    IaCEvidence,
    IaCType,
    NetworkExposure,
    PortExposure,
)

logger = logging.getLogger(__name__)

# Mapping of CIDR values that mean "open to the world"
_WORLD_CIDRS = {"0.0.0.0/0", "::/0"}

# Resource types that carry security-relevant information
_SECURITY_RESOURCE_TYPES: set[str] = {
    "aws_security_group",
    "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule",
    "google_compute_firewall",
    "azurerm_network_security_group",
    "azurerm_network_security_rule",
    "kubernetes_network_policy",
    "kubernetes_deployment",
    "kubernetes_pod",
    "kubernetes_pod_security_policy",
    "kubernetes_namespace",
}


def _find_line_range(raw_text: str, block_text: str) -> tuple[int, int]:
    """Estimate the line range of *block_text* inside *raw_text*.

    hcl2 does not preserve line numbers, so we locate the first occurrence
    of a distinctive substring from the block and count newlines.
    Returns (line_start, line_end) as 1-based integers.
    If not found, returns (1, 1).
    """
    # Use up to the first 120 characters of the block text as search needle
    needle = block_text[:120].strip()
    if not needle:
        return (1, 1)
    idx = raw_text.find(needle)
    if idx == -1:
        # Try a shorter prefix
        idx = raw_text.find(needle[:60].strip())
    if idx == -1:
        return (1, 1)
    line_start = raw_text[:idx].count("\n") + 1
    block_lines = block_text.count("\n")
    return (line_start, line_start + block_lines)


def _cidrs_from_ingress(ingress: dict[str, Any]) -> list[str]:
    """Extract all CIDR blocks from an ingress rule dict."""
    cidrs: list[str] = []
    for key in ("cidr_blocks", "cidr_block", "ipv6_cidr_blocks", "source_ranges"):
        val = ingress.get(key)
        if isinstance(val, list):
            cidrs.extend(str(c) for c in val)
        elif isinstance(val, str):
            cidrs.append(val)
    return cidrs


def _exposure_from_cidrs(cidrs: list[str]) -> NetworkExposure:
    if any(c in _WORLD_CIDRS for c in cidrs):
        return NetworkExposure.PUBLIC
    if cidrs:
        return NetworkExposure.INTERNAL
    return NetworkExposure.NONE


def _port_range_text(from_port: Any, to_port: Any) -> str:
    if from_port == to_port:
        return str(from_port)
    return f"{from_port}-{to_port}"


class TerraformParser:
    """Parse Terraform/OpenTofu .tf files for network and security controls."""

    def __init__(self, repo_id: str = "", repo_url: str = "") -> None:
        self.repo_id = repo_id
        self.repo_url = repo_url

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def parse_repo(
        self,
        repo_path: Path,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        """Walk *repo_path* for .tf files and return security-relevant IaCEvidence."""
        evidences: list[IaCEvidence] = []
        for tf_file in sorted(repo_path.rglob("*.tf")):
            try:
                file_evidences = self._parse_file(tf_file, repo_path, commit_sha, asset_name)
                evidences.extend(file_evidences)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to parse %s: %s", tf_file, exc)
        return evidences

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_file(
        self,
        tf_file: Path,
        repo_path: Path,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        raw_text = tf_file.read_text(encoding="utf-8", errors="replace")
        try:
            parsed: dict[str, Any] = hcl2.loads(raw_text)
        except Exception as exc:  # noqa: BLE001
            logger.debug("hcl2 parse error in %s: %s", tf_file, exc)
            return []

        rel_path = str(tf_file.relative_to(repo_path))
        evidences: list[IaCEvidence] = []

        for resource_block in parsed.get("resource", []):
            for resource_type, instances in resource_block.items():
                if resource_type not in _SECURITY_RESOURCE_TYPES:
                    continue
                if not isinstance(instances, dict):
                    continue
                for resource_name, resource_body in instances.items():
                    body = resource_body if isinstance(resource_body, dict) else {}
                    handler = self._get_handler(resource_type)
                    if handler:
                        new_evs = handler(
                            body,
                            resource_type,
                            resource_name,
                            raw_text,
                            rel_path,
                            commit_sha,
                        )
                        evidences.extend(new_evs)

        return evidences

    def _get_handler(self, resource_type: str):  # type: ignore[return]
        mapping = {
            "aws_security_group": self._handle_aws_security_group,
            "aws_vpc_security_group_ingress_rule": self._handle_aws_sg_ingress_rule,
            "aws_vpc_security_group_egress_rule": self._handle_aws_sg_ingress_rule,
            "google_compute_firewall": self._handle_gcp_firewall,
            "azurerm_network_security_group": self._handle_azure_nsg,
            "azurerm_network_security_rule": self._handle_azure_nsg_rule,
            "kubernetes_network_policy": self._handle_k8s_network_policy,
            "kubernetes_deployment": self._handle_k8s_workload,
            "kubernetes_pod": self._handle_k8s_workload,
            "kubernetes_pod_security_policy": self._handle_k8s_psp,
            "kubernetes_namespace": self._handle_k8s_namespace,
        }
        return mapping.get(resource_type)

    # ------------------------------------------------------------------
    # AWS handlers
    # ------------------------------------------------------------------

    def _handle_aws_security_group(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        evidences: list[IaCEvidence] = []
        ingress_rules: list[dict[str, Any]] = body.get("ingress", [])
        if isinstance(ingress_rules, dict):
            ingress_rules = [ingress_rules]

        for rule in ingress_rules:
            if not isinstance(rule, dict):
                continue
            from_port = rule.get("from_port", 0)
            to_port = rule.get("to_port", 0)
            protocol = str(rule.get("protocol", "tcp"))
            cidrs = _cidrs_from_ingress(rule)
            exposure = _exposure_from_cidrs(cidrs)

            excerpt = (
                f'resource "aws_security_group" "{resource_name}" {{\n'
                f"  ingress {{\n"
                f"    from_port   = {from_port}\n"
                f"    to_port     = {to_port}\n"
                f"    protocol    = \"{protocol}\"\n"
                f"    cidr_blocks = {cidrs}\n"
                f"  }}\n}}"
            )
            line_start, line_end = _find_line_range(raw_text, excerpt)
            port_text = _port_range_text(from_port, to_port)
            summary = (
                f"AWS SG '{resource_name}': port {port_text}/{protocol} "
                f"open to {cidrs} → {exposure.value}"
            )
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.SECURITY_GROUP,
                    iac_type=IaCType.TERRAFORM,
                    summary=summary,
                )
            )
        return evidences

    def _handle_aws_sg_ingress_rule(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        from_port = body.get("from_port", 0)
        to_port = body.get("to_port", 0)
        protocol = str(body.get("ip_protocol", body.get("protocol", "tcp")))
        cidrs = _cidrs_from_ingress(body)
        exposure = _exposure_from_cidrs(cidrs)

        excerpt = (
            f'resource "{resource_type}" "{resource_name}" {{\n'
            f"  from_port   = {from_port}\n"
            f"  to_port     = {to_port}\n"
            f"  ip_protocol = \"{protocol}\"\n"
            f"  cidr_ipv4   = {cidrs}\n}}"
        )
        line_start, line_end = _find_line_range(raw_text, excerpt)
        port_text = _port_range_text(from_port, to_port)
        summary = (
            f"AWS SG rule '{resource_name}': port {port_text}/{protocol} "
            f"→ {exposure.value} (CIDRs: {cidrs})"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.SECURITY_GROUP,
                iac_type=IaCType.TERRAFORM,
                summary=summary,
            )
        ]

    # ------------------------------------------------------------------
    # GCP handler
    # ------------------------------------------------------------------

    def _handle_gcp_firewall(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        evidences: list[IaCEvidence] = []
        direction = str(body.get("direction", "INGRESS")).upper()
        source_ranges: list[str] = body.get("source_ranges", [])
        if isinstance(source_ranges, str):
            source_ranges = [source_ranges]
        exposure = _exposure_from_cidrs(source_ranges)

        allow_blocks: list[dict[str, Any]] = body.get("allow", [])
        if isinstance(allow_blocks, dict):
            allow_blocks = [allow_blocks]

        for allow in allow_blocks:
            if not isinstance(allow, dict):
                continue
            protocol = str(allow.get("protocol", "all"))
            ports: list[str] = allow.get("ports", [])
            if isinstance(ports, str):
                ports = [ports]
            ports_text = ", ".join(ports) if ports else "all"

            excerpt = (
                f'resource "google_compute_firewall" "{resource_name}" {{\n'
                f"  direction     = \"{direction}\"\n"
                f"  source_ranges = {source_ranges}\n"
                f"  allow {{\n"
                f"    protocol = \"{protocol}\"\n"
                f"    ports    = {ports}\n"
                f"  }}\n}}"
            )
            line_start, line_end = _find_line_range(raw_text, excerpt)
            summary = (
                f"GCP Firewall '{resource_name}': {direction} {protocol}:{ports_text} "
                f"from {source_ranges} → {exposure.value}"
            )
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.SECURITY_GROUP,
                    iac_type=IaCType.TERRAFORM,
                    summary=summary,
                )
            )
        return evidences

    # ------------------------------------------------------------------
    # Azure handlers
    # ------------------------------------------------------------------

    def _handle_azure_nsg(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        evidences: list[IaCEvidence] = []
        security_rules: list[dict[str, Any]] = body.get("security_rule", [])
        if isinstance(security_rules, dict):
            security_rules = [security_rules]

        for rule in security_rules:
            if not isinstance(rule, dict):
                continue
            evs = self._parse_azure_nsg_rule(
                rule, resource_name, raw_text, rel_path, commit_sha
            )
            evidences.extend(evs)
        return evidences

    def _handle_azure_nsg_rule(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        return self._parse_azure_nsg_rule(
            body, resource_name, raw_text, rel_path, commit_sha
        )

    def _parse_azure_nsg_rule(
        self,
        rule: dict[str, Any],
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        access = str(rule.get("access", "Allow"))
        direction = str(rule.get("direction", "Inbound"))
        protocol = str(rule.get("protocol", "*"))
        dest_port = str(rule.get("destination_port_range", "*"))
        src_prefix = str(rule.get("source_address_prefix", "*"))
        priority = rule.get("priority", 0)

        cidrs = [src_prefix] if src_prefix else []
        exposure = _exposure_from_cidrs(
            cidrs if src_prefix not in ("*", "Internet", "Any") else ["0.0.0.0/0"]
        )
        if src_prefix in ("*", "Internet", "Any"):
            exposure = NetworkExposure.PUBLIC

        excerpt = (
            f"security_rule {{\n"
            f"  access                     = \"{access}\"\n"
            f"  direction                  = \"{direction}\"\n"
            f"  protocol                   = \"{protocol}\"\n"
            f"  destination_port_range     = \"{dest_port}\"\n"
            f"  source_address_prefix      = \"{src_prefix}\"\n"
            f"  priority                   = {priority}\n}}"
        )
        line_start, line_end = _find_line_range(raw_text, excerpt)
        summary = (
            f"Azure NSG '{resource_name}': {access} {direction} {protocol}:{dest_port} "
            f"from {src_prefix} (priority {priority}) → {exposure.value}"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.SECURITY_GROUP,
                iac_type=IaCType.TERRAFORM,
                summary=summary,
            )
        ]

    # ------------------------------------------------------------------
    # Kubernetes handlers
    # ------------------------------------------------------------------

    def _handle_k8s_network_policy(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        metadata = body.get("metadata", [{}])
        if isinstance(metadata, list):
            metadata = metadata[0] if metadata else {}
        name = metadata.get("name", resource_name)
        namespace = metadata.get("namespace", "default")

        spec = body.get("spec", [{}])
        if isinstance(spec, list):
            spec = spec[0] if spec else {}

        ingress_rules = spec.get("ingress", [])
        egress_rules = spec.get("egress", [])
        policy_types = spec.get("policy_types", ["Ingress"])

        excerpt = (
            f'resource "kubernetes_network_policy" "{resource_name}" {{\n'
            f"  metadata {{ name = \"{name}\" namespace = \"{namespace}\" }}\n"
            f"  spec {{\n"
            f"    policy_types = {policy_types}\n"
            f"    ingress rules count = {len(ingress_rules) if isinstance(ingress_rules, list) else 1}\n"
            f"    egress rules count  = {len(egress_rules) if isinstance(egress_rules, list) else 1}\n"
            f"  }}\n}}"
        )
        line_start, line_end = _find_line_range(raw_text, excerpt)
        summary = (
            f"K8s NetworkPolicy '{name}' in namespace '{namespace}': "
            f"policy_types={policy_types}, restricts ingress/egress traffic"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.NETWORK_POLICY,
                iac_type=IaCType.TERRAFORM,
                summary=summary,
            )
        ]

    def _handle_k8s_workload(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        """Extract securityContext from kubernetes_deployment / kubernetes_pod."""
        evidences: list[IaCEvidence] = []

        # Navigate to the pod spec — shape varies between resource types
        spec = body.get("spec", [{}])
        if isinstance(spec, list):
            spec = spec[0] if spec else {}

        template = spec.get("template", [{}])
        if isinstance(template, list):
            template = template[0] if template else {}

        pod_spec = template.get("spec", [{}])
        if isinstance(pod_spec, list):
            pod_spec = pod_spec[0] if pod_spec else {}

        # For kubernetes_pod, spec is directly the pod spec
        if resource_type == "kubernetes_pod":
            pod_spec = spec

        # Pod-level securityContext
        pod_sc = pod_spec.get("security_context", [{}])
        if isinstance(pod_sc, list):
            pod_sc = pod_sc[0] if pod_sc else {}

        if pod_sc:
            run_as_non_root = pod_sc.get("run_as_non_root", False)
            run_as_user = pod_sc.get("run_as_user")
            seccomp = pod_sc.get("seccomp_profile", [{}])
            if isinstance(seccomp, list):
                seccomp = seccomp[0] if seccomp else {}
            seccomp_type = seccomp.get("type") if seccomp else None

            excerpt = (
                f'resource "{resource_type}" "{resource_name}" {{\n'
                f"  spec.template.spec.security_context {{\n"
                f"    run_as_non_root = {str(run_as_non_root).lower()}\n"
                + (f"    run_as_user     = {run_as_user}\n" if run_as_user is not None else "")
                + (f"    seccomp_profile {{ type = \"{seccomp_type}\" }}\n" if seccomp_type else "")
                + "  }}\n}}"
            )
            line_start, line_end = _find_line_range(raw_text, excerpt)
            controls = []
            if run_as_non_root:
                controls.append("runAsNonRoot=true")
            if run_as_user is not None:
                controls.append(f"runAsUser={run_as_user}")
            if seccomp_type:
                controls.append(f"seccompProfile={seccomp_type}")
            summary = (
                f"K8s pod-level securityContext for '{resource_name}': "
                + ", ".join(controls or ["no restrictive controls set"])
            )
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.SECURITY_CONTEXT,
                    iac_type=IaCType.TERRAFORM,
                    summary=summary,
                )
            )

        # Container-level securityContexts
        containers: list[dict[str, Any]] = pod_spec.get("container", [])
        if isinstance(containers, dict):
            containers = [containers]

        for container in containers:
            if not isinstance(container, dict):
                continue
            csc = container.get("security_context", [{}])
            if isinstance(csc, list):
                csc = csc[0] if csc else {}
            if not csc:
                continue

            cname = container.get("name", "unknown")
            read_only_root = csc.get("read_only_root_filesystem", False)
            allow_priv_esc = csc.get("allow_privilege_escalation", True)
            privileged = csc.get("privileged", False)
            caps = csc.get("capabilities", [{}])
            if isinstance(caps, list):
                caps = caps[0] if caps else {}
            drop = caps.get("drop", []) if caps else []
            add = caps.get("add", []) if caps else []

            excerpt = (
                f"container \"{cname}\" {{\n"
                f"  security_context {{\n"
                f"    read_only_root_filesystem  = {str(read_only_root).lower()}\n"
                f"    allow_privilege_escalation = {str(allow_priv_esc).lower()}\n"
                f"    privileged                 = {str(privileged).lower()}\n"
                f"    capabilities {{ drop = {drop} add = {add} }}\n"
                f"  }}\n}}"
            )
            line_start, line_end = _find_line_range(raw_text, excerpt)
            controls = []
            if read_only_root:
                controls.append("readOnlyRootFilesystem")
            if not allow_priv_esc:
                controls.append("allowPrivilegeEscalation=false")
            if not privileged:
                controls.append("privileged=false")
            if drop:
                controls.append(f"capabilities.drop={drop}")
            summary = (
                f"K8s container '{cname}' securityContext in '{resource_name}': "
                + ", ".join(controls or ["no restrictive controls set"])
            )
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.SECURITY_CONTEXT,
                    iac_type=IaCType.TERRAFORM,
                    summary=summary,
                )
            )

        return evidences

    def _handle_k8s_psp(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        spec = body.get("spec", [{}])
        if isinstance(spec, list):
            spec = spec[0] if spec else {}

        privileged = spec.get("privileged", True)
        host_network = spec.get("host_network", True)
        host_pid = spec.get("host_pid", True)
        run_as_non_root = spec.get("run_as_user", {})

        excerpt = (
            f'resource "kubernetes_pod_security_policy" "{resource_name}" {{\n'
            f"  spec {{\n"
            f"    privileged   = {str(privileged).lower()}\n"
            f"    host_network = {str(host_network).lower()}\n"
            f"    host_pid     = {str(host_pid).lower()}\n"
            f"  }}\n}}"
        )
        line_start, line_end = _find_line_range(raw_text, excerpt)
        controls = []
        if not privileged:
            controls.append("privileged=false")
        if not host_network:
            controls.append("hostNetwork=false")
        if not host_pid:
            controls.append("hostPID=false")
        summary = (
            f"K8s PodSecurityPolicy '{resource_name}': "
            + ", ".join(controls or ["no restrictive controls set"])
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.POD_SECURITY_STANDARD,
                iac_type=IaCType.TERRAFORM,
                summary=summary,
            )
        ]

    def _handle_k8s_namespace(
        self,
        body: dict[str, Any],
        resource_type: str,
        resource_name: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        """Extract Pod Security Admission labels from namespace metadata."""
        metadata = body.get("metadata", [{}])
        if isinstance(metadata, list):
            metadata = metadata[0] if metadata else {}
        labels: dict[str, Any] = metadata.get("labels", {})

        psa_labels = {
            k: v
            for k, v in labels.items()
            if k.startswith("pod-security.kubernetes.io/")
        }
        if not psa_labels:
            return []

        ns_name = metadata.get("name", resource_name)
        excerpt = (
            f'resource "kubernetes_namespace" "{resource_name}" {{\n'
            f"  metadata {{\n"
            f"    name   = \"{ns_name}\"\n"
            f"    labels = {psa_labels}\n"
            f"  }}\n}}"
        )
        line_start, line_end = _find_line_range(raw_text, excerpt)
        summary = (
            f"K8s namespace '{ns_name}' has Pod Security Admission labels: "
            + ", ".join(f"{k}={v}" for k, v in psa_labels.items())
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.POD_SECURITY_STANDARD,
                iac_type=IaCType.TERRAFORM,
                summary=summary,
            )
        ]
