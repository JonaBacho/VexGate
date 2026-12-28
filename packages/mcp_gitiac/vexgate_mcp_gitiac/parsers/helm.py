"""Helm chart parser — extracts securityContext, NetworkPolicy, and service exposure."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from vexgate_core.models.iac import (
    IaCControlType,
    IaCEvidence,
    IaCType,
    NetworkExposure,
    PortExposure,
)

logger = logging.getLogger(__name__)

# Service types and their network exposure
_SERVICE_EXPOSURE: dict[str, NetworkExposure] = {
    "ClusterIP": NetworkExposure.INTERNAL,
    "NodePort": NetworkExposure.PUBLIC,
    "LoadBalancer": NetworkExposure.PUBLIC,
    "ExternalName": NetworkExposure.PUBLIC,
}


def _load_yaml_all(path: Path) -> list[Any]:
    """Load all YAML documents from *path*, skipping non-dict docs."""
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return [doc for doc in yaml.safe_load_all(fh) if doc]
    except Exception as exc:  # noqa: BLE001
        logger.debug("YAML parse error in %s: %s", path, exc)
        return []


def _find_line(text: str, snippet: str) -> int:
    """Return 1-based line number where *snippet* first appears."""
    snippet = snippet.strip()
    if not snippet:
        return 1
    idx = text.find(snippet)
    if idx == -1:
        idx = text.find(snippet[:40])
    if idx == -1:
        return 1
    return text[:idx].count("\n") + 1


def _yaml_excerpt(obj: Any, max_lines: int = 20) -> str:
    """Render *obj* back to YAML, capped at *max_lines*."""
    try:
        lines = yaml.dump(obj, default_flow_style=False).splitlines()
        return "\n".join(lines[:max_lines])
    except Exception:  # noqa: BLE001
        return str(obj)[:500]


class HelmParser:
    """Parse Helm chart directories for security controls."""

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
        """Walk *repo_path* for Helm chart directories and return IaCEvidence."""
        evidences: list[IaCEvidence] = []
        # Find Chart.yaml files to locate chart roots
        for chart_yaml in sorted(repo_path.rglob("Chart.yaml")):
            chart_dir = chart_yaml.parent
            try:
                evs = self._parse_chart(chart_dir, repo_path, commit_sha, asset_name)
                evidences.extend(evs)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to parse Helm chart at %s: %s", chart_dir, exc)
        return evidences

    # ------------------------------------------------------------------
    # Chart-level parsing
    # ------------------------------------------------------------------

    def _parse_chart(
        self,
        chart_dir: Path,
        repo_path: Path,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        evidences: list[IaCEvidence] = []

        # Parse all YAML template files
        templates_dir = chart_dir / "templates"
        if templates_dir.is_dir():
            for tmpl_file in sorted(templates_dir.rglob("*.yaml")) + sorted(templates_dir.rglob("*.yml")):
                try:
                    evs = self._parse_template_file(
                        tmpl_file, repo_path, commit_sha, asset_name
                    )
                    evidences.extend(evs)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Failed to parse template %s: %s", tmpl_file, exc)

        # Parse values.yaml for high-level security settings
        for values_file in (
            chart_dir / "values.yaml",
            chart_dir / "values.yml",
        ):
            if values_file.exists():
                evs = self._parse_values_file(
                    values_file, repo_path, commit_sha, asset_name
                )
                evidences.extend(evs)
                break

        return evidences

    # ------------------------------------------------------------------
    # Template file parsing
    # ------------------------------------------------------------------

    def _parse_template_file(
        self,
        path: Path,
        repo_path: Path,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        """Skip Helm template directives ({{ }}) and parse remaining YAML."""
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        # Helm templates contain {{ }} which break YAML; strip them for parsing
        sanitized = self._strip_helm_templates(raw_text)
        docs = []
        try:
            docs = [d for d in yaml.safe_load_all(sanitized) if isinstance(d, dict)]
        except Exception:  # noqa: BLE001
            return []

        rel_path = str(path.relative_to(repo_path))
        evidences: list[IaCEvidence] = []
        for doc in docs:
            evs = self._classify_manifest(doc, raw_text, rel_path, commit_sha, asset_name)
            evidences.extend(evs)
        return evidences

    @staticmethod
    def _strip_helm_templates(text: str) -> str:
        """Replace {{ ... }} blocks with an empty-string placeholder."""
        import re
        # Replace {{ ... }} with empty string to allow YAML parsing
        return re.sub(r"\{\{[^}]*\}\}", '""', text)

    def _classify_manifest(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        kind = doc.get("kind", "")
        evidences: list[IaCEvidence] = []

        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"):
            evs = self._extract_workload_security(doc, raw_text, rel_path, commit_sha)
            evidences.extend(evs)
        elif kind == "NetworkPolicy":
            ev = self._extract_network_policy(doc, raw_text, rel_path, commit_sha)
            if ev:
                evidences.append(ev)
        elif kind == "Service":
            ev = self._extract_service_exposure(doc, raw_text, rel_path, commit_sha)
            if ev:
                evidences.append(ev)
        elif kind == "Namespace":
            evs = self._extract_namespace_psa(doc, raw_text, rel_path, commit_sha)
            evidences.extend(evs)
        elif kind == "PodSecurityPolicy":
            ev = self._extract_psp(doc, raw_text, rel_path, commit_sha)
            if ev:
                evidences.append(ev)
        return evidences

    # ------------------------------------------------------------------
    # Workload security (Deployment/Pod spec)
    # ------------------------------------------------------------------

    def _extract_workload_security(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        evidences: list[IaCEvidence] = []
        name = (doc.get("metadata") or {}).get("name", "unknown")
        kind = doc.get("kind", "Workload")

        # Navigate to pod spec
        pod_spec = self._get_pod_spec(doc)
        if not pod_spec:
            return []

        # Pod-level securityContext
        pod_sc = pod_spec.get("securityContext") or {}
        if pod_sc:
            ev = self._make_pod_security_context_evidence(
                pod_sc, name, kind, raw_text, rel_path, commit_sha
            )
            if ev:
                evidences.append(ev)

        # Container-level securityContexts
        containers = pod_spec.get("containers") or []
        init_containers = pod_spec.get("initContainers") or []
        for container in containers + init_containers:
            if not isinstance(container, dict):
                continue
            csc = container.get("securityContext") or {}
            if csc:
                ev = self._make_container_security_context_evidence(
                    csc, container.get("name", "unknown"), name, kind,
                    raw_text, rel_path, commit_sha
                )
                if ev:
                    evidences.append(ev)
        return evidences

    @staticmethod
    def _get_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
        kind = doc.get("kind", "")
        if kind == "Pod":
            return doc.get("spec") or {}
        spec = doc.get("spec") or {}
        # CronJob has an extra level
        if kind == "CronJob":
            job_template = (spec.get("jobTemplate") or {}).get("spec") or {}
            template = job_template.get("template") or {}
        else:
            template = spec.get("template") or {}
        return template.get("spec") or None

    def _make_pod_security_context_evidence(
        self,
        sc: dict[str, Any],
        workload_name: str,
        kind: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        run_as_non_root = sc.get("runAsNonRoot", False)
        run_as_user = sc.get("runAsUser")
        run_as_group = sc.get("runAsGroup")
        fs_group = sc.get("fsGroup")
        seccomp = sc.get("seccompProfile") or {}
        seccomp_type = seccomp.get("type") if seccomp else None
        apparmor = sc.get("appArmorProfile") or {}
        apparmor_type = apparmor.get("type") if apparmor else None
        sysctls = sc.get("sysctls") or []

        controls: list[str] = []
        if run_as_non_root:
            controls.append("runAsNonRoot=true")
        if run_as_user is not None:
            controls.append(f"runAsUser={run_as_user}")
        if seccomp_type:
            controls.append(f"seccompProfile.type={seccomp_type}")
        if apparmor_type:
            controls.append(f"appArmorProfile.type={apparmor_type}")
        if sysctls:
            controls.append(f"sysctls={[s.get('name') for s in sysctls]}")

        excerpt = _yaml_excerpt({"securityContext": sc})
        line_start = _find_line(raw_text, "securityContext")
        summary = (
            f"Helm {kind} '{workload_name}' pod-level securityContext: "
            + (", ".join(controls) if controls else "no restrictive controls")
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.SECURITY_CONTEXT,
            iac_type=IaCType.HELM,
            summary=summary,
        )

    def _make_container_security_context_evidence(
        self,
        csc: dict[str, Any],
        container_name: str,
        workload_name: str,
        kind: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        read_only_root = csc.get("readOnlyRootFilesystem", False)
        allow_priv_esc = csc.get("allowPrivilegeEscalation", True)
        privileged = csc.get("privileged", False)
        caps = csc.get("capabilities") or {}
        drop = caps.get("drop") or []
        add = caps.get("add") or []
        run_as_non_root = csc.get("runAsNonRoot", False)
        run_as_user = csc.get("runAsUser")
        seccomp = csc.get("seccompProfile") or {}
        seccomp_type = seccomp.get("type") if seccomp else None

        controls: list[str] = []
        if read_only_root:
            controls.append("readOnlyRootFilesystem=true")
        if not allow_priv_esc:
            controls.append("allowPrivilegeEscalation=false")
        if not privileged:
            controls.append("privileged=false")
        if drop:
            controls.append(f"capabilities.drop={drop}")
        if run_as_non_root:
            controls.append("runAsNonRoot=true")
        if run_as_user is not None:
            controls.append(f"runAsUser={run_as_user}")
        if seccomp_type:
            controls.append(f"seccompProfile.type={seccomp_type}")

        excerpt = _yaml_excerpt({"name": container_name, "securityContext": csc})
        line_start = _find_line(raw_text, container_name)
        summary = (
            f"Helm {kind} '{workload_name}' container '{container_name}' securityContext: "
            + (", ".join(controls) if controls else "no restrictive controls")
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.SECURITY_CONTEXT,
            iac_type=IaCType.HELM,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # NetworkPolicy
    # ------------------------------------------------------------------

    def _extract_network_policy(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unknown")
        namespace = meta.get("namespace", "default")
        spec = doc.get("spec") or {}
        policy_types = spec.get("policyTypes") or ["Ingress"]
        ingress_rules = spec.get("ingress") or []
        egress_rules = spec.get("egress") or []

        excerpt = _yaml_excerpt(doc)
        line_start = _find_line(raw_text, name)
        summary = (
            f"Helm NetworkPolicy '{name}' in namespace '{namespace}': "
            f"types={policy_types}, "
            f"ingress_rules={len(ingress_rules)}, egress_rules={len(egress_rules)}"
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.NETWORK_POLICY,
            iac_type=IaCType.HELM,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Service exposure
    # ------------------------------------------------------------------

    def _extract_service_exposure(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unknown")
        spec = doc.get("spec") or {}
        svc_type = spec.get("type", "ClusterIP")
        ports = spec.get("ports") or []
        exposure = _SERVICE_EXPOSURE.get(svc_type, NetworkExposure.INTERNAL)

        port_strings = []
        for p in ports:
            if isinstance(p, dict):
                port_str = str(p.get("port", ""))
                target = p.get("targetPort", "")
                node_port = p.get("nodePort", "")
                proto = p.get("protocol", "TCP")
                desc = f"{port_str}/{proto}"
                if node_port:
                    desc += f" (nodePort {node_port})"
                port_strings.append(desc)

        excerpt = _yaml_excerpt({"kind": "Service", "metadata": meta, "spec": spec})
        line_start = _find_line(raw_text, name)
        summary = (
            f"Helm Service '{name}': type={svc_type} → {exposure.value}, "
            f"ports=[{', '.join(port_strings)}]"
        )
        # We only create evidence for non-ClusterIP services (externally visible)
        control_type = (
            IaCControlType.NETWORK_POLICY
            if exposure == NetworkExposure.INTERNAL
            else IaCControlType.SECURITY_GROUP
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=control_type,
            iac_type=IaCType.HELM,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Namespace Pod Security Admission
    # ------------------------------------------------------------------

    def _extract_namespace_psa(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        meta = doc.get("metadata") or {}
        labels = meta.get("labels") or {}
        psa_labels = {
            k: v for k, v in labels.items()
            if k.startswith("pod-security.kubernetes.io/")
        }
        if not psa_labels:
            return []

        ns_name = meta.get("name", "unknown")
        excerpt = _yaml_excerpt({"kind": "Namespace", "metadata": {"name": ns_name, "labels": psa_labels}})
        line_start = _find_line(raw_text, ns_name)
        summary = (
            f"Helm Namespace '{ns_name}' has Pod Security Admission labels: "
            + ", ".join(f"{k}={v}" for k, v in psa_labels.items())
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_start + excerpt.count("\n"),
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.POD_SECURITY_STANDARD,
                iac_type=IaCType.HELM,
                summary=summary,
            )
        ]

    # ------------------------------------------------------------------
    # PodSecurityPolicy (deprecated but still in use)
    # ------------------------------------------------------------------

    def _extract_psp(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unknown")
        spec = doc.get("spec") or {}

        privileged = spec.get("privileged", True)
        host_network = spec.get("hostNetwork", True)
        host_pid = spec.get("hostPID", True)
        read_only_root = spec.get("readOnlyRootFilesystem", False)
        caps = spec.get("requiredDropCapabilities") or []

        controls: list[str] = []
        if not privileged:
            controls.append("privileged=false")
        if not host_network:
            controls.append("hostNetwork=false")
        if not host_pid:
            controls.append("hostPID=false")
        if read_only_root:
            controls.append("readOnlyRootFilesystem=true")
        if caps:
            controls.append(f"requiredDropCapabilities={caps}")

        excerpt = _yaml_excerpt(doc)
        line_start = _find_line(raw_text, name)
        summary = (
            f"Helm PodSecurityPolicy '{name}': "
            + (", ".join(controls) if controls else "no restrictive controls")
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.POD_SECURITY_STANDARD,
            iac_type=IaCType.HELM,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # values.yaml — high-level security flags
    # ------------------------------------------------------------------

    def _parse_values_file(
        self,
        path: Path,
        repo_path: Path,
        commit_sha: str,
        asset_name: str,
    ) -> list[IaCEvidence]:
        content = _load_yaml_all(path)
        if not content:
            return []
        values = content[0] if isinstance(content[0], dict) else {}
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        rel_path = str(path.relative_to(repo_path))
        evidences: list[IaCEvidence] = []

        # Look for top-level securityContext or podSecurityContext keys
        for key in ("securityContext", "podSecurityContext", "containerSecurityContext"):
            sc = values.get(key) or {}
            if not sc:
                continue
            excerpt = _yaml_excerpt({key: sc})
            line_start = _find_line(raw_text, key)
            summary = f"Helm values.yaml '{key}': {sc}"
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_start + excerpt.count("\n"),
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.SECURITY_CONTEXT,
                    iac_type=IaCType.HELM,
                    summary=summary,
                )
            )

        # networkPolicy key
        np = values.get("networkPolicy") or {}
        if np and np.get("enabled", False):
            excerpt = _yaml_excerpt({"networkPolicy": np})
            line_start = _find_line(raw_text, "networkPolicy")
            summary = f"Helm values.yaml: networkPolicy enabled — {np}"
            evidences.append(
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_start + excerpt.count("\n"),
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.NETWORK_POLICY,
                    iac_type=IaCType.HELM,
                    summary=summary,
                )
            )
        return evidences
