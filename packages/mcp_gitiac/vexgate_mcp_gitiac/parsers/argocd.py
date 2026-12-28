"""ArgoCD parser — extracts sync/health status and drift signals from Application manifests."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

import yaml

from vexgate_core.models.iac import IaCControlType, IaCEvidence, IaCType

logger = logging.getLogger(__name__)

# ArgoCD-specific API group/version/kind combos
_ARGOCD_KINDS = {
    "Application",
    "ApplicationSet",
    "AppProject",
}
_ARGOCD_API_GROUPS = {
    "argoproj.io",
}


def _load_yaml_all(path: Path) -> list[Any]:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return [doc for doc in yaml.safe_load_all(fh) if isinstance(doc, dict)]
    except Exception as exc:  # noqa: BLE001
        logger.debug("YAML parse error in %s: %s", path, exc)
        return []


def _find_line(text: str, snippet: str) -> int:
    snippet = snippet.strip()
    if not snippet:
        return 1
    idx = text.find(snippet)
    if idx == -1:
        idx = text.find(snippet[:40])
    if idx == -1:
        return 1
    return text[:idx].count("\n") + 1


def _yaml_excerpt(obj: Any, max_lines: int = 25) -> str:
    try:
        lines = yaml.dump(obj, default_flow_style=False).splitlines()
        return "\n".join(lines[:max_lines])
    except Exception:  # noqa: BLE001
        return str(obj)[:500]


def _is_argocd_manifest(doc: dict[str, Any]) -> bool:
    api_version = doc.get("apiVersion", "")
    kind = doc.get("kind", "")
    group = api_version.split("/")[0] if "/" in api_version else ""
    return group in _ARGOCD_API_GROUPS and kind in _ARGOCD_KINDS


class ArgoCDParser:
    """Walk a repo and extract ArgoCD Application manifests with sync/drift status."""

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
        _asset_name: str,
    ) -> tuple[list[IaCEvidence], dict[str, Any]]:
        """Walk *repo_path* and return (evidences, argocd_meta).

        argocd_meta contains:
            argocd_sync_status   : str | None   ("Synced", "OutOfSync", "Unknown")
            argocd_health_status : str | None   ("Healthy", "Degraded", …)
            has_drift            : bool
            applications         : list[dict]   summary per found Application
        """
        evidences: list[IaCEvidence] = []
        argocd_meta: dict[str, Any] = {
            "argocd_sync_status": None,
            "argocd_health_status": None,
            "has_drift": False,
            "applications": [],
        }

        # Scan for YAML files that might contain ArgoCD manifests
        for yaml_file in sorted(repo_path.rglob("*.yaml")) + sorted(repo_path.rglob("*.yml")):
            try:
                file_evs, file_meta = self._parse_file(
                    yaml_file, repo_path, commit_sha, _asset_name
                )
                evidences.extend(file_evs)
                argocd_meta["applications"].extend(file_meta.get("applications", []))
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed to parse %s: %s", yaml_file, exc)

        # Aggregate drift/sync across all found applications
        apps = argocd_meta["applications"]
        if apps:
            sync_statuses = [a.get("sync_status") for a in apps if a.get("sync_status")]
            health_statuses = [a.get("health_status") for a in apps if a.get("health_status")]
            has_drift = any(a.get("has_drift", False) for a in apps)

            # Pick the "worst" sync status to surface
            if "OutOfSync" in sync_statuses:
                argocd_meta["argocd_sync_status"] = "OutOfSync"
            elif "Unknown" in sync_statuses:
                argocd_meta["argocd_sync_status"] = "Unknown"
            elif sync_statuses:
                argocd_meta["argocd_sync_status"] = "Synced"

            if "Degraded" in health_statuses:
                argocd_meta["argocd_health_status"] = "Degraded"
            elif "Progressing" in health_statuses:
                argocd_meta["argocd_health_status"] = "Progressing"
            elif "Missing" in health_statuses:
                argocd_meta["argocd_health_status"] = "Missing"
            elif health_statuses:
                argocd_meta["argocd_health_status"] = "Healthy"

            argocd_meta["has_drift"] = has_drift

        return evidences, argocd_meta

    # ------------------------------------------------------------------
    # File-level parsing
    # ------------------------------------------------------------------

    def _parse_file(
        self,
        path: Path,
        repo_path: Path,
        commit_sha: str,
        _asset_name: str,
    ) -> tuple[list[IaCEvidence], dict[str, Any]]:
        docs = _load_yaml_all(path)
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        rel_path = str(path.relative_to(repo_path))

        evidences: list[IaCEvidence] = []
        file_meta: dict[str, Any] = {"applications": []}

        for doc in docs:
            if not _is_argocd_manifest(doc):
                continue
            kind = doc.get("kind", "")
            if kind == "Application":
                ev, app_meta = self._parse_application(doc, raw_text, rel_path, commit_sha)
                if ev:
                    evidences.append(ev)
                file_meta["applications"].append(app_meta)
            elif kind == "ApplicationSet":
                ev, app_meta = self._parse_applicationset(doc, raw_text, rel_path, commit_sha)
                if ev:
                    evidences.append(ev)
                file_meta["applications"].append(app_meta)
            elif kind == "AppProject":
                ev = self._parse_appproject(doc, raw_text, rel_path, commit_sha)
                if ev:
                    evidences.append(ev)

        return evidences, file_meta

    # ------------------------------------------------------------------
    # Application manifest
    # ------------------------------------------------------------------

    def _parse_application(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> tuple[IaCEvidence | None, dict[str, Any]]:
        meta = doc.get("metadata") or {}
        app_name = meta.get("name", "unknown")
        namespace = meta.get("namespace", "argocd")

        spec = doc.get("spec") or {}
        source = spec.get("source") or {}
        destination = spec.get("destination") or {}
        sync_policy = spec.get("syncPolicy") or {}

        # Read status (populated only in live cluster dumps, not in git-only repos)
        status = doc.get("status") or {}
        sync_status_obj = status.get("sync") or {}
        health_status_obj = status.get("health") or {}

        sync_status = sync_status_obj.get("status")  # "Synced" / "OutOfSync" / None
        health_status = health_status_obj.get("status")  # "Healthy" / "Degraded" / …
        repo_url_ref = source.get("repoURL", "")
        target_revision = source.get("targetRevision", "HEAD")
        path_in_repo = source.get("path", "")
        chart = source.get("chart", "")
        dest_ns = destination.get("namespace", "")
        dest_server = destination.get("server", "")

        has_drift = sync_status == "OutOfSync"

        # Auto-sync detection
        auto_sync = bool(sync_policy.get("automated"))
        prune = bool((sync_policy.get("automated") or {}).get("prune", False))
        self_heal = bool((sync_policy.get("automated") or {}).get("selfHeal", False))

        excerpt = _yaml_excerpt(
            {
                "kind": "Application",
                "metadata": {"name": app_name, "namespace": namespace},
                "spec": {
                    "source": source,
                    "destination": {"namespace": dest_ns, "server": dest_server},
                    "syncPolicy": sync_policy,
                },
                "status": {
                    "sync": {"status": sync_status},
                    "health": {"status": health_status},
                },
            }
        )

        line_start = _find_line(raw_text, app_name)
        drift_text = " [DRIFT: OutOfSync]" if has_drift else ""
        summary = (
            f"ArgoCD Application '{app_name}' in namespace '{namespace}'{drift_text}: "
            f"source={repo_url_ref}:{path_in_repo or chart}@{target_revision}, "
            f"dest={dest_server}/{dest_ns}, "
            f"autoSync={auto_sync}, prune={prune}, selfHeal={self_heal}, "
            f"sync={sync_status or 'unknown'}, health={health_status or 'unknown'}"
        )

        ev = IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.NETWORK_POLICY,  # closest fit; ArgoCD manages deployment
            iac_type=IaCType.ARGOCD,
            summary=summary,
        )

        app_meta = {
            "name": app_name,
            "namespace": namespace,
            "sync_status": sync_status,
            "health_status": health_status,
            "has_drift": has_drift,
            "auto_sync": auto_sync,
            "source": {
                "repo_url": repo_url_ref,
                "path": path_in_repo,
                "chart": chart,
                "target_revision": target_revision,
            },
            "destination": {
                "server": dest_server,
                "namespace": dest_ns,
            },
        }

        return ev, app_meta

    # ------------------------------------------------------------------
    # ApplicationSet manifest
    # ------------------------------------------------------------------

    def _parse_applicationset(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> tuple[IaCEvidence | None, dict[str, Any]]:
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unknown")
        namespace = meta.get("namespace", "argocd")
        spec = doc.get("spec") or {}
        generators = spec.get("generators") or []
        template = spec.get("template") or {}
        tmpl_spec = template.get("spec") or {}
        source = tmpl_spec.get("source") or {}

        excerpt = _yaml_excerpt(
            {
                "kind": "ApplicationSet",
                "metadata": {"name": name},
                "spec": {"generators": generators, "template": {"spec": {"source": source}}},
            }
        )
        line_start = _find_line(raw_text, name)
        summary = (
            f"ArgoCD ApplicationSet '{name}': "
            f"{len(generators)} generator(s), "
            f"source={source.get('repoURL', '')}:{source.get('path', '')}"
        )
        ev = IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.NETWORK_POLICY,
            iac_type=IaCType.ARGOCD,
            summary=summary,
        )
        app_meta = {
            "name": name,
            "namespace": namespace,
            "sync_status": None,
            "health_status": None,
            "has_drift": False,
            "kind": "ApplicationSet",
        }
        return ev, app_meta

    # ------------------------------------------------------------------
    # AppProject manifest
    # ------------------------------------------------------------------

    def _parse_appproject(
        self,
        doc: dict[str, Any],
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> IaCEvidence | None:
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unknown")
        spec = doc.get("spec") or {}
        source_repos = spec.get("sourceRepos") or []
        destinations = spec.get("destinations") or []
        cluster_resource_whitelist = spec.get("clusterResourceWhitelist") or []
        namespace_resource_blacklist = spec.get("namespaceResourceBlacklist") or []

        excerpt = _yaml_excerpt(
            {
                "kind": "AppProject",
                "metadata": {"name": name},
                "spec": {
                    "sourceRepos": source_repos,
                    "destinations": destinations,
                    "clusterResourceWhitelist": cluster_resource_whitelist,
                    "namespaceResourceBlacklist": namespace_resource_blacklist,
                },
            }
        )
        line_start = _find_line(raw_text, name)
        dest_ns_list = [d.get("namespace") for d in destinations if isinstance(d, dict)]
        cr_wl = [r.get("kind") for r in cluster_resource_whitelist if isinstance(r, dict)]
        ns_bl = [r.get("kind") for r in namespace_resource_blacklist if isinstance(r, dict)]
        summary = (
            f"ArgoCD AppProject '{name}': "
            f"sourceRepos={source_repos}, "
            f"destinations={dest_ns_list}, "
            f"clusterResourceWhitelist={cr_wl}, "
            f"namespaceResourceBlacklist={ns_bl}"
        )
        return IaCEvidence(
            repo_id=self.repo_id,
            repo_url=self.repo_url,
            file_path=rel_path,
            line_start=line_start,
            line_end=line_start + excerpt.count("\n"),
            commit_sha=commit_sha,
            excerpt=excerpt,
            control_type=IaCControlType.RBAC,
            iac_type=IaCType.ARGOCD,
            summary=summary,
        )
