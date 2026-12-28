"""VexGate MCP Server — Git/IaC connector.

Exposes 6 tools to the orchestrator agent:
  1. gitiac_clone_or_update_repo   — Clone / pull a configured Git repo
  2. gitiac_get_iac_context        — Full correlated IaC context for an asset
  3. gitiac_list_assets            — List every asset/host referenced in IaC
  4. gitiac_get_network_exposure   — Check whether a specific port is exposed
  5. gitiac_check_drift            — Verify that evidence commit SHAs are still valid
  6. gitiac_get_file_excerpt       — Retrieve an exact code excerpt by file + line range
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

import mcp.server.stdio
import mcp.types as types
from mcp.server import Server

from vexgate_core.config.loader import load_config
from vexgate_core.models.iac import IaCContext, IaCEvidence, IaCType, NetworkExposure
from vexgate_core.models.tenant import GitRepoConfig, Tenant

from .drift import DriftDetector
from .parsers import AnsibleParser, ArgoCDParser, HelmParser, TerraformParser

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Server singleton
# ---------------------------------------------------------------------------

app = Server("vexgate-mcp-gitiac")

# ---------------------------------------------------------------------------
# Repo storage: map (tenant_id, repo_id) -> local clone path
# ---------------------------------------------------------------------------

_CLONE_BASE = Path(
    os.environ.get("VEXGATE_GITIAC_CLONE_DIR", tempfile.gettempdir())
) / "vexgate_gitiac_clones"
_clone_registry: dict[tuple[str, str], Path] = {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_config():
    return load_config()


def _get_repo_config(tenant_id: str, repo_id: str) -> GitRepoConfig | None:
    cfg = _get_config()
    tenant = cfg.get_tenant(tenant_id)
    if tenant is None:
        return None
    return next((r for r in tenant.git_repos if r.id == repo_id), None)


def _clone_path(tenant_id: str, repo_id: str) -> Path:
    p = _CLONE_BASE / tenant_id / repo_id
    p.mkdir(parents=True, exist_ok=True)
    return p


def _is_secret_file(file_path: str, secret_exclusions: list[Any]) -> bool:
    """Return True if *file_path* matches any secret exclusion glob."""
    for rule in secret_exclusions:
        pattern = rule.pattern if hasattr(rule, "pattern") else str(rule)
        if fnmatch.fnmatch(file_path, pattern) or fnmatch.fnmatch(
            Path(file_path).name, pattern
        ):
            return True
    return False


def _is_in_allowlist(file_path: str, path_allowlist: list[str]) -> bool:
    """Return True if *file_path* matches at least one allowlist glob."""
    if not path_allowlist or path_allowlist == ["**"]:
        return True
    for pattern in path_allowlist:
        if fnmatch.fnmatch(file_path, pattern):
            return True
    return False


def _filter_evidences(
    evidences: list[IaCEvidence],
    repo_cfg: GitRepoConfig,
) -> list[IaCEvidence]:
    """Remove evidences referencing secret or non-allowlisted files."""
    filtered: list[IaCEvidence] = []
    for ev in evidences:
        if _is_secret_file(ev.file_path, repo_cfg.secret_exclusions):
            logger.debug("Filtered secret file from evidence: %s", ev.file_path)
            continue
        if not _is_in_allowlist(ev.file_path, repo_cfg.path_allowlist):
            logger.debug("Filtered non-allowlisted file from evidence: %s", ev.file_path)
            continue
        filtered.append(ev)
    return filtered


def _get_repo_head_sha(repo_path: Path) -> str | None:
    """Return HEAD commit SHA of the local clone."""
    try:
        import git

        repo = git.Repo(str(repo_path))
        return repo.head.commit.hexsha
    except Exception:  # noqa: BLE001
        return None


def _run_parsers(
    repo_path: Path,
    repo_cfg: GitRepoConfig,
    commit_sha: str,
    asset_name: str,
) -> tuple[list[IaCEvidence], dict[str, Any]]:
    """Run all configured parsers and return (evidences, argocd_meta)."""
    iac_types = [t.lower() for t in repo_cfg.iac_types] if repo_cfg.iac_types else [
        "terraform", "ansible", "helm", "argocd"
    ]

    evidences: list[IaCEvidence] = []
    argocd_meta: dict[str, Any] = {}

    if "terraform" in iac_types or "opentofu" in iac_types:
        tf_parser = TerraformParser(repo_id=repo_cfg.id, repo_url=repo_cfg.url)
        evidences.extend(tf_parser.parse_repo(repo_path, commit_sha, asset_name))

    if "ansible" in iac_types:
        ans_parser = AnsibleParser(repo_id=repo_cfg.id, repo_url=repo_cfg.url)
        evidences.extend(ans_parser.parse_repo(repo_path, commit_sha, asset_name))

    if "helm" in iac_types:
        helm_parser = HelmParser(repo_id=repo_cfg.id, repo_url=repo_cfg.url)
        evidences.extend(helm_parser.parse_repo(repo_path, commit_sha, asset_name))

    if "argocd" in iac_types:
        argocd_parser = ArgoCDParser(repo_id=repo_cfg.id, repo_url=repo_cfg.url)
        argocd_evs, argocd_meta = argocd_parser.parse_repo(
            repo_path, commit_sha, asset_name
        )
        evidences.extend(argocd_evs)

    return evidences, argocd_meta


def _build_iac_context(
    repo_path: Path,
    repo_cfg: GitRepoConfig,
    tenant_id: str,
    asset_name: str,
    commit_sha: str,
) -> IaCContext:
    all_evidences, argocd_meta = _run_parsers(
        repo_path, repo_cfg, commit_sha, asset_name
    )
    filtered = _filter_evidences(all_evidences, repo_cfg)

    # Derive network exposures from security group / network policy evidences
    from vexgate_core.models.iac import IaCControlType, PortExposure

    exposed_ports: list[PortExposure] = []
    for ev in filtered:
        if ev.control_type in (
            IaCControlType.SECURITY_GROUP,
            IaCControlType.NETWORK_POLICY,
        ):
            # Attempt to parse port number from summary
            ports = _extract_ports_from_summary(ev.summary)
            for port, proto, exposure in ports:
                exposed_ports.append(
                    PortExposure(
                        port=port,
                        protocol=proto,
                        exposure=exposure,
                        evidence=ev,
                    )
                )

    ctx = IaCContext(
        asset_id=asset_name,
        asset_name=asset_name,
        tenant_id=tenant_id,
        controls=filtered,
        exposed_ports=exposed_ports,
        argocd_sync_status=argocd_meta.get("argocd_sync_status"),
        argocd_health_status=argocd_meta.get("argocd_health_status"),
        has_drift=argocd_meta.get("has_drift", False),
        last_commit_sha=commit_sha,
        repo_ids=[repo_cfg.id],
    )
    return ctx


def _extract_ports_from_summary(
    summary: str,
) -> list[tuple[int, str, NetworkExposure]]:
    """Best-effort extraction of (port, protocol, exposure) triples from a summary string."""
    import re

    results: list[tuple[int, str, NetworkExposure]] = []

    # Match patterns like "port 443/tcp", "port 80-8080/tcp", ":443"
    port_pattern = re.compile(
        r"port[s]?\s+(\d+)(?:-\d+)?(?:/(\w+))?", re.IGNORECASE
    )
    exposure_pattern = re.compile(
        r"→\s*(public|internal|localhost|none)", re.IGNORECASE
    )

    exposure = NetworkExposure.NONE
    em = exposure_pattern.search(summary)
    if em:
        exposure = NetworkExposure(em.group(1).lower())

    for pm in port_pattern.finditer(summary):
        port_str = pm.group(1)
        proto = (pm.group(2) or "tcp").lower()
        try:
            port = int(port_str)
            results.append((port, proto, exposure))
        except ValueError:
            pass
    return results


def _serialize_context(ctx: IaCContext) -> dict[str, Any]:
    """Serialize IaCContext to a plain dict (JSON-safe)."""
    return ctx.model_dump(mode="json")


# ---------------------------------------------------------------------------
# Tool: gitiac_clone_or_update_repo
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_clone_or_update_repo(
    repo_id: str,
    tenant_id: str,
) -> str:
    """Clone or pull the configured Git repository for a tenant.

    Returns a JSON object with:
      - success: bool
      - repo_path: str
      - commit_sha: str
      - message: str
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps(
            {
                "success": False,
                "message": f"No repo '{repo_id}' in tenant '{tenant_id}'",
            }
        )

    local_path = _clone_path(tenant_id, repo_id)

    try:
        import git

        token = (
            repo_cfg.token.get_secret_value()
            if repo_cfg.token
            else None
        )
        # Inject token into URL for HTTPS repos
        clone_url = repo_cfg.url
        if token and "https://" in clone_url:
            clone_url = clone_url.replace("https://", f"https://oauth2:{token}@")

        if (local_path / ".git").exists():
            # Pull latest changes
            repo = git.Repo(str(local_path))
            origin = repo.remotes.origin
            origin.set_url(clone_url)
            origin.pull(repo_cfg.branch)
            commit_sha = repo.head.commit.hexsha
            message = f"Pulled branch '{repo_cfg.branch}'"
        else:
            # Fresh clone
            git.Repo.clone_from(
                clone_url,
                str(local_path),
                branch=repo_cfg.branch,
                depth=0,  # full clone to allow diff between commits
            )
            repo = git.Repo(str(local_path))
            commit_sha = repo.head.commit.hexsha
            message = f"Cloned branch '{repo_cfg.branch}'"

        _clone_registry[(tenant_id, repo_id)] = local_path

        return json.dumps(
            {
                "success": True,
                "repo_path": str(local_path),
                "commit_sha": commit_sha,
                "message": message,
            }
        )

    except Exception as exc:  # noqa: BLE001
        logger.exception("Clone/pull failed for %s/%s", tenant_id, repo_id)
        return json.dumps({"success": False, "message": str(exc)})


# ---------------------------------------------------------------------------
# Tool: gitiac_get_iac_context
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_get_iac_context(
    repo_id: str,
    tenant_id: str,
    asset_name: str,
    commit_sha: str = "",
) -> str:
    """Return full correlated IaC context for an asset.

    Runs all configured parsers (Terraform, Ansible, Helm, ArgoCD) on the
    local clone and returns a serialized IaCContext JSON.

    Parameters
    ----------
    repo_id    : ID of the Git repo (matches GitRepoConfig.id)
    tenant_id  : Tenant ID
    asset_name : Wazuh agent name or hostname to match in IaC
    commit_sha : Optional; use HEAD if empty
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps({"error": f"No repo '{repo_id}' in tenant '{tenant_id}'"})

    local_path = _clone_path(tenant_id, repo_id)
    if not (local_path / ".git").exists():
        return json.dumps(
            {
                "error": (
                    f"Repo '{repo_id}' has not been cloned yet. "
                    "Call gitiac_clone_or_update_repo first."
                )
            }
        )

    head_sha = _get_repo_head_sha(local_path)
    effective_sha = commit_sha or head_sha or "HEAD"

    try:
        ctx = _build_iac_context(
            local_path, repo_cfg, tenant_id, asset_name, effective_sha
        )
        return json.dumps(_serialize_context(ctx), default=str)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Error building IaC context for %s/%s", tenant_id, repo_id)
        return json.dumps({"error": str(exc)})


# ---------------------------------------------------------------------------
# Tool: gitiac_list_assets
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_list_assets(
    repo_id: str,
    tenant_id: str,
) -> str:
    """List all host/asset names referenced in the IaC repository.

    Scans Ansible inventory files, Helm values, Terraform variable blocks,
    and ArgoCD destinations to build a list of asset identifiers.

    Returns JSON: {"assets": ["web-server-1", "db-primary", ...]}
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps({"error": f"No repo '{repo_id}' in tenant '{tenant_id}'"})

    local_path = _clone_path(tenant_id, repo_id)
    if not (local_path / ".git").exists():
        return json.dumps({"error": "Repo not cloned yet."})

    assets: set[str] = set()

    # --- Ansible inventory files ---
    for inv_file in sorted(local_path.rglob("inventory*")) + sorted(local_path.rglob("hosts")):
        if inv_file.is_file() and not _is_secret_file(
            str(inv_file.relative_to(local_path)), repo_cfg.secret_exclusions
        ):
            assets.update(_parse_ansible_inventory(inv_file))

    # --- Helm values files (look for 'hostname', 'nodeName', etc.) ---
    for values_file in sorted(local_path.rglob("values.yaml")) + sorted(local_path.rglob("values.yml")):
        if not _is_secret_file(
            str(values_file.relative_to(local_path)), repo_cfg.secret_exclusions
        ):
            assets.update(_extract_assets_from_yaml(values_file))

    # --- Terraform: look for hostname / name tags ---
    for tf_file in sorted(local_path.rglob("*.tf")):
        if not _is_secret_file(
            str(tf_file.relative_to(local_path)), repo_cfg.secret_exclusions
        ):
            assets.update(_extract_assets_from_hcl(tf_file))

    # --- ArgoCD destinations ---
    for yaml_file in sorted(local_path.rglob("*.yaml")) + sorted(local_path.rglob("*.yml")):
        if not _is_secret_file(
            str(yaml_file.relative_to(local_path)), repo_cfg.secret_exclusions
        ):
            assets.update(_extract_argocd_destinations(yaml_file))

    return json.dumps({"assets": sorted(assets)})


def _parse_ansible_inventory(path: Path) -> list[str]:
    """Extract host names from an Ansible inventory file (INI or YAML)."""
    import re

    names: list[str] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        # Try YAML inventory
        if text.strip().startswith("{") or ":" in text[:50]:
            import yaml

            data = yaml.safe_load(text) or {}
            names.extend(_walk_ansible_yaml_inventory(data))
        else:
            # INI inventory: lines that look like hostnames (not [groups])
            for line in text.splitlines():
                line = line.strip()
                if line and not line.startswith("[") and not line.startswith("#"):
                    host = line.split()[0]
                    names.append(host)
    except Exception:  # noqa: BLE001
        pass
    return names


def _walk_ansible_yaml_inventory(data: Any, depth: int = 0) -> list[str]:
    names: list[str] = []
    if depth > 5:
        return names
    if isinstance(data, dict):
        for key, val in data.items():
            if key == "hosts" and isinstance(val, dict):
                names.extend(val.keys())
            else:
                names.extend(_walk_ansible_yaml_inventory(val, depth + 1))
    return names


def _extract_assets_from_yaml(path: Path) -> list[str]:
    """Look for hostname / nodeName / name keys in a YAML file."""
    names: list[str] = []
    try:
        import yaml

        with path.open(encoding="utf-8", errors="replace") as fh:
            data = yaml.safe_load(fh) or {}
        for key in ("hostname", "nodeName", "serverName", "host", "name"):
            val = data.get(key)
            if isinstance(val, str) and val:
                names.append(val)
    except Exception:  # noqa: BLE001
        pass
    return names


def _extract_assets_from_hcl(path: Path) -> list[str]:
    """Extract name/hostname values from Terraform resources."""
    names: list[str] = []
    try:
        import hcl2

        text = path.read_text(encoding="utf-8", errors="replace")
        parsed = hcl2.loads(text)
        for resource_block in parsed.get("resource", []):
            for resource_type, instances in resource_block.items():
                if not isinstance(instances, dict):
                    continue
                for resource_name, body in instances.items():
                    if not isinstance(body, dict):
                        continue
                    tags = body.get("tags", {})
                    if isinstance(tags, dict):
                        hostname = tags.get("Name") or tags.get("hostname")
                        if hostname and isinstance(hostname, str):
                            names.append(hostname)
                    # Also use resource_name as a fallback identifier
                    names.append(resource_name)
    except Exception:  # noqa: BLE001
        pass
    return names


def _extract_argocd_destinations(path: Path) -> list[str]:
    """Extract destination namespace/server names from ArgoCD Application manifests."""
    names: list[str] = []
    try:
        import yaml

        with path.open(encoding="utf-8", errors="replace") as fh:
            for doc in yaml.safe_load_all(fh):
                if not isinstance(doc, dict):
                    continue
                if doc.get("kind") == "Application" and "argoproj.io" in doc.get(
                    "apiVersion", ""
                ):
                    dest = (doc.get("spec") or {}).get("destination") or {}
                    if dest.get("namespace"):
                        names.append(dest["namespace"])
    except Exception:  # noqa: BLE001
        pass
    return names


# ---------------------------------------------------------------------------
# Tool: gitiac_get_network_exposure
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_get_network_exposure(
    repo_id: str,
    tenant_id: str,
    asset_name: str,
    port: int,
    protocol: str = "tcp",
) -> str:
    """Check whether a specific port/protocol is exposed for an asset.

    Returns JSON:
      {
        "port": 443,
        "protocol": "tcp",
        "exposure": "public" | "internal" | "localhost" | "none",
        "exposed_to_cidrs": [...],
        "evidence": { ... } | null
      }
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps({"error": f"No repo '{repo_id}' in tenant '{tenant_id}'"})

    local_path = _clone_path(tenant_id, repo_id)
    if not (local_path / ".git").exists():
        return json.dumps({"error": "Repo not cloned yet."})

    head_sha = _get_repo_head_sha(local_path) or "HEAD"
    try:
        ctx = _build_iac_context(
            local_path, repo_cfg, tenant_id, asset_name, head_sha
        )
        for pe in ctx.exposed_ports:
            if pe.port == port and pe.protocol.lower() == protocol.lower():
                return json.dumps(
                    {
                        "port": port,
                        "protocol": protocol,
                        "exposure": pe.exposure.value,
                        "exposed_to_cidrs": pe.exposed_to_cidrs,
                        "evidence": pe.evidence.model_dump(mode="json")
                        if pe.evidence
                        else None,
                    },
                    default=str,
                )

        # Port not found in evidence → assume none
        return json.dumps(
            {
                "port": port,
                "protocol": protocol,
                "exposure": NetworkExposure.NONE.value,
                "exposed_to_cidrs": [],
                "evidence": None,
            }
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Error checking network exposure")
        return json.dumps({"error": str(exc)})


# ---------------------------------------------------------------------------
# Tool: gitiac_check_drift
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_check_drift(
    repo_id: str,
    tenant_id: str,
    evidence_commit_shas: list[str],
) -> str:
    """Check if one or more evidence commit SHAs are still current.

    For each SHA in *evidence_commit_shas*, compares against the current
    HEAD of the local clone. Returns a list of changed files and invalidated
    evidence IDs.

    Returns JSON:
      {
        "current_commit_sha": "abc123",
        "has_drift": bool,
        "invalidated_shas": ["old_sha1", ...],
        "changed_files": ["path/to/file.tf", ...],
        "details": [...]
      }
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps({"error": f"No repo '{repo_id}' in tenant '{tenant_id}'"})

    local_path = _clone_path(tenant_id, repo_id)
    if not (local_path / ".git").exists():
        return json.dumps({"error": "Repo not cloned yet."})

    current_sha = _get_repo_head_sha(local_path)
    if not current_sha:
        return json.dumps({"error": "Could not determine HEAD SHA."})

    detector = DriftDetector()
    # Build synthetic evidences from the provided SHAs to run diff checks
    # We need file paths — here we pass empty-path sentinels and check at SHA level
    # For a production use, callers should pass full IaCEvidence JSON instead,
    # but we support lightweight SHA-only checks too.
    from vexgate_core.models.iac import IaCControlType, IaCType, IaCEvidence

    synthetic_evidences = [
        IaCEvidence(
            repo_id=repo_id,
            repo_url=repo_cfg.url,
            file_path=".",  # sentinel — we just want changed files
            line_start=1,
            line_end=1,
            commit_sha=sha,
            excerpt="",
            control_type=IaCControlType.SECURITY_GROUP,
            iac_type=IaCType.TERRAFORM,
            summary="drift check sentinel",
        )
        for sha in evidence_commit_shas
        if sha != current_sha
    ]

    result = detector.detect_drift(
        repo_path=local_path,
        current_commit_sha=current_sha,
        evidences=synthetic_evidences,
    )

    return json.dumps(
        {
            "current_commit_sha": current_sha,
            "has_drift": bool(result.changed_files),
            "changed_files": result.changed_files,
            "details": result.details,
        },
        default=str,
    )


# ---------------------------------------------------------------------------
# Tool: gitiac_get_file_excerpt
# ---------------------------------------------------------------------------


@app.tool()
async def gitiac_get_file_excerpt(
    repo_id: str,
    tenant_id: str,
    file_path: str,
    line_start: int,
    line_end: int,
) -> str:
    """Return the exact lines [line_start, line_end] from a file in the repo.

    file_path must be relative to the repo root.
    Secret-excluded files are rejected with an error.

    Returns JSON:
      {
        "file_path": "modules/network/main.tf",
        "line_start": 42,
        "line_end": 55,
        "excerpt": "...",
        "commit_sha": "abc123"
      }
    """
    repo_cfg = _get_repo_config(tenant_id, repo_id)
    if repo_cfg is None:
        return json.dumps({"error": f"No repo '{repo_id}' in tenant '{tenant_id}'"})

    # Security guard: reject secret files
    if _is_secret_file(file_path, repo_cfg.secret_exclusions):
        return json.dumps(
            {"error": f"Access to '{file_path}' is blocked by secret exclusion rules."}
        )

    if not _is_in_allowlist(file_path, repo_cfg.path_allowlist):
        return json.dumps(
            {"error": f"'{file_path}' is not in the configured path_allowlist."}
        )

    local_path = _clone_path(tenant_id, repo_id)
    if not (local_path / ".git").exists():
        return json.dumps({"error": "Repo not cloned yet."})

    # Prevent path traversal
    target = (local_path / file_path).resolve()
    if not str(target).startswith(str(local_path.resolve())):
        return json.dumps({"error": "Path traversal detected."})

    if not target.exists() or not target.is_file():
        return json.dumps({"error": f"File not found: {file_path}"})

    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        # Convert to 0-based indexing, clamp to file length
        start_idx = max(0, line_start - 1)
        end_idx = min(len(lines), line_end)
        excerpt_lines = lines[start_idx:end_idx]
        excerpt = "\n".join(excerpt_lines)
        commit_sha = _get_repo_head_sha(local_path) or ""

        return json.dumps(
            {
                "file_path": file_path,
                "line_start": line_start,
                "line_end": line_end,
                "excerpt": excerpt,
                "commit_sha": commit_sha,
            }
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Error reading file excerpt %s", file_path)
        return json.dumps({"error": str(exc)})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def _main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )


def main() -> None:
    import asyncio

    asyncio.run(_main())


if __name__ == "__main__":
    main()
