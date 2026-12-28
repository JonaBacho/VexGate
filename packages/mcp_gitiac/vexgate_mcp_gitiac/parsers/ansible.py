"""Ansible parser — extracts kernel module denylists, firewall rules, and package removals."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

import yaml

from vexgate_core.models.iac import IaCControlType, IaCEvidence, IaCType

logger = logging.getLogger(__name__)

# Ansible module names that imply kernel module blacklisting
_MODPROBE_MODULES = {
    "community.general.modprobe",
    "ansible.builtin.modprobe",
    "modprobe",
}

# Modules that manage firewall rules
_FIREWALL_MODULES = {
    "community.general.ufw",
    "ansible.builtin.ufw",
    "ufw",
    "ansible.posix.firewalld",
    "firewalld",
    "ansible.builtin.iptables",
    "iptables",
    "ansible.builtin.command",
    "command",
    "ansible.builtin.shell",
    "shell",
}

# Modules managing packages
_PACKAGE_MODULES = {
    "ansible.builtin.package",
    "package",
    "ansible.builtin.apt",
    "apt",
    "ansible.builtin.yum",
    "yum",
    "ansible.builtin.dnf",
    "dnf",
    "community.general.zypper",
    "zypper",
}

# Modules managing sysctl
_SYSCTL_MODULES = {
    "ansible.posix.sysctl",
    "ansible.builtin.sysctl",
    "sysctl",
}

# Firewall command keywords in raw command strings
_FIREWALL_CMD_KEYWORDS = ("iptables", "ip6tables", "ufw", "firewall-cmd", "nftables")


def _load_yaml_file(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return yaml.safe_load(fh)
    except Exception as exc:  # noqa: BLE001
        logger.debug("YAML parse error in %s: %s", path, exc)
        return None


def _task_module(task: dict[str, Any]) -> str | None:
    """Return the Ansible module name used in a task dict."""
    for key in task:
        if key not in (
            "name",
            "when",
            "loop",
            "vars",
            "notify",
            "tags",
            "register",
            "ignore_errors",
            "become",
            "become_user",
            "no_log",
            "failed_when",
            "changed_when",
            "delegate_to",
            "environment",
            "with_items",
            "with_list",
            "block",
            "rescue",
            "always",
        ):
            return key
    return None


def _task_args(task: dict[str, Any], module: str) -> dict[str, Any] | str:
    """Return the args for a given module in a task."""
    val = task.get(module, {})
    return val if val is not None else {}


def _find_line(text: str, snippet: str) -> int:
    """Return the 1-based line number where *snippet* first appears in *text*."""
    idx = text.find(snippet)
    if idx == -1:
        return 1
    return text[:idx].count("\n") + 1


class AnsibleParser:
    """Walk a repo and extract security-relevant Ansible tasks."""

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
    ) -> list[IaCEvidence]:
        """Walk *repo_path* and return all security-relevant Ansible IaCEvidence."""
        evidences: list[IaCEvidence] = []
        # Collect playbooks and role task files
        patterns = [
            "*.yml",
            "*.yaml",
            "roles/*/tasks/*.yml",
            "roles/*/tasks/*.yaml",
            "playbooks/*.yml",
            "playbooks/*.yaml",
        ]
        seen: set[Path] = set()
        for pattern in patterns:
            for path in sorted(repo_path.rglob(pattern)):
                if path in seen:
                    continue
                seen.add(path)
                try:
                    file_evs = self._parse_file(path, repo_path, commit_sha, _asset_name)
                    evidences.extend(file_evs)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Failed to parse Ansible file %s: %s", path, exc)
        return evidences

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_file(
        self,
        path: Path,
        repo_path: Path,
        commit_sha: str,
        _asset_name: str,
    ) -> list[IaCEvidence]:
        content = _load_yaml_file(path)
        if not content:
            return []

        raw_text = path.read_text(encoding="utf-8", errors="replace")
        rel_path = str(path.relative_to(repo_path))
        evidences: list[IaCEvidence] = []

        tasks = self._extract_tasks(content)
        for task in tasks:
            if not isinstance(task, dict):
                continue
            module = _task_module(task)
            if module is None:
                continue
            evs = self._classify_task(task, module, raw_text, rel_path, commit_sha)
            evidences.extend(evs)

        return evidences

    def _extract_tasks(self, content: Any) -> list[dict[str, Any]]:
        """Extract flat task list from playbook or tasks file."""
        tasks: list[dict[str, Any]] = []

        # tasks file: direct list of tasks
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict):
                    # Playbook: has 'tasks', 'pre_tasks', 'post_tasks', 'handlers'
                    for key in ("tasks", "pre_tasks", "post_tasks", "handlers"):
                        sub = item.get(key, [])
                        if isinstance(sub, list):
                            tasks.extend(sub)
                    # Might be a bare task (roles/*/tasks/main.yml)
                    if _task_module(item) is not None:
                        tasks.append(item)
                    # block/rescue/always
                    for key in ("block", "rescue", "always"):
                        sub = item.get(key, [])
                        if isinstance(sub, list):
                            tasks.extend(sub)
        return tasks

    def _classify_task(
        self,
        task: dict[str, Any],
        module: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        if module in _MODPROBE_MODULES:
            return self._handle_modprobe(task, module, raw_text, rel_path, commit_sha)
        if module in _FIREWALL_MODULES:
            return self._handle_firewall(task, module, raw_text, rel_path, commit_sha)
        if module in _PACKAGE_MODULES:
            return self._handle_package(task, module, raw_text, rel_path, commit_sha)
        if module in _SYSCTL_MODULES:
            return self._handle_sysctl(task, module, raw_text, rel_path, commit_sha)
        return []

    # ------------------------------------------------------------------
    # Task handlers
    # ------------------------------------------------------------------

    def _handle_modprobe(
        self,
        task: dict[str, Any],
        module: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        args = _task_args(task, module)
        if isinstance(args, str):
            # Free-form: "modprobe -r <name>" or "blacklist <name>"
            mod_name = args.strip()
            state = "absent"
        else:
            mod_name = str(args.get("name", args.get("module", "")))
            state = str(args.get("state", "present"))

        task_name = task.get("name", "")
        is_blacklist = (
            state == "absent"
            or "blacklist" in task_name.lower()
            or "blacklist" in str(args).lower()
        )

        if not (is_blacklist or state == "absent"):
            return []

        excerpt = f"- name: {task_name}\n  {module}:\n    name:  {mod_name}\n    state: {state}\n"
        line_start = _find_line(raw_text, mod_name)
        summary = (
            f"Ansible: kernel module '{mod_name}' is blacklisted/unloaded "
            f"(state={state}) — prevents exploitation via this module"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_start + 3,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.KERNEL_MODULE_DENY,
                iac_type=IaCType.ANSIBLE,
                summary=summary,
            )
        ]

    def _handle_firewall(
        self,
        task: dict[str, Any],
        module: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        args = _task_args(task, module)
        task_name = task.get("name", "")

        # command/shell: only flag if the command string contains firewall keywords
        if module in ("command", "ansible.builtin.command", "shell", "ansible.builtin.shell"):
            if isinstance(args, str):
                cmd = args
            else:
                cmd = str(args.get("cmd", args.get("_raw_params", "")))
            if not any(kw in cmd for kw in _FIREWALL_CMD_KEYWORDS):
                return []
            excerpt = f"- name: {task_name}\n  {module}: {cmd}\n"
            line_start = _find_line(raw_text, cmd[:40])
            summary = f"Ansible: firewall command applied — '{cmd[:80]}'"
            return [
                IaCEvidence(
                    repo_id=self.repo_id,
                    repo_url=self.repo_url,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_start + 2,
                    commit_sha=commit_sha,
                    excerpt=excerpt,
                    control_type=IaCControlType.FIREWALL_RULE,
                    iac_type=IaCType.ANSIBLE,
                    summary=summary,
                )
            ]

        # Structured firewall modules (ufw, firewalld, iptables)
        if isinstance(args, str):
            args = {}
        rule_or_policy = args.get("rule", args.get("policy", args.get("state", "")))
        port = args.get("port", args.get("dport", ""))
        proto = args.get("proto", args.get("protocol", ""))
        src = args.get("src", args.get("source", "any"))
        direction = args.get("direction", "")
        service = args.get("service", "")

        parts = [f"module={module}"]
        if rule_or_policy:
            parts.append(f"rule={rule_or_policy}")
        if port:
            parts.append(f"port={port}")
        if proto:
            parts.append(f"proto={proto}")
        if direction:
            parts.append(f"direction={direction}")
        if service:
            parts.append(f"service={service}")
        if src and src != "any":
            parts.append(f"src={src}")

        excerpt = f"- name: {task_name}\n  {module}:\n"
        for k, v in args.items() if isinstance(args, dict) else {}.items():
            excerpt += f"    {k}: {v}\n"

        line_start = _find_line(raw_text, task_name) if task_name else 1
        summary = f"Ansible: firewall rule applied — {', '.join(parts)}"
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_start + 4,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.FIREWALL_RULE,
                iac_type=IaCType.ANSIBLE,
                summary=summary,
            )
        ]

    def _handle_package(
        self,
        task: dict[str, Any],
        module: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        args = _task_args(task, module)
        if isinstance(args, str):
            # free-form
            return []

        state = str(args.get("state", "present"))
        if state != "absent":
            return []

        name = args.get("name", args.get("pkg", ""))
        task_name = task.get("name", "")
        excerpt = f"- name: {task_name}\n  {module}:\n    name:  {name}\n    state: absent\n"
        line_start = _find_line(raw_text, str(name)[:40])
        summary = (
            f"Ansible: package '{name}' is removed (state=absent) — "
            f"component_not_present mitigates vulnerabilities in this package"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_start + 3,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.ANSIBLE_BLACKLIST,
                iac_type=IaCType.ANSIBLE,
                summary=summary,
            )
        ]

    def _handle_sysctl(
        self,
        task: dict[str, Any],
        module: str,
        raw_text: str,
        rel_path: str,
        commit_sha: str,
    ) -> list[IaCEvidence]:
        args = _task_args(task, module)
        if isinstance(args, str):
            return []

        sysctl_name = str(args.get("name", ""))
        value = str(args.get("value", ""))
        state = str(args.get("state", "present"))
        task_name = task.get("name", "")

        # Only flag security-relevant sysctl keys
        security_keys = {
            "net.ipv4.ip_forward",
            "net.ipv6.conf.all.forwarding",
            "kernel.unprivileged_userns_clone",
            "kernel.kptr_restrict",
            "kernel.dmesg_restrict",
            "kernel.perf_event_paranoid",
            "kernel.randomize_va_space",
            "net.ipv4.conf.all.rp_filter",
            "net.ipv4.conf.all.accept_redirects",
            "net.ipv4.conf.all.send_redirects",
            "net.ipv4.conf.all.accept_source_route",
            "net.ipv4.tcp_syncookies",
            "fs.suid_dumpable",
            "kernel.yama.ptrace_scope",
        }
        if sysctl_name not in security_keys:
            return []

        excerpt = (
            f"- name: {task_name}\n"
            f"  {module}:\n"
            f"    name:  {sysctl_name}\n"
            f"    value: '{value}'\n"
            f"    state: {state}\n"
        )
        line_start = _find_line(raw_text, sysctl_name)
        summary = (
            f"Ansible: kernel parameter '{sysctl_name}' set to '{value}' — kernel hardening control"
        )
        return [
            IaCEvidence(
                repo_id=self.repo_id,
                repo_url=self.repo_url,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_start + 4,
                commit_sha=commit_sha,
                excerpt=excerpt,
                control_type=IaCControlType.KERNEL_MODULE_DENY,
                iac_type=IaCType.ANSIBLE,
                summary=summary,
            )
        ]
