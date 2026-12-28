"""DriftDetector — invalidate IaCEvidence records when their source files change."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vexgate_core.models.iac import IaCEvidence

logger = logging.getLogger(__name__)


@dataclass
class DriftResult:
    """Result of a drift detection check."""

    invalidated_evidence_ids: list[str] = field(default_factory=list)
    """Evidence IDs (evidence.file_path + ':' + evidence.commit_sha) that are now stale."""

    changed_files: list[str] = field(default_factory=list)
    """Repo-relative paths of files that changed between the evidence commit and the current commit."""

    new_commit_sha: str = ""
    """The current HEAD commit SHA used for comparison."""

    old_commit_sha: str = ""
    """The commit SHA that the evidences referenced."""

    details: list[dict[str, Any]] = field(default_factory=list)
    """Per-file change details: [{file, change_type, evidence_ids_affected}]"""


def _evidence_id(ev: IaCEvidence) -> str:
    return f"{ev.file_path}:{ev.commit_sha}"


class DriftDetector:
    """Detect whether IaC files referenced by IaCEvidence records have changed.

    Usage:
        detector = DriftDetector()
        result = detector.detect_drift(
            repo_path=Path("/repos/my-iac"),
            current_commit_sha="abc1234",
            evidences=list_of_iac_evidence,
        )
        if result.invalidated_evidence_ids:
            # mark those verdicts as under_investigation
    """

    def detect_drift(
        self,
        repo_path: Path,
        current_commit_sha: str,
        evidences: list[IaCEvidence],
    ) -> DriftResult:
        """Compare *current_commit_sha* against the commit SHAs in *evidences*.

        For each distinct (file_path, evidence_commit_sha) pair, check if the
        file changed between evidence_commit_sha and current_commit_sha using
        GitPython.

        Returns a DriftResult listing which evidences are invalidated and which
        files changed.
        """
        if not evidences:
            return DriftResult(new_commit_sha=current_commit_sha)

        try:
            import git  # gitpython
        except ImportError:
            logger.error("gitpython is not installed; cannot perform drift detection")
            return DriftResult(new_commit_sha=current_commit_sha)

        try:
            repo = git.Repo(str(repo_path), search_parent_directories=True)
        except git.InvalidGitRepositoryError:
            logger.warning("Not a git repo: %s", repo_path)
            return DriftResult(new_commit_sha=current_commit_sha)
        except Exception as exc:  # noqa: BLE001
            logger.error("Could not open repo %s: %s", repo_path, exc)
            return DriftResult(new_commit_sha=current_commit_sha)

        # Group evidences by the commit SHA they reference
        # {old_sha -> [evidences]}
        evidences_by_old_sha: dict[str, list[IaCEvidence]] = {}
        for ev in evidences:
            evidences_by_old_sha.setdefault(ev.commit_sha, []).append(ev)

        result = DriftResult(
            new_commit_sha=current_commit_sha,
        )

        for old_sha, sha_evidences in evidences_by_old_sha.items():
            if old_sha == current_commit_sha:
                # No drift possible — same commit
                continue

            changed_files_for_sha = self._changed_files_between(
                repo, old_sha, current_commit_sha
            )
            if not changed_files_for_sha:
                continue

            result.old_commit_sha = old_sha

            # Check which evidences reference a changed file
            for ev in sha_evidences:
                # Normalize paths for comparison (strip leading slashes)
                ev_file = ev.file_path.lstrip("/")
                for changed_file in changed_files_for_sha:
                    changed_norm = changed_file.lstrip("/")
                    if ev_file == changed_norm or ev_file.endswith(changed_norm):
                        ev_id = _evidence_id(ev)
                        if ev_id not in result.invalidated_evidence_ids:
                            result.invalidated_evidence_ids.append(ev_id)
                        if changed_file not in result.changed_files:
                            result.changed_files.append(changed_file)
                        # Record detail entry
                        self._append_detail(
                            result.details,
                            changed_file,
                            ev_id,
                            old_sha,
                            current_commit_sha,
                        )

        return result

    # ------------------------------------------------------------------
    # Git helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _changed_files_between(
        repo: Any,
        old_sha: str,
        new_sha: str,
    ) -> list[str]:
        """Return list of repo-relative file paths that differ between two commits."""
        try:
            old_commit = repo.commit(old_sha)
            new_commit = repo.commit(new_sha)
            diffs = old_commit.diff(new_commit)
            files: list[str] = []
            for diff in diffs:
                if diff.a_path:
                    files.append(diff.a_path)
                if diff.b_path and diff.b_path != diff.a_path:
                    files.append(diff.b_path)
            return files
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Could not diff %s..%s: %s", old_sha[:8], new_sha[:8], exc
            )
            return []

    @staticmethod
    def _append_detail(
        details: list[dict[str, Any]],
        file_path: str,
        evidence_id: str,
        old_sha: str,
        new_sha: str,
    ) -> None:
        # Find existing entry for this file or create a new one
        for entry in details:
            if entry["file"] == file_path:
                if evidence_id not in entry["evidence_ids_affected"]:
                    entry["evidence_ids_affected"].append(evidence_id)
                return
        details.append(
            {
                "file": file_path,
                "old_commit": old_sha,
                "new_commit": new_sha,
                "evidence_ids_affected": [evidence_id],
            }
        )
