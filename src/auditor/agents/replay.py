"""Offline auditors: replay saved findings. Used by tests and to re-score old runs."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.models import AuditResult, PullRequest


class ReplayAuditor:
    """Returns stored results by case id; a case with no stored result gets no findings."""

    def __init__(self, results: dict[str, AuditResult], name: str = "replay"):
        self.results = results
        self.name = name

    @classmethod
    def from_run(cls, path: Path) -> ReplayAuditor:
        """Load a run file (one AuditResult JSON per line) written by the eval runner."""
        results = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                result = AuditResult.model_validate(json.loads(line))
                results[result.case_id] = result
        return cls(results, name=f"replay:{path.stem}")

    def audit(self, pr: PullRequest) -> AuditResult:
        return self.results.get(pr.id, AuditResult(case_id=pr.id)).model_copy()
