from __future__ import annotations

from typing import Protocol

from auditor.models import AuditResult, PullRequest


class Auditor(Protocol):
    """Anything that reviews a PR. Every ablation config implements this one method."""

    name: str

    def audit(self, pr: PullRequest) -> AuditResult: ...
