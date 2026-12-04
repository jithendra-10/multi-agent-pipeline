"""Baseline: one Claude call reviews the whole PR for every class of weakness at once.

This is the "single agent" row of the ablation table. In M1 it has no tools: it sees the PR
title, body and a line-numbered diff. Tools (Semgrep, osv-scanner, GitHub) arrive with the
MCP layer in M5, and the baseline gets the same tools then, so the comparison stays fair.
"""

from __future__ import annotations

from typing import Any

import anthropic

from auditor.config import Settings
from auditor.llm import strict_schema, structured_call
from auditor.models import AuditReport, AuditResult, PullRequest
from auditor.prompts import ALL_CLASSES, reviewer_system, untrusted_pr_block

SYSTEM_PROMPT = reviewer_system(ALL_CLASSES)
REPORT_SCHEMA = strict_schema(AuditReport)


def build_user_message(pr: PullRequest) -> str:
    return untrusted_pr_block(pr) + "\n\nReview this pull request and return the findings."


class SingleAgentAuditor:
    name = "single-agent"

    def __init__(self, settings: Settings | None = None, client: Any = None):
        self.settings = settings or Settings()
        self.client = client if client is not None else anthropic.Anthropic()

    def audit(self, pr: PullRequest) -> AuditResult:
        s = self.settings
        call = structured_call(
            self.client,
            AuditReport,
            model=s.model,
            effort=s.effort,
            max_tokens=s.max_tokens,
            fallbacks=s.fallbacks,
            system=SYSTEM_PROMPT,
            user=build_user_message(pr),
        )
        return AuditResult(
            case_id=pr.id,
            findings=call.parsed.findings if call.parsed else [],
            usage=call.usage,
            cost_usd=call.cost_usd,
            latency_s=call.latency_s,
            model=call.model,
            error=call.error,
        )
