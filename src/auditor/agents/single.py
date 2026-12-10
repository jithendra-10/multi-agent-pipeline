"""Baseline: one Claude call reviews the whole PR for every class of weakness at once.

This is the "single agent" row of the ablation table. It sees the PR title, body and a
line-numbered diff. With ``AUDIT_TOOLS=workspace`` it gets the same read-only repository
tools as the specialist workers (and the same number of tool turns), so the comparison
between one generalist and a team of specialists stays fair.
"""

from __future__ import annotations

from typing import Any

from auditor.config import Settings
from auditor.llm import Tag, strict_schema, structured_call, tool_loop
from auditor.meter import Meter
from auditor.models import AuditReport, AuditResult, PullRequest
from auditor.prompts import ALL_CLASSES, reviewer_system, tools_note, untrusted_pr_block
from auditor.providers import make_client
from auditor.tracing import TRACER

SYSTEM_PROMPT = reviewer_system(ALL_CLASSES)
REPORT_SCHEMA = strict_schema(AuditReport)


def _names(box: Any) -> set[str]:
    return {d["name"] for d in box.definitions}


def build_user_message(pr: PullRequest) -> str:
    return untrusted_pr_block(pr) + "\n\nReview this pull request and return the findings."


class SingleAgentAuditor:
    name = "single-agent"

    def __init__(
        self,
        settings: Settings | None = None,
        client: Any = None,
        *,
        meter: Meter | None = None,
        tools: Any = None,
    ):
        self.settings = settings or Settings()
        self.client = client if client is not None else make_client(self.settings)
        self.meter = meter or Meter.from_settings(self.settings)
        self.tools = tools  # None, or PullRequest -> context manager yielding a ToolBox

    def audit(self, pr: PullRequest) -> AuditResult:
        with TRACER.start_as_current_span("audit.case") as span:
            span.set_attribute("auditor.case_id", pr.id)
            span.set_attribute("auditor.config", self.name)
            result = self._audit(pr)
            span.set_attribute("auditor.calls", result.calls)
            span.set_attribute("auditor.cost_usd", result.cost_usd)
            span.set_attribute("auditor.findings", len(result.findings))
            if result.error:
                span.set_attribute("auditor.error", result.error)
            return result

    def _audit(self, pr: PullRequest) -> AuditResult:
        s = self.settings
        tag = Tag(meter=self.meter, case_id=pr.id, node="single")
        common = {
            "model": s.model,
            "effort": s.effort,
            "max_tokens": s.max_tokens,
            "fallbacks": s.fallbacks,
            "system": SYSTEM_PROMPT,
            "tag": tag,
        }
        if self.tools is None:
            call = structured_call(self.client, AuditReport, user=build_user_message(pr), **common)
        else:
            with self.tools(pr) as box:
                call = tool_loop(
                    self.client,
                    AuditReport,
                    box,
                    user=f"{build_user_message(pr)}\n\n{tools_note(_names(box))}",
                    max_turns=s.max_tool_turns,
                    cache=s.prompt_cache,
                    **common,
                )
        made = [t for t in call.turns if not (t.error or "").startswith("budget_exceeded")]
        return AuditResult(
            case_id=pr.id,
            findings=call.parsed.findings if call.parsed else [],
            usage=call.usage,
            cost_usd=call.cost_usd,
            latency_s=call.latency_s,
            model=call.model,
            error=call.error,
            calls=len(made),
        )
