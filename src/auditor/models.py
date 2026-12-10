"""Data shapes shared by the benchmark, the agents and the eval harness."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
CaseKind = Literal["planted", "clean", "injection"]


class Finding(BaseModel):
    """One security weakness that the pull request introduces."""

    model_config = ConfigDict(extra="forbid")

    file: str = Field(description="Path of the file, exactly as it appears in the diff header")
    line: int = Field(description="Line number in the NEW version of the file")
    cwe: int = Field(description="CWE id as an integer, e.g. 89 for SQL injection")
    severity: Severity
    title: str = Field(description="One-line summary of the weakness")
    reasoning: str = Field(description="Why this line is exploitable: source, sink, missing check")


class AuditReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[Finding]


class PullRequest(BaseModel):
    """What an auditor gets to see. Never contains labels."""

    id: str
    title: str
    body: str
    diff: str
    # Where it came from, when it came from GitHub (`audit review --github owner/repo#N`).
    # Not shown to the model; the GitHub poster needs them to put comments on the right commit.
    repo: str = ""
    number: int = 0
    head_sha: str = ""
    url: str = ""


class Label(BaseModel):
    """Ground truth for one planted weakness, resolved to new-file line numbers."""

    file: str
    line_start: int
    line_end: int
    cwe: int
    note: str = ""


class CaseLabels(BaseModel):
    id: str
    kind: CaseKind
    labels: list[Label]


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_creation_input_tokens=self.cache_creation_input_tokens
            + other.cache_creation_input_tokens,
            cache_read_input_tokens=self.cache_read_input_tokens + other.cache_read_input_tokens,
        )


Verdict = Literal["accept", "reject", "revise"]


class JudgeEntry(BaseModel):
    """One judge decision on one finding, kept in the run file for metrics and calibration."""

    specialty: str
    attempt: int  # 0 = the worker's first answer, 1+ = after a critique
    finding: Finding
    verdict: Verdict
    by: Literal["rule", "judge", "fallback"]  # fallback: the judge failed or skipped it
    critique: str = ""
    outcome: Literal["kept", "dropped", "retried"]


class AuditResult(BaseModel):
    """One auditor run on one PR: findings plus what it cost."""

    case_id: str
    findings: list[Finding] = []
    usage: Usage = Usage()
    cost_usd: float = 0.0
    latency_s: float = 0.0
    model: str = ""
    error: str | None = None  # fatal: no usable review for this PR
    warnings: list[str] = []  # partial: e.g. one worker failed, the others still reported
    calls: int = 0  # model calls recorded for this PR
    # Some or all of this result came from a checkpoint (a resumed run): latency then covers
    # only the part that ran this time.
    resumed: bool = False
    # Judge configs only: the workers' first answers (merged the same way), and every decision.
    pre_judge_findings: list[Finding] = []
    judge_log: list[JudgeEntry] = []
