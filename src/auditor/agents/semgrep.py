"""Baseline without a model: Semgrep over the files each PR changes.

This is the "Semgrep only" row of the ablation table, the answer to "why not just run a
static analyser?". It runs the configs in ``AUDIT_SEMGREP_CONFIG`` (default: the
javascript, typescript, expressjs and secrets registry packs) on the new version of every
file the PR changes (``scanners.run_semgrep``), and turns each result into a finding:

- CWE from the rule's metadata (``CWE-89: ...`` -> 89), 0 when the rule names none, which
  can never match a label;
- severity ERROR -> high, WARNING -> medium, INFO -> low (newer rules' CRITICAL / HIGH /
  MEDIUM / LOW map to themselves);
- one finding per file, line and CWE: two rules flagging the same weakness are one alert.

Every result in those files is reported, the PR's lines or not, and scored by the same rules
as a model's findings: one on untouched code is out-of-diff and does not move precision.
No model calls, so cost is $0; latency is Semgrep's own wall time.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from auditor.config import Settings
from auditor.diff import PatchError
from auditor.models import AuditResult, Finding, PullRequest
from auditor.scanners import ScannerError, run_semgrep, semgrep_binary
from auditor.tracing import TRACER
from auditor.workspace import ToolError, Workspace

SEVERITY = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "INFO": "low",
    "LOW": "low",
}


def semgrep_version() -> str:
    binary = semgrep_binary()
    if binary is None:
        return "not installed"
    out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60)
    return out.stdout.strip() or "unknown"


class SemgrepAuditor:
    name = "semgrep-only"

    def __init__(self, settings: Settings | None = None, root: Path | None = None):
        self.settings = settings or Settings()
        self.root = Path(root or self.settings.target_dir)
        if not self.root.is_dir():
            raise ValueError(f"semgrep-only needs the target checkout at {self.root}")
        self.configs = [c.strip() for c in self.settings.semgrep_config.split(",") if c.strip()]
        self.version = semgrep_version()

    @property
    def model_summary(self) -> str:
        return f"none: Semgrep {self.version} ({', '.join(self.configs)})"

    def audit(self, pr: PullRequest) -> AuditResult:
        with TRACER.start_as_current_span("audit.case") as span:
            span.set_attribute("auditor.case_id", pr.id)
            span.set_attribute("auditor.config", self.name)
            result = self._audit(pr)
            span.set_attribute("auditor.findings", len(result.findings))
            if result.error:
                span.set_attribute("auditor.error", result.error)
            return result

    def _audit(self, pr: PullRequest) -> AuditResult:
        start = time.perf_counter()
        try:
            run = run_semgrep(Workspace(self.root, pr.diff), self.configs)
        except (ScannerError, ToolError, PatchError) as exc:
            return AuditResult(
                case_id=pr.id,
                model="semgrep",
                error=f"semgrep: {exc}"[:300],
                latency_s=time.perf_counter() - start,
            )
        findings: dict[tuple[str, int, int], Finding] = {}
        for r in run.results:
            key = (r.path, r.line, r.cwe or 0)
            if key in findings:
                continue
            findings[key] = Finding(
                file=r.path,
                line=r.line,
                cwe=r.cwe or 0,
                severity=SEVERITY.get(r.severity.upper(), "low"),
                title=r.rule,
                reasoning=r.message or r.rule,
            )
        return AuditResult(
            case_id=pr.id,
            findings=list(findings.values()),
            model="semgrep",
            latency_s=time.perf_counter() - start,
            warnings=[f"semgrep: {e}" for e in run.errors[:3]],
        )
