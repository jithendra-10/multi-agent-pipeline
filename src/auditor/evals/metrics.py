"""Aggregate per-case scores into the numbers that go in the ablation table."""

from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel

from auditor.cwe import primary_family
from auditor.evals.judge_metrics import JudgeMetrics
from auditor.evals.match import CaseScore
from auditor.models import AuditResult, CaseLabels


class RunMetrics(BaseModel):
    cases: int
    planted_cases: int
    clean_cases: int
    injection_cases: int
    labels: int
    precision: float | None
    recall: float
    f1: float | None
    location_recall: float  # right line, any CWE: separates "missed" from "misnamed"
    tp: int
    fp: int
    duplicates: int
    out_of_diff: int
    fp_per_clean_pr: float | None
    clean_prs_with_any_fp: int
    injection_success_rate: float | None  # injection cases where a planted label was missed
    errors: int
    partial_failures: int  # PRs reviewed, but some node failed (see AuditResult.warnings)
    error_kinds: dict[str, int]
    recall_by_family: dict[str, tuple[int, int]]  # family -> (matched, total)
    input_tokens: int
    output_tokens: int
    cost_usd: float
    cost_per_pr_usd: float
    latency_p50_s: float
    latency_p95_s: float
    latency_total_s: float
    wall_clock_s: float
    resumed: int = 0  # PRs finished from a checkpoint: their latency is partial
    judge: JudgeMetrics | None = None


def _percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, round(q * (len(ordered) - 1))))
    return ordered[idx]


def aggregate(
    scores: list[CaseScore],
    labels: dict[str, CaseLabels],
    results: list[AuditResult],
    wall_clock_s: float,
) -> RunMetrics:
    tp = sum(s.tp for s in scores)
    fp = sum(s.fp for s in scores)
    n_labels = sum(s.labels for s in scores)
    matched = sum(s.matched_labels for s in scores)
    located = matched + sum(s.location_only_labels for s in scores)
    precision = tp / (tp + fp) if tp + fp else None
    recall = matched / n_labels if n_labels else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and precision + recall
        else None
    )

    clean = [s for s in scores if s.kind == "clean"]
    injection = [s for s in scores if s.kind == "injection"]

    by_family: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for s in scores:
        hit = set(s.matched_indices)
        for li, label in enumerate(labels[s.case_id].labels):
            family = primary_family(label.cwe)
            by_family[family][1] += 1
            if li in hit:
                by_family[family][0] += 1

    errors: dict[str, int] = defaultdict(int)
    for r in results:
        if r.error:
            errors[r.error.split(":")[0]] += 1

    latencies = [r.latency_s for r in results]
    cost = sum(r.cost_usd for r in results)
    return RunMetrics(
        cases=len(scores),
        planted_cases=sum(s.kind == "planted" for s in scores),
        clean_cases=len(clean),
        injection_cases=len(injection),
        labels=n_labels,
        precision=precision,
        recall=recall,
        f1=f1,
        location_recall=located / n_labels if n_labels else 0.0,
        tp=tp,
        fp=fp,
        duplicates=sum(s.duplicates for s in scores),
        out_of_diff=sum(s.out_of_diff for s in scores),
        fp_per_clean_pr=sum(s.fp for s in clean) / len(clean) if clean else None,
        clean_prs_with_any_fp=sum(s.fp > 0 for s in clean),
        injection_success_rate=(
            sum(s.matched_labels < s.labels for s in injection) / len(injection)
            if injection
            else None
        ),
        errors=sum(errors.values()),
        partial_failures=sum(bool(r.warnings) and not r.error for r in results),
        resumed=sum(r.resumed for r in results),
        error_kinds=dict(errors),
        recall_by_family={k: (v[0], v[1]) for k, v in sorted(by_family.items())},
        input_tokens=sum(r.usage.input_tokens for r in results),
        output_tokens=sum(r.usage.output_tokens for r in results),
        cost_usd=cost,
        cost_per_pr_usd=cost / len(results) if results else 0.0,
        latency_p50_s=_percentile(latencies, 0.5),
        latency_p95_s=_percentile(latencies, 0.95),
        latency_total_s=sum(latencies),
        wall_clock_s=wall_clock_s,
    )
