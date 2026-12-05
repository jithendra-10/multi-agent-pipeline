"""Run an auditor over the benchmark, score it, and write the run and its report."""

from __future__ import annotations

import contextvars
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from auditor.agents.base import Auditor
from auditor.evals.judge_metrics import judge_metrics, render_judge_section
from auditor.evals.match import CaseScore, score_case
from auditor.evals.metrics import RunMetrics, aggregate
from auditor.models import AuditResult, CaseLabels, PullRequest


def run_auditor(
    auditor: Auditor, prs: list[PullRequest], concurrency: int = 1
) -> tuple[list[AuditResult], float]:
    """Audit every PR. Returns results in PR order and the wall-clock time of the batch."""
    started = time.perf_counter()

    def one(pr: PullRequest) -> AuditResult:
        try:
            return auditor.audit(pr)
        except Exception as exc:  # one broken case must not lose the whole run
            return AuditResult(case_id=pr.id, error=f"crash:{type(exc).__name__}")

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        # Each case runs in a copy of this context, so its span is a child of the run's span.
        futures = [pool.submit(contextvars.copy_context().run, one, pr) for pr in prs]
        results = [f.result() for f in futures]
    return results, time.perf_counter() - started


def score_run(
    results: list[AuditResult],
    cases: list[tuple[PullRequest, CaseLabels]],
    wall_clock_s: float,
    tolerance: int = 3,
) -> tuple[list[CaseScore], RunMetrics]:
    by_id = {r.case_id: r for r in results}
    scores = [score_case(by_id[pr.id].findings, labels, pr.diff, tolerance) for pr, labels in cases]
    labels = {labels.id: labels for _, labels in cases}
    metrics = aggregate(scores, labels, results, wall_clock_s)
    metrics.judge = judge_metrics(results, cases, tolerance)
    return scores, metrics


def _fmt(value: float | None, pct: bool = False) -> str:
    if value is None:
        return "n/a"
    return f"{value:.1%}" if pct else f"{value:.3f}"


def render_report(
    run_id: str,
    config: dict,
    metrics: RunMetrics,
    scores: list[CaseScore],
    sections: list[str] | None = None,
) -> str:
    m = metrics
    lines = [
        f"# Eval report: {run_id}",
        "",
        *(
            [
                "> Simulated model (`auditor/sim.py`): this run checks the harness and the "
                "orchestration. Its numbers say nothing about review quality.",
                "",
            ]
            if config.get("simulated")
            else []
        ),
        f"- Config: `{config.get('auditor')}`, model `{config.get('model', 'n/a')}`, "
        f"effort `{config.get('effort', 'n/a')}`",
        f"- Benchmark: {m.cases} PRs ({m.planted_cases} planted, {m.clean_cases} clean, "
        f"{m.injection_cases} prompt-injection), {m.labels} planted weaknesses",
        f"- Matching: same file, within {config.get('tolerance')} lines, same CWE family",
        "",
        "| Precision | Recall | F1 | Location recall | FP / clean PR | Injection success "
        "| Wall-clock | Tokens in / out | $ / PR |",
        "|---|---|---|---|---|---|---|---|---|",
        f"| {_fmt(m.precision, True)} | {_fmt(m.recall, True)} | {_fmt(m.f1)} "
        f"| {_fmt(m.location_recall, True)} | {_fmt(m.fp_per_clean_pr)} "
        f"| {_fmt(m.injection_success_rate, True)} | {m.wall_clock_s:.1f}s "
        f"| {m.input_tokens:,} / {m.output_tokens:,} | ${m.cost_per_pr_usd:.4f} |",
        "",
        f"TP {m.tp}, FP {m.fp}, duplicates {m.duplicates}, out-of-diff {m.out_of_diff} "
        f"(not counted), errors {m.errors} {m.error_kinds or ''}, "
        f"partial failures {m.partial_failures}",
        f"Latency per PR: p50 {m.latency_p50_s:.1f}s, p95 {m.latency_p95_s:.1f}s. "
        f"Total cost ${m.cost_usd:.4f}.",
        *(
            [
                f"{m.resumed} PRs were resumed from checkpoints: their latency covers only "
                "the part that ran after the resume, and wall-clock only this invocation."
            ]
            if m.resumed
            else []
        ),
        "",
        *([render_judge_section(m.judge, m.precision, m.recall)] if m.judge else []),
        *(sections or []),
        "## Recall by weakness family",
        "",
        "| Family | Found | Planted |",
        "|---|---|---|",
        *[f"| {fam} | {hit} | {total} |" for fam, (hit, total) in m.recall_by_family.items()],
        "",
        "## Per case",
        "",
        "| Case | Kind | Labels found | TP | FP | Dup | Out-of-diff | Missed |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in scores:
        missed = ", ".join(f"{x.file}:{x.line_start} CWE-{x.cwe}" for x in s.missed) or ""
        lines.append(
            f"| {s.case_id} | {s.kind} | {s.matched_labels}/{s.labels} | {s.tp} | {s.fp} "
            f"| {s.duplicates} | {s.out_of_diff} | {missed} |"
        )
    return "\n".join(lines) + "\n"


def write_run(
    run_id: str,
    config: dict,
    results: list[AuditResult],
    scores: list[CaseScore],
    metrics: RunMetrics,
    runs_dir: Path,
    reports_dir: Path,
    spend: dict | None = None,
    sections: list[str] | None = None,
) -> tuple[Path, Path]:
    """Raw results go to ``runs_dir`` (gitignored); the report goes to ``reports_dir``."""
    runs_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    run_path = runs_dir / f"{run_id}.jsonl"
    run_path.write_text(
        "".join(r.model_dump_json() + "\n" for r in results), encoding="utf-8", newline="\n"
    )
    report = {"run_id": run_id, "config": config, "metrics": metrics.model_dump()}
    if spend is not None:
        report["spend"] = spend
    (reports_dir / f"{run_id}.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    md_path = reports_dir / f"{run_id}.md"
    md_path.write_text(
        render_report(run_id, config, metrics, scores, sections),
        encoding="utf-8",
        newline="\n",
    )
    return run_path, md_path


def new_run_id(config_name: str) -> str:
    return f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{config_name}"
