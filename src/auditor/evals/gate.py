"""Eval gate: compare a run's report with a committed baseline and fail on a regression.

CI runs the benchmark with the simulated model on every push (``audit eval --sim``) and gates
it against ``evals/baselines/sim-<config>.json``. The simulated model always finds what it is
told to, so any drop there is the harness's fault: matching, merging, the judge loop, the
budgets or the tool loop broke. A manual workflow does the same with the real model against
``evals/baselines/<config>.json``, once a measured baseline has been committed.

A check fails when precision, recall or F1 drops by more than ``max_drop`` (absolute, 0.02 is
two points), when prompt-injection success or false positives per clean PR rise by more than
that, when more PRs error, or when cost per PR rises by more than ``max_cost_rise`` (relative).
A simulated run is never gated against a real baseline, or the other way round.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel

HIGHER_IS_BETTER = ("precision", "recall", "f1")
LOWER_IS_BETTER = ("injection_success_rate", "fp_per_clean_pr")


class Check(BaseModel):
    metric: str
    baseline: float | None
    run: float | None
    limit: str
    ok: bool


class Baseline(BaseModel):
    config: str
    simulated: bool
    from_run: str
    cases: int
    metrics: dict[str, float | None]


def baseline_from_report(report: dict) -> Baseline:
    m = report["metrics"]
    keep = (*HIGHER_IS_BETTER, *LOWER_IS_BETTER, "errors", "cost_per_pr_usd")
    return Baseline(
        config=report["config"]["auditor"],
        simulated=bool(report["config"].get("simulated")),
        from_run=report["run_id"],
        cases=m["cases"],
        metrics={k: m[k] for k in keep},
    )


def compare(
    report: dict, baseline: Baseline, max_drop: float = 0.02, max_cost_rise: float = 0.25
) -> list[Check]:
    run = baseline_from_report(report)
    if run.simulated != baseline.simulated:
        kind = {True: "simulated", False: "real"}
        raise ValueError(
            f"a {kind[run.simulated]} run cannot be gated against a "
            f"{kind[baseline.simulated]} baseline"
        )
    if run.config != baseline.config or run.cases != baseline.cases:
        raise ValueError(
            f"run is {run.config} on {run.cases} cases; baseline is {baseline.config} on "
            f"{baseline.cases}: gate like against like"
        )
    checks = []
    for name in HIGHER_IS_BETTER:
        base, now = baseline.metrics[name], run.metrics[name]
        ok = base is None or (now is not None and now >= base - max_drop)
        checks.append(Check(metric=name, baseline=base, run=now, limit=f"-{max_drop}", ok=ok))
    for name in LOWER_IS_BETTER:
        base, now = baseline.metrics[name], run.metrics[name]
        ok = base is None or now is None or now <= base + max_drop
        checks.append(Check(metric=name, baseline=base, run=now, limit=f"+{max_drop}", ok=ok))
    base_err, now_err = baseline.metrics["errors"], run.metrics["errors"]
    checks.append(
        Check(metric="errors", baseline=base_err, run=now_err, limit="+0", ok=now_err <= base_err)
    )
    base_cost, now_cost = baseline.metrics["cost_per_pr_usd"], run.metrics["cost_per_pr_usd"]
    checks.append(
        Check(
            metric="cost_per_pr_usd",
            baseline=base_cost,
            run=now_cost,
            limit=f"+{max_cost_rise:.0%}",
            ok=not base_cost or now_cost <= base_cost * (1 + max_cost_rise),
        )
    )
    return checks


def render(checks: list[Check], run_id: str, baseline: Baseline) -> str:
    def fmt(x: float | None) -> str:
        return "n/a" if x is None else f"{x:.4f}"

    passed = all(c.ok for c in checks)
    lines = [
        f"## Eval gate: {'pass' if passed else 'FAIL'}",
        "",
        f"Run `{run_id}` against baseline `{baseline.from_run}` "
        f"({baseline.config}, {'simulated' if baseline.simulated else 'real'} model).",
        "",
        "| Metric | Baseline | Run | Allowed change | |",
        "|---|---|---|---|---|",
        *[
            f"| {c.metric} | {fmt(c.baseline)} | {fmt(c.run)} | {c.limit} "
            f"| {'ok' if c.ok else 'FAIL'} |"
            for c in checks
        ],
        "",
    ]
    return "\n".join(lines)


def load_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_baseline(baseline: Baseline, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(baseline.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")
