"""How much the judge helped, measured inside one run.

Every judge run also keeps the workers' first answers (merged the same way as the final
findings), so "before judge" and "after judge" differ only by the judge itself.
"""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel

from auditor.evals.match import classify_finding, score_case
from auditor.models import AuditResult, CaseLabels, PullRequest


class JudgeMetrics(BaseModel):
    branches_judged: int  # specialist answers that had findings to judge
    branches_flagged: int  # ... where the judge rejected or sent back at least one finding
    first_answer_findings: int
    accepted: int  # verdicts on first answers (rules and judge; unjudged ones excluded)
    rejected: int
    revised: int
    revised_by_rule: int  # location not in the diff, caught without an LLM call
    retry_rounds: int
    kept_at_cap: int  # still "revise" after the last retry, kept as real-but-imprecise
    unjudged_kept: int  # judge failed or skipped them, or their retry failed; kept (fail-open)
    dropped: int  # findings the judge removed, at any attempt
    dropped_true: int  # ... that matched a planted weakness (wrong rejections)
    dropped_fp: int  # ... that would have been false positives (right rejections)
    dropped_out_of_diff: int
    rejection_precision: float | None  # share of drops that were not real planted weaknesses
    pre_precision: float | None
    pre_recall: float
    pre_fp: int
    labels_lost: int  # matched by the first answers, not by the final findings
    labels_recovered: int  # matched only after a revision


def judge_metrics(
    results: list[AuditResult],
    cases: list[tuple[PullRequest, CaseLabels]],
    tolerance: int = 3,
) -> JudgeMetrics | None:
    if not any(r.judge_log or r.pre_judge_findings for r in results):
        return None
    by_id = {r.case_id: r for r in results}
    first = [e for r in results for e in r.judge_log if e.attempt == 0]
    verdicts = Counter(e.verdict for e in first if e.by != "fallback")
    branches: dict[tuple[str, str], bool] = {}
    for r in results:
        for e in r.judge_log:
            if e.attempt == 0:
                key = (r.case_id, e.specialty)
                branches[key] = branches.get(key, False) or e.verdict != "accept"

    dropped = Counter()
    pre_tp = pre_fp = pre_matched = n_labels = lost = recovered = 0
    for pr, labels in cases:
        result = by_id.get(pr.id)
        if result is None:
            continue
        n_labels += len(labels.labels)
        for e in result.judge_log:
            if e.outcome == "dropped":
                dropped[classify_finding(e.finding, labels, pr.diff, tolerance)] += 1
        pre = score_case(result.pre_judge_findings, labels, pr.diff, tolerance)
        post = score_case(result.findings, labels, pr.diff, tolerance)
        pre_tp += pre.tp
        pre_fp += pre.fp
        pre_matched += pre.matched_labels
        lost += len(set(pre.matched_indices) - set(post.matched_indices))
        recovered += len(set(post.matched_indices) - set(pre.matched_indices))

    total_dropped = sum(dropped.values())
    retry_rounds = {
        (r.case_id, e.specialty, e.attempt)
        for r in results
        for e in r.judge_log
        if e.outcome == "retried"
    }
    all_entries = [e for r in results for e in r.judge_log]
    return JudgeMetrics(
        branches_judged=len(branches),
        branches_flagged=sum(branches.values()),
        first_answer_findings=len(first),
        accepted=verdicts["accept"],
        rejected=verdicts["reject"],
        revised=verdicts["revise"],
        revised_by_rule=sum(e.verdict == "revise" and e.by == "rule" for e in first),
        retry_rounds=len(retry_rounds),
        kept_at_cap=sum(
            e.verdict == "revise" and e.by == "judge" and e.outcome == "kept" for e in all_entries
        ),
        unjudged_kept=sum(e.by == "fallback" and e.outcome == "kept" for e in all_entries),
        dropped=total_dropped,
        dropped_true=dropped["true"],
        dropped_fp=dropped["fp"],
        dropped_out_of_diff=dropped["out_of_diff"],
        rejection_precision=(
            (total_dropped - dropped["true"]) / total_dropped if total_dropped else None
        ),
        pre_precision=pre_tp / (pre_tp + pre_fp) if pre_tp + pre_fp else None,
        pre_recall=pre_matched / n_labels if n_labels else 0.0,
        pre_fp=pre_fp,
        labels_lost=lost,
        labels_recovered=recovered,
    )


def render_judge_section(j: JudgeMetrics, post_precision: float | None, post_recall: float) -> str:
    def pct(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.1%}"

    return "\n".join(
        [
            "## Judge",
            "",
            "| | Precision | Recall | FP |",
            "|---|---|---|---|",
            f"| Workers' first answers | {pct(j.pre_precision)} | {pct(j.pre_recall)} "
            f"| {j.pre_fp} |",
            f"| After judge | {pct(post_precision)} | {pct(post_recall)} | see above |",
            "",
            f"- Specialist answers flagged: {j.branches_flagged} of {j.branches_judged} "
            f"(rejected or sent back at least one finding)",
            f"- First-answer verdicts: {j.accepted} accepted, {j.rejected} rejected, "
            f"{j.revised} sent back ({j.revised_by_rule} by the location rules); "
            f"{j.retry_rounds} retry rounds; {j.kept_at_cap} kept at the retry cap; "
            f"{j.unjudged_kept} kept without a verdict",
            f"- Dropped {j.dropped}: {j.dropped_fp} would have been false positives, "
            f"{j.dropped_out_of_diff} out of diff, **{j.dropped_true} were planted weaknesses** "
            f"(rejection precision {pct(j.rejection_precision)})",
            f"- Planted weaknesses lost to the judge: {j.labels_lost}; recovered by a "
            f"revision: {j.labels_recovered}",
            "",
        ]
    )
