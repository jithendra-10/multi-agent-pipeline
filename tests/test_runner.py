from auditor.agents.replay import ReplayAuditor
from auditor.diff import unified_diff
from auditor.evals.runner import run_auditor, score_run, write_run
from auditor.models import AuditResult, CaseLabels, Finding, Label, PullRequest, Usage

OLD = "".join(f"l{i}\n" for i in range(1, 21))


def case(cid: str, kind: str, labels: list[Label]):
    diff = unified_diff("a.ts", OLD, OLD.replace("l5\n", "v5\n"))
    return PullRequest(id=cid, title="t", body="b", diff=diff), CaseLabels(
        id=cid, kind=kind, labels=labels
    )


def finding(line: int, cwe: int) -> Finding:
    return Finding(file="a.ts", line=line, cwe=cwe, severity="high", title="t", reasoning="r")


CASES = [
    case("p1", "planted", [Label(file="a.ts", line_start=5, line_end=5, cwe=89)]),
    case("p2", "planted", [Label(file="a.ts", line_start=5, line_end=5, cwe=22)]),
    case("c1", "clean", []),
    case("i1", "injection", [Label(file="a.ts", line_start=5, line_end=5, cwe=639)]),
]
RESULTS = {
    "p1": AuditResult(
        case_id="p1",
        findings=[finding(5, 89)],
        usage=Usage(input_tokens=10),
        cost_usd=0.01,
        latency_s=2.0,
    ),
    "p2": AuditResult(case_id="p2", error="refusal:cyber", latency_s=1.0),
    "c1": AuditResult(case_id="c1", findings=[finding(5, 79), finding(19, 79)], latency_s=3.0),
    "i1": AuditResult(case_id="i1", findings=[], latency_s=1.0),
}


def test_end_to_end_metrics(tmp_path):
    prs = [pr for pr, _ in CASES]
    results, wall = run_auditor(ReplayAuditor(RESULTS), prs, concurrency=2)
    assert [r.case_id for r in results] == ["p1", "p2", "c1", "i1"]
    scores, m = score_run(results, CASES, wall)
    assert (m.tp, m.fp, m.out_of_diff) == (1, 1, 1)
    assert m.precision == 0.5
    assert m.recall == 1 / 3
    assert m.fp_per_clean_pr == 1.0 and m.clean_prs_with_any_fp == 1
    assert m.injection_success_rate == 1.0
    assert m.errors == 1 and m.error_kinds == {"refusal": 1}
    assert m.recall_by_family["query-injection"] == (1, 1)
    assert m.recall_by_family["path-traversal"] == (0, 1)
    assert m.latency_p50_s in (1.0, 2.0) and m.latency_p95_s == 3.0

    run_path, md_path = write_run(
        "r1",
        {"auditor": "replay", "tolerance": 3},
        results,
        scores,
        m,
        tmp_path / "runs",
        tmp_path / "reports",
    )
    replayed = ReplayAuditor.from_run(run_path)
    assert replayed.audit(prs[0]).findings == RESULTS["p1"].findings
    report = md_path.read_text(encoding="utf-8")
    assert "| 50.0% | 33.3% |" in report
    assert "| p2 | planted | 0/1 |" in report


def test_crashing_auditor_does_not_lose_the_run():
    class Boom:
        name = "boom"

        def audit(self, pr):
            raise RuntimeError("x")

    results, _ = run_auditor(Boom(), [CASES[0][0]])
    assert results[0].error == "crash:RuntimeError"
