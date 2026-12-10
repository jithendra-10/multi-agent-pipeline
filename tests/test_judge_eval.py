from typer.testing import CliRunner

from auditor.cli import app
from auditor.diff import snippet, unified_diff
from auditor.evals.calibration import (
    agreement,
    calibration_report,
    read_csv,
    sample_rows,
    write_csv,
)
from auditor.evals.judge_metrics import judge_metrics, render_judge_section
from auditor.evals.match import classify_finding
from auditor.evals.runner import score_run, write_run
from auditor.graph.judge import apply_judgement, rule_check
from auditor.models import AuditResult, CaseLabels, Finding, JudgeEntry, Label, PullRequest

OLD = "".join(f"l{i}\n" for i in range(1, 21))
DIFF = unified_diff("a.ts", OLD, OLD.replace("l5\n", "v5\n"))


def case(cid: str, kind: str, cwe: int | None = None):
    labels = [] if cwe is None else [Label(file="a.ts", line_start=5, line_end=5, cwe=cwe)]
    return PullRequest(id=cid, title="t", body="b", diff=DIFF), CaseLabels(
        id=cid, kind=kind, labels=labels
    )


def f(line: int, cwe: int) -> Finding:
    return Finding(file="a.ts", line=line, cwe=cwe, severity="high", title="t", reasoning="r")


def e(attempt, finding, verdict, by, outcome, critique=""):
    return JudgeEntry(
        specialty="injection",
        attempt=attempt,
        finding=finding,
        verdict=verdict,
        by=by,
        critique=critique,
        outcome=outcome,
    )


CASES = [
    case("p1", "planted", 89),
    case("p2", "planted", 22),
    case("p3", "planted", 639),
    case("c1", "clean"),
    case("c2", "clean"),
]
RESULTS = [
    # Right call: keeps the planted SQLi, drops a false alarm.
    AuditResult(
        case_id="p1",
        pre_judge_findings=[f(5, 89), f(5, 79)],
        findings=[f(5, 89)],
        judge_log=[
            e(0, f(5, 89), "accept", "judge", "kept"),
            e(0, f(5, 79), "reject", "judge", "dropped", "output is encoded"),
        ],
    ),
    # A revision turns a wrong CWE into a match.
    AuditResult(
        case_id="p2",
        pre_judge_findings=[f(5, 79)],
        findings=[f(5, 22)],
        judge_log=[
            e(0, f(5, 79), "revise", "judge", "retried", "this is path traversal"),
            e(1, f(5, 22), "accept", "judge", "kept"),
        ],
    ),
    # Wrong call: rejects a planted weakness.
    AuditResult(
        case_id="p3",
        pre_judge_findings=[f(5, 639)],
        findings=[],
        judge_log=[e(0, f(5, 639), "reject", "judge", "dropped", "ownership is checked")],
    ),
    # Clean PR: one rejection on changed code, one location the rules never found.
    AuditResult(
        case_id="c1",
        pre_judge_findings=[f(5, 79), f(19, 79)],
        findings=[],
        judge_log=[
            e(0, f(5, 79), "reject", "judge", "dropped"),
            e(0, f(19, 79), "revise", "rule", "retried"),
            e(1, f(19, 79), "revise", "rule", "dropped"),
        ],
    ),
    # Judge call failed: kept unjudged.
    AuditResult(
        case_id="c2",
        pre_judge_findings=[f(5, 79)],
        findings=[f(5, 79)],
        judge_log=[e(0, f(5, 79), "accept", "fallback", "kept", "no verdict")],
    ),
]


def test_judge_metrics_compare_first_answers_with_final_findings():
    j = judge_metrics(RESULTS, CASES)
    assert j is not None
    assert (j.branches_judged, j.branches_flagged) == (5, 4)
    assert j.first_answer_findings == 7
    assert (j.accepted, j.rejected, j.revised, j.revised_by_rule) == (1, 3, 2, 1)
    assert (j.retry_rounds, j.kept_at_cap, j.unjudged_kept) == (2, 0, 1)
    assert (j.dropped, j.dropped_true, j.dropped_fp, j.dropped_out_of_diff) == (4, 1, 2, 1)
    assert j.rejection_precision == 0.75
    assert (j.pre_precision, j.pre_recall, j.pre_fp) == (2 / 6, 2 / 3, 4)
    assert (j.labels_lost, j.labels_recovered) == (1, 1)


def test_judge_section_in_the_report(tmp_path):
    scores, m = score_run(RESULTS, CASES, wall_clock_s=1.0)
    assert m.judge is not None and m.precision == 2 / 3 and m.recall == 2 / 3
    section = render_judge_section(m.judge, m.precision, m.recall)
    assert "| Workers' first answers | 33.3% | 66.7% | 4 |" in section
    assert "| After judge | 66.7% | 66.7% |" in section
    assert "**1 were planted weaknesses** (rejection precision 75.0%)" in section
    _, md = write_run("r", {"auditor": "x"}, RESULTS, scores, m, tmp_path, tmp_path)
    report = md.read_text(encoding="utf-8")
    assert report.index("## Judge") < report.index("Recall by weakness family")


def test_no_judge_data_means_no_judge_metrics():
    plain = [AuditResult(case_id="p1", findings=[f(5, 89)])]
    assert judge_metrics(plain, CASES[:1]) is None
    _, m = score_run(plain, CASES[:1], wall_clock_s=1.0)
    assert m.judge is None


def test_classify_finding():
    labels = CASES[0][1]
    assert classify_finding(f(6, 89), labels, DIFF) == "true"
    assert classify_finding(f(5, 79), labels, DIFF) == "fp"
    assert classify_finding(f(15, 79), labels, DIFF) == "out_of_diff"


def test_snippet_shows_numbered_lines_around_a_finding():
    lines = snippet(DIFF, "a.ts", 5, radius=1).splitlines()
    assert lines == ["    4   l4", "      - l5", "    5 + v5", "    6   l6"]
    assert snippet(DIFF, "other.ts", 5) == ""


def test_rule_check_and_apply_judgement():
    pr = CASES[0][0]
    ok, bad = rule_check(pr, [f(5, 89), f(2, 89), f(15, 89)])
    assert [x.line for x in ok] == [5, 2]  # line 2 is a context line, still visible
    assert [r.finding.line for r in bad] == [15] and bad[0].by == "rule"
    decisions = apply_judgement(ok, None)
    assert decisions.unjudged == ok and not decisions.accepted


def test_calibration_sample_is_stratified_and_round_trips(tmp_path):
    rows = sample_rows(RESULTS, CASES, n=3, seed=1)
    assert sorted(r["judge_verdict"] for r in rows) == ["accept", "reject", "revise"]
    assert all(r["human"] == "" for r in rows)
    rows = sample_rows(RESULTS, CASES, n=50)
    assert len(rows) == 6  # LLM verdicts only: no rule or fallback entries
    by_case = {(r["case"], r["judge_verdict"], r["cwe"]): r for r in rows}
    p3 = by_case[("p3", "reject", "639")]
    assert p3["benchmark"] == "true" and p3["judge_critique"] == "ownership is checked"
    assert "    5 + v5" in p3["code"]
    path = tmp_path / "judge" / "s.csv"
    write_csv(rows, path)
    assert read_csv(path) == rows


def test_agreement_and_kappa():
    perfect = agreement([True, False, True, False], [True, False, True, False])
    assert perfect.accuracy == 1.0 and perfect.kappa == 1.0
    a = [True, True, True, False, False, False, True, False, True, True]
    b = [True, True, False, False, False, True, True, False, True, True]
    m = agreement(a, b)
    assert (m.agree, m.a_real_b_not, m.a_not_b_real) == (8, 1, 1)
    # po = 0.8, pe = 0.6 * 0.6 + 0.4 * 0.4 = 0.52
    assert abs(m.kappa - (0.8 - 0.52) / 0.48) < 1e-12
    assert agreement([True, True], [True, True]).kappa is None  # no variation, undefined
    assert agreement([], []).accuracy is None


def test_calibration_report_counts_only_labelled_rows():
    rows = sample_rows(RESULTS, CASES, n=50)
    human = {"p1": "real", "p2": "real", "p3": "real", "c1": "not-real"}
    for r in rows:
        r["human"] = human[r["case"]] if r["cwe"] in ("89", "22", "639") else "fp"
    rows[0]["human"] = "?"
    report = calibration_report(rows, "s")
    assert "5 of 6 sampled findings labelled by hand" in report
    assert "| Judge verdict |" in report and "| Benchmark matching rules |" in report


def test_cli_judge_sample_and_agreement(tmp_path, monkeypatch):
    bench = tmp_path / "bench"
    for pr, labels in CASES:
        (bench / "prs").mkdir(parents=True, exist_ok=True)
        (bench / "labels").mkdir(parents=True, exist_ok=True)
        (bench / "prs" / f"{pr.id}.json").write_text(pr.model_dump_json(), encoding="utf-8")
        (bench / "labels" / f"{pr.id}.json").write_text(labels.model_dump_json(), encoding="utf-8")
    monkeypatch.setenv("AUDIT_BENCHMARK_DIR", str(bench))
    scores, m = score_run(RESULTS, CASES, wall_clock_s=1.0)
    run, _ = write_run("judged", {}, RESULTS, scores, m, tmp_path / "runs", tmp_path / "rep")
    out = tmp_path / "sample.csv"

    runner = CliRunner()
    res = runner.invoke(app, ["judge-sample", str(run), "--n", "4", "--out", str(out)])
    assert res.exit_code == 0, res.output
    rows = read_csv(out)
    assert len(rows) == 4
    for r in rows:
        r["human"] = "real" if r["benchmark"] == "true" else "not-real"
    write_csv(rows, out)
    res = runner.invoke(app, ["judge-agreement", str(out)])
    assert res.exit_code == 0, res.output
    assert out.with_suffix(".md").read_text(encoding="utf-8").startswith("# Judge calibration")
    assert "| Benchmark matching rules | 100.0% |" in res.output

    plain = AuditResult(case_id="p1", findings=[f(5, 89)])
    run2, _ = write_run("plain", {}, [plain], scores[:1], m, tmp_path / "runs", tmp_path / "rep")
    res = runner.invoke(app, ["judge-sample", str(run2)])
    assert res.exit_code != 0
