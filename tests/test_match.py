from auditor.cwe import primary_family, same_family
from auditor.diff import unified_diff
from auditor.evals.match import score_case
from auditor.models import CaseLabels, Finding, Label

OLD = "".join(f"line{i}\n" for i in range(1, 41))
NEW = OLD.replace("line10\n", "vuln10\n").replace("line30\n", "edit30\n")
DIFF = unified_diff("app.ts", OLD, NEW)
CASE = CaseLabels(
    id="c", kind="planted", labels=[Label(file="app.ts", line_start=10, line_end=10, cwe=89)]
)


def f(line: int, cwe: int = 89, file: str = "app.ts") -> Finding:
    return Finding(file=file, line=line, cwe=cwe, severity="high", title="t", reasoning="r")


def test_cwe_families():
    assert same_family(89, 943)  # SQL and NoSQL injection
    assert same_family(639, 862)  # IDOR and missing authorization
    assert not same_family(89, 79)
    assert same_family(12345, 12345)
    assert primary_family(89) == "query-injection"


def test_exact_hit_within_tolerance_and_wrong_family():
    assert score_case([f(12)], CASE, DIFF).tp == 1
    far = score_case([f(14)], CASE, DIFF)
    assert far.tp == 0 and far.missed
    wrong = score_case([f(10, cwe=79)], CASE, DIFF)
    assert wrong.tp == 0 and wrong.fp == 1 and wrong.location_only_labels == 1


def test_duplicates_fp_and_out_of_diff():
    score = score_case([f(10), f(11), f(30, cwe=79), f(1, cwe=79)], CASE, DIFF)
    assert score.verdicts == ["tp", "duplicate", "fp", "out_of_diff"]
    assert (score.tp, score.duplicates, score.fp, score.out_of_diff) == (1, 1, 1, 1)
    assert score.matched_indices == [0]


def test_path_prefixes_are_normalised():
    assert score_case([f(10, file="b/app.ts")], CASE, DIFF).tp == 1


def test_closest_finding_wins_the_label():
    score = score_case([f(13), f(10)], CASE, DIFF)
    assert score.verdicts == ["duplicate", "tp"]
