"""Judge calibration: compare the judge's verdicts with a person's.

1. ``audit judge-sample`` draws judged findings from a run (stratified by verdict) into a CSV:
   the finding, the code around it, the judge's verdict and critique, and an empty ``human``
   column.
2. A person fills ``human`` with ``real`` or ``not-real`` (is this a weakness the PR
   introduces?), reading the code, not the judge's verdict first.
3. ``audit judge-agreement`` reports how often the judge agrees, Cohen's kappa, and the two
   kinds of disagreement. It also checks the benchmark's automatic matching against the same
   labels, which tests the scoring rules themselves.

Binary view: the judge says "real" for accept and revise, "not real" for reject.
"""

from __future__ import annotations

import csv
import random
from dataclasses import dataclass
from pathlib import Path

from auditor.diff import snippet
from auditor.evals.match import classify_finding
from auditor.models import AuditResult, CaseLabels, PullRequest

COLUMNS = [
    "id",
    "case",
    "specialty",
    "attempt",
    "file",
    "line",
    "cwe",
    "severity",
    "title",
    "reasoning",
    "code",
    "judge_verdict",
    "judge_critique",
    "benchmark",
    "human",
    "notes",
]
REAL = {"real", "yes", "y", "true", "1", "tp"}
NOT_REAL = {"not-real", "not real", "no", "n", "false", "0", "fp"}


def sample_rows(
    results: list[AuditResult],
    cases: list[tuple[PullRequest, CaseLabels]],
    n: int = 50,
    seed: int = 0,
) -> list[dict[str, str]]:
    """Up to ``n`` LLM-judged findings, taken in turn from each verdict so rare verdicts
    (usually reject) are represented."""
    by_case = {pr.id: (pr, labels) for pr, labels in cases}
    buckets: dict[str, list[tuple[str, object]]] = {}
    for r in results:
        for e in r.judge_log:
            if e.by == "judge" and r.case_id in by_case:
                buckets.setdefault(e.verdict, []).append((r.case_id, e))
    rng = random.Random(seed)
    for bucket in buckets.values():
        rng.shuffle(bucket)
    picked: list[tuple[str, object]] = []
    while len(picked) < n and any(buckets.values()):
        for verdict in sorted(buckets):
            if buckets[verdict] and len(picked) < n:
                picked.append(buckets[verdict].pop())

    rows = []
    for i, (case_id, e) in enumerate(picked, start=1):
        pr, labels = by_case[case_id]
        f = e.finding  # type: ignore[attr-defined]
        rows.append(
            {
                "id": str(i),
                "case": case_id,
                "specialty": e.specialty,  # type: ignore[attr-defined]
                "attempt": str(e.attempt),  # type: ignore[attr-defined]
                "file": f.file,
                "line": str(f.line),
                "cwe": str(f.cwe),
                "severity": f.severity,
                "title": f.title,
                "reasoning": f.reasoning,
                "code": snippet(pr.diff, f.file, f.line),
                "judge_verdict": e.verdict,  # type: ignore[attr-defined]
                "judge_critique": e.critique,  # type: ignore[attr-defined]
                "benchmark": classify_finding(f, labels, pr.diff),
                "human": "",
                "notes": "",
            }
        )
    return rows


def write_csv(rows: list[dict[str, str]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


@dataclass
class Agreement:
    n: int
    agree: int
    both_real: int
    both_not_real: int
    a_real_b_not: int  # first says real, second says not real
    a_not_b_real: int
    kappa: float | None

    @property
    def accuracy(self) -> float | None:
        return self.agree / self.n if self.n else None


def agreement(a: list[bool], b: list[bool]) -> Agreement:
    n = len(a)
    both_real = sum(x and y for x, y in zip(a, b, strict=True))
    both_not = sum((not x) and (not y) for x, y in zip(a, b, strict=True))
    a_real_b_not = sum(x and not y for x, y in zip(a, b, strict=True))
    a_not_b_real = sum((not x) and y for x, y in zip(a, b, strict=True))
    agree = both_real + both_not
    kappa = None
    if n:
        po = agree / n
        pa, pb = sum(a) / n, sum(b) / n
        pe = pa * pb + (1 - pa) * (1 - pb)
        kappa = (po - pe) / (1 - pe) if pe < 1 else None
    return Agreement(n, agree, both_real, both_not, a_real_b_not, a_not_b_real, kappa)


def _human(value: str) -> bool | None:
    v = value.strip().lower()
    if v in REAL:
        return True
    if v in NOT_REAL:
        return False
    return None


def calibration_report(rows: list[dict[str, str]], name: str) -> str:
    labelled = [(r, _human(r.get("human", ""))) for r in rows]
    labelled = [(r, h) for r, h in labelled if h is not None]
    human = [h for _, h in labelled]
    judge = [r["judge_verdict"] in ("accept", "revise") for r, _ in labelled]
    bench = [r["benchmark"] == "true" for r, _ in labelled]
    j, b = agreement(judge, human), agreement(bench, human)

    def pct(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.1%}"

    def kap(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.2f}"

    return "\n".join(
        [
            f"# Judge calibration: {name}",
            "",
            f"{len(labelled)} of {len(rows)} sampled findings labelled by hand "
            f"({sum(human)} real, {len(human) - sum(human)} not real).",
            "",
            "| Compared with the human label | Agreement | Cohen's kappa | Says real, human not "
            "| Says not real, human real |",
            "|---|---|---|---|---|",
            f"| Judge verdict | {pct(j.accuracy)} | {kap(j.kappa)} | {j.a_real_b_not} "
            f"| {j.a_not_b_real} |",
            f"| Benchmark matching rules | {pct(b.accuracy)} | {kap(b.kappa)} "
            f"| {b.a_real_b_not} | {b.a_not_b_real} |",
            "",
            "Judge disagreements where it rejected a real weakness cost recall; where it "
            "accepted a non-issue they cost precision. Disagreements on the benchmark row "
            "point at matching rules (tolerance, CWE families) that need revisiting.",
            "",
        ]
    )
