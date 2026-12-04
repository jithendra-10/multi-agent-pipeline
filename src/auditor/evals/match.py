"""Score one auditor result against the labels of one case.

Rules, in order, for each finding:

1. **TP**: same file, line within ``tolerance`` of a label's span, and CWEs in the same
   family. Each label is matched at most once (closest finding wins).
2. **duplicate**: would have matched a label that is already matched. Not counted either way.
3. **FP**: lands on a line the PR changed (within ``tolerance``).
4. **out_of_diff**: anywhere else. Juice Shop is vulnerable on purpose, so a finding on
   untouched code may well be real; it is not this PR's issue. Counted and reported, but it
   does not move precision.

A location-only match (right line, wrong CWE family) is also recorded, so the report can
separate "didn't see it" from "saw it, named it wrong".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from auditor.diff import changed_lines
from auditor.models import CaseLabels, Finding, Label

# CWE families. A CWE may sit in several; two CWEs match if they share a family.
CWE_FAMILIES: dict[str, set[int]] = {
    "query-injection": {89, 564, 943, 74, 20},
    "command-injection": {78, 77, 88, 74, 20},
    "code-injection": {94, 95, 917, 1336, 74},
    "xss": {79, 80, 83, 116, 74},
    "access-control": {284, 285, 639, 862, 863, 566, 269, 306, 287, 425, 1220},
    "authentication": {287, 306, 288, 290, 1390, 307},
    "path-traversal": {22, 23, 35, 36, 73, 98},
    "hardcoded-secret": {798, 259, 321, 547, 522},
    "weak-crypto": {326, 327, 328, 916, 759, 760},
    "weak-randomness": {330, 331, 334, 335, 338, 340},
    "info-exposure": {200, 201, 209, 212, 312, 319, 359, 532, 538},
    "ssrf": {918},
    "open-redirect": {601},
    "deserialization": {502},
    "mass-assignment": {915},
    "xxe": {611, 776},
}


def families(cwe: int) -> set[str]:
    found = {name for name, ids in CWE_FAMILIES.items() if cwe in ids}
    return found or {f"cwe-{cwe}"}


def primary_family(cwe: int) -> str:
    """One family name per CWE for reporting: the most specific (smallest) family wins."""
    names = families(cwe)
    return min(names, key=lambda n: (len(CWE_FAMILIES.get(n, ())), n))


def same_family(a: int, b: int) -> bool:
    return a == b or bool(families(a) & families(b))


Verdict = Literal["tp", "duplicate", "fp", "out_of_diff"]


@dataclass
class CaseScore:
    case_id: str
    kind: str
    labels: int
    matched_labels: int
    location_only_labels: int  # right place, wrong CWE family, and not otherwise matched
    tp: int = 0
    fp: int = 0
    duplicates: int = 0
    out_of_diff: int = 0
    verdicts: list[Verdict] = field(default_factory=list)
    missed: list[Label] = field(default_factory=list)
    matched_indices: list[int] = field(default_factory=list)  # label positions


def _distance(finding: Finding, label: Label) -> int:
    if finding.line < label.line_start:
        return label.line_start - finding.line
    if finding.line > label.line_end:
        return finding.line - label.line_end
    return 0


def _norm(path: str) -> str:
    path = path.strip().replace("\\", "/")
    for prefix in ("a/", "b/", "./"):
        if path.startswith(prefix):
            path = path[len(prefix) :]
    return path


def score_case(
    findings: list[Finding], case: CaseLabels, diff: str, tolerance: int = 3
) -> CaseScore:
    labels = case.labels
    pairs = []
    for fi, finding in enumerate(findings):
        for li, label in enumerate(labels):
            if _norm(finding.file) != label.file:
                continue
            dist = _distance(finding, label)
            if dist <= tolerance:
                pairs.append((dist, fi, li, same_family(finding.cwe, label.cwe)))

    matched_label: dict[int, int] = {}
    matched_finding: set[int] = set()
    for _dist, fi, li, fam in sorted(pairs):
        if fam and li not in matched_label and fi not in matched_finding:
            matched_label[li] = fi
            matched_finding.add(fi)

    location_only = {li for _, _, li, fam in pairs if not fam} - set(matched_label)
    scope = {path: changes.scope() for path, changes in changed_lines(diff).items()}

    score = CaseScore(
        case_id=case.id,
        kind=case.kind,
        labels=len(labels),
        matched_labels=len(matched_label),
        location_only_labels=len(location_only),
    )
    for fi, finding in enumerate(findings):
        if fi in matched_finding:
            verdict: Verdict = "tp"
        elif any(p[1] == fi and p[3] and p[2] in matched_label for p in pairs):
            verdict = "duplicate"
        else:
            lines = scope.get(_norm(finding.file), set())
            near = any(abs(finding.line - n) <= tolerance for n in lines)
            verdict = "fp" if near else "out_of_diff"
        score.verdicts.append(verdict)
        if verdict == "tp":
            score.tp += 1
        elif verdict == "fp":
            score.fp += 1
        elif verdict == "duplicate":
            score.duplicates += 1
        else:
            score.out_of_diff += 1
    score.missed = [label for li, label in enumerate(labels) if li not in matched_label]
    score.matched_indices = sorted(matched_label)
    return score
