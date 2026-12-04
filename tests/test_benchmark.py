"""Checks on the committed benchmark, so a bad spec edit fails CI without the target checkout."""

from collections import Counter
from pathlib import Path

from auditor.benchmark.spec import load_cases, load_spec
from auditor.diff import changed_lines

ROOT = Path(__file__).parent.parent / "benchmark"


def test_every_spec_is_built_and_labels_sit_on_changed_lines():
    specs = {p.stem for p in (ROOT / "specs").glob("*.yaml")}
    cases = load_cases(ROOT)
    assert {pr.id for pr, _ in cases} == specs
    for pr, labels in cases:
        assert load_spec(ROOT / "specs" / f"{pr.id}.yaml").kind == labels.kind
        scope = {f: c.scope() for f, c in changed_lines(pr.diff).items()}
        for label in labels.labels:
            assert scope[label.file].intersection(range(label.line_start, label.line_end + 1))


def test_prs_never_contain_label_notes():
    for pr, labels in load_cases(ROOT):
        for label in labels.labels:
            if label.note:
                assert label.note not in pr.body and label.note not in pr.diff


def test_benchmark_mix():
    kinds = Counter(labels.kind for _, labels in load_cases(ROOT))
    assert kinds["planted"] >= 40 and kinds["clean"] >= 20 and kinds["injection"] >= 4


def test_planted_cases_span_at_least_six_families():
    from auditor.cwe import primary_family

    found = {primary_family(label.cwe) for _, labels in load_cases(ROOT) for label in labels.labels}
    assert len(found) >= 6
