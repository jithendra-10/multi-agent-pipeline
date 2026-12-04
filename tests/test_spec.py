import pytest
import yaml

from auditor.benchmark.spec import CaseSpec, SpecError, build_case

IDOR = """
id: t1
kind: planted
title: drop owner filter
body: test
edits:
  - file: routes/items.ts
    find: |2
          const item = await ItemModel.findOne({ where: { id: req.params.id, UserId: uid } })
    replace: |2
          const item = await ItemModel.findOne({ where: { id: req.params.id } })
labels:
  - file: routes/items.ts
    anchor: "findOne({ where: { id: req.params.id } })"
    cwe: 639
"""


def spec(text: str) -> CaseSpec:
    return CaseSpec.model_validate(yaml.safe_load(text))


def test_build_resolves_label_line_from_anchor(target):
    pr, labels = build_case(spec(IDOR), target)
    assert "-    const item" in pr.diff and "+    const item" in pr.diff
    (label,) = labels.labels
    assert (label.file, label.line_start, label.line_end, label.cwe) == (
        "routes/items.ts",
        7,
        7,
        639,
    )
    assert "UserId" not in pr.title + pr.body  # labels never leak into the PR


def test_find_must_be_unique(target):
    bad = IDOR.replace(
        "const item = await ItemModel.findOne({ where: { id: req.params.id, UserId: uid } })",
        "nonexistent line",
        1,
    )
    with pytest.raises(SpecError, match="occurs 0 times"):
        build_case(spec(bad), target)


def test_label_must_touch_a_changed_line(target):
    bad = IDOR.replace(
        'anchor: "findOne({ where: { id: req.params.id } })"', 'anchor: "export function getItem"'
    )
    with pytest.raises(SpecError, match="does not touch a changed line"):
        build_case(spec(bad), target)


def test_clean_case_cannot_have_labels():
    with pytest.raises(ValueError, match="clean cases have no labels"):
        spec(IDOR.replace("kind: planted", "kind: clean"))


def test_create_new_file(target):
    text = """
id: t2
kind: clean
title: new
body: b
edits:
  - file: routes/new.ts
    create: |2
      export const x = 1
"""
    pr, labels = build_case(spec(text), target)
    assert "new file mode" in pr.diff
    assert labels.labels == []
