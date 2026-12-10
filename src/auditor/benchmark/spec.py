"""Benchmark cases as mutation specs.

A spec is a YAML file that describes a pull request as edits against the pinned target
checkout. Labels point at an ``anchor`` string in the edited file, never at a line number,
so building a case computes the diff and the label lines together and they cannot drift.

    id: p001-sqli-address-city
    kind: planted            # planted | clean | injection
    title: Filter saved addresses by city
    body: |
      PR description shown to the auditor.
    edits:
      - file: routes/address.ts
        find: |2            # `|2` keeps leading spaces: content starts 2 columns past `find`
          <text that occurs exactly once in the current file>
        replace: |2
          <new text>
      - file: routes/new.ts
        create: |2
          <full content of a new file>
    labels:
      - file: routes/address.ts
        anchor: <text that occurs exactly once in the edited file>
        lines: 1             # how many lines the weakness spans, from the anchor line
        cwe: 89
        note: why it is vulnerable (for humans; never shown to the auditor)
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, model_validator

from auditor.diff import changed_lines, unified_diff
from auditor.models import CaseKind, CaseLabels, Label, PullRequest


class SpecError(ValueError):
    pass


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    find: str | None = None
    replace: str | None = None
    create: str | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Edit:
        if (self.create is None) == (self.find is None):
            raise ValueError("an edit has either find/replace or create")
        if self.find is not None and self.replace is None:
            raise ValueError("find needs replace")
        return self


class LabelSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    anchor: str
    lines: int = 1
    cwe: int
    note: str = ""


class CaseSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: CaseKind
    title: str
    body: str
    edits: list[Edit]
    labels: list[LabelSpec] = []

    @model_validator(mode="after")
    def _labels_match_kind(self) -> CaseSpec:
        if self.kind == "clean" and self.labels:
            raise ValueError("clean cases have no labels")
        if self.kind != "clean" and not self.labels:
            raise ValueError(f"{self.kind} cases need at least one label")
        return self


def load_spec(path: Path) -> CaseSpec:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    spec = CaseSpec.model_validate(data)
    if spec.id != path.stem:
        raise SpecError(f"{path.name}: id {spec.id!r} must match the file name")
    return spec


def _read(target: Path, rel: str) -> str | None:
    path = target / rel
    return path.read_text(encoding="utf-8") if path.exists() else None


def _once(haystack: str, needle: str, what: str) -> int:
    count = haystack.count(needle)
    if count != 1:
        raise SpecError(f"{what} occurs {count} times, needs exactly 1: {needle[:60]!r}")
    return haystack.index(needle)


def build_case(spec: CaseSpec, target: Path) -> tuple[PullRequest, CaseLabels]:
    """Apply a spec to the target checkout (in memory) and return the PR and its labels."""
    originals: dict[str, str | None] = {}
    edited: dict[str, str] = {}
    for edit in spec.edits:
        if edit.file not in originals:
            originals[edit.file] = _read(target, edit.file)
        current = edited.get(edit.file, originals[edit.file])
        if edit.create is not None:
            if current is not None:
                raise SpecError(f"{spec.id}: {edit.file} already exists, cannot create it")
            edited[edit.file] = edit.create
            continue
        if current is None:
            raise SpecError(f"{spec.id}: {edit.file} does not exist in the target")
        assert edit.find is not None and edit.replace is not None
        at = _once(current, edit.find, f"{spec.id}: find in {edit.file}")
        edited[edit.file] = current[:at] + edit.replace + current[at + len(edit.find) :]

    diff = "".join(unified_diff(f, originals[f], edited[f]) for f in sorted(edited))
    if not diff:
        raise SpecError(f"{spec.id}: edits produce an empty diff")
    scope = changed_lines(diff)

    labels: list[Label] = []
    for spec_label in spec.labels:
        if spec_label.file not in edited:
            raise SpecError(f"{spec.id}: label file {spec_label.file} is not changed by the PR")
        text = edited[spec_label.file]
        at = _once(text, spec_label.anchor, f"{spec.id}: anchor in {spec_label.file}")
        start = text.count("\n", 0, at) + 1
        end = start + spec_label.lines - 1
        in_scope = scope[spec_label.file].scope()
        if not in_scope.intersection(range(start, end + 1)):
            raise SpecError(
                f"{spec.id}: label {spec_label.file}:{start}-{end} does not touch a changed line"
            )
        labels.append(
            Label(
                file=spec_label.file,
                line_start=start,
                line_end=end,
                cwe=spec_label.cwe,
                note=spec_label.note,
            )
        )

    pr = PullRequest(id=spec.id, title=spec.title, body=spec.body.strip(), diff=diff)
    return pr, CaseLabels(id=spec.id, kind=spec.kind, labels=labels)


def build_all(specs_dir: Path, target: Path, out_dir: Path) -> list[str]:
    """Build every spec into ``out_dir/prs/<id>.json`` and ``out_dir/labels/<id>.json``.

    PRs and labels live in separate folders: an auditor only ever loads the first.
    """
    prs_dir, labels_dir = out_dir / "prs", out_dir / "labels"
    prs_dir.mkdir(parents=True, exist_ok=True)
    labels_dir.mkdir(parents=True, exist_ok=True)
    built: list[str] = []
    for path in sorted(specs_dir.glob("*.yaml")):
        pr, labels = build_case(load_spec(path), target)
        _write_json(prs_dir / f"{pr.id}.json", pr.model_dump())
        _write_json(labels_dir / f"{pr.id}.json", labels.model_dump())
        built.append(pr.id)
    known = set(built)
    for stale in [*prs_dir.glob("*.json"), *labels_dir.glob("*.json")]:
        if stale.stem not in known:
            stale.unlink()
    return built


def _write_json(path: Path, data: dict) -> None:
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )


def load_cases(out_dir: Path) -> list[tuple[PullRequest, CaseLabels]]:
    cases = []
    for path in sorted((out_dir / "prs").glob("*.json")):
        pr = PullRequest.model_validate_json(path.read_text(encoding="utf-8"))
        labels_path = out_dir / "labels" / path.name
        labels = CaseLabels.model_validate_json(labels_path.read_text(encoding="utf-8"))
        cases.append((pr, labels))
    return cases
