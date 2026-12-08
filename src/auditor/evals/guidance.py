"""Does the guidance server find the right cheat sheet? Measured without a model.

Each labelled weakness of the benchmark asks the guidance server one question: the label's
note, a one-sentence description of the bug as a reviewer would put it. A hit is any cheat
sheet that ``evals/guidance/relevance.yaml`` lists for one of the label's CWE families; that
file was written before the first run. The score is the rank of the first hit: hit@1, hit@3,
hit@k and MRR, overall and per family.

What it does not measure: whether a model asks good questions or uses what comes back. That
needs API runs.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from auditor.cwe import families
from auditor.models import CaseLabels, PullRequest

DOC_LINE = re.compile(r"^doc: (\S+) \(", re.M)


class Relevance(BaseModel):
    source: str
    families: dict[str, list[str]]

    @classmethod
    def load(cls, path: Path) -> Relevance:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def relevant(self, cwe: int) -> set[str]:
        return {doc for f in families(cwe) for doc in self.families.get(f, [])}


class Query(BaseModel):
    case: str
    cwe: int
    families: list[str]
    query: str
    docs: list[str]  # what the server returned, best first
    rank: int | None  # 1-based rank of the first relevant doc; None if none in the top k


class Score(BaseModel):
    queries: int
    hit_at_1: float
    hit_at_3: float
    hit_at_k: float
    mrr: float


def score(rows: list[Query]) -> Score:
    n = len(rows)

    def share(cut: int) -> float:
        return sum(1 for r in rows if r.rank is not None and r.rank <= cut) / n

    return Score(
        queries=n,
        hit_at_1=share(1),
        hit_at_3=share(3),
        hit_at_k=sum(1 for r in rows if r.rank is not None) / n,
        mrr=sum(1 / r.rank for r in rows if r.rank) / n,
    )


def run(
    search: Any, cases: list[tuple[PullRequest, CaseLabels]], relevance: Relevance, k: int = 5
) -> list[Query]:
    """``search`` is a tool box (``call(name, arguments) -> (text, is_error)``)."""
    rows = []
    for _, labels in cases:
        for label in labels.labels:
            if not label.note:
                continue
            want = relevance.relevant(label.cwe)
            if not want:
                raise ValueError(f"{labels.id}: no cheat sheet listed for CWE-{label.cwe}")
            text, error = search.call("search_docs", {"query": label.note, "k": k})
            if error:
                raise RuntimeError(f"search_docs failed for {labels.id}: {text}")
            docs = DOC_LINE.findall(text)
            rank = next((i for i, d in enumerate(docs, 1) if d in want), None)
            rows.append(
                Query(
                    case=labels.id,
                    cwe=label.cwe,
                    families=sorted(families(label.cwe)),
                    query=label.note,
                    docs=docs,
                    rank=rank,
                )
            )
    if not rows:
        raise ValueError("no labelled weaknesses with notes")
    return rows


def by_family(rows: list[Query]) -> dict[str, Score]:
    groups: dict[str, list[Query]] = defaultdict(list)
    for r in rows:
        for f in r.families:
            groups[f].append(r)
    return {f: score(groups[f]) for f in sorted(groups)}


def report(rows: list[Query], k: int, meta: dict[str, str]) -> str:
    total = score(rows)
    lines = [
        "# Guidance retrieval check",
        "",
        *(f"- {key}: {value}" for key, value in meta.items()),
        f"- queries: {total.queries} (one per labelled weakness; the query is its note)",
        "",
        f"| scope | queries | hit@1 | hit@3 | hit@{k} | MRR |",
        "|---|---:|---:|---:|---:|---:|",
    ]

    def row(name: str, s: Score) -> str:
        return (
            f"| {name} | {s.queries} | {s.hit_at_1:.2f} | {s.hit_at_3:.2f} "
            f"| {s.hit_at_k:.2f} | {s.mrr:.2f} |"
        )

    lines.append(row("**all**", total))
    lines += [row(f, s) for f, s in by_family(rows).items()]
    misses = [r for r in rows if r.rank is None]
    lines += ["", f"## Misses ({len(misses)})", ""]
    lines += [
        f"- {r.case} CWE-{r.cwe}: got {', '.join(r.docs[:3]) or 'nothing'}" for r in misses
    ] or ["none"]
    return "\n".join(lines) + "\n"
