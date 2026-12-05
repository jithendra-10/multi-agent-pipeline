"""Human approval before anything is written to a pull request.

``audit review`` runs the graph with two extra nodes after ``merge``::

    merge -> approve (pauses: LangGraph interrupt) -> post -> END

The run stops at ``approve`` with the draft comments saved in the checkpoint, and the
process exits. Nothing is posted until a person resumes the thread with a decision
(``audit approve``): all comments, a chosen subset, or none. ``post`` is the only node that
writes anywhere, and the graph reaches it only through that decision.

The comments come from models that read an untrusted PR, so they are rendered defensively:
``@mentions`` are broken up so a comment cannot ping people, and HTML is escaped.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel

from auditor.models import Finding, PullRequest

_MENTION = re.compile(r"@(?=[A-Za-z0-9_-])")


class ReviewComment(BaseModel):
    file: str
    line: int
    body: str


class Decision(BaseModel):
    action: Literal["approve", "reject"]
    selected: list[int] = []  # 1-based comment numbers to post (approve only)
    note: str = ""


def neutralize(text: str) -> str:
    """Escape HTML and break ``@mentions`` (a zero-width space after the ``@``)."""
    return _MENTION.sub("@​", html.escape(text, quote=False))


def render_comment(finding: Finding) -> ReviewComment:
    body = (
        f"**{finding.severity.upper()} · CWE-{finding.cwe}: {neutralize(finding.title)}**\n\n"
        f"{neutralize(finding.reasoning)}"
    )
    return ReviewComment(file=finding.file, line=finding.line, body=body)


def draft(pr: PullRequest, findings: list[Finding]) -> dict:
    """What the person sees while the run is paused (the interrupt payload)."""
    return {
        "pr": pr.id,
        "title": pr.title,
        "comments": [render_comment(f).model_dump() for f in findings],
    }


def chosen(comments: list[ReviewComment], decision: Decision) -> list[ReviewComment]:
    if decision.action != "approve":
        return []
    wanted = set(decision.selected)
    return [c for i, c in enumerate(comments, start=1) if i in wanted]


class Poster(Protocol):
    """Where approved comments go. M5 adds a GitHub poster behind the GitHub MCP server."""

    name: str

    def post(self, pr: PullRequest, comments: list[ReviewComment], note: str) -> str: ...


class OutboxPoster:
    """Writes the approved review to ``<dir>/<pr id>.md`` and ``.json``. Writing the same
    review twice gives the same files, so a resume that repeats ``post`` is harmless."""

    name = "outbox"

    def __init__(self, directory: Path):
        self.directory = directory

    def post(self, pr: PullRequest, comments: list[ReviewComment], note: str) -> str:
        self.directory.mkdir(parents=True, exist_ok=True)
        md = self.directory / f"{pr.id}.md"
        parts = [f"# Security review: {neutralize(pr.title)}", ""]
        if note:
            parts += [f"_Reviewer's note: {neutralize(note)}_", ""]
        for c in comments:
            parts += [f"### `{c.file}:{c.line}`", "", c.body, ""]
        md.write_text("\n".join(parts), encoding="utf-8", newline="\n")
        payload = {"pr": pr.id, "note": note, "comments": [c.model_dump() for c in comments]}
        md.with_suffix(".json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        return str(md)
