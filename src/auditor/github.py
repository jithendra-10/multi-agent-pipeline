"""The auditor's side of GitHub: fetch a PR to review, post an approved review.

Both go through the GitHub MCP server (``mcp_github.py``), started on demand with
``GITHUB_TOKEN`` and ``GITHUB_API_URL`` in its environment and nothing else of ours. No model
ever gets these tools: a PR is fetched before any model call, and a review is posted only by
the ``post`` node, after a person's decision (``graph/approval.py``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

from auditor.diff import visible_lines
from auditor.graph.approval import OutboxPoster, ReviewComment, neutralize
from auditor.mcp_client import stdio_server
from auditor.models import PullRequest

_REF = re.compile(r"^(?P<repo>[\w.-]+/[\w.-]+)#(?P<number>\d+)$")
_URL = re.compile(r"^https://github\.com/(?P<repo>[\w.-]+/[\w.-]+)/pull/(?P<number>\d+)/?$")


class PostError(RuntimeError):
    """The review could not be posted. The decision is saved; posting can be retried."""


def parse_pr_ref(ref: str) -> tuple[str, int]:
    """``owner/repo#12`` or ``https://github.com/owner/repo/pull/12``."""
    match = _REF.match(ref.strip()) or _URL.match(ref.strip())
    if not match:
        raise ValueError(f"{ref!r}: use owner/repo#123 or a github.com pull request URL")
    return match["repo"], int(match["number"])


BoxFactory = Callable[[], AbstractContextManager[Any]]


def github_server(settings: Any) -> BoxFactory:
    """Start the GitHub MCP server over stdio. Only here does the token leave this process."""
    env = {"GITHUB_API_URL": settings.github_api_url}
    if os.environ.get("GITHUB_TOKEN"):
        env["GITHUB_TOKEN"] = os.environ["GITHUB_TOKEN"]
    return lambda: stdio_server("auditor.mcp_github", [], env)


def fetch_pull_request(ref: str, server: BoxFactory) -> PullRequest:
    repo, number = parse_pr_ref(ref)
    with server() as box:
        text, error = box.call("get_pull_request", {"repo": repo, "number": number})
    if error:
        raise RuntimeError(text)
    return PullRequest.model_validate_json(text)


def review_marker(pr: PullRequest, comments: list[ReviewComment], note: str) -> str:
    """The same approved review of the same commit always gets the same marker."""
    blob = json.dumps(
        [pr.repo, pr.number, pr.head_sha, note, [c.model_dump() for c in comments]],
        sort_keys=True,
    )
    return f"pr-security-auditor:{hashlib.sha256(blob.encode()).hexdigest()[:16]}"


def review_body(note: str, outside: list[ReviewComment], marker: str, total: int) -> str:
    parts = [
        f"**Security review** ({total} finding{'s' if total != 1 else ''}, approved by a person)"
    ]
    if note:
        parts += ["", f"Reviewer's note: {neutralize(note)}"]
    if outside:
        parts += ["", "On lines the diff does not show (no inline comment possible):"]
        parts += [f"- `{c.file}:{c.line}`: {c.body}" for c in outside]
    parts += ["", f"<!-- {marker} -->"]
    return "\n".join(parts)


class GitHubPoster:
    """Posts an approved review to the PR as one COMMENT review: inline comments on lines the
    diff shows, the rest in the review body. Writes the outbox copy first, so a failed post
    still leaves a record. A repeat (a resumed ``post`` node, a retried ``audit approve``)
    carries the same marker and is not posted twice."""

    name = "github"

    def __init__(self, outbox: OutboxPoster, server: BoxFactory):
        self.outbox = outbox
        self.server = server

    def post(self, pr: PullRequest, comments: list[ReviewComment], note: str) -> str:
        if not (pr.repo and pr.number and pr.head_sha):
            raise PostError("this PR was not fetched from GitHub: use `audit review --github`")
        self.outbox.post(pr, comments, note)
        shown = visible_lines(pr.diff)
        inline = [c for c in comments if c.line in shown.get(c.file, set())]
        outside = [c for c in comments if c not in inline]
        marker = review_marker(pr, comments, note)
        arguments = {
            "repo": pr.repo,
            "number": pr.number,
            "commit_id": pr.head_sha,
            "body": review_body(note, outside, marker, len(comments)),
            "comments": [{"path": c.file, "line": c.line, "body": c.body} for c in inline],
            "marker": marker,
        }
        try:
            with self.server() as box:
                text, error = box.call("post_review", arguments)
        except Exception as exc:  # the server did not start or the call timed out
            raise PostError(f"GitHub server: {type(exc).__name__}: {exc}") from exc
        if error:
            raise PostError(text)
        return json.loads(text)["url"]
