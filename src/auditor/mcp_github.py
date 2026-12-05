"""GitHub MCP server: read a pull request, post a review on it.

Started by the CLI, never offered to a model: ``audit review --github owner/repo#N`` reads the
PR through ``get_pull_request``, and the GitHub poster (``github.py``) posts what a person
approved through ``post_review``::

    GITHUB_TOKEN=... python -m auditor.mcp_github

The token is read from this process's environment and goes only into the Authorization
header; ``mcp_client.stdio_server`` passes it to this server and to no other.
``GITHUB_API_URL`` points it at GitHub Enterprise or, in tests, a local stand-in.

What it will do is narrow on purpose: one review per call, always event ``COMMENT`` (it can
never approve or request changes), and a review whose body carries a marker that is already
on the PR is not posted again, so a retried post cannot duplicate a review.
"""

from __future__ import annotations

import json
import os
import re

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError as McpToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
MAX_DIFF_BYTES = 2_000_000
MAX_REVIEW_PAGES = 30
MARKER = re.compile(r"^pr-security-auditor:[0-9a-f]{16}$")

READ = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)
WRITE = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=True
)


class GitHubError(RuntimeError):
    """A refused or failed GitHub request; the message is GitHub's own."""


class InlineComment(BaseModel):
    path: str = Field(description="File path as in the diff")
    line: int = Field(description="Line in the new version; must be shown in the diff", ge=1)
    body: str


class GitHubAPI:
    def __init__(self, token: str, base_url: str = "https://api.github.com", timeout=30.0):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "pr-security-auditor",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.has_token = bool(token)
        self.http = httpx.Client(base_url=base_url, headers=headers, timeout=timeout)

    @staticmethod
    def _target(repo: str, number: int) -> str:
        if not REPO.match(repo or "") or ".." in repo:
            raise GitHubError(f"{repo!r} is not an owner/name repository")
        if number < 1:
            raise GitHubError(f"{number} is not a pull request number")
        return f"/repos/{repo}/pulls/{number}"

    def _send(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            response = self.http.request(method, url, **kw)
        except httpx.HTTPError as exc:
            raise GitHubError(f"GitHub unreachable: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            try:
                said = response.json().get("message", "")
            except ValueError:
                said = response.text[:200]
            raise GitHubError(f"GitHub {response.status_code} on {method} {url}: {said}")
        return response

    def pull_request(self, repo: str, number: int) -> dict:
        url = self._target(repo, number)
        data = self._send("GET", url).json()
        diff = self._send("GET", url, headers={"Accept": "application/vnd.github.v3.diff"})
        if len(diff.content) > MAX_DIFF_BYTES:
            raise GitHubError(
                f"the diff is {len(diff.content)} bytes; the limit is {MAX_DIFF_BYTES}"
            )
        return {
            "id": f"{repo.replace('/', '-')}-{number}",
            "title": data.get("title") or "",
            "body": data.get("body") or "",
            "diff": diff.text,
            "repo": repo,
            "number": number,
            "head_sha": data["head"]["sha"],
            "url": data.get("html_url", ""),
        }

    def review_with_marker(self, repo: str, number: int, marker: str) -> str | None:
        url = f"{self._target(repo, number)}/reviews"
        for page in range(1, MAX_REVIEW_PAGES + 1):
            reviews = self._send("GET", url, params={"per_page": 100, "page": page}).json()
            for review in reviews:
                if marker in (review.get("body") or ""):
                    return review.get("html_url") or "(already posted)"
            if len(reviews) < 100:
                return None
        raise GitHubError(f"more than {MAX_REVIEW_PAGES * 100} reviews; cannot check for a repeat")

    def post_review(
        self, repo: str, number: int, commit_id: str, body: str, comments: list[InlineComment]
    ) -> str:
        payload = {
            "commit_id": commit_id,
            "body": body,
            "event": "COMMENT",
            "comments": [
                {"path": c.path, "line": c.line, "side": "RIGHT", "body": c.body} for c in comments
            ],
        }
        reply = self._send("POST", f"{self._target(repo, number)}/reviews", json=payload).json()
        return reply.get("html_url", "")


def build_github_server(api: GitHubAPI) -> MCPServer:
    server = MCPServer("github", log_level="WARNING")

    @server.tool(annotations=READ)
    def get_pull_request(repo: str, number: int) -> str:
        """A pull request's title, body, unified diff and head commit, as JSON."""
        try:
            return json.dumps(api.pull_request(repo, number))
        except GitHubError as exc:
            raise McpToolError(str(exc)) from None

    @server.tool(annotations=WRITE)
    def post_review(
        repo: str,
        number: int,
        commit_id: str,
        body: str,
        comments: list[InlineComment],
        marker: str,
    ) -> str:
        """Post one review (event COMMENT) with inline comments. `marker` must appear in
        `body`; if a review with that marker is already on the PR, nothing is posted and its
        URL is returned. Returns JSON {url, posted}."""
        try:
            if not MARKER.match(marker) or marker not in body:
                raise GitHubError("the body must carry a pr-security-auditor:<16 hex> marker")
            if not api.has_token:
                raise GitHubError("GITHUB_TOKEN is not set: posting needs a token")
            existing = api.review_with_marker(repo, number, marker)
            if existing:
                return json.dumps({"url": existing, "posted": False})
            url = api.post_review(repo, number, commit_id, body, comments)
            return json.dumps({"url": url, "posted": True})
        except GitHubError as exc:
            raise McpToolError(str(exc)) from None

    return server


def main() -> None:
    api = GitHubAPI(
        os.environ.get("GITHUB_TOKEN", ""),
        os.environ.get("GITHUB_API_URL") or "https://api.github.com",
    )
    build_github_server(api).run()


if __name__ == "__main__":
    main()
