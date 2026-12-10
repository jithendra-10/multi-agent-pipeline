import json
import re

import pytest
from typer.testing import CliRunner

from auditor.cli import app
from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.github import (
    GitHubPoster,
    PostError,
    fetch_pull_request,
    github_server,
    parse_pr_ref,
    review_marker,
)
from auditor.graph.approval import OutboxPoster, ReviewComment
from auditor.mcp_client import McpToolBox
from auditor.mcp_github import GitHubAPI, build_github_server
from auditor.models import CaseLabels, Label, PullRequest
from auditor.sim import SimClient

OLD = "".join(f"l{i}\n" for i in range(1, 41))
NEW = OLD.replace("l5\n", "db.query(q)\n").replace("l30\n", "eval(x)\n")
DIFF = unified_diff("src/a.ts", OLD, NEW)
SHA = "a" * 40


class FakeGitHub:
    """Just enough of the REST API: one PR, its reviews, posting a review."""

    def __init__(self, reviews=None, fail_posts=0):
        self.reviews = list(reviews or [])
        self.posted = []
        self.fail_posts = fail_posts

    def __call__(self, method, path, headers, body):
        if not path.startswith("/repos/acme/shop/pulls/7"):
            return 404, {"message": "Not Found"}
        if method == "GET" and path == "/repos/acme/shop/pulls/7":
            if headers.get("accept") == "application/vnd.github.v3.diff":
                return 200, DIFF
            pr = {"title": "Add search", "body": None, "head": {"sha": SHA}}
            return 200, pr | {"html_url": "https://github.com/acme/shop/pull/7"}
        if method == "GET" and path.startswith("/repos/acme/shop/pulls/7/reviews"):
            return 200, self.reviews
        if method == "POST" and path == "/repos/acme/shop/pulls/7/reviews":
            if "authorization" not in headers:
                return 401, {"message": "Requires authentication"}
            if self.fail_posts:
                self.fail_posts -= 1
                return 502, {"message": "Server Error"}
            n = len(self.reviews) + 1
            url = f"https://github.com/acme/shop/pull/7#pullrequestreview-{n}"
            self.reviews.append({"body": body["body"], "html_url": url})
            self.posted.append((headers, body))
            return 200, {"html_url": url}
        return 405, {"message": "no"}


@pytest.fixture
def github(http_stand_in):
    fake = FakeGitHub()
    api = http_stand_in(fake)
    return fake, api


def in_process(api_url, token="ghp_test"):
    return lambda: McpToolBox(build_github_server(GitHubAPI(token, api_url)))


def test_parse_pr_ref():
    assert parse_pr_ref("acme/shop#7") == ("acme/shop", 7)
    assert parse_pr_ref("https://github.com/acme/shop.js/pull/12/") == ("acme/shop.js", 12)
    with pytest.raises(ValueError, match="owner/repo#123"):
        parse_pr_ref("acme/shop/7")


def test_get_pull_request(github):
    fake, api = github
    pr = fetch_pull_request("acme/shop#7", in_process(api.url))
    assert (pr.id, pr.title, pr.body, pr.repo, pr.number) == (
        "acme-shop-7",
        "Add search",
        "",
        "acme/shop",
        7,
    )
    assert pr.diff == DIFF and pr.head_sha == SHA and pr.url.endswith("/pull/7")
    method, path, headers, _ = api.requests[0]
    assert headers["authorization"] == "Bearer ghp_test"
    assert headers["x-github-api-version"] == "2022-11-28"


def test_the_server_refuses_odd_targets_and_reports_github_errors(github):
    fake, api = github
    with in_process(api.url)() as box:
        text, error = box.call("get_pull_request", {"repo": "acme/..", "number": 7})
        assert error and "not an owner/name repository" in text
        text, error = box.call("get_pull_request", {"repo": "acme/shop", "number": 8})
        assert error and "GitHub 404 on GET /repos/acme/shop/pulls/8: Not Found" in text
    assert len(api.requests) == 1  # the bad repo name never left the server


def comments():
    return [
        ReviewComment(file="src/a.ts", line=5, body="**HIGH · CWE-89: SQLi**"),
        ReviewComment(file="src/a.ts", line=30, body="**HIGH · CWE-95: eval**"),
        ReviewComment(file="src/a.ts", line=20, body="**LOW · CWE-200: far from the diff**"),
    ]


def pr():
    return PullRequest(
        id="acme-shop-7",
        title="Add search",
        body="",
        diff=DIFF,
        repo="acme/shop",
        number=7,
        head_sha=SHA,
    )


def test_poster_posts_one_comment_review_once(github, tmp_path):
    fake, api = github
    poster = GitHubPoster(OutboxPoster(tmp_path / "outbox"), in_process(api.url))
    url = poster.post(pr(), comments(), "fix before merge")
    assert url.endswith("#pullrequestreview-1")
    ((headers, body),) = fake.posted
    assert body["event"] == "COMMENT" and body["commit_id"] == SHA
    assert [(c["path"], c["line"], c["side"]) for c in body["comments"]] == [
        ("src/a.ts", 5, "RIGHT"),
        ("src/a.ts", 30, "RIGHT"),
    ]
    assert "`src/a.ts:20`: **LOW · CWE-200" in body["body"]  # line 20 is not in the diff
    assert "fix before merge" in body["body"]
    marker = review_marker(pr(), comments(), "fix before merge")
    assert f"<!-- {marker} -->" in body["body"]
    assert (tmp_path / "outbox" / "acme-shop-7.json").exists()

    # A repeat (a resumed post node, a retried approve) finds the marker and posts nothing.
    assert poster.post(pr(), comments(), "fix before merge") == url
    assert len(fake.posted) == 1
    # A different decision is a different review.
    poster.post(pr(), comments()[:1], "")
    assert len(fake.posted) == 2


def test_poster_needs_a_github_pr_and_a_token(github, tmp_path):
    fake, api = github
    outbox = OutboxPoster(tmp_path / "outbox")
    plain = pr().model_copy(update={"repo": "", "number": 0, "head_sha": ""})
    with pytest.raises(PostError, match="not fetched from GitHub"):
        GitHubPoster(outbox, in_process(api.url)).post(plain, comments(), "")
    with pytest.raises(PostError, match="GITHUB_TOKEN is not set"):
        GitHubPoster(outbox, in_process(api.url, token="")).post(pr(), comments(), "")
    assert fake.posted == []


def test_the_token_reaches_the_github_server_over_stdio(github, monkeypatch):
    fake, api = github
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_from_env")
    settings = Settings(_env_file=None, github_api_url=api.url)
    pr = fetch_pull_request("https://github.com/acme/shop/pull/7", github_server(settings))
    assert pr.head_sha == SHA
    assert api.requests[0][2]["authorization"] == "Bearer ghp_from_env"


# -- review --github, approve, a failed post and its retry ----------------------------------------


def test_review_from_github_then_post_after_a_failure(github, tmp_path, monkeypatch):
    fake, api = github
    fake.fail_posts = 1
    case = PullRequest(id="acme-shop-7", title="Add search", body="", diff=DIFF)
    labels = CaseLabels(
        id="acme-shop-7",
        kind="planted",
        labels=[Label(file="src/a.ts", line_start=5, line_end=5, cwe=89)],
    )
    sim = SimClient([(case, labels)])
    monkeypatch.setattr("auditor.graph.pipeline.make_client", lambda settings: sim)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_from_env")
    monkeypatch.setenv("AUDIT_GITHUB_API_URL", api.url)
    monkeypatch.setenv("AUDIT_POSTER", "github")
    monkeypatch.setenv("AUDIT_CHECKPOINT_URL", f"sqlite:///{(tmp_path / 'c.sqlite').as_posix()}")
    monkeypatch.setenv("AUDIT_OUTBOX_DIR", str(tmp_path / "outbox"))
    monkeypatch.setenv("AUDIT_LEDGER_DIR", str(tmp_path / "ledger"))
    runner = CliRunner()

    res = runner.invoke(app, ["review", "--github", "acme/shop#7"])
    assert res.exit_code == 0, res.output
    assert f"at {SHA[:12]}" in res.output and "waiting for approval" in res.output
    assert fake.posted == []
    thread = re.search(r"audit approve (\S+) --all", res.output).group(1)

    failed = runner.invoke(app, ["approve", thread, "--all"])
    assert failed.exit_code == 1 and "GitHub 502" in failed.output
    assert f"Retry: audit approve {thread}" in failed.output
    shown = runner.invoke(app, ["approve", thread, "--reject"])  # decided: no new decision
    assert shown.exit_code != 0 and "already decided" in shown.output

    retried = runner.invoke(app, ["approve", thread])
    assert retried.exit_code == 0, retried.output
    assert "#pullrequestreview-1" in retried.output and len(fake.posted) == 1
    headers, body = fake.posted[0]
    assert body["event"] == "COMMENT" and body["comments"][0]["line"] == 5
    assert "ghp_from_env" not in json.dumps(body)


def test_review_takes_a_file_or_github_not_both(tmp_path):
    res = CliRunner().invoke(app, ["review"])
    assert res.exit_code == 2 and "not both" in res.output
