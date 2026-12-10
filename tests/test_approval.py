import json
import re

import pytest
from typer.testing import CliRunner

from auditor.cli import app
from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.graph.approval import Decision, OutboxPoster, neutralize, render_comment
from auditor.graph.checkpoint import open_checkpointer
from auditor.graph.pipeline import build_auditor
from auditor.models import CaseLabels, Finding, Label, PullRequest
from auditor.sim import SimClient

OLD = "".join(f"l{i}\n" for i in range(1, 31))


def case(cid: str, lines: dict[int, int]):
    new = OLD
    for line in lines:
        new = new.replace(f"l{line}\n", f"v{line}\n")
    labels = [Label(file="a.ts", line_start=n, line_end=n, cwe=c) for n, c in lines.items()]
    pr = PullRequest(
        id=cid, title="Add <b>search</b>", body="b", diff=unified_diff("a.ts", OLD, new)
    )
    return pr, CaseLabels(id=cid, kind="planted" if lines else "clean", labels=labels)


PLANTED = case("p1", {5: 89, 15: 79})
CLEAN = case("c1", {})  # an unchanged diff: no findings at all
CASES = [PLANTED, CLEAN]


def reviewer(saver, tmp_path, client=None):
    return build_auditor(
        "planner-parallel-judge",
        Settings(_env_file=None),
        client or SimClient(CASES),
        checkpointer=saver,
        approval=True,
        poster=OutboxPoster(tmp_path / "outbox"),
    )


def test_review_pauses_and_posts_only_what_a_person_approves(tmp_path):
    with open_checkpointer("memory") as saver:
        status = reviewer(saver, tmp_path).start_review(PLANTED[0], "r1")
        assert status["status"] == "waiting"
        comments = status["draft"]["comments"]
        assert [(c["file"], c["line"]) for c in comments] == [("a.ts", 5), ("a.ts", 15)]
        assert not (tmp_path / "outbox").exists()  # nothing written while paused

        # A new process (fresh auditor, same store) makes the decision.
        sim = SimClient(CASES)
        done = reviewer(saver, tmp_path, sim).decide("r1", Decision(action="approve", selected=[2]))
        assert sim.calls == 0  # approving makes no model calls
    assert done["status"] == "done" and done["decision"].selected == [2]
    posted = json.loads((tmp_path / "outbox" / "p1.json").read_text(encoding="utf-8"))
    assert [c["line"] for c in posted["comments"]] == [15]
    assert done["posted"].endswith("p1.md")


def test_reject_posts_nothing_and_a_decided_review_cannot_be_decided_again(tmp_path):
    with open_checkpointer("memory") as saver:
        auditor = reviewer(saver, tmp_path)
        auditor.start_review(PLANTED[0], "r1")
        done = auditor.decide("r1", Decision(action="reject", note="false alarms"))
        assert done["decision"].action == "reject" and done["posted"] is None
        with pytest.raises(ValueError, match="not waiting"):
            auditor.decide("r1", Decision(action="approve", selected=[1]))
    assert not (tmp_path / "outbox").exists()


def test_no_findings_means_no_pause(tmp_path):
    with open_checkpointer("memory") as saver:
        status = reviewer(saver, tmp_path).start_review(CLEAN[0], "r2")
    assert status == {"status": "done", "findings": 0, "decision": None, "posted": None}


def test_approval_needs_a_checkpointer_and_a_poster(tmp_path):
    with pytest.raises(ValueError, match="checkpointer"):
        build_auditor("planner-parallel", Settings(_env_file=None), SimClient(CASES), approval=True)


def test_comments_cannot_ping_people_or_inject_html():
    assert neutralize("cc @octocat <img src=x onerror=y>") == (
        "cc @​octocat &lt;img src=x onerror=y&gt;"
    )
    assert neutralize("mail a@b.c") == "mail a@​b.c"
    f = Finding(
        file="a.ts", line=3, cwe=89, severity="high", title="SQLi @admin", reasoning="<script>"
    )
    body = render_comment(f).body
    assert "@​admin" in body and "&lt;script&gt;" in body and "**HIGH · CWE-89" in body


def test_review_and_approve_commands(tmp_path, monkeypatch):
    pr_file = tmp_path / "pr.json"
    pr_file.write_text(PLANTED[0].model_dump_json(), encoding="utf-8")
    monkeypatch.setenv("AUDIT_CHECKPOINT_URL", f"sqlite:///{(tmp_path / 'c.sqlite').as_posix()}")
    monkeypatch.setenv("AUDIT_OUTBOX_DIR", str(tmp_path / "outbox"))
    sim = SimClient(CASES)
    monkeypatch.setattr("auditor.graph.pipeline.make_client", lambda settings: sim)
    runner = CliRunner()

    res = runner.invoke(app, ["review", str(pr_file)])
    assert res.exit_code == 0, res.output
    assert "waiting for approval" in res.output and "Nothing has been posted" in res.output
    thread = re.search(r"audit approve (\S+) --all", res.output).group(1)
    calls = sim.calls

    shown = runner.invoke(app, ["approve", thread])  # no decision: show the draft again
    assert shown.exit_code == 0 and "[2] a.ts:15" in shown.output
    bad = runner.invoke(app, ["approve", thread, "--only", "3"])
    assert bad.exit_code != 0
    res = runner.invoke(app, ["approve", thread, "--only", "1", "--note", "fix before merge"])
    assert res.exit_code == 0, res.output
    assert "approve (1 comments)" in res.output and sim.calls == calls
    md = (tmp_path / "outbox" / "p1.md").read_text(encoding="utf-8")
    assert "fix before merge" in md and "a.ts:5" in md and "a.ts:15" not in md
    assert "&lt;b&gt;search&lt;/b&gt;" in md

    again = runner.invoke(app, ["approve", thread, "--all"])
    assert again.exit_code == 0 and "approve (1 comments)" in again.output
    assert runner.invoke(app, ["approve", "not-a-thread"]).exit_code != 0
